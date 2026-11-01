/* Experimental single-vCPU KVM bitmap collection for controlled guests. */
#include "qemu/osdep.h"
#include "qemu/main-loop.h"
#include "qemu/rcu.h"
#include "qemu/timer.h"
#include "hw/core/cpu.h"
#include "qapi/error.h"
#include "qapi/qapi-commands-migration.h"
#include "system/cpus.h"
#include "system/dirtylimit.h"
#include "system/kvm.h"
#include "system/memory.h"
#include "system/physmem.h"
#include "system/ramblock.h"
#include "system/runstate.h"
#include "system/reset.h"
#include "system/address-spaces.h"
#include "exec/target_page.h"
#include "dirtyrate.h"
#include "migration.h"

#define SESSION_MAX_PAGES 4096

typedef struct DirtySession {
    uint64_t id;
    DirtyLogSessionState state;
    DirtyLogSessionBackend expected_backend;
    uint64_t gpa_start;
    uint64_t page_count;
    uint64_t armed_ns;
    uint64_t stopped_ns;
    uint64_t dirty_count;
    char *dirty_bitmap;
    char *failure_reason;
    MemoryRegion *mr;
    hwaddr offset;
    bool owns_log;
    bool operation_in_progress;
    const char *interrupted_reason;
    bool interrupted_needs_sync;
} DirtySession;

static DirtySession session;
static bool session_hooks_registered;

static bool session_runstate_supported(void)
{
    return runstate_is_running() || runstate_check(RUN_STATE_PAUSED);
}

static DirtyLogSessionInfo *session_info(void)
{
    DirtyLogSessionInfo *info = g_new0(DirtyLogSessionInfo, 1);

    info->id = session.id;
    info->state = session.state;
    info->expected_backend = session.expected_backend;
    info->gpa_start = session.gpa_start;
    info->page_count = session.page_count;
    info->armed_ns = session.armed_ns;
    if (session.state == DIRTY_LOG_SESSION_STATE_CLOSED) {
        info->has_stopped_ns = true;
        info->stopped_ns = session.stopped_ns;
        info->has_dirty_count = true;
        info->dirty_count = session.dirty_count;
        info->dirty_bitmap = g_strdup(session.dirty_bitmap);
    } else if (session.state == DIRTY_LOG_SESSION_STATE_FAILED ||
               session.state == DIRTY_LOG_SESSION_STATE_ABORTED) {
        info->error = g_strdup(session.failure_reason);
    }
    return info;
}

static void session_fail(const char *reason)
{
    assert((session.state == DIRTY_LOG_SESSION_STATE_ARMING ||
            session.state == DIRTY_LOG_SESSION_STATE_ARMED) && session.mr);
    if (session.owns_log) {
        memory_global_dirty_log_stop_session();
        session.owns_log = false;
    }
    assert(!(global_dirty_tracking & GLOBAL_DIRTY_SESSION));
    session.state = DIRTY_LOG_SESSION_STATE_FAILED;
    g_free(session.failure_reason);
    session.failure_reason = g_strdup(reason);
    memory_region_unref(session.mr);
    session.mr = NULL;
    session.operation_in_progress = false;
    session.interrupted_reason = NULL;
}

static void session_fail_on_exit(const char *reason, bool sync)
{
    if (sync && session.owns_log) {
        memory_global_dirty_log_sync(false);
        memory_global_after_dirty_log_sync();
        if (kvm_dirty_log_error()) {
            reason = "VM ended; dirty-log sync failed";
        }
    }
    session_fail(reason);
}

static void session_vm_state_changed(void *opaque, bool running,
                                     RunState state)
{
    if (running || (session.state != DIRTY_LOG_SESSION_STATE_ARMED &&
                    session.state != DIRTY_LOG_SESSION_STATE_ARMING)) {
        return;
    }
    if (state == RUN_STATE_SHUTDOWN || state == RUN_STATE_GUEST_PANICKED ||
        state == RUN_STATE_INTERNAL_ERROR || state == RUN_STATE_IO_ERROR ||
        state == RUN_STATE_WATCHDOG) {
        if (session.operation_in_progress) {
            session.interrupted_reason = "VM ended during session operation";
            session.interrupted_needs_sync = true;
        } else {
            session_fail_on_exit("VM ended before session STOP", true);
        }
    }
}

static void session_vm_reset(void *opaque)
{
    if (session.state == DIRTY_LOG_SESSION_STATE_ARMED ||
        session.state == DIRTY_LOG_SESSION_STATE_ARMING) {
        if (session.operation_in_progress) {
            session.interrupted_reason = "VM reset during session operation";
            session.interrupted_needs_sync = false;
        } else {
            session_fail("VM reset before session STOP");
        }
    }
}

static bool session_map(uint64_t gpa, uint64_t pages, MemoryRegion **mrp,
                        hwaddr *offset, Error **errp)
{
    MemoryRegion *mr;
    hwaddr len = pages * TARGET_PAGE_SIZE;
    hwaddr xlat = 0;

    RCU_READ_LOCK_GUARD();
    mr = address_space_translate(&address_space_memory, gpa, &xlat, &len,
                                 true, MEMTXATTRS_UNSPECIFIED);
    if (!mr || !memory_region_is_ram(mr) || memory_region_is_rom(mr) ||
        !mr->ram_block || !qemu_ram_is_migratable(mr->ram_block) ||
        len != pages * TARGET_PAGE_SIZE ||
        !QEMU_IS_ALIGNED(xlat, TARGET_PAGE_SIZE)) {
        error_setg(errp, "session range must be contiguous migratable RAM");
        return false;
    }
    memory_region_ref(mr);
    *mrp = mr;
    *offset = xlat;
    return true;
}

DirtyLogSessionInfo *qmp_x_dirty_log_start(DirtyLogSessionBackend expected_backend,
                                           uint64_t gpa_start,
                                           uint64_t page_count,
                                           Error **errp)
{
    MemoryRegion *mr;
    hwaddr offset;
    Error *local_err = NULL;
    int nvcpu = 0;
    CPUState *cpu;

    assert(bql_locked());
    if (session.operation_in_progress || session.owns_log || session.mr ||
        (session.id && session.state != DIRTY_LOG_SESSION_STATE_CLOSED &&
         session.state != DIRTY_LOG_SESSION_STATE_FAILED &&
         session.state != DIRTY_LOG_SESSION_STATE_ABORTED)) {
        error_setg(errp, "dirty-log session is active or not fully released");
        return NULL;
    }
    if (!kvm_enabled() || kvm_dirty_ring_enabled() ||
        !session_runstate_supported()) {
        error_setg(errp, "session requires a running or paused KVM bitmap VM");
        return NULL;
    }
    CPU_FOREACH(cpu) {
        nvcpu++;
    }
    if (nvcpu != 1) {
        error_setg(errp, "session requires exactly one vCPU");
        return NULL;
    }
    if (!page_count || page_count > SESSION_MAX_PAGES ||
        !QEMU_IS_ALIGNED(gpa_start, TARGET_PAGE_SIZE) ||
        gpa_start > UINT64_MAX - page_count * TARGET_PAGE_SIZE) {
        error_setg(errp, "invalid session range");
        return NULL;
    }
    if (global_dirty_tracking || migration_is_running() ||
        dirtylimit_in_service() || dirtyrate_is_measuring()) {
        error_setg(errp, "another dirty-log consumer is active");
        return NULL;
    }
    if (!session_map(gpa_start, page_count, &mr, &offset, errp)) {
        return NULL;
    }

    g_free(session.dirty_bitmap);
    session.dirty_bitmap = NULL;
    g_free(session.failure_reason);
    session.failure_reason = NULL;
    session.id++;
    session.state = DIRTY_LOG_SESSION_STATE_ARMING;
    session.expected_backend = expected_backend;
    session.gpa_start = gpa_start;
    session.page_count = page_count;
    session.armed_ns = 0;
    session.stopped_ns = 0;
    session.dirty_count = 0;
    session.mr = mr;
    session.offset = offset;
    session.owns_log = false;
    session.operation_in_progress = true;
    session.interrupted_reason = NULL;
    session.interrupted_needs_sync = false;

    if (!session_hooks_registered) {
        qemu_add_vm_change_state_handler(session_vm_state_changed, NULL);
        qemu_register_reset(session_vm_reset, NULL);
        session_hooks_registered = true;
    }

    pause_all_vcpus();
    if (session.interrupted_reason || !session_runstate_supported()) {
        session_fail("VM stopped during session START");
        resume_all_vcpus();
        error_setg(errp, "VM stopped during session START");
        return NULL;
    }
    kvm_dirty_log_error_reset();
    if (!memory_global_dirty_log_start(GLOBAL_DIRTY_SESSION, &local_err)) {
        session_fail("baseline enable");
        resume_all_vcpus();
        error_propagate(errp, local_err);
        return NULL;
    }
    session.owns_log = true;
    memory_global_dirty_log_sync(false);
    if (kvm_dirty_log_error()) {
        session_fail("baseline GET_DIRTY_LOG");
        resume_all_vcpus();
        error_setg(errp, "KVM_GET_DIRTY_LOG failed during baseline sync");
        return NULL;
    }
    memory_region_reset_dirty(mr, offset, page_count * TARGET_PAGE_SIZE,
                              DIRTY_MEMORY_MIGRATION);
    memory_global_after_dirty_log_sync();
    if (kvm_dirty_log_error()) {
        session_fail("baseline CLEAR_DIRTY_LOG");
        resume_all_vcpus();
        error_setg(errp, "KVM dirty-log clear failed during baseline");
        return NULL;
    }

    session.state = DIRTY_LOG_SESSION_STATE_ARMED;
    session.armed_ns = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    resume_all_vcpus();
    session.operation_in_progress = false;
    return session_info();
}

DirtyLogSessionInfo *qmp_x_query_dirty_log_session(Error **errp)
{
    assert(bql_locked());
    if (!session.id) {
        error_setg(errp, "no dirty-log session");
        return NULL;
    }
    return session_info();
}

DirtyLogSessionInfo *qmp_x_dirty_log_stop(uint64_t id, Error **errp)
{
    DirtyBitmapSnapshot *snapshot;
    uint8_t *bits;
    size_t bytes;
    uint64_t i;

    assert(bql_locked());
    if (!session.id || id != session.id) {
        error_setg(errp, "unknown dirty-log session ID");
        return NULL;
    }
    if (session.operation_in_progress ||
        session.state == DIRTY_LOG_SESSION_STATE_ARMING) {
        error_setg(errp, "dirty-log session operation is in progress");
        return NULL;
    }
    if (session.state == DIRTY_LOG_SESSION_STATE_CLOSED) {
        return session_info();
    }
    if (session.state == DIRTY_LOG_SESSION_STATE_FAILED) {
        return session_info();
    }
    if (session.state == DIRTY_LOG_SESSION_STATE_ABORTED) {
        return session_info();
    }
    if (!session_runstate_supported()) {
        error_setg(errp, "session stop requires a running or paused VM");
        return NULL;
    }

    session.operation_in_progress = true;
    pause_all_vcpus();
    if (session.interrupted_reason || !session_runstate_supported()) {
        const char *reason = session.interrupted_reason ?
            session.interrupted_reason : "VM stopped during session STOP";
        bool sync = session.interrupted_needs_sync;

        session_fail_on_exit(reason, sync);
        resume_all_vcpus();
        return session_info();
    }
    if (kvm_dirty_log_error()) {
        session_fail("dirty-log sync failed while ARMED");
        resume_all_vcpus();
        error_setg(errp, "KVM dirty-log sync failed while session was ARMED");
        return NULL;
    }
    memory_global_dirty_log_sync(false);
    if (kvm_dirty_log_error()) {
        session_fail("final GET_DIRTY_LOG");
        resume_all_vcpus();
        error_setg(errp, "KVM_GET_DIRTY_LOG failed during final sync");
        return NULL;
    }
    snapshot = physical_memory_snapshot_and_clear_dirty(
        session.mr, session.offset,
        session.page_count * TARGET_PAGE_SIZE, DIRTY_MEMORY_MIGRATION);
    memory_global_after_dirty_log_sync();
    if (kvm_dirty_log_error()) {
        g_free(snapshot);
        session_fail("final CLEAR_DIRTY_LOG");
        resume_all_vcpus();
        error_setg(errp, "KVM dirty-log clear failed during final drain");
        return NULL;
    }
    bytes = (session.page_count + 7) / 8;
    bits = g_try_malloc0(bytes);
    if (!bits) {
        g_free(snapshot);
        session_fail("result allocation");
        resume_all_vcpus();
        error_setg(errp, "dirty-log result allocation failed");
        return NULL;
    }
    for (i = 0; i < session.page_count; i++) {
        if (memory_region_snapshot_get_dirty(session.mr, snapshot,
                session.offset + i * TARGET_PAGE_SIZE, TARGET_PAGE_SIZE)) {
            bits[i / 8] |= 1U << (i % 8);
            session.dirty_count++;
        }
    }
    session.dirty_bitmap = g_try_malloc0(bytes * 2 + 1);
    if (!session.dirty_bitmap) {
        g_free(bits);
        g_free(snapshot);
        session_fail("result allocation");
        resume_all_vcpus();
        error_setg(errp, "dirty-log result allocation failed");
        return NULL;
    }
    for (i = 0; i < bytes; i++) {
        snprintf(session.dirty_bitmap + i * 2, 3, "%02x", bits[i]);
    }
    g_free(bits);
    g_free(snapshot);
    assert(session.owns_log);
    memory_global_dirty_log_stop_session();
    session.owns_log = false;
    assert(!(global_dirty_tracking & GLOBAL_DIRTY_SESSION));
    memory_region_unref(session.mr);
    session.mr = NULL;
    session.state = DIRTY_LOG_SESSION_STATE_CLOSED;
    session.stopped_ns = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    resume_all_vcpus();
    session.operation_in_progress = false;
    return session_info();
}

DirtyLogSessionInfo *qmp_x_dirty_log_abort(uint64_t id, Error **errp)
{
    DirtyLogSessionInfo *info;

    assert(bql_locked());
    if (!session.id || id != session.id) {
        error_setg(errp, "unknown dirty-log session ID");
        return NULL;
    }
    if (session.state == DIRTY_LOG_SESSION_STATE_ABORTED ||
        session.state == DIRTY_LOG_SESSION_STATE_FAILED) {
        return session_info();
    }
    if (session.state == DIRTY_LOG_SESSION_STATE_CLOSED) {
        error_setg(errp, "cannot abort a closed dirty-log session");
        return NULL;
    }

    info = qmp_x_dirty_log_stop(id, errp);
    if (!info) {
        return NULL;
    }
    qapi_free_DirtyLogSessionInfo(info);
    if (session.state != DIRTY_LOG_SESSION_STATE_CLOSED) {
        return session_info();
    }
    g_free(session.dirty_bitmap);
    session.dirty_bitmap = NULL;
    session.dirty_count = 0;
    session.state = DIRTY_LOG_SESSION_STATE_ABORTED;
    session.failure_reason = g_strdup("controller aborted session");
    return session_info();
}
