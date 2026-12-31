/* Experimental KVM dirty-log collection for controlled guests. */
#include "qemu/osdep.h"
#include "qemu/main-loop.h"
#include "qemu/aio.h"
#include "qemu/rcu.h"
#include "qemu/timer.h"
#include "hw/core/cpu.h"
#include "qapi/error.h"
#include "qapi/clone-visitor.h"
#include "qapi/qapi-commands-migration.h"
#include "qapi/qapi-events-migration.h"
#include "qapi/qapi-visit-migration.h"
#include "system/cpus.h"
#include "system/dirtylimit.h"
#include "system/kvm.h"
#include "system/memory.h"
#include "system/physmem.h"
#include "system/ramblock.h"
#include "system/ramlist.h"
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
    DirtyLogCollection collection;
    bool ring_acq_rel;
    DirtyRingStats *ring_stats;
    DirtyRingWindow *last_ring;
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
    DirtyLogRefreshPolicy refresh_policy;
    uint64_t refresh_interval_ms;
    uint64_t dirty_page_limit;
    uint64_t observation_interval_ms;
    uint64_t ram_pages;
    int vcpu_count;
    uint64_t epoch_count;
    uint64_t missed_deadlines;
    uint64_t next_deadline_ns;
    bool manual_protect_enabled;
    bool initially_set_enabled;
    bool abort_requested;
    DirtyLogEpochInfo last_epoch;
    QEMUTimer *refresh_timer;
    QEMUBH *refresh_bh;
} DirtySession;

static DirtySession session;
static bool session_hooks_registered;

static bool session_runstate_supported(void)
{
    return runstate_is_running() || runstate_check(RUN_STATE_PAUSED);
}

static int session_vcpu_count(void)
{
    CPUState *cpu;
    int count = 0;

    CPU_FOREACH(cpu) {
        count++;
    }
    return count;
}

static DirtyLogSessionInfo *session_info(void)
{
    DirtyLogSessionInfo *info = g_new0(DirtyLogSessionInfo, 1);

    info->id = session.id;
    info->state = session.state;
    info->expected_backend = session.expected_backend;
    info->collection = session.collection;
    if (session.ring_stats) {
        info->has_ring_size = true;
        info->ring_size = kvm_dirty_ring_size();
        info->has_ring_acq_rel = true;
        info->ring_acq_rel = session.ring_acq_rel;
        info->ring_stats = QAPI_CLONE(DirtyRingStats, session.ring_stats);
        if (session.last_ring) {
            info->last_ring_window = QAPI_CLONE(DirtyRingWindow,
                                                session.last_ring);
        }
    }
    info->gpa_start = session.gpa_start;
    info->page_count = session.page_count;
    info->armed_ns = session.armed_ns;
    info->has_refresh_policy = true;
    info->refresh_policy = session.refresh_policy;
    info->has_ram_pages = true;
    info->ram_pages = session.ram_pages;
    info->manual_protect_enabled = session.manual_protect_enabled;
    info->initially_set_enabled = session.initially_set_enabled;
    info->has_epoch_count = true;
    info->epoch_count = session.epoch_count;
    info->has_missed_deadlines = true;
    info->missed_deadlines = session.missed_deadlines;
    if (session.refresh_interval_ms) {
        info->has_refresh_interval_ms = true;
        info->refresh_interval_ms = session.refresh_interval_ms;
    }
    if (session.dirty_page_limit) {
        info->has_dirty_page_limit = true;
        info->dirty_page_limit = session.dirty_page_limit;
        info->has_observation_interval_ms = true;
        info->observation_interval_ms = session.observation_interval_ms;
    }
    if (session.epoch_count && !session.ring_stats) {
        info->last_epoch = g_memdup2(&session.last_epoch,
                                    sizeof(session.last_epoch));
    }
    if (session.state == DIRTY_LOG_SESSION_STATE_CLOSED) {
        info->has_stopped_ns = true;
        info->stopped_ns = session.stopped_ns;
        if (!session.ring_stats) {
            info->has_dirty_count = true;
            info->dirty_count = session.dirty_count;
            info->dirty_bitmap = g_strdup(session.dirty_bitmap);
        }
    } else if (session.state == DIRTY_LOG_SESSION_STATE_FAILED ||
               session.state == DIRTY_LOG_SESSION_STATE_ABORTED) {
        info->error = g_strdup(session.failure_reason);
    }
    return info;
}

static void session_cancel_refresh(void)
{
    if (session.refresh_timer) {
        timer_del(session.refresh_timer);
    }
    if (session.refresh_bh) {
        qemu_bh_cancel(session.refresh_bh);
    }
}

static void session_fail(const char *reason)
{
    assert((session.state == DIRTY_LOG_SESSION_STATE_ARMING ||
            session.state == DIRTY_LOG_SESSION_STATE_ARMED) && session.mr);
    session_cancel_refresh();
    if (session.ring_stats) {
        kvm_dirty_ring_close_window(true);
    }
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

typedef struct SessionWalk {
    uint64_t pages;
    uint64_t dirty_pages;
    uint64_t diagnostic_pages;
    uint8_t *diagnostic_bits;
} SessionWalk;

static void session_walk_ram(int (*visit)(RAMBlock *, SessionWalk *),
                             SessionWalk *walk)
{
    RAMBlock *block;

    RCU_READ_LOCK_GUARD();
    RAMBLOCK_FOREACH(block) {
        if (!qemu_ram_is_migratable(block) || !block->mr ||
            memory_region_is_rom(block->mr)) {
            continue;
        }
        assert(QEMU_IS_ALIGNED(qemu_ram_get_used_length(block),
                               TARGET_PAGE_SIZE));
        visit(block, walk);
    }
}

static void session_record_dirty_page(RAMBlock *block, SessionWalk *walk,
                                      uint64_t offset)
{
    walk->dirty_pages++;
    if (walk->diagnostic_bits && block->mr == session.mr &&
        offset >= session.offset &&
        offset - session.offset < session.page_count * TARGET_PAGE_SIZE) {
        uint64_t index = (offset - session.offset) / TARGET_PAGE_SIZE;

        walk->diagnostic_bits[index / 8] |= 1U << (index % 8);
        walk->diagnostic_pages++;
    }
}

static int session_count_block(RAMBlock *block, SessionWalk *walk)
{
    uint64_t pages = qemu_ram_get_used_length(block) / TARGET_PAGE_SIZE;
    uint64_t page;

    walk->pages += pages;
    for (page = 0; page < pages; page++) {
        uint64_t offset = page * TARGET_PAGE_SIZE;

        if (!physical_memory_get_dirty_flag(qemu_ram_get_offset(block) +
                                             offset, DIRTY_MEMORY_MIGRATION)) {
            continue;
        }
        session_record_dirty_page(block, walk, offset);
    }
    return 0;
}

static int session_snapshot_block(RAMBlock *block, SessionWalk *walk)
{
    uint64_t pages = qemu_ram_get_used_length(block) / TARGET_PAGE_SIZE;
    DirtyBitmapSnapshot *snapshot;
    uint64_t page;

    snapshot = physical_memory_snapshot_and_clear_dirty(
        block->mr, 0, qemu_ram_get_used_length(block),
        DIRTY_MEMORY_MIGRATION);
    walk->pages += pages;
    for (page = 0; page < pages; page++) {
        uint64_t offset = page * TARGET_PAGE_SIZE;

        if (memory_region_snapshot_get_dirty(block->mr, snapshot,
                                             offset, TARGET_PAGE_SIZE)) {
            session_record_dirty_page(block, walk, offset);
        }
    }
    g_free(snapshot);
    return 0;
}

static int session_clear_block(RAMBlock *block, SessionWalk *walk)
{
    /* reset_dirty reaches the listener log_clear/KVM_CLEAR_DIRTY_LOG path. */
    memory_region_reset_dirty(block->mr, 0, qemu_ram_get_used_length(block),
                              DIRTY_MEMORY_MIGRATION);
    walk->pages += qemu_ram_get_used_length(block) / TARGET_PAGE_SIZE;
    return 0;
}

static int session_size_block(RAMBlock *block, SessionWalk *walk)
{
    walk->pages += qemu_ram_get_used_length(block) / TARGET_PAGE_SIZE;
    return 0;
}

static uint64_t session_ram_pages(void)
{
    SessionWalk walk = { 0 };

    session_walk_ram(session_size_block, &walk);
    return walk.pages;
}

static bool session_clear_all_ram(void)
{
    SessionWalk walk = { 0 };

    session_walk_ram(session_clear_block, &walk);
    return walk.pages == session.ram_pages && !kvm_dirty_log_error();
}

static bool session_checkpoint(DirtyLogEpochTrigger trigger,
                               uint64_t requested_ns, bool already_synced,
                               bool final)
{
    uint8_t bits[SESSION_MAX_PAGES / 8] = { 0 };
    SessionWalk walk = { 0 };
    uint64_t collect_start = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    uint64_t sync_end, end;
    size_t bytes;
    uint64_t i;

    if (global_dirty_tracking != GLOBAL_DIRTY_SESSION) {
        session_fail("another dirty-log consumer joined the session");
        return false;
    }
    if (!already_synced) {
        memory_global_dirty_log_sync(false);
    }
    if (kvm_dirty_log_error()) {
        session_fail("epoch GET_DIRTY_LOG");
        return false;
    }
    sync_end = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    if (final) {
        walk.diagnostic_bits = bits;
    }
    session_walk_ram(session_snapshot_block, &walk);
    assert(walk.dirty_pages <= walk.pages);
    if (walk.pages != session.ram_pages || kvm_dirty_log_error()) {
        session_fail("epoch CLEAR_DIRTY_LOG");
        return false;
    }
    memory_global_after_dirty_log_sync();
    if (kvm_dirty_log_error()) {
        session_fail("epoch dirty-log after-sync");
        return false;
    }
    end = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);

    if (final) {
        bytes = (session.page_count + 7) / 8;
        session.dirty_bitmap = g_try_malloc0(bytes * 2 + 1);
        if (!session.dirty_bitmap) {
            session_fail("result allocation");
            return false;
        }
        for (i = 0; i < bytes; i++) {
            snprintf(session.dirty_bitmap + i * 2, 3, "%02x", bits[i]);
        }
        session.dirty_count = walk.diagnostic_pages;
    }

    session.epoch_count++;
    session.last_epoch = (DirtyLogEpochInfo) {
        .epoch = session.epoch_count,
        .trigger = trigger,
        .requested_ns = requested_ns,
        .started_ns = collect_start,
        .ended_ns = end,
        .collect_ns = sync_end - collect_start,
        .rearm_ns = end - sync_end,
        .dirty_pages = walk.dirty_pages,
        .overshoot_pages = trigger == DIRTY_LOG_EPOCH_TRIGGER_DIRTY_COUNT &&
                           walk.dirty_pages > session.dirty_page_limit ?
                           walk.dirty_pages - session.dirty_page_limit : 0,
        .skipped_deadlines = session.missed_deadlines,
    };
    return true;
}

static void session_schedule_next(uint64_t now)
{
    uint64_t interval_ms = session.refresh_policy ==
        DIRTY_LOG_REFRESH_POLICY_PERIODIC_TIME ?
        session.refresh_interval_ms : session.observation_interval_ms;
    uint64_t interval_ns = interval_ms * 1000000;

    if (session.refresh_policy == DIRTY_LOG_REFRESH_POLICY_PERIODIC_TIME) {
        if (session.next_deadline_ns <= now) {
            uint64_t skipped = (now - session.next_deadline_ns) /
                               interval_ns + 1;

            session.missed_deadlines += skipped;
            session.next_deadline_ns += skipped * interval_ns;
        }
    } else {
        session.next_deadline_ns = now + interval_ns;
    }
    assert(session.next_deadline_ns > now);
    timer_mod_ns(session.refresh_timer, session.next_deadline_ns);
}

/*
 * BQL serializes a complete reap/reset with rotating the observation
 * bitmap. A periodic report never kicks vCPUs or consumes the ring.
 */
static void session_ring_window(uint64_t requested_ns, bool final)
{
    DirtyRingWindow *w = g_new0(DirtyRingWindow, 1);

    w->epoch = ++session.epoch_count;
    w->trigger = final ? DIRTY_LOG_EPOCH_TRIGGER_STOP :
                         DIRTY_LOG_EPOCH_TRIGGER_PERIODIC_TIME;
    w->requested_ns = requested_ns;
    w->started_ns = session.last_ring ? session.last_ring->ended_ns :
                                        session.armed_ns;
    w->ended_ns = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    w->unique_pages = kvm_dirty_ring_close_window(final);
    w->totals = QAPI_CLONE(DirtyRingStats, session.ring_stats);
    w->skipped_deadlines = session.missed_deadlines;
    qapi_free_DirtyRingWindow(session.last_ring);
    session.last_ring = w;
}

static void session_refresh_bh(void *opaque)
{
    uint64_t request_ns, pause_start;
    bool synced = false;

    assert(bql_locked());
    if (session.state != DIRTY_LOG_SESSION_STATE_ARMED ||
        session.operation_in_progress) {
        return;
    }
    request_ns = session.next_deadline_ns;
    if (!runstate_is_running()) {
        if (runstate_check(RUN_STATE_PAUSED)) {
            if (session.refresh_policy ==
                DIRTY_LOG_REFRESH_POLICY_PERIODIC_TIME) {
                session.missed_deadlines++;
                session.next_deadline_ns +=
                    session.refresh_interval_ms * 1000000;
            }
            session_schedule_next(qemu_clock_get_ns(QEMU_CLOCK_REALTIME));
        }
        return;
    }

    if (session.ring_stats) {
        if (session_vcpu_count() != session.vcpu_count ||
            global_dirty_tracking != GLOBAL_DIRTY_SESSION ||
            kvm_dirty_log_error() || session.ring_stats->syncs) {
            session_fail("ring topology, ownership or drain changed");
            return;
        }
        session.next_deadline_ns += session.refresh_interval_ms * 1000000;
        session_schedule_next(qemu_clock_get_ns(QEMU_CLOCK_REALTIME));
        session_ring_window(request_ns, false);
        qapi_event_send_x_dirty_ring_window(session.id, session.last_ring);
        return;
    }
    session.operation_in_progress = true;
    pause_start = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    pause_all_vcpus();
    if (session.interrupted_reason || !session_runstate_supported()) {
        session_fail_on_exit("VM stopped during refresh", true);
        resume_all_vcpus();
        return;
    }
    if (session_vcpu_count() != session.vcpu_count) {
        session_fail("vCPU topology changed during session");
        resume_all_vcpus();
        return;
    }
    if (session.refresh_policy == DIRTY_LOG_REFRESH_POLICY_DIRTY_COUNT) {
        SessionWalk walk = { 0 };

        if (global_dirty_tracking != GLOBAL_DIRTY_SESSION) {
            session_fail("another dirty-log consumer joined the session");
            resume_all_vcpus();
            return;
        }
        memory_global_dirty_log_sync(false);
        if (kvm_dirty_log_error()) {
            session_fail("dirty-count GET_DIRTY_LOG");
            resume_all_vcpus();
            return;
        }
        session_walk_ram(session_count_block, &walk);
        assert(walk.dirty_pages <= walk.pages);
        if (walk.pages != session.ram_pages) {
            session_fail("tracked RAM scope changed during session");
            resume_all_vcpus();
            return;
        }
        if (walk.dirty_pages < session.dirty_page_limit) {
            memory_global_after_dirty_log_sync();
            resume_all_vcpus();
            session.operation_in_progress = false;
            session_schedule_next(qemu_clock_get_ns(QEMU_CLOCK_REALTIME));
            return;
        }
        request_ns = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
        synced = true;
    }
    if (!session_checkpoint(session.refresh_policy ==
                            DIRTY_LOG_REFRESH_POLICY_PERIODIC_TIME ?
                            DIRTY_LOG_EPOCH_TRIGGER_PERIODIC_TIME :
                            DIRTY_LOG_EPOCH_TRIGGER_DIRTY_COUNT,
                            request_ns, synced, false)) {
        resume_all_vcpus();
        return;
    }
    resume_all_vcpus();
    session.last_epoch.pause_ns =
        qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - pause_start;
    session.operation_in_progress = false;
    session.next_deadline_ns = request_ns +
        session.refresh_interval_ms * 1000000;
    session_schedule_next(qemu_clock_get_ns(QEMU_CLOCK_REALTIME));
    session.last_epoch.skipped_deadlines = session.missed_deadlines;
    qapi_event_send_x_dirty_log_epoch(session.id, &session.last_epoch);
}

static void session_refresh_timer(void *opaque)
{
    if (session.state == DIRTY_LOG_SESSION_STATE_ARMED) {
        qemu_bh_schedule(session.refresh_bh);
    }
}

DirtyLogSessionInfo *qmp_x_dirty_log_start(DirtyLogSessionBackend expected_backend,
                                           bool has_collection,
                                           DirtyLogCollection collection,
                                           uint64_t gpa_start,
                                           uint64_t page_count,
                                           bool has_refresh_policy,
                                           DirtyLogRefreshPolicy refresh_policy,
                                           bool has_refresh_interval_ms,
                                           uint64_t refresh_interval_ms,
                                           bool has_dirty_page_limit,
                                           uint64_t dirty_page_limit,
                                           bool has_observation_interval_ms,
                                           uint64_t observation_interval_ms,
                                           Error **errp)
{
    MemoryRegion *mr;
    hwaddr offset;
    Error *local_err = NULL;
    int nvcpu;
    bool was_running;
    uint64_t ram_pages;
    uint64_t max_interval_ms;

    assert(bql_locked());
    if (session.operation_in_progress || session.owns_log || session.mr ||
        (session.id && session.state != DIRTY_LOG_SESSION_STATE_CLOSED &&
         session.state != DIRTY_LOG_SESSION_STATE_FAILED &&
         session.state != DIRTY_LOG_SESSION_STATE_ABORTED)) {
        error_setg(errp, "dirty-log session is active or not fully released");
        return NULL;
    }
    if (!has_collection) {
        collection = DIRTY_LOG_COLLECTION_BITMAP;
    }
    if (!kvm_enabled() || !session_runstate_supported() ||
        (collection == DIRTY_LOG_COLLECTION_RING) != kvm_dirty_ring_enabled()) {
        error_setg(errp, "session requires a running or paused KVM VM "
                   "with the requested %s interface",
                   DirtyLogCollection_str(collection));
        return NULL;
    }
    nvcpu = session_vcpu_count();
    if (!nvcpu) {
        error_setg(errp, "session requires at least one vCPU");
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
    if (!has_refresh_policy) {
        refresh_policy = DIRTY_LOG_REFRESH_POLICY_SINGLE_EPOCH;
    }
    max_interval_ms = (INT64_MAX -
                       qemu_clock_get_ns(QEMU_CLOCK_REALTIME)) / 1000000;
    if (refresh_policy == DIRTY_LOG_REFRESH_POLICY_PERIODIC_TIME) {
        if (!has_refresh_interval_ms || !refresh_interval_ms ||
            refresh_interval_ms >= max_interval_ms ||
            has_dirty_page_limit || has_observation_interval_ms) {
            error_setg(errp, "periodic-time requires only a positive "
                       "refresh-interval-ms");
            return NULL;
        }
    } else if (refresh_policy == DIRTY_LOG_REFRESH_POLICY_DIRTY_COUNT) {
        if (collection == DIRTY_LOG_COLLECTION_RING) {
            error_setg(errp, "dirty-count requires the bitmap interface");
            return NULL;
        }
        if (!has_dirty_page_limit || !dirty_page_limit ||
            !has_observation_interval_ms || !observation_interval_ms ||
            observation_interval_ms >= max_interval_ms ||
            has_refresh_interval_ms) {
            error_setg(errp, "dirty-count requires only positive "
                       "dirty-page-limit and observation-interval-ms");
            return NULL;
        }
        if (!kvm_manual_dirty_log_protect_enabled()) {
            error_setg(errp, "dirty-count requires KVM manual dirty-log "
                       "protection; GET must not rearm pages");
            return NULL;
        }
    } else if (has_refresh_interval_ms || has_dirty_page_limit ||
               has_observation_interval_ms) {
        error_setg(errp, "single-epoch accepts no refresh parameters");
        return NULL;
    }
    ram_pages = session_ram_pages();
    if (!ram_pages || (refresh_policy == DIRTY_LOG_REFRESH_POLICY_DIRTY_COUNT &&
                       dirty_page_limit > ram_pages)) {
        error_setg(errp, "dirty-page-limit exceeds tracked RAM scope");
        return NULL;
    }
    if (!session_map(gpa_start, page_count, &mr, &offset, errp)) {
        return NULL;
    }

    g_free(session.dirty_bitmap);
    session.dirty_bitmap = NULL;
    g_free(session.failure_reason);
    session.failure_reason = NULL;
    g_clear_pointer(&session.ring_stats, qapi_free_DirtyRingStats);
    g_clear_pointer(&session.last_ring, qapi_free_DirtyRingWindow);
    session.collection = collection;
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
    session.abort_requested = false;
    session.refresh_policy = refresh_policy;
    session.refresh_interval_ms = refresh_policy ==
        DIRTY_LOG_REFRESH_POLICY_PERIODIC_TIME ? refresh_interval_ms : 0;
    session.dirty_page_limit = refresh_policy ==
        DIRTY_LOG_REFRESH_POLICY_DIRTY_COUNT ? dirty_page_limit : 0;
    session.observation_interval_ms = refresh_policy ==
        DIRTY_LOG_REFRESH_POLICY_DIRTY_COUNT ? observation_interval_ms : 0;
    session.ram_pages = ram_pages;
    session.vcpu_count = nvcpu;
    session.manual_protect_enabled =
        kvm_manual_dirty_log_protect_enabled();
    session.initially_set_enabled = kvm_dirty_log_initially_set_enabled();
    session.epoch_count = 0;
    session.missed_deadlines = 0;
    session.next_deadline_ns = 0;
    memset(&session.last_epoch, 0, sizeof(session.last_epoch));

    if (!session_hooks_registered) {
        qemu_add_vm_change_state_handler(session_vm_state_changed, NULL);
        qemu_register_reset(session_vm_reset, NULL);
        session_hooks_registered = true;
    }

    was_running = runstate_is_running();
    if (was_running) {
        pause_all_vcpus();
    }
    if (session.interrupted_reason || !session_runstate_supported()) {
        session_fail("VM stopped during session START");
        if (was_running) {
            resume_all_vcpus();
        }
        error_setg(errp, "VM stopped during session START");
        return NULL;
    }
    kvm_dirty_log_error_reset();
    if (!memory_global_dirty_log_start(GLOBAL_DIRTY_SESSION, &local_err)) {
        session_fail("baseline enable");
        if (was_running) {
            resume_all_vcpus();
        }
        error_propagate(errp, local_err);
        return NULL;
    }
    session.owns_log = true;
    memory_global_dirty_log_sync(false);
    if (kvm_dirty_log_error()) {
        session_fail("baseline GET_DIRTY_LOG");
        if (was_running) {
            resume_all_vcpus();
        }
        error_setg(errp, "KVM_GET_DIRTY_LOG failed during baseline sync");
        return NULL;
    }
    if (!session_clear_all_ram()) {
        session_fail("baseline CLEAR_DIRTY_LOG");
        if (was_running) {
            resume_all_vcpus();
        }
        error_setg(errp, "KVM dirty-log clear failed during full-RAM baseline");
        return NULL;
    }
    memory_global_after_dirty_log_sync();
    if (kvm_dirty_log_error()) {
        session_fail("baseline CLEAR_DIRTY_LOG");
        if (was_running) {
            resume_all_vcpus();
        }
        error_setg(errp, "KVM dirty-log clear failed during baseline");
        return NULL;
    }

    if (collection == DIRTY_LOG_COLLECTION_RING) {
        session.ring_stats = g_new0(DirtyRingStats, 1);
        session.ring_acq_rel = kvm_dirty_ring_capture_begin(session.ring_stats);
    }
    session.state = DIRTY_LOG_SESSION_STATE_ARMED;
    session.armed_ns = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    if (session.refresh_policy != DIRTY_LOG_REFRESH_POLICY_SINGLE_EPOCH) {
        if (!session.refresh_bh) {
            session.refresh_bh = qemu_bh_new(session_refresh_bh, NULL);
            session.refresh_timer = timer_new_ns(QEMU_CLOCK_REALTIME,
                                               session_refresh_timer, NULL);
        }
        session.next_deadline_ns = session.armed_ns +
            (session.refresh_policy == DIRTY_LOG_REFRESH_POLICY_PERIODIC_TIME ?
             session.refresh_interval_ms : session.observation_interval_ms) *
            1000000;
        timer_mod_ns(session.refresh_timer, session.next_deadline_ns);
    }
    if (was_running) {
        resume_all_vcpus();
    }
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
    bool was_running;
    uint64_t pause_start;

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

    session_cancel_refresh();
    session.operation_in_progress = true;
    was_running = runstate_is_running();
    pause_start = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    if (was_running) {
        pause_all_vcpus();
    }
    if (session.interrupted_reason || !session_runstate_supported()) {
        const char *reason = session.interrupted_reason ?
            session.interrupted_reason : "VM stopped during session STOP";
        bool sync = session.interrupted_needs_sync;

        session_fail_on_exit(reason, sync);
        if (was_running) {
            resume_all_vcpus();
        }
        return session_info();
    }
    if (session_vcpu_count() != session.vcpu_count) {
        session_fail("vCPU topology changed during session");
        if (was_running) {
            resume_all_vcpus();
        }
        error_setg(errp, "vCPU topology changed during session");
        return NULL;
    }
    if (global_dirty_tracking != GLOBAL_DIRTY_SESSION) {
        session_fail("another dirty-log consumer joined the session");
        if (was_running) {
            resume_all_vcpus();
        }
        error_setg(errp, "another dirty-log consumer joined the session");
        return NULL;
    }
    if (kvm_dirty_log_error()) {
        session_fail("dirty-log sync failed while ARMED");
        if (was_running) {
            resume_all_vcpus();
        }
        error_setg(errp, "KVM dirty-log sync failed while session was ARMED");
        return NULL;
    }
    if (session.ring_stats) {
        bool unexpected_sync = session.ring_stats->syncs != 0;

        memory_global_dirty_log_sync(false);
        memory_global_after_dirty_log_sync();
        if (unexpected_sync || session.ring_stats->syncs != 1 ||
            session.interrupted_reason || kvm_dirty_log_error() ||
            session.ring_stats->entries != session.ring_stats->reset_entries) {
            session_fail("final ring drain failed");
            if (was_running) {
                resume_all_vcpus();
            }
            error_setg(errp, "unexpected ring sync or final drain failed");
            return NULL;
        }
        session_ring_window(pause_start, true);
        goto close_session;
    }
    if (session.refresh_policy != DIRTY_LOG_REFRESH_POLICY_SINGLE_EPOCH) {
        if (!session_checkpoint(DIRTY_LOG_EPOCH_TRIGGER_STOP,
                                pause_start, false, true)) {
            if (was_running) {
                resume_all_vcpus();
            }
            error_setg(errp, "final full-RAM dirty-log checkpoint failed");
            return NULL;
        }
        goto close_session;
    }
    memory_global_dirty_log_sync(false);
    if (kvm_dirty_log_error()) {
        session_fail("final GET_DIRTY_LOG");
        if (was_running) {
            resume_all_vcpus();
        }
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
        if (was_running) {
            resume_all_vcpus();
        }
        error_setg(errp, "KVM dirty-log clear failed during final drain");
        return NULL;
    }
    bytes = (session.page_count + 7) / 8;
    bits = g_try_malloc0(bytes);
    if (!bits) {
        g_free(snapshot);
        session_fail("result allocation");
        if (was_running) {
            resume_all_vcpus();
        }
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
        if (was_running) {
            resume_all_vcpus();
        }
        error_setg(errp, "dirty-log result allocation failed");
        return NULL;
    }
    for (i = 0; i < bytes; i++) {
        snprintf(session.dirty_bitmap + i * 2, 3, "%02x", bits[i]);
    }
    g_free(bits);
    g_free(snapshot);
close_session:
    assert(session.owns_log);
    memory_global_dirty_log_stop_session();
    session.owns_log = false;
    assert(!(global_dirty_tracking & GLOBAL_DIRTY_SESSION));
    memory_region_unref(session.mr);
    session.mr = NULL;
    session.state = DIRTY_LOG_SESSION_STATE_CLOSED;
    session.stopped_ns = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    if (was_running) {
        resume_all_vcpus();
    }
    if (session.ring_stats) {
        if (!session.abort_requested) {
            qapi_event_send_x_dirty_ring_window(session.id, session.last_ring);
        }
    } else if (session.refresh_policy !=
               DIRTY_LOG_REFRESH_POLICY_SINGLE_EPOCH) {
        session.last_epoch.pause_ns = was_running ?
            qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - pause_start : 0;
        if (!session.abort_requested) {
            qapi_event_send_x_dirty_log_epoch(session.id, &session.last_epoch);
        }
    }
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

    session.abort_requested = true;
    info = qmp_x_dirty_log_stop(id, errp);
    if (!info) {
        session.abort_requested = false;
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
