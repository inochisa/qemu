/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qapi/qapi-commands-machine.h"
#include "qemu/rcu.h"
#include "qemu/rcu_queue.h"
#include "qemu/timer.h"
#include "system/tcg.h"
#include "cpu.h"

typedef struct ShdltObservation {
    struct rcu_head rcu;
    ShdltObserverIdentity id;
    uint64_t counts[SHDLT_OBS_COUNT];
    QLIST_ENTRY(ShdltObservation) next;
} ShdltObservation;

/* QMP writers hold BQL; event readers use RCU, not a hot-path mutex. */
static QLIST_HEAD(, ShdltObservation) observations =
    QLIST_HEAD_INITIALIZER(observations);
static uint64_t unregistered[SHDLT_OBS_COUNT];

void riscv_shdlt_observe(CPURISCVState *env, RISCVSHDLTObserveEvent event)
{
    ShdltObservation *entry;
    uint64_t mask, address;

    if (!(env->hdltctl & HDLTCTL_EN) || QLIST_EMPTY_RCU(&observations)) {
        return;
    }
    mask = riscv_cpu_sxl(env) == MXL_RV32 ? HDLTCTL32_PPN : HDLTCTL64_PPN;
    address = ((env->hdltctl & mask) >> HDLTCTL_PPN_SHIFT) << 12;

    RCU_READ_LOCK_GUARD();
    QLIST_FOREACH_RCU(entry, &observations, next) {
        if (entry->id.buffer_address == address) {
            qatomic_inc(&entry->counts[event]);
            return;
        }
    }
    qatomic_inc(&unregistered[event]);
}

static bool observer_available(Error **errp)
{
    if (!tcg_enabled()) {
        error_setg(errp, "SHDLT observation requires RISC-V TCG");
        return false;
    }
    return true;
}

static bool same_identity(const ShdltObserverIdentity *a,
                          const ShdltObserverIdentity *b)
{
    return !strcmp(a->run_id, b->run_id) && a->vm_id == b->vm_id &&
           a->vcpu_id == b->vcpu_id &&
           a->buffer_generation == b->buffer_generation &&
           a->buffer_address == b->buffer_address;
}

static ShdltObserverIdentity *copy_identity(const ShdltObserverIdentity *id)
{
    ShdltObserverIdentity *copy = g_new(ShdltObserverIdentity, 1);

    *copy = *id;
    copy->run_id = g_strdup(id->run_id);
    return copy;
}

void qmp_x_shdlt_observer_register(ShdltObserverIdentity *context, Error **errp)
{
    ShdltObservation *entry;

    if (!observer_available(errp)) {
        return;
    }
    if (!context->run_id[0] || strlen(context->run_id) > 128 ||
        !context->vm_id || !context->buffer_generation ||
        !context->buffer_address || (context->buffer_address & 4095) ||
        context->buffer_address >> 56) {
        error_setg(errp, "Invalid SHDLT observation identity or buffer");
        return;
    }
    QLIST_FOREACH(entry, &observations, next) {
        if (entry->id.buffer_address == context->buffer_address ||
            (entry->id.vm_id == context->vm_id &&
             entry->id.vcpu_id == context->vcpu_id)) {
            error_setg(errp, "SHDLT buffer or VM/vCPU already registered");
            return;
        }
    }
    entry = g_new0(ShdltObservation, 1);
    entry->id = *context;
    entry->id.run_id = g_strdup(context->run_id);
    QLIST_INSERT_HEAD_RCU(&observations, entry, next);
}

static void observation_free(ShdltObservation *entry)
{
    g_free(entry->id.run_id);
    g_free(entry);
}

void qmp_x_shdlt_observer_unregister(ShdltObserverIdentity *context, Error **errp)
{
    ShdltObservation *entry;

    if (!observer_available(errp)) {
        return;
    }
    QLIST_FOREACH(entry, &observations, next) {
        if (same_identity(&entry->id, context)) {
            QLIST_REMOVE_RCU(entry, next);
            call_rcu(entry, observation_free, rcu);
            return;
        }
    }
    error_setg(errp, "SHDLT observation identity is absent or stale");
}

static ShdltObserverCounters *read_counts(uint64_t *counts)
{
    ShdltObserverCounters *out = g_new0(ShdltObserverCounters, 1);

    out->d_candidate = qatomic_read(&counts[SHDLT_OBS_D_CANDIDATE]);
    out->physical_log_writes = qatomic_read(&counts[SHDLT_OBS_LOG_PHYSICAL]);
    out->cas_mismatch = qatomic_read(&counts[SHDLT_OBS_CAS_MISMATCH]);
    out->d_commit = qatomic_read(&counts[SHDLT_OBS_D_COMMIT]);
    out->committed_log_entries = qatomic_read(&counts[SHDLT_OBS_LOG_COMMIT]);
    out->buffer_full = qatomic_read(&counts[SHDLT_OBS_BUFFER_FULL]);
    out->log_error = qatomic_read(&counts[SHDLT_OBS_LOG_ERROR]);
    out->pte_error = qatomic_read(&counts[SHDLT_OBS_PTE_ERROR]);
    return out;
}

ShdltObserverSnapshot *qmp_x_query_shdlt_observer(Error **errp)
{
    ShdltObserverSnapshot *out;
    ShdltObserverContextList **tail;
    ShdltObservation *entry;

    if (!observer_available(errp)) {
        return NULL;
    }
    out = g_new0(ShdltObserverSnapshot, 1);
    out->read_start_ns = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    out->consistency = g_strdup("APPROXIMATE");
    tail = &out->contexts;
    QLIST_FOREACH(entry, &observations, next) {
        ShdltObserverContext *value = g_new0(ShdltObserverContext, 1);

        value->identity = copy_identity(&entry->id);
        value->counters = read_counts(entry->counts);
        QAPI_LIST_APPEND(tail, value);
    }
    out->unregistered = read_counts(unregistered);
    out->read_end_ns = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    return out;
}
