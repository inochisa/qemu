/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "libqtest.h"
#include "qobject/qdict.h"
#include "qobject/qlist.h"

static void context_command(QTestState *qts, const char *command,
                            unsigned vm, unsigned vcpu, unsigned generation,
                            uint64_t address, bool success)
{
    QDict *reply = qtest_qmp(qts,
        "{'execute': %s, 'arguments': {'context': {"
        "'run-id': 'test', 'vm-id': %u, 'vcpu-id': %u, "
        "'buffer-generation': %u, 'buffer-address': %" PRIu64 "}}}",
        command, vm, vcpu, generation, address);

    g_assert_true(qdict_haskey(reply, success ? "return" : "error"));
    qobject_unref(reply);
}

static void test_registration(void)
{
    QTestState *qts = qtest_init("-machine virt -accel tcg -cpu rv64 "
                               "-smp 2 -bios none -S");
    const char *add = "x-shdlt-observer-register";
    const char *del = "x-shdlt-observer-unregister";
    QDict *reply, *snapshot;
    QList *contexts;
    const QListEntry *entry;

    context_command(qts, add, 1, 0, 1, 0x80000000, true);
    context_command(qts, add, 1, 1, 1, 0x80001000, true);
    context_command(qts, add, 2, 0, 1, 0x80002000, true);
    context_command(qts, add, 3, 0, 1, 0x80000000, false);
    context_command(qts, add, 1, 0, 2, 0x80003000, false);
    context_command(qts, add, 3, 0, 1, 0x80003001, false);
    context_command(qts, del, 1, 0, 2, 0x80000000, false);

    snapshot = qtest_qmp_assert_success_ref(qts,
        "{'execute': 'x-query-shdlt-observer'}");
    contexts = qdict_get_qlist(snapshot, "contexts");
    g_assert_cmpuint(qlist_size(contexts), ==, 3);
    g_assert_cmpstr(qdict_get_str(snapshot, "consistency"), ==, "APPROXIMATE");
    g_assert_cmpint(qdict_get_int(snapshot, "read-end-ns"), >=,
                    qdict_get_int(snapshot, "read-start-ns"));
    QLIST_FOREACH_ENTRY(contexts, entry) {
        QDict *context = qobject_to(QDict, qlist_entry_obj(entry));
        QDict *counts = qdict_get_qdict(context, "counters");

        g_assert_cmpint(qdict_get_int(counts, "physical-log-writes"), ==, 0);
        g_assert_cmpint(qdict_get_int(counts, "committed-log-entries"), ==, 0);
    }
    qobject_unref(snapshot);

    context_command(qts, del, 1, 0, 1, 0x80000000, true);
    context_command(qts, add, 1, 0, 2, 0x80000000, true);
    context_command(qts, del, 1, 0, 1, 0x80000000, false);
    context_command(qts, del, 1, 0, 2, 0x80000000, true);
    context_command(qts, del, 1, 1, 1, 0x80001000, true);
    context_command(qts, del, 2, 0, 1, 0x80002000, true);
    snapshot = qtest_qmp_assert_success_ref(qts,
        "{'execute': 'x-query-shdlt-observer'}");
    g_assert_cmpuint(qlist_size(qdict_get_qlist(snapshot, "contexts")), ==, 0);
    qobject_unref(snapshot);

    reply = qtest_qmp(qts, "{'execute': 'query-cpus-fast'}");
    g_assert_true(qdict_haskey(reply, "return"));
    contexts = qdict_get_qlist(reply, "return");
    QLIST_FOREACH_ENTRY(contexts, entry) {
        QDict *cpu = qobject_to(QDict, qlist_entry_obj(entry));
        QDict *properties = qtest_qmp(qts,
            "{'execute': 'qom-list', 'arguments': {'path': %s}}",
            qdict_get_str(cpu, "qom-path"));
        const QListEntry *property;

        g_assert_true(qdict_haskey(properties, "return"));
        QLIST_FOREACH_ENTRY(qdict_get_qlist(properties, "return"), property) {
            const char *name = qdict_get_str(
                qobject_to(QDict, qlist_entry_obj(property)), "name");

            g_assert_false(g_str_has_prefix(name, "x-shdlt-"));
        }
        qobject_unref(properties);
    }
    qobject_unref(reply);
    qtest_quit(qts);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    qtest_add_func("/riscv/shdlt-observer/registration", test_registration);
    return g_test_run();
}
