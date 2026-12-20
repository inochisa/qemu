"""VM/vCPU batch-observer contract for the local M2-B controller."""

from m2b_identity import IDENTITY_FIELDS


COUNTERS = ("d-candidate", "physical-log-writes", "cas-mismatch", "d-commit",
            "committed-log-entries", "buffer-full", "log-error", "pte-error")
COMMANDS = {"x-shdlt-observer-register", "x-query-shdlt-observer",
            "x-shdlt-observer-unregister"}


def identity_key(identity):
    if (set(identity) != set(IDENTITY_FIELDS) or
            not isinstance(identity["run-id"], str) or not identity["run-id"]):
        raise ValueError("invalid observer identity fields")
    for name in IDENTITY_FIELDS[1:]:
        if type(identity[name]) is not int or identity[name] < 0:
            raise ValueError("invalid numeric observer identity")
    if (not identity["vm-id"] or not identity["buffer-generation"] or
            not identity["buffer-address"] or identity["buffer-address"] % 4096):
        raise ValueError("invalid observer buffer identity")
    return tuple(identity[name] for name in IDENTITY_FIELDS)


def validate_counts(counts):
    if (set(counts) != set(COUNTERS) or
            any(type(value) is not int or value < 0 for value in counts.values())):
        raise ValueError("invalid observer counter schema")


def snapshot_contexts(snapshot):
    if (snapshot.get("consistency") != "APPROXIMATE" or
            type(snapshot.get("read-start-ns")) is not int or
            type(snapshot.get("read-end-ns")) is not int or
            not 0 <= snapshot["read-start-ns"] <= snapshot["read-end-ns"] or
            not isinstance(snapshot.get("contexts"), list)):
        raise ValueError("invalid observer snapshot")
    validate_counts(snapshot["unregistered"])
    contexts, buffers, owners = {}, set(), set()
    for item in snapshot["contexts"]:
        key = identity_key(item["identity"])
        owner = (item["identity"]["vm-id"], item["identity"]["vcpu-id"])
        address = item["identity"]["buffer-address"]
        if key in contexts or owner in owners or address in buffers:
            raise ValueError("duplicate observer context")
        validate_counts(item["counters"])
        contexts[key] = item["counters"]
        owners.add(owner)
        buffers.add(address)
    return contexts


def observer_available(qmp):
    names = {item["name"] for item in qmp.command("query-commands")}
    if not COMMANDS <= names:
        raise RuntimeError("new vCPU batch observer unavailable; no legacy fallback")


def observer_snapshot(qmp):
    snapshot = qmp.command("x-query-shdlt-observer")
    snapshot_contexts(snapshot)
    return snapshot


def observer_deltas(before, after, identities):
    old, new = snapshot_contexts(before), snapshot_contexts(after)
    if after["read-start-ns"] < before["read-end-ns"]:
        raise ValueError("observer sample order reversed")
    result, seen = [], set()
    for identity in identities:
        key = identity_key(identity)
        if key in seen or key not in old or key not in new:
            raise ValueError("missing, duplicate or changed vCPU identity")
        seen.add(key)
        counts = {name: new[key][name] - old[key][name] for name in COUNTERS}
        if any(value < 0 for value in counts.values()):
            raise ValueError("observer counter retreated")
        result.append({"identity": identity, "counters": counts})
    return result


def check_observer(deltas, backend):
    if backend != "shdlt":
        if deltas:
            raise ValueError("non-SHDLT run has registered logger contexts")
        return {"scope": "VM_VCPU", "status": "NOT_APPLICABLE",
                "physical": None, "committed": None}
    if not deltas or len({item["identity"]["vm-id"] for item in deltas}) != 1:
        raise ValueError("one L2 requires its own vCPU observer contexts")
    physical = sum(item["counters"]["physical-log-writes"] for item in deltas)
    committed = sum(item["counters"]["committed-log-entries"] for item in deltas)
    if not physical or not committed:
        raise RuntimeError("SHDLT L2 has no physical or committed logs")
    return {"scope": "VM_VCPU", "status": "PASS", "physical": physical,
            "committed": committed, "vcpus": deltas}
