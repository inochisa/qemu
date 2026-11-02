#!/usr/bin/env python3
"""Export the frozen Q6-B page sequences for local QEMU/KVM experiments."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess


PAGES = 128
PAGE_BYTES = 4096
VALUE_PREFIX = 0xd170000000000000
RUNS = {"warmup": 0x80, **{f"measured_{i}": i for i in range(5)}}
RANDOM = {"UNIFORM_RANDOM": 2, "ROUND_ROBIN_BURST": 3, "RANDOM_BURST": 4}
FROZEN = Path("ext/NaxSoftware/benchmarks/dirtygen/build/wp-dirty/") / (
    "h1-random-burst-v1-20261010/phase1-sequences")
Q6_A = Path("build/m2-q6-20261101/q6-a-continuation-v1/results.json")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encoded(pages):
    require(all(type(page) is int and 0 <= page < PAGES for page in pages),
            "page ID outside [0, 128)")
    return struct.pack(f"<{len(pages)}H", *pages)


def decoded(raw, operations):
    require(operations > 0, "empty page array")
    require(len(raw) == 2 * operations, "page array byte count differs")
    pages = struct.unpack(f"<{operations}H", raw)
    require(all(page < PAGES for page in pages), "page array contains out-of-range page")
    return pages


def actual_runs(pages):
    lengths = []
    for page in pages:
        if lengths and page == previous:
            lengths[-1] += 1
        else:
            lengths.append(1)
        previous = page
    return lengths


def oracle(raw, operations, pattern, pattern_id):
    pages = decoded(raw, operations)
    last = [None] * PAGES
    for index, page in enumerate(pages):
        last[page] = index
    bitmap = [sum(1 << bit for bit in range(64) if last[word * 64 + bit] is not None)
              for word in range(2)]
    values = {}
    for name, run in RUNS.items():
        prefix = VALUE_PREFIX | (pattern_id << 24) | (run << 16)
        values[name] = [None if index is None else
                        (index + 1 if pattern in RANDOM else prefix | index)
                        for index in last]
    runs = actual_runs(pages)
    return {"schema": "m2-q6-b-oracle-v1", "operations": operations,
            "distinct_dirty_pages": sum(index is not None for index in last),
            "expected_bitmap": bitmap, "last_write_index_by_page": last,
            "expected_final_value_by_run": values,
            "actual_page_switches": len(runs) - 1,
            "actual_run_lengths": runs,
            "burst_x_actual_mean": sum(runs) / len(runs)}


def check_burst(pattern, burst, pages, result):
    require(burst["actual_run_lengths"] == result["actual_run_lengths"] and
            burst["actual_page_switches"] == result["actual_page_switches"] and
            burst["burst_x_actual_mean"] == result["burst_x_actual_mean"],
            "frozen expanded-run statistics differ")
    if pattern == "UNIFORM_RANDOM":
        require(all(burst[field] == "NOT_APPLICABLE" for field in
                    ("requested_lengths", "executed_lengths", "segment_pages",
                     "last_segment_truncated")) and
                burst["requested_burst_mean"] is None and
                burst["executed_burst_mean"] is None,
                "uniform random is not a burst sequence")
        return
    requested = burst["requested_lengths"]
    executed = burst["executed_lengths"]
    segment_pages = burst["segment_pages"]
    require(isinstance(requested, list) and requested and
            len(requested) == len(executed) == len(segment_pages),
            "invalid burst list sizes")
    require(all(type(x) is int and 1 <= x <= 8 for x in requested) and
            all(type(x) is int and 1 <= x <= 8 for x in executed) and
            all(type(x) is int and 0 <= x < PAGES for x in segment_pages) and
            all(requested[i] == executed[i] for i in range(len(requested) - 1)) and
            1 <= executed[-1] <= requested[-1] and sum(executed) == len(pages),
            "invalid burst length or truncation")
    require(tuple(page for page, length in zip(segment_pages, executed)
                  for _ in range(length)) == pages,
            "burst segments do not reconstruct page array")
    if pattern == "ROUND_ROBIN_BURST":
        require(all(page == index % PAGES for index, page in enumerate(segment_pages)),
                "round-robin page order differs")
    else:
        require(all(a != b for a, b in zip(segment_pages, segment_pages[1:])),
                "random burst has adjacent equal segment pages")
    require(burst["requested_burst_mean"] == sum(requested) / len(requested) and
            burst["executed_burst_mean"] == sum(executed) / len(executed) and
            burst["last_segment_truncated"] is (requested[-1] > executed[-1]),
            "burst summary differs")


def frozen_file(workspace, source_case, name, case_name):
    record = source_case["files"][name]
    expected = FROZEN / case_name / name
    require(record["path"] == str(expected), f"{case_name}/{name}: source path differs")
    raw = (workspace / expected).read_bytes()
    require(digest(raw) == record["sha256"], f"{case_name}/{name}: SHA differs")
    return raw


def indexed_gitlinks(workspace):
    paths = ("ext/NaxSoftware", "ext/riscv-isa-sim", "ext/rvls")
    output = subprocess.run(["git", "-C", str(workspace), "ls-files", "--stage",
                             "--", *paths], check=True, capture_output=True,
                            text=True).stdout
    entries = {}
    for line in output.splitlines():
        mode, sha, stage_and_path = line.split(" ", 2)
        stage, path = stage_and_path.split("\t", 1)
        require(mode == "160000" and stage == "0" and path in paths,
                "unexpected gitlink index entry")
        entries[path] = sha
    require(set(entries) == set(paths), "missing indexed gitlink")
    return entries


def prepare(workspace):
    q6_a_bytes = (workspace / Q6_A).read_bytes()
    q6_a = json.loads(q6_a_bytes)
    require(q6_a["status"] == "PASS" and
            q6_a["stop_point"] == "M2_Q6_A_EXECUTION_OBSERVATION_FROZEN",
            "Q6-A precondition is not PASS")
    phase_path = workspace / FROZEN / "phase1-results.json"
    phase_bytes = phase_path.read_bytes()
    phase = json.loads(phase_bytes)
    names = {f"{pattern.lower()}-ws{seed}" for pattern in RANDOM for seed in (2, 17, 101)}
    require(phase["status"] == "PASS" and phase["generator_version"] ==
            "h1-page-sequence-v1" and
            {case["name"] for case in phase["cases"]} == names and
            len(phase["cases"]) == len(names), "frozen phase1 case set differs")
    require(indexed_gitlinks(workspace) == phase["gitlinks_index"],
            "top-level indexed gitlinks differ from frozen inputs")
    for filename, expected in phase["source_files"].items():
        require(digest((workspace / filename).read_bytes()) == expected,
                f"frozen source changed: {filename}")

    cases = []
    for pattern, pattern_id, sizes in (("UNIQUE", 0, (1, 8, 32, 128)),
                                       ("REPEAT", 1, (1, 8, 128, 4096))):
        for operations in sizes:
            name = f"{pattern.lower()}-{operations}"
            pages = tuple(range(operations)) if pattern == "UNIQUE" else (0,) * operations
            cases.append((name, pattern, pattern_id, None, encoded(pages), None, None, None))

    frozen_cases = {case["name"]: case for case in phase["cases"]}
    for pattern, pattern_id in RANDOM.items():
        for seed in (2, 17, 101):
            name = f"{pattern.lower()}-ws{seed}"
            original = frozen_cases[name]
            raw = frozen_file(workspace, original, "page_ids.bin", name)
            source_input = frozen_file(workspace, original, "input.json", name)
            burst_raw = frozen_file(workspace, original, "burst.json", name)
            source_oracle_raw = frozen_file(workspace, original, "oracle.json", name)
            metadata = json.loads(source_input)
            require(all(metadata[field] == expected for field, expected in {
                "pattern": pattern, "pattern_id": pattern_id, "workload_seed": seed,
                "tracked_pages": PAGES, "page_size_bytes": PAGE_BYTES,
                "operations": 512, "fixed_offset_bytes": 0, "store_width_bits": 64,
                "generator_version": "h1-page-sequence-v1", "simulation_seed": 2,
                "generator_sha256": phase["source_files"][str(
                    Path("ext/NaxSoftware/benchmarks/dirtygen/tools") /
                    "generate_dirtygen_h1_random_sequences.py")],
                "sequence_sha256": digest(raw), "sequence_bytes": len(raw),
            }.items()), f"{name}: frozen metadata differs")
            require(metadata["prng"] == "SplitMix64" and
                    metadata["bounded_sampling"] ==
                    "reject r >= floor(2^64 / bound) * bound" and
                    metadata["burst_x_uniform_integer"] == [1, 8] and
                    metadata["sample_sequence_reuse"] ==
                    "same 512 entries for warmup and five measured repetitions",
                    f"{name}: frozen generator contract differs")
            pages = decoded(raw, 512)
            result = oracle(raw, 512, pattern, pattern_id)
            burst = json.loads(burst_raw)
            require(burst["schema"] == "shdlt-dirtygen-h1-page-sequence-bursts-v1",
                    f"{name}: burst schema differs")
            check_burst(pattern, burst, pages, result)
            prior = json.loads(source_oracle_raw)
            require(prior["expected_bitmap0"] == result["expected_bitmap"][0] and
                    prior["expected_bitmap1"] == result["expected_bitmap"][1] and
                    prior["last_i"] == result["last_write_index_by_page"] and
                    prior["distinct_dirty_pages"] == result["distinct_dirty_pages"] and
                    prior["actual_page_switches"] == result["actual_page_switches"] and
                    prior["expected_values"] == result["expected_final_value_by_run"]["warmup"] and
                    original["distinct_dirty_pages"] == result["distinct_dirty_pages"] and
                    original["sequence_sha256"] == digest(raw),
                    f"{name}: independent oracle differs from freeze")
            cases.append((name, pattern, pattern_id, seed, raw, burst_raw,
                          {key: original["files"][key]["sha256"] for key in
                           ("page_ids.bin", "input.json", "burst.json", "oracle.json")},
                          metadata["generator_version"]))
    require(len(cases) == 17 and len({case[0] for case in cases}) == 17,
            "expected 17 distinct cases")
    return phase_path, digest(phase_bytes), digest(q6_a_bytes), phase["gitlinks_index"], cases


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def export(workspace, output):
    phase_path, phase_sha, q6_a_sha, gitlinks, prepared = prepare(workspace)
    require(not output.exists() and output.parent.is_dir(),
            "output exists or parent directory is missing")
    output.mkdir()
    entries = []
    output_files = {}
    for name, pattern, pattern_id, seed, raw, burst_raw, sources, generator in prepared:
        directory = output / name
        directory.mkdir()
        result = oracle(raw, len(raw) // 2, pattern, pattern_id)
        input_data = {
            "schema": "m2-q6-b-input-v1", "name": name, "pattern": pattern,
            "pattern_id": pattern_id, "tracked_pages": PAGES,
            "page_bytes": PAGE_BYTES, "fixed_offset_bytes": 0,
            "access_bits": 64, "operations": result["operations"],
            "distinct_dirty_pages": result["distinct_dirty_pages"],
            "workload_seed": seed, "qemu_global_seed": "NOT_CONFIGURED",
            "historical_rtl_simulation_seed": 2 if seed is not None else None,
            "generator_version": generator if seed is not None else "fixed-sequence-v1",
            "sequence_encoding": "little-endian uint16 page IDs",
            "sequence_sha256": digest(raw),
            "run_ids": RUNS,
            "store_value": "operation_index+1" if seed is not None else
                           "0xd170000000000000 | (pattern_id << 24) | (run_id << 16) | operation_index",
            "value_prefix_by_run": {run: 0 if seed is not None else
                                    VALUE_PREFIX | (pattern_id << 24) | (run_id << 16)
                                    for run, run_id in RUNS.items()},
            "value_bias": 1 if seed is not None else 0,
            "burst_lengths": "NOT_APPLICABLE" if seed is None else "burst.json",
            "frozen_source_sha256": sources,
            "sample_sequence_reuse": "same page array for warmup and five measured runs",
        }
        (directory / "page_ids.bin").write_bytes(raw)
        write_json(directory / "input.json", input_data)
        write_json(directory / "oracle.json", result)
        if burst_raw is not None:
            (directory / "burst.json").write_bytes(burst_raw)
        files = {path.name: digest(path.read_bytes()) for path in directory.iterdir()}
        output_files.update({str(path.relative_to(output)): files[path.name]
                             for path in directory.iterdir()})
        entries.append({"name": name, "pattern": pattern, "workload_seed": seed,
                        "operations": result["operations"],
                        "distinct_dirty_pages": result["distinct_dirty_pages"],
                        "dirty_ratio": result["distinct_dirty_pages"] / PAGES,
                        "first_dirty_fraction": result["distinct_dirty_pages"] /
                                                result["operations"],
                        "sequence_sha256": digest(raw), "files": files})
    manifest = {"schema": "m2-q6-b-manifest-v1", "status": "PASS",
                "phase1_results_path": str(phase_path), "phase1_results_sha256": phase_sha,
                "q6_a_results_path": str(Q6_A), "q6_a_results_sha256": q6_a_sha,
                "gitlinks_index": gitlinks,
                "cases": entries, "case_count": len(entries),
                "execution_contract": "one shared page_ids[i] -> aligned 64-bit store at base + page*4096; run value parameters set outside ROI",
                "tracked_pages": PAGES, "page_bytes": PAGE_BYTES,
                "no_tracking_role": "GUEST_WORKLOAD_ONLY / REFERENCE_ONLY"}
    write_json(output / "manifest.json", manifest)
    output_files["manifest.json"] = digest((output / "manifest.json").read_bytes())
    mapping = {"schema": "m2-q6-b-semantic-map-v1",
               "input": "little-endian uint16 page_ids[i]; array fixed before timing",
               "execution": "for i in [0,N): aligned volatile 64-bit store at target[page_ids[i]*4096]",
               "run_reuse": "identical page_ids for warmup and repetitions 0..4",
               "UNIQUE": "page_ids[i]=i; N in {1,8,32,128}",
               "REPEAT": "page_ids[i]=0; N in {1,8,128,4096}",
               "UNIFORM_RANDOM": "independent uniform page choice with replacement",
               "ROUND_ROBIN_BURST": "fresh X in [1,8] per segment; page b%128",
               "RANDOM_BURST": "fresh X in [1,8] per segment; next page excludes current",
               "last_burst": "truncate to remaining operations",
               "value": {"fixed": "0xd170000000000000 | (pattern<<24) | (run<<16) | i",
                         "random": "i+1"},
               "oracle_boundary": "expected values/bitmap derived from page_ids and never supplied to tracking",
               "comparison_boundary": "UNIQUE/REPEAT align access semantics, not legacy RTL guest instructions or clock"}
    write_json(output / "semantic-map.json", mapping)
    output_files["semantic-map.json"] = digest((output / "semantic-map.json").read_bytes())
    result = {"schema": "m2-q6-b-results-v1", "status": "PASS",
              "stop_point": "M2_Q6_B_INPUTS_READY", "case_count": 17,
              "family_counts": {"UNIQUE": 4, "REPEAT": 4, "RANDOM_BURST_FAMILY": 9},
              "source_sha256": digest(Path(__file__).read_bytes()),
              "phase1_results_sha256": phase_sha,
              "q6_a_results_sha256": q6_a_sha,
              "artifact_sha256": output_files,
              "limits": ["No guest executor or VM run in Q6-B",
                         "Existing historical arrays and results were read, not regenerated"]}
    write_json(output / "results.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", required=True, type=Path)
    parser.add_argument("--output-root", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps({k: v for k, v in export(args.workspace, args.output_root).items()
                      if k != "artifact_sha256"}, indent=2))


if __name__ == "__main__":
    main()
