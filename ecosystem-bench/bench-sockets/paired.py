#!/usr/bin/env python3
"""Plan and run paired server measurements on one host per case."""

import argparse
import contextlib
import fnmatch
import gzip
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import statistics
import subprocess
import tempfile

import cases
import full
import native
import profile as socket_profile
import run


BASE = "abfe0f1c1789193b18430cb884c6c454615c8f1e"
SCREEN = {f"8a-h2-{transport}-c{connections}-m100"
          for transport in ("plain", "tls") for connections in (1, 32)}
SERIAL_PROFILE = {f"8a-h2-{transport}-c1-m1" for transport in ("plain", "tls")}
SERIAL_H1_PROFILE = {f"8a-h1-{transport}-c1-m1" for transport in ("plain", "tls")}
VARIANTS = ("base", "16", "32", "64")
MAX_CALLGRIND_BYTES = 128 * 1024 * 1024


def extra_cases():
    delay = cases.case("8a", "h2", False, connections=1, streams=20, path="/delay")
    delay.update(id="handler-h2-plain-delay", handler="delay-1ms")
    upload = cases.case("8a", "h2", False, method="POST", connections=1, streams=20,
                        path="/post200", request_bytes=200)
    upload.update(id="handler-h2-plain-post200", handler="post-200")
    return [delay, upload]


def batch_for(entry):
    if entry["row"] == "8c":
        return "mixed"
    if "handler" in entry:
        return "handlers"
    if entry["row"] == "8b":
        return "idle"
    if entry["row"] == "8d" and entry["protocol"] == "h2":
        return "h2-bodies"
    return f'{entry["protocol"]}-{"tls" if entry["tls"] else "plain"}'


def selected_cases(mode, selection, comparison="legacy"):
    available = [entry for entry in cases.cases() if entry["row"] in ("8a", "8b", "8c", "8d")]
    if mode == "screen":
        if comparison != "legacy":
            raise ValueError("screen mode requires the legacy build")
        available = [entry for entry in available if entry["id"] in SCREEN]
    elif mode == "profile":
        serial = SERIAL_H1_PROFILE if comparison == "B" else SERIAL_PROFILE
        available = [entry for entry in available if entry["id"] in serial]
    elif mode == "full":
        available += extra_cases()
    else:
        raise ValueError("mode must be screen, profile or full")
    filters = [part.strip() for part in selection.split(",") if part.strip()]
    if not filters or filters == ["all"]:
        return available
    result = [entry for entry in available if any(
        token in (entry["id"], entry["row"], cases.group(entry), batch_for(entry))
        or fnmatch.fnmatchcase(entry["id"], token)
        for token in filters)]
    if not result:
        raise ValueError("no paired cases match the selection")
    return result


def plan(mode, selection, comparison="legacy"):
    slots = [("ubuntu-24.04", "x86_64", n) for n in range(1, 5)] + [
        ("ubuntu-24.04-arm", "aarch64", n) for n in range(1, 3)]
    selected = selected_cases(mode, selection, comparison)
    if mode == "full" and comparison in ("A", "B", "C"):
        batches = {}
        for entry in selected:
            batches.setdefault(batch_for(entry), []).append(entry["id"])
        return {"include": [{"os": os_name, "arch": arch, "slot": slot, "group": group,
                             "case": ",".join(ids)}
                            for group, ids in batches.items() for os_name, arch, slot in slots]}
    return {"include": [{"os": os_name, "arch": arch, "slot": slot, "case": entry["id"]}
                        for entry in selected for os_name, arch, slot in slots]}


def read_json(path):
    return json.loads(path.read_text())


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def elf_arch(path):
    with path.open("rb") as stream:
        header = stream.read(20)
    if len(header) != 20 or header[:4] != b"\x7fELF" or header[4] != 2 or header[5] not in (1, 2):
        raise ValueError(f"invalid 64-bit ELF: {path}")
    machine = int.from_bytes(header[18:20], "little" if header[5] == 1 else "big")
    return {62: "x86_64", 183: "aarch64"}.get(machine, "unknown")


def recorded_hashes(path):
    result = {}
    for line in path.read_text().splitlines():
        parts = line.split(maxsplit=1)
        if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            raise ValueError(f"invalid hash record in {path}")
        name = PurePosixPath(parts[1].lstrip("*")).parts
        key = "/".join(name[-2:])
        if key in result:
            raise ValueError(f"duplicate hash for {key}")
        result[key] = parts[0]
    return result


def adapter_digest():
    spec = importlib.util.spec_from_file_location("paired_build", Path(__file__).with_name("paired-build.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.adapter_digest(Path(__file__).resolve().parents[2])


def verify_build(build, load, candidate_sha, arch, mode, limit, comparison="legacy", base_sha=BASE):
    if any(not re.fullmatch(r"[0-9a-f]{40}", sha) for sha in (base_sha, candidate_sha)):
        raise ValueError("base and candidate must be full lowercase SHAs")
    provenance = build / "provenance"
    source = read_json(provenance / "source.json")
    if source.get("base_sha") != base_sha or source.get("candidate_sha") != candidate_sha:
        raise ValueError("build commits do not match the requested pair")
    if source.get("adapter_sha256") != adapter_digest():
        raise ValueError("benchmark adapter differs from the built adapter")
    if comparison == "legacy":
        if base_sha != BASE or source.get("comparison", "legacy") != "legacy":
            raise ValueError("legacy comparison does not match its build")
        variants = VARIANTS
        if mode in ("full", "profile") and (source.get("candidate_limit") != int(limit)
                or source["variants"][limit]["serve_sha256"] != source.get("candidate_serve_sha256")):
            raise ValueError("selected variant is not the exact candidate source")
    else:
        if comparison not in ("A", "B", "C") or source.get("comparison") != comparison:
            raise ValueError("comparison does not match its build")
        if comparison in ("A", "C") and limit != "32":
            raise ValueError(f"comparison {comparison} requires limit 32")
        label = "32" if comparison in ("A", "C") else "h1"
        variants = ("base", label)
        module = importlib.util.spec_from_file_location("paired_build", Path(__file__).with_name("paired-build.py"))
        build_module = importlib.util.module_from_spec(module)
        module.loader.exec_module(build_module)
        changed = source.get("changed_files")
        if (not isinstance(changed, dict) or not build_module.changed_allowed(comparison, list(changed))
                or set(source.get("variants", {})) != set(variants)
                or not re.fullmatch(r"[0-9a-f]{64}", source.get("harness_sha256", ""))):
            raise ValueError("invalid pinned source manifest")
        for variant, side in (("base", "base_sha256"), (label, "candidate_sha256")):
            actual = source["variants"][variant]
            expected = {}
            for name, hashes in changed.items():
                if not isinstance(hashes, dict) or set(hashes) != {"base_sha256", "candidate_sha256"}:
                    raise ValueError("invalid changed-file hashes")
                if hashes["base_sha256"] == hashes["candidate_sha256"]:
                    raise ValueError("changed-file digests do not differ")
                for value in hashes.values():
                    if value is not None and (not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)):
                        raise ValueError("invalid changed-file digest")
                expected[name] = hashes[side]
            if (actual.get("changed_files") != expected or actual.get("adapter_sha256") != source["adapter_sha256"]
                    or actual.get("harness_sha256") != source["harness_sha256"]):
                raise ValueError("prepared source hashes differ")
    if (provenance / "rustc.txt").read_text().strip() != run.command_output(["rustc", "-vV"]):
        raise ValueError("measurement Rust toolchain differs from the build")
    for suffix in ("graph", "count-graph"):
        reference = (provenance / f"{suffix}-base.txt").read_bytes()
        if any((provenance / f"{suffix}-{name}.txt").read_bytes() != reference for name in variants):
            raise ValueError(f"variant {suffix} differs")
    inputs = recorded_hashes(provenance / "inputs.sha256")
    for name in ("Cargo.lock", "graph-base.txt", "count-graph-base.txt"):
        if inputs.get(f"provenance/{name}") != sha256(provenance / name):
            raise ValueError(f"build input hash differs: {name}")
    hashes = recorded_hashes(provenance / "binaries.sha256")
    timing = read_json(provenance / "timing-sha256.json")
    if set(timing) != set(variants) or len(set(timing.values())) != len(variants):
        raise ValueError("timing binary hashes are not distinct")
    binaries = {}
    for variant in variants:
        for suffix in ("", "-count"):
            name = "server-fulmar" + suffix
            path = (build / "bin" / variant / name).resolve()
            if hashes.get(f"{variant}/{name}") != sha256(path) or elf_arch(path) != arch:
                raise ValueError(f"binary hash or architecture differs: {variant}/{name}")
            if not suffix and timing[variant] != hashes[f"{variant}/{name}"]:
                raise ValueError(f"timing hash differs for {variant}")
        binaries[variant] = (build / "bin" / variant / "server-fulmar").resolve()
    h2load = (load / "bin" / "h2load").resolve()
    load_hashes = recorded_hashes(load / "provenance" / "binaries.sha256")
    if load_hashes.get("bin/h2load") != sha256(h2load) or elf_arch(h2load) != arch:
        raise ValueError("h2load hash or architecture differs")
    return source, binaries, h2load


def describe(values):
    if not values:
        return None
    return {"median": statistics.median(values), "min": min(values), "max": max(values)}


def sample_valid(sample, case, mode):
    try:
        valid, reason = full.valid_sample(sample)
        if not valid:
            return valid, reason
        completed, elapsed = sample["completed"], sample["elapsed_ns"]
        if (not isinstance(completed, int) or isinstance(completed, bool) or completed <= 0
                or not isinstance(elapsed, int) or isinstance(elapsed, bool) or elapsed <= 0
                or sample.get("response_bytes") != case["response_bytes"]
                or sample.get("application_protocol") != full.expected_protocol(case)):
            return False, "inconsistent completion, body or protocol"
        cpu = (sample["user_ns"] + sample["sys_ns"]) / completed
        if not math.isfinite(cpu) or cpu <= 0 or not math.isclose(sample["cpu_ns_per_exchange"], cpu, rel_tol=1e-12):
            return False, "inconsistent CPU per exchange"
        rps = completed * 1e9 / elapsed
        if not math.isfinite(sample["rps"]) or not math.isclose(sample["rps"], rps, rel_tol=1e-12):
            return False, "inconsistent throughput"
        if mode == "fixed" and (not all(isinstance(sample.get(name), (int, float))
                                        and not isinstance(sample[name], bool)
                                        and math.isfinite(sample[name]) and sample[name] >= 0
                                        for name in ("p50_us", "p99_us")) or sample["p50_us"] > sample["p99_us"]):
            return False, "invalid fixed-rate latency"
        return True, None
    except (KeyError, TypeError, ValueError, ZeroDivisionError):
        return False, "invalid measurement fields"


def summarize(record):
    variants = record["variants"]
    rounds = record["expected_rounds"]
    selected = {}
    problems = []
    for mode in ("saturated", "fixed"):
        for variant in variants:
            samples = [item for item in record["rounds"]
                       if item["mode"] == mode and item["variant"] == variant]
            ids = [item["round"] for item in samples]
            if sorted(ids) != list(range(1, rounds + 1)) or any(not item["valid"] for item in samples):
                problems.append(f"{variant} {mode} has missing or invalid rounds")
            selected[mode, variant] = {item["round"]: item for item in samples if item["valid"]}
    if problems:
        return {"complete": False, "problems": problems, "variants": {}, "comparisons": {}}
    summary = {}
    for variant in variants:
        saturated = list(selected["saturated", variant].values())
        fixed = list(selected["fixed", variant].values())
        summary[variant] = {
            "cpu_ns_per_exchange": describe([item["cpu_ns_per_exchange"] for item in saturated]),
            "user_ns_per_exchange": describe([item["user_ns"] / item["completed"] for item in saturated]),
            "sys_ns_per_exchange": describe([item["sys_ns"] / item["completed"] for item in saturated]),
            "exchanges_per_second": describe([item["rps"] for item in saturated]),
            "fixed_p50_us": describe([item["p50_us"] for item in fixed]),
            "fixed_p99_us": describe([item["p99_us"] for item in fixed]),
        }
    comparisons = {}
    for variant in variants:
        if variant == "base":
            continue
        ratios = [selected["saturated", variant][number]["cpu_ns_per_exchange"] /
                  selected["saturated", "base"][number]["cpu_ns_per_exchange"]
                  for number in range(1, rounds + 1)]
        median_ratio = statistics.median(ratios)
        comparisons[variant] = {"paired_cpu_ratio": describe(ratios),
                                "ratio_of_cpu_medians": summary[variant]["cpu_ns_per_exchange"]["median"] /
                                                        summary["base"]["cpu_ns_per_exchange"]["median"],
                                "within_two_percent": median_ratio <= 1.02,
                                "five_percent_cpu_reduction": median_ratio <= 0.95,
                                "within_three_percent": median_ratio <= 1.03}
        if record["case"]["row"] == "8a" and record["case"]["protocol"] == "h2" and record["case"]["streams"] == 100:
            comparisons[variant]["forty_percent_cpu_reduction"] = median_ratio <= 0.60
    return {"complete": True, "problems": [], "variants": summary, "comparisons": comparisons}


def workload(case, calibration):
    fastest = max(value["rps"] for value in calibration)
    slowest = min(value["rps"] for value in calibration)
    if not math.isfinite(fastest) or not math.isfinite(slowest) or slowest <= 0:
        raise ValueError("calibration did not produce a positive rate")
    if case["row"] == "8c":
        return 0, 0, max(1, int(slowest / 3))
    calibration_count = 40 if case["row"] == "8d" else max(2000, 2 * case["connections"] * case["streams"])
    saturated = full.saturated_count(case, calibration_count, fastest, slowest)
    rate = max(1, int(slowest / (3 * case["connections"])))
    fixed = max(200, min(100_000, rate * case["connections"]))
    if case.get("handler") == "delay-1ms":
        saturated = 20_000
        fixed = 20_000
    if fixed / (rate * case["connections"]) > 60:
        raise ValueError("fixed-rate workload would exceed the per-round time budget")
    return saturated, fixed, rate


def futex_per_exchange(diagnostic):
    calls = diagnostic.get("syscalls")
    completed = diagnostic.get("completed")
    if (diagnostic.get("status") != "ok" or not isinstance(calls, dict) or not calls
            or not isinstance(completed, int) or isinstance(completed, bool) or completed <= 0):
        return None
    total = 0
    for name, value in calls.items():
        if name == "futex" or name.startswith("futex_"):
            if (not isinstance(value, dict) or not isinstance(value.get("calls"), int)
                    or isinstance(value["calls"], bool) or value["calls"] < 0):
                return None
            total += value["calls"]
    return total / completed


def inbox_costs(diagnostic):
    if diagnostic.get("status") != "ok":
        return {"status": "unavailable", "reason": diagnostic.get("reason", "Callgrind unavailable")}
    directory = Path(diagnostic.get("artifact_dir", ""))
    costs = {}
    total = 0
    try:
        for source in diagnostic.get("callgrind_sources", []):
            name = source.get("path", "")
            if not isinstance(name, str) or Path(name).name != name or not re.fullmatch(r"callgrind\.\d+\.1(?:\.gz)?", name):
                raise ValueError("invalid Callgrind artifact name")
            path = directory / name
            with (gzip.open(path, "rb") if path.suffix == ".gz" else path.open("rb")) as stream:
                data = stream.read(MAX_CALLGRIND_BYTES + 1)
            if len(data) > MAX_CALLGRIND_BYTES or hashlib.sha256(data).hexdigest() != source.get("sha256"):
                raise ValueError("Callgrind artifact size or hash differs")
            part_total, part_costs, _ = socket_profile.parse_callgrind(data.decode("utf-8", errors="replace"))
            total += part_total
            for name, count in part_costs.items():
                if "inbox" in name.lower():
                    costs[name] = costs.get(name, 0) + count
        if total <= 0:
            raise ValueError("no validated Callgrind sources")
        names = socket_profile.demangle(costs)
        return {"status": "ok", "total_ir": total,
                "reason": None if costs else "no visible inbox symbols in the validated profile",
                "functions": [{"name": names[name], "raw_name": name, "self_ir": count,
                               "fraction": count / total}
                              for name, count in sorted(costs.items(), key=lambda item: (-item[1], item[0]))]}
    except (OSError, ValueError, socket_profile.Invalid) as error:
        return {"status": "unavailable", "reason": str(error)}


def symbol_groups(name):
    lower = name.lower()
    groups = []
    if "inbox" in lower:
        groups.append("inbox")
    if "tokio" in lower and any(word in lower for word in ("notify", "notification", "wake")):
        groups.append("tokio-notification")
    if any(word in lower for word in ("reactor", "parking", "park", "epoll")):
        groups.append("reactor-parking")
    if "tokio" in lower and any(word in lower for word in ("task", "schedule", "scheduler", "worker", "run_queue")):
        groups.append("tokio-scheduling")
    return groups


def whole_callgrind(diagnostic, output):
    """Retain all validated nonzero exclusive costs from the profiled workload."""
    if diagnostic.get("status") != "ok":
        raise ValueError(diagnostic.get("reason", "Callgrind profile unavailable"))
    completed = diagnostic.get("completed")
    if not isinstance(completed, int) or isinstance(completed, bool) or completed <= 0:
        raise ValueError("Callgrind completion count is missing")
    directory = Path(diagnostic.get("artifact_dir", ""))
    sources = diagnostic.get("callgrind_sources")
    if not isinstance(sources, list) or not sources:
        raise ValueError("Callgrind sources are missing")
    total = 0
    costs = {}
    seen = set()
    for source in sources:
        name = source.get("path", "") if isinstance(source, dict) else ""
        if (not isinstance(name, str) or Path(name).name != name or name in seen
                or not re.fullmatch(r"callgrind\.\d+\.1(?:\.gz)?", name)):
            raise ValueError("invalid or duplicate Callgrind source")
        seen.add(name)
        path = directory / name
        with (gzip.open(path, "rb") if path.suffix == ".gz" else path.open("rb")) as stream:
            content = stream.read(MAX_CALLGRIND_BYTES + 1)
        if len(content) > MAX_CALLGRIND_BYTES or hashlib.sha256(content).hexdigest() != source.get("sha256"):
            raise ValueError("Callgrind source size or hash differs")
        part_total, functions, _ = socket_profile.parse_callgrind(content.decode("utf-8"))
        total += part_total
        for symbol, count in functions.items():
            if count:
                costs[symbol] = costs.get(symbol, 0) + count
    if total <= 0 or total != diagnostic.get("total_ir") or sum(costs.values()) != total:
        raise ValueError("Callgrind total does not match the validated sources")
    names = {}
    symbols = sorted(costs)
    for first in range(0, len(symbols), 128):
        names.update(socket_profile.demangle(symbols[first:first + 128]))
    if set(names) != set(symbols):
        raise ValueError("Callgrind symbol names are incomplete")
    unresolved = [symbol for symbol in symbols
                  if symbol.startswith(("_R", "_ZN")) and names[symbol] == symbol]
    tool = shutil.which("c++filt")
    if unresolved and tool:
        for first in range(0, len(unresolved), 128):
            chunk = unresolved[first:first + 128]
            try:
                result = subprocess.run([tool, *chunk], capture_output=True, text=True, timeout=15, check=False)
            except (OSError, subprocess.TimeoutExpired):
                continue
            decoded = result.stdout.splitlines()
            if result.returncode == 0 and len(decoded) == len(chunk):
                names.update(zip(chunk, decoded))
        unresolved = [symbol for symbol in unresolved if names[symbol] == symbol]
    entries = [{"name": names[symbol], "raw_name": symbol, "matched_groups": symbol_groups(names[symbol]), "self_ir": count,
                "self_ir_per_exchange": count / completed, "fraction": count / total}
               for symbol, count in sorted(costs.items(), key=lambda item: (-item[1], item[0]))]
    groups = {name: sum(name in entry["matched_groups"] for entry in entries)
              for name in ("inbox", "tokio-notification", "reactor-parking", "tokio-scheduling")}
    payload = {"completed": completed, "total_ir": total, "self_ir_per_exchange": total / completed,
               "unresolved_symbols": unresolved, "matched_function_counts": groups, "functions": entries}
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("wb") as raw:
        with gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=0) as stream:
            stream.write(json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode())
    return {"status": "ok" if not unresolved else "incomplete", "path": str(output),
            "sha256": sha256(output), "completed": completed, "total_ir": total,
            "self_ir_per_exchange": total / completed, "functions": len(entries),
            "unresolved_symbols": len(unresolved), "matched_function_counts": groups}


def measure(variant, binary, case, fixture, cpus, out, requests, rate, h2load, shaping):
    if case["row"] == "8c":
        verified, sample, evidence = full.mixed_sample("fulmar", binary, case, fixture, cpus,
                                                       out, rate, h2load, shaping)
        return verified, sample, evidence
    verified, sample = full.server_sample("fulmar", binary, case, fixture, cpus, out, requests, rate, h2load)
    return verified, sample, sample.get("idle_evidence")


def profile(variant, binary, case, fixture, cpus, raw, h2load, shaping, metric, *, include_inbox=True):
    raw.mkdir(parents=True, exist_ok=True)
    selected = dict(case)
    if metric == "strace" and case["row"] != "8c":
        selected["profile_requests"] = (1000 if case["row"] == "8d" else
                                        max(10_000, 20 * case["connections"] * case["streams"]))
    try:
        result = full.run_profile(metric, ("fulmar", "server", binary), selected, fixture, cpus,
                                  raw, h2load, Path("unused"), shaping)
    except Exception as error:
        result = {"status": "failed", "reason": repr(error)}
    result["variant"] = variant
    if metric == "strace":
        result["futex_per_exchange"] = futex_per_exchange(result)
    if metric == "callgrind" and include_inbox:
        result["inbox"] = inbox_costs(result)
    return result


def allocation(variant, binary, case, fixture, cpus, raw, h2load, shaping):
    count_binary = binary.with_name(binary.name + "-count")
    try:
        if case["row"] == "8c":
            _, sample, evidence = full.mixed_sample("fulmar", count_binary, case, fixture, cpus,
                                                    raw / "alloc.json", None, h2load, shaping, counting=True)
            result = sample["allocation_evidence"]
            result["mixed_evidence"] = evidence
        else:
            requests = max(200, 10 * case["connections"] * case["streams"])
            result = full.server_allocations("fulmar", count_binary, case, fixture, cpus,
                                             raw / "alloc.json", requests, h2load)
    except Exception as error:
        result = {"status": "failed", "reason": repr(error)}
    result["variant"] = variant
    return result


def case_run(case, mode, variants, binaries, fixture, cpus, h2load, shaping, out, raw, machine, rounds):
    out.mkdir(parents=True, exist_ok=True)
    raw.mkdir(parents=True, exist_ok=True)
    result_path = out / "paired.json"
    record = {"schema_version": 1, "kind": "paired-server", "mode": mode, "case": case,
              "run": machine, "variants": list(variants), "expected_rounds": rounds,
              "validation": {}, "calibration": [], "rounds": [], "scenario_evidence": [],
              "strace": [], "allocations": [], "callgrind": [], "failures": [], "summary": None,
              "finished": False}
    full.save(result_path, record)
    initial = 40 if case["row"] == "8d" else max(2000, 2 * case["connections"] * case["streams"])
    for variant in variants:
        directory = raw / variant
        directory.mkdir(parents=True, exist_ok=True)
        try:
            verified, sample, evidence = measure(variant, binaries[variant], case, fixture, cpus,
                                                 directory / "calibration.json", initial, None, h2load, shaping)
            valid, reason = sample_valid(sample, case, "saturated")
            record["validation"][variant] = verified
            record["calibration"].append({"variant": variant, "valid": valid, "invalid_reason": reason,
                                          **sample, "scenario_evidence": evidence})
        except Exception as error:
            record["failures"].append({"variant": variant, "stage": "calibration", "error": repr(error)})
        full.save(result_path, record)
    if len(record["calibration"]) != len(variants):
        record["summary"] = {"complete": False, "problems": ["calibration failed"], "variants": {}, "comparisons": {}}
        record["finished"] = True
        full.save(result_path, record)
        return record
    try:
        saturated, fixed, rate = workload(case, record["calibration"])
    except ValueError as error:
        record["failures"].append({"stage": "calibration", "error": str(error)})
        record["summary"] = {"complete": False, "problems": [str(error)], "variants": {}, "comparisons": {}}
        record["finished"] = True
        full.save(result_path, record)
        return record
    record["load"] = {"saturated_requests": saturated, "fixed_requests": fixed,
                      "fixed_rate_per_connection": rate}
    for mode_name in ("saturated", "fixed"):
        for number in range(1, rounds + 1):
            shift = (number - 1) % len(variants)
            order = variants[shift:] + variants[:shift]
            for variant in order:
                try:
                    verified, sample, evidence = measure(
                        variant, binaries[variant], case, fixture, cpus,
                        raw / variant / f"{mode_name}-{number}.json",
                        fixed if mode_name == "fixed" else saturated,
                        rate if mode_name == "fixed" else None, h2load, shaping)
                    valid, reason = sample_valid(sample, case, mode_name)
                    record["validation"][variant] = verified
                    record["rounds"].append({"variant": variant, "mode": mode_name, "round": number,
                                             "valid": valid, "invalid_reason": reason, **sample})
                    if evidence is not None:
                        record["scenario_evidence"].append({"variant": variant, "mode": mode_name,
                                                            "round": number, **evidence})
                except Exception as error:
                    record["failures"].append({"variant": variant, "mode": mode_name, "round": number,
                                               "stage": "measurement", "error": repr(error)})
                full.save(result_path, record)
    record["summary"] = summarize(record)
    full.save(result_path, record)
    for variant in variants:
        traced = profile(variant, binaries[variant], case, fixture, cpus,
                         raw / variant, h2load, shaping, "strace")
        record["strace"].append(traced)
        if traced.get("status") != "ok" or traced.get("futex_per_exchange") is None:
            record["failures"].append({"variant": variant, "stage": "strace",
                                       "error": traced.get("reason", "futex counts unavailable")})
        if mode == "full":
            counted = allocation(variant, binaries[variant], case, fixture, cpus,
                                 raw / variant, h2load, shaping)
            record["allocations"].append(counted)
            if counted.get("status") != "ok":
                record["failures"].append({"variant": variant, "stage": "allocations",
                                           "error": counted.get("reason", "allocation count unavailable")})
        if (mode == "full" and case["row"] == "8a" and case["protocol"] == "h2"
                and case["connections"] == 1 and case["streams"] == 100 and "handler" not in case):
            callgrind = profile(variant, binaries[variant], case, fixture, cpus,
                                raw / variant, h2load, shaping, "callgrind")
            record["callgrind"].append(callgrind)
            if callgrind.get("status") != "ok":
                record["failures"].append({"variant": variant, "stage": "callgrind",
                                           "error": callgrind.get("reason", "Callgrind unavailable")})
        full.save(result_path, record)
    if record["summary"]["complete"]:
        for variant, comparison in record["summary"]["comparisons"].items():
            value = next((entry.get("futex_per_exchange") for entry in record["strace"]
                          if entry.get("variant") == variant), None)
            comparison["futex_per_exchange"] = value
            if case["row"] == "8a" and case["protocol"] == "h2" and case["streams"] == 100:
                comparison["futex_below_0_05"] = value < 0.05 if value is not None else None
    record["finished"] = True
    full.save(result_path, record)
    return record


def serial_profile(case, variants, binaries, fixture, cpus, h2load, out, raw, machine):
    """Capture unranked serial profiles without running the timing suite."""
    if case["id"] not in SERIAL_PROFILE | SERIAL_H1_PROFILE:
        raise ValueError("serial profiling requires an H1 or H2 c1 m1 case")
    out.mkdir(parents=True, exist_ok=True)
    raw.mkdir(parents=True, exist_ok=True)
    result_path = out / "paired.json"
    record = {"schema_version": 1, "kind": "paired-server-profile", "mode": "profile", "ranked": False,
              "case": case, "run": machine, "variants": list(variants), "strace": [], "callgrind": [],
              "failures": [], "finished": False}
    full.save(result_path, record)
    for variant in variants:
        directory = raw / variant
        directory.mkdir(parents=True, exist_ok=True)
        for metric in ("strace", "callgrind"):
            try:
                diagnostic = profile(variant, binaries[variant], case, fixture, cpus,
                                     directory, h2load, None, metric, include_inbox=False)
                record[metric].append(diagnostic)
                if diagnostic.get("status") != "ok":
                    raise ValueError(diagnostic.get("reason", f"{metric} unavailable"))
                if metric == "strace" and diagnostic.get("futex_per_exchange") is None:
                    raise ValueError("futex counts are unavailable")
                if metric == "callgrind":
                    diagnostic["whole_callgrind"] = whole_callgrind(diagnostic, directory / "whole-callgrind.json.gz")
                    if diagnostic["whole_callgrind"]["status"] != "ok":
                        raise ValueError("some Callgrind symbols could not be demangled")
            except Exception as error:
                record["failures"].append({"variant": variant, "stage": metric, "error": str(error)})
            full.save(result_path, record)
    record["finished"] = True
    full.save(result_path, record)
    return record


def exact_cases(mode, comparison, value):
    names = value.split(",")
    if not names or any(not name for name in names) or len(set(names)) != len(names):
        raise ValueError("--case must name distinct cases")
    available = {entry["id"]: entry for entry in selected_cases(mode, "all", comparison)}
    if any(name not in available for name in names):
        raise ValueError("--case must contain only exact case IDs")
    if len(names) > 1 and (mode != "full" or comparison not in ("A", "B", "C")
                           or len({batch_for(available[name]) for name in names}) != 1
                           or any(available[name]["row"] == "8c" for name in names)):
        raise ValueError("a batch must contain only cases in one non-mixed group")
    return [available[name] for name in names]


def execute_cases(chosen, mode, comparison, variants, binaries, fixture, cpus, h2load, out, raw, machine, rounds):
    failed = False
    for case in chosen:
        grouped = comparison in ("A", "B", "C") and mode == "full"
        compact = out / case["id"] if grouped else out
        case_raw = raw / case["id"] if grouped else raw
        compact.mkdir(parents=True, exist_ok=True)
        case_raw.mkdir(parents=True, exist_ok=True)
        try:
            shape = full.shaped_loopback(case_raw / "qdisc.json") if case["row"] == "8c" else contextlib.nullcontext(None)
            with shape as shaping:
                if mode == "profile":
                    result = serial_profile(case, variants, binaries, fixture, cpus, h2load,
                                            compact, case_raw, machine)
                else:
                    result = case_run(case, mode, variants, binaries, fixture, cpus, h2load, shaping,
                                      compact, case_raw, machine, rounds)
            failed |= bool(result["failures"]) or (mode != "profile" and not result["summary"]["complete"])
        except Exception as error:
            failed = True
            full.save(compact / "infrastructure.json", {"case": case["id"], "slot": machine["slot"],
                                                         "error": repr(error)})
    return failed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    planning = sub.add_parser("plan")
    planning.add_argument("--mode", choices=("screen", "full", "profile"), required=True)
    planning.add_argument("--select", default="all")
    planning.add_argument("--comparison", choices=("legacy", "A", "B", "C"), default="legacy")
    execute = sub.add_parser("run")
    execute.add_argument("--mode", choices=("screen", "full", "profile"), required=True)
    execute.add_argument("--case", required=True)
    execute.add_argument("--slot", required=True)
    execute.add_argument("--arch", choices=("x86_64", "aarch64"), required=True)
    execute.add_argument("--candidate-sha", required=True)
    execute.add_argument("--base-sha", default=BASE)
    execute.add_argument("--comparison", choices=("legacy", "A", "B", "C"), default="legacy")
    execute.add_argument("--limit", choices=("16", "32", "64"), default="16")
    execute.add_argument("--rounds", type=int, default=5)
    execute.add_argument("--build", type=Path, required=True)
    execute.add_argument("--load", type=Path, required=True)
    execute.add_argument("--out", type=Path, required=True)
    execute.add_argument("--raw", type=Path, required=True)
    args = parser.parse_args()
    if args.action == "plan":
        print(json.dumps(plan(args.mode, args.select, args.comparison), separators=(",", ":")))
        return
    if args.mode != "profile" and args.rounds < 5:
        parser.error("at least five paired rounds are required")
    if args.mode == "full" and args.comparison in ("A", "B", "C") and args.rounds != 5:
        parser.error("the pinned full comparison requires five paired rounds")
    if platform.machine() != args.arch:
        parser.error("runner architecture differs from the requested slot")
    try:
        chosen = exact_cases(args.mode, args.comparison, args.case)
    except ValueError as error:
        parser.error(str(error))
    source, binaries, h2load = verify_build(args.build.resolve(), args.load.resolve(), args.candidate_sha,
                                            args.arch, args.mode, args.limit, args.comparison, args.base_sha)
    selected = "h1" if args.comparison == "B" else args.limit
    variants = list(VARIANTS) if args.mode == "screen" else ["base", selected]
    cpus = run.topology()
    os.sched_setaffinity(0, cpus["load"])
    args.out.mkdir(parents=True, exist_ok=True)
    args.raw.mkdir(parents=True, exist_ok=True)
    machine = {"slot": args.slot, "arch": args.arch, "runner": os.getenv("RUNNER_NAME"),
               "run_id": os.getenv("GITHUB_RUN_ID"), "cpu_topology": cpus,
               "lscpu": run.command_output(["lscpu"]), "kernel": platform.release(),
               "clock_ticks_per_second": full.TICK, "source": source,
               "h2load": run.command_output([str(h2load), "--version"]),
               "h2load_sha256": sha256(h2load), "rustc": run.command_output(["rustc", "-vV"])}
    with tempfile.TemporaryDirectory(prefix="paired-fixture-", dir=os.environ.get("RUNNER_TEMP")) as tmp:
        fixture = native.prepare(tmp)
        failed = execute_cases(chosen, args.mode, args.comparison, variants, binaries, fixture, cpus, h2load,
                               args.out, args.raw, machine, args.rounds)
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
