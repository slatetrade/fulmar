#!/usr/bin/env python3
"""Validate and render suite 8 results without combining measurements across hosts."""

from __future__ import annotations

import argparse
from collections import defaultdict
import gzip
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import re
import statistics
import sys

MIN_ROUNDS = 5
MIN_NS = 20_000_000
FAMILIES = {"server", "async", "blocking"}

# The report is also loaded by path from outside this directory.
_cases_spec = importlib.util.spec_from_file_location("sockets_cases", Path(__file__).with_name("cases.py"))
_cases = importlib.util.module_from_spec(_cases_spec)
_cases_spec.loader.exec_module(_cases)


def numeric(value, *, positive=False):
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and 0 <= value <= 2**64 - 1 and math.isfinite(value)
            and (value > 0 if positive else value >= 0))


def integer(value, *, positive=False):
    return (isinstance(value, int) and not isinstance(value, bool) and value <= 2**64 - 1
            and (value > 0 if positive else value >= 0))


def stats(values):
    if not values:
        return None
    mean = statistics.fmean(values)
    return {"median": statistics.median(values), "min": min(values), "max": max(values),
            "cv_pct": statistics.pstdev(values) / mean * 100 if mean else 0.0,
            "rounds": len(values)}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def case_identity(case):
    # Rate is chosen from this host's saturated measurements, not a workload identity.
    ignored = {"id", "group", "fixed_rate_per_connection", "fixed_rate", "rate_total"}
    workload = {key: value for key, value in case.items() if key not in ignored}
    if case.get("row") == "8c" and "interval_seconds" not in workload:
        workload["interval_seconds"] = _cases.LEGACY_MIXED_DURATION_SECONDS
    return canonical(workload)


def cpu_model(run):
    if isinstance(run.get("cpu_model"), str) and run["cpu_model"].strip():
        return run["cpu_model"].strip()
    match = re.search(r"^Model name:\s*(.+)$", str(run.get("lscpu", "")), re.MULTILINE)
    return match.group(1).strip() if match else None


def provenance(run):
    toolchain = run.get("toolchain")
    return {"machine_id": run.get("machine_id"), "slot": run.get("slot"),
            "run_id": run.get("run_id"), "runner": run.get("runner"),
            "arch": run.get("arch"), "cpu_model": cpu_model(run),
            "git_sha": run.get("git_sha"), "toolchain": toolchain,
            "pilot": run.get("pilot"), "smoke": run.get("smoke")}


def identity_issues(run, case):
    issues = []
    for field in ("pilot", "smoke"):
        if not isinstance(run.get(field), bool):
            issues.append(f"run.{field} is missing or not boolean")
        elif run[field]:
            issues.append(f"{field} results are not ranked")
    for field in ("machine_id", "slot", "arch", "git_sha", "toolchain"):
        if run.get(field) is None or run.get(field) == "" or run.get(field) == {}:
            issues.append(f"run.{field} is missing")
    sha = run.get("git_sha")
    if sha is not None and (not isinstance(sha, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", sha)):
        issues.append("run.git_sha is not a full commit SHA")
    if cpu_model(run) is None:
        issues.append("CPU model is missing")
    if not isinstance(case.get("id"), str) or not case["id"]:
        issues.append("case.id is missing")
    if case.get("row") not in ("8a", "8b", "8b-steady", "8c", "8d", "8e", "8f"):
        issues.append("case.row is invalid")
    if case.get("protocol") not in ("h1", "h2") or not isinstance(case.get("tls"), bool):
        issues.append("case protocol or TLS setting is invalid")
    if case.get("method") not in ("GET", "POST"):
        issues.append("case.method is missing or invalid")
    if not isinstance(case.get("path"), str) or not case["path"].startswith("/"):
        issues.append("case.path is missing or invalid")
    for field in ("connections", "streams", "workers", "concurrency", "response_bytes"):
        if not integer(case.get(field), positive=True):
            issues.append(f"case.{field} is missing or invalid")
    if not integer(case.get("request_bytes")):
        issues.append("case.request_bytes is missing or invalid")
    if case.get("row") == "8b-steady":
        if (case.get("idle_connections") != _cases.STEADY_IDLE_CONNECTIONS
                or case.get("arrival_rate") != _cases.STEADY_ARRIVAL_RATE
                or case.get("settle_seconds") != _cases.STEADY_SETTLE_SECONDS):
            issues.append("case steady idle parameters are invalid")
    if case.get("row") == "8c":
        try:
            _cases.mixed_duration(case)
        except ValueError as error:
            issues.append(f"case.interval_seconds is invalid: {error}")
    return issues


def inferred_family(name, case):
    if case.get("row") in ("8a", "8b", "8b-steady", "8c", "8d"):
        return "server"
    bare = name.removeprefix("client-")
    return "blocking" if bare == "ureq" or bare.endswith("-blocking") else "async"


def is_ours(name):
    bare = name.removeprefix("client-").removeprefix("server-")
    return bare in {"fulmar", "fulmar-blocking"}


def validated(record, case):
    if not isinstance(record, dict):
        return False
    if record.get("status") != 200:
        return False
    versions = {"h1": {11, "HTTP/1.1", "1.1", "h1"}, "h2": {20, 2, "HTTP/2", "2", "h2"}}
    if not isinstance(case.get("protocol"), str):
        return False
    if not any(record.get("http_version") == value for value in versions.get(case.get("protocol"), set())):
        return False
    expected = case.get("response_bytes", 400)
    if not integer(expected, positive=True) or record.get("body_bytes") != expected:
        return False
    if record.get("body_verified") is not True and record.get("body") != f"{expected} x a":
        return False
    if record.get("content_type") == "application/octet-stream":
        return True
    headers = record.get("headers", [])
    if isinstance(headers, dict):
        headers = list(headers.items())
    if not isinstance(headers, list):
        return False
    return any(isinstance(h, (list, tuple)) and len(h) == 2
               and str(h[0]).lower() == "content-type"
               and str(h[1]).lower() == "application/octet-stream" for h in headers)


def sample_error(sample, mode, case):
    if not isinstance(sample, dict):
        return "sample is not an object"
    if sample.get("valid") is not True:
        reason = sample.get("invalid_reason")
        return f"runner marked sample invalid: {reason}" if reason else "sample validity is missing or false"
    observed_protocol = sample.get("application_protocol")
    if observed_protocol is not None:
        expected_protocol = "http/1.1" if case.get("protocol") == "h1" else ("h2" if case.get("tls") else "h2c")
        if observed_protocol != expected_protocol:
            return "observed application protocol differs from the case"
    if not integer(sample.get("round"), positive=True):
        return "round is not a positive integer"
    if case.get("row") == "8c":
        if (not integer(sample.get("requested")) or not integer(sample.get("started"))
                or not integer(sample.get("done")) or not integer(sample.get("completed"), positive=True)
                or sample["completed"] < 20 or sample["completed"] != sample["done"]
                or sample["started"] > _cases.MIXED_MAX_STARTED
                or sample["started"] - sample["done"] not in (4, 5)
                or sample.get("intentional_incomplete_streams") != 4
                or not integer(sample.get("cutoff_small_streams"))
                or sample["cutoff_small_streams"] != sample["started"] - sample["done"] - 4
                or not integer(sample.get("traffic_data_bytes"), positive=True)
                or not integer(sample.get("long_data_bytes_at_least"), positive=True)
                or sample["traffic_data_bytes"] >= _cases.MIXED_LONG_BYTES
                or sample["long_data_bytes_at_least"] != sample["traffic_data_bytes"] -
                   (sample["completed"] + sample["cutoff_small_streams"]) * 400):
            return "invalid fixed-duration mixed request counts"
    else:
        if not integer(sample.get("requested"), positive=True):
            return "requested count is missing or invalid"
        if not integer(sample.get("completed"), positive=True) or sample["completed"] != sample["requested"]:
            return "incomplete request count"
    if not integer(sample.get("errors")) or sample["errors"] != 0:
        return "failed request count"
    if "status" in sample and sample["status"] not in ("ok", "success", "passed"):
        return "sample status indicates failure"
    if not integer(sample.get("elapsed_ns"), positive=True):
        return "invalid elapsed_ns"
    if sample["elapsed_ns"] < MIN_NS:
        return "round shorter than 20 ms"
    if not all(integer(sample.get(key)) for key in ("user_ns", "sys_ns")):
        return "invalid CPU times"
    if sample["user_ns"] + sample["sys_ns"] <= 0:
        return "CPU time is zero"
    if mode == "fixed":
        if not all(numeric(sample.get(key)) for key in ("p50_us", "p99_us")):
            return "fixed-rate latency is missing or invalid"
        if sample["p50_us"] > sample["p99_us"]:
            return "p50 exceeds p99"
        rate = sample.get("rate_total")
        if rate is None:
            rate = sample.get("rate_per_connection")
        if not numeric(rate, positive=True):
            return "fixed-rate target is missing or invalid"
    return None


def safe_raw_path(raw, result_path, root):
    if not isinstance(raw, str) or not raw:
        return None
    path = Path(raw)
    candidates = [path] if path.is_absolute() else [result_path.parent / path, root / path]
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved.is_relative_to(root) and resolved.is_file():
            return resolved
    return None


def read_text(path):
    if path.suffix == ".gz":
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as source:
            return source.read()
    return path.read_text(encoding="utf-8", errors="replace")


def strace_calls(entry, result_path, root):
    data = entry.get("syscalls", entry.get("calls_by_name"))
    if isinstance(data, dict):
        return {str(name): value for name, value in data.items()}
    if isinstance(data, list):
        return {str(item["name"]): item for item in data if isinstance(item, dict) and "name" in item}
    raw = safe_raw_path(entry.get("raw"), result_path, root)
    if raw is None:
        return {}
    try:
        text = read_text(raw)
    except OSError:
        return {}
    calls = {}
    for line in text.splitlines():
        # strace -c columns: percent, seconds, usecs/call, calls, [errors], syscall.
        parts = line.split()
        if len(parts) not in (5, 6) or not re.fullmatch(r"\d+(?:\.\d+)?", parts[0]):
            continue
        if not parts[3].isdigit() or parts[-1] == "total":
            continue
        calls[parts[-1]] = {"calls": int(parts[3]), "errors": int(parts[4]) if len(parts) == 6 and parts[4].isdigit() else 0}
    return calls


def callgrind_functions(entry, result_path, root):
    functions = entry.get("functions", entry.get("top_functions"))
    if isinstance(functions, list):
        if all(isinstance(item, dict) and numeric(item.get("self_ir")) for item in functions):
            functions = sorted(functions, key=lambda item: item["self_ir"], reverse=True)
        elif all(isinstance(item, dict) and numeric(item.get("instructions")) for item in functions):
            functions = sorted(functions, key=lambda item: item["instructions"], reverse=True)
        return functions[:10]
    raw = safe_raw_path(entry.get("raw"), result_path, root)
    if raw is None:
        return []
    try:
        lines = read_text(raw).splitlines()
    except OSError:
        return []
    parsed = []
    for line in lines:
        match = re.match(r"^\s*([\d,]+)\s+\([\d.]+%\)\s+(\S.*\S)\s*$", line)
        if match and not match.group(2).startswith("PROGRAM TOTALS"):
            parsed.append({"instructions": int(match.group(1).replace(",", "")), "function": match.group(2)})
    return sorted(parsed, key=lambda item: item["instructions"], reverse=True)[:10]


def matching_diagnostics(data, name, family, result_path, root):
    result = {}
    for kind in ("allocations", "strace", "callgrind", "idle", "mixed"):
        entries = data.get(kind, [])
        if not isinstance(entries, list):
            result[kind] = [{"status": "invalid", "reason": f"{kind} is not an array"}]
            continue
        selected = []
        for item in entries:
            if not isinstance(item, dict) or item.get("contender") != name:
                continue
            if item.get("family", family) != family:
                continue
            normalized = dict(item)
            if kind == "allocations" and numeric(item.get("allocations")) and numeric(item.get("completed"), positive=True):
                normalized["allocations_per_exchange"] = item["allocations"] / item["completed"]
            if kind == "strace":
                normalized["syscalls_by_name"] = strace_calls(item, result_path, root)
                per_exchange = item.get("calls_per_exchange")
                if isinstance(per_exchange, dict):
                    normalized["syscalls_per_exchange_by_name"] = dict(per_exchange)
            if kind == "callgrind":
                normalized["top_functions"] = callgrind_functions(item, result_path, root)
            selected.append(normalized)
        result[kind] = selected
    for sample in data.get("rounds", []):
        if not isinstance(sample, dict) or sample.get("contender") != name or sample.get("family") != family:
            continue
        for kind in ("idle", "mixed"):
            evidence = sample.get(kind + "_evidence")
            if not isinstance(evidence, dict):
                continue
            if any(entry.get("round") == sample.get("round") and entry.get("mode") == sample.get("mode")
                   for entry in result[kind]):
                continue
            result[kind].append({**evidence, "contender": name, "family": family,
                                 "round": sample.get("round"), "mode": sample.get("mode")})
    return result


def scenario_verified(case, diagnostics, sample):
    if not isinstance(case.get("row"), str):
        return False
    kind = {"8b": "idle", "8b-steady": "idle", "8c": "mixed"}.get(case.get("row"))
    if kind is None:
        return True
    candidates = [entry for entry in diagnostics[kind] if entry.get("round") == sample.get("round")
                  and entry.get("mode") == sample.get("mode")]
    if len(candidates) != 1:
        return False
    inline = sample.get(kind + "_evidence")
    if isinstance(inline, dict) and any(candidates[0].get(key) != value for key, value in inline.items()):
        return False
    if case.get("row") == "8b":
        expected = case.get("idle_connections", 1000)
        return expected == 1000 and case.get("connections") == 20 and any(entry.get("status") == "ok" and entry.get("idle_connections") == expected
                   and entry.get("opened") == expected and entry.get("closed") == 0
                   and numeric(entry.get("pss_before_bytes")) and numeric(entry.get("pss_after_bytes"))
                   and numeric(entry.get("pss_bytes_per_idle_connection"))
                   and math.isclose(entry["pss_bytes_per_idle_connection"],
                                    (entry["pss_after_bytes"] - entry["pss_before_bytes"]) / expected,
                                    rel_tol=1e-6, abs_tol=1e-6)
                   for entry in candidates)
    if case.get("row") == "8b-steady":
        expected = case.get("idle_connections")
        rate = case.get("arrival_rate")
        settle = case.get("settle_seconds")
        return (expected == _cases.STEADY_IDLE_CONNECTIONS
                and rate == _cases.STEADY_ARRIVAL_RATE
                and settle == _cases.STEADY_SETTLE_SECONDS
                and any(
                    entry.get("status") == "ok"
                    and entry.get("idle_connections") == expected
                    and entry.get("arrival_rate") == rate
                    and entry.get("settle_seconds") == settle
                    and entry.get("opened") == expected
                    and entry.get("closed") == 0
                    and numeric(entry.get("pss_before_bytes"))
                    and numeric(entry.get("pss_after_bytes"))
                    and numeric(entry.get("pss_bytes_per_idle_connection"))
                    and math.isclose(entry["pss_bytes_per_idle_connection"],
                                     (entry["pss_after_bytes"] - entry["pss_before_bytes"]) / expected,
                                     rel_tol=1e-6, abs_tol=1e-6)
                    for entry in candidates
                ))
    if case.get("row") == "8c":
        try:
            interval = _cases.mixed_duration(case)
        except ValueError:
            return False
        for entry in candidates:
            preflight, shaping = entry.get("preflight"), entry.get("shaping")
            if (entry.get("status") != "ok" or not isinstance(preflight, dict)
                    or not isinstance(shaping, dict)):
                continue
            streams = preflight.get("long_stream_bytes")
            if (case.get("protocol") == "h2" and case.get("method") == "GET"
                    and case.get("connections") == 1 and case.get("streams") == 5
                    and case.get("long_streams") == _cases.MIXED_LONG_STREAMS and case.get("long_bytes") == _cases.MIXED_LONG_BYTES
                    and case.get("request_bytes") == 0 and case.get("response_bytes") == 400
                    and isinstance(streams, dict) and set(streams) == {"1", "3", "5", "7"}
                    and all(numeric(value, positive=True) for value in streams.values())
                    and preflight.get("long_ended") is False
                    and preflight.get("small_status") == 200
                    and preflight.get("small_body_bytes") == case.get("response_bytes", 400)
                    and case.get("link_mbit", 100) == 100 and shaping.get("kind") == "tbf" and shaping.get("rate_mbit") == 100
                    and type(entry.get("interval_seconds")) is int and entry["interval_seconds"] == interval
                    and ("interval_seconds" not in sample or
                         (type(sample["interval_seconds"]) is int and sample["interval_seconds"] == interval))
                    and entry.get("started") == sample.get("started")
                    and entry.get("done") == sample.get("done")
                    and entry.get("intentional_incomplete_streams") == 4
                    and integer(entry.get("cutoff_small_streams"))
                    and entry["cutoff_small_streams"] == sample["cutoff_small_streams"]
                    and entry.get("traffic_data_bytes") == sample.get("traffic_data_bytes")
                    and entry.get("long_data_bytes_at_least") == sample.get("long_data_bytes_at_least")):
                return True
        return False
    return False


def omitted_names(omissions, family):
    return {item.get("contender") for item in omissions if isinstance(item, dict)
            and isinstance(item.get("contender"), str) and item.get("family", family) == family}


def metrics(saturated, fixed, case):
    cpu = [(r["user_ns"] + r["sys_ns"]) / r["completed"] for r in saturated]
    result = {
        "cpu_ns_per_exchange": stats(cpu),
        "user_ns_per_exchange": stats([r["user_ns"] / r["completed"] for r in saturated]),
        "sys_ns_per_exchange": stats([r["sys_ns"] / r["completed"] for r in saturated]),
        "exchanges_per_second": stats([r["completed"] * 1e9 / r["elapsed_ns"] for r in saturated]),
        "fixed_exchanges_per_second": stats([r["completed"] * 1e9 / r["elapsed_ns"] for r in fixed]),
        "p50_us": stats([r["p50_us"] for r in fixed]),
        "p99_us": stats([r["p99_us"] for r in fixed]),
    }
    if case.get("row") == "8d":
        size = case.get("request_bytes") if case.get("method") == "POST" else case.get("response_bytes")
        if numeric(size, positive=True):
            result["payload_bytes_per_cpu_second"] = stats([size * 1e9 / value for value in cpu])
    return result


def analyze(data, path, root):
    if not isinstance(data, dict):
        return [], ["result is not an object"]
    if type(data.get("schema_version")) is not int or data["schema_version"] != 1:
        return [], ["unsupported schema_version"]
    run = data.get("run")
    case = data.get("case")
    contenders = data.get("contenders")
    rounds = data.get("rounds")
    if not isinstance(run, dict) or not isinstance(case, dict):
        return [], ["run and case must be objects"]
    if not isinstance(contenders, list) or not contenders or any(not isinstance(name, str) or not name for name in contenders):
        return [], ["contenders must be an array of names"]
    if len(set(contenders)) != len(contenders):
        return [], ["contenders contains duplicates"]
    if not isinstance(rounds, list):
        return [], ["rounds must be an array"]
    try:
        workload = case_identity(case)
    except (TypeError, ValueError):
        return [], ["case contains invalid JSON values"]
    shared_issues = identity_issues(run, case)
    bad_records = []
    samples = defaultdict(list)
    name_families = defaultdict(set)
    is_steady = case.get("row") == "8b-steady"
    expected_modes = ("steady",) if is_steady else ("saturated", "fixed")
    for index, sample in enumerate(rounds):
        if not isinstance(sample, dict):
            bad_records.append(f"round record {index}: not an object")
            continue
        name = sample.get("contender")
        mode = sample.get("mode")
        if not isinstance(name, str) or name not in contenders or mode not in expected_modes:
            bad_records.append(f"round record {index}: unknown contender or mode")
            continue
        family = sample.get("family")
        if family is None and run.get("pilot") is True:
            family = inferred_family(name, case)
        if not isinstance(family, str) or family not in FAMILIES:
            bad_records.append(f"round record {index}: missing or invalid family")
            continue
        if (case.get("row") in ("8a", "8b", "8b-steady", "8c", "8d")) != (family == "server"):
            bad_records.append(f"round record {index}: family does not match row")
            continue
        name_families[name].add(family)
        samples[family, name, mode].append((index, sample))
    shared_issues.extend(bad_records)
    families = {family for family, _, _ in samples}
    families.update(inferred_family(name, case) for name in contenders if name not in name_families)
    omissions = data.get("omissions", [])
    validation = data.get("validation", {})
    if not isinstance(validation, dict):
        validation = {}
        shared_issues.append("validation is not an object")
    observations = []
    for family in sorted(families):
        omitted = omitted_names(omissions, family) if isinstance(omissions, list) else set()
        names = [name for name in contenders if family in name_families.get(name, {inferred_family(name, case)})
                 and name not in omitted]
        issues = list(shared_issues)
        if not names:
            issues.append("all contenders in this family were omitted")
        entries = {}
        accepted = {}
        for name in names:
            if not validated(validation.get(name), case):
                issues.append(f"{name}: response validation is missing or failed")
            diagnostics = matching_diagnostics(data, name, family, path, root)
            bad = []
            chosen = {}
            for mode in expected_modes:
                by_round = {}
                for index, record in samples.get((family, name, mode), []):
                    if integer(record.get("elapsed_ns"), positive=True) and record["elapsed_ns"] < MIN_NS:
                        issues.append(f"{name}: a {mode} round is shorter than 20 ms")
                    reason = sample_error(record, mode, case)
                    if reason is None and record.get("response_bytes", case.get("response_bytes")) != case.get("response_bytes"):
                        reason = "response byte count differs from the case"
                    if reason is None and not scenario_verified(case, diagnostics, record):
                        reason = f"{case.get('row')} scenario evidence is missing or invalid"
                    if reason:
                        bad.append({"record": index, "round": record.get("round"), "mode": mode, "reason": reason})
                        continue
                    number = record["round"]
                    if number in by_round:
                        issues.append(f"{name}: duplicate {mode} round {number}")
                        bad.append({"record": index, "round": number, "mode": mode, "reason": "duplicate round"})
                        continue
                    by_round[number] = record
                if len(by_round) < MIN_ROUNDS:
                    issues.append(f"{name}: fewer than {MIN_ROUNDS} valid {mode} rounds")
                chosen[mode] = by_round
            accepted[name] = chosen
            entries[name] = {"invalid_samples": bad,
                             "diagnostics": diagnostics}

        if not any(is_ours(name) for name in names):
            issues.append("Fulmar contender is missing")
        if not any(not is_ours(name) for name in names):
            issues.append("no rival is available")
        common = {}
        all_counts = defaultdict(set)
        for mode in expected_modes:
            sets = [set(accepted[name][mode]) for name in names]
            common[mode] = set.intersection(*sets) if sets else set()
            if len(common[mode]) < MIN_ROUNDS:
                issues.append(f"fewer than {MIN_ROUNDS} matched {mode} rounds")
            for number in sorted(common[mode]):
                counts = {accepted[name][mode][number]["requested"] for name in names}
                if case.get("row") != "8c":
                    all_counts[mode].update(counts)
                if case.get("row") != "8c" and len(counts) != 1:
                    issues.append(f"{mode} round {number}: contenders requested different workloads")
            orders = []
            for number in sorted(common[mode]):
                positions = []
                for name in names:
                    for index, sample in samples.get((family, name, mode), []):
                        if sample is accepted[name][mode][number]:
                            positions.append((index, name))
                            break
                orders.append(tuple(name for _, name in sorted(positions)))
            if len(common[mode]) >= MIN_ROUNDS and len(set(orders)) < 2:
                issues.append(f"{mode} contender order was not rotated")

        for mode, counts in all_counts.items():
            if len(counts) > 1:
                issues.append(f"requested count differs between {mode} rounds")

        if not is_steady:
            rates = set()
            for name in names:
                for number in common["fixed"]:
                    item = accepted[name]["fixed"][number]
                    rate = item.get("rate_total")
                    if rate is None:
                        rate = item.get("rate_per_connection")
                    rates.add(("total" if item.get("rate_total") is not None else "per_connection", rate))
            if len(rates) > 1:
                issues.append("fixed-rate target differs between contenders or rounds")

        for name in names:
            for mode in expected_modes:
                # Use paired rounds whenever five are available; never pool raw times across hosts.
                selected = common[mode] if len(common[mode]) >= MIN_ROUNDS else set(accepted[name][mode])
                entries[name][mode + "_rounds"] = sorted(selected)
            if is_steady:
                steady = [accepted[name]["steady"][n] for n in entries[name]["steady_rounds"]]
                entries[name]["metrics"] = metrics(steady, [], case)
                selected = {("steady", number) for number in entries[name]["steady_rounds"]}
                idle_entries = [entry for entry in entries[name]["diagnostics"]["idle"]
                                if (entry.get("mode"), entry.get("round")) in selected]
                entries[name]["metrics"]["idle_pss_bytes_per_connection"] = memory_value(idle_entries)
            else:
                saturated = [accepted[name]["saturated"][n] for n in entries[name]["saturated_rounds"]]
                fixed = [accepted[name]["fixed"][n] for n in entries[name]["fixed_rounds"]]
                entries[name]["metrics"] = metrics(saturated, fixed, case)
                if case.get("row") == "8b":
                    selected = {(mode, number) for mode in ("saturated", "fixed")
                                for number in entries[name][mode + "_rounds"]}
                    idle_entries = [entry for entry in entries[name]["diagnostics"]["idle"]
                                    if (entry.get("mode"), entry.get("round")) in selected]
                    entries[name]["metrics"]["idle_pss_bytes_per_connection"] = memory_value(idle_entries)
        issues = list(dict.fromkeys(issues))
        ranking = []
        if not issues:
            if is_steady:
                ordered = sorted(names, key=lambda name: (entries[name]["metrics"]["idle_pss_bytes_per_connection"]["median"], name))
                for name in ordered:
                    value = entries[name]["metrics"]["idle_pss_bytes_per_connection"]["median"]
                    rank = 1 + sum(entries[other]["metrics"]["idle_pss_bytes_per_connection"]["median"] < value for other in names)
                    ranking.append({"contender": name, "rank": rank, "idle_pss_bytes_per_connection": value})
            else:
                ordered = sorted(names, key=lambda name: (entries[name]["metrics"]["cpu_ns_per_exchange"]["median"], name))
                for name in ordered:
                    value = entries[name]["metrics"]["cpu_ns_per_exchange"]["median"]
                    rank = 1 + sum(entries[other]["metrics"]["cpu_ns_per_exchange"]["median"] < value for other in names)
                    ranking.append({"contender": name, "rank": rank, "cpu_ns_per_exchange": value})
        ours = next((row for row in ranking if is_ours(row["contender"])), None)
        rival = next((row for row in ranking if not is_ours(row["contender"])), None)
        comparison = None
        if ours is not None and rival is not None:
            if is_steady:
                ours_val = ours["idle_pss_bytes_per_connection"]
                rival_val = rival["idle_pss_bytes_per_connection"]
                comparison = {
                    "fulmar": ours["contender"], "rank": ours["rank"], "ranked": len(ranking),
                    "best_rival": rival["contender"],
                    "metric": "idle_pss_bytes_per_connection",
                    "fulmar_bytes_per_connection": ours_val,
                    "best_rival_bytes_per_connection": rival_val,
                    "factor": (ours_val / rival_val) if rival_val > 0 else None,
                    "first_by_five_percent": ours_val <= rival_val * 0.95,
                }
            else:
                comparison = {"fulmar": ours["contender"], "rank": ours["rank"], "ranked": len(ranking),
                              "best_rival": rival["contender"],
                              "factor": ours["cpu_ns_per_exchange"] / rival["cpu_ns_per_exchange"],
                              "first_by_five_percent": ours["cpu_ns_per_exchange"] <= rival["cpu_ns_per_exchange"] * 0.95}
        observations.append({
            "source": str(path.relative_to(root)), "run": provenance(run), "case": case,
            "workload_identity": workload, "family": family, "issues": issues,
            "contenders": entries, "ranking": ranking, "comparison": comparison,
            "failures": data.get("failures", []), "omissions": omissions,
            "validation": validation, "rounds": rounds,
        })
    return observations, []


def toolchain_key(run):
    try:
        return canonical(run.get("toolchain"))
    except (TypeError, ValueError):
        return "invalid"


def host_key(observation):
    run = observation["run"]
    return (str(run.get("arch") or "unknown"), str(run.get("cpu_model") or "unknown CPU"),
            str(run.get("git_sha") or "unknown"), toolchain_key(run))


def collate(observations):
    duplicates = defaultdict(list)
    for item in observations:
        run = item["run"]
        # A case from a job is one comparison. Duplicate artifacts cannot become extra rounds.
        key = (item["workload_identity"], item["family"], str(run.get("machine_id")),
               str(run.get("slot")), str(run.get("git_sha")), toolchain_key(run))
        duplicates[key].append(item)
    for same in duplicates.values():
        if len(same) > 1:
            for item in same:
                item["issues"].append("duplicate case/runner result")
                item["ranking"] = []
                item["comparison"] = None

    cases = defaultdict(set)
    rows = defaultdict(list)
    hosts = set()
    for item in observations:
        ident = str(item["case"].get("id") or item["case"].get("row") or "unknown")
        cases[ident].add(item["workload_identity"])
        hosts.add(host_key(item))
        rows[ident, item["workload_identity"], item["family"]].append(item)
    result = []
    for (ident, workload, family), items in sorted(rows.items()):
        suffix = ""
        if len(cases[ident]) > 1:
            suffix = " [" + hashlib.sha256(workload.encode()).hexdigest()[:8] + "]"
        result.append({"label": ident + suffix, "family": family,
                       "workload_identity": workload,
                       "cells": {canonical(host): [item for item in items if host_key(item) == host]
                                 for host in sorted(hosts)}})
    return sorted(hosts), result


def md(value):
    return str(value).replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def show(value, digits=2):
    return "—" if not numeric(value) else f"{value:,.{digits}f}"


def show_stat(value, digits=2):
    if not isinstance(value, dict):
        return "—"
    return f'{show(value.get("median"), digits)} [{show(value.get("min"), digits)}–{show(value.get("max"), digits)}]'


def diagnostic_value(entries, field):
    values = [entry.get(field) for entry in entries
              if entry.get("status") in ("ok", "success", "passed") and numeric(entry.get(field))]
    return stats(values)


def memory_value(entries):
    for field in ("pss_bytes_per_idle_connection", "bytes_per_idle_connection", "memory_bytes_per_connection", "rss_bytes_per_connection", "bytes_per_connection"):
        found = diagnostic_value(entries, field)
        if found is not None:
            return found
    return None


def calls_value(entries):
    values = []
    for entry in entries:
        calls = entry.get("syscalls_by_name", {})
        completed = entry.get("completed")
        if entry.get("status") not in ("ok", "success", "passed"):
            continue
        direct = entry.get("calls_per_exchange")
        if numeric(direct):
            values.append(direct)
            continue
        if isinstance(direct, dict) and direct and all(numeric(value) for value in direct.values()):
            values.append(sum(direct.values()))
            continue
        if not numeric(completed, positive=True):
            continue
        if not isinstance(calls, dict) or not calls:
            continue
        counts = [value if numeric(value) else value.get("calls") if isinstance(value, dict) else None
                  for value in calls.values()]
        if all(numeric(count) for count in counts):
            values.append(sum(counts) / completed)
    return stats(values)


def details(item):
    lines = []
    run = item["run"]
    machine = run.get("machine_id") or run.get("runner") or "unknown machine"
    lines.append(f'### {md(item["case"].get("id") or item["case"].get("row"))} / {md(item["family"])} / {md(machine)} (slot {md(run.get("slot") or "unknown")})')
    lines.append("")
    lines.append(f'Source: `{md(item["source"])}`. Commit: `{md(run.get("git_sha") or "unknown")}`. Toolchain: `{md(toolchain_key(run))}`.')
    lines.append("")
    if item["issues"]:
        lines.append("Unranked: " + "; ".join(md(issue) for issue in item["issues"]) + ".")
        lines.append("")
    lines.append("Values are medians [minimum–maximum] across rounds. CPU and allocation/call counts are per completed exchange; latencies are from fixed-rate runs only.")
    lines.append("")
    lines.append("| Contender | CPU ns | User ns | System ns | Exchanges/s | p50 µs | p99 µs | Allocations | Syscalls | Idle bytes/connection | Payload bytes/CPU-s |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for name, entry in sorted(item["contenders"].items()):
        metric = entry["metrics"]
        diag = entry["diagnostics"]
        values = [show_stat(metric.get("cpu_ns_per_exchange")), show_stat(metric.get("user_ns_per_exchange")),
                  show_stat(metric.get("sys_ns_per_exchange")), show_stat(metric.get("exchanges_per_second")),
                  show_stat(metric.get("p50_us")), show_stat(metric.get("p99_us")),
                  show_stat(diagnostic_value(diag["allocations"], "allocations_per_exchange")),
                  show_stat(calls_value(diag["strace"])), show_stat(metric.get("idle_pss_bytes_per_connection")),
                  show_stat(metric.get("payload_bytes_per_cpu_second"))]
        lines.append(f'| {md(name)} | ' + " | ".join(values) + " |")
    lines.append("")
    comparison = item.get("comparison")
    if comparison and not comparison["first_by_five_percent"]:
        lines.append(f'**Diagnostic comparison:** {md(comparison["fulmar"])} versus {md(comparison["best_rival"])}.')
        lines.append("")
        for name in (comparison["fulmar"], comparison["best_rival"]):
            diag = item["contenders"][name]["diagnostics"]
            lines.append(f'- **{md(name)} syscalls:** ' + md(json.dumps([entry.get("syscalls_per_exchange_by_name") or entry.get("syscalls_by_name", {}) for entry in diag["strace"]], sort_keys=True)) + ".")
            lines.append(f'- **{md(name)} allocations:** ' + md(json.dumps(diag["allocations"], sort_keys=True)) + ".")
        functions = item["contenders"][comparison["fulmar"]]["diagnostics"]["callgrind"]
        top = [function for entry in functions for function in entry.get("top_functions", [])][:10]
        lines.append("- **Fulmar callgrind functions (instruction counts):** " + md(json.dumps(top, sort_keys=True)) + ".")
        lines.append("")
    for name, entry in sorted(item["contenders"].items()):
        if entry["invalid_samples"]:
            lines.append(f'- **{md(name)} excluded samples:** {md(json.dumps(entry["invalid_samples"], sort_keys=True))}')
        for kind, diagnostics in entry["diagnostics"].items():
            if not diagnostics:
                lines.append(f'- **{md(name)} {kind}:** unavailable.')
            else:
                failures = [diag for diag in diagnostics if diag.get("status") not in ("ok", "success", "passed")]
                if failures:
                    lines.append(f'- **{md(name)} {kind} unavailable or failed:** {md(json.dumps(failures, sort_keys=True))}')
    if item["failures"]:
        lines.append(f'- **Failures:** {md(json.dumps(item["failures"], sort_keys=True))}')
    if item["omissions"]:
        lines.append(f'- **Omissions:** {md(json.dumps(item["omissions"], sort_keys=True))}')
    lines.append("")
    return lines


def render(observations, errors):
    hosts, rows = collate(observations)
    lines = ["# Suite 8: sockets", "", "Rank uses median saturated user + system CPU time per exchange. Each rank and ratio is calculated on one runner; CPU columns never pool raw times across machines or builds. The factor is Fulmar CPU time divided by the best available rival's CPU time.", ""]
    if hosts:
        headers = []
        for arch, cpu, sha, toolchain in hosts:
            digest = hashlib.sha256(toolchain.encode()).hexdigest()[:8]
            headers.append(f"{cpu} ({arch}; {sha[:12]}; toolchain {digest})")
        lines.append("| Workload | Family | " + " | ".join(md(header) for header in headers) + " |")
        lines.append("|---|---|" + "---|" * len(headers))
        for row in rows:
            cells = []
            for host in hosts:
                results = row["cells"][canonical(host)]
                labels = []
                for result in sorted(results, key=lambda item: (str(item["run"].get("slot")), item["source"])):
                    slot = result["run"].get("slot") or result["run"].get("runner") or result["source"]
                    comparison = result["comparison"]
                    if comparison:
                        if comparison.get("metric") == "idle_pss_bytes_per_connection":
                            kib = comparison["fulmar_bytes_per_connection"] / 1024
                            factor = f'{comparison["factor"]:.2f}×' if numeric(comparison.get("factor")) else "—"
                            label = f'#{comparison["rank"]}/{comparison["ranked"]}, {kib:.2f} KiB/conn ({comparison["best_rival"]} {factor})'
                        else:
                            label = f'#{comparison["rank"]}/{comparison["ranked"]}, {comparison["best_rival"]} {comparison["factor"]:.2f}×'
                    else:
                        label = "unranked"
                    labels.append(f'{md(slot)}: {md(label)}')
                cells.append("<br>".join(labels) if labels else "—")
            lines.append(f'| {md(row["label"])} | {md(row["family"])} | ' + " | ".join(cells) + " |")
        lines.append("")
    else:
        lines.extend(["No usable result files were found.", ""])
    if errors:
        lines.extend(["## Input errors", ""])
        lines.extend(f'- `{md(entry["source"])}`: {md(entry["error"])}' for entry in errors)
        lines.append("")
    lines.extend(["## Per-runner measurements and diagnostics", ""])
    for item in sorted(observations, key=lambda item: (str(item["case"].get("id")), item["family"], item["source"])):
        lines.extend(details(item))
    return "\n".join(lines).rstrip() + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="directory containing per-case result.json files")
    parser.add_argument("--output", type=Path, required=True, help="directory for summary.md and summary.json")
    args = parser.parse_args(argv)
    root = args.input.resolve()
    if not root.is_dir():
        parser.error("--input must be an existing directory")
    observations, errors = [], []
    for path in sorted(root.rglob("result.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"), parse_constant=lambda value: (_ for _ in ()).throw(ValueError(f"invalid JSON constant {value}")))
            found, invalid = analyze(data, path, root)
            observations.extend(found)
            errors.extend({"source": str(path.relative_to(root)), "error": issue} for issue in invalid)
        except (OSError, UnicodeError, ValueError, TypeError) as exc:
            errors.append({"source": str(path.relative_to(root)), "error": str(exc)})
    for path in sorted(root.rglob("infrastructure.json")):
        source = str(path.relative_to(root))
        try:
            marker = json.loads(path.read_text(encoding="utf-8"), parse_constant=lambda value: (_ for _ in ()).throw(ValueError(f"invalid JSON constant {value}")))
            if not isinstance(marker, dict):
                raise ValueError("infrastructure marker is not an object")
            missing = marker.get("missing_cases")
            if not isinstance(missing, list) or any(not isinstance(case, str) or not case for case in missing):
                raise ValueError("infrastructure marker has invalid missing_cases")
            if not isinstance(marker.get("slot"), str) or not isinstance(marker.get("group"), str):
                raise ValueError("infrastructure marker has invalid slot or group")
            description = (f'infrastructure failure: slot {marker["slot"]}, group {marker["group"]}, '
                           f'missing cases: {", ".join(missing) or "none specified"}; '
                           f'{marker.get("error") or "runner did not produce results"}')
            if marker.get("run_id"):
                description += f'; run: {marker["run_id"]}'
            if marker.get("stage"):
                description += f'; stage: {marker["stage"]}'
            errors.append({"source": source, "kind": "infrastructure", "error": description,
                           "slot": marker["slot"], "group": marker["group"], "run_id": marker.get("run_id"),
                           "missing_cases": missing, "stage": marker.get("stage")})
        except (OSError, UnicodeError, ValueError, TypeError) as exc:
            errors.append({"source": source, "kind": "infrastructure", "error": str(exc)})
    if not observations and not errors:
        errors.append({"source": ".", "error": "no result.json files found"})
    markdown = render(observations, errors)
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "summary.md").write_text(markdown, encoding="utf-8")
    (args.output / "summary.json").write_text(json.dumps({"schema_version": 1, "observations": observations,
                                                          "input_errors": errors}, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    print(f"wrote {args.output / 'summary.md'} and {args.output / 'summary.json'}")
    return 0 if observations else 1


if __name__ == "__main__":
    raise SystemExit(main())
