#!/usr/bin/env python3
"""Combine, validate, and render cross-CPU HTTP ecosystem benchmark results.

Run by `.github/workflows/ecosystem-bench.yml` after the isolated benchmark
binaries (`bench-h1`, `bench-h1-swar`, `bench-httparse-scalar`,
`bench-semantics`, `bench-qpack`) emit timing and allocation JSON files.
Python 3.9+ stdlib only; `--selftest` verifies combination, grouping, ranking,
cross-CPU matrix rendering, and fail-closed refusal checks on synthetic fixtures.
"""

from __future__ import annotations

import argparse
import copy
import json
import math
import os
import re
import sys
import tempfile
from collections import defaultdict
from statistics import median
from typing import Any

MIN_VALID_NS = 1e-9
MIN_VALID_ROUND_MS = 20.0
MIN_ROUND_MS_TOL = 0.002

HOST_REQUIRED_FIELDS = (
    "os",
    "arch",
    "cpu_model",
    "cpu_family",
    "cpu_model_id",
    "hypervisor",
    "best_isa",
    "isa_features",
    "rustc_version",
    "git_sha",
    "runner_slot",
)

TIME_ROW_REQUIRED = (
    "suite_id",
    "workload_id",
    "workload_label",
    "operation_group",
    "contender_id",
    "input_bytes",
    "implementation",
    "is_fulmar",
    "fulmar_variant",
    "is_reference_floor",
    "scope_note",
    "rounds",
    "iters_per_round",
    "median_ns",
    "min_ns",
    "max_ns",
    "mean_ns",
    "cv_pct",
    "throughput_mib_s",
    "min_round_ms",
    "target_met",
    "round_ids",
    "round_ns",
)

ALLOC_ROW_REQUIRED = (
    "suite_id",
    "workload_id",
    "operation_group",
    "contender_id",
    "implementation",
    "ops",
    "allocs_per_op",
    "bytes_per_op",
    "peak_bytes",
)

SUITE_TITLES: dict[str, str] = {
    "suite1": "Suite 1 — HTTP/1.1 Request & Response Head Parsing",
    "suite2": "Suite 2 — HTTP/1.1 Chunked Transfer-Encoding Decoding",
    "suite3": "Suite 3 — HTTP/1.1 Outbound Head Encoding",
    "suite4": "Suite 4 — HTTP Semantics (`http-semantics` vs Ecosystem)",
    "suite5": "Suite 5 — HTTP/3 QPACK Static-Table Decoding",
}

GROUP_DISPLAY_SUFFIX: dict[str, str] = {
    "head_parse_walk": "",
    "head_parse_only": "parse-only (ref)",
    "head_parse_exchange": "stateful client exchange",
    "head_parse_exchange_head_only": "stateful client exchange, head-only",
    "keep_alive_exchange": "",
    "chunked_size_line": "size-line",
    "chunked_raw_body": "raw body",
    "chunked_full_request": "full POST+body",
    "head_encode": "",
    "head_encode_exchange": "stateful server exchange",
    "media_type": "",
    "accept_list": "",
    "http_date": "",
    "multipart": "",
    "field_value_validate": "",
    "qpack_decode": "",
}

GROUP_SORT_ORDER: dict[str, int] = {
    "head_parse_walk": 0,
    "head_parse_only": 1,
    "head_parse_exchange": 2,
    "head_parse_exchange_head_only": 3,
    "keep_alive_exchange": 0,
    "chunked_size_line": 0,
    "chunked_raw_body": 1,
    "chunked_full_request": 2,
    "head_encode": 0,
    "head_encode_exchange": 1,
    "media_type": 0,
    "accept_list": 0,
    "http_date": 0,
    "multipart": 0,
    "field_value_validate": 0,
    "qpack_decode": 0,
}

# Secondary reference groups shown in Section 4 (ranked only within themselves)
# but excluded from the Section 2 headline win matrix so parse-only scans and
# stateful client exchanges never mix with standalone head parsers.
HEADLINE_EXCLUDED_GROUPS = {
    "head_parse_only",
    "head_parse_exchange",
    "head_parse_exchange_head_only",
}

LOCK_CRATES_OF_INTEREST = {
    "h1-proto",
    "http-semantics",
    "h3-proto",
    "memspan",
    "verilith-http",
    "thhp",
    "httparse",
    "simoom-http1",
    "picohttpparser-sys",
    "httpcodec",
    "bytecodec",
    "trillium-http",
    "chunked_transfer",
    "http",
    "bytes",
    "mime",
    "mediatype",
    "httpdate",
    "multer",
    "h3",
    "qpack",
}

ISA_SORT_ORDER = {
    "avx512": 0,
    "avx512-basic": 1,
    "avx2": 2,
    "sse4.2": 3,
    "sse2": 4,
    "neon": 5,
    "scalar": 6,
}

ARCH_SORT_ORDER = {
    "x86_64": 0,
    "aarch64": 1,
}

OS_SORT_ORDER = {
    "linux": 0,
    "macos": 1,
}


def die(message: str) -> None:
    print(f"\n**ecosystem-bench report failed:** {message}\n", file=sys.stderr)
    sys.exit(1)


def require_bool(val: Any, ctx: str) -> bool:
    if type(val) is not bool:
        die(f"{ctx} must be a boolean, got {type(val).__name__}: {val!r}")
    return val


def require_int(val: Any, ctx: str, min_val: int | None = None) -> int:
    if type(val) is not int:
        die(f"{ctx} must be an integer, got {type(val).__name__}: {val!r}")
    if min_val is not None and val < min_val:
        die(f"{ctx} must be >= {min_val}, got {val}")
    return val


def require_finite_float(val: Any, ctx: str, min_val: float | None = None) -> float:
    if type(val) not in (int, float):
        die(f"{ctx} must be a number, got {type(val).__name__}: {val!r}")
    f = float(val)
    if not math.isfinite(f):
        die(f"{ctx} must be finite, got {val!r}")
    if min_val is not None and f < min_val:
        die(f"{ctx} must be >= {min_val}, got {f}")
    return f


def require_str(val: Any, ctx: str, nonempty: bool = False) -> str:
    if type(val) is not str:
        die(f"{ctx} must be a string, got {type(val).__name__}: {val!r}")
    if nonempty and not val.strip():
        die(f"{ctx} must be a non-empty string")
    return val


def validate_version_map(raw: Any, ctx: str, require_nonempty: bool = True) -> dict[str, str]:
    if not isinstance(raw, dict):
        die(f"{ctx} must be a JSON object")
    out: dict[str, str] = {}
    for k, v in raw.items():
        ks = require_str(k, f"{ctx} key", nonempty=True)
        vs = require_str(v, f"{ctx}[{ks}]", nonempty=True)
        out[ks] = vs
    if require_nonempty and not out:
        die(f"{ctx} must not be empty")
    return out


def read_json(path: str) -> dict[str, Any]:
    if not os.path.isfile(path):
        die(f"file does not exist: `{path}`")
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        die(f"cannot read JSON `{path}`: {exc}")
    if not isinstance(data, dict):
        die(f"`{path}` top-level JSON is not an object")
    return data


def compute_throughput(input_bytes: int, median_ns: float, ctx: str) -> float:
    if input_bytes == 0:
        return 0.0
    seconds = median_ns * 1e-9
    if seconds <= 0.0 or not math.isfinite(seconds):
        die(f"{ctx} median_ns ({median_ns}) is too small for throughput calculation")
    mib_s = (input_bytes / (1024.0 * 1024.0)) / seconds
    if not math.isfinite(mib_s):
        die(f"{ctx} throughput is non-finite for median_ns={median_ns}")
    return mib_s


def compute_stats_from_samples(samples: list[float]) -> tuple[float, float, float, float, float]:
    ordered = sorted(samples)
    med = float(median(ordered))
    mn = ordered[0]
    mx = ordered[-1]
    mean_v = sum(ordered) / len(ordered)
    var = sum((x - mean_v) ** 2 for x in ordered) / len(ordered)
    cv = (math.sqrt(var) / mean_v) * 100.0 if mean_v > 0.0 else 0.0
    return med, mn, mx, mean_v, cv


def stat_tol(val: float) -> float:
    # Rust prints timings with 4 decimal places (`:.4f`, max rounding error 5e-5).
    return max(5e-4, 1e-6 * abs(val))


def validate_host(host: Any, path: str) -> dict[str, str]:
    if not isinstance(host, dict):
        die(f"`{path}` missing `host` object")
    out: dict[str, str] = {}
    for field in HOST_REQUIRED_FIELDS:
        val = host.get(field)
        if type(val) is not str:
            die(f"`{path}` host.{field} must be a string, got {val!r}")
        if field in ("os", "arch", "cpu_model", "best_isa", "runner_slot", "git_sha", "rustc_version"):
            if not val.strip():
                die(f"`{path}` host.{field} is empty")
        out[field] = val
    return out


def validate_time_row(row: Any, path: str, idx: int) -> dict[str, Any]:
    ctx = f"`{path}` rows[{idx}]"
    if not isinstance(row, dict):
        die(f"{ctx} is not a JSON object")
    for field in TIME_ROW_REQUIRED:
        if field not in row or row[field] is None:
            die(f"{ctx} lacks required field `{field}`")

    suite_id = require_str(row["suite_id"], f"{ctx}.suite_id", nonempty=True)
    workload_id = require_str(row["workload_id"], f"{ctx}.workload_id", nonempty=True)
    workload_label = require_str(row["workload_label"], f"{ctx}.workload_label", nonempty=True)
    op_group = require_str(row["operation_group"], f"{ctx}.operation_group", nonempty=True)
    contender_id = require_str(row["contender_id"], f"{ctx}.contender_id", nonempty=True)
    input_bytes = require_int(row["input_bytes"], f"{ctx}.input_bytes", min_val=0)
    impl = require_str(row["implementation"], f"{ctx}.implementation", nonempty=True)
    is_fulmar = require_bool(row["is_fulmar"], f"{ctx}.is_fulmar")
    fulmar_variant = require_str(row["fulmar_variant"], f"{ctx}.fulmar_variant")
    is_floor = require_bool(row["is_reference_floor"], f"{ctx}.is_reference_floor")
    scope_note = require_str(row["scope_note"], f"{ctx}.scope_note")

    if is_fulmar != (contender_id == "fulmar"):
        die(
            f"{ctx} ({impl}) inconsistent is_fulmar={is_fulmar} vs contender_id={contender_id!r}"
        )

    rounds = require_int(row["rounds"], f"{ctx}.rounds", min_val=1)
    iters = require_int(row["iters_per_round"], f"{ctx}.iters_per_round", min_val=1)
    supplied_med = require_finite_float(row["median_ns"], f"{ctx}.median_ns", min_val=MIN_VALID_NS)
    supplied_min = require_finite_float(row["min_ns"], f"{ctx}.min_ns", min_val=MIN_VALID_NS)
    supplied_max = require_finite_float(row["max_ns"], f"{ctx}.max_ns", min_val=MIN_VALID_NS)
    supplied_mean = require_finite_float(row["mean_ns"], f"{ctx}.mean_ns", min_val=MIN_VALID_NS)
    supplied_cv = require_finite_float(row["cv_pct"], f"{ctx}.cv_pct", min_val=0.0)
    supplied_mib = require_finite_float(row["throughput_mib_s"], f"{ctx}.throughput_mib_s", min_val=0.0)
    min_round_ms = require_finite_float(row["min_round_ms"], f"{ctx}.min_round_ms", min_val=1e-9)
    target_met = require_bool(row["target_met"], f"{ctx}.target_met")

    if target_met and min_round_ms < MIN_VALID_ROUND_MS - MIN_ROUND_MS_TOL:
        die(
            f"{ctx} ({impl}) target_met=true contradicts min_round_ms={min_round_ms} "
            f"(< {MIN_VALID_ROUND_MS} ms)"
        )
    if (not target_met) and min_round_ms > MIN_VALID_ROUND_MS + MIN_ROUND_MS_TOL:
        die(
            f"{ctx} ({impl}) target_met=false contradicts min_round_ms={min_round_ms} "
            f"(> {MIN_VALID_ROUND_MS} ms)"
        )

    raw_round_ids = row["round_ids"]
    if not isinstance(raw_round_ids, list) or len(raw_round_ids) != rounds:
        die(f"{ctx}.round_ids must be a list of length {rounds}")
    round_ids = [
        require_int(rid, f"{ctx}.round_ids[{ri}]", min_val=0)
        for ri, rid in enumerate(raw_round_ids)
    ]
    if len(set(round_ids)) != len(round_ids):
        die(f"{ctx} ({impl}) contains duplicate round_ids: {round_ids}")

    raw_samples = row["round_ns"]
    if not isinstance(raw_samples, list) or len(raw_samples) != rounds:
        die(f"{ctx}.round_ns must be a list of length {rounds}")
    samples = [
        require_finite_float(s, f"{ctx}.round_ns[{si}]", min_val=MIN_VALID_NS)
        for si, s in enumerate(raw_samples)
    ]

    calc_med, calc_min, calc_max, calc_mean, calc_cv = compute_stats_from_samples(samples)
    if supplied_min > supplied_med + stat_tol(calc_med) or supplied_med > supplied_max + stat_tol(calc_max):
        die(f"{ctx} ({impl}) unordered timings min={supplied_min} med={supplied_med} max={supplied_max}")
    if abs(calc_med - supplied_med) > stat_tol(calc_med):
        die(f"{ctx} ({impl}) median_ns={supplied_med} inconsistent with round_ns median={calc_med}")
    if abs(calc_min - supplied_min) > stat_tol(calc_min):
        die(f"{ctx} ({impl}) min_ns={supplied_min} inconsistent with round_ns min={calc_min}")
    if abs(calc_max - supplied_max) > stat_tol(calc_max):
        die(f"{ctx} ({impl}) max_ns={supplied_max} inconsistent with round_ns max={calc_max}")
    if abs(calc_mean - supplied_mean) > stat_tol(calc_mean):
        die(f"{ctx} ({impl}) mean_ns={supplied_mean} inconsistent with round_ns mean={calc_mean}")
    cv_tol = max(2e-3, 1e-4 * max(1.0, calc_cv))
    if abs(calc_cv - supplied_cv) > cv_tol:
        die(f"{ctx} ({impl}) cv_pct={supplied_cv} inconsistent with round_ns cv={calc_cv:.4f}")

    calc_mib = compute_throughput(input_bytes, calc_med, ctx)
    mib_tol = max(0.05, 1e-4 * max(1.0, calc_mib))
    if abs(calc_mib - supplied_mib) > mib_tol:
        die(f"{ctx} ({impl}) throughput_mib_s={supplied_mib} inconsistent with {calc_mib:.2f}")

    # Always return sample-derived statistics so rounded summary fields cannot perturb ranks.
    return {
        "suite_id": suite_id,
        "workload_id": workload_id,
        "workload_label": workload_label,
        "operation_group": op_group,
        "contender_id": contender_id,
        "input_bytes": input_bytes,
        "implementation": impl,
        "is_fulmar": is_fulmar,
        "fulmar_variant": fulmar_variant,
        "is_reference_floor": is_floor,
        "scope_note": scope_note,
        "rounds": rounds,
        "iters_per_round": iters,
        "median_ns": calc_med,
        "min_ns": calc_min,
        "max_ns": calc_max,
        "mean_ns": calc_mean,
        "cv_pct": calc_cv,
        "throughput_mib_s": calc_mib,
        "min_round_ms": min_round_ms,
        "target_met": target_met,
        "round_ids": round_ids,
        "round_ns": samples,
    }


def validate_alloc_row(row: Any, path: str, idx: int) -> dict[str, Any]:
    ctx = f"`{path}` alloc rows[{idx}]"
    if not isinstance(row, dict):
        die(f"{ctx} is not a JSON object")
    for field in ALLOC_ROW_REQUIRED:
        if field not in row or row[field] is None:
            die(f"{ctx} lacks required field `{field}`")
    suite_id = require_str(row["suite_id"], f"{ctx}.suite_id", nonempty=True)
    workload_id = require_str(row["workload_id"], f"{ctx}.workload_id", nonempty=True)
    op_group = require_str(row["operation_group"], f"{ctx}.operation_group", nonempty=True)
    contender_id = require_str(row["contender_id"], f"{ctx}.contender_id", nonempty=True)
    impl = require_str(row["implementation"], f"{ctx}.implementation", nonempty=True)
    ops = require_int(row["ops"], f"{ctx}.ops", min_val=1)
    allocs = require_finite_float(row["allocs_per_op"], f"{ctx}.allocs_per_op", min_val=0.0)
    bpo = require_finite_float(row["bytes_per_op"], f"{ctx}.bytes_per_op", min_val=0.0)
    peak = require_int(row["peak_bytes"], f"{ctx}.peak_bytes", min_val=0)
    return {
        "suite_id": suite_id,
        "workload_id": workload_id,
        "operation_group": op_group,
        "contender_id": contender_id,
        "implementation": impl,
        "ops": ops,
        "allocs_per_op": allocs,
        "bytes_per_op": bpo,
        "peak_bytes": peak,
    }


def parse_single_lockfile(path: str) -> dict[str, str]:
    """Extract tracked crate versions from one Cargo.lock, failing on ambiguous duplicates."""
    if not os.path.isfile(path):
        die(f"lockfile does not exist: `{path}`")
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.readlines()
    except OSError as exc:
        die(f"cannot read lockfile `{path}`: {exc}")

    pkg_re = re.compile(r"^\[\[package\]\]\s*$")
    kv_re = re.compile(r'^([a-zA-Z0-9_-]+)\s*=\s*"([^"]*)"\s*$')
    versions: dict[str, str] = {}
    cur: dict[str, str] = {}

    def flush() -> None:
        name = cur.get("name", "")
        ver = cur.get("version", "")
        src = cur.get("source", "")
        if name in LOCK_CRATES_OF_INTEREST and ver:
            label = ver
            if src.startswith("git+") and "#" in src:
                rev = src.rsplit("#", 1)[1][:12]
                label = f"{ver} (git {rev})"
            if name in versions and versions[name] != label:
                die(
                    f"ambiguous duplicate versions for `{name}` in `{path}`: "
                    f"{versions[name]!r} vs {label!r}"
                )
            versions[name] = label

    for line in lines:
        if pkg_re.match(line):
            flush()
            cur = {}
            continue
        m = kv_re.match(line.strip())
        if m:
            cur[m.group(1)] = m.group(2)
    flush()
    return versions


def parse_lockfile_spec(spec: str) -> tuple[str | None, str]:
    """Parse either `<binary>=<path>` or `<path>` (inferring binary from parent dir)."""
    if "=" in spec and not os.path.isfile(spec):
        binary, path = spec.split("=", 1)
        if not binary.strip():
            die(f"empty binary name in --lockfile `{spec}`")
        return binary.strip(), path
    parent_name = os.path.basename(os.path.dirname(os.path.abspath(spec)))
    if parent_name.startswith("bench-"):
        return parent_name, spec
    return None, spec


def combine_slot(
    time_paths: list[str],
    alloc_paths: list[str],
    lock_specs: list[str],
    out_path: str,
    expected_rounds: int | None = None,
) -> dict[str, Any]:
    """Merge per-binary time (including multi-round files) and alloc JSONs for one slot."""
    if not time_paths:
        die("--combine-slot requires at least one --time JSON")
    if not alloc_paths:
        die("--combine-slot requires at least one --alloc JSON")
    if expected_rounds is not None and expected_rounds < 1:
        die(f"--expected-rounds must be >= 1, got {expected_rounds}")

    host_ref: dict[str, str] | None = None
    binary_time_versions: dict[str, dict[str, str]] = {}
    time_binaries_keys: dict[str, list[set[tuple[str, str, str, str, str]]]] = defaultdict(list)
    pooled_time: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
    pooled_order: list[tuple[str, str, str, str, str]] = []

    for tp in time_paths:
        doc = read_json(tp)
        if doc.get("mode") != "time":
            die(f"`{tp}` expected mode `time`, got {doc.get('mode')!r}")
        binary = require_str(doc.get("binary"), f"`{tp}`.binary", nonempty=True)
        host = validate_host(doc.get("host"), tp)
        if host_ref is None:
            host_ref = host
        elif host != host_ref:
            die(f"host/build identity mismatch in time file `{tp}`: {host} != {host_ref}")

        cv_map = validate_version_map(doc.get("crate_versions"), f"`{tp}`.crate_versions")
        if binary in binary_time_versions:
            if binary_time_versions[binary] != cv_map:
                die(
                    f"crate_versions mismatch across round files for binary `{binary}` "
                    f"(`{tp}`): {cv_map} != {binary_time_versions[binary]}"
                )
        else:
            binary_time_versions[binary] = cv_map

        raw_rows = doc.get("rows")
        if not isinstance(raw_rows, list):
            die(f"`{tp}` `rows` must be a list")
        file_keys: set[tuple[str, str, str, str, str]] = set()
        for idx, r in enumerate(raw_rows):
            vr = validate_time_row(r, tp, idx)
            rkey = (
                binary,
                vr["suite_id"],
                vr["workload_id"],
                vr["operation_group"],
                vr["implementation"],
            )
            if rkey in file_keys:
                die(f"`{tp}` has duplicate time row {rkey}")
            file_keys.add(rkey)
            if rkey not in pooled_time:
                entry = copy.deepcopy(vr)
                entry["binary"] = binary
                entry["round_map"] = dict(zip(vr["round_ids"], vr["round_ns"]))
                pooled_time[rkey] = entry
                pooled_order.append(rkey)
            else:
                existing = pooled_time[rkey]
                for meta_field in (
                    "workload_label",
                    "contender_id",
                    "input_bytes",
                    "is_fulmar",
                    "fulmar_variant",
                    "is_reference_floor",
                    "scope_note",
                ):
                    if existing[meta_field] != vr[meta_field]:
                        die(
                            f"metadata mismatch pooling `{tp}` row {rkey} field `{meta_field}`: "
                            f"{vr[meta_field]!r} != {existing[meta_field]!r}"
                        )
                rmap: dict[int, float] = existing["round_map"]
                for rid, sample in zip(vr["round_ids"], vr["round_ns"]):
                    if rid in rmap:
                        die(
                            f"duplicate or overlapping round_id {rid} for {rkey} in `{tp}`"
                        )
                    rmap[rid] = sample
                existing["iters_per_round"] = min(
                    existing["iters_per_round"], vr["iters_per_round"]
                )
                existing["min_round_ms"] = min(existing["min_round_ms"], vr["min_round_ms"])
                existing["target_met"] = existing["target_met"] and vr["target_met"]
        time_binaries_keys[binary].append(file_keys)

    for binary, key_sets in time_binaries_keys.items():
        ref_set = key_sets[0]
        for idx, ks in enumerate(key_sets[1:], 1):
            if ks != ref_set:
                missing = sorted(ref_set - ks)
                extra = sorted(ks - ref_set)
                die(
                    f"incomplete round file #{idx} for binary `{binary}`: "
                    f"missing={missing[:3]} extra={extra[:3]}"
                )

    if not pooled_order:
        die("no benchmark rows present in --time files")

    # Enforce identical round_id coverage across EVERY row and participating binary.
    ref_round_ids: tuple[int, ...] | None = None
    expected_set = set(range(expected_rounds)) if expected_rounds is not None else None
    for rkey in pooled_order:
        rids = tuple(sorted(pooled_time[rkey]["round_map"].keys()))
        if expected_set is not None and set(rids) != expected_set:
            die(
                f"row {rkey} round_ids {list(rids)} do not cover expected 0..{expected_rounds - 1}"
            )
        if ref_round_ids is None:
            ref_round_ids = rids
        elif rids != ref_round_ids:
            die(
                f"unequal round coverage across rows/binaries: {rkey} has round_ids "
                f"{list(rids)} != {list(ref_round_ids)}"
            )

    assert host_ref is not None
    alloc_by_key: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
    alloc_binaries: set[str] = set()
    for ap in alloc_paths:
        doc = read_json(ap)
        if doc.get("mode") != "alloc":
            die(f"`{ap}` expected mode `alloc`, got {doc.get('mode')!r}")
        binary = require_str(doc.get("binary"), f"`{ap}`.binary", nonempty=True)
        if binary in alloc_binaries:
            die(f"duplicate alloc JSON for binary `{binary}` (`{ap}`)")
        alloc_binaries.add(binary)
        host = validate_host(doc.get("host"), ap)
        if host != host_ref:
            die(f"host/build identity mismatch in alloc file `{ap}`: {host} != {host_ref}")

        alloc_cv = validate_version_map(doc.get("crate_versions"), f"`{ap}`.crate_versions")
        if binary not in binary_time_versions:
            die(f"alloc JSON `{ap}` binary `{binary}` has no matching --time JSON")
        if alloc_cv != binary_time_versions[binary]:
            die(
                f"crate_versions mismatch between time and alloc for binary `{binary}` "
                f"(`{ap}`): {alloc_cv} != {binary_time_versions[binary]}"
            )

        raw_rows = doc.get("rows")
        if not isinstance(raw_rows, list):
            die(f"`{ap}` `rows` must be a list")
        for idx, r in enumerate(raw_rows):
            vr = validate_alloc_row(r, ap, idx)
            rkey = (
                binary,
                vr["suite_id"],
                vr["workload_id"],
                vr["operation_group"],
                vr["implementation"],
            )
            if rkey in alloc_by_key:
                die(f"`{ap}` has duplicate alloc row {rkey}")
            alloc_by_key[rkey] = vr

    if set(time_binaries_keys.keys()) != alloc_binaries:
        die(
            f"binary mismatch between time ({sorted(time_binaries_keys.keys())}) "
            f"and alloc ({sorted(alloc_binaries)})"
        )

    time_keys = set(pooled_time.keys())
    alloc_keys = set(alloc_by_key.keys())
    if time_keys != alloc_keys:
        missing_alloc = sorted(time_keys - alloc_keys)
        extra_alloc = sorted(alloc_keys - time_keys)
        die(
            f"row bijection mismatch between time and alloc: "
            f"missing_alloc={missing_alloc[:3]} extra_alloc={extra_alloc[:3]}"
        )

    # Resolve per-binary versions and enforce cross-lockfile consistency.
    binary_versions: dict[str, dict[str, str]] = {
        b: dict(sorted(v.items())) for b, v in binary_time_versions.items()
    }
    lock_summary: dict[str, str] = {}
    seen_lock_binaries: set[str] = set()
    for spec in lock_specs:
        lock_bin, lock_path = parse_lockfile_spec(spec)
        lv = parse_single_lockfile(lock_path)
        if lock_bin is not None:
            if lock_bin in seen_lock_binaries:
                die(f"duplicate --lockfile for binary `{lock_bin}`")
            seen_lock_binaries.add(lock_bin)
            if lock_bin in binary_versions:
                merged_bv = dict(binary_versions[lock_bin])
                merged_bv.update(lv)
                binary_versions[lock_bin] = dict(sorted(merged_bv.items()))
        for ck, cv in lv.items():
            if ck in lock_summary and lock_summary[ck] != cv:
                die(
                    f"conflicting resolved version for crate `{ck}` across lockfiles "
                    f"(`{lock_path}`): {cv!r} != {lock_summary[ck]!r}"
                )
            lock_summary[ck] = cv

    crate_versions: dict[str, str] = {}
    for b in sorted(binary_time_versions.keys()):
        for ck, cv in binary_time_versions[b].items():
            if ck in crate_versions and crate_versions[ck] != cv:
                die(
                    f"conflicting crate_versions for `{ck}` across binaries: "
                    f"{cv!r} != {crate_versions[ck]!r}"
                )
            crate_versions[ck] = cv
    crate_versions.update(lock_summary)

    merged_rows: list[dict[str, Any]] = []
    for rkey in pooled_order:
        tr = pooled_time[rkey]
        ar = alloc_by_key[rkey]
        if tr["contender_id"] != ar["contender_id"]:
            die(
                f"contender_id mismatch for {rkey}: time={tr['contender_id']!r} "
                f"alloc={ar['contender_id']!r}"
            )
        rmap = tr["round_map"]
        ordered_ids = sorted(rmap.keys())
        samples = [rmap[rid] for rid in ordered_ids]
        med_ns, min_ns, max_ns, mean_ns, cv_pct = compute_stats_from_samples(samples)
        mib_s = compute_throughput(tr["input_bytes"], med_ns, str(rkey))
        merged_rows.append(
            {
                "binary": tr["binary"],
                "suite_id": tr["suite_id"],
                "workload_id": tr["workload_id"],
                "workload_label": tr["workload_label"],
                "operation_group": tr["operation_group"],
                "contender_id": tr["contender_id"],
                "input_bytes": tr["input_bytes"],
                "implementation": tr["implementation"],
                "is_fulmar": tr["is_fulmar"],
                "fulmar_variant": tr["fulmar_variant"],
                "is_reference_floor": tr["is_reference_floor"],
                "scope_note": tr["scope_note"],
                "rounds": len(samples),
                "iters_per_round": tr["iters_per_round"],
                "median_ns": round(med_ns, 4),
                "min_ns": round(min_ns, 4),
                "max_ns": round(max_ns, 4),
                "mean_ns": round(mean_ns, 4),
                "cv_pct": round(cv_pct, 3),
                "throughput_mib_s": round(mib_s, 2),
                "min_round_ms": round(tr["min_round_ms"], 3),
                "target_met": tr["target_met"],
                "round_ids": ordered_ids,
                "round_ns": [round(s, 4) for s in samples],
                "ops": ar["ops"],
                "allocs_per_op": round(ar["allocs_per_op"], 4),
                "bytes_per_op": round(ar["bytes_per_op"], 4),
                "peak_bytes": ar["peak_bytes"],
            }
        )

    combined = {
        "schema_version": 3,
        "mode": "slot",
        "host": host_ref,
        "crate_versions": dict(sorted(crate_versions.items())),
        "binary_versions": dict(sorted(binary_versions.items())),
        "rows": merged_rows,
    }
    parent = os.path.dirname(out_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(combined, handle, indent=2, allow_nan=False)
        handle.write("\n")
    return combined


def load_slot(path: str) -> dict[str, Any]:
    doc = read_json(path)
    if doc.get("mode") != "slot":
        die(f"`{path}` expected combined slot JSON (mode `slot`), got {doc.get('mode')!r}")
    host = validate_host(doc.get("host"), path)
    crate_versions = validate_version_map(doc.get("crate_versions"), f"`{path}`.crate_versions")
    raw_bv = doc.get("binary_versions")
    if not isinstance(raw_bv, dict) or not raw_bv:
        die(f"`{path}` missing non-empty `binary_versions` object")
    binary_versions: dict[str, dict[str, str]] = {}
    for bk, bv in raw_bv.items():
        bname = require_str(bk, f"`{path}`.binary_versions key", nonempty=True)
        binary_versions[bname] = validate_version_map(
            bv, f"`{path}`.binary_versions[{bname}]"
        )

    raw_rows = doc.get("rows")
    if not isinstance(raw_rows, list) or not raw_rows:
        die(f"`{path}` has no rows")
    seen: set[tuple[str, str, str, str, str]] = set()
    rows: list[dict[str, Any]] = []
    ref_rids: tuple[int, ...] | None = None
    row_binaries: set[str] = set()
    for idx, r in enumerate(raw_rows):
        vr = validate_time_row(r, path, idx)
        ar = validate_alloc_row(r, path, idx)
        binary = require_str(r.get("binary"), f"`{path}` rows[{idx}].binary", nonempty=True)
        if binary not in binary_versions:
            die(f"`{path}` rows[{idx}] binary `{binary}` absent from binary_versions")
        row_binaries.add(binary)
        rkey = (
            binary,
            vr["suite_id"],
            vr["workload_id"],
            vr["operation_group"],
            vr["implementation"],
        )
        if rkey in seen:
            die(f"`{path}` has duplicate row {rkey}")
        seen.add(rkey)
        rids = tuple(sorted(vr["round_ids"]))
        if ref_rids is None:
            ref_rids = rids
        elif rids != ref_rids:
            die(f"`{path}` unequal round_ids on row {rkey}: {list(rids)} != {list(ref_rids)}")
        merged = dict(vr)
        merged["binary"] = binary
        merged["ops"] = ar["ops"]
        merged["allocs_per_op"] = ar["allocs_per_op"]
        merged["bytes_per_op"] = ar["bytes_per_op"]
        merged["peak_bytes"] = ar["peak_bytes"]
        rows.append(merged)

    if set(binary_versions.keys()) != row_binaries:
        die(
            f"`{path}` binary_versions keys {sorted(binary_versions.keys())} "
            f"!= row binaries {sorted(row_binaries)}"
        )

    return {
        "host": host,
        "crate_versions": crate_versions,
        "binary_versions": binary_versions,
        "rows": rows,
    }


def short_cpu_label(arch: str, os_name: str, cpu_model: str, best_isa: str) -> str:
    clean = re.sub(r"\s+", " ", cpu_model).strip()
    clean = re.sub(r"\bCPU\b", "", clean)
    clean = re.sub(r"\b\d+-Core Processor\b", "", clean)
    clean = re.sub(r"\s*@\s*[0-9.]+GHz", "", clean)
    clean = re.sub(r"\s+", " ", clean).strip(" ,-")
    if not clean or clean.lower() == "unknown":
        clean = f"{os_name}/{arch}"
    isa_tag = best_isa.upper() if best_isa != "avx512" else "AVX-512"
    if os_name == "macos":
        return f"{clean} (macOS {isa_tag})"
    if arch == "aarch64":
        return f"{clean} (Linux {isa_tag})"
    return f"{clean} ({isa_tag})"


def short_comp_name(impl: str) -> str:
    if impl.startswith("verilith-http"):
        return "verilith"
    if impl.startswith("thhp"):
        return "thhp"
    if impl.startswith("simoom-http1"):
        return "simoom"
    if impl.startswith("picohttpparser-sys"):
        return "pico"
    if impl.startswith("httparse scalar/SWAR"):
        return "httparse-swar"
    if impl.startswith("httparse::parse_chunk_size scalar"):
        return "httparse-swar"
    if impl.startswith("httparse"):
        return "httparse"
    if impl.startswith("httpcodec"):
        return "httpcodec"
    if impl.startswith("trillium-http"):
        return "trillium"
    if impl.startswith("chunked_transfer"):
        return "chunked_xfer"
    if impl.startswith("http::Request"):
        return "http"
    if impl.startswith("mime::"):
        return "mime"
    if impl.startswith("mediatype::"):
        return "mediatype"
    if impl.startswith("httpdate"):
        return "httpdate"
    if impl.startswith("multer::"):
        return "multer"
    if impl.startswith("h3::qpack"):
        return "h3"
    if impl.startswith("qpack::"):
        return "qpack"
    return impl.split()[0]


def short_fulmar_tag(row: dict[str, Any]) -> str:
    variant = str(row.get("fulmar_variant", ""))
    if variant == "memspan_relaxed":
        return "memspan"
    if variant == "swar_relaxed":
        return "SWAR"
    if variant == "memspan_strict":
        return "memspan-strict"
    if variant == "swar_strict":
        return "SWAR-strict"
    if variant == "memspan_stateless_chunked":
        return "memspan-chunk"
    if variant == "swar_stateless_chunked":
        return "SWAR-chunk"
    if variant == "memspan_chunk_size":
        return "memspan-sz"
    if variant == "swar_chunk_size":
        return "SWAR-sz"
    if variant in ("memspan", "memspan_keepalive", "memspan_fresh"):
        return "memspan"
    if variant in ("swar", "swar_keepalive", "swar_fresh"):
        return "SWAR"
    return "fulmar"


def group_label_for_workload(workload_label: str, op_group: str) -> str:
    suffix = GROUP_DISPLAY_SUFFIX.get(op_group, op_group)
    if not suffix:
        return workload_label
    return f"{workload_label} [{suffix}]"


def group_sort_key(gkey: tuple[str, str, str, str]) -> tuple[int, int, int, str]:
    arch, os_name, cpu_model, best_isa = gkey
    return (
        ARCH_SORT_ORDER.get(arch, 99),
        OS_SORT_ORDER.get(os_name, 99),
        ISA_SORT_ORDER.get(best_isa, 99),
        cpu_model.lower(),
    )


def immutable_row_meta(r: dict[str, Any]) -> tuple[Any, ...]:
    return (
        r["binary"],
        r["suite_id"],
        r["workload_id"],
        r["workload_label"],
        r["operation_group"],
        r["contender_id"],
        int(r["input_bytes"]),
        bool(r["is_fulmar"]),
        r["fulmar_variant"],
        bool(r["is_reference_floor"]),
        r["scope_note"],
        int(r["rounds"]),
        tuple(sorted(r["round_ids"])),
    )


def merge_slots(slots: list[dict[str, Any]]) -> dict[str, Any]:
    if not slots:
        die("no slot JSONs provided")

    seen_slots: set[str] = set()
    ref_sha = slots[0]["host"]["git_sha"]
    ref_rustc = slots[0]["host"]["rustc_version"]
    ref_crate_versions = slots[0]["crate_versions"]
    ref_binary_versions = slots[0]["binary_versions"]
    ref_row_meta: dict[tuple[str, str, str, str, str], tuple[Any, ...]] | None = None

    fulmar_obs_count = 0
    fulmar_max_allocs = 0.0
    fulmar_max_bytes = 0.0
    fulmar_max_peak = 0
    fulmar_nonzero: list[dict[str, Any]] = []
    low_duration_warnings: list[dict[str, Any]] = []

    for s in slots:
        h = s["host"]
        slot_id = h["runner_slot"]
        if slot_id in seen_slots:
            die(f"duplicate runner_slot `{slot_id}` in merge inputs")
        seen_slots.add(slot_id)
        if h["git_sha"] != ref_sha:
            die(f"git_sha mismatch across slots: `{slot_id}` has {h['git_sha']!r} != {ref_sha!r}")
        if h["rustc_version"] != ref_rustc:
            die(
                f"rustc_version mismatch across slots: `{slot_id}` has "
                f"{h['rustc_version']!r} != {ref_rustc!r}"
            )
        if s["crate_versions"] != ref_crate_versions:
            die(
                f"crate_versions mismatch in slot `{slot_id}`: "
                f"{s['crate_versions']} != {ref_crate_versions}"
            )
        if s["binary_versions"] != ref_binary_versions:
            die(
                f"binary_versions mismatch in slot `{slot_id}`: "
                f"{s['binary_versions']} != {ref_binary_versions}"
            )

        cur_meta: dict[tuple[str, str, str, str, str], tuple[Any, ...]] = {}
        for r in s["rows"]:
            rkey = (
                r["binary"],
                r["suite_id"],
                r["workload_id"],
                r["operation_group"],
                r["implementation"],
            )
            cur_meta[rkey] = immutable_row_meta(r)

        if ref_row_meta is None:
            ref_row_meta = cur_meta
        else:
            if set(cur_meta.keys()) != set(ref_row_meta.keys()):
                missing = sorted(set(ref_row_meta.keys()) - set(cur_meta.keys()))
                extra = sorted(set(cur_meta.keys()) - set(ref_row_meta.keys()))
                die(
                    f"incomplete or mismatched row set in slot `{slot_id}`: "
                    f"missing={missing[:3]} extra={extra[:3]}"
                )
            for rkey, meta in cur_meta.items():
                if meta != ref_row_meta[rkey]:
                    die(
                        f"row metadata drift in slot `{slot_id}` for {rkey}: "
                        f"{meta} != {ref_row_meta[rkey]}"
                    )

        for r in s["rows"]:
            if not r["target_met"]:
                low_duration_warnings.append(
                    {
                        "slot": slot_id,
                        "suite_id": r["suite_id"],
                        "workload_id": r["workload_id"],
                        "operation_group": r["operation_group"],
                        "implementation": r["implementation"],
                        "min_round_ms": r["min_round_ms"],
                    }
                )
            if r["is_fulmar"]:
                fulmar_obs_count += 1
                fulmar_max_allocs = max(fulmar_max_allocs, float(r["allocs_per_op"]))
                fulmar_max_bytes = max(fulmar_max_bytes, float(r["bytes_per_op"]))
                fulmar_max_peak = max(fulmar_max_peak, int(r["peak_bytes"]))
                if (
                    float(r["allocs_per_op"]) > 0.0
                    or float(r["bytes_per_op"]) > 0.0
                    or int(r["peak_bytes"]) > 0
                ):
                    fulmar_nonzero.append(
                        {
                            "slot": slot_id,
                            "suite_id": r["suite_id"],
                            "workload_id": r["workload_id"],
                            "operation_group": r["operation_group"],
                            "implementation": r["implementation"],
                            "allocs_per_op": float(r["allocs_per_op"]),
                            "bytes_per_op": float(r["bytes_per_op"]),
                            "peak_bytes": int(r["peak_bytes"]),
                        }
                    )

    by_cpu: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    op_group_seen: set[tuple[str, str, str]] = set()
    op_group_meta: dict[tuple[str, str, str], tuple[str, int]] = {}
    for s in slots:
        h = s["host"]
        gkey = (h["arch"], h["os"], h["cpu_model"], h["best_isa"])
        by_cpu[gkey].append(s)
        for r in s["rows"]:
            swg = (r["suite_id"], r["workload_id"], r["operation_group"])
            if swg not in op_group_seen:
                op_group_seen.add(swg)
                op_group_meta[swg] = (r["workload_label"], int(r["input_bytes"]))
            else:
                prev_label, prev_bytes = op_group_meta[swg]
                if prev_label != r["workload_label"]:
                    die(
                        f"conflicting workload_label in group {swg}: "
                        f"{r['workload_label']!r} != {prev_label!r}"
                    )
                if (not r["is_reference_floor"]) and prev_bytes != int(r["input_bytes"]) and prev_bytes > 0:
                    die(
                        f"conflicting input_bytes in group {swg}: "
                        f"{r['input_bytes']} != {prev_bytes}"
                    )
                if prev_bytes == 0 and int(r["input_bytes"]) > 0:
                    op_group_meta[swg] = (prev_label, int(r["input_bytes"]))

    op_group_order = sorted(
        (
            (sid, wid, og, op_group_meta[(sid, wid, og)][0], op_group_meta[(sid, wid, og)][1])
            for (sid, wid, og) in op_group_seen
        ),
        key=lambda x: (x[0], x[1], GROUP_SORT_ORDER.get(x[2], 99), x[2]),
    )

    groups_out: list[dict[str, Any]] = []
    for gkey in sorted(by_cpu.keys(), key=group_sort_key):
        arch, os_name, cpu_model, best_isa = gkey
        entries = sorted(by_cpu[gkey], key=lambda e: e["host"]["runner_slot"])
        host0 = entries[0]["host"]
        slot_names = [e["host"]["runner_slot"] for e in entries]

        by_key: dict[tuple[str, str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
        for e in entries:
            for r in e["rows"]:
                by_key[
                    (
                        r["suite_id"],
                        r["workload_id"],
                        r["operation_group"],
                        r["binary"],
                        r["implementation"],
                    )
                ].append(r)

        workloads_data: dict[str, list[dict[str, Any]]] = {}
        for (sid, wid, op_group, _, _) in op_group_order:
            group_key = f"{sid}::{wid}::{op_group}"
            impls = [
                (impl, obs)
                for (s_id, w_id, og, _bin, impl), obs in by_key.items()
                if s_id == sid and w_id == wid and og == op_group
            ]
            agg_rows: list[dict[str, Any]] = []
            for impl, obs in impls:
                ref = obs[0]
                med_ns = float(median(float(o["median_ns"]) for o in obs))
                min_ns = min(float(o["min_ns"]) for o in obs)
                max_ns = max(float(o["max_ns"]) for o in obs)
                cv_pct = float(median(float(o["cv_pct"]) for o in obs))
                input_bytes = int(ref["input_bytes"])
                mib_s = compute_throughput(input_bytes, med_ns, f"{group_key}/{impl}")
                allocs_op = max(float(o["allocs_per_op"]) for o in obs)
                bytes_op = max(float(o["bytes_per_op"]) for o in obs)
                peak_b = max(int(o["peak_bytes"]) for o in obs)
                min_round_ms = min(float(o["min_round_ms"]) for o in obs)
                target_met = all(bool(o["target_met"]) for o in obs)
                agg_rows.append(
                    {
                        "binary": str(ref["binary"]),
                        "suite_id": sid,
                        "workload_id": wid,
                        "workload_label": str(ref["workload_label"]),
                        "operation_group": op_group,
                        "contender_id": str(ref["contender_id"]),
                        "input_bytes": input_bytes,
                        "implementation": impl,
                        "is_fulmar": bool(ref["is_fulmar"]),
                        "fulmar_variant": str(ref["fulmar_variant"]),
                        "is_reference_floor": bool(ref["is_reference_floor"]),
                        "scope_note": str(ref["scope_note"]),
                        "median_ns": med_ns,
                        "min_ns": min_ns,
                        "max_ns": max_ns,
                        "cv_pct": cv_pct,
                        "throughput_mib_s": mib_s,
                        "allocs_per_op": allocs_op,
                        "bytes_per_op": bytes_op,
                        "peak_bytes": peak_b,
                        "min_round_ms": min_round_ms,
                        "target_met": target_met,
                        "runs": len(obs),
                    }
                )
            agg_rows.sort(key=lambda r: (r["median_ns"], r["binary"], r["implementation"]))
            workloads_data[group_key] = agg_rows

        groups_out.append(
            {
                "arch": arch,
                "os": os_name,
                "cpu_model": cpu_model,
                "cpu_family": host0["cpu_family"],
                "cpu_model_id": host0["cpu_model_id"],
                "hypervisor": host0["hypervisor"],
                "best_isa": best_isa,
                "isa_features": host0["isa_features"],
                "rustc_version": host0["rustc_version"],
                "git_sha": host0["git_sha"],
                "runs": len(entries),
                "slots": slot_names,
                "label": short_cpu_label(arch, os_name, cpu_model, best_isa),
                "workloads": workloads_data,
            }
        )

    return {
        "schema_version": 3,
        "total_slots": len(slots),
        "distinct_cpu_models": len(groups_out),
        "git_sha": ref_sha,
        "rustc_version": ref_rustc,
        "crate_versions": dict(sorted(ref_crate_versions.items())),
        "binary_versions": dict(sorted(ref_binary_versions.items())),
        "fulmar_alloc_summary": {
            "observation_count": fulmar_obs_count,
            "all_zero": (
                fulmar_obs_count > 0
                and fulmar_max_allocs == 0.0
                and fulmar_max_bytes == 0.0
                and fulmar_max_peak == 0
            ),
            "max_allocs_per_op": fulmar_max_allocs,
            "max_bytes_per_op": fulmar_max_bytes,
            "max_peak_bytes": fulmar_max_peak,
            "nonzero_observations": fulmar_nonzero,
        },
        "low_duration_warnings": low_duration_warnings,
        "group_order": [
            {
                "suite_id": s,
                "workload_id": wid,
                "operation_group": og,
                "group_key": f"{s}::{wid}::{og}",
                "workload_label": lbl,
                "display_label": group_label_for_workload(lbl, og),
                "input_bytes": sz,
                "in_headline": og not in HEADLINE_EXCLUDED_GROUPS,
            }
            for (s, wid, og, lbl, sz) in op_group_order
        ],
        "groups": groups_out,
    }


def evaluate_group(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute contender-deduplicated competition ranks within one operation group."""
    ranked_rows = [r for r in rows if not r["is_reference_floor"]]
    by_contender: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in ranked_rows:
        by_contender[r["contender_id"]].append(r)

    contender_best: dict[str, dict[str, Any]] = {
        cid: min(crows, key=lambda r: (r["median_ns"], r["binary"], r["implementation"]))
        for cid, crows in by_contender.items()
    }

    contender_rank: dict[str, int] = {
        cid: 1
        + sum(
            1
            for ocid, orow in contender_best.items()
            if orow["median_ns"] < best_row["median_ns"]
        )
        for cid, best_row in contender_best.items()
    }

    best_fulmar = contender_best.get("fulmar")
    comp_bests = [r for cid, r in contender_best.items() if cid != "fulmar"]
    best_comp = (
        min(comp_bests, key=lambda r: (r["median_ns"], r["binary"], r["implementation"]))
        if comp_bests
        else None
    )

    fulmar_rank = contender_rank.get("fulmar")
    fulmar_tied_first = (
        best_fulmar is not None
        and best_comp is not None
        and fulmar_rank == 1
        and best_fulmar["median_ns"] == best_comp["median_ns"]
    )
    fulmar_wins = best_fulmar is not None and best_comp is not None and fulmar_rank == 1

    rank_map: dict[tuple[str, str], str] = {}
    for r in rows:
        rk = (r["binary"], r["implementation"])
        if r["is_reference_floor"]:
            rank_map[rk] = "floor"
        else:
            cid = r["contender_id"]
            best_for_cid = contender_best[cid]
            if (
                r["binary"] == best_for_cid["binary"]
                and r["implementation"] == best_for_cid["implementation"]
            ):
                rank_map[rk] = f"#{contender_rank[cid]}"
            else:
                rank_map[rk] = "alt"

    return {
        "best_fulmar": best_fulmar,
        "best_comp": best_comp,
        "fulmar_rank": fulmar_rank,
        "fulmar_tied_first": fulmar_tied_first,
        "fulmar_wins": fulmar_wins,
        "rank_map": rank_map,
    }


def fmt_ns(ns: float) -> str:
    return f"{ns:,.2f}"


def render_markdown(merged: dict[str, Any]) -> str:
    groups: list[dict[str, Any]] = merged["groups"]
    group_order: list[dict[str, Any]] = merged["group_order"]
    alloc_summary: dict[str, Any] = merged["fulmar_alloc_summary"]
    low_dur: list[dict[str, Any]] = merged["low_duration_warnings"]
    lines: list[str] = []

    if merged["total_slots"] == 1:
        g0 = groups[0]
        lines.append(f"# Fulmar HTTP Ecosystem Benchmark — {g0['label']}")
    else:
        lines.append("# Fulmar Cross-CPU / Cross-Architecture HTTP Ecosystem Benchmark")
    lines.append("")
    lines.append(
        f"- **Total runner slots:** {merged['total_slots']} | "
        f"**Distinct CPU models / ISA tiers:** {merged['distinct_cpu_models']}"
    )
    lines.append(
        f"- **Git SHA:** `{merged['git_sha']}` | **Rustc:** `{merged['rustc_version']}`"
    )
    obs_count = int(alloc_summary["observation_count"])
    if obs_count == 0:
        lines.append(
            "- **Fulmar heap allocations:** unavailable (0 Fulmar observations in input)."
        )
    elif alloc_summary["all_zero"]:
        lines.append(
            f"- **Fulmar heap allocations ({obs_count} underlying observations):** "
            "**`0.00 allocs/op` (`0.00 B/op`, `0 B` peak)** across every slot and workload."
        )
    else:
        lines.append(
            f"- **WARNING — Non-zero Fulmar allocation observed:** "
            f"max `{alloc_summary['max_allocs_per_op']:.2f} allocs/op`, "
            f"`{alloc_summary['max_bytes_per_op']:,.2f} B/op`, "
            f"`{alloc_summary['max_peak_bytes']:,} B` peak "
            f"({len(alloc_summary['nonzero_observations'])} observation(s))."
        )
    if low_dur:
        lines.append(
            f"- **WARNING — Short timing batches:** {len(low_dur)} row observation(s) "
            f"fell below the {MIN_VALID_ROUND_MS:.0f} ms round floor even at the iteration cap."
        )
    lines.append("")

    # 1. Discovered CPU Models Table
    lines.append("## 1. Discovered Runner CPU Models & ISA Tiers")
    lines.append("")
    lines.append(
        "| # | Label | OS | Arch | CPU Model | Best ISA | Family / Model | Hypervisor | Runs | Slots |"
    )
    lines.append("|---:|---|---|---|---|---|---|---|---:|---|")
    for idx, g in enumerate(groups, 1):
        lines.append(
            f"| {idx} | **{g['label']}** | `{g['os']}` | `{g['arch']}` | `{g['cpu_model']}` | "
            f"`{g['best_isa']}` | `{g['cpu_family']}/{g['cpu_model_id']}` | `{g['hypervisor']}` | "
            f"{g['runs']} | `{', '.join(g['slots'])}` |"
        )
    lines.append("")

    # 2. Cross-Architecture / Cross-CPU Headline Matrix
    lines.append("## 2. Cross-Architecture / Cross-CPU Headline Matrix")
    lines.append("")
    lines.append(
        "Each row compares **only equivalent operations within the same `operation_group`** "
        "and ranks **distinct contenders (`contender_id`)** once using their fastest comparable "
        "variant (standard competition ranking: ties share the same `#rank`, `< 1.00x` means "
        "`fulmar` is strictly faster than the fastest non-floor competitor; `parse-only` and "
        "stateful client exchange rows appear in Section 4 under their own sub-tables)."
    )
    lines.append("")
    hdr = "| Workload (Operation Group) | " + " | ".join(g["label"] for g in groups) + " |"
    sep = "|---|" + "|".join("---" for _ in groups) + "|"
    lines.extend([hdr, sep])

    wins_per_group = [0 for _ in groups]
    compared_per_group = [0 for _ in groups]

    for w in group_order:
        if not w["in_headline"]:
            continue
        gkey = w["group_key"]
        dlabel = w["display_label"]
        # Skip standalone-only groups that have no Fulmar rows in any CPU group (shown in Section 4).
        if not any(
            evaluate_group(g["workloads"].get(gkey, []))["best_fulmar"] is not None
            for g in groups
        ):
            continue
        cells: list[str] = []
        for gi, g in enumerate(groups):
            rows = g["workloads"].get(gkey, [])
            if not rows:
                cells.append("—")
                continue
            ev = evaluate_group(rows)
            bf = ev["best_fulmar"]
            bc = ev["best_comp"]
            rank = ev["fulmar_rank"]
            if bf is None:
                cells.append("—")
                continue
            tag = short_fulmar_tag(bf)
            if bc is not None:
                compared_per_group[gi] += 1
                ratio = bf["median_ns"] / bc["median_ns"]
                cname = short_comp_name(bc["implementation"])
                if ev["fulmar_wins"]:
                    wins_per_group[gi] += 1
                    rank_lbl = "**#1 (tie)**" if ev["fulmar_tied_first"] else "**#1**"
                    cells.append(
                        f"{rank_lbl} `{fmt_ns(bf['median_ns'])} ns` ({tag}) — **{ratio:.2f}x** vs `{cname}`"
                    )
                else:
                    cells.append(
                        f"#{rank} `{fmt_ns(bf['median_ns'])} ns` ({tag}) — {ratio:.2f}x vs `{cname}` (`{fmt_ns(bc['median_ns'])}`)"
                    )
            else:
                cells.append(f"`{fmt_ns(bf['median_ns'])} ns` ({tag})")
        lines.append(f"| **{dlabel}** | " + " | ".join(cells) + " |")

    win_cells = [
        f"**{wins_per_group[gi]}/{compared_per_group[gi]} #1**"
        for gi in range(len(groups))
    ]
    lines.append("| **Ecosystem #1 Score** | " + " | ".join(win_cells) + " |")
    lines.append("")

    # 3. memspan vs SWAR Cross-CPU A/B Matrix (for h1-proto pairs)
    ab_pairs = [
        ("suite1::1a_get_browser::head_parse_walk", "memspan_relaxed", "swar_relaxed", "1a `get_browser` Relaxed"),
        ("suite1::1a_get_browser::head_parse_walk", "memspan_strict", "swar_strict", "1a `get_browser` Strict"),
        ("suite1::1b_request_fields::head_parse_walk", "memspan_relaxed", "swar_relaxed", "1b `request_fields` Relaxed"),
        ("suite1::1b_request_fields::head_parse_walk", "memspan_strict", "swar_strict", "1b `request_fields` Strict"),
        ("suite1::1c_response::head_parse_walk", "memspan_relaxed", "swar_relaxed", "1c `response` Relaxed"),
        ("suite1::1c_response::head_parse_walk", "memspan_strict", "swar_strict", "1c `response` Strict"),
        ("suite1::1d_classic_httparse::head_parse_walk", "memspan_relaxed", "swar_relaxed", "1d Classic `httparse` Relaxed"),
        ("suite1::1d_classic_httparse::head_parse_walk", "memspan_strict", "swar_strict", "1d Classic `httparse` Strict"),
        ("suite1::1e_minimal_api_get::head_parse_walk", "memspan_relaxed", "swar_relaxed", "1e Minimal GET Relaxed"),
        ("suite1::1e_minimal_api_get::head_parse_walk", "memspan_strict", "swar_strict", "1e Minimal GET Strict"),
        ("suite1::1f_keep_alive::keep_alive_exchange", "memspan_keepalive", "swar_keepalive", "1f Keep-Alive Reuse"),
        ("suite2::2a_chunked_4k::chunked_raw_body", "memspan_stateless_chunked", "swar_stateless_chunked", "2a Chunked 4 KiB (`parse_chunk`+trailers)"),
        ("suite2::2a_chunked_4k::chunked_size_line", "memspan_chunk_size", "swar_chunk_size", "2a Chunked 4 KiB (`parse_chunk_size`)"),
        ("suite2::2a_chunked_4k::chunked_full_request", "memspan", "swar", "2a Chunked 4 KiB (`Connection::handle`)"),
        ("suite2::2b_chunked_64k::chunked_raw_body", "memspan_stateless_chunked", "swar_stateless_chunked", "2b Chunked 64 KiB (`parse_chunk`+trailers)"),
        ("suite2::2b_chunked_64k::chunked_size_line", "memspan_chunk_size", "swar_chunk_size", "2b Chunked 64 KiB (`parse_chunk_size`)"),
        ("suite2::2b_chunked_64k::chunked_full_request", "memspan", "swar", "2b Chunked 64 KiB (`Connection::handle`)"),
        ("suite3::3a_encode_get_browser::head_encode", "memspan", "swar", "3a Encode `get_browser`"),
        ("suite3::3b_encode_request_fields::head_encode", "memspan", "swar", "3b Encode `request_fields`"),
        ("suite3::3c_encode_response::head_encode_exchange", "memspan", "swar", "3c Encode `response` (stateful exchange)"),
    ]
    ab_rows_rendered: list[str] = []
    for gkey, mv, sv, label in ab_pairs:
        row_cells: list[str] = []
        any_present = False
        for g in groups:
            rows = g["workloads"].get(gkey, [])
            mrow = next((r for r in rows if r["fulmar_variant"] == mv), None)
            srow = next((r for r in rows if r["fulmar_variant"] == sv), None)
            if mrow is not None and srow is not None:
                any_present = True
                m_ns = mrow["median_ns"]
                s_ns = srow["median_ns"]
                delta_pct = ((m_ns - s_ns) / s_ns) * 100.0
                ratio = m_ns / s_ns
                sign = "+" if delta_pct >= 0.0 else ""
                row_cells.append(
                    f"`{fmt_ns(m_ns)}` vs `{fmt_ns(s_ns)}` ({ratio:.2f}x, {sign}{delta_pct:.1f}%)"
                )
            else:
                row_cells.append("—")
        if any_present:
            ab_rows_rendered.append(f"| {label} | " + " | ".join(row_cells) + " |")

    if ab_rows_rendered:
        lines.append("## 3. `h1-proto` `memspan` ON vs Pure SWAR Cross-CPU Matrix")
        lines.append("")
        lines.append(
            "Format: `memspan ns` vs `SWAR ns` (`memspan/SWAR` ratio, `% delta`; negative `%` means `memspan` is faster)."
        )
        lines.append("")
        lines.append("| Workload | " + " | ".join(g["label"] for g in groups) + " |")
        lines.append("|---|" + "|".join("---" for _ in groups) + "|")
        lines.extend(ab_rows_rendered)
        lines.append("")

    # 4. Per-CPU-Model Full Comparison Tables
    lines.append("## 4. Per-CPU-Model Full Comparison Tables")
    lines.append("")
    lines.append(
        "Rank column shows contender-deduplicated competition rank (`#1`, `#2`, ...) on the "
        "fastest variant per `contender_id`, `alt` for secondary variants of the same contender, "
        "and `floor` for unvalidated reference baselines."
    )
    lines.append("")
    for gi, g in enumerate(groups, 1):
        lines.append(
            f"### 4.{gi}. {g['label']} (`{g['cpu_model']}`, {g['runs']} slot(s): `{', '.join(g['slots'])}`)"
        )
        lines.append("")
        lines.append(
            f"- **ISA:** `{g['best_isa']}` (`{g['isa_features']}`) | "
            f"**OS/Arch:** `{g['os']}/{g['arch']}` | "
            f"**Hypervisor:** `{g['hypervisor']}` | "
            f"**#1 Score:** **{wins_per_group[gi - 1]}/{compared_per_group[gi - 1]}**"
        )
        lines.append("")

        last_suite = ""
        for w in group_order:
            gkey = w["group_key"]
            rows = g["workloads"].get(gkey, [])
            if not rows:
                continue
            sid = w["suite_id"]
            if sid != last_suite:
                last_suite = sid
                lines.append(f"#### {SUITE_TITLES.get(sid, sid)}")
                lines.append("")
            ev = evaluate_group(rows)
            bc = ev["best_comp"]
            rank_map = ev["rank_map"]
            lines.append(f"**{w['display_label']}**")
            lines.append("")
            lines.append(
                "| Rank | Implementation | Median (ns/op) | Min..Max (CV%) | vs Fastest Comp | Throughput (MiB/s) | Allocs/op | Bytes/op | Peak (B) | Notes |"
            )
            lines.append("|---|---|---:|---|---:|---:|---:|---:|---:|---|")
            for r in rows:
                rank_str = rank_map[(r["binary"], r["implementation"])]
                med_str = fmt_ns(r["median_ns"])
                if r["is_fulmar"]:
                    impl_str = f"**`{r['implementation']}`**"
                    med_col = f"**{med_str}**"
                else:
                    impl_str = f"`{r['implementation']}`"
                    med_col = med_str
                rng_str = f"{fmt_ns(r['min_ns'])}..{fmt_ns(r['max_ns'])} ({r['cv_pct']:.2f}%)"
                if bc is not None:
                    ratio_str = f"{r['median_ns'] / bc['median_ns']:.2f}x"
                else:
                    ratio_str = "—"
                tp_str = f"{r['throughput_mib_s']:,.2f}" if r["throughput_mib_s"] > 0.0 else "—"
                notes = r["scope_note"]
                if not r["target_met"]:
                    warn = f"short round ({r['min_round_ms']:.1f} ms)"
                    notes = f"{notes}; {warn}" if notes else warn
                lines.append(
                    f"| {rank_str} | {impl_str} | {med_col} | {rng_str} | {ratio_str} | "
                    f"{tp_str} | {r['allocs_per_op']:.2f} | {r['bytes_per_op']:,.2f} | "
                    f"{r['peak_bytes']:,} | {notes} |"
                )
            lines.append("")

    # 5. Resolved Crate Versions
    versions = merged.get("crate_versions", {})
    if versions:
        lines.append("## 5. Resolved Crate Versions")
        lines.append("")
        lines.append("| Crate | Version / Revision |")
        lines.append("|---|---|")
        for k, v in sorted(versions.items()):
            lines.append(f"| `{k}` | `{v}` |")
        lines.append("")

    return "\n".join(lines)


def _selftest() -> int:
    """Self-test combination, grouping, ranking, tie rules, and fail-closed refusals."""

    def make_host(
        os_name: str, arch: str, cpu: str, isa: str, slot: str, sha: str = "deadbeef1234"
    ) -> dict[str, str]:
        return {
            "os": os_name,
            "arch": arch,
            "cpu_model": cpu,
            "cpu_family": "25",
            "cpu_model_id": "1",
            "hypervisor": "Microsoft" if os_name == "linux" else "Apple",
            "best_isa": isa,
            "isa_features": isa,
            "rustc_version": "rustc 1.96.0 (test)",
            "git_sha": sha,
            "runner_slot": slot,
        }

    def make_time_row(
        suite: str,
        wid: str,
        wlabel: str,
        op_group: str,
        contender: str,
        impl: str,
        samples: list[float],
        *,
        round_ids: list[int] | None = None,
        is_fulmar: bool = False,
        variant: str = "",
        floor: bool = False,
        input_bytes: int = 658,
        min_round_ms: float = 55.0,
        target_met: bool = True,
    ) -> dict[str, Any]:
        rids = round_ids if round_ids is not None else list(range(len(samples)))
        med, mn, mx, mean_v, cv = compute_stats_from_samples(samples)
        mib_s = compute_throughput(input_bytes, med, impl)
        return {
            "suite_id": suite,
            "workload_id": wid,
            "workload_label": wlabel,
            "operation_group": op_group,
            "contender_id": contender,
            "input_bytes": input_bytes,
            "implementation": impl,
            "is_fulmar": is_fulmar,
            "fulmar_variant": variant,
            "is_reference_floor": floor,
            "scope_note": "floor" if floor else "",
            "rounds": len(samples),
            "iters_per_round": 10000,
            "median_ns": round(med, 4),
            "min_ns": round(mn, 4),
            "max_ns": round(mx, 4),
            "mean_ns": round(mean_v, 4),
            "cv_pct": round(cv, 3),
            "throughput_mib_s": round(mib_s, 2),
            "min_round_ms": min_round_ms,
            "target_met": target_met,
            "round_ids": rids,
            "round_ns": samples,
        }

    def make_alloc_row(
        suite: str,
        wid: str,
        op_group: str,
        contender: str,
        impl: str,
        allocs: float = 0.0,
        bpo: float = 0.0,
        peak: int = 0,
    ) -> dict[str, Any]:
        return {
            "suite_id": suite,
            "workload_id": wid,
            "operation_group": op_group,
            "contender_id": contender,
            "implementation": impl,
            "ops": 100,
            "allocs_per_op": allocs,
            "bytes_per_op": bpo,
            "peak_bytes": peak,
        }

    def expect_fail(label: str, fn) -> None:
        try:
            fn()
        except SystemExit as exc:
            if exc.code != 1:
                raise AssertionError(f"{label}: expected exit 1, got {exc.code}")
            print(f"  ok: {label} exits 1")
            return
        raise AssertionError(f"{label}: expected SystemExit(1)")

    with tempfile.TemporaryDirectory() as tmp:
        lock_path = os.path.join(tmp, "Cargo.lock")
        with open(lock_path, "w", encoding="utf-8") as fh:
            fh.write(
                '[[package]]\nname = "memspan"\nversion = "0.1.3"\n'
                'source = "git+https://github.com/al8n/memspan?rev=3d5ccf1ce453#3d5ccf1ce4539c672f8ba8dc0cf453013083f11d"\n'
                '[[package]]\nname = "httparse"\nversion = "1.10.1"\n'
            )

        def write_slot(
            name: str,
            host: dict[str, str],
            *,
            fulmar_1a_mem: float,
            fulmar_1a_swar: float,
            verilith_1a: float,
            httparse_simd_walk: float,
            httparse_scalar_walk: float,
            httparse_only: float,
            fulmar_2a_sz: float,
            httparse_2a_sz: float,
            fulmar_2a_body: float,
            simoom_2a_body: float,
            fulmar_alloc_1a: float = 0.0,
            fulmar_peak_1a: int = 0,
            split_rounds: bool = False,
        ) -> str:
            def build_rows(rids: list[int]) -> list[dict[str, Any]]:
                n = len(rids)
                return [
                    make_time_row(
                        "suite1", "1a_get_browser", "1a. get_browser (658 B, 14h)",
                        "head_parse_walk", "fulmar", "h1-proto HeaderSlots Relaxed (memspan)",
                        [fulmar_1a_mem] * n, round_ids=rids, is_fulmar=True, variant="memspan_relaxed",
                    ),
                    make_time_row(
                        "suite1", "1a_get_browser", "1a. get_browser (658 B, 14h)",
                        "head_parse_walk", "fulmar", "h1-proto HeaderSlots Relaxed (SWAR)",
                        [fulmar_1a_swar] * n, round_ids=rids, is_fulmar=True, variant="swar_relaxed",
                    ),
                    make_time_row(
                        "suite1", "1a_get_browser", "1a. get_browser (658 B, 14h)",
                        "head_parse_walk", "verilith-http", "verilith-http parse_request + walk",
                        [verilith_1a] * n, round_ids=rids,
                    ),
                    make_time_row(
                        "suite1", "1a_get_browser", "1a. get_browser (658 B, 14h)",
                        "head_parse_walk", "httparse", "httparse SIMD (parse + walk)",
                        [httparse_simd_walk] * n, round_ids=rids,
                    ),
                    make_time_row(
                        "suite1", "1a_get_browser", "1a. get_browser (658 B, 14h)",
                        "head_parse_walk", "httparse", "httparse scalar/SWAR (parse + walk, no_std)",
                        [httparse_scalar_walk] * n, round_ids=rids,
                    ),
                    make_time_row(
                        "suite1", "1a_get_browser", "1a. get_browser (658 B, 14h)",
                        "head_parse_only", "httparse", "httparse SIMD (parse only)",
                        [httparse_only] * n, round_ids=rids,
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_size_line", "fulmar", "h1-proto parse_chunk_size (memspan)",
                        [fulmar_2a_sz] * n, round_ids=rids, is_fulmar=True, variant="memspan_chunk_size", input_bytes=4096,
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_size_line", "httparse", "httparse::parse_chunk_size (default binary)",
                        [httparse_2a_sz] * n, round_ids=rids, input_bytes=4096,
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_raw_body", "fulmar", "h1-proto parse_chunk + parse_chunk_trailers_into (memspan)",
                        [fulmar_2a_body] * n, round_ids=rids, is_fulmar=True, variant="memspan_stateless_chunked", input_bytes=4096,
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_raw_body", "simoom-http1", "simoom-http1 BodyDecoder::chunked",
                        [simoom_2a_body] * n, round_ids=rids, input_bytes=4096,
                    ),
                    make_time_row(
                        "suite3", "3b_encode_request_fields", "3b. Head Encode request_fields (4,096 B, 40h)",
                        "head_encode", "bytes-raw-floor", "BytesMut raw slice writer",
                        [180.0] * n, round_ids=rids, floor=True, input_bytes=4096,
                    ),
                    make_time_row(
                        "suite3", "3b_encode_request_fields", "3b. Head Encode request_fields (4,096 B, 40h)",
                        "head_encode", "fulmar", "h1-proto open_request (memspan)",
                        [350.0] * n, round_ids=rids, is_fulmar=True, variant="memspan", input_bytes=4096,
                    ),
                    make_time_row(
                        "suite3", "3b_encode_request_fields", "3b. Head Encode request_fields (4,096 B, 40h)",
                        "head_encode", "simoom-http1", "simoom-http1 HeadWriter (reused Vec)",
                        [520.0] * n, round_ids=rids, input_bytes=4096,
                    ),
                ]

            time_files: list[str] = []
            if split_rounds:
                for ri in range(3):
                    tf = os.path.join(tmp, f"{name}_time_{ri}.json")
                    with open(tf, "w", encoding="utf-8") as fh:
                        json.dump(
                            {
                                "schema_version": 1,
                                "binary": "bench-h1",
                                "mode": "time",
                                "host": host,
                                "crate_versions": {"h1-proto": "workspace"},
                                "rows": build_rows([ri]),
                            },
                            fh,
                            allow_nan=False,
                        )
                    time_files.append(tf)
            else:
                tf = os.path.join(tmp, f"{name}_time_0.json")
                with open(tf, "w", encoding="utf-8") as fh:
                    json.dump(
                        {
                            "schema_version": 1,
                            "binary": "bench-h1",
                            "mode": "time",
                            "host": host,
                            "crate_versions": {"h1-proto": "workspace"},
                            "rows": build_rows([0, 1, 2]),
                        },
                        fh,
                        allow_nan=False,
                    )
                time_files.append(tf)

            a_rows = [
                make_alloc_row(
                    r["suite_id"], r["workload_id"], r["operation_group"],
                    r["contender_id"], r["implementation"],
                    allocs=fulmar_alloc_1a if r["implementation"] == "h1-proto HeaderSlots Relaxed (memspan)" else 0.0,
                    peak=fulmar_peak_1a if r["implementation"] == "h1-proto HeaderSlots Relaxed (memspan)" else 0,
                )
                for r in build_rows([0])
            ]
            af = os.path.join(tmp, f"{name}_alloc.json")
            with open(af, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "schema_version": 1,
                        "binary": "bench-h1",
                        "mode": "alloc",
                        "host": host,
                        "crate_versions": {"h1-proto": "workspace"},
                        "rows": a_rows,
                    },
                    fh,
                    allow_nan=False,
                )
            out_slot = os.path.join(tmp, f"slot_{name}.json")
            combine_slot(time_files, [af], [f"bench-h1={lock_path}"], out_slot, expected_rounds=3)
            return out_slot

        s1 = write_slot(
            "epyc1",
            make_host("linux", "x86_64", "AMD EPYC 7763 64-Core Processor", "avx2", "x86_64-1"),
            fulmar_1a_mem=150.0, fulmar_1a_swar=210.0, verilith_1a=160.0,
            httparse_simd_walk=130.0, httparse_scalar_walk=125.0, httparse_only=90.0,
            fulmar_2a_sz=20.0, httparse_2a_sz=25.0, fulmar_2a_body=40.0, simoom_2a_body=30.0,
            split_rounds=True,
        )
        s2 = write_slot(
            "epyc2",
            make_host("linux", "x86_64", "AMD EPYC 7763 64-Core Processor", "avx2", "x86_64-2"),
            fulmar_1a_mem=152.0, fulmar_1a_swar=212.0, verilith_1a=162.0,
            httparse_simd_walk=132.0, httparse_scalar_walk=127.0, httparse_only=92.0,
            fulmar_2a_sz=20.0, httparse_2a_sz=25.0, fulmar_2a_body=40.0, simoom_2a_body=30.0,
        )
        s3 = write_slot(
            "m1",
            make_host("macos", "aarch64", "Apple M1 (Virtual)", "neon", "aarch64-macos"),
            fulmar_1a_mem=140.0, fulmar_1a_swar=180.0, verilith_1a=140.0,
            httparse_simd_walk=160.0, httparse_scalar_walk=155.0, httparse_only=95.0,
            fulmar_2a_sz=22.0, httparse_2a_sz=26.0, fulmar_2a_body=35.0, simoom_2a_body=45.0,
        )
        loaded_s1 = load_slot(s1)
        assert loaded_s1["rows"][0]["rounds"] == 3 and loaded_s1["rows"][0]["round_ids"] == [0, 1, 2]
        print("  ok: multi-round pooling produces rounds=3 with round_ids=[0, 1, 2]")

        merged = merge_slots([loaded_s1, load_slot(s2), load_slot(s3)])
        assert merged["distinct_cpu_models"] == 2
        assert merged["crate_versions"]["memspan"] == "0.1.3 (git 3d5ccf1ce453)"
        assert merged["fulmar_alloc_summary"]["all_zero"] is True
        assert merged["fulmar_alloc_summary"]["observation_count"] > 0
        md = render_markdown(merged)

        ev_1a = evaluate_group(merged["groups"][0]["workloads"]["suite1::1a_get_browser::head_parse_walk"])
        assert ev_1a["fulmar_rank"] == 2
        print("  ok: multiple httparse variants count as 1 contender (fulmar #2)")

        ev_2a_sz = evaluate_group(merged["groups"][0]["workloads"]["suite2::2a_chunked_4k::chunked_size_line"])
        ev_2a_body = evaluate_group(merged["groups"][0]["workloads"]["suite2::2a_chunked_4k::chunked_raw_body"])
        assert ev_2a_sz["fulmar_rank"] == 1 and ev_2a_body["fulmar_rank"] == 2
        print("  ok: Suite 2 size-line and raw-body ranked independently")

        assert "**#1 (tie)**" in md
        print("  ok: tie rule consistent across headline and detailed tables")

        # Zero Fulmar observations must NOT claim zero allocations!
        no_fulmar_host = make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-nf")
        nf_t = os.path.join(tmp, "nf_time.json")
        nf_a = os.path.join(tmp, "nf_alloc.json")
        nf_row = make_time_row(
            "suite1", "1a_get_browser", "1a. get_browser (658 B, 14h)",
            "head_parse_walk", "httparse", "httparse scalar/SWAR (parse + walk, no_std)",
            [125.0, 126.0, 127.0],
        )
        with open(nf_t, "w", encoding="utf-8") as fh:
            json.dump({"schema_version": 1, "binary": "bench-httparse-scalar", "mode": "time",
                       "host": no_fulmar_host, "crate_versions": {"httparse": "1.10.1"}, "rows": [nf_row]}, fh)
        with open(nf_a, "w", encoding="utf-8") as fh:
            json.dump({"schema_version": 1, "binary": "bench-httparse-scalar", "mode": "alloc",
                       "host": no_fulmar_host, "crate_versions": {"httparse": "1.10.1"},
                       "rows": [make_alloc_row("suite1", "1a_get_browser", "head_parse_walk", "httparse", nf_row["implementation"])]}, fh)
        nf_slot = os.path.join(tmp, "nf_slot.json")
        combine_slot([nf_t], [nf_a], [], nf_slot, expected_rounds=3)
        nf_merged = merge_slots([load_slot(nf_slot)])
        assert nf_merged["fulmar_alloc_summary"]["observation_count"] == 0
        assert nf_merged["fulmar_alloc_summary"]["all_zero"] is False
        nf_md = render_markdown(nf_merged)
        assert "unavailable (0 Fulmar observations in input)" in nf_md
        assert "0.00 allocs/op" not in nf_md
        print("  ok: 0 Fulmar observations suppresses zero-alloc claim")

        # Duplicate / replayed timing round file exits 1
        expect_fail(
            "duplicate timing round file",
            lambda: combine_slot(
                [os.path.join(tmp, "epyc1_time_0.json"), os.path.join(tmp, "epyc1_time_0.json")],
                [os.path.join(tmp, "epyc1_alloc.json")],
                [],
                os.path.join(tmp, "fail_dup_round.json"),
                expected_rounds=2,
            ),
        )

        # Missing timing round against --expected-rounds exits 1
        expect_fail(
            "missing timing round vs expected-rounds",
            lambda: combine_slot(
                [os.path.join(tmp, "epyc1_time_0.json"), os.path.join(tmp, "epyc1_time_1.json")],
                [os.path.join(tmp, "epyc1_alloc.json")],
                [],
                os.path.join(tmp, "fail_miss_round.json"),
                expected_rounds=3,
            ),
        )

        # Outlier median tampering ([100, 100, 20000] with median_ns=99.85) exits 1
        outlier_slot = os.path.join(tmp, "outlier_tamper.json")
        with open(s2, encoding="utf-8") as fh:
            od = json.load(fh)
        od["rows"][0]["round_ns"] = [100.0, 100.0, 20000.0]
        od["rows"][0]["min_ns"] = 100.0
        od["rows"][0]["median_ns"] = 99.85
        od["rows"][0]["max_ns"] = 20000.0
        od["rows"][0]["mean_ns"] = 6733.3333
        with open(outlier_slot, "w", encoding="utf-8") as fh:
            json.dump(od, fh)
        expect_fail("outlier-masked median_ns=99.85 tampering", lambda: load_slot(outlier_slot))

        # target_met=True contradicting min_round_ms=1.0 exits 1
        short_flag_slot = os.path.join(tmp, "short_flag.json")
        with open(s2, encoding="utf-8") as fh:
            sfd = json.load(fh)
        sfd["rows"][0]["min_round_ms"] = 1.0
        sfd["rows"][0]["target_met"] = True
        with open(short_flag_slot, "w", encoding="utf-8") as fh:
            json.dump(sfd, fh)
        expect_fail("target_met=True with min_round_ms=1.0", lambda: load_slot(short_flag_slot))

        # Cross-slot metadata drift (different is_reference_floor) exits 1
        drift_slot = os.path.join(tmp, "drift_slot.json")
        with open(s2, encoding="utf-8") as fh:
            dd = json.load(fh)
        dd["host"]["runner_slot"] = "x86_64-drift"
        dd["rows"][0]["is_reference_floor"] = True
        with open(drift_slot, "w", encoding="utf-8") as fh:
            json.dump(dd, fh)
        expect_fail("cross-slot metadata drift on is_reference_floor", lambda: merge_slots([load_slot(s2), load_slot(drift_slot)]))

        # Alloc crate_versions mismatch exits 1
        bad_alloc_ver = os.path.join(tmp, "bad_alloc_ver.json")
        with open(os.path.join(tmp, "epyc2_alloc.json"), encoding="utf-8") as fh:
            av = json.load(fh)
        av["crate_versions"] = {"h1-proto": "tampered"}
        with open(bad_alloc_ver, "w", encoding="utf-8") as fh:
            json.dump(av, fh)
        expect_fail(
            "alloc crate_versions mismatch",
            lambda: combine_slot(
                [os.path.join(tmp, "epyc2_time_0.json")],
                [bad_alloc_ver],
                [],
                os.path.join(tmp, "fail_alloc_ver.json"),
            ),
        )

        # Conflicting lockfile versions exits 1
        lock2 = os.path.join(tmp, "Cargo2.lock")
        with open(lock2, "w", encoding="utf-8") as fh:
            fh.write('[[package]]\nname = "httparse"\nversion = "1.9.0"\n')
        expect_fail(
            "conflicting crate version across lockfiles",
            lambda: combine_slot(
                [os.path.join(tmp, "epyc2_time_0.json")],
                [os.path.join(tmp, "epyc2_alloc.json")],
                [f"bench-h1={lock_path}", f"bench-other={lock2}"],
                os.path.join(tmp, "fail_lock_conflict.json"),
            ),
        )

        # Missing crate_versions key in second slot exits 1
        missing_ver_slot = os.path.join(tmp, "missing_ver.json")
        with open(s2, encoding="utf-8") as fh:
            mv = json.load(fh)
        mv["host"]["runner_slot"] = "x86_64-mv"
        del mv["crate_versions"]["memspan"]
        with open(missing_ver_slot, "w", encoding="utf-8") as fh:
            json.dump(mv, fh)
        expect_fail("missing crate_versions key in second slot", lambda: merge_slots([load_slot(s2), load_slot(missing_ver_slot)]))

    print("selftest: ok")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Combine, validate, and render cross-CPU HTTP ecosystem benchmarks."
    )
    parser.add_argument("--selftest", action="store_true", help="Run built-in self-tests")
    parser.add_argument(
        "--combine-slot",
        action="store_true",
        help="Combine per-binary time and alloc JSONs into one slot JSON",
    )
    parser.add_argument("--time", nargs="+", default=[], help="Timing JSON file(s) for --combine-slot")
    parser.add_argument("--alloc", nargs="+", default=[], help="Allocation JSON file(s) for --combine-slot")
    parser.add_argument(
        "--lockfile",
        nargs="*",
        default=[],
        help="Cargo.lock file(s) as `[binary=]path` for resolved crate versions",
    )
    parser.add_argument(
        "--expected-rounds",
        type=int,
        default=None,
        help="Expected exact round count (0..N-1) per binary when combining a slot",
    )
    parser.add_argument("--out", help="Output slot JSON path for --combine-slot")
    parser.add_argument("--json", nargs="+", default=[], help="Combined slot JSON file(s) to merge/render")
    parser.add_argument("--out-md", help="Write rendered Markdown report to this path")
    parser.add_argument("--out-merged-json", help="Write merged cross-CPU JSON to this path")
    args = parser.parse_args(argv)

    if args.selftest:
        return _selftest()

    if args.combine_slot:
        if not args.out:
            die("--combine-slot requires --out")
        combine_slot(
            args.time,
            args.alloc,
            args.lockfile,
            args.out,
            expected_rounds=args.expected_rounds,
        )
        return 0

    if not args.json:
        die("specify --selftest, --combine-slot, or --json <slot.json ...>")

    slots = [load_slot(p) for p in args.json]
    merged = merge_slots(slots)
    md = render_markdown(merged)

    if args.out_merged_json:
        parent = os.path.dirname(args.out_merged_json)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.out_merged_json, "w", encoding="utf-8") as fh:
            json.dump(merged, fh, indent=2, allow_nan=False)
            fh.write("\n")

    if args.out_md:
        parent = os.path.dirname(args.out_md)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.out_md, "w", encoding="utf-8") as fh:
            fh.write(md)

    sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
