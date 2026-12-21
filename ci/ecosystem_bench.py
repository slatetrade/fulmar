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
from collections import defaultdict, deque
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
    "round_iters",
    "round_ms",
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
    "chunked_raw_body_copy": "raw body, copy/in-place",
    "chunked_full_request": "full POST+body",
    "chunked_full_request_owned": "full POST+body, owned Vec",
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
    "chunked_raw_body_copy": 2,
    "chunked_full_request": 3,
    "chunked_full_request_owned": 4,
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
# but excluded from the Section 2 headline win matrix so parse-only scans,
# stateful client exchanges, and copying/owned decoders never mix with zero-copy
# standalone parsers.
HEADLINE_EXCLUDED_GROUPS = {
    "head_parse_only",
    "head_parse_exchange",
    "head_parse_exchange_head_only",
    "chunked_raw_body_copy",
    "chunked_full_request_owned",
}

KNOWN_BINARY_WORKLOADS: dict[str, tuple[tuple[str, str], ...]] = {
    "bench-h1": (
        ("suite1", "1a_get_browser"),
        ("suite1", "1b_request_fields"),
        ("suite1", "1c_response"),
        ("suite1", "1d_classic_httparse"),
        ("suite1", "1e_minimal_api_get"),
        ("suite1", "1f_keep_alive"),
        ("suite2", "2a_chunked_4k"),
        ("suite2", "2b_chunked_64k"),
        ("suite3", "3a_encode_get_browser"),
        ("suite3", "3b_encode_request_fields"),
        ("suite3", "3c_encode_response"),
    ),
    "bench-h1-swar": (
        ("suite1", "1a_get_browser"),
        ("suite1", "1b_request_fields"),
        ("suite1", "1c_response"),
        ("suite1", "1d_classic_httparse"),
        ("suite1", "1e_minimal_api_get"),
        ("suite1", "1f_keep_alive"),
        ("suite2", "2a_chunked_4k"),
        ("suite2", "2b_chunked_64k"),
        ("suite3", "3a_encode_get_browser"),
        ("suite3", "3b_encode_request_fields"),
        ("suite3", "3c_encode_response"),
    ),
    "bench-httparse-scalar": (
        ("suite1", "1a_get_browser"),
        ("suite1", "1b_request_fields"),
        ("suite1", "1c_response"),
        ("suite1", "1d_classic_httparse"),
        ("suite1", "1e_minimal_api_get"),
        ("suite2", "2a_chunked_4k"),
        ("suite2", "2b_chunked_64k"),
    ),
    "bench-semantics": (
        ("suite4", "4a_content_type"),
        ("suite4", "4b_accept"),
        ("suite4", "4c_http_date"),
        ("suite4", "4d_multipart"),
        ("suite4", "4e_validate_field_value"),
    ),
    "bench-qpack": (
        ("suite5", "5a_qpack_request"),
        ("suite5", "5b_qpack_response"),
    ),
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

DECLARED_CRATE_TO_LOCK_PKG: dict[str, str] = {
    "h1-proto-swar": "h1-proto",
    "httparse-scalar": "httparse",
}

SEMVER_PREFIX_RE = re.compile(
    r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?(?:\s|\(|$)"
)

UNIDENTIFIED_CPU_MODELS = {
    "",
    "unknown",
    "unknown cpu",
    "generic",
    "virtual cpu",
    "common kvm processor",
    "qemu virtual cpu",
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


def round_ms_tol(iters: int, expected_ms: float) -> float:
    # `round_ns` is printed at `:.4f` (max 5e-5 ns/op rounding -> 5e-5 * iters / 1e6 ms)
    # and `round_ms` is printed at `:.3f` (max 5e-4 ms rounding).
    return max(2e-3, 1e-4 * expected_ms + (6e-5 * iters) / 1e6)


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
    supplied_iters = require_int(row["iters_per_round"], f"{ctx}.iters_per_round", min_val=1)
    supplied_med = require_finite_float(row["median_ns"], f"{ctx}.median_ns", min_val=MIN_VALID_NS)
    supplied_min = require_finite_float(row["min_ns"], f"{ctx}.min_ns", min_val=MIN_VALID_NS)
    supplied_max = require_finite_float(row["max_ns"], f"{ctx}.max_ns", min_val=MIN_VALID_NS)
    supplied_mean = require_finite_float(row["mean_ns"], f"{ctx}.mean_ns", min_val=MIN_VALID_NS)
    supplied_cv = require_finite_float(row["cv_pct"], f"{ctx}.cv_pct", min_val=0.0)
    supplied_mib = require_finite_float(row["throughput_mib_s"], f"{ctx}.throughput_mib_s", min_val=0.0)
    supplied_min_ms = require_finite_float(row["min_round_ms"], f"{ctx}.min_round_ms", min_val=1e-9)
    supplied_target_met = require_bool(row["target_met"], f"{ctx}.target_met")

    raw_round_ids = row["round_ids"]
    if not isinstance(raw_round_ids, list) or len(raw_round_ids) != rounds:
        die(f"{ctx}.round_ids must be a list of length {rounds}")
    round_ids = [
        require_int(rid, f"{ctx}.round_ids[{ri}]", min_val=0)
        for ri, rid in enumerate(raw_round_ids)
    ]
    if len(set(round_ids)) != len(round_ids):
        die(f"{ctx} ({impl}) contains duplicate round_ids: {round_ids}")

    raw_round_iters = row["round_iters"]
    if not isinstance(raw_round_iters, list) or len(raw_round_iters) != rounds:
        die(f"{ctx}.round_iters must be a list of length {rounds}")
    round_iters = [
        require_int(it, f"{ctx}.round_iters[{ri}]", min_val=1)
        for ri, it in enumerate(raw_round_iters)
    ]
    calc_min_iters = min(round_iters)
    if supplied_iters != calc_min_iters:
        die(
            f"{ctx} ({impl}) iters_per_round={supplied_iters} != min(round_iters)={calc_min_iters}"
        )

    raw_round_ms = row["round_ms"]
    if not isinstance(raw_round_ms, list) or len(raw_round_ms) != rounds:
        die(f"{ctx}.round_ms must be a list of length {rounds}")
    round_ms = [
        require_finite_float(ms, f"{ctx}.round_ms[{ri}]", min_val=1e-9)
        for ri, ms in enumerate(raw_round_ms)
    ]

    raw_samples = row["round_ns"]
    if not isinstance(raw_samples, list) or len(raw_samples) != rounds:
        die(f"{ctx}.round_ns must be a list of length {rounds}")
    samples = [
        require_finite_float(s, f"{ctx}.round_ns[{si}]", min_val=MIN_VALID_NS)
        for si, s in enumerate(raw_samples)
    ]

    # Independently reconstruct each round's elapsed ms from round_ns * round_iters.
    derived_round_ms: list[float] = []
    for ri, (ns_val, it_val, ms_val) in enumerate(zip(samples, round_iters, round_ms)):
        expected_ms = (ns_val * it_val) / 1e6
        if not math.isfinite(expected_ms) or expected_ms <= 0.0:
            die(f"{ctx} ({impl}) non-positive derived duration at round[{ri}]")
        tol_ms = round_ms_tol(it_val, expected_ms)
        if abs(ms_val - expected_ms) > tol_ms:
            die(
                f"{ctx} ({impl}) round_ms[{ri}]={ms_val} inconsistent with "
                f"round_ns*round_iters={expected_ms:.6f} ms (tol={tol_ms:.6f})"
            )
        derived_round_ms.append(expected_ms)

    calc_min_ms = min(derived_round_ms)
    min_ms_tol = max(round_ms_tol(it, ms) for it, ms in zip(round_iters, derived_round_ms))
    if abs(supplied_min_ms - min(round_ms)) > MIN_ROUND_MS_TOL or abs(supplied_min_ms - calc_min_ms) > min_ms_tol:
        die(
            f"{ctx} ({impl}) min_round_ms={supplied_min_ms} inconsistent with "
            f"derived min={calc_min_ms:.6f} ms"
        )

    if supplied_target_met:
        if min(round_ms) < MIN_VALID_ROUND_MS or supplied_min_ms < MIN_VALID_ROUND_MS:
            die(
                f"{ctx} ({impl}) target_met=true contradicts reported round_ms below "
                f"{MIN_VALID_ROUND_MS} ms (min_round_ms={supplied_min_ms}, min={min(round_ms)})"
            )
        if calc_min_ms < MIN_VALID_ROUND_MS - min_ms_tol:
            die(
                f"{ctx} ({impl}) target_met=true contradicts derived min_round_ms={calc_min_ms:.6f} "
                f"(< {MIN_VALID_ROUND_MS} ms)"
            )
    else:
        if calc_min_ms > MIN_VALID_ROUND_MS + min_ms_tol:
            die(
                f"{ctx} ({impl}) target_met=false contradicts derived min_round_ms={calc_min_ms:.6f} "
                f"(> {MIN_VALID_ROUND_MS} ms)"
            )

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
        "iters_per_round": calc_min_iters,
        "median_ns": calc_med,
        "min_ns": calc_min,
        "max_ns": calc_max,
        "mean_ns": calc_mean,
        "cv_pct": calc_cv,
        "throughput_mib_s": calc_mib,
        "min_round_ms": calc_min_ms,
        "target_met": supplied_target_met,
        "round_ids": round_ids,
        "round_iters": round_iters,
        "round_ms": derived_round_ms,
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


def normalize_suites_filter(raw: Any, ctx: str) -> str:
    s = require_str(raw, ctx, nonempty=True)
    items = sorted({tok.strip().lower() for tok in s.split(",") if tok.strip()})
    if not items or "all" in items:
        return "all"
    return ",".join(items)


def suite_filter_matches(suites_filter: str, suite_id: str, workload_id: str) -> bool:
    if suites_filter == "all":
        return True
    s_low = suite_id.lower()
    w_low = workload_id.lower()
    for tok in suites_filter.split(","):
        if tok == "all" or tok == s_low or tok == w_low or w_low.startswith(tok):
            return True
    return False


def validate_suites_participation(
    suites_filter: str,
    active_rows_by_bin: dict[str, set[tuple[str, str]]],
    filtered_out_binaries: list[str],
    expected_binaries: list[str] | None,
    ctx: str,
) -> None:
    all_bins = set(active_rows_by_bin.keys()) | set(filtered_out_binaries)
    if expected_binaries is not None:
        exp_set = set(expected_binaries)
        if all_bins != exp_set:
            die(
                f"{ctx}: participating binaries {sorted(all_bins)} != "
                f"expected binaries {sorted(exp_set)}"
            )

    for b, sw_pairs in active_rows_by_bin.items():
        for sid, wid in sorted(sw_pairs):
            if not suite_filter_matches(suites_filter, sid, wid):
                die(
                    f"{ctx}: binary `{b}` emitted row ({sid}, {wid}) that does not match "
                    f"suites_filter={suites_filter!r}"
                )
        if b in KNOWN_BINARY_WORKLOADS:
            expected_sw = {
                (sid, wid)
                for sid, wid in KNOWN_BINARY_WORKLOADS[b]
                if suite_filter_matches(suites_filter, sid, wid)
            }
            missing_sw = sorted(expected_sw - sw_pairs)
            if missing_sw:
                die(
                    f"{ctx}: binary `{b}` missing expected workload(s) for "
                    f"suites_filter={suites_filter!r}: {missing_sw}"
                )

    for b in filtered_out_binaries:
        if suites_filter == "all":
            die(
                f"{ctx}: binary `{b}` emitted 0 rows under suites_filter='all' "
                f"(silent competitor drop)"
            )
        if b in KNOWN_BINARY_WORKLOADS:
            matching_sw = [
                (sid, wid)
                for sid, wid in KNOWN_BINARY_WORKLOADS[b]
                if suite_filter_matches(suites_filter, sid, wid)
            ]
            if matching_sw:
                die(
                    f"{ctx}: binary `{b}` emitted 0 rows even though suites_filter={suites_filter!r} "
                    f"selects its workload(s): {matching_sw}"
                )


def parse_semver(label: str) -> tuple[int, int, int, str | None] | None:
    m = SEMVER_PREFIX_RE.match(label.strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4)


def _prerelease_ge(a: str, b: str) -> bool:
    a_parts = a.split(".")
    b_parts = b.split(".")
    for ap, bp in zip(a_parts, b_parts):
        a_num = ap.isdigit()
        b_num = bp.isdigit()
        if a_num and b_num:
            ai, bi = int(ap), int(bp)
            if ai != bi:
                return ai > bi
        elif a_num != b_num:
            return not a_num
        elif ap != bp:
            return ap > bp
    return len(a_parts) >= len(b_parts)


def semver_caret_compatible(
    declared: tuple[int, int, int, str | None],
    resolved: tuple[int, int, int, str | None],
) -> bool:
    dmaj, dmin, dpat, dpre = declared
    rmaj, rmin, rpat, rpre = resolved
    if dpre is None:
        if rpre is not None:
            return False
    else:
        if rpre is not None:
            return (rmaj, rmin, rpat) == (dmaj, dmin, dpat) and _prerelease_ge(rpre, dpre)
    if dmaj > 0:
        return rmaj == dmaj and (rmin, rpat) >= (dmin, dpat)
    if dmin > 0:
        return rmaj == 0 and rmin == dmin and rpat >= dpat
    return (rmaj, rmin, rpat) == (0, 0, dpat)


def validate_binary_lock_provenance(
    binary: str,
    declared: dict[str, str],
    resolved: dict[str, str],
    ctx: str,
) -> None:
    if not resolved:
        die(f"{ctx}: empty resolved crate set for binary `{binary}`")
    for decl_name, decl_val in sorted(declared.items()):
        lock_pkg = DECLARED_CRATE_TO_LOCK_PKG.get(decl_name, decl_name)
        if lock_pkg not in resolved:
            die(
                f"{ctx}: lockfile for `{binary}` does not resolve required package "
                f"`{lock_pkg}` (declared as `{decl_name}`={decl_val!r})"
            )
        res_val = resolved[lock_pkg]
        res_ver = parse_semver(res_val)
        if res_ver is None:
            die(
                f"{ctx}: resolved version for `{lock_pkg}` in `{binary}` is not a valid semver: "
                f"{res_val!r}"
            )
        dv_low = decl_val.strip().lower()
        if dv_low.startswith("workspace"):
            if res_ver[3] is not None:
                die(
                    f"{ctx}: workspace package `{lock_pkg}` in `{binary}` resolved unexpected "
                    f"prerelease {res_val!r}"
                )
            if "+memspan" in dv_low and "memspan" not in resolved:
                die(
                    f"{ctx}: binary `{binary}` declares `{decl_name}`={decl_val!r} "
                    f"but lockfile does not resolve `memspan`"
                )
        else:
            decl_ver = parse_semver(decl_val)
            if decl_ver is None:
                die(
                    f"{ctx}: declared version for `{decl_name}` in `{binary}` lacks semver: "
                    f"{decl_val!r}"
                )
            if not semver_caret_compatible(decl_ver, res_ver):
                die(
                    f"{ctx}: lockfile version `{res_val}` for `{lock_pkg}` in `{binary}` "
                    f"is incompatible with declared `{decl_val}`"
                )


def parse_single_lockfile(path: str, expected_root_pkg: str) -> dict[str, str]:
    """Extract tracked crate versions reachable from the local root package in Cargo.lock."""
    if not os.path.isfile(path):
        die(f"lockfile does not exist: `{path}`")
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.readlines()
    except OSError as exc:
        die(f"cannot read lockfile `{path}`: {exc}")

    pkg_re = re.compile(r"^\[\[package\]\]\s*$")
    kv_re = re.compile(r'^([a-zA-Z0-9_-]+)\s*=\s*"([^"]*)"\s*$')
    dep_spec_re = re.compile(r"^([^\s]+)(?:\s+([^\s(]+))?(?:\s+\(([^)]+)\))?$")

    packages: list[dict[str, Any]] = []
    cur: dict[str, Any] = {}
    in_deps = False

    def flush() -> None:
        nonlocal cur, in_deps
        if cur.get("name") and cur.get("version"):
            packages.append(
                {
                    "name": cur["name"],
                    "version": cur["version"],
                    "source": cur.get("source", ""),
                    "dependencies": list(cur.get("dependencies", [])),
                }
            )
        cur = {}
        in_deps = False

    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if pkg_re.match(line):
            flush()
            continue
        if in_deps:
            for dep in re.findall(r'"([^"]+)"', line):
                cur.setdefault("dependencies", []).append(dep)
            if "]" in line:
                in_deps = False
            continue
        if line.startswith("dependencies") and "=" in line:
            rhs = line.split("=", 1)[1].strip()
            for dep in re.findall(r'"([^"]+)"', rhs):
                cur.setdefault("dependencies", []).append(dep)
            if "[" in rhs and "]" not in rhs:
                in_deps = True
            continue
        m = kv_re.match(line)
        if m:
            cur[m.group(1)] = m.group(2)
    flush()

    local_roots = [
        idx
        for idx, p in enumerate(packages)
        if p["name"] == expected_root_pkg and p["version"] == "0.0.0" and p["source"] == ""
    ]
    if len(local_roots) != 1:
        die(
            f"lockfile `{path}` must contain exactly one source-less local root package "
            f"`{expected_root_pkg}` version `0.0.0` (found {len(local_roots)})"
        )

    by_name: dict[str, list[int]] = defaultdict(list)
    for idx, p in enumerate(packages):
        by_name[p["name"]].append(idx)

    reachable: set[int] = {local_roots[0]}
    queue: deque[int] = deque([local_roots[0]])
    while queue:
        cur_idx = queue.popleft()
        for dep_str in packages[cur_idx]["dependencies"]:
            dm = dep_spec_re.match(dep_str.strip())
            if not dm:
                die(f"malformed dependency spec {dep_str!r} in `{path}`")
            d_name, d_ver, d_src = dm.group(1), dm.group(2), dm.group(3)
            matches = [
                cand
                for cand in by_name.get(d_name, [])
                if (d_ver is None or packages[cand]["version"] == d_ver)
                and (d_src is None or packages[cand]["source"] == d_src)
            ]
            if not matches:
                die(f"unresolved dependency `{dep_str}` from `{packages[cur_idx]['name']}` in `{path}`")
            for nxt in matches:
                if nxt not in reachable:
                    reachable.add(nxt)
                    queue.append(nxt)

    versions: dict[str, str] = {}
    for idx in sorted(reachable):
        p = packages[idx]
        name, ver, src = p["name"], p["version"], p["source"]
        if name in LOCK_CRATES_OF_INTEREST:
            label = ver
            if src.startswith("git+") and "#" in src:
                rev = src.rsplit("#", 1)[1][:12]
                label = f"{ver} (git {rev})"
            if name in versions and versions[name] != label:
                die(
                    f"ambiguous duplicate reachable versions for `{name}` in `{path}`: "
                    f"{versions[name]!r} vs {label!r}"
                )
            versions[name] = label

    if not versions:
        die(
            f"lockfile `{path}` for `{expected_root_pkg}` has 0 tracked benchmark crates "
            f"reachable from local root `{expected_root_pkg}`"
        )
    return versions


def parse_lockfile_spec(spec: str) -> tuple[str, str]:
    """Parse `<binary>=<path>` or `<path>` whose parent directory is `bench-*`."""
    if "=" in spec and not os.path.isfile(spec):
        binary, path = spec.split("=", 1)
        binary = binary.strip()
        if not binary:
            die(f"empty binary name in --lockfile `{spec}`")
        return binary, path
    parent_name = os.path.basename(os.path.dirname(os.path.abspath(spec)))
    if parent_name.startswith("bench-"):
        return parent_name, spec
    die(
        f"cannot determine target binary for --lockfile `{spec}`; "
        f"pass explicit `<binary>=<path>`"
    )


def validate_contiguous_rounds(
    round_ids: list[int], expected_rounds: int | None, ctx: str
) -> list[int]:
    if expected_rounds is not None and len(round_ids) != expected_rounds:
        die(
            f"{ctx} round count {len(round_ids)} does not match expected {expected_rounds}"
        )
    ordered = sorted(round_ids)
    for i in range(1, len(ordered)):
        if ordered[i] == ordered[i - 1]:
            die(f"{ctx} has duplicate round_ids: {round_ids}")
    for idx, rid in enumerate(ordered):
        if rid != idx:
            die(
                f"{ctx} round_ids are not contiguous 0..{len(ordered) - 1} "
                f"(found {rid} at index {idx})"
            )
    return ordered


def merge_declared_intervals(
    intervals: list[tuple[int, int]], expected_rounds: int | None, ctx: str
) -> int:
    """Verify disjoint half-open round windows form one contiguous [0, N) interval in O(K log K)."""
    if not intervals:
        die(f"{ctx} has no declared round windows")
    ordered = sorted(intervals)
    cur_start, cur_end = ordered[0]
    for start, end in ordered[1:]:
        if start < cur_end:
            die(
                f"{ctx} has overlapping declared round windows "
                f"[{cur_start}, {cur_end}) and [{start}, {end})"
            )
        if start > cur_end:
            die(
                f"{ctx} has a gap between declared round windows "
                f"[{cur_start}, {cur_end}) and [{start}, {end})"
            )
        cur_end = end
    if cur_start != 0:
        die(f"{ctx} declared round windows start at {cur_start}, expected 0")
    if expected_rounds is not None and cur_end != expected_rounds:
        die(
            f"{ctx} declared round coverage [0, {cur_end}) does not match "
            f"expected [0, {expected_rounds})"
        )
    return cur_end


def combine_slot(
    time_paths: list[str],
    alloc_paths: list[str],
    lock_specs: list[str],
    out_path: str,
    expected_rounds: int | None = None,
    expected_binaries: list[str] | None = None,
) -> dict[str, Any]:
    """Merge per-binary time (including multi-round files) and alloc JSONs for one slot."""
    if not time_paths:
        die("--combine-slot requires at least one --time JSON")
    if not alloc_paths:
        die("--combine-slot requires at least one --alloc JSON")
    if expected_rounds is not None and expected_rounds < 1:
        die(f"--expected-rounds must be >= 1, got {expected_rounds}")

    host_ref: dict[str, str] | None = None
    suites_filter_ref: str | None = None
    binary_declared_versions: dict[str, dict[str, str]] = {}
    binary_declared_intervals: dict[str, list[tuple[int, int]]] = defaultdict(list)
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

        sf = normalize_suites_filter(doc.get("suites_filter"), f"`{tp}`.suites_filter")
        if suites_filter_ref is None:
            suites_filter_ref = sf
        elif sf != suites_filter_ref:
            die(
                f"suites_filter mismatch in time file `{tp}`: {sf!r} != {suites_filter_ref!r}"
            )

        round_seed = require_int(doc.get("round_seed"), f"`{tp}`.round_seed", min_val=0)
        req_rounds = require_int(doc.get("requested_rounds"), f"`{tp}`.requested_rounds", min_val=1)
        win_start = round_seed
        win_end = round_seed + req_rounds
        if expected_rounds is not None and (win_start >= expected_rounds or win_end > expected_rounds):
            die(
                f"declared round window [{win_start}, {win_end}) for binary `{binary}` "
                f"in `{tp}` exceeds --expected-rounds={expected_rounds}"
            )
        for prev_start, prev_end in binary_declared_intervals[binary]:
            if win_start < prev_end and prev_start < win_end:
                die(
                    f"overlapping declared round window [{win_start}, {win_end}) for binary "
                    f"`{binary}` in `{tp}` (conflicts with [{prev_start}, {prev_end}))"
                )
        binary_declared_intervals[binary].append((win_start, win_end))

        cv_map = validate_version_map(doc.get("crate_versions"), f"`{tp}`.crate_versions")
        if binary in binary_declared_versions:
            if binary_declared_versions[binary] != cv_map:
                die(
                    f"crate_versions mismatch across round files for binary `{binary}` "
                    f"(`{tp}`): {cv_map} != {binary_declared_versions[binary]}"
                )
        else:
            binary_declared_versions[binary] = cv_map

        raw_rows = doc.get("rows")
        if not isinstance(raw_rows, list):
            die(f"`{tp}` `rows` must be a list")
        file_keys: set[tuple[str, str, str, str, str]] = set()
        for idx, r in enumerate(raw_rows):
            vr = validate_time_row(r, tp, idx)
            rids = vr["round_ids"]
            if len(rids) != req_rounds or any(
                rid != win_start + off for off, rid in enumerate(rids)
            ):
                die(
                    f"`{tp}` rows[{idx}] ({vr['implementation']}) round_ids {rids} "
                    f"do not match declared window [{win_start}, {win_end})"
                )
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
                entry["round_entries"] = {
                    rid: (ns, it, ms, vr["target_met"])
                    for rid, ns, it, ms in zip(
                        vr["round_ids"], vr["round_ns"], vr["round_iters"], vr["round_ms"]
                    )
                }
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
                rentries: dict[int, tuple[float, int, float, bool]] = existing["round_entries"]
                for rid, ns, it, ms in zip(
                    vr["round_ids"], vr["round_ns"], vr["round_iters"], vr["round_ms"]
                ):
                    if rid in rentries:
                        die(f"duplicate or overlapping round_id {rid} for {rkey} in `{tp}`")
                    rentries[rid] = (ns, it, ms, vr["target_met"])
        time_binaries_keys[binary].append(file_keys)

    # Every participating binary (including filtered-out empty binaries) must cover
    # the exact same contiguous declared round window [0, N) without expanding integers.
    ref_total_rounds: int | None = None
    for binary in sorted(binary_declared_intervals.keys()):
        b_total = merge_declared_intervals(
            binary_declared_intervals[binary],
            expected_rounds,
            f"binary `{binary}`",
        )
        if ref_total_rounds is None:
            ref_total_rounds = b_total
        elif b_total != ref_total_rounds:
            die(
                f"unequal declared round coverage across binaries: `{binary}` has "
                f"[0, {b_total}) != [0, {ref_total_rounds})"
            )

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

    assert ref_total_rounds is not None
    for rkey in pooled_order:
        rids = sorted(pooled_time[rkey]["round_entries"].keys())
        validate_contiguous_rounds(rids, ref_total_rounds, f"row {rkey}")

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

        alloc_sf = normalize_suites_filter(doc.get("suites_filter"), f"`{ap}`.suites_filter")
        if alloc_sf != suites_filter_ref:
            die(
                f"suites_filter mismatch in alloc file `{ap}`: {alloc_sf!r} != {suites_filter_ref!r}"
            )

        alloc_cv = validate_version_map(doc.get("crate_versions"), f"`{ap}`.crate_versions")
        if binary not in binary_declared_versions:
            die(f"alloc JSON `{ap}` binary `{binary}` has no matching --time JSON")
        if alloc_cv != binary_declared_versions[binary]:
            die(
                f"crate_versions mismatch between time and alloc for binary `{binary}` "
                f"(`{ap}`): {alloc_cv} != {binary_declared_versions[binary]}"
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

    all_binaries = set(time_binaries_keys.keys())
    if all_binaries != alloc_binaries:
        die(
            f"binary mismatch between time ({sorted(all_binaries)}) "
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

    active_binaries = {rkey[0] for rkey in pooled_order}
    filtered_out_binaries = sorted(all_binaries - active_binaries)

    assert suites_filter_ref is not None
    active_sw_by_bin: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for rkey in pooled_order:
        active_sw_by_bin[rkey[0]].add((rkey[1], rkey[2]))
    validate_suites_participation(
        suites_filter_ref,
        active_sw_by_bin,
        filtered_out_binaries,
        expected_binaries,
        "combine_slot",
    )

    # Resolve per-binary lockfile versions while preserving declared build metadata separately.
    resolved_by_binary: dict[str, dict[str, str]] = {}
    if lock_specs:
        for spec in lock_specs:
            lock_bin, lock_path = parse_lockfile_spec(spec)
            if lock_bin not in all_binaries:
                die(
                    f"--lockfile specifies unknown binary `{lock_bin}` "
                    f"(participating binaries: {sorted(all_binaries)})"
                )
            if lock_bin in resolved_by_binary:
                die(f"duplicate --lockfile for binary `{lock_bin}`")
            resolved_map = parse_single_lockfile(lock_path, expected_root_pkg=lock_bin)
            validate_binary_lock_provenance(
                lock_bin,
                binary_declared_versions[lock_bin],
                resolved_map,
                f"--lockfile `{lock_path}`",
            )
            resolved_by_binary[lock_bin] = resolved_map
        missing_locks = sorted(all_binaries - set(resolved_by_binary.keys()))
        if missing_locks:
            die(f"missing --lockfile for participating binary(ies): {missing_locks}")

    # Cross-binary consistency check for resolved lockfile crate versions.
    resolved_crate_versions: dict[str, str] = {}
    for b in sorted(resolved_by_binary.keys()):
        for ck, cv in resolved_by_binary[b].items():
            if ck in resolved_crate_versions and resolved_crate_versions[ck] != cv:
                die(
                    f"conflicting resolved version for crate `{ck}` across lockfiles: "
                    f"`{b}` has {cv!r} != {resolved_crate_versions[ck]!r}"
                )
            resolved_crate_versions[ck] = cv

    declared_crate_versions: dict[str, str] = {}
    for b in sorted(binary_declared_versions.keys()):
        for ck, cv in binary_declared_versions[b].items():
            if ck in declared_crate_versions and declared_crate_versions[ck] != cv:
                die(
                    f"conflicting declared crate_versions for `{ck}` across binaries: "
                    f"`{b}` has {cv!r} != {declared_crate_versions[ck]!r}"
                )
            declared_crate_versions[ck] = cv

    binary_versions: dict[str, dict[str, dict[str, str]]] = {}
    for b in sorted(active_binaries):
        binary_versions[b] = {
            "declared": dict(sorted(binary_declared_versions[b].items())),
            "resolved": dict(sorted(resolved_by_binary.get(b, {}).items())),
        }

    filtered_out_versions: dict[str, dict[str, dict[str, str]]] = {}
    for b in filtered_out_binaries:
        filtered_out_versions[b] = {
            "declared": dict(sorted(binary_declared_versions[b].items())),
            "resolved": dict(sorted(resolved_by_binary.get(b, {}).items())),
        }

    # Preserve both declared and resolved versions without overwriting declared annotations.
    crate_versions_summary = dict(sorted(declared_crate_versions.items()))
    crate_versions_summary.update(resolved_crate_versions)

    merged_rows: list[dict[str, Any]] = []
    for rkey in pooled_order:
        tr = pooled_time[rkey]
        ar = alloc_by_key[rkey]
        if tr["contender_id"] != ar["contender_id"]:
            die(
                f"contender_id mismatch for {rkey}: time={tr['contender_id']!r} "
                f"alloc={ar['contender_id']!r}"
            )
        rentries = tr["round_entries"]
        ordered_ids = sorted(rentries.keys())
        samples = [rentries[rid][0] for rid in ordered_ids]
        r_iters = [rentries[rid][1] for rid in ordered_ids]
        r_ms = [rentries[rid][2] for rid in ordered_ids]
        med_ns, min_ns, max_ns, mean_ns, cv_pct = compute_stats_from_samples(samples)
        mib_s = compute_throughput(tr["input_bytes"], med_ns, str(rkey))
        min_ms = min(r_ms)
        target_met = all(bool(rentries[rid][3]) for rid in ordered_ids)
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
                "iters_per_round": min(r_iters),
                "median_ns": round(med_ns, 4),
                "min_ns": round(min_ns, 4),
                "max_ns": round(max_ns, 4),
                "mean_ns": round(mean_ns, 4),
                "cv_pct": round(cv_pct, 3),
                "throughput_mib_s": round(mib_s, 2),
                "min_round_ms": round(min_ms, 3),
                "target_met": target_met,
                "round_ids": ordered_ids,
                "round_iters": r_iters,
                "round_ms": [round(m, 3) for m in r_ms],
                "round_ns": [round(s, 4) for s in samples],
                "ops": ar["ops"],
                "allocs_per_op": round(ar["allocs_per_op"], 4),
                "bytes_per_op": round(ar["bytes_per_op"], 4),
                "peak_bytes": ar["peak_bytes"],
            }
        )

    combined = {
        "schema_version": 5,
        "mode": "slot",
        "host": host_ref,
        "suites_filter": suites_filter_ref,
        "expected_rounds": ref_total_rounds,
        "crate_versions": dict(sorted(crate_versions_summary.items())),
        "declared_crate_versions": dict(sorted(declared_crate_versions.items())),
        "resolved_crate_versions": dict(sorted(resolved_crate_versions.items())),
        "binary_versions": binary_versions,
        "filtered_out_binaries": filtered_out_binaries,
        "filtered_out_versions": filtered_out_versions,
        "rows": merged_rows,
    }
    parent = os.path.dirname(out_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(combined, handle, indent=2, allow_nan=False)
        handle.write("\n")
    return combined


def validate_binary_version_record(raw: Any, ctx: str) -> dict[str, dict[str, str]]:
    if not isinstance(raw, dict):
        die(f"{ctx} must be an object with `declared` and `resolved` maps")
    if set(raw.keys()) != {"declared", "resolved"}:
        die(f"{ctx} must have exact keys {{'declared', 'resolved'}}, got {sorted(raw.keys())}")
    declared = validate_version_map(raw["declared"], f"{ctx}.declared", require_nonempty=True)
    resolved = validate_version_map(raw["resolved"], f"{ctx}.resolved", require_nonempty=False)
    return {"declared": declared, "resolved": resolved}


def load_slot(
    path: str,
    expected_rounds: int | None = None,
    expected_binaries: list[str] | None = None,
) -> dict[str, Any]:
    doc = read_json(path)
    if doc.get("mode") != "slot":
        die(f"`{path}` expected combined slot JSON (mode `slot`), got {doc.get('mode')!r}")
    host = validate_host(doc.get("host"), path)
    suites_filter = normalize_suites_filter(doc.get("suites_filter"), f"`{path}`.suites_filter")
    slot_expected_rounds = require_int(doc.get("expected_rounds"), f"`{path}`.expected_rounds", min_val=1)
    if expected_rounds is not None and slot_expected_rounds != expected_rounds:
        die(
            f"`{path}` expected_rounds={slot_expected_rounds} != required {expected_rounds}"
        )

    crate_versions = validate_version_map(doc.get("crate_versions"), f"`{path}`.crate_versions")
    declared_cv = validate_version_map(
        doc.get("declared_crate_versions"), f"`{path}`.declared_crate_versions"
    )
    resolved_cv = validate_version_map(
        doc.get("resolved_crate_versions"),
        f"`{path}`.resolved_crate_versions",
        require_nonempty=False,
    )

    raw_bv = doc.get("binary_versions")
    if not isinstance(raw_bv, dict) or not raw_bv:
        die(f"`{path}` missing non-empty `binary_versions` object")
    binary_versions: dict[str, dict[str, dict[str, str]]] = {}
    for bk, bv in raw_bv.items():
        bname = require_str(bk, f"`{path}`.binary_versions key", nonempty=True)
        binary_versions[bname] = validate_binary_version_record(
            bv, f"`{path}`.binary_versions[{bname}]"
        )

    raw_filtered = doc.get("filtered_out_binaries", [])
    if not isinstance(raw_filtered, list):
        die(f"`{path}`.filtered_out_binaries must be a list")
    filtered_out = [
        require_str(b, f"`{path}`.filtered_out_binaries[{i}]", nonempty=True)
        for i, b in enumerate(raw_filtered)
    ]
    if len(set(filtered_out)) != len(filtered_out):
        die(f"`{path}` duplicate entries in filtered_out_binaries: {filtered_out}")
    overlap = set(filtered_out).intersection(binary_versions.keys())
    if overlap:
        die(f"`{path}` filtered_out_binaries overlaps active binary_versions: {sorted(overlap)}")

    raw_fv = doc.get("filtered_out_versions", {})
    if not isinstance(raw_fv, dict):
        die(f"`{path}`.filtered_out_versions must be an object")
    if set(raw_fv.keys()) != set(filtered_out):
        die(
            f"`{path}`.filtered_out_versions keys {sorted(raw_fv.keys())} "
            f"!= filtered_out_binaries {sorted(filtered_out)}"
        )
    filtered_out_versions = {
        b: validate_binary_version_record(raw_fv[b], f"`{path}`.filtered_out_versions[{b}]")
        for b in sorted(filtered_out)
    }

    raw_rows = doc.get("rows")
    if not isinstance(raw_rows, list) or not raw_rows:
        die(f"`{path}` has no rows")
    seen: set[tuple[str, str, str, str, str]] = set()
    rows: list[dict[str, Any]] = []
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
        validate_contiguous_rounds(
            vr["round_ids"], slot_expected_rounds, f"`{path}` row {rkey}"
        )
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
            f"!= active row binaries {sorted(row_binaries)}"
        )

    active_sw_by_bin: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for r in rows:
        active_sw_by_bin[r["binary"]].add((r["suite_id"], r["workload_id"]))
    validate_suites_participation(
        suites_filter,
        active_sw_by_bin,
        sorted(filtered_out),
        expected_binaries,
        f"`{path}`",
    )

    all_bin_versions = dict(binary_versions)
    all_bin_versions.update(filtered_out_versions)
    has_resolved_flags = {bool(v["resolved"]) for v in all_bin_versions.values()}
    if len(has_resolved_flags) > 1:
        die(
            f"`{path}` inconsistent lockfile resolution across binaries: "
            f"some binaries have resolved versions while others are empty"
        )
    expected_declared: dict[str, str] = {}
    expected_resolved: dict[str, str] = {}
    for b in sorted(all_bin_versions.keys()):
        if all_bin_versions[b]["resolved"]:
            validate_binary_lock_provenance(
                b,
                all_bin_versions[b]["declared"],
                all_bin_versions[b]["resolved"],
                f"`{path}` binary_versions[{b}]",
            )
        for ck, cv in all_bin_versions[b]["declared"].items():
            if ck in expected_declared and expected_declared[ck] != cv:
                die(
                    f"`{path}` conflicting per-binary declared crate_versions for `{ck}`: "
                    f"`{b}` has {cv!r} != {expected_declared[ck]!r}"
                )
            expected_declared[ck] = cv
        for ck, cv in all_bin_versions[b]["resolved"].items():
            if ck in expected_resolved and expected_resolved[ck] != cv:
                die(
                    f"`{path}` conflicting per-binary resolved crate_versions for `{ck}`: "
                    f"`{b}` has {cv!r} != {expected_resolved[ck]!r}"
                )
            expected_resolved[ck] = cv
    expected_summary = dict(sorted(expected_declared.items()))
    expected_summary.update(expected_resolved)
    if declared_cv != expected_declared:
        die(
            f"`{path}` declared_crate_versions {declared_cv} != per-binary union {expected_declared}"
        )
    if resolved_cv != expected_resolved:
        die(
            f"`{path}` resolved_crate_versions {resolved_cv} != per-binary union {expected_resolved}"
        )
    if crate_versions != expected_summary:
        die(
            f"`{path}` crate_versions {crate_versions} != expected summary {expected_summary}"
        )

    return {
        "host": host,
        "suites_filter": suites_filter,
        "expected_rounds": slot_expected_rounds,
        "crate_versions": crate_versions,
        "declared_crate_versions": declared_cv,
        "resolved_crate_versions": resolved_cv,
        "binary_versions": binary_versions,
        "filtered_out_binaries": sorted(filtered_out),
        "filtered_out_versions": filtered_out_versions,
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


def normalize_isa_features(raw: str) -> str:
    return ",".join(sorted({tok.strip().lower() for tok in raw.split(",") if tok.strip()}))


def is_unidentified_cpu(host: dict[str, str]) -> bool:
    cpu = host["cpu_model"].strip().lower()
    fam = host["cpu_family"].strip().lower()
    mid = host["cpu_model_id"].strip().lower()
    if cpu in UNIDENTIFIED_CPU_MODELS:
        return True
    if not fam or fam == "unknown" or not mid or mid == "unknown":
        return True
    return False


def cpu_group_key(host: dict[str, str]) -> tuple[str, ...]:
    return (
        host["arch"],
        host["os"],
        host["cpu_model"],
        host["best_isa"],
        host["cpu_family"],
        host["cpu_model_id"],
        host["hypervisor"],
        normalize_isa_features(host["isa_features"]),
        host["runner_slot"] if is_unidentified_cpu(host) else "",
    )


def group_sort_key(gkey: tuple[str, ...]) -> tuple[Any, ...]:
    arch, os_name, cpu_model, best_isa, cpu_family, cpu_model_id, hypervisor, norm_isa, slot_disc = gkey
    return (
        ARCH_SORT_ORDER.get(arch, 99),
        OS_SORT_ORDER.get(os_name, 99),
        ISA_SORT_ORDER.get(best_isa, 99),
        cpu_model.lower(),
        cpu_family,
        cpu_model_id,
        hypervisor.lower(),
        norm_isa,
        slot_disc,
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
    ref_suites_filter = slots[0]["suites_filter"]
    ref_expected_rounds = slots[0]["expected_rounds"]
    ref_crate_versions = slots[0]["crate_versions"]
    ref_declared_cv = slots[0]["declared_crate_versions"]
    ref_resolved_cv = slots[0]["resolved_crate_versions"]
    ref_binary_versions = slots[0]["binary_versions"]
    ref_filtered_out = slots[0]["filtered_out_binaries"]
    ref_filtered_ver = slots[0]["filtered_out_versions"]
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
        if s["suites_filter"] != ref_suites_filter:
            die(
                f"suites_filter mismatch in slot `{slot_id}`: "
                f"{s['suites_filter']!r} != {ref_suites_filter!r}"
            )
        if s["expected_rounds"] != ref_expected_rounds:
            die(
                f"expected_rounds mismatch in slot `{slot_id}`: "
                f"{s['expected_rounds']} != {ref_expected_rounds}"
            )
        if s["crate_versions"] != ref_crate_versions:
            die(
                f"crate_versions mismatch in slot `{slot_id}`: "
                f"{s['crate_versions']} != {ref_crate_versions}"
            )
        if s["declared_crate_versions"] != ref_declared_cv:
            die(
                f"declared_crate_versions mismatch in slot `{slot_id}`: "
                f"{s['declared_crate_versions']} != {ref_declared_cv}"
            )
        if s["resolved_crate_versions"] != ref_resolved_cv:
            die(
                f"resolved_crate_versions mismatch in slot `{slot_id}`: "
                f"{s['resolved_crate_versions']} != {ref_resolved_cv}"
            )
        if s["binary_versions"] != ref_binary_versions:
            die(
                f"binary_versions mismatch in slot `{slot_id}`: "
                f"{s['binary_versions']} != {ref_binary_versions}"
            )
        if s["filtered_out_binaries"] != ref_filtered_out:
            die(
                f"filtered_out_binaries mismatch in slot `{slot_id}`: "
                f"{s['filtered_out_binaries']} != {ref_filtered_out}"
            )
        if s["filtered_out_versions"] != ref_filtered_ver:
            die(
                f"filtered_out_versions mismatch in slot `{slot_id}`: "
                f"{s['filtered_out_versions']} != {ref_filtered_ver}"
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

    # Order-independent group dimension validation (non-floor rows establish canonical byte count).
    rows_by_swg: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in slots[0]["rows"]:
        rows_by_swg[(r["suite_id"], r["workload_id"], r["operation_group"])].append(r)

    op_group_meta: dict[tuple[str, str, str], tuple[str, int]] = {}
    for swg, grp_rows in rows_by_swg.items():
        labels = {r["workload_label"] for r in grp_rows}
        if len(labels) != 1:
            die(f"conflicting workload_label in group {swg}: {sorted(labels)}")
        label = next(iter(labels))
        non_floor = [r for r in grp_rows if not r["is_reference_floor"]]
        floors = [r for r in grp_rows if r["is_reference_floor"]]
        if non_floor:
            nf_bytes = {int(r["input_bytes"]) for r in non_floor}
            if len(nf_bytes) != 1:
                die(f"conflicting non-floor input_bytes in group {swg}: {sorted(nf_bytes)}")
            canon_bytes = next(iter(nf_bytes))
            for fr in floors:
                fb = int(fr["input_bytes"])
                if fb not in (0, canon_bytes):
                    die(
                        f"reference floor `{fr['implementation']}` input_bytes={fb} "
                        f"conflicts with group {swg} input_bytes={canon_bytes}"
                    )
        else:
            fl_bytes = {int(r["input_bytes"]) for r in floors}
            if len(fl_bytes) != 1:
                die(f"conflicting floor-only input_bytes in group {swg}: {sorted(fl_bytes)}")
            canon_bytes = next(iter(fl_bytes))
        op_group_meta[swg] = (label, canon_bytes)

    op_group_order = sorted(
        (
            (sid, wid, og, op_group_meta[(sid, wid, og)][0], op_group_meta[(sid, wid, og)][1])
            for (sid, wid, og) in rows_by_swg.keys()
        ),
        key=lambda x: (x[0], x[1], GROUP_SORT_ORDER.get(x[2], 99), x[2]),
    )

    by_cpu: dict[tuple[str, ...], list[dict[str, Any]]] = defaultdict(list)
    for s in slots:
        by_cpu[cpu_group_key(s["host"])].append(s)

    groups_out: list[dict[str, Any]] = []
    for gkey in sorted(by_cpu.keys(), key=group_sort_key):
        arch, os_name, cpu_model, best_isa, cpu_family, cpu_model_id, hypervisor, norm_isa, _ = gkey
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
                "cpu_family": cpu_family,
                "cpu_model_id": cpu_model_id,
                "hypervisor": hypervisor,
                "best_isa": best_isa,
                "isa_features": norm_isa,
                "rustc_version": host0["rustc_version"],
                "git_sha": host0["git_sha"],
                "runs": len(entries),
                "slots": slot_names,
                "label": short_cpu_label(arch, os_name, cpu_model, best_isa),
                "workloads": workloads_data,
            }
        )

    # Disambiguate column labels if distinct hardware identities share the same short brand string.
    label_counts: dict[str, int] = defaultdict(int)
    for g in groups_out:
        label_counts[g["label"]] += 1
    if any(c > 1 for c in label_counts.values()):
        fm_counts: dict[tuple[str, str, str], int] = defaultdict(int)
        for g in groups_out:
            if label_counts[g["label"]] > 1:
                fm_counts[(g["label"], g["cpu_family"], g["cpu_model_id"])] += 1
        for g in groups_out:
            base = g["label"]
            if label_counts[base] > 1:
                if fm_counts[(base, g["cpu_family"], g["cpu_model_id"])] == 1:
                    g["label"] = f"{base} [{g['cpu_family']}/{g['cpu_model_id']}]"
                else:
                    g["label"] = (
                        f"{base} [{g['cpu_family']}/{g['cpu_model_id']}, {g['slots'][0]}]"
                    )

    return {
        "schema_version": 5,
        "total_slots": len(slots),
        "distinct_cpu_models": len(groups_out),
        "suites_filter": ref_suites_filter,
        "expected_rounds": ref_expected_rounds,
        "git_sha": ref_sha,
        "rustc_version": ref_rustc,
        "crate_versions": dict(sorted(ref_crate_versions.items())),
        "declared_crate_versions": dict(sorted(ref_declared_cv.items())),
        "resolved_crate_versions": dict(sorted(ref_resolved_cv.items())),
        "binary_versions": dict(sorted(ref_binary_versions.items())),
        "filtered_out_binaries": ref_filtered_out,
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
    """Compute contender-deduplicated competition ranks on valid (`target_met`) non-floor rows."""
    ranked_rows = [
        r for r in rows if (not r["is_reference_floor"]) and bool(r.get("target_met", False))
    ]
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

    has_invalid_fulmar = any(
        r["is_fulmar"] and (not r["is_reference_floor"]) and (not bool(r.get("target_met", False)))
        for r in rows
    )
    has_invalid_comp = any(
        (not r["is_fulmar"])
        and (not r["is_reference_floor"])
        and (not bool(r.get("target_met", False)))
        for r in rows
    )

    rank_map: dict[tuple[str, str], str] = {}
    for r in rows:
        rk = (r["binary"], r["implementation"])
        if r["is_reference_floor"]:
            rank_map[rk] = "floor"
        elif not bool(r.get("target_met", False)):
            rank_map[rk] = "invalid"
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
        "has_invalid_fulmar": has_invalid_fulmar,
        "has_invalid_comp": has_invalid_comp,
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
        f"**Distinct CPU models / ISA tiers:** {merged['distinct_cpu_models']} | "
        f"**Rounds per slot:** {merged['expected_rounds']}"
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
        if not any(
            (ev := evaluate_group(g["workloads"].get(gkey, [])))["best_fulmar"] is not None
            or ev["has_invalid_fulmar"]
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
                if ev["has_invalid_fulmar"]:
                    cells.append(f"invalid (< {MIN_VALID_ROUND_MS:.0f} ms)")
                else:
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
            elif ev["has_invalid_comp"]:
                cells.append(
                    f"`{fmt_ns(bf['median_ns'])} ns` ({tag}; comps < {MIN_VALID_ROUND_MS:.0f} ms)"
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
                if not (bool(mrow.get("target_met", False)) and bool(srow.get("target_met", False))):
                    row_cells.append(f"invalid (< {MIN_VALID_ROUND_MS:.0f} ms)")
                    continue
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
        "fastest valid (`>= 20 ms` batch) variant per `contender_id`, `alt` for secondary valid "
        "variants of the same contender, `invalid` for sub-floor batches excluded from ranking, "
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
                if bc is not None and bool(r.get("target_met", False)):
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

    # 5. Resolved Crate Versions & Build Configuration
    declared_versions = merged.get("declared_crate_versions", {})
    resolved_versions = merged.get("resolved_crate_versions", {})
    all_crate_keys = sorted(set(declared_versions.keys()) | set(resolved_versions.keys()))
    if all_crate_keys:
        lines.append("## 5. Resolved Crate Versions & Build Configuration")
        lines.append("")
        lines.append("| Crate | Resolved (`Cargo.lock`) | Declared Build / Features |")
        lines.append("|---|---|---|")
        for k in all_crate_keys:
            rv = f"`{resolved_versions[k]}`" if k in resolved_versions else "—"
            dv = f"`{declared_versions[k]}`" if k in declared_versions else "—"
            lines.append(f"| `{k}` | {rv} | {dv} |")
        lines.append("")

    return "\n".join(lines)


def _selftest() -> int:
    """Self-test combination, filtering, grouping, ranking, and fail-closed refusals."""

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
        iters_each: int = 500_000,
        is_fulmar: bool = False,
        variant: str = "",
        floor: bool = False,
        input_bytes: int = 658,
    ) -> dict[str, Any]:
        rids = round_ids if round_ids is not None else list(range(len(samples)))
        r_iters = [iters_each] * len(samples)
        r_ms = [round((ns * iters_each) / 1e6, 3) for ns in samples]
        min_ms = min(r_ms)
        target_met = min_ms >= MIN_VALID_ROUND_MS - MIN_ROUND_MS_TOL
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
            "iters_per_round": min(r_iters),
            "median_ns": round(med, 4),
            "min_ns": round(mn, 4),
            "max_ns": round(mx, 4),
            "mean_ns": round(mean_v, 4),
            "cv_pct": round(cv, 3),
            "throughput_mib_s": round(mib_s, 2),
            "min_round_ms": round(min_ms, 3),
            "target_met": target_met,
            "round_ids": rids,
            "round_iters": r_iters,
            "round_ms": r_ms,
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
        lock_h1 = os.path.join(tmp, "h1.lock")
        with open(lock_h1, "w", encoding="utf-8") as fh:
            fh.write(
                '[[package]]\nname = "bench-h1"\nversion = "0.0.0"\n'
                'dependencies = [\n "h1-proto",\n "httparse",\n]\n'
                '[[package]]\nname = "h1-proto"\nversion = "0.0.1"\n'
                'dependencies = [\n "memspan",\n]\n'
                '[[package]]\nname = "memspan"\nversion = "0.1.3"\n'
                'source = "git+https://github.com/al8n/memspan?rev=3d5ccf1ce453#3d5ccf1ce4539c672f8ba8dc0cf453013083f11d"\n'
                '[[package]]\nname = "httparse"\nversion = "1.10.1"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            )
        lock_sem = os.path.join(tmp, "sem.lock")
        with open(lock_sem, "w", encoding="utf-8") as fh:
            fh.write(
                '[[package]]\nname = "bench-semantics"\nversion = "0.0.0"\n'
                'dependencies = [\n "mime",\n]\n'
                '[[package]]\nname = "mime"\nversion = "0.3.18"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            )
        lock_empty = os.path.join(tmp, "empty.lock")
        with open(lock_empty, "w", encoding="utf-8") as fh:
            fh.write("# empty\n")
        lock_wrong_ver = os.path.join(tmp, "wrong_ver.lock")
        with open(lock_wrong_ver, "w", encoding="utf-8") as fh:
            fh.write(
                '[[package]]\nname = "bench-h1"\nversion = "0.0.0"\n'
                'dependencies = [\n "h1-proto",\n "httparse",\n]\n'
                '[[package]]\nname = "h1-proto"\nversion = "0.0.1"\n'
                'dependencies = [\n "memspan",\n]\n'
                '[[package]]\nname = "memspan"\nversion = "0.1.3"\n'
                '[[package]]\nname = "httparse"\nversion = "2.0.0"\n'
            )
        lock_prerelease = os.path.join(tmp, "prerelease.lock")
        with open(lock_prerelease, "w", encoding="utf-8") as fh:
            fh.write(
                '[[package]]\nname = "bench-h1"\nversion = "0.0.0"\n'
                'dependencies = [\n "h1-proto",\n "httparse",\n]\n'
                '[[package]]\nname = "h1-proto"\nversion = "0.0.1"\n'
                'dependencies = [\n "memspan",\n]\n'
                '[[package]]\nname = "memspan"\nversion = "0.1.3"\n'
                '[[package]]\nname = "httparse"\nversion = "1.10.1-beta.1"\n'
            )
        lock_registry_root = os.path.join(tmp, "registry_root.lock")
        with open(lock_registry_root, "w", encoding="utf-8") as fh:
            fh.write(
                '[[package]]\nname = "bench-h1"\nversion = "99.0.0"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                'dependencies = [\n "h1-proto",\n "httparse",\n]\n'
                '[[package]]\nname = "h1-proto"\nversion = "0.0.1"\n'
                'dependencies = [\n "memspan",\n]\n'
                '[[package]]\nname = "memspan"\nversion = "0.1.3"\n'
                '[[package]]\nname = "httparse"\nversion = "1.10.1"\n'
            )
        lock_unlinked_root = os.path.join(tmp, "unlinked_root.lock")
        with open(lock_unlinked_root, "w", encoding="utf-8") as fh:
            fh.write(
                '[[package]]\nname = "bench-h1"\nversion = "0.0.0"\n'
                '[[package]]\nname = "h1-proto"\nversion = "0.0.1"\n'
                '[[package]]\nname = "memspan"\nversion = "0.1.3"\n'
                '[[package]]\nname = "httparse"\nversion = "1.10.1"\n'
            )

        def write_slot(
            name: str,
            host: dict[str, str],
            *,
            fulmar_1a_mem: float,
            verilith_1a: float,
            httparse_simd_walk: float,
            httparse_scalar_walk: float,
            declared_h1: dict[str, str] | None = None,
            include_empty_sem: bool = False,
            split_rounds: bool = False,
        ) -> str:
            decl = declared_h1 or {"h1-proto": "workspace (std+memspan)", "httparse": "1.10.1 (std+simd)"}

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
                ]

            time_files: list[str] = []
            alloc_files: list[str] = []
            locks: list[str] = [f"bench-h1={lock_h1}"]
            if split_rounds:
                for ri in range(3):
                    tf = os.path.join(tmp, f"{name}_h1_time_{ri}.json")
                    with open(tf, "w", encoding="utf-8") as fh:
                        json.dump(
                            {
                                "schema_version": 1, "binary": "bench-h1", "mode": "time",
                                "host": host, "crate_versions": decl, "suites_filter": "1a",
                                "round_seed": ri, "requested_rounds": 1,
                                "rows": build_rows([ri]),
                            },
                            fh, allow_nan=False,
                        )
                    time_files.append(tf)
            else:
                tf = os.path.join(tmp, f"{name}_h1_time_0.json")
                with open(tf, "w", encoding="utf-8") as fh:
                    json.dump(
                        {
                            "schema_version": 1, "binary": "bench-h1", "mode": "time",
                            "host": host, "crate_versions": decl, "suites_filter": "1a",
                            "round_seed": 0, "requested_rounds": 3,
                            "rows": build_rows([0, 1, 2]),
                        },
                        fh, allow_nan=False,
                    )
                time_files.append(tf)

            af = os.path.join(tmp, f"{name}_h1_alloc.json")
            with open(af, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "schema_version": 1, "binary": "bench-h1", "mode": "alloc",
                        "host": host, "crate_versions": decl, "suites_filter": "1a",
                        "rows": [
                            make_alloc_row(r["suite_id"], r["workload_id"], r["operation_group"], r["contender_id"], r["implementation"])
                            for r in build_rows([0])
                        ],
                    },
                    fh, allow_nan=False,
                )
            alloc_files.append(af)

            if include_empty_sem:
                locks.append(f"bench-semantics={lock_sem}")
                if split_rounds:
                    for ri in range(3):
                        stf = os.path.join(tmp, f"{name}_sem_time_{ri}.json")
                        with open(stf, "w", encoding="utf-8") as fh:
                            json.dump(
                                {
                                    "schema_version": 1, "binary": "bench-semantics", "mode": "time",
                                    "host": host, "crate_versions": {"mime": "0.3.18"},
                                    "suites_filter": "1a",
                                    "round_seed": ri, "requested_rounds": 1, "rows": [],
                                },
                                fh, allow_nan=False,
                            )
                        time_files.append(stf)
                else:
                    stf = os.path.join(tmp, f"{name}_sem_time_0.json")
                    with open(stf, "w", encoding="utf-8") as fh:
                        json.dump(
                            {
                                "schema_version": 1, "binary": "bench-semantics", "mode": "time",
                                "host": host, "crate_versions": {"mime": "0.3.18"},
                                "suites_filter": "1a",
                                "round_seed": 0, "requested_rounds": 3, "rows": [],
                            },
                            fh, allow_nan=False,
                        )
                    time_files.append(stf)
                saf = os.path.join(tmp, f"{name}_sem_alloc.json")
                with open(saf, "w", encoding="utf-8") as fh:
                    json.dump(
                        {
                            "schema_version": 1, "binary": "bench-semantics", "mode": "alloc",
                            "host": host, "crate_versions": {"mime": "0.3.18"},
                            "suites_filter": "1a", "rows": [],
                        },
                        fh, allow_nan=False,
                    )
                alloc_files.append(saf)

            out_slot = os.path.join(tmp, f"slot_{name}.json")
            combine_slot(time_files, alloc_files, locks, out_slot, expected_rounds=3)
            return out_slot

        # 1. Filtered suite run (bench-semantics filtered out with 0 rows) loads and renders cleanly!
        s_filt = write_slot(
            "filtered",
            make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-1"),
            fulmar_1a_mem=150.0, verilith_1a=160.0, httparse_simd_walk=130.0, httparse_scalar_walk=125.0,
            include_empty_sem=True, split_rounds=True,
        )
        loaded_filt = load_slot(s_filt, expected_rounds=3)
        assert loaded_filt["filtered_out_binaries"] == ["bench-semantics"]
        assert "bench-semantics" not in loaded_filt["binary_versions"]
        md_filt = render_markdown(merge_slots([loaded_filt]))
        assert "0.00 allocs/op" in md_filt
        print("  ok: filtered suite run with empty binary combines, loads, and renders")

        # 2. Declared window overlap (seeds 0, 0, 2 even with forged row round_ids [0], [1], [2]) exits 1
        host_w = make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-w")
        w_files = []
        for idx, (seed, rid) in enumerate([(0, 0), (0, 1), (2, 2)]):
            wf = os.path.join(tmp, f"win_{idx}.json")
            with open(wf, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "schema_version": 1, "binary": "bench-h1", "mode": "time",
                        "host": host_w, "crate_versions": {"h1-proto": "workspace"},
                        "suites_filter": "1a",
                        "round_seed": seed, "requested_rounds": 1,
                        "rows": [
                            make_time_row(
                                "suite1", "1a_get_browser", "1a. get_browser",
                                "head_parse_walk", "fulmar", "h1-proto", [100.0],
                                round_ids=[rid], is_fulmar=True, variant="memspan_relaxed",
                            )
                        ],
                    },
                    fh,
                )
            w_files.append(wf)
        wa = os.path.join(tmp, "win_alloc.json")
        with open(wa, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "schema_version": 1, "binary": "bench-h1", "mode": "alloc",
                    "host": host_w, "crate_versions": {"h1-proto": "workspace"},
                    "suites_filter": "1a",
                    "rows": [make_alloc_row("suite1", "1a_get_browser", "head_parse_walk", "fulmar", "h1-proto")],
                },
                fh,
            )
        expect_fail(
            "overlapping declared round_seed window",
            lambda: combine_slot(w_files, [wa], [], os.path.join(tmp, "fail_win.json"), expected_rounds=3),
        )

        # 3. Gapped round_ids [0, 2] rejected even without --expected-rounds!
        expect_fail(
            "gapped round_ids [0, 2] without expected_rounds",
            lambda: combine_slot(
                [os.path.join(tmp, "filtered_h1_time_0.json"), os.path.join(tmp, "filtered_h1_time_2.json")],
                [os.path.join(tmp, "filtered_h1_alloc.json")],
                [],
                os.path.join(tmp, "fail_gap.json"),
            ),
        )

        # 4. --expected-rounds enforced during load_slot!
        expect_fail("mismatched expected_rounds in load_slot", lambda: load_slot(s_filt, expected_rounds=7))

        # 5. Conflicting declared feature annotations NOT erased by identical lockfiles!
        s_feat_a = write_slot(
            "feat_a",
            make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-a"),
            fulmar_1a_mem=150.0, verilith_1a=160.0, httparse_simd_walk=130.0, httparse_scalar_walk=125.0,
            declared_h1={"h1-proto": "workspace (std+memspan)", "httparse": "1.10.1 (std+simd)"},
        )
        s_feat_b = write_slot(
            "feat_b",
            make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-b"),
            fulmar_1a_mem=150.0, verilith_1a=160.0, httparse_simd_walk=130.0, httparse_scalar_walk=125.0,
            declared_h1={"h1-proto": "workspace (std+memspan)", "httparse": "1.10.1 (no_std)"},
        )
        expect_fail(
            "conflicting declared feature annotations under identical lockfiles",
            lambda: merge_slots([load_slot(s_feat_a), load_slot(s_feat_b)]),
        )

        # 6. Unknown binary in --lockfile exits 1
        expect_fail(
            "unknown binary in --lockfile",
            lambda: combine_slot(
                [os.path.join(tmp, "feat_a_h1_time_0.json")],
                [os.path.join(tmp, "feat_a_h1_alloc.json")],
                [f"bench-h1={lock_h1}", f"bench-phantom={lock_sem}"],
                os.path.join(tmp, "fail_unknown_lock.json"),
            ),
        )

        # 7. Forged min_round_ms=40.0 on 20 ns * 100 iters (actual 0.002 ms) exits 1
        bad_dur = os.path.join(tmp, "bad_dur.json")
        with open(s_feat_a, encoding="utf-8") as fh:
            bd = json.load(fh)
        bd["rows"][0]["round_ns"] = [20.0, 20.0, 20.0]
        bd["rows"][0]["round_iters"] = [100, 100, 100]
        bd["rows"][0]["iters_per_round"] = 100
        bd["rows"][0]["round_ms"] = [40.0, 40.0, 40.0]
        bd["rows"][0]["min_round_ms"] = 40.0
        bd["rows"][0]["target_met"] = True
        bd["rows"][0]["median_ns"] = 20.0
        bd["rows"][0]["min_ns"] = 20.0
        bd["rows"][0]["max_ns"] = 20.0
        bd["rows"][0]["mean_ns"] = 20.0
        bd["rows"][0]["throughput_mib_s"] = round(compute_throughput(658, 20.0, "test"), 2)
        with open(bad_dur, "w", encoding="utf-8") as fh:
            json.dump(bd, fh)
        expect_fail("forged min_round_ms inconsistent with round_ns*round_iters", lambda: load_slot(bad_dur))

        # 8. Order-independent non-floor input_bytes mismatch ([0, 110] and [110, 0] BOTH exit 1)
        for label, sizes in [("non-floor input_bytes [0, 110]", (0, 110)), ("non-floor input_bytes [110, 0]", (110, 0))]:
            bad_sz = os.path.join(tmp, f"bad_sz_{sizes[0]}_{sizes[1]}.json")
            with open(s_feat_a, encoding="utf-8") as fh:
                bs = json.load(fh)
            bs["rows"] = bs["rows"][:2]
            bs["rows"][0]["input_bytes"] = sizes[0]
            bs["rows"][0]["throughput_mib_s"] = round(compute_throughput(sizes[0], bs["rows"][0]["median_ns"], "t"), 2)
            bs["rows"][1]["input_bytes"] = sizes[1]
            bs["rows"][1]["throughput_mib_s"] = round(compute_throughput(sizes[1], bs["rows"][1]["median_ns"], "t"), 2)
            with open(bad_sz, "w", encoding="utf-8") as fh:
                json.dump(bs, fh)
            expect_fail(label, lambda p=bad_sz: merge_slots([load_slot(p)]))

        # 20. Tampered top-level declared/resolved summary diverging from binary_versions must fail.
        bad_cv = os.path.join(tmp, "bad_cv_summary.json")
        with open(s_feat_a, encoding="utf-8") as fh:
            bcv = json.load(fh)
        bcv["declared_crate_versions"]["httparse"] = "1.10.1 (tampered)"
        with open(bad_cv, "w", encoding="utf-8") as fh:
            json.dump(bcv, fh)
        expect_fail("tampered top-level declared_crate_versions", lambda: load_slot(bad_cv))

        # 21. Sub-floor (< 20 ms) timing batch MUST NOT win headline rankings or emit A/B ratios!
        short_slot_path = os.path.join(tmp, "short_batch_slot.json")
        with open(s_feat_a, encoding="utf-8") as fh:
            sb = json.load(fh)
        # Fulmar memspan: 10 ns * 1000 iters = 0.01 ms (target_met=False), SWAR valid (200 ns * 500k = 100 ms)
        sb["rows"][0] = dict(
            make_time_row(
                "suite1", "1a_get_browser", "1a. get_browser (658 B, 14h)",
                "head_parse_walk", "fulmar", "h1-proto HeaderSlots Relaxed (memspan)",
                [10.0, 10.0, 10.0], round_ids=[0, 1, 2], iters_each=1000,
                is_fulmar=True, variant="memspan_relaxed",
            ),
            binary="bench-h1", ops=100, allocs_per_op=0.0, bytes_per_op=0.0, peak_bytes=0,
        )
        sb["rows"].append(
            dict(
                make_time_row(
                    "suite1", "1a_get_browser", "1a. get_browser (658 B, 14h)",
                    "head_parse_walk", "fulmar", "h1-proto HeaderSlots Relaxed (SWAR)",
                    [200.0, 200.0, 200.0], round_ids=[0, 1, 2], iters_each=500_000,
                    is_fulmar=True, variant="swar_relaxed",
                ),
                binary="bench-h1", ops=100, allocs_per_op=0.0, bytes_per_op=0.0, peak_bytes=0,
            )
        )
        with open(short_slot_path, "w", encoding="utf-8") as fh:
            json.dump(sb, fh)
        sb_merged = merge_slots([load_slot(short_slot_path)])
        sb_ev = evaluate_group(sb_merged["groups"][0]["workloads"]["suite1::1a_get_browser::head_parse_walk"])
        assert sb_ev["rank_map"][("bench-h1", "h1-proto HeaderSlots Relaxed (memspan)")] == "invalid"
        assert sb_ev["best_fulmar"]["fulmar_variant"] == "swar_relaxed"
        assert not sb_ev["fulmar_wins"]
        sb_md = render_markdown(sb_merged)
        assert "| **Ecosystem #1 Score** | **0/1 #1** |" in sb_md
        assert "invalid (< 20 ms)" in sb_md
        print("  ok: sub-floor (< 20 ms) rows excluded from ranking and A/B ratios")

        # 22. Different CPU family/model/ISA features or unknown CPUs MUST NOT pool together,
        # while identical CPUs with differently-ordered isa_features DO pool cleanly!
        h_cpu_a = make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-c1")
        h_cpu_a["cpu_family"] = "25"
        h_cpu_a["cpu_model_id"] = "1"
        h_cpu_a["isa_features"] = "sse2,avx2"
        h_cpu_a_dup = make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-c1b")
        h_cpu_a_dup["cpu_family"] = "25"
        h_cpu_a_dup["cpu_model_id"] = "1"
        h_cpu_a_dup["isa_features"] = "avx2,sse2"
        h_cpu_b = make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-c2")
        h_cpu_b["cpu_family"] = "25"
        h_cpu_b["cpu_model_id"] = "2"
        h_cpu_b["isa_features"] = "sse2,avx2"
        h_cpu_c = make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-c3")
        h_cpu_c["cpu_family"] = "25"
        h_cpu_c["cpu_model_id"] = "1"
        h_cpu_c["isa_features"] = "sse2,avx2,bmi2"
        h_cpu_u1 = make_host("linux", "x86_64", "unknown", "avx2", "x86_64-u1")
        h_cpu_u2 = make_host("linux", "x86_64", "unknown", "avx2", "x86_64-u2")
        s_c1 = write_slot("c1", h_cpu_a, fulmar_1a_mem=150.0, verilith_1a=160.0, httparse_simd_walk=130.0, httparse_scalar_walk=125.0)
        s_c1b = write_slot("c1b", h_cpu_a_dup, fulmar_1a_mem=152.0, verilith_1a=160.0, httparse_simd_walk=130.0, httparse_scalar_walk=125.0)
        s_c2 = write_slot("c2", h_cpu_b, fulmar_1a_mem=140.0, verilith_1a=160.0, httparse_simd_walk=130.0, httparse_scalar_walk=125.0)
        s_c3 = write_slot("c3", h_cpu_c, fulmar_1a_mem=135.0, verilith_1a=160.0, httparse_simd_walk=130.0, httparse_scalar_walk=125.0)
        s_u1 = write_slot("u1", h_cpu_u1, fulmar_1a_mem=150.0, verilith_1a=160.0, httparse_simd_walk=130.0, httparse_scalar_walk=125.0)
        s_u2 = write_slot("u2", h_cpu_u2, fulmar_1a_mem=150.0, verilith_1a=160.0, httparse_simd_walk=130.0, httparse_scalar_walk=125.0)
        m_cpu = merge_slots([load_slot(p) for p in (s_c1, s_c1b, s_c2, s_c3, s_u1, s_u2)])
        assert m_cpu["distinct_cpu_models"] == 5, f"expected 5 CPU groups (c1+c1b pooled, c2, c3, u1, u2), got {m_cpu['distinct_cpu_models']}"
        assert len({g["label"] for g in m_cpu["groups"]}) == 5, "duplicate disambiguated labels"
        print("  ok: distinct CPU family/model/features and unknown CPUs kept separate; matching CPUs pooled")

        # 23. Empty, wrong-binary, and incompatible-version lockfiles must fail, while SWAR/scalar aliases succeed!
        validate_binary_lock_provenance(
            "bench-h1-swar",
            {"h1-proto-swar": "workspace (std, no memspan)"},
            {"h1-proto": "0.0.1"},
            "selftest-swar",
        )
        validate_binary_lock_provenance(
            "bench-httparse-scalar",
            {"httparse-scalar": "1.10.1 (no_std)"},
            {"httparse": "1.10.1"},
            "selftest-scalar",
        )
        expect_fail(
            "SWAR alias missing h1-proto in lockfile",
            lambda: validate_binary_lock_provenance(
                "bench-h1-swar",
                {"h1-proto-swar": "workspace (std, no memspan)"},
                {"mime": "0.3.18"},
                "selftest-swar-bad",
            ),
        )
        expect_fail(
            "empty lockfile assigned to bench-h1",
            lambda: combine_slot(
                [os.path.join(tmp, "feat_a_h1_time_0.json")],
                [os.path.join(tmp, "feat_a_h1_alloc.json")],
                [f"bench-h1={lock_empty}"],
                os.path.join(tmp, "fail_empty_lock.json"),
            ),
        )
        expect_fail(
            "MIME-only lockfile assigned to bench-h1",
            lambda: combine_slot(
                [os.path.join(tmp, "feat_a_h1_time_0.json")],
                [os.path.join(tmp, "feat_a_h1_alloc.json")],
                [f"bench-h1={lock_sem}"],
                os.path.join(tmp, "fail_mime_lock.json"),
            ),
        )
        expect_fail(
            "incompatible lockfile semver (httparse 2.0.0 vs 1.10.1)",
            lambda: combine_slot(
                [os.path.join(tmp, "feat_a_h1_time_0.json")],
                [os.path.join(tmp, "feat_a_h1_alloc.json")],
                [f"bench-h1={lock_wrong_ver}"],
                os.path.join(tmp, "fail_ver_lock.json"),
            ),
        )

        # 24. Unbounded requested_rounds (2**64) rejected in O(1) memory without OverflowError!
        huge_t = os.path.join(tmp, "huge_rounds_time.json")
        with open(huge_t, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "schema_version": 1, "binary": "bench-semantics", "mode": "time",
                    "host": host_w, "crate_versions": {"mime": "0.3.18"},
                    "suites_filter": "1a",
                    "round_seed": 0, "requested_rounds": 1 << 64, "rows": [],
                },
                fh,
            )
        huge_a = os.path.join(tmp, "huge_rounds_alloc.json")
        with open(huge_a, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "schema_version": 1, "binary": "bench-semantics", "mode": "alloc",
                    "host": host_w, "crate_versions": {"mime": "0.3.18"},
                    "suites_filter": "1a", "rows": [],
                },
                fh,
            )
        expect_fail(
            "unbounded 2^64 requested_rounds exits 1 in O(1) memory",
            lambda: combine_slot(
                [huge_t], [huge_a], [], os.path.join(tmp, "fail_huge.json"), expected_rounds=1
            ),
        )
        expect_fail(
            "unbounded 2^64 requested_rounds without expected_rounds exits 1 in O(1) memory",
            lambda: combine_slot(
                [huge_t], [huge_a], [], os.path.join(tmp, "fail_huge2.json")
            ),
        )

        # 25. 19.999 ms batch with target_met=False MUST NOT be promoted to True through combine/load!
        edge_t = os.path.join(tmp, "edge_19999_time.json")
        edge_row = make_time_row(
            "suite1", "1a_get_browser", "1a. get_browser (658 B, 14h)",
            "head_parse_walk", "fulmar", "h1-proto HeaderSlots Relaxed (memspan)",
            [199.99, 199.99, 199.99], round_ids=[0, 1, 2], iters_each=100_000,
            is_fulmar=True, variant="memspan_relaxed",
        )
        edge_row["target_met"] = False
        with open(edge_t, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "schema_version": 1, "binary": "bench-h1", "mode": "time",
                    "host": host_w, "crate_versions": {"h1-proto": "workspace (std+memspan)"},
                    "suites_filter": "1a", "round_seed": 0, "requested_rounds": 3,
                    "rows": [edge_row],
                },
                fh,
            )
        edge_a = os.path.join(tmp, "edge_19999_alloc.json")
        with open(edge_a, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "schema_version": 1, "binary": "bench-h1", "mode": "alloc",
                    "host": host_w, "crate_versions": {"h1-proto": "workspace (std+memspan)"},
                    "suites_filter": "1a",
                    "rows": [
                        make_alloc_row(
                            "suite1", "1a_get_browser", "head_parse_walk", "fulmar",
                            "h1-proto HeaderSlots Relaxed (memspan)",
                        )
                    ],
                },
                fh,
            )
        edge_slot = os.path.join(tmp, "edge_19999_slot.json")
        combine_slot([edge_t], [edge_a], [], edge_slot, expected_rounds=3)
        loaded_edge = load_slot(edge_slot, expected_rounds=3)
        assert loaded_edge["rows"][0]["target_met"] is False, "19.999 ms batch promoted to target_met=True!"
        print("  ok: 19.999 ms batch preserves target_met=False through combine and load")

        # 26. Mixed suite filters and silent competitor drops via empty binary MUST fail!
        bad_sf_t = os.path.join(tmp, "bad_sf_scalar_time.json")
        with open(bad_sf_t, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "schema_version": 1, "binary": "bench-httparse-scalar", "mode": "time",
                    "host": make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-a"),
                    "crate_versions": {"httparse-scalar": "1.10.1 (no_std)"},
                    "suites_filter": "suite4", "round_seed": 0, "requested_rounds": 3, "rows": [],
                },
                fh,
            )
        bad_sf_a = os.path.join(tmp, "bad_sf_scalar_alloc.json")
        with open(bad_sf_a, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "schema_version": 1, "binary": "bench-httparse-scalar", "mode": "alloc",
                    "host": make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-a"),
                    "crate_versions": {"httparse-scalar": "1.10.1 (no_std)"},
                    "suites_filter": "suite4", "rows": [],
                },
                fh,
            )
        expect_fail(
            "mixed suites_filter (1a vs suite4) dropping bench-httparse-scalar",
            lambda: combine_slot(
                [os.path.join(tmp, "feat_a_h1_time_0.json"), bad_sf_t],
                [os.path.join(tmp, "feat_a_h1_alloc.json"), bad_sf_a],
                [],
                os.path.join(tmp, "fail_sf.json"),
                expected_rounds=3,
            ),
        )
        # Even forging suites_filter="1a" on an empty bench-httparse-scalar fails because it owns 1a!
        forged_sf_t = os.path.join(tmp, "forged_sf_scalar_time.json")
        with open(forged_sf_t, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "schema_version": 1, "binary": "bench-httparse-scalar", "mode": "time",
                    "host": make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-a"),
                    "crate_versions": {"httparse-scalar": "1.10.1 (no_std)"},
                    "suites_filter": "1a", "round_seed": 0, "requested_rounds": 3, "rows": [],
                },
                fh,
            )
        forged_sf_a = os.path.join(tmp, "forged_sf_scalar_alloc.json")
        with open(forged_sf_a, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "schema_version": 1, "binary": "bench-httparse-scalar", "mode": "alloc",
                    "host": make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-a"),
                    "crate_versions": {"httparse-scalar": "1.10.1 (no_std)"},
                    "suites_filter": "1a", "rows": [],
                },
                fh,
            )
        expect_fail(
            "empty bench-httparse-scalar under suites_filter=1a",
            lambda: combine_slot(
                [os.path.join(tmp, "feat_a_h1_time_0.json"), forged_sf_t],
                [os.path.join(tmp, "feat_a_h1_alloc.json"), forged_sf_a],
                [],
                os.path.join(tmp, "fail_sf_forged.json"),
                expected_rounds=3,
            ),
        )
        expect_fail(
            "missing expected binary bench-httparse-scalar in load_slot",
            lambda: load_slot(
                s_filt,
                expected_rounds=3,
                expected_binaries=["bench-h1", "bench-httparse-scalar", "bench-semantics"],
            ),
        )

        # 27. Prerelease semver, registry-sourced root, and unlinked lockfile roots MUST fail!
        expect_fail(
            "prerelease 1.10.1-beta.1 against stable 1.10.1 declaration",
            lambda: combine_slot(
                [os.path.join(tmp, "feat_a_h1_time_0.json")],
                [os.path.join(tmp, "feat_a_h1_alloc.json")],
                [f"bench-h1={lock_prerelease}"],
                os.path.join(tmp, "fail_pre_lock.json"),
            ),
        )
        expect_fail(
            "registry-sourced root package 99.0.0 in lockfile",
            lambda: combine_slot(
                [os.path.join(tmp, "feat_a_h1_time_0.json")],
                [os.path.join(tmp, "feat_a_h1_alloc.json")],
                [f"bench-h1={lock_registry_root}"],
                os.path.join(tmp, "fail_reg_root.json"),
            ),
        )
        expect_fail(
            "unlinked local root package in lockfile (unreachable deps)",
            lambda: combine_slot(
                [os.path.join(tmp, "feat_a_h1_time_0.json")],
                [os.path.join(tmp, "feat_a_h1_alloc.json")],
                [f"bench-h1={lock_unlinked_root}"],
                os.path.join(tmp, "fail_unlinked_root.json"),
            ),
        )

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
        help="Cargo.lock file(s) as `<binary>=<path>` for resolved crate versions",
    )
    parser.add_argument(
        "--expected-rounds",
        type=int,
        default=None,
        help="Expected exact round count (0..N-1) per binary when combining or loading slots",
    )
    parser.add_argument(
        "--expected-binaries",
        nargs="+",
        default=None,
        help="Expected complete set of participating binary names for --combine-slot and --json",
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
            expected_binaries=args.expected_binaries,
        )
        return 0

    if not args.json:
        die("specify --selftest, --combine-slot, or --json <slot.json ...>")

    slots = [
        load_slot(
            p,
            expected_rounds=args.expected_rounds,
            expected_binaries=args.expected_binaries,
        )
        for p in args.json
    ]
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
