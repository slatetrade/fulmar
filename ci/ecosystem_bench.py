#!/usr/bin/env python3
"""Combine, validate, and render cross-CPU HTTP ecosystem benchmark results.

Run by `.github/workflows/ecosystem-bench.yml` after the isolated benchmark
binaries (`bench-h1`, `bench-h1-swar`, `bench-httparse-scalar`,
`bench-semantics`, `bench-qpack`) emit timing and allocation JSON files.
Python 3.9+ stdlib only; `--selftest` verifies combination, grouping, ranking,
cross-CPU matrix rendering, and refusal checks on synthetic fixtures.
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
    "keep_alive_exchange": "",
    "chunked_size_line": "size-line",
    "chunked_raw_body": "raw body",
    "chunked_full_request": "full POST+body",
    "head_encode": "",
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
    "keep_alive_exchange": 0,
    "chunked_size_line": 0,
    "chunked_raw_body": 1,
    "chunked_full_request": 2,
    "head_encode": 0,
    "media_type": 0,
    "accept_list": 0,
    "http_date": 0,
    "multipart": 0,
    "field_value_validate": 0,
    "qpack_decode": 0,
}

# Secondary reference groups shown in Section 4 (ranked only within themselves)
# but excluded from the Section 2 headline win matrix so parse-only scans never
# compete with full header-walking parsers.
HEADLINE_EXCLUDED_GROUPS = {"head_parse_only"}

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
    med = require_finite_float(row["median_ns"], f"{ctx}.median_ns", min_val=MIN_VALID_NS)
    mn = require_finite_float(row["min_ns"], f"{ctx}.min_ns", min_val=MIN_VALID_NS)
    mx = require_finite_float(row["max_ns"], f"{ctx}.max_ns", min_val=MIN_VALID_NS)
    mean_v = require_finite_float(row["mean_ns"], f"{ctx}.mean_ns", min_val=MIN_VALID_NS)
    cv = require_finite_float(row["cv_pct"], f"{ctx}.cv_pct", min_val=0.0)
    mib_s = require_finite_float(row["throughput_mib_s"], f"{ctx}.throughput_mib_s", min_val=0.0)
    min_round_ms = require_finite_float(row["min_round_ms"], f"{ctx}.min_round_ms", min_val=1e-9)
    target_met = require_bool(row["target_met"], f"{ctx}.target_met")

    raw_samples = row["round_ns"]
    if not isinstance(raw_samples, list) or len(raw_samples) != rounds:
        die(f"{ctx}.round_ns must be a list of length {rounds}")
    samples = [
        require_finite_float(s, f"{ctx}.round_ns[{si}]", min_val=MIN_VALID_NS)
        for si, s in enumerate(raw_samples)
    ]

    tol = max(1e-3, 1e-5 * mx)
    if mn > med + tol or med > mx + tol:
        die(f"{ctx} ({impl}) unordered timings min={mn} med={med} max={mx}")
    if mn > mean_v + tol or mean_v > mx + tol:
        die(f"{ctx} ({impl}) mean={mean_v} outside [{mn}, {mx}]")

    calc_med, calc_mn, calc_mx, calc_mean, _ = compute_stats_from_samples(samples)
    if abs(calc_med - med) > tol:
        die(f"{ctx} ({impl}) median_ns={med} inconsistent with round_ns median={calc_med}")
    if abs(calc_mn - mn) > tol or abs(calc_mx - mx) > tol:
        die(f"{ctx} ({impl}) min/max ({mn}..{mx}) inconsistent with round_ns ({calc_mn}..{calc_mx})")
    if abs(calc_mean - mean_v) > tol:
        die(f"{ctx} ({impl}) mean_ns={mean_v} inconsistent with round_ns mean={calc_mean}")

    # Verify throughput is representable without division-by-zero/overflow.
    compute_throughput(input_bytes, med, ctx)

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
        "median_ns": med,
        "min_ns": mn,
        "max_ns": mx,
        "mean_ns": mean_v,
        "cv_pct": cv,
        "throughput_mib_s": mib_s,
        "min_round_ms": min_round_ms,
        "target_met": target_met,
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


def parse_lockfile_versions(paths: list[str]) -> dict[str, str]:
    """Extract resolved crate versions (including git rev hashes) from Cargo.lock files."""
    versions: dict[str, str] = {}
    pkg_re = re.compile(r"^\[\[package\]\]\s*$")
    kv_re = re.compile(r'^([a-zA-Z0-9_-]+)\s*=\s*"([^"]*)"\s*$')

    for path in paths:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8") as handle:
                lines = handle.readlines()
        except OSError:
            continue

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


def combine_slot(
    time_paths: list[str],
    alloc_paths: list[str],
    lock_paths: list[str],
    out_path: str,
) -> dict[str, Any]:
    """Merge per-binary time (including multi-round files) and alloc JSONs for one slot."""
    if not time_paths:
        die("--combine-slot requires at least one --time JSON")
    if not alloc_paths:
        die("--combine-slot requires at least one --alloc JSON")

    host_ref: dict[str, str] | None = None
    crate_versions: dict[str, str] = {}

    # Pool time rows keyed by (binary, suite_id, workload_id, operation_group, implementation).
    time_binaries: dict[str, list[set[tuple[str, str, str, str, str]]]] = defaultdict(list)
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
            die(
                f"host/build identity mismatch in time file `{tp}`: "
                f"{host} != {host_ref}"
            )
        cv_map = doc.get("crate_versions", {})
        if not isinstance(cv_map, dict):
            die(f"`{tp}` crate_versions must be an object")
        for k, v in cv_map.items():
            ks = require_str(k, f"`{tp}`.crate_versions key", nonempty=True)
            vs = require_str(v, f"`{tp}`.crate_versions[{ks}]", nonempty=True)
            if ks in crate_versions and crate_versions[ks] != vs:
                die(f"crate_versions mismatch for `{ks}` in `{tp}`: {vs!r} != {crate_versions[ks]!r}")
            crate_versions[ks] = vs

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
                existing["round_ns"].extend(vr["round_ns"])
                existing["iters_per_round"] = min(
                    existing["iters_per_round"], vr["iters_per_round"]
                )
                existing["min_round_ms"] = min(existing["min_round_ms"], vr["min_round_ms"])
                existing["target_met"] = existing["target_met"] and vr["target_met"]
        time_binaries[binary].append(file_keys)

    for binary, key_sets in time_binaries.items():
        ref_set = key_sets[0]
        for idx, ks in enumerate(key_sets[1:], 1):
            if ks != ref_set:
                missing = sorted(ref_set - ks)
                extra = sorted(ks - ref_set)
                die(
                    f"incomplete round file #{idx} for binary `{binary}`: "
                    f"missing={missing[:3]} extra={extra[:3]}"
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
            die(
                f"host/build identity mismatch in alloc file `{ap}`: "
                f"{host} != {host_ref}"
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

    if set(time_binaries.keys()) != alloc_binaries:
        die(
            f"binary mismatch between time ({sorted(time_binaries.keys())}) "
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

    if not pooled_order:
        die("no benchmark rows present in --time files")

    # Lockfile versions override placeholder "workspace" / static strings where available.
    lock_versions = parse_lockfile_versions(lock_paths)
    crate_versions.update(lock_versions)

    merged_rows: list[dict[str, Any]] = []
    for rkey in pooled_order:
        tr = pooled_time[rkey]
        ar = alloc_by_key[rkey]
        if tr["contender_id"] != ar["contender_id"]:
            die(
                f"contender_id mismatch for {rkey}: time={tr['contender_id']!r} "
                f"alloc={ar['contender_id']!r}"
            )
        samples = tr["round_ns"]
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
                "round_ns": [round(s, 4) for s in samples],
                "ops": ar["ops"],
                "allocs_per_op": round(ar["allocs_per_op"], 4),
                "bytes_per_op": round(ar["bytes_per_op"], 4),
                "peak_bytes": ar["peak_bytes"],
            }
        )

    combined = {
        "schema_version": 2,
        "mode": "slot",
        "host": host_ref,
        "crate_versions": dict(sorted(crate_versions.items())),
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
    cv_raw = doc.get("crate_versions", {})
    if not isinstance(cv_raw, dict):
        die(f"`{path}` crate_versions must be an object")
    crate_versions = {
        require_str(k, f"`{path}`.crate_versions key", nonempty=True): require_str(
            v, f"`{path}`.crate_versions[{k}]", nonempty=True
        )
        for k, v in cv_raw.items()
    }
    raw_rows = doc.get("rows")
    if not isinstance(raw_rows, list) or not raw_rows:
        die(f"`{path}` has no rows")
    seen: set[tuple[str, str, str, str, str]] = set()
    rows: list[dict[str, Any]] = []
    for idx, r in enumerate(raw_rows):
        vr = validate_time_row(r, path, idx)
        ar = validate_alloc_row(r, path, idx)
        binary = require_str(r.get("binary"), f"`{path}` rows[{idx}].binary", nonempty=True)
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
        merged = dict(vr)
        merged["binary"] = binary
        merged["ops"] = ar["ops"]
        merged["allocs_per_op"] = ar["allocs_per_op"]
        merged["bytes_per_op"] = ar["bytes_per_op"]
        merged["peak_bytes"] = ar["peak_bytes"]
        rows.append(merged)
    return {
        "host": host,
        "crate_versions": crate_versions,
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


def merge_slots(slots: list[dict[str, Any]]) -> dict[str, Any]:
    if not slots:
        die("no slot JSONs provided")

    seen_slots: set[str] = set()
    ref_sha = slots[0]["host"]["git_sha"]
    ref_rustc = slots[0]["host"]["rustc_version"]
    all_versions: dict[str, str] = {}
    ref_row_keys: set[tuple[str, str, str, str, str]] | None = None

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
        for ck, cv in s["crate_versions"].items():
            if ck in all_versions and all_versions[ck] != cv:
                die(
                    f"crate_versions mismatch for `{ck}` in slot `{slot_id}`: "
                    f"{cv!r} != {all_versions[ck]!r}"
                )
            all_versions[ck] = cv

        cur_keys = {
            (r["binary"], r["suite_id"], r["workload_id"], r["operation_group"], r["implementation"])
            for r in s["rows"]
        }
        if ref_row_keys is None:
            ref_row_keys = cur_keys
        elif cur_keys != ref_row_keys:
            missing = sorted(ref_row_keys - cur_keys)
            extra = sorted(cur_keys - ref_row_keys)
            die(
                f"incomplete or mismatched row set in slot `{slot_id}`: "
                f"missing={missing[:3]} extra={extra[:3]}"
            )

        for r in s["rows"]:
            if not r["target_met"]:
                low_duration_warnings.append(
                    {
                        "slot": slot_id,
                        "workload_id": r["workload_id"],
                        "operation_group": r["operation_group"],
                        "implementation": r["implementation"],
                        "min_round_ms": r["min_round_ms"],
                    }
                )
            if r["is_fulmar"]:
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
                            "workload_id": r["workload_id"],
                            "operation_group": r["operation_group"],
                            "implementation": r["implementation"],
                            "allocs_per_op": float(r["allocs_per_op"]),
                            "bytes_per_op": float(r["bytes_per_op"]),
                            "peak_bytes": int(r["peak_bytes"]),
                        }
                    )

    by_cpu: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    # Canonical (suite_id, workload_id, operation_group, workload_label, input_bytes) order.
    op_group_seen: set[tuple[str, str]] = set()
    op_group_order: list[tuple[str, str, str, str, int]] = []
    for s in slots:
        h = s["host"]
        gkey = (h["arch"], h["os"], h["cpu_model"], h["best_isa"])
        by_cpu[gkey].append(s)
        for r in s["rows"]:
            wg = (r["workload_id"], r["operation_group"])
            if wg not in op_group_seen:
                op_group_seen.add(wg)
                op_group_order.append(
                    (
                        r["suite_id"],
                        r["workload_id"],
                        r["operation_group"],
                        r["workload_label"],
                        int(r["input_bytes"]),
                    )
                )

    op_group_order.sort(
        key=lambda x: (x[0], x[1], GROUP_SORT_ORDER.get(x[2], 99), x[2])
    )

    groups_out: list[dict[str, Any]] = []
    for gkey in sorted(by_cpu.keys(), key=group_sort_key):
        arch, os_name, cpu_model, best_isa = gkey
        entries = by_cpu[gkey]
        host0 = entries[0]["host"]
        slot_names = sorted(e["host"]["runner_slot"] for e in entries)

        by_key: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
        for e in entries:
            for r in e["rows"]:
                by_key[
                    (r["workload_id"], r["operation_group"], r["binary"], r["implementation"])
                ].append(r)

        workloads_data: dict[str, list[dict[str, Any]]] = {}
        for (_, wid, op_group, _, _) in op_group_order:
            group_key = f"{wid}::{op_group}"
            impls = [
                (impl, obs)
                for (w, og, _bin, impl), obs in by_key.items()
                if w == wid and og == op_group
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
                # Use max across slots for allocation counters so a nonzero
                # allocation in any slot is never masked by median aggregation.
                allocs_op = max(float(o["allocs_per_op"]) for o in obs)
                bytes_op = max(float(o["bytes_per_op"]) for o in obs)
                peak_b = max(int(o["peak_bytes"]) for o in obs)
                min_round_ms = min(float(o["min_round_ms"]) for o in obs)
                target_met = all(bool(o["target_met"]) for o in obs)
                agg_rows.append(
                    {
                        "binary": str(ref["binary"]),
                        "suite_id": str(ref["suite_id"]),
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
            agg_rows.sort(key=lambda r: (r["median_ns"], r["implementation"]))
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
        "schema_version": 2,
        "total_slots": len(slots),
        "distinct_cpu_models": len(groups_out),
        "git_sha": ref_sha,
        "rustc_version": ref_rustc,
        "crate_versions": dict(sorted(all_versions.items())),
        "fulmar_alloc_summary": {
            "all_zero": (
                fulmar_max_allocs == 0.0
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
                "group_key": f"{wid}::{og}",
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
        cid: min(crows, key=lambda r: (r["median_ns"], r["implementation"]))
        for cid, crows in by_contender.items()
    }

    # Standard competition ranking (1 + strictly faster distinct contenders).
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
        min(comp_bests, key=lambda r: (r["median_ns"], r["implementation"]))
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
    fulmar_wins = (
        best_fulmar is not None and best_comp is not None and fulmar_rank == 1
    )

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
    if alloc_summary["all_zero"]:
        lines.append(
            "- **Fulmar heap allocations (all underlying observations):** "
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
            f"fell below the 20 ms round floor even at the iteration cap."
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
        "`fulmar` is strictly faster than the fastest non-floor competitor; `parse-only` "
        "reference rows appear in Section 4 under their own sub-table)."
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
        ("1a_get_browser::head_parse_walk", "memspan_relaxed", "swar_relaxed", "1a `get_browser` Relaxed"),
        ("1a_get_browser::head_parse_walk", "memspan_strict", "swar_strict", "1a `get_browser` Strict"),
        ("1b_request_fields::head_parse_walk", "memspan_relaxed", "swar_relaxed", "1b `request_fields` Relaxed"),
        ("1b_request_fields::head_parse_walk", "memspan_strict", "swar_strict", "1b `request_fields` Strict"),
        ("1c_response::head_parse_walk", "memspan_relaxed", "swar_relaxed", "1c `response` Relaxed"),
        ("1c_response::head_parse_walk", "memspan_strict", "swar_strict", "1c `response` Strict"),
        ("1d_classic_httparse::head_parse_walk", "memspan_relaxed", "swar_relaxed", "1d Classic `httparse` Relaxed"),
        ("1d_classic_httparse::head_parse_walk", "memspan_strict", "swar_strict", "1d Classic `httparse` Strict"),
        ("1e_minimal_api_get::head_parse_walk", "memspan_relaxed", "swar_relaxed", "1e Minimal GET Relaxed"),
        ("1e_minimal_api_get::head_parse_walk", "memspan_strict", "swar_strict", "1e Minimal GET Strict"),
        ("1f_keep_alive::keep_alive_exchange", "memspan_keepalive", "swar_keepalive", "1f Keep-Alive Reuse"),
        ("2a_chunked_4k::chunked_raw_body", "memspan_stateless_chunked", "swar_stateless_chunked", "2a Chunked 4 KiB (`parse_chunk`+trailers)"),
        ("2a_chunked_4k::chunked_size_line", "memspan_chunk_size", "swar_chunk_size", "2a Chunked 4 KiB (`parse_chunk_size`)"),
        ("2a_chunked_4k::chunked_full_request", "memspan", "swar", "2a Chunked 4 KiB (`Connection::handle`)"),
        ("2b_chunked_64k::chunked_raw_body", "memspan_stateless_chunked", "swar_stateless_chunked", "2b Chunked 64 KiB (`parse_chunk`+trailers)"),
        ("2b_chunked_64k::chunked_size_line", "memspan_chunk_size", "swar_chunk_size", "2b Chunked 64 KiB (`parse_chunk_size`)"),
        ("2b_chunked_64k::chunked_full_request", "memspan", "swar", "2b Chunked 64 KiB (`Connection::handle`)"),
        ("3a_encode_get_browser::head_encode", "memspan", "swar", "3a Encode `get_browser`"),
        ("3b_encode_request_fields::head_encode", "memspan", "swar", "3b Encode `request_fields`"),
        ("3c_encode_response::head_encode", "memspan", "swar", "3c Encode `response`"),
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
    """Self-test combination, grouping, ranking, tie rules, and refusal paths."""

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
        med: float,
        *,
        is_fulmar: bool = False,
        variant: str = "",
        floor: bool = False,
        input_bytes: int = 658,
        rounds: int = 3,
        target_met: bool = True,
    ) -> dict[str, Any]:
        samples = [med] * rounds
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
            "rounds": rounds,
            "iters_per_round": 10000,
            "median_ns": med,
            "min_ns": med,
            "max_ns": med,
            "mean_ns": med,
            "cv_pct": 0.0,
            "throughput_mib_s": round(
                (input_bytes / (1024 * 1024)) / (med * 1e-9), 2
            )
            if input_bytes
            else 0.0,
            "min_round_ms": 55.0 if target_met else 5.0,
            "target_met": target_met,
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
            t_rows_base = [
                make_time_row(
                    "suite1",
                    "1a_get_browser",
                    "1a. get_browser (658 B, 14h)",
                    "head_parse_walk",
                    "fulmar",
                    "h1-proto HeaderSlots Relaxed (memspan)",
                    fulmar_1a_mem,
                    is_fulmar=True,
                    variant="memspan_relaxed",
                    rounds=1 if split_rounds else 3,
                ),
                make_time_row(
                    "suite1",
                    "1a_get_browser",
                    "1a. get_browser (658 B, 14h)",
                    "head_parse_walk",
                    "fulmar",
                    "h1-proto HeaderSlots Relaxed (SWAR)",
                    fulmar_1a_swar,
                    is_fulmar=True,
                    variant="swar_relaxed",
                    rounds=1 if split_rounds else 3,
                ),
                make_time_row(
                    "suite1",
                    "1a_get_browser",
                    "1a. get_browser (658 B, 14h)",
                    "head_parse_walk",
                    "verilith-http",
                    "verilith-http parse_request + walk",
                    verilith_1a,
                    rounds=1 if split_rounds else 3,
                ),
                make_time_row(
                    "suite1",
                    "1a_get_browser",
                    "1a. get_browser (658 B, 14h)",
                    "head_parse_walk",
                    "httparse",
                    "httparse SIMD (parse + walk)",
                    httparse_simd_walk,
                    rounds=1 if split_rounds else 3,
                ),
                make_time_row(
                    "suite1",
                    "1a_get_browser",
                    "1a. get_browser (658 B, 14h)",
                    "head_parse_walk",
                    "httparse",
                    "httparse scalar/SWAR (parse + walk, no_std)",
                    httparse_scalar_walk,
                    rounds=1 if split_rounds else 3,
                ),
                make_time_row(
                    "suite1",
                    "1a_get_browser",
                    "1a. get_browser (658 B, 14h)",
                    "head_parse_only",
                    "httparse",
                    "httparse SIMD (parse only)",
                    httparse_only,
                    rounds=1 if split_rounds else 3,
                ),
                make_time_row(
                    "suite2",
                    "2a_chunked_4k",
                    "2a. Chunked 4 KiB (64x64 B)",
                    "chunked_size_line",
                    "fulmar",
                    "h1-proto parse_chunk_size (memspan)",
                    fulmar_2a_sz,
                    is_fulmar=True,
                    variant="memspan_chunk_size",
                    input_bytes=4096,
                    rounds=1 if split_rounds else 3,
                ),
                make_time_row(
                    "suite2",
                    "2a_chunked_4k",
                    "2a. Chunked 4 KiB (64x64 B)",
                    "chunked_size_line",
                    "httparse",
                    "httparse::parse_chunk_size (default binary)",
                    httparse_2a_sz,
                    input_bytes=4096,
                    rounds=1 if split_rounds else 3,
                ),
                make_time_row(
                    "suite2",
                    "2a_chunked_4k",
                    "2a. Chunked 4 KiB (64x64 B)",
                    "chunked_raw_body",
                    "fulmar",
                    "h1-proto parse_chunk + parse_chunk_trailers_into (memspan)",
                    fulmar_2a_body,
                    is_fulmar=True,
                    variant="memspan_stateless_chunked",
                    input_bytes=4096,
                    rounds=1 if split_rounds else 3,
                ),
                make_time_row(
                    "suite2",
                    "2a_chunked_4k",
                    "2a. Chunked 4 KiB (64x64 B)",
                    "chunked_raw_body",
                    "simoom-http1",
                    "simoom-http1 BodyDecoder::chunked",
                    simoom_2a_body,
                    input_bytes=4096,
                    rounds=1 if split_rounds else 3,
                ),
                make_time_row(
                    "suite3",
                    "3b_encode_request_fields",
                    "3b. Head Encode request_fields (4,096 B, 40h)",
                    "head_encode",
                    "bytes-raw-floor",
                    "BytesMut raw slice writer",
                    180.0,
                    floor=True,
                    input_bytes=4096,
                    rounds=1 if split_rounds else 3,
                ),
                make_time_row(
                    "suite3",
                    "3b_encode_request_fields",
                    "3b. Head Encode request_fields (4,096 B, 40h)",
                    "head_encode",
                    "fulmar",
                    "h1-proto open_request (memspan)",
                    350.0,
                    is_fulmar=True,
                    variant="memspan",
                    input_bytes=4096,
                    rounds=1 if split_rounds else 3,
                ),
                make_time_row(
                    "suite3",
                    "3b_encode_request_fields",
                    "3b. Head Encode request_fields (4,096 B, 40h)",
                    "head_encode",
                    "simoom-http1",
                    "simoom-http1 HeadWriter (reused Vec)",
                    520.0,
                    input_bytes=4096,
                    rounds=1 if split_rounds else 3,
                ),
            ]
            a_rows = [
                make_alloc_row(
                    r["suite_id"],
                    r["workload_id"],
                    r["operation_group"],
                    r["contender_id"],
                    r["implementation"],
                    allocs=fulmar_alloc_1a
                    if r["implementation"] == "h1-proto HeaderSlots Relaxed (memspan)"
                    else 0.0,
                    peak=fulmar_peak_1a
                    if r["implementation"] == "h1-proto HeaderSlots Relaxed (memspan)"
                    else 0,
                )
                for r in t_rows_base
            ]
            time_files: list[str] = []
            num_files = 3 if split_rounds else 1
            for ri in range(num_files):
                tf = os.path.join(tmp, f"{name}_time_{ri}.json")
                with open(tf, "w", encoding="utf-8") as fh:
                    json.dump(
                        {
                            "schema_version": 1,
                            "binary": "bench-h1",
                            "mode": "time",
                            "host": host,
                            "crate_versions": {"h1-proto": "workspace"},
                            "rows": t_rows_base,
                        },
                        fh,
                        allow_nan=False,
                    )
                time_files.append(tf)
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
            combine_slot(time_files, [af], [lock_path], out_slot)
            return out_slot

        # 1. Cross-binary multi-round pooling + contender deduplication + operation group separation:
        # On epyc:
        # - 1a: httparse SIMD (130) & scalar (125) are both faster than fulmar (150), verilith (160) slower
        #   => fulmar must be #2 (1 distinct faster contender: httparse), NOT #3!
        #   => httparse parse-only (90) is in head_parse_only and must NOT affect 1a head_parse_walk!
        # - 2a chunked_size_line: fulmar 20 vs httparse 25 => #1
        # - 2a chunked_raw_body: fulmar 40 vs simoom 30 => #2 (size_line 20 must NOT give fulmar #1 on raw_body!)
        # - 3b: BytesMut floor (180) must NOT steal #1 from fulmar (350 vs simoom 520) => #1
        s1 = write_slot(
            "epyc1",
            make_host("linux", "x86_64", "AMD EPYC 7763 64-Core Processor", "avx2", "x86_64-1"),
            fulmar_1a_mem=150.0,
            fulmar_1a_swar=210.0,
            verilith_1a=160.0,
            httparse_simd_walk=130.0,
            httparse_scalar_walk=125.0,
            httparse_only=90.0,
            fulmar_2a_sz=20.0,
            httparse_2a_sz=25.0,
            fulmar_2a_body=40.0,
            simoom_2a_body=30.0,
            split_rounds=True,
        )
        s2 = write_slot(
            "epyc2",
            make_host("linux", "x86_64", "AMD EPYC 7763 64-Core Processor", "avx2", "x86_64-2"),
            fulmar_1a_mem=152.0,
            fulmar_1a_swar=212.0,
            verilith_1a=162.0,
            httparse_simd_walk=132.0,
            httparse_scalar_walk=127.0,
            httparse_only=92.0,
            fulmar_2a_sz=20.0,
            httparse_2a_sz=25.0,
            fulmar_2a_body=40.0,
            simoom_2a_body=30.0,
        )
        s3 = write_slot(
            "m1",
            make_host("macos", "aarch64", "Apple M1 (Virtual)", "neon", "aarch64-macos"),
            fulmar_1a_mem=140.0,
            fulmar_1a_swar=180.0,
            verilith_1a=140.0,  # exact tie with fulmar!
            httparse_simd_walk=160.0,
            httparse_scalar_walk=155.0,
            httparse_only=95.0,
            fulmar_2a_sz=22.0,
            httparse_2a_sz=26.0,
            fulmar_2a_body=35.0,
            simoom_2a_body=45.0,
        )
        loaded_s1 = load_slot(s1)
        assert loaded_s1["rows"][0]["rounds"] == 3
        print("  ok: multi-round pooling produces rounds=3")

        merged = merge_slots([loaded_s1, load_slot(s2), load_slot(s3)])
        assert merged["distinct_cpu_models"] == 2
        assert merged["crate_versions"]["memspan"] == "0.1.3 (git 3d5ccf1ce453)"
        assert merged["fulmar_alloc_summary"]["all_zero"] is True
        md = render_markdown(merged)

        # Verify contender deduplication (httparse counts once -> fulmar is #2 on 1a, not #3)
        epyc_group = merged["groups"][0]
        ev_1a = evaluate_group(epyc_group["workloads"]["1a_get_browser::head_parse_walk"])
        assert ev_1a["fulmar_rank"] == 2, f"expected #2, got {ev_1a['fulmar_rank']}"
        print("  ok: multiple httparse variants count as 1 contender (fulmar #2)")

        # Verify operation group separation (size-line 20ns cannot win raw_body 40ns vs simoom 30ns)
        ev_2a_sz = evaluate_group(epyc_group["workloads"]["2a_chunked_4k::chunked_size_line"])
        ev_2a_body = evaluate_group(epyc_group["workloads"]["2a_chunked_4k::chunked_raw_body"])
        assert ev_2a_sz["fulmar_rank"] == 1 and ev_2a_sz["fulmar_wins"] is True
        assert ev_2a_body["fulmar_rank"] == 2 and ev_2a_body["fulmar_wins"] is False
        print("  ok: Suite 2 size-line and raw-body ranked independently")

        # Verify tie rule consistency on M1 1a (fulmar 140 == verilith 140 -> #1 (tie) in headline & #1 in table)
        m1_group = merged["groups"][1]
        ev_m1_1a = evaluate_group(m1_group["workloads"]["1a_get_browser::head_parse_walk"])
        assert ev_m1_1a["fulmar_rank"] == 1 and ev_m1_1a["fulmar_tied_first"] is True
        assert "**#1 (tie)**" in md
        print("  ok: tie rule consistent across headline and detailed tables")

        # Verify zero-alloc claim derived from observations (and absent when nonzero in 1 of 2 slots!)
        assert "every slot and workload" in md
        s2_nonzero = write_slot(
            "epyc2_nz",
            make_host("linux", "x86_64", "AMD EPYC 7763 64-Core Processor", "avx2", "x86_64-2"),
            fulmar_1a_mem=152.0,
            fulmar_1a_swar=212.0,
            verilith_1a=162.0,
            httparse_simd_walk=132.0,
            httparse_scalar_walk=127.0,
            httparse_only=92.0,
            fulmar_2a_sz=20.0,
            httparse_2a_sz=25.0,
            fulmar_2a_body=40.0,
            simoom_2a_body=30.0,
            fulmar_alloc_1a=1.0,
            fulmar_peak_1a=16,
        )
        merged_nz = merge_slots([loaded_s1, load_slot(s2_nonzero)])
        assert merged_nz["fulmar_alloc_summary"]["all_zero"] is False
        assert merged_nz["fulmar_alloc_summary"]["max_peak_bytes"] == 16
        md_nz = render_markdown(merged_nz)
        assert "WARNING — Non-zero Fulmar allocation observed" in md_nz
        assert "every slot and workload" not in md_nz
        print("  ok: nonzero Fulmar allocation in minority slot surfaces warning and suppresses zero-alloc claim")

        # Refusal checks:
        # 1. Host mismatch between time and alloc
        bad_alloc_host = os.path.join(tmp, "bad_alloc_host.json")
        with open(os.path.join(tmp, "epyc2_alloc.json"), encoding="utf-8") as fh:
            ad = json.load(fh)
        ad["host"] = make_host("macos", "aarch64", "Apple M1 (Virtual)", "neon", "aarch64-macos")
        with open(bad_alloc_host, "w", encoding="utf-8") as fh:
            json.dump(ad, fh)
        expect_fail(
            "mismatched host between time and alloc",
            lambda: combine_slot(
                [os.path.join(tmp, "epyc2_time_0.json")],
                [bad_alloc_host],
                [],
                os.path.join(tmp, "fail1.json"),
            ),
        )

        # 2. Extra unmatched alloc row
        extra_alloc = os.path.join(tmp, "extra_alloc.json")
        with open(os.path.join(tmp, "epyc2_alloc.json"), encoding="utf-8") as fh:
            ad2 = json.load(fh)
        ad2["rows"].append(
            make_alloc_row("suite1", "1a_get_browser", "head_parse_walk", "extra", "phantom")
        )
        with open(extra_alloc, "w", encoding="utf-8") as fh:
            json.dump(ad2, fh)
        expect_fail(
            "extra unmatched alloc row",
            lambda: combine_slot(
                [os.path.join(tmp, "epyc2_time_0.json")],
                [extra_alloc],
                [],
                os.path.join(tmp, "fail2.json"),
            ),
        )

        # 3. String boolean is_fulmar="false"
        str_bool_slot = os.path.join(tmp, "str_bool.json")
        with open(s2, encoding="utf-8") as fh:
            sd = json.load(fh)
        sd["rows"][0]["is_fulmar"] = "false"
        with open(str_bool_slot, "w", encoding="utf-8") as fh:
            json.dump(sd, fh)
        expect_fail("string boolean is_fulmar", lambda: load_slot(str_bool_slot))

        # 4. Negative peak_bytes in combined slot
        neg_peak_slot = os.path.join(tmp, "neg_peak.json")
        with open(s2, encoding="utf-8") as fh:
            sd2 = json.load(fh)
        sd2["rows"][0]["peak_bytes"] = -1
        with open(neg_peak_slot, "w", encoding="utf-8") as fh:
            json.dump(sd2, fh)
        expect_fail("negative peak_bytes in combined slot", lambda: load_slot(neg_peak_slot))

        # 5. Subnormal 1e-320 ns median
        subnormal_slot = os.path.join(tmp, "subnormal.json")
        with open(s2, encoding="utf-8") as fh:
            sd3 = json.load(fh)
        sd3["rows"][0]["median_ns"] = 1e-320
        sd3["rows"][0]["min_ns"] = 1e-320
        sd3["rows"][0]["max_ns"] = 1e-320
        sd3["rows"][0]["mean_ns"] = 1e-320
        sd3["rows"][0]["round_ns"] = [1e-320, 1e-320, 1e-320]
        with open(subnormal_slot, "w", encoding="utf-8") as fh:
            json.dump(sd3, fh)
        expect_fail("subnormal 1e-320 ns timing", lambda: load_slot(subnormal_slot))

        # 6. NaN median_ns
        nan_slot = os.path.join(tmp, "nan_slot.json")
        with open(s2, encoding="utf-8") as fh:
            raw_txt = fh.read()
        raw_txt = raw_txt.replace('"median_ns": 152.0', '"median_ns": NaN', 1)
        with open(nan_slot, "w", encoding="utf-8") as fh:
            fh.write(raw_txt)
        expect_fail("NaN median_ns", lambda: load_slot(nan_slot))

        # 7. Duplicate runner_slot in merge_slots
        expect_fail("duplicate runner_slot in merge", lambda: merge_slots([load_slot(s2), load_slot(s2)]))

        # 8. Mismatched git_sha in merge_slots
        diff_sha_slot = write_slot(
            "diff_sha",
            make_host("linux", "x86_64", "AMD EPYC 7763 64-Core Processor", "avx2", "x86_64-9", sha="cafebabe9999"),
            fulmar_1a_mem=150.0,
            fulmar_1a_swar=210.0,
            verilith_1a=160.0,
            httparse_simd_walk=130.0,
            httparse_scalar_walk=125.0,
            httparse_only=90.0,
            fulmar_2a_sz=20.0,
            httparse_2a_sz=25.0,
            fulmar_2a_body=40.0,
            simoom_2a_body=30.0,
        )
        expect_fail("mismatched git_sha in merge", lambda: merge_slots([load_slot(s2), load_slot(diff_sha_slot)]))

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
    parser.add_argument("--lockfile", nargs="*", default=[], help="Cargo.lock file(s) for crate versions")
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
        combine_slot(args.time, args.alloc, args.lockfile, args.out)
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
