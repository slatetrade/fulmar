#!/usr/bin/env python3
"""Combine, validate, and render cross-CPU HTTP ecosystem benchmark results.

Run by `.github/workflows/ecosystem-bench.yml` after the isolated benchmark
binaries (`bench-h1`, `bench-h1-swar`, `bench-httparse-scalar`,
`bench-semantics`, `bench-qpack`, `bench-h2`, `bench-h3`) emit timing and
allocation JSON files.
Python 3.10+ stdlib only.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
import tempfile
from collections import defaultdict
from statistics import median
from typing import Any

MIN_VALID_ROUND_NS = 20_000_000
MIN_VALID_ROUND_MS = 20.0
SCHEMA_VERSION = 1

SUITE_TITLES: dict[str, str] = {
    "suite1": "Suite 1 — HTTP/1.1 Request & Response Head Parsing",
    "suite2": "Suite 2 — HTTP/1.1 Chunked Transfer-Encoding Decoding",
    "suite3": "Suite 3 — HTTP/1.1 Outbound Head Encoding",
    "suite4": "Suite 4 — HTTP Semantics (`http-semantics` vs Ecosystem)",
    "suite5": "Suite 5 — HTTP/3 QPACK Static-Table Decoding",
    "suite6": "Suite 6 — HTTP/2 Core (`h2-proto` vs Ecosystem)",
    "suite7": "Suite 7 — HTTP/3 & QPACK Core (`h3-proto` vs Ecosystem)",
}

# Suites whose headline groups enforce a strict zero-allocation contract on all
# ranked contenders. Suites 6 and 7 include stateful HPACK/QPACK dynamic tables
# and full HTTP/2 & HTTP/3 connection state machines that allocate on heap tiers;
# their allocation counts are always reported alongside timing rather than gating rank.
ZERO_ALLOC_SUITES = frozenset({"suite1", "suite2", "suite3", "suite4", "suite5"})

GROUP_DISPLAY_SUFFIX: dict[str, str] = {
    "head_parse_walk": "",
    "head_parse_walk_varied": "varied heads",
    "head_parse_only": "parse-only (ref)",
    "head_parse_exchange": "stateful client exchange",
    "head_parse_exchange_head_only": "stateful client exchange, head-only",
    "head_parse_transport": "async transport + conn setup",
    "head_parse_owned": "owned Vec head decoder",
    "keep_alive_exchange": "",
    "chunked_size_line": "size-line",
    "chunked_raw_body": "raw body",
    "chunked_raw_body_copy": "raw body, copy/in-place",
    "chunked_full_request": "full POST+body",
    "chunked_full_request_owned": "full POST+body, owned Vec",
    "head_encode": "",
    "head_encode_exchange": "stateful server exchange",
    "head_encode_owned": "owned HeaderMap + BytesMut",
    "media_type": "",
    "media_type_alloc": "allocating params Vec",
    "media_type_owned": "owned case-normalized String",
    "accept_list": "",
    "accept_list_alloc": "allocating params Vec",
    "http_date": "",
    "http_date_owned": "owned String convenience API",
    "multipart_framing": "borrowed boundary framing",
    "multipart_parsed": "full async header-map parser",
    "field_value_validate": "",
    "qpack_decode_borrowed": "zero-copy borrowed streaming",
    "qpack_decode_owned": "Bytes -> owned Vec",
    "hpack_decode": "",
    "hpack_encode": "",
    "huffman_decode": "",
    "huffman_encode": "",
    "h2_frame_header": "9-byte frame header",
    "h2_frame_full": "full frame decode",
    "h2_exchange_sans_io": "sans-I/O",
    "h2_exchange_async": "async runtime (ref)",
    "h2_hundred_sans_io": "sans-I/O",
    "h2_hundred_async": "async runtime (ref)",
    "h2_body_sans_io": "sans-I/O",
    "h2_body_async": "async runtime (ref)",
    "qpack_decode_static": "",
    "qpack_encode_static": "",
    "qpack_dyn_via_conn": "via Connection",
    "qpack_dyn_codec": "standalone codec (ref)",
    "h3_stream_frames": "sans-I/O",
    "h3_stream_frames_async": "async RecvStream (ref)",
    "h3_exchange_sans_io": "sans-I/O",
    "h3_exchange_async": "async runtime (ref)",
}

GROUP_SORT_ORDER: dict[str, int] = {
    "head_parse_walk": 0,
    "head_parse_walk_varied": 1,
    "head_parse_only": 2,
    "head_parse_exchange": 3,
    "head_parse_exchange_head_only": 4,
    "head_parse_transport": 5,
    "head_parse_owned": 6,
    "keep_alive_exchange": 0,
    "chunked_size_line": 0,
    "chunked_raw_body": 1,
    "chunked_raw_body_copy": 2,
    "chunked_full_request": 3,
    "chunked_full_request_owned": 4,
    "head_encode": 0,
    "head_encode_exchange": 1,
    "head_encode_owned": 2,
    "media_type": 0,
    "media_type_alloc": 1,
    "media_type_owned": 2,
    "accept_list": 0,
    "accept_list_alloc": 1,
    "http_date": 0,
    "http_date_owned": 1,
    "multipart_framing": 0,
    "multipart_parsed": 1,
    "field_value_validate": 0,
    "qpack_decode_borrowed": 0,
    "qpack_decode_owned": 1,
    "hpack_decode": 0,
    "hpack_encode": 0,
    "huffman_decode": 0,
    "huffman_encode": 1,
    "h2_frame_header": 0,
    "h2_frame_full": 1,
    "h2_exchange_sans_io": 0,
    "h2_exchange_async": 1,
    "h2_hundred_sans_io": 0,
    "h2_hundred_async": 1,
    "h2_body_sans_io": 0,
    "h2_body_async": 1,
    "qpack_decode_static": 0,
    "qpack_encode_static": 0,
    "qpack_dyn_via_conn": 0,
    "qpack_dyn_codec": 1,
    "h3_stream_frames": 0,
    "h3_stream_frames_async": 1,
    "h3_exchange_sans_io": 0,
    "h3_exchange_async": 1,
}

# Secondary reference groups shown in Section 4 (ranked only within themselves)
# but excluded from the Section 2 headline win matrix.
HEADLINE_EXCLUDED_GROUPS = frozenset(
    {
        "head_parse_only",
        "head_parse_exchange",
        "head_parse_exchange_head_only",
        "head_parse_transport",
        "head_parse_owned",
        "chunked_raw_body_copy",
        "chunked_full_request_owned",
        "head_encode_owned",
        "media_type_alloc",
        "media_type_owned",
        "accept_list_alloc",
        "http_date_owned",
        "multipart_parsed",
        "qpack_decode_owned",
        "h2_exchange_async",
        "h2_hundred_async",
        "h2_body_async",
        "qpack_dyn_codec",
        "h3_stream_frames_async",
        "h3_exchange_async",
    }
)

ISA_SORT_ORDER = {"avx512": 0, "avx512-basic": 1, "avx2": 2, "sse4.2": 3, "sse2": 4, "neon": 5, "scalar": 6}
ARCH_SORT_ORDER = {"x86_64": 0, "aarch64": 1}
OS_SORT_ORDER = {"linux": 0, "macos": 1}

AB_PAIRS = [
    ("suite1::1a_get_browser::head_parse_walk", "memspan_strict", "swar_strict", "1a `get_browser`"),
    ("suite1::1a_get_browser::head_parse_walk", "memspan_conn_walk", "swar_conn_walk", "1a `get_browser` `Connection::handle`"),
    ("suite1::1a_get_browser::head_parse_walk_varied", "memspan_strict", "swar_strict", "1a `get_browser` varied"),
    ("suite1::1a_get_browser::head_parse_walk_varied", "memspan_conn_walk", "swar_conn_walk", "1a `get_browser` varied `Connection::handle`"),
    ("suite1::1b_request_fields::head_parse_walk", "memspan_strict", "swar_strict", "1b `request_fields`"),
    ("suite1::1b_request_fields::head_parse_walk", "memspan_conn_walk", "swar_conn_walk", "1b `request_fields` `Connection::handle`"),
    ("suite1::1b_request_fields::head_parse_walk_varied", "memspan_strict", "swar_strict", "1b `request_fields` varied"),
    ("suite1::1b_request_fields::head_parse_walk_varied", "memspan_conn_walk", "swar_conn_walk", "1b `request_fields` varied `Connection::handle`"),
    ("suite1::1c_response::head_parse_walk", "memspan_strict", "swar_strict", "1c `response`"),
    ("suite1::1c_response::head_parse_walk", "memspan_conn_walk", "swar_conn_walk", "1c `response` `Connection::handle`"),
    ("suite1::1c_response::head_parse_walk_varied", "memspan_strict", "swar_strict", "1c `response` varied"),
    ("suite1::1c_response::head_parse_walk_varied", "memspan_conn_walk", "swar_conn_walk", "1c `response` varied `Connection::handle`"),
    ("suite1::1d_classic_httparse::head_parse_walk", "memspan_strict", "swar_strict", "1d Classic `httparse`"),
    ("suite1::1d_classic_httparse::head_parse_walk", "memspan_conn_walk", "swar_conn_walk", "1d Classic `httparse` `Connection::handle`"),
    ("suite1::1d_classic_httparse::head_parse_walk_varied", "memspan_strict", "swar_strict", "1d Classic `httparse` varied"),
    ("suite1::1d_classic_httparse::head_parse_walk_varied", "memspan_conn_walk", "swar_conn_walk", "1d Classic `httparse` varied `Connection::handle`"),
    ("suite1::1e_minimal_api_get::head_parse_walk", "memspan_strict", "swar_strict", "1e Minimal GET"),
    ("suite1::1e_minimal_api_get::head_parse_walk", "memspan_conn_walk", "swar_conn_walk", "1e Minimal GET `Connection::handle`"),
    ("suite1::1e_minimal_api_get::head_parse_walk_varied", "memspan_strict", "swar_strict", "1e Minimal GET varied"),
    ("suite1::1e_minimal_api_get::head_parse_walk_varied", "memspan_conn_walk", "swar_conn_walk", "1e Minimal GET varied `Connection::handle`"),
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


def die(message: str) -> None:
    print(f"\n**ecosystem-bench report failed:** {message}\n", file=sys.stderr)
    sys.exit(1)


def read_json(path: str) -> dict[str, Any]:
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        die(f"cannot read JSON `{path}`: {exc}")
    if not isinstance(data, dict):
        die(f"`{path}` top-level JSON is not an object")
    return data


def compute_throughput(input_bytes: int, median_ns: float) -> float:
    if input_bytes <= 0 or median_ns <= 0.0:
        return 0.0
    return (input_bytes / (1024.0 * 1024.0)) / (median_ns * 1e-9)


def compute_stats(samples: list[float]) -> tuple[float, float, float, float, float]:
    ordered = sorted(samples)
    med = float(median(ordered))
    mean_v = sum(ordered) / len(ordered)
    var = sum((x - mean_v) ** 2 for x in ordered) / len(ordered)
    cv = (math.sqrt(var) / mean_v) * 100.0 if mean_v > 0.0 else 0.0
    return med, ordered[0], ordered[-1], mean_v, cv


def normalize_host(host: dict[str, Any], path: str) -> dict[str, str]:
    required = ("os", "arch", "cpu_model", "cpu_family", "cpu_model_id", "hypervisor", "best_isa", "isa_features", "rustc_version", "git_sha", "runner_slot")
    if not isinstance(host, dict):
        die(f"`{path}` missing `host` object")
    out = {k: str(host.get(k, "")).strip() for k in required}
    out["os"] = out["os"].lower()
    out["arch"] = out["arch"].lower()
    out["best_isa"] = out["best_isa"].lower()
    for k in ("os", "arch", "cpu_model", "best_isa", "runner_slot"):
        if not out[k]:
            die(f"`{path}` host.{k} is empty")
    return out


def validate_contiguous_rounds(round_ids: list[int], expected: int | None, ctx: str) -> int:
    ordered = sorted(round_ids)
    n = expected if expected is not None else len(ordered)
    if n < 1 or ordered != list(range(n)):
        die(f"{ctx} expected contiguous round IDs 0..{n - 1}, got {ordered}")
    return n


def combine_slot(
    time_paths: list[str],
    alloc_paths: list[str],
    out_path: str,
    expected_rounds: int | None = None,
    expected_binaries: list[str] | None = None,
) -> dict[str, Any]:
    if not time_paths or not alloc_paths:
        die("--combine-slot requires both --time and --alloc files")

    ref_host: dict[str, str] | None = None
    ref_filter: str | None = None
    crate_versions: dict[str, str] = {}
    intervals_by_bin: dict[str, list[int]] = defaultdict(list)
    time_rows: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
    time_bins: set[str] = set()

    for path in time_paths:
        doc = read_json(path)
        if doc.get("schema_version") != SCHEMA_VERSION or doc.get("mode") != "time":
            die(f"`{path}` is not a schema v{SCHEMA_VERSION} timing JSON")
        binary = str(doc.get("binary", "")).strip()
        host = normalize_host(doc.get("host", {}), path)
        suites_filter = str(doc.get("suites_filter", "all")).strip().lower()
        seed = int(doc["round_seed"])
        req = int(doc["requested_rounds"])

        if ref_host is None:
            ref_host, ref_filter = host, suites_filter
        elif host != ref_host or suites_filter != ref_filter:
            die(f"`{path}` host or suites_filter differs within slot `{ref_host['runner_slot']}`")

        crate_versions.update(doc.get("crate_versions", {}))
        time_bins.add(binary)
        intervals_by_bin[binary].extend(range(seed, seed + req))

        for row in doc.get("rows", []):
            key = (binary, row["suite_id"], row["workload_id"], row["operation_group"], row["implementation"])
            samples = [float(x) for x in row["round_ns"]]
            if not samples or not all(math.isfinite(x) and x > 0.0 for x in samples):
                die(f"`{path}` invalid round_ns for {key}")
            if key not in time_rows:
                entry = dict(row)
                entry["binary"] = binary
                entry["round_ids"] = [int(x) for x in row["round_ids"]]
                entry["round_iters"] = [int(x) for x in row["round_iters"]]
                entry["round_elapsed_ns"] = [int(x) for x in row["round_elapsed_ns"]]
                entry["round_ns"] = samples
                time_rows[key] = entry
            else:
                acc = time_rows[key]
                acc["round_ids"].extend(int(x) for x in row["round_ids"])
                acc["round_iters"].extend(int(x) for x in row["round_iters"])
                acc["round_elapsed_ns"].extend(int(x) for x in row["round_elapsed_ns"])
                acc["round_ns"].extend(samples)

    assert ref_host is not None and ref_filter is not None

    alloc_rows: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
    alloc_bins: set[str] = set()
    for path in alloc_paths:
        doc = read_json(path)
        if doc.get("schema_version") != SCHEMA_VERSION or doc.get("mode") != "alloc":
            die(f"`{path}` is not a schema v{SCHEMA_VERSION} alloc JSON")
        binary = str(doc.get("binary", "")).strip()
        if binary in alloc_bins:
            die(f"duplicate --alloc file for binary `{binary}`")
        alloc_bins.add(binary)
        if normalize_host(doc.get("host", {}), path) != ref_host:
            die(f"`{path}` host differs from time files")
        for row in doc.get("rows", []):
            key = (binary, row["suite_id"], row["workload_id"], row["operation_group"], row["implementation"])
            alloc_rows[key] = row

    if time_bins != alloc_bins:
        die(f"binary mismatch between --time ({sorted(time_bins)}) and --alloc ({sorted(alloc_bins)})")
    if expected_binaries is not None and time_bins != set(expected_binaries):
        die(f"expected binaries {sorted(expected_binaries)}, got {sorted(time_bins)}")

    resolved_rounds = expected_rounds
    for b in sorted(time_bins):
        resolved_rounds = validate_contiguous_rounds(intervals_by_bin[b], resolved_rounds, f"binary `{b}`")
    if set(time_rows.keys()) != set(alloc_rows.keys()):
        die("time and alloc row sets do not match")

    assert resolved_rounds is not None
    combined: list[dict[str, Any]] = []
    for key in sorted(time_rows.keys()):
        t, a = time_rows[key], alloc_rows[key]
        validate_contiguous_rounds(t["round_ids"], resolved_rounds, f"row {key}")
        order = sorted(range(len(t["round_ids"])), key=lambda i: t["round_ids"][i])
        r_ids = [t["round_ids"][i] for i in order]
        r_iters = [t["round_iters"][i] for i in order]
        r_el = [t["round_elapsed_ns"][i] for i in order]
        r_ns = [t["round_ns"][i] for i in order]
        med, mn, mx, mean_v, cv = compute_stats(r_ns)
        min_el = min(r_el)
        combined.append(
            {
                "binary": t["binary"],
                "suite_id": t["suite_id"],
                "workload_id": t["workload_id"],
                "workload_label": t["workload_label"],
                "operation_group": t["operation_group"],
                "contender_id": t["contender_id"],
                "input_bytes": int(t["input_bytes"]),
                "implementation": t["implementation"],
                "is_fulmar": bool(t["is_fulmar"]),
                "fulmar_variant": str(t["fulmar_variant"]),
                "is_reference_floor": bool(t["is_reference_floor"]),
                "scope_note": str(t["scope_note"]),
                "rounds": len(r_ids),
                "iters_per_round": min(r_iters),
                "median_ns": med,
                "min_ns": mn,
                "max_ns": mx,
                "mean_ns": mean_v,
                "cv_pct": cv,
                "throughput_mib_s": compute_throughput(int(t["input_bytes"]), med),
                "min_round_ms": min_el / 1e6,
                "target_met": min_el >= MIN_VALID_ROUND_NS,
                "round_ids": r_ids,
                "round_iters": r_iters,
                "round_elapsed_ns": r_el,
                "round_ms": [el / 1e6 for el in r_el],
                "round_ns": r_ns,
                "alloc_ops": int(a["ops"]),
                "allocs_per_op": float(a["allocs_per_op"]),
                "bytes_per_op": float(a["bytes_per_op"]),
                "peak_bytes": int(a["peak_bytes"]),
            }
        )

    slot_doc = {
        "schema_version": SCHEMA_VERSION,
        "host": ref_host,
        "suites_filter": ref_filter,
        "expected_rounds": resolved_rounds,
        "binaries": sorted(time_bins),
        "crate_versions": dict(sorted(crate_versions.items())),
        "rows": combined,
    }
    if os.path.dirname(out_path):
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(slot_doc, fh, indent=2, allow_nan=False)
        fh.write("\n")
    return slot_doc


def load_slot(
    path: str,
    expected_rounds: int | None = None,
    expected_binaries: list[str] | None = None,
) -> dict[str, Any]:
    doc = read_json(path)
    if doc.get("schema_version") != SCHEMA_VERSION:
        die(f"`{path}` schema_version={doc.get('schema_version')}, expected {SCHEMA_VERSION}")
    doc["host"] = normalize_host(doc.get("host", {}), path)
    if expected_rounds is not None and int(doc.get("expected_rounds", 0)) != expected_rounds:
        die(f"`{path}` expected_rounds={doc.get('expected_rounds')} != {expected_rounds}")
    bins = sorted(doc.get("binaries", []))
    if expected_binaries is not None and set(bins) != set(expected_binaries):
        die(f"`{path}` binaries={bins}, expected {sorted(expected_binaries)}")
    return doc


def short_cpu_label(arch: str, os_name: str, cpu_model: str, best_isa: str) -> str:
    clean = re.sub(r"\s+", " ", cpu_model).strip()
    clean = re.sub(r"\bCPU\b", "", clean)
    clean = re.sub(r"\b\d+-Core Processor\b", "", clean)
    clean = re.sub(r"\s*@\s*[0-9.]+GHz", "", clean)
    clean = re.sub(r"\s+", " ", clean).strip(" ,-") or f"{os_name}/{arch}"
    isa_tag = "AVX-512" if best_isa == "avx512" else best_isa.upper()
    if os_name == "macos":
        return f"{clean} (macOS {isa_tag})"
    if arch == "aarch64":
        return f"{clean} (Linux {isa_tag})"
    return f"{clean} ({isa_tag})"


def short_comp_name(impl: str) -> str:
    for prefix, short in (
        ("verilith-http", "verilith"),
        ("verilith_hpack::", "verilith-hpack"),
        ("verilith_qpack::", "verilith-qpack"),
        ("thhp", "thhp"),
        ("simoom-http1", "simoom"),
        ("picohttpparser-sys", "pico"),
        ("httparse scalar/SWAR", "httparse-swar"),
        ("httparse::parse_chunk_size scalar", "httparse-swar"),
        ("httparse", "httparse"),
        ("httpcodec", "httpcodec"),
        ("trillium-http", "trillium"),
        ("chunked_transfer", "chunked_xfer"),
        ("http::Request", "http"),
        ("mime::", "mime"),
        ("mediatype::", "mediatype"),
        ("httpdate", "httpdate"),
        ("multer::", "multer"),
        ("nghttp2", "nghttp2"),
        ("lshpack", "ls-hpack"),
        ("ntex_h2::", "ntex-h2"),
        ("hpack::", "hpack"),
        ("fluke_hpack::", "fluke-hpack"),
        ("httlib_hpack::", "httlib-hpack"),
        ("httlib_huffman::", "httlib-huffman"),
        ("turnloop_http::", "turnloop"),
        ("octets::", "octets"),
        ("fluke_h2_parse::", "fluke-h2"),
        ("loona_h2::", "loona-h2"),
        ("h2::", "h2"),
        ("nghttp3", "nghttp3"),
        ("lsqpack", "ls-qpack"),
        ("quiche::", "quiche"),
        ("h3::", "h3"),
        ("qpack::", "qpack"),
    ):
        if impl.startswith(prefix):
            return short
    return impl.split()[0]


def short_fulmar_tag(row: dict[str, Any]) -> str:
    return {
        "memspan_strict": "memspan-strict",
        "memspan_strict_bytes": "memspan-bytes",
        "swar_strict": "SWAR-strict",
        "memspan_stateless_chunked": "memspan-chunk",
        "swar_stateless_chunked": "SWAR-chunk",
        "memspan_chunk_size": "memspan-sz",
        "swar_chunk_size": "SWAR-sz",
        "memspan": "memspan",
        "memspan_keepalive": "memspan",
        "memspan_fresh": "memspan",
        "swar": "SWAR",
        "swar_keepalive": "SWAR",
        "swar_fresh": "SWAR",
        "memspan_conn_walk": "memspan",
        "memspan_conn_walk_into": "memspan-slots",
        "swar_conn_walk": "SWAR",
        "decode": "decode",
        "decode_into": "decode_into",
        "encode_field": "encode_field",
        "from_buffers": "from_buffers",
        "header": "header",
        "full": "full",
        "conn": "conn",
        "from": "from",
    }.get(str(row.get("fulmar_variant", "")), "fulmar")


def group_label(workload_label: str, op_group: str) -> str:
    suffix = GROUP_DISPLAY_SUFFIX.get(op_group, op_group)
    return f"{workload_label} [{suffix}]" if suffix else workload_label


def normalize_isa(raw: str) -> str:
    return ",".join(sorted({t.strip().lower() for t in raw.split(",") if t.strip()}))


def cpu_group_key(h: dict[str, str]) -> tuple[str, ...]:
    unknown = h["cpu_model"].lower() in ("", "unknown", "generic")
    return (
        h["arch"],
        h["os"],
        h["cpu_model"],
        h["best_isa"],
        h["cpu_family"],
        h["cpu_model_id"],
        h["hypervisor"],
        normalize_isa(h["isa_features"]),
        h["runner_slot"] if unknown else "",
    )


def parse_expected_slots(specs: list[str] | None) -> dict[str, tuple[str, str]] | None:
    if specs is None:
        return None
    out: dict[str, tuple[str, str]] = {}
    for spec in specs:
        if "=" not in spec or "/" not in spec.split("=", 1)[1]:
            die(f"invalid --expected-slots entry `{spec}` (expected `<slot>=<os>/<arch>`)")
        slot_id, os_arch = spec.split("=", 1)
        exp_os, exp_arch = os_arch.split("/", 1)
        out[slot_id.strip()] = (exp_os.strip().lower(), exp_arch.strip().lower())
    return out


def merge_slots(
    slots: list[dict[str, Any]],
    expected_slots: dict[str, tuple[str, str]] | None = None,
) -> dict[str, Any]:
    if not slots:
        die("no slot JSONs provided")

    seen_slots: dict[str, tuple[str, str]] = {}
    ref_sha = slots[0]["host"]["git_sha"]
    ref_rustc = slots[0]["host"]["rustc_version"]
    ref_filter = slots[0]["suites_filter"]
    ref_rounds = slots[0]["expected_rounds"]
    ref_versions = slots[0]["crate_versions"]

    fulmar_obs = 0
    fulmar_max_allocs = 0.0
    fulmar_max_bytes = 0.0
    fulmar_max_peak = 0
    fulmar_nonzero: list[dict[str, Any]] = []
    low_dur: list[dict[str, Any]] = []

    for s in slots:
        h = s["host"]
        sid = h["runner_slot"]
        if sid in seen_slots:
            die(f"duplicate runner_slot `{sid}`")
        seen_slots[sid] = (h["os"], h["arch"])
        if h["git_sha"] != ref_sha or h["rustc_version"] != ref_rustc:
            die(f"git_sha or rustc_version mismatch in slot `{sid}`")
        if s["suites_filter"] != ref_filter or s["expected_rounds"] != ref_rounds:
            die(f"suites_filter or expected_rounds mismatch in slot `{sid}`")

        for r in s["rows"]:
            if not r["target_met"]:
                low_dur.append({"slot": sid, "workload_id": r["workload_id"], "implementation": r["implementation"], "min_round_ms": r["min_round_ms"]})
            if r["is_fulmar"] and r["suite_id"] in ZERO_ALLOC_SUITES:
                fulmar_obs += 1
                a, b, p = float(r["allocs_per_op"]), float(r["bytes_per_op"]), int(r["peak_bytes"])
                fulmar_max_allocs = max(fulmar_max_allocs, a)
                fulmar_max_bytes = max(fulmar_max_bytes, b)
                fulmar_max_peak = max(fulmar_max_peak, p)
                if a > 0.0 or b > 0.0 or p > 0:
                    fulmar_nonzero.append({"slot": sid, "workload_id": r["workload_id"], "implementation": r["implementation"], "allocs_per_op": a, "bytes_per_op": b, "peak_bytes": p})

    if expected_slots is not None:
        if set(seen_slots.keys()) != set(expected_slots.keys()):
            die(f"runner fleet mismatch: expected {sorted(expected_slots)}, got {sorted(seen_slots)}")
        for sid, exp in expected_slots.items():
            if seen_slots[sid] != exp:
                die(f"slot `{sid}` platform {seen_slots[sid]} != expected {exp}")

    op_meta: dict[tuple[str, str, str], tuple[str, int]] = {}
    for r in slots[0]["rows"]:
        swg = (r["suite_id"], r["workload_id"], r["operation_group"])
        if swg not in op_meta or not r["is_reference_floor"]:
            op_meta[swg] = (r["workload_label"], int(r["input_bytes"]))
    op_order = sorted(
        ((s, w, og, lbl, sz) for (s, w, og), (lbl, sz) in op_meta.items()),
        key=lambda x: (x[0], x[1], GROUP_SORT_ORDER.get(x[2], 99), x[2]),
    )

    by_cpu: dict[tuple[str, ...], list[dict[str, Any]]] = defaultdict(list)
    for s in slots:
        by_cpu[cpu_group_key(s["host"])].append(s)

    groups_out: list[dict[str, Any]] = []
    for gkey in sorted(
        by_cpu.keys(),
        key=lambda k: (ARCH_SORT_ORDER.get(k[0], 99), OS_SORT_ORDER.get(k[1], 99), ISA_SORT_ORDER.get(k[3], 99), k[2].lower(), k[4], k[5]),
    ):
        arch, os_name, cpu_model, best_isa, fam, mid, hv, norm_isa, _ = gkey
        entries = sorted(by_cpu[gkey], key=lambda e: e["host"]["runner_slot"])
        by_key: dict[tuple[str, str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
        for e in entries:
            for r in e["rows"]:
                by_key[(r["suite_id"], r["workload_id"], r["operation_group"], r["binary"], r["implementation"])].append(r)

        workloads: dict[str, list[dict[str, Any]]] = {}
        for sid, wid, og, _, _ in op_order:
            gk = f"{sid}::{wid}::{og}"
            agg: list[dict[str, Any]] = []
            for (s_id, w_id, o_g, _b, impl), obs in by_key.items():
                if (s_id, w_id, o_g) != (sid, wid, og):
                    continue
                ref = obs[0]
                med_ns = float(median(float(o["median_ns"]) for o in obs))
                agg.append(
                    {
                        "binary": ref["binary"],
                        "suite_id": sid,
                        "workload_id": wid,
                        "workload_label": ref["workload_label"],
                        "operation_group": og,
                        "contender_id": ref["contender_id"],
                        "input_bytes": int(ref["input_bytes"]),
                        "implementation": impl,
                        "is_fulmar": bool(ref["is_fulmar"]),
                        "fulmar_variant": str(ref["fulmar_variant"]),
                        "is_reference_floor": bool(ref["is_reference_floor"]),
                        "scope_note": str(ref["scope_note"]),
                        "median_ns": med_ns,
                        "min_ns": min(float(o["min_ns"]) for o in obs),
                        "max_ns": max(float(o["max_ns"]) for o in obs),
                        "cv_pct": float(median(float(o["cv_pct"]) for o in obs)),
                        "throughput_mib_s": compute_throughput(int(ref["input_bytes"]), med_ns),
                        "allocs_per_op": max(float(o["allocs_per_op"]) for o in obs),
                        "bytes_per_op": max(float(o["bytes_per_op"]) for o in obs),
                        "peak_bytes": max(int(o["peak_bytes"]) for o in obs),
                        "min_round_ms": min(float(o["min_round_ms"]) for o in obs),
                        "target_met": all(bool(o["target_met"]) for o in obs),
                        "runs": len(obs),
                    }
                )
            agg.sort(key=lambda r: (r["median_ns"], r["binary"], r["implementation"]))
            workloads[gk] = agg

        groups_out.append(
            {
                "arch": arch,
                "os": os_name,
                "cpu_model": cpu_model,
                "cpu_family": fam,
                "cpu_model_id": mid,
                "hypervisor": hv,
                "best_isa": best_isa,
                "isa_features": norm_isa,
                "runs": len(entries),
                "slots": [e["host"]["runner_slot"] for e in entries],
                "label": short_cpu_label(arch, os_name, cpu_model, best_isa),
                "workloads": workloads,
            }
        )

    counts: dict[str, int] = defaultdict(int)
    for g in groups_out:
        counts[g["label"]] += 1
    for g in groups_out:
        if counts[g["label"]] > 1:
            g["label"] = f"{g['label']} [{g['cpu_family']}/{g['cpu_model_id']}]"

    return {
        "schema_version": SCHEMA_VERSION,
        "total_slots": len(slots),
        "distinct_cpu_models": len(groups_out),
        "suites_filter": ref_filter,
        "expected_rounds": ref_rounds,
        "git_sha": ref_sha,
        "rustc_version": ref_rustc,
        "crate_versions": dict(sorted(ref_versions.items())),
        "fulmar_alloc_summary": {
            "observation_count": fulmar_obs,
            "all_zero": fulmar_obs > 0 and fulmar_max_allocs == 0.0 and fulmar_max_bytes == 0.0 and fulmar_max_peak == 0,
            "max_allocs_per_op": fulmar_max_allocs,
            "max_bytes_per_op": fulmar_max_bytes,
            "max_peak_bytes": fulmar_max_peak,
            "nonzero_observations": fulmar_nonzero,
        },
        "low_duration_warnings": low_dur,
        "group_order": [
            {
                "suite_id": s,
                "workload_id": w,
                "operation_group": og,
                "group_key": f"{s}::{w}::{og}",
                "workload_label": lbl,
                "display_label": group_label(lbl, og),
                "input_bytes": sz,
                "in_headline": og not in HEADLINE_EXCLUDED_GROUPS,
            }
            for s, w, og, lbl, sz in op_order
        ],
        "groups": groups_out,
    }


def evaluate_group(rows: list[dict[str, Any]]) -> dict[str, Any]:
    non_floor = [r for r in rows if not r["is_reference_floor"]]
    has_fulmar = any(r["is_fulmar"] for r in non_floor)
    timing_ok = all(bool(r.get("target_met", False)) for r in non_floor)
    is_zero_alloc = (
        bool(rows)
        and (rows[0]["suite_id"] in ZERO_ALLOC_SUITES)
        and (rows[0]["operation_group"] not in HEADLINE_EXCLUDED_GROUPS)
    )
    alloc_ok = not is_zero_alloc or all(
        float(r.get("allocs_per_op", 0.0)) == 0.0 and float(r.get("bytes_per_op", 0.0)) == 0.0 and int(r.get("peak_bytes", 0)) == 0
        for r in non_floor
    )

    if not (timing_ok and alloc_ok and non_floor):
        rank_map = {
            (r["binary"], r["implementation"]): (
                "floor" if r["is_reference_floor"] else ("invalid" if not r.get("target_met", False) else "unranked")
            )
            for r in rows
        }
        return {
            "ranking_complete": False,
            "timing_complete": timing_ok,
            "alloc_contract_ok": alloc_ok,
            "has_fulmar": has_fulmar,
            "best_fulmar": None,
            "best_comp": None,
            "fulmar_rank": None,
            "fulmar_tied_first": False,
            "fulmar_wins": False,
            "rank_map": rank_map,
        }

    by_cid: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in non_floor:
        by_cid[r["contender_id"]].append(r)
    best_by_cid = {cid: min(rs, key=lambda r: (r["median_ns"], r["binary"], r["implementation"])) for cid, rs in by_cid.items()}
    rank_by_cid = {
        cid: 1 + sum(1 for other in best_by_cid.values() if other["median_ns"] < best["median_ns"])
        for cid, best in best_by_cid.items()
    }

    best_fulmar = best_by_cid.get("fulmar")
    comps = [r for cid, r in best_by_cid.items() if cid != "fulmar"]
    best_comp = min(comps, key=lambda r: (r["median_ns"], r["binary"], r["implementation"])) if comps else None
    f_rank = rank_by_cid.get("fulmar")
    f_tied = best_fulmar is not None and best_comp is not None and f_rank == 1 and best_fulmar["median_ns"] == best_comp["median_ns"]

    rank_map = {}
    for r in rows:
        rk = (r["binary"], r["implementation"])
        if r["is_reference_floor"]:
            rank_map[rk] = "floor"
        else:
            b = best_by_cid[r["contender_id"]]
            rank_map[rk] = f"#{rank_by_cid[r['contender_id']]}" if (r["binary"], r["implementation"]) == (b["binary"], b["implementation"]) else "alt"

    return {
        "ranking_complete": True,
        "timing_complete": True,
        "alloc_contract_ok": True,
        "has_fulmar": has_fulmar,
        "best_fulmar": best_fulmar,
        "best_comp": best_comp,
        "fulmar_rank": f_rank,
        "fulmar_tied_first": f_tied,
        "fulmar_wins": best_fulmar is not None and best_comp is not None and f_rank == 1,
        "rank_map": rank_map,
    }


CONNECTION_ENTRY = "Connection::handle"
SLOTS_ENTRY = "Connection::handle_into"
BYTES_ENTRY = "Strict, bytes"
H3_CONN_STREAM_ENTRY = "Connection::handle_stream"
QPACK_FROM_ENTRY = "encode_field_section_from"
HPACK_DECODE_INTO_ENTRY = "Decoder::decode_into"
HPACK_FROM_BUFFERS_ENTRY = "Encoder::from_buffers"


def fulmar_entry(row: dict[str, Any]) -> str:
    """The `fulmar` call a row times: one of the driver/API variants, or else the primary entry.

    The time of a caller that takes the request line as bytes must not stand for one that takes it as `&str`, which
    most competitors give. Similarly, a driver's `Connection` path stands beside a stateless stream/codec entry.
    """
    # Longer names first when one is a prefix of another.
    entries = (
        SLOTS_ENTRY,
        H3_CONN_STREAM_ENTRY,
        CONNECTION_ENTRY,
        BYTES_ENTRY,
        QPACK_FROM_ENTRY,
        HPACK_DECODE_INTO_ENTRY,
        HPACK_FROM_BUFFERS_ENTRY,
    )
    return next((e for e in entries if e in row["implementation"]), "")


def headline_lines(rows: list[dict[str, Any]]) -> list[tuple[str, list[dict[str, Any]]]]:
    """One headline line for each `fulmar` call in `rows`, each against the same competitors.

    A driver of ours pays for a `Connection`, so its calls stand beside the stateless readers
    rather than behind the faster of them.
    """
    entries = sorted({fulmar_entry(r) for r in rows if r["is_fulmar"] and not r["is_reference_floor"]})
    return [(e, [r for r in rows if not r["is_fulmar"] or fulmar_entry(r) == e]) for e in entries]


def fmt_ns(ns: float) -> str:
    return f"{ns:,.2f}"


def render_markdown(merged: dict[str, Any]) -> str:
    groups = merged["groups"]
    group_order = merged["group_order"]
    alloc_summary = merged["fulmar_alloc_summary"]
    low_dur = merged["low_duration_warnings"]
    lines: list[str] = []

    title = (
        f"# Fulmar HTTP Ecosystem Benchmark — {groups[0]['label']}"
        if merged["total_slots"] == 1
        else "# Fulmar Cross-CPU / Cross-Architecture HTTP Ecosystem Benchmark"
    )
    lines.extend([
        title,
        "",
        f"- **Total runner slots:** {merged['total_slots']} | **Distinct CPU models / ISA tiers:** {merged['distinct_cpu_models']} | **Rounds per slot:** {merged['expected_rounds']}",
        f"- **Git SHA:** `{merged['git_sha']}` | **Rustc:** `{merged['rustc_version']}`",
    ])
    obs_count = int(alloc_summary["observation_count"])
    if obs_count == 0:
        lines.append("- **Fulmar zero-alloc suites (1–5):** no observations in this filtered run; see Section 4 for per-row allocations.")
    elif alloc_summary["all_zero"]:
        lines.append(
            f"- **Fulmar zero-alloc suites (1–5, {obs_count} observations):** "
            "**`0.00 allocs/op` (`0.00 B/op`, `0 B` peak)** across every slot and workload."
        )
    else:
        lines.append(
            f"- **WARNING — Non-zero Fulmar allocation in suites 1–5:** max `{alloc_summary['max_allocs_per_op']:.2f} allocs/op`, "
            f"`{alloc_summary['max_bytes_per_op']:,.2f} B/op`, `{alloc_summary['max_peak_bytes']:,} B` peak."
        )
    if low_dur:
        lines.append(f"- **WARNING — Short timing batches:** {len(low_dur)} observation(s) below {MIN_VALID_ROUND_MS:.0f} ms.")
    lines.append("")

    # 1. Discovered CPU Models
    lines.extend([
        "## 1. Discovered Runner CPU Models & ISA Tiers",
        "",
        "| # | Label | OS | Arch | CPU Model | Best ISA | Family / Model | Hypervisor | Runs | Slots |",
        "|---:|---|---|---|---|---|---|---|---:|---|",
    ])
    for idx, g in enumerate(groups, 1):
        lines.append(
            f"| {idx} | **{g['label']}** | `{g['os']}` | `{g['arch']}` | `{g['cpu_model']}` | "
            f"`{g['best_isa']}` | `{g['cpu_family']}/{g['cpu_model_id']}` | `{g['hypervisor']}` | "
            f"{g['runs']} | `{', '.join(g['slots'])}` |"
        )
    lines.append("")

    # 2. Cross-CPU Headline Matrix
    lines.extend([
        "## 2. Cross-Architecture / Cross-CPU Headline Matrix",
        "",
        "Each row compares only equivalent operations within the same `operation_group` and ranks distinct contenders once (`< 1.00x` means `fulmar` is faster). "
        "Where `fulmar` has them, `Connection::handle`, `Connection::handle_into`, which keeps where the fields are, and a caller that takes the request line as bytes "
        "have rows of their own beside the stateless readers.",
        "",
        "| Workload (Operation Group) | " + " | ".join(g["label"] for g in groups) + " |",
        "|---|" + "|".join("---" for _ in groups) + "|",
    ])

    wins = [0 for _ in groups]
    compared = [0 for _ in groups]
    for w in group_order:
        if not w["in_headline"]:
            continue
        gk = w["group_key"]
        entries = sorted({e for g in groups for e, _ in headline_lines(g["workloads"].get(gk, []))})
        for entry in entries:
            cells: list[str] = []
            for gi, g in enumerate(groups):
                rows = dict(headline_lines(g["workloads"].get(gk, []))).get(entry)
                ev = evaluate_group(rows) if rows else None
                if not ev or not ev["has_fulmar"]:
                    cells.append("—")
                    continue
                if not ev["ranking_complete"]:
                    cells.append(f"incomplete (< {MIN_VALID_ROUND_MS:.0f} ms or alloc)")
                    continue
                bf, bc, rank = ev["best_fulmar"], ev["best_comp"], ev["fulmar_rank"]
                assert bf is not None
                tag = short_fulmar_tag(bf)
                if bc is not None:
                    compared[gi] += 1
                    ratio = bf["median_ns"] / bc["median_ns"]
                    cname = short_comp_name(bc["implementation"])
                    if ev["fulmar_wins"]:
                        wins[gi] += 1
                        lbl = "**#1 (tie)**" if ev["fulmar_tied_first"] else "**#1**"
                        cells.append(f"{lbl} `{fmt_ns(bf['median_ns'])} ns` ({tag}) — **{ratio:.2f}x** vs `{cname}`")
                    else:
                        cells.append(f"#{rank} `{fmt_ns(bf['median_ns'])} ns` ({tag}) — {ratio:.2f}x vs `{cname}` (`{fmt_ns(bc['median_ns'])}`)")
                else:
                    cells.append(f"`{fmt_ns(bf['median_ns'])} ns` ({tag})")
            name = f"{w['display_label']} — `{entry}`" if entry else w["display_label"]
            lines.append(f"| **{name}** | " + " | ".join(cells) + " |")
    lines.append("| **Ecosystem #1 Score** | " + " | ".join(f"**{wins[i]}/{compared[i]} #1**" for i in range(len(groups))) + " |")
    lines.append("")

    # 3. memspan vs SWAR A/B Matrix
    ab_rows: list[str] = []
    for gk, mv, sv, label in AB_PAIRS:
        cells = []
        present = False
        for g in groups:
            rows = g["workloads"].get(gk, [])
            mr = next((r for r in rows if r["binary"] == "bench-h1" and r["fulmar_variant"] == mv), None)
            sr = next((r for r in rows if r["binary"] == "bench-h1-swar" and r["fulmar_variant"] == sv), None)
            if mr and sr:
                present = True
                if not (mr.get("target_met") and sr.get("target_met")):
                    cells.append(f"invalid (< {MIN_VALID_ROUND_MS:.0f} ms)")
                else:
                    m_ns, s_ns = mr["median_ns"], sr["median_ns"]
                    delta = ((m_ns - s_ns) / s_ns) * 100.0
                    sign = "+" if delta >= 0.0 else ""
                    cells.append(f"`{fmt_ns(m_ns)}` vs `{fmt_ns(s_ns)}` ({m_ns / s_ns:.2f}x, {sign}{delta:.1f}%)")
            else:
                cells.append("—")
        if present:
            ab_rows.append(f"| {label} | " + " | ".join(cells) + " |")
    if ab_rows:
        lines.extend([
            "## 3. `h1-proto` `memspan` ON vs Pure SWAR Cross-CPU Matrix",
            "",
            "Format: `memspan ns` vs `SWAR ns` (`memspan/SWAR` ratio, `% delta`; negative `%` means `memspan` is faster).",
            "",
            "| Workload | " + " | ".join(g["label"] for g in groups) + " |",
            "|---|" + "|".join("---" for _ in groups) + "|",
            *ab_rows,
            "",
        ])

    # 4. Per-CPU-Model Full Comparison Tables
    lines.extend(["## 4. Per-CPU-Model Full Comparison Tables", ""])
    for gi, g in enumerate(groups, 1):
        lines.extend([
            f"### 4.{gi}. {g['label']} (`{g['cpu_model']}`, {g['runs']} slot(s): `{', '.join(g['slots'])}`)",
            "",
            f"- **ISA:** `{g['best_isa']}` (`{g['isa_features']}`) | **OS/Arch:** `{g['os']}/{g['arch']}` | **#1 Score:** **{wins[gi - 1]}/{compared[gi - 1]}**",
            "",
        ])
        last_suite = ""
        for w in group_order:
            rows = g["workloads"].get(w["group_key"], [])
            if not rows:
                continue
            if w["suite_id"] != last_suite:
                last_suite = w["suite_id"]
                lines.extend([f"#### {SUITE_TITLES.get(last_suite, last_suite)}", ""])
            ev = evaluate_group(rows)
            bc, rmap = ev["best_comp"], ev["rank_map"]
            lines.extend([
                f"**{w['display_label']}**",
                "",
                "| Rank | Implementation | Median (ns/op) | Min..Max (CV%) | vs Fastest Comp | Throughput (MiB/s) | Allocs/op | Bytes/op | Peak (B) | Notes |",
                "|---|---|---:|---|---:|---:|---:|---:|---:|---|",
            ])
            for r in rows:
                rank_str = rmap[(r["binary"], r["implementation"])]
                med_str = fmt_ns(r["median_ns"])
                impl_col = f"**`{r['implementation']}`**" if r["is_fulmar"] else f"`{r['implementation']}`"
                med_col = f"**{med_str}**" if r["is_fulmar"] else med_str
                rng = f"{fmt_ns(r['min_ns'])}..{fmt_ns(r['max_ns'])} ({r['cv_pct']:.2f}%)"
                ratio = f"{r['median_ns'] / bc['median_ns']:.2f}x" if (ev["ranking_complete"] and bc and r.get("target_met")) else "—"
                tp = f"{r['throughput_mib_s']:,.2f}" if r["throughput_mib_s"] > 0.0 else "—"
                notes = r["scope_note"]
                if not r["target_met"]:
                    notes = f"{notes}; short round ({r['min_round_ms']:.1f} ms)" if notes else f"short round ({r['min_round_ms']:.1f} ms)"
                lines.append(
                    f"| {rank_str} | {impl_col} | {med_col} | {rng} | {ratio} | {tp} | "
                    f"{r['allocs_per_op']:.2f} | {r['bytes_per_op']:,.2f} | {r['peak_bytes']:,} | {notes} |"
                )
            lines.append("")

    # 5. Crate Versions
    if merged.get("crate_versions"):
        lines.extend(["## 5. Crate Versions & Build Configuration", "", "| Crate | Version / Features |", "|---|---|"])
        for k, v in sorted(merged["crate_versions"].items()):
            lines.append(f"| `{k}` | `{v}` |")
        lines.append("")

    return "\n".join(lines)


def _selftest() -> int:
    def make_host(os_name: str, arch: str, cpu: str, isa: str, slot: str) -> dict[str, str]:
        return {
            "os": os_name,
            "arch": arch,
            "cpu_model": cpu,
            "cpu_family": "25" if arch == "x86_64" else "aarch64",
            "cpu_model_id": "1" if arch == "x86_64" else "Mac15,3",
            "hypervisor": "Microsoft" if os_name == "linux" else "Apple",
            "best_isa": isa,
            "isa_features": "avx2" if isa == "avx2" else "neon",
            "rustc_version": "rustc 1.95.0 (selftest)",
            "git_sha": "deadbeef1234",
            "runner_slot": slot,
        }

    def make_row(cid: str, impl: str, is_fulmar: bool, round_id: int, ns: float, elapsed_ns: int = 50_000_000) -> dict[str, Any]:
        iters = max(1, int(round(elapsed_ns / ns)))
        exact = round(elapsed_ns / iters, 4)
        ms = round(elapsed_ns / 1e6, 3)
        return {
            "suite_id": "suite4",
            "workload_id": "4c_http_date",
            "workload_label": "4c HTTP Date",
            "operation_group": "http_date",
            "contender_id": cid,
            "input_bytes": 29,
            "implementation": impl,
            "is_fulmar": is_fulmar,
            "fulmar_variant": "default" if is_fulmar else "",
            "is_reference_floor": False,
            "scope_note": "selftest",
            "rounds": 1,
            "iters_per_round": iters,
            "median_ns": exact,
            "min_ns": exact,
            "max_ns": exact,
            "mean_ns": exact,
            "cv_pct": 0.0,
            "throughput_mib_s": round(compute_throughput(29, exact), 2),
            "min_round_ms": ms,
            "target_met": elapsed_ns >= MIN_VALID_ROUND_NS,
            "round_ids": [round_id],
            "round_iters": [iters],
            "round_elapsed_ns": [elapsed_ns],
            "round_ms": [ms],
            "round_ns": [exact],
        }

    def make_alloc(cid: str, impl: str) -> dict[str, Any]:
        return {
            "suite_id": "suite4",
            "workload_id": "4c_http_date",
            "operation_group": "http_date",
            "contender_id": cid,
            "implementation": impl,
            "ops": 100,
            "allocs_per_op": 0.0,
            "bytes_per_op": 0.0,
            "peak_bytes": 0,
        }

    with tempfile.TemporaryDirectory() as tmp:
        hosts = [
            make_host("linux", "x86_64", "AMD EPYC 7763 64-Core Processor", "avx2", "x86_64-1"),
            make_host("linux", "x86_64", "AMD EPYC 7763 64-Core Processor", "avx2", "x86_64-2"),
            make_host("macos", "aarch64", "Apple M3", "neon", "aarch64-macos-aarch64"),
        ]
        slot_paths: list[str] = []
        for idx, h in enumerate(hosts):
            t_files: list[str] = []
            for r in range(3):
                tp = os.path.join(tmp, f"s{idx}_r{r}.json")
                with open(tp, "w", encoding="utf-8") as fh:
                    json.dump(
                        {
                            "schema_version": SCHEMA_VERSION,
                            "binary": "bench-semantics",
                            "mode": "time",
                            "host": h,
                            "crate_versions": {"http-semantics": "workspace", "httpdate": "1.0.4"},
                            "suites_filter": "4c_http_date",
                            "round_seed": r,
                            "requested_rounds": 1,
                            "rows": [
                                make_row("fulmar", "http-semantics::date", True, r, 40.0 + r + idx),
                                make_row("httpdate", "httpdate::HttpDate", False, r, 80.0 + r + idx),
                            ],
                        },
                        fh,
                    )
                t_files.append(tp)
            ap = os.path.join(tmp, f"s{idx}_alloc.json")
            with open(ap, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "binary": "bench-semantics",
                        "mode": "alloc",
                        "host": h,
                        "crate_versions": {"http-semantics": "workspace", "httpdate": "1.0.4"},
                        "suites_filter": "4c_http_date",
                        "rows": [
                            make_alloc("fulmar", "http-semantics::date"),
                            make_alloc("httpdate", "httpdate::HttpDate"),
                        ],
                    },
                    fh,
                )
            out = os.path.join(tmp, f"slot_{idx}.json")
            combine_slot(t_files, [ap], out, expected_rounds=3, expected_binaries=["bench-semantics"])
            slot_paths.append(out)

        loaded = [load_slot(p, expected_rounds=3, expected_binaries=["bench-semantics"]) for p in slot_paths]
        merged = merge_slots(
            loaded,
            expected_slots=parse_expected_slots(
                ["x86_64-1=linux/x86_64", "x86_64-2=linux/x86_64", "aarch64-macos-aarch64=macos/aarch64"]
            ),
        )
        assert merged["total_slots"] == 3 and merged["distinct_cpu_models"] == 2
        assert merged["fulmar_alloc_summary"]["all_zero"] is True
        md = render_markdown(merged)
        assert "**1/1 #1**" in md and "AMD EPYC 7763 (AVX2)" in md and "Apple M3 (macOS NEON)" in md

        rows = merged["groups"][0]["workloads"]["suite4::4c_http_date::http_date"]
        assert evaluate_group(rows)["fulmar_wins"] is True
        assert evaluate_group([dict(r, median_ns=50.0) for r in rows])["fulmar_tied_first"] is True
        assert evaluate_group([dict(rows[0], target_met=False), rows[1]])["ranking_complete"] is False

        calls = ("Connection::handle + walk", "Connection::handle_into + walk")
        each = [rows[0], *(dict(rows[0], implementation=f"h1-proto {call}") for call in calls), rows[1]]
        lines = [(entry, len(line)) for entry, line in headline_lines(each)]
        assert lines == [("", 2), (CONNECTION_ENTRY, 2), (SLOTS_ENTRY, 2)]
        names = ("h1-proto HeaderSlots Strict (memspan)", "h1-proto HeaderSlots Strict, bytes (memspan)")
        assert [fulmar_entry({"implementation": n}) for n in names] == ["", BYTES_ENTRY]

        # Suite 6/7 headline groups rank even when rivals or stateful connections allocate,
        # whereas Suites 1-5 still reject allocating rows from headline ranking.
        alloc_s4 = [dict(rows[0], allocs_per_op=1.0, bytes_per_op=64.0, peak_bytes=64), rows[1]]
        assert evaluate_group(alloc_s4)["ranking_complete"] is False
        alloc_s6 = [
            dict(rows[0], suite_id="suite6", operation_group="h2_exchange_sans_io", allocs_per_op=2.0, bytes_per_op=128.0, peak_bytes=128),
            dict(rows[1], suite_id="suite6", operation_group="h2_exchange_sans_io", allocs_per_op=4.0, bytes_per_op=256.0, peak_bytes=256),
        ]
        ev_s6 = evaluate_group(alloc_s6)
        assert ev_s6["ranking_complete"] is True and ev_s6["fulmar_wins"] is True

    print("selftest: ok")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Combine and render cross-CPU HTTP ecosystem benchmarks.")
    parser.add_argument("--selftest", action="store_true", help="Run built-in self-tests")
    parser.add_argument("--combine-slot", action="store_true", help="Combine per-binary time/alloc JSONs into one slot JSON")
    parser.add_argument("--time", nargs="+", default=[], help="Timing JSON file(s)")
    parser.add_argument("--alloc", nargs="+", default=[], help="Allocation JSON file(s)")
    parser.add_argument("--expected-rounds", type=int, default=None, help="Expected round count (0..N-1)")
    parser.add_argument("--expected-binaries", nargs="+", default=None, help="Expected binary names")
    parser.add_argument("--expected-slots", nargs="+", default=None, help="Expected runner slots as `<slot>=<os>/<arch>`")
    parser.add_argument("--out", help="Output slot JSON path for --combine-slot")
    parser.add_argument("--json", nargs="+", default=[], help="Combined slot JSON file(s) to merge/render")
    parser.add_argument("--out-md", help="Write rendered Markdown report to this path")
    parser.add_argument("--out-merged-json", help="Write merged JSON to this path")
    args = parser.parse_args(argv)

    if args.selftest:
        return _selftest()
    if args.combine_slot:
        if not args.out:
            die("--combine-slot requires --out")
        combine_slot(args.time, args.alloc, args.out, args.expected_rounds, args.expected_binaries)
        return 0
    if not args.json:
        die("specify --selftest, --combine-slot, or --json <slot.json ...>")

    slots = [load_slot(p, args.expected_rounds, args.expected_binaries) for p in args.json]
    merged = merge_slots(slots, parse_expected_slots(args.expected_slots))
    md = render_markdown(merged)

    if args.out_merged_json:
        if os.path.dirname(args.out_merged_json):
            os.makedirs(os.path.dirname(args.out_merged_json), exist_ok=True)
        with open(args.out_merged_json, "w", encoding="utf-8") as fh:
            json.dump(merged, fh, indent=2, allow_nan=False)
            fh.write("\n")
    if args.out_md:
        if os.path.dirname(args.out_md):
            os.makedirs(os.path.dirname(args.out_md), exist_ok=True)
        with open(args.out_md, "w", encoding="utf-8") as fh:
            fh.write(md)

    sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
