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
import hashlib
import json
import math
import os
import re
import sys
import tempfile
from collections import defaultdict, deque
from statistics import median
from typing import Any
from urllib.parse import urlsplit

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:
    tomllib = None

MIN_VALID_NS = 1e-9
MIN_VALID_ROUND_NS = 20_000_000
MIN_VALID_ROUND_MS = 20.0
MIN_ROUND_MS_TOL = 0.002

BINARY_SCHEMA_VERSION = 2
SLOT_SCHEMA_VERSION = 6

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
GIT_REV_HEX_RE = re.compile(r"^[0-9a-f]{40}$")
RESOLVED_LABEL_RE = re.compile(r"^([^\s]+)\s+\(([^)]+)\)$")
FULL_SEMVER_RE = re.compile(
    r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)

# Exact 18 x86-64-v3 features (memspan AVX2 dispatch set) and 16 additional Ice Lake
# features (34 total: memspan AVX-512 dispatch set), matching bench-common::detect_isa.
X86_64_V3_FEATURES = frozenset(
    {
        "avx",
        "avx2",
        "bmi1",
        "bmi2",
        "cmpxchg16b",
        "f16c",
        "fma",
        "fxsr",
        "lzcnt",
        "movbe",
        "popcnt",
        "sse",
        "sse2",
        "sse3",
        "sse4.1",
        "sse4.2",
        "ssse3",
        "xsave",
    }
)
X86_64_ICELAKE_EXTRA_FEATURES = frozenset(
    {
        "aes",
        "avx512bitalg",
        "avx512bw",
        "avx512cd",
        "avx512dq",
        "avx512f",
        "avx512ifma",
        "avx512vbmi",
        "avx512vbmi2",
        "avx512vl",
        "avx512vnni",
        "avx512vpopcntdq",
        "gfni",
        "pclmulqdq",
        "vaes",
        "vpclmulqdq",
    }
)
X86_64_KNOWN_FEATURES = X86_64_V3_FEATURES | X86_64_ICELAKE_EXTRA_FEATURES
AARCH64_KNOWN_FEATURES = frozenset({"neon", "crc", "aes", "pmull", "sha2", "dotprod"})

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
    "round_elapsed_ns",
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
    "head_parse_walk_trusted": "trusted-input framing (Relaxed)",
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
    "media_type": "",
    "accept_list": "",
    "http_date": "",
    "multipart_framing": "borrowed boundary framing",
    "multipart_parsed": "full async header-map parser",
    "field_value_validate": "",
    "qpack_decode_borrowed": "zero-copy borrowed streaming",
    "qpack_decode_owned": "Bytes -> owned Vec",
}

GROUP_SORT_ORDER: dict[str, int] = {
    "head_parse_walk": 0,
    "head_parse_walk_trusted": 1,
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
    "media_type": 0,
    "accept_list": 0,
    "http_date": 0,
    "multipart_framing": 0,
    "multipart_parsed": 1,
    "field_value_validate": 0,
    "qpack_decode_borrowed": 0,
    "qpack_decode_owned": 1,
}

# Secondary reference groups shown in Section 4 (ranked only within themselves)
# but excluded from the Section 2 headline win matrix so trusted-input framing,
# parse-only scans, stateful exchanges, transport-backed parsers, and
# copying/owned decoders never mix with validating zero-copy standalone parsers.
HEADLINE_EXCLUDED_GROUPS = {
    "head_parse_walk_trusted",
    "head_parse_only",
    "head_parse_exchange",
    "head_parse_exchange_head_only",
    "head_parse_transport",
    "head_parse_owned",
    "chunked_raw_body_copy",
    "chunked_full_request_owned",
    "multipart_parsed",
    "qpack_decode_owned",
}

RowSpec = tuple[str, str, str, str, str, bool, str, bool]


def _build_known_binary_row_inventory() -> dict[str, tuple[RowSpec, ...]]:
    req_wids = ("1a_get_browser", "1b_request_fields", "1d_classic_httparse", "1e_minimal_api_get")
    chunked_wids = ("2a_chunked_4k", "2b_chunked_64k")
    enc_req_wids = ("3a_encode_get_browser", "3b_encode_request_fields")
    qpack_wids = ("5a_qpack_request", "5b_qpack_response")

    h1_rows: list[RowSpec] = []
    for wid in req_wids:
        h1_rows.extend([
            ("suite1", wid, "head_parse_walk_trusted", "fulmar", "h1-proto HeaderSlots Relaxed (memspan)", True, "memspan_relaxed", False),
            ("suite1", wid, "head_parse_walk", "fulmar", "h1-proto HeaderSlots Strict (memspan)", True, "memspan_strict", False),
            ("suite1", wid, "head_parse_only", "fulmar", "h1-proto Connection::handle head-only (memspan)", True, "memspan_conn_head", False),
            ("suite1", wid, "head_parse_walk", "fulmar", "h1-proto Connection::handle + walk (memspan)", True, "memspan_conn_walk", False),
            ("suite1", wid, "head_parse_walk", "verilith-http", "verilith-http parse_request + walk", False, "", False),
            ("suite1", wid, "head_parse_walk", "thhp", "thhp Request::parse + walk", False, "", False),
            ("suite1", wid, "head_parse_only", "httparse", "httparse SIMD (parse only)", False, "", False),
            ("suite1", wid, "head_parse_walk", "httparse", "httparse SIMD (parse + walk)", False, "", False),
            ("suite1", wid, "head_parse_walk", "simoom-http1", "simoom-http1 parse_request + walk", False, "", False),
            ("suite1", wid, "head_parse_walk", "picohttpparser-sys", "picohttpparser-sys (C-FFI, scalar)", False, "", False),
            ("suite1", wid, "head_parse_owned", "httpcodec", "httpcodec RequestDecoder<NoBody>", False, "", False),
            ("suite1", wid, "head_parse_transport", "trillium-http", "trillium-http parse_head_for_bench", False, "", False),
        ])
    h1_rows.extend([
        ("suite1", "1c_response", "head_parse_walk_trusted", "fulmar", "h1-proto HeaderSlots Relaxed (memspan)", True, "memspan_relaxed", False),
        ("suite1", "1c_response", "head_parse_walk", "fulmar", "h1-proto HeaderSlots Strict (memspan)", True, "memspan_strict", False),
        ("suite1", "1c_response", "head_parse_exchange_head_only", "fulmar", "h1-proto Connection::handle head-only (memspan)", True, "memspan_conn_head", False),
        ("suite1", "1c_response", "head_parse_exchange", "fulmar", "h1-proto Connection::handle + walk (memspan)", True, "memspan_conn_walk", False),
        ("suite1", "1c_response", "head_parse_walk", "verilith-http", "verilith-http parse_response + walk", False, "", False),
        ("suite1", "1c_response", "head_parse_walk", "thhp", "thhp Response::parse + walk", False, "", False),
        ("suite1", "1c_response", "head_parse_only", "httparse", "httparse SIMD (parse only)", False, "", False),
        ("suite1", "1c_response", "head_parse_walk", "httparse", "httparse SIMD (parse + walk)", False, "", False),
        ("suite1", "1c_response", "head_parse_walk", "simoom-http1", "simoom-http1 parse_response + walk", False, "", False),
        ("suite1", "1c_response", "head_parse_walk", "picohttpparser-sys", "picohttpparser-sys (C-FFI, scalar)", False, "", False),
        ("suite1", "1c_response", "head_parse_owned", "httpcodec", "httpcodec ResponseDecoder<NoBody>", False, "", False),
        ("suite1", "1f_keep_alive", "keep_alive_exchange", "fulmar", "Connection::new() standalone", True, "conn_new", True),
        ("suite1", "1f_keep_alive", "keep_alive_exchange", "fulmar", "Reused keep-alive Connection + handle + send_response(204) (memspan)", True, "memspan_keepalive", False),
        ("suite1", "1f_keep_alive", "keep_alive_exchange", "fulmar", "Fresh Connection + handle + send_response(204) (memspan)", True, "memspan_fresh", False),
    ])
    for wid in chunked_wids:
        h1_rows.extend([
            ("suite2", wid, "chunked_raw_body", "fulmar", "h1-proto parse_chunk + parse_chunk_trailers_into (memspan)", True, "memspan_stateless_chunked", False),
            ("suite2", wid, "chunked_size_line", "fulmar", "h1-proto parse_chunk_size (memspan)", True, "memspan_chunk_size", False),
            ("suite2", wid, "chunked_full_request", "fulmar", "h1-proto Connection::handle head+chunked (memspan)", True, "memspan", False),
            ("suite2", wid, "chunked_size_line", "httparse", "httparse::parse_chunk_size (default binary)", False, "", False),
            ("suite2", wid, "chunked_raw_body_copy", "picohttpparser-sys", "picohttpparser-sys phr_decode_chunked (incl memcpy)", False, "", False),
            ("suite2", wid, "chunked_raw_body", "simoom-http1", "simoom-http1 BodyDecoder::chunked", False, "", False),
            ("suite2", wid, "chunked_raw_body_copy", "verilith-http", "verilith-http ChunkedDecoder (incl memcpy)", False, "", False),
            ("suite2", wid, "chunked_raw_body_copy", "chunked_transfer", "chunked_transfer::Decoder", False, "", False),
            ("suite2", wid, "chunked_full_request_owned", "httpcodec", "httpcodec BodyDecoder (alloc Vec)", False, "", False),
        ])
    for wid in enc_req_wids:
        h1_rows.extend([
            ("suite3", wid, "head_encode", "bytes-raw-floor", "BytesMut raw slice writer", False, "", True),
            ("suite3", wid, "head_encode", "fulmar", "h1-proto open_request (memspan)", True, "memspan", False),
            ("suite3", wid, "head_encode", "simoom-http1", "simoom-http1 HeadWriter (reused Vec)", False, "", False),
            ("suite3", wid, "head_encode", "httpcodec", "httpcodec RequestEncoder", False, "", True),
            ("suite3", wid, "head_encode", "http", "http::Request + BytesMut writer", False, "", False),
        ])
    h1_rows.extend([
        ("suite3", "3c_encode_response", "head_encode", "bytes-raw-floor", "BytesMut raw slice writer", False, "", True),
        ("suite3", "3c_encode_response", "head_encode_exchange", "fulmar", "h1-proto send_response (memspan)", True, "memspan", False),
        ("suite3", "3c_encode_response", "head_encode", "simoom-http1", "simoom-http1 HeadWriter::response", False, "", False),
        ("suite3", "3c_encode_response", "head_encode", "httpcodec", "httpcodec ResponseEncoder", False, "", True),
    ])

    swar_rows: list[RowSpec] = []
    for wid in req_wids:
        swar_rows.extend([
            ("suite1", wid, "head_parse_walk_trusted", "fulmar", "h1-proto HeaderSlots Relaxed (SWAR)", True, "swar_relaxed", False),
            ("suite1", wid, "head_parse_walk", "fulmar", "h1-proto HeaderSlots Strict (SWAR)", True, "swar_strict", False),
            ("suite1", wid, "head_parse_only", "fulmar", "h1-proto Connection::handle head-only (SWAR)", True, "swar_conn_head", False),
            ("suite1", wid, "head_parse_walk", "fulmar", "h1-proto Connection::handle + walk (SWAR)", True, "swar_conn_walk", False),
        ])
    swar_rows.extend([
        ("suite1", "1c_response", "head_parse_walk_trusted", "fulmar", "h1-proto HeaderSlots Relaxed (SWAR)", True, "swar_relaxed", False),
        ("suite1", "1c_response", "head_parse_walk", "fulmar", "h1-proto HeaderSlots Strict (SWAR)", True, "swar_strict", False),
        ("suite1", "1c_response", "head_parse_exchange_head_only", "fulmar", "h1-proto Connection::handle head-only (SWAR)", True, "swar_conn_head", False),
        ("suite1", "1c_response", "head_parse_exchange", "fulmar", "h1-proto Connection::handle + walk (SWAR)", True, "swar_conn_walk", False),
        ("suite1", "1f_keep_alive", "keep_alive_exchange", "fulmar", "Reused keep-alive Connection + handle + send_response(204) (SWAR)", True, "swar_keepalive", False),
        ("suite1", "1f_keep_alive", "keep_alive_exchange", "fulmar", "Fresh Connection + handle + send_response(204) (SWAR)", True, "swar_fresh", False),
    ])
    for wid in chunked_wids:
        swar_rows.extend([
            ("suite2", wid, "chunked_raw_body", "fulmar", "h1-proto parse_chunk + parse_chunk_trailers_into (SWAR)", True, "swar_stateless_chunked", False),
            ("suite2", wid, "chunked_size_line", "fulmar", "h1-proto parse_chunk_size (SWAR)", True, "swar_chunk_size", False),
            ("suite2", wid, "chunked_full_request", "fulmar", "h1-proto Connection::handle head+chunked (SWAR)", True, "swar", False),
        ])
    for wid in enc_req_wids:
        swar_rows.append(("suite3", wid, "head_encode", "fulmar", "h1-proto open_request (SWAR)", True, "swar", False))
    swar_rows.append(("suite3", "3c_encode_response", "head_encode_exchange", "fulmar", "h1-proto send_response (SWAR)", True, "swar", False))

    scalar_rows: list[RowSpec] = []
    for wid in req_wids + ("1c_response",):
        scalar_rows.extend([
            ("suite1", wid, "head_parse_only", "httparse", "httparse scalar/SWAR (parse only, no_std)", False, "", False),
            ("suite1", wid, "head_parse_walk", "httparse", "httparse scalar/SWAR (parse + walk, no_std)", False, "", False),
        ])
    for wid in chunked_wids:
        scalar_rows.append(("suite2", wid, "chunked_size_line", "httparse", "httparse::parse_chunk_size scalar/SWAR (no_std)", False, "", False))

    semantics_rows: list[RowSpec] = [
        ("suite4", "4a_content_type", "media_type", "fulmar", "http-semantics::media::media_type", True, "default", False),
        ("suite4", "4a_content_type", "media_type", "mime", "mime::Mime::from_str", False, "", False),
        ("suite4", "4a_content_type", "media_type", "mediatype", "mediatype::MediaType::parse", False, "", False),
        ("suite4", "4b_accept", "accept_list", "fulmar", "http-semantics::media::accept", True, "default", False),
        ("suite4", "4b_accept", "accept_list", "mediatype", "mediatype::MediaTypeList", False, "", False),
        ("suite4", "4c_http_date", "http_date", "fulmar", "http-semantics::date", True, "default", False),
        ("suite4", "4c_http_date", "http_date", "httpdate", "httpdate::HttpDate (FromStr + Display)", False, "", False),
        ("suite4", "4c_http_date", "http_date", "httpdate", "httpdate (parse_http_date + fmt_http_date)", False, "", False),
        ("suite4", "4d_multipart", "multipart_framing", "fulmar", "http-semantics::multipart::Framer", True, "default", False),
        ("suite4", "4d_multipart", "multipart_parsed", "multer", "multer::Multipart (noop-waker poll)", False, "", False),
        ("suite4", "4e_validate_field_value", "field_value_validate", "fulmar", "http-semantics::grammar::validate_field_value", True, "default", False),
    ]

    qpack_rows: list[RowSpec] = []
    for wid in qpack_wids:
        qpack_rows.extend([
            ("suite5", wid, "qpack_decode_borrowed", "fulmar", "h3-proto::qpack::decode_field_section_into", True, "default", False),
            ("suite5", wid, "qpack_decode_owned", "h3", "h3::qpack::decode_stateless", False, "", False),
            ("suite5", wid, "qpack_decode_owned", "qpack", "qpack::decode_stateless", False, "", False),
        ])

    return {
        "bench-h1": tuple(h1_rows),
        "bench-h1-swar": tuple(swar_rows),
        "bench-httparse-scalar": tuple(scalar_rows),
        "bench-semantics": tuple(semantics_rows),
        "bench-qpack": tuple(qpack_rows),
    }


KNOWN_BINARY_ROW_INVENTORY: dict[str, tuple[RowSpec, ...]] = _build_known_binary_row_inventory()


def _build_canonical_group_participants() -> dict[tuple[str, str, str], frozenset[tuple[str, str]]]:
    """Map (suite_id, workload_id, operation_group) -> canonical non-floor (binary, implementation) pairs."""
    groups: dict[tuple[str, str, str], set[tuple[str, str]]] = defaultdict(set)
    for binary, specs in KNOWN_BINARY_ROW_INVENTORY.items():
        for spec in specs:
            sid, wid, op_group, _cid, impl, _is_fulmar, _variant, is_floor = spec
            if not is_floor:
                groups[(sid, wid, op_group)].add((binary, impl))
    return {k: frozenset(v) for k, v in groups.items()}


CANONICAL_GROUP_PARTICIPANTS: dict[tuple[str, str, str], frozenset[tuple[str, str]]] = (
    _build_canonical_group_participants()
)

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


def _parse_isa_feature_set(raw: str, path: str) -> set[str]:
    if raw == "":
        return set()
    feats: set[str] = set()
    for tok in raw.split(","):
        if not tok or tok != tok.strip().lower():
            die(
                f"`{path}` host.isa_features contains empty, padded, or non-lowercase "
                f"feature token in {raw!r}"
            )
        if tok in feats:
            die(f"`{path}` host.isa_features contains duplicate feature `{tok}` in {raw!r}")
        feats.add(tok)
    return feats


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

    arch = out["arch"]
    best_isa = out["best_isa"]
    if best_isa != best_isa.strip().lower():
        die(f"`{path}` host.best_isa must be trimmed lowercase, got {best_isa!r}")
    feat_set = _parse_isa_feature_set(out["isa_features"], path)

    if arch == "x86_64":
        unknown = sorted(feat_set - X86_64_KNOWN_FEATURES)
        if unknown:
            die(f"`{path}` host.isa_features contains unknown x86_64 feature(s): {unknown}")
        if X86_64_KNOWN_FEATURES.issubset(feat_set):
            expected_best = "avx512"
        elif X86_64_V3_FEATURES.issubset(feat_set):
            expected_best = "avx2"
        elif "sse2" in feat_set:
            expected_best = "sse2"
        else:
            expected_best = "scalar"
        if best_isa != expected_best:
            die(
                f"`{path}` host.best_isa={best_isa!r} contradicts x86_64 feature predicate "
                f"(derived {expected_best!r} from {len(feat_set)} feature(s))"
            )
    elif arch == "aarch64":
        unknown = sorted(feat_set - AARCH64_KNOWN_FEATURES)
        if unknown:
            die(f"`{path}` host.isa_features contains unknown aarch64 feature(s): {unknown}")
        if "neon" not in feat_set:
            die(f"`{path}` aarch64 host.isa_features must include `neon`, got {out['isa_features']!r}")
        if best_isa != "neon":
            die(f"`{path}` aarch64 host.best_isa must be `neon`, got {best_isa!r}")
    else:
        if feat_set or best_isa != "scalar":
            die(
                f"`{path}` arch={arch!r} expects best_isa=`scalar` and empty isa_features, "
                f"got best_isa={best_isa!r} isa_features={out['isa_features']!r}"
            )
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

    raw_round_elapsed_ns = row["round_elapsed_ns"]
    if not isinstance(raw_round_elapsed_ns, list) or len(raw_round_elapsed_ns) != rounds:
        die(f"{ctx}.round_elapsed_ns must be a list of length {rounds}")
    round_elapsed_ns = [
        require_int(el, f"{ctx}.round_elapsed_ns[{ri}]", min_val=1)
        for ri, el in enumerate(raw_round_elapsed_ns)
    ]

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

    # Independently verify each round against exact integer elapsed nanoseconds.
    derived_round_ms: list[float] = []
    for ri, (ns_val, it_val, el_ns, ms_val) in enumerate(
        zip(samples, round_iters, round_elapsed_ns, round_ms)
    ):
        expected_ns = el_ns / it_val
        expected_ms = el_ns / 1e6
        # Rust formats round_ns with `:.4f` (max 5e-5 error) and round_ms with `:.3f` (max 5e-4 error).
        ns_tol = max(6e-5, 1e-12 * expected_ns)
        if abs(ns_val - expected_ns) > ns_tol:
            die(
                f"{ctx} ({impl}) round_ns[{ri}]={ns_val} inconsistent with "
                f"round_elapsed_ns/round_iters={expected_ns:.6f} (tol={ns_tol:.6f})"
            )
        ms_tol = max(6e-4, 1e-12 * expected_ms)
        if abs(ms_val - expected_ms) > ms_tol:
            die(
                f"{ctx} ({impl}) round_ms[{ri}]={ms_val} inconsistent with "
                f"round_elapsed_ns={expected_ms:.6f} ms (tol={ms_tol:.6f})"
            )
        derived_round_ms.append(expected_ms)

    min_elapsed_ns = min(round_elapsed_ns)
    calc_min_ms = min_elapsed_ns / 1e6
    min_ms_tol = max(6e-4, 1e-12 * calc_min_ms)
    if abs(supplied_min_ms - calc_min_ms) > min_ms_tol:
        die(
            f"{ctx} ({impl}) min_round_ms={supplied_min_ms} inconsistent with "
            f"exact min(round_elapsed_ns)={calc_min_ms:.6f} ms"
        )

    exact_target_met = min_elapsed_ns >= MIN_VALID_ROUND_NS
    if supplied_target_met != exact_target_met:
        die(
            f"{ctx} ({impl}) target_met={supplied_target_met} contradicts exact "
            f"min(round_elapsed_ns)={min_elapsed_ns} ns (floor={MIN_VALID_ROUND_NS} ns)"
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
        "round_elapsed_ns": round_elapsed_ns,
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
    if not items:
        return "all"
    if "all" in items:
        if len(items) > 1:
            die(f"{ctx}: suites_filter cannot mix `all` with other selectors: {s!r}")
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


def row_spec_of(row: dict[str, Any]) -> RowSpec:
    return (
        str(row["suite_id"]),
        str(row["workload_id"]),
        str(row["operation_group"]),
        str(row["contender_id"]),
        str(row["implementation"]),
        bool(row["is_fulmar"]),
        str(row["fulmar_variant"]),
        bool(row["is_reference_floor"]),
    )


def validate_suites_participation(
    suites_filter: str,
    active_specs_by_bin: dict[str, set[RowSpec]],
    filtered_out_binaries: list[str],
    expected_binaries: list[str] | None,
    ctx: str,
) -> None:
    all_bins = set(active_specs_by_bin.keys()) | set(filtered_out_binaries)
    if expected_binaries is not None:
        if not expected_binaries or any(not b.strip() for b in expected_binaries):
            die(f"{ctx}: --expected-binaries must contain at least one non-empty binary name")
        exp_set = set(expected_binaries)
        if all_bins != exp_set:
            die(
                f"{ctx}: participating binaries {sorted(all_bins)} != "
                f"expected binaries {sorted(exp_set)}"
            )

    if suites_filter != "all":
        all_known_sw = {
            (spec[0], spec[1])
            for specs in KNOWN_BINARY_ROW_INVENTORY.values()
            for spec in specs
        }
        for tok in suites_filter.split(","):
            if not any(suite_filter_matches(tok, sid, wid) for sid, wid in all_known_sw):
                die(
                    f"{ctx}: suites_filter selector `{tok}` in {suites_filter!r} "
                    f"matches no known benchmark suite or workload"
                )

    for b, specs in active_specs_by_bin.items():
        for spec in sorted(specs):
            sid, wid = spec[0], spec[1]
            if not suite_filter_matches(suites_filter, sid, wid):
                die(
                    f"{ctx}: binary `{b}` emitted row ({sid}, {wid}, {spec[4]}) that does not match "
                    f"suites_filter={suites_filter!r}"
                )
        if b in KNOWN_BINARY_ROW_INVENTORY:
            expected_specs = {
                spec
                for spec in KNOWN_BINARY_ROW_INVENTORY[b]
                if suite_filter_matches(suites_filter, spec[0], spec[1])
            }
            if specs != expected_specs:
                missing = sorted(expected_specs - specs)
                extra = sorted(specs - expected_specs)
                die(
                    f"{ctx}: binary `{b}` row inventory mismatch for "
                    f"suites_filter={suites_filter!r}: missing={missing[:3]} extra={extra[:3]}"
                )

    for b in filtered_out_binaries:
        if suites_filter == "all":
            die(
                f"{ctx}: binary `{b}` emitted 0 rows under suites_filter='all' "
                f"(silent competitor drop)"
            )
        if b in KNOWN_BINARY_ROW_INVENTORY:
            matching = [
                spec
                for spec in KNOWN_BINARY_ROW_INVENTORY[b]
                if suite_filter_matches(suites_filter, spec[0], spec[1])
            ]
            if matching:
                die(
                    f"{ctx}: binary `{b}` emitted 0 rows even though suites_filter={suites_filter!r} "
                    f"selects {len(matching)} row(s): {matching[:3]}"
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


def parse_workspace_memspan_spec(manifest_path: str | None) -> dict[str, str] | None:
    if manifest_path is None:
        return None
    if not manifest_path.strip():
        die("--workspace-manifest must not be empty")
    if not os.path.isfile(manifest_path):
        die(f"workspace manifest does not exist: `{manifest_path}`")
    try:
        with open(manifest_path, encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        die(f"cannot read workspace manifest `{manifest_path}`: {exc}")

    if tomllib is not None:
        try:
            doc = tomllib.loads(text)
        except Exception as exc:
            die(f"invalid TOML in workspace manifest `{manifest_path}`: {exc}")
        deps = doc.get("workspace", {}).get("dependencies", {})
        if not isinstance(deps, dict) or "memspan" not in deps:
            die(f"workspace manifest `{manifest_path}` lacks `[workspace.dependencies].memspan`")
        entry = deps["memspan"]
        if isinstance(entry, str):
            return {"version": entry}
        if isinstance(entry, dict):
            spec: dict[str, str] = {}
            for key in ("git", "rev", "branch", "tag", "version", "path"):
                if key in entry:
                    spec[key] = require_str(entry[key], f"`{manifest_path}` memspan.{key}", nonempty=True)
            if not spec:
                die(f"workspace manifest `{manifest_path}` memspan entry has no source/version")
            return spec
        die(f"unsupported memspan dependency entry in `{manifest_path}`: {entry!r}")

    # Fallback parser for Python 3.9/3.10 without tomllib.
    for raw_line in text.splitlines():
        line = _strip_toml_comment(raw_line).strip()
        if line.startswith("memspan") and "=" in line:
            rhs = line.split("=", 1)[1].strip()
            if rhs.startswith('"') and rhs.endswith('"'):
                return {"version": rhs[1:-1]}
            spec = {}
            for key in ("git", "rev", "branch", "tag", "version", "path"):
                m = re.search(rf'\b{key}\s*=\s*"([^"]+)"', rhs)
                if m:
                    spec[key] = m.group(1)
            if spec:
                return spec
    die(f"workspace manifest `{manifest_path}` lacks `[workspace.dependencies].memspan`")


def validate_resolved_version_label(
    pkg_name: str,
    res_val: str,
    ctx: str,
) -> tuple[tuple[int, int, int, str | None], str, str]:
    """Validate `<semver> (workspace | registry+<url>; sha256:<64hex> | git+<url>#<40hex>)`."""
    m = RESOLVED_LABEL_RE.match(res_val.strip())
    if not m:
        die(
            f"{ctx}: resolved version for `{pkg_name}` must have format "
            f"`<semver> (<source>[; sha256:<64hex>])`, got {res_val!r}"
        )
    ver_str, inner = m.group(1), m.group(2).strip()
    vm = FULL_SEMVER_RE.match(ver_str)
    if not vm:
        die(f"{ctx}: resolved version `{ver_str}` for `{pkg_name}` is not valid semver")
    semver = (int(vm.group(1)), int(vm.group(2)), int(vm.group(3)), vm.group(4))
    if inner == "workspace":
        return semver, "workspace", ""
    parts = [p.strip() for p in inner.split(";")]
    src = parts[0]
    if src.startswith("registry+"):
        if len(parts) != 2 or not parts[1].startswith("sha256:"):
            die(
                f"{ctx}: registry package `{pkg_name}` must record `; sha256:<64-hex>`, "
                f"got {res_val!r}"
            )
        chk = parts[1][len("sha256:"):]
        if not SHA256_HEX_RE.match(chk):
            die(
                f"{ctx}: registry package `{pkg_name}` has invalid SHA-256 checksum {chk!r} "
                f"in {res_val!r}"
            )
        return semver, src, chk
    if src.startswith("git+"):
        if len(parts) != 1:
            die(
                f"{ctx}: git package `{pkg_name}` has unexpected provenance suffix in {res_val!r}"
            )
        frag = urlsplit(src[len("git+"):]).fragment.strip()
        if not GIT_REV_HEX_RE.match(frag):
            die(
                f"{ctx}: git package `{pkg_name}` must record a 40-char lowercase hex commit hash "
                f"fragment `#<rev>`, got {res_val!r}"
            )
        return semver, src, ""
    die(f"{ctx}: package `{pkg_name}` has unsupported Cargo source {src!r} in {res_val!r}")


def _canonical_git_repo_identity(url: str) -> tuple[str, str, str]:
    parsed = urlsplit(url.strip())
    path = parsed.path.rstrip("/")
    if path.endswith(".git"):
        path = path[:-4]
    return parsed.scheme.lower(), parsed.netloc.lower(), path


def validate_memspan_resolution(
    res_val: str,
    memspan_spec: dict[str, str] | None,
    ctx: str,
) -> None:
    res_ver, src, _chk = validate_resolved_version_label("memspan", res_val, ctx)
    if src == "workspace":
        die(
            f"{ctx}: `memspan` must resolve from an external Cargo source (git+ or registry+), "
            f"got {res_val!r}"
        )
    if memspan_spec is None:
        return
    if "git" in memspan_spec:
        if not src.startswith("git+"):
            die(
                f"{ctx}: resolved `memspan` source {src!r} is not a git source matching "
                f"workspace manifest git={memspan_spec['git']!r}"
            )
        got_url = src[len("git+"):]
        got_id = _canonical_git_repo_identity(got_url)
        exp_id = _canonical_git_repo_identity(memspan_spec["git"])
        if got_id != exp_id:
            die(
                f"{ctx}: resolved `memspan` repository {got_id} does not match workspace "
                f"manifest repository {exp_id} ({src!r})"
            )
        if "rev" in memspan_spec:
            got_rev = urlsplit(got_url).fragment.strip()
            exp_rev = memspan_spec["rev"].strip()
            if len(exp_rev) == 40:
                ok_rev = got_rev == exp_rev
            else:
                ok_rev = got_rev.startswith(exp_rev)
            if not ok_rev:
                die(
                    f"{ctx}: resolved `memspan` git rev {got_rev!r} does not match workspace "
                    f"manifest rev {exp_rev!r}"
                )
    elif "version" in memspan_spec:
        if not src.startswith("registry+"):
            die(
                f"{ctx}: workspace manifest requires published `memspan` {memspan_spec['version']!r}, "
                f"got source {src!r}"
            )
        decl_ver = parse_semver(memspan_spec["version"])
        if decl_ver is not None and not semver_caret_compatible(decl_ver, res_ver):
            die(
                f"{ctx}: resolved `memspan` {res_val!r} is incompatible with workspace manifest "
                f"version {memspan_spec['version']!r}"
            )


def validate_binary_lock_provenance(
    binary: str,
    declared: dict[str, str],
    resolved: dict[str, str],
    ctx: str,
    memspan_spec: dict[str, str] | None = None,
) -> None:
    if not resolved:
        die(f"{ctx}: empty resolved crate set for binary `{binary}`")
    parsed_resolved: dict[str, tuple[tuple[int, int, int, str | None], str, str]] = {}
    for pkg_name, res_val in sorted(resolved.items()):
        parsed_resolved[pkg_name] = validate_resolved_version_label(
            pkg_name, res_val, f"{ctx} ({binary})"
        )
    must_verify_memspan = memspan_spec is not None and binary == "bench-h1"
    for decl_name, decl_val in sorted(declared.items()):
        lock_pkg = DECLARED_CRATE_TO_LOCK_PKG.get(decl_name, decl_name)
        if lock_pkg not in resolved:
            die(
                f"{ctx}: lockfile for `{binary}` does not resolve required package "
                f"`{lock_pkg}` (declared as `{decl_name}`={decl_val!r})"
            )
        res_val = resolved[lock_pkg]
        res_ver, src, _chk = parsed_resolved[lock_pkg]
        dv_low = decl_val.strip().lower()
        if dv_low.startswith("workspace"):
            if src != "workspace":
                die(
                    f"{ctx}: workspace package `{lock_pkg}` in `{binary}` did not resolve locally "
                    f"(got {res_val!r})"
                )
            if res_ver[3] is not None:
                die(
                    f"{ctx}: workspace package `{lock_pkg}` in `{binary}` resolved unexpected "
                    f"prerelease {res_val!r}"
                )
            if "+memspan" in dv_low:
                must_verify_memspan = True
        else:
            if src == "workspace":
                die(
                    f"{ctx}: external dependency `{lock_pkg}` in `{binary}` must carry a non-local "
                    f"Cargo source identity (got {res_val!r})"
                )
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
    if must_verify_memspan:
        if "memspan" not in resolved:
            die(f"{ctx}: binary `{binary}` lockfile does not resolve required `memspan`")
        validate_memspan_resolution(resolved["memspan"], memspan_spec, ctx)


def _strip_toml_comment(line: str) -> str:
    in_str = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_str:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "#":
                return line[:idx]
    return line


def _parse_lockfile_packages(text: str, path: str) -> list[dict[str, Any]]:
    if tomllib is not None:
        try:
            doc = tomllib.loads(text)
        except Exception as exc:
            die(f"invalid TOML in lockfile `{path}`: {exc}")
        raw_pkgs = doc.get("package")
        if not isinstance(raw_pkgs, list):
            die(f"lockfile `{path}` missing `[[package]]` array")
        out: list[dict[str, Any]] = []
        for idx, p in enumerate(raw_pkgs):
            if not isinstance(p, dict):
                die(f"lockfile `{path}` package[{idx}] is not a table")
            name = require_str(p.get("name"), f"`{path}` package[{idx}].name", nonempty=True)
            ver = require_str(p.get("version"), f"`{path}` package[{idx}].version", nonempty=True)
            src_raw = p.get("source", "")
            src = require_str(src_raw, f"`{path}` package[{idx}].source")
            chk_raw = p.get("checksum", "")
            chk = require_str(chk_raw, f"`{path}` package[{idx}].checksum")
            deps_raw = p.get("dependencies", [])
            if not isinstance(deps_raw, list) or not all(type(d) is str for d in deps_raw):
                die(f"lockfile `{path}` package[{idx}].dependencies must be a list of strings")
            out.append(
                {
                    "name": name,
                    "version": ver,
                    "source": src,
                    "checksum": chk,
                    "dependencies": list(deps_raw),
                }
            )
        return out

    # Fallback parser for Python 3.9/3.10 without tomllib: strips comments outside quotes
    # and rejects unsupported syntax explicitly.
    pkg_re = re.compile(r"^\[\[package\]\]$")
    kv_re = re.compile(r'^([a-zA-Z0-9_-]+)\s*=\s*"([^"]*)"$')
    packages: list[dict[str, Any]] = []
    cur: dict[str, Any] = {}
    in_deps = False

    def flush() -> None:
        nonlocal cur, in_deps
        if cur:
            if not cur.get("name") or not cur.get("version"):
                die(f"incomplete [[package]] table in `{path}`: {cur!r}")
            packages.append(
                {
                    "name": cur["name"],
                    "version": cur["version"],
                    "source": cur.get("source", ""),
                    "checksum": cur.get("checksum", ""),
                    "dependencies": list(cur.get("dependencies", [])),
                }
            )
        cur = {}
        in_deps = False

    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = _strip_toml_comment(raw_line).strip()
        if not line:
            continue
        if pkg_re.match(line):
            if in_deps:
                die(f"unterminated dependencies array before line {lineno} in `{path}`")
            flush()
            continue
        if in_deps:
            if "]" in line:
                before, after = line.split("]", 1)
                if after.strip():
                    die(f"unexpected trailing tokens after `]` at `{path}`:{lineno}")
                for dep in re.findall(r'"([^"]+)"', before):
                    cur.setdefault("dependencies", []).append(dep)
                in_deps = False
            else:
                for dep in re.findall(r'"([^"]+)"', line):
                    cur.setdefault("dependencies", []).append(dep)
            continue
        if line.startswith("dependencies") and "=" in line:
            rhs = line.split("=", 1)[1].strip()
            if not rhs.startswith("["):
                die(f"invalid dependencies value at `{path}`:{lineno}")
            if "]" in rhs:
                inner, after = rhs[1:].split("]", 1)
                if after.strip():
                    die(f"unexpected trailing tokens after `]` at `{path}`:{lineno}")
                for dep in re.findall(r'"([^"]+)"', inner):
                    cur.setdefault("dependencies", []).append(dep)
            else:
                for dep in re.findall(r'"([^"]+)"', rhs[1:]):
                    cur.setdefault("dependencies", []).append(dep)
                in_deps = True
            continue
        if line.startswith("version =") and not packages and not cur:
            continue
        m = kv_re.match(line)
        if m:
            cur[m.group(1)] = m.group(2)
            continue
        die(f"unsupported TOML syntax at `{path}`:{lineno}: {line!r}")
    if in_deps:
        die(f"unterminated dependencies array at EOF in `{path}`")
    flush()
    return packages


def parse_single_lockfile(path: str, expected_root_pkg: str) -> tuple[dict[str, str], str]:
    """Extract tracked crate versions and canonical SHA-256 digest of the complete reachable graph."""
    if not os.path.isfile(path):
        die(f"lockfile does not exist: `{path}`")
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        die(f"cannot read lockfile `{path}`: {exc}")

    packages = _parse_lockfile_packages(text, path)
    dep_spec_re = re.compile(r"^([^\s]+)(?:\s+([^\s(]+))?(?:\s+\(([^)]+)\))?$")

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
    resolved_edges: dict[int, list[tuple[str, str, str]]] = {}
    queue: deque[int] = deque([local_roots[0]])
    while queue:
        cur_idx = queue.popleft()
        edges: list[tuple[str, str, str]] = []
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
            if len(matches) > 1:
                die(
                    f"ambiguous dependency `{dep_str}` from `{packages[cur_idx]['name']}` in `{path}` "
                    f"matched {len(matches)} packages"
                )
            nxt = matches[0]
            np = packages[nxt]
            edges.append((np["name"], np["version"], np["source"]))
            if nxt not in reachable:
                reachable.add(nxt)
                queue.append(nxt)
        resolved_edges[cur_idx] = sorted(set(edges))

    graph_nodes: list[dict[str, Any]] = []
    versions: dict[str, str] = {}
    for idx in sorted(reachable):
        p = packages[idx]
        name, ver, src, chk = p["name"], p["version"], p["source"], p.get("checksum", "")
        if not src:
            if chk:
                die(f"lockfile `{path}` local package `{name}` {ver} has unexpected checksum {chk!r}")
        elif src.startswith("registry+"):
            if not SHA256_HEX_RE.match(chk):
                die(
                    f"lockfile `{path}` reachable registry package `{name}` {ver} has missing or "
                    f"invalid SHA-256 checksum {chk!r}"
                )
        elif src.startswith("git+"):
            if chk:
                die(f"lockfile `{path}` reachable git package `{name}` {ver} has unexpected checksum {chk!r}")
            frag = urlsplit(src[len("git+"):]).fragment.strip()
            if not GIT_REV_HEX_RE.match(frag):
                die(
                    f"lockfile `{path}` reachable git package `{name}` {ver} lacks valid 40-hex "
                    f"commit hash fragment in source {src!r}"
                )
        else:
            die(f"lockfile `{path}` reachable package `{name}` {ver} has unsupported source {src!r}")
        graph_nodes.append(
            {
                "name": name,
                "version": ver,
                "source": src,
                "checksum": chk,
                "dependencies": resolved_edges.get(idx, []),
            }
        )
        if name in LOCK_CRATES_OF_INTEREST:
            if not src:
                label = f"{ver} (workspace)"
            elif src.startswith("registry+"):
                label = f"{ver} ({src}; sha256:{chk})"
            else:
                label = f"{ver} ({src})"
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
    graph_nodes.sort(key=lambda n: (n["name"], n["version"], n["source"], n["checksum"]))
    canonical_graph = json.dumps(graph_nodes, sort_keys=True, separators=(",", ":"))
    graph_sha256 = hashlib.sha256(canonical_graph.encode("utf-8")).hexdigest()
    return versions, graph_sha256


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
    workspace_manifest: str | None = None,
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
        sv = require_int(doc.get("schema_version"), f"`{tp}`.schema_version", min_val=1)
        if sv != BINARY_SCHEMA_VERSION:
            die(
                f"`{tp}` unsupported binary schema_version={sv} (required {BINARY_SCHEMA_VERSION}; "
                f"regenerate with current ISA detector)"
            )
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
                    rid: (ns, it, el_ns, ms, vr["target_met"])
                    for rid, ns, it, el_ns, ms in zip(
                        vr["round_ids"],
                        vr["round_ns"],
                        vr["round_iters"],
                        vr["round_elapsed_ns"],
                        vr["round_ms"],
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
                rentries: dict[int, tuple[float, int, int, float, bool]] = existing["round_entries"]
                for rid, ns, it, el_ns, ms in zip(
                    vr["round_ids"],
                    vr["round_ns"],
                    vr["round_iters"],
                    vr["round_elapsed_ns"],
                    vr["round_ms"],
                ):
                    if rid in rentries:
                        die(f"duplicate or overlapping round_id {rid} for {rkey} in `{tp}`")
                    rentries[rid] = (ns, it, el_ns, ms, vr["target_met"])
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
        sv = require_int(doc.get("schema_version"), f"`{ap}`.schema_version", min_val=1)
        if sv != BINARY_SCHEMA_VERSION:
            die(
                f"`{ap}` unsupported binary schema_version={sv} (required {BINARY_SCHEMA_VERSION}; "
                f"regenerate with current ISA detector)"
            )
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
    active_specs_by_bin: dict[str, set[RowSpec]] = defaultdict(set)
    for rkey in pooled_order:
        active_specs_by_bin[rkey[0]].add(row_spec_of(pooled_time[rkey]))
    validate_suites_participation(
        suites_filter_ref,
        active_specs_by_bin,
        filtered_out_binaries,
        expected_binaries,
        "combine_slot",
    )

    # Resolve per-binary lockfile versions while preserving full source provenance and graph digest.
    memspan_spec = parse_workspace_memspan_spec(workspace_manifest)
    if memspan_spec is not None and not lock_specs:
        die("--workspace-manifest requires --lockfile for every participating binary")
    resolved_by_binary: dict[str, dict[str, str]] = {}
    graph_digest_by_binary: dict[str, str] = {}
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
            resolved_map, graph_sha = parse_single_lockfile(lock_path, expected_root_pkg=lock_bin)
            validate_binary_lock_provenance(
                lock_bin,
                binary_declared_versions[lock_bin],
                resolved_map,
                f"--lockfile `{lock_path}`",
                memspan_spec=memspan_spec,
            )
            resolved_by_binary[lock_bin] = resolved_map
            graph_digest_by_binary[lock_bin] = graph_sha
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

    binary_versions: dict[str, dict[str, Any]] = {}
    for b in sorted(active_binaries):
        binary_versions[b] = {
            "declared": dict(sorted(binary_declared_versions[b].items())),
            "resolved": dict(sorted(resolved_by_binary.get(b, {}).items())),
            "lock_graph_sha256": graph_digest_by_binary.get(b, ""),
        }

    filtered_out_versions: dict[str, dict[str, Any]] = {}
    for b in filtered_out_binaries:
        filtered_out_versions[b] = {
            "declared": dict(sorted(binary_declared_versions[b].items())),
            "resolved": dict(sorted(resolved_by_binary.get(b, {}).items())),
            "lock_graph_sha256": graph_digest_by_binary.get(b, ""),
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
        r_elapsed_ns = [rentries[rid][2] for rid in ordered_ids]
        r_ms = [rentries[rid][3] for rid in ordered_ids]
        med_ns, min_ns, max_ns, mean_ns, cv_pct = compute_stats_from_samples(samples)
        mib_s = compute_throughput(tr["input_bytes"], med_ns, str(rkey))
        min_elapsed_ns = min(r_elapsed_ns)
        min_ms = min_elapsed_ns / 1e6
        target_met = (
            all(bool(rentries[rid][4]) for rid in ordered_ids)
            and min_elapsed_ns >= MIN_VALID_ROUND_NS
        )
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
                "round_elapsed_ns": r_elapsed_ns,
                "round_ms": [round(m, 3) for m in r_ms],
                "round_ns": [round(s, 4) for s in samples],
                "ops": ar["ops"],
                "allocs_per_op": round(ar["allocs_per_op"], 4),
                "bytes_per_op": round(ar["bytes_per_op"], 4),
                "peak_bytes": ar["peak_bytes"],
            }
        )

    combined = {
        "schema_version": SLOT_SCHEMA_VERSION,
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


def validate_binary_version_record(raw: Any, ctx: str) -> dict[str, Any]:
    if not isinstance(raw, dict):
        die(f"{ctx} must be an object with `declared`, `resolved`, and `lock_graph_sha256`")
    if set(raw.keys()) != {"declared", "resolved", "lock_graph_sha256"}:
        die(
            f"{ctx} must have exact keys {{'declared', 'resolved', 'lock_graph_sha256'}}, "
            f"got {sorted(raw.keys())}"
        )
    declared = validate_version_map(raw["declared"], f"{ctx}.declared", require_nonempty=True)
    resolved = validate_version_map(raw["resolved"], f"{ctx}.resolved", require_nonempty=False)
    digest = require_str(raw["lock_graph_sha256"], f"{ctx}.lock_graph_sha256")
    if resolved:
        if not SHA256_HEX_RE.match(digest):
            die(
                f"{ctx}.lock_graph_sha256 must be a 64-char lowercase hex sha256 when resolved "
                f"is non-empty, got {digest!r}"
            )
    elif digest != "":
        die(f"{ctx}.lock_graph_sha256 must be empty when resolved is empty, got {digest!r}")
    return {"declared": declared, "resolved": resolved, "lock_graph_sha256": digest}


def load_slot(
    path: str,
    expected_rounds: int | None = None,
    expected_binaries: list[str] | None = None,
    workspace_manifest: str | None = None,
) -> dict[str, Any]:
    doc = read_json(path)
    sv = require_int(doc.get("schema_version"), f"`{path}`.schema_version", min_val=1)
    if sv != SLOT_SCHEMA_VERSION:
        die(
            f"`{path}` unsupported slot schema_version={sv} (required {SLOT_SCHEMA_VERSION}; "
            f"legacy ISA records cannot be pooled)"
        )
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

    active_specs_by_bin: dict[str, set[RowSpec]] = defaultdict(set)
    for r in rows:
        active_specs_by_bin[r["binary"]].add(row_spec_of(r))
    validate_suites_participation(
        suites_filter,
        active_specs_by_bin,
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
    memspan_spec = parse_workspace_memspan_spec(workspace_manifest)
    if memspan_spec is not None and not all(bool(v["resolved"]) for v in all_bin_versions.values()):
        die(
            f"`{path}`: --workspace-manifest requires non-empty resolved lockfile provenance "
            f"for every binary"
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
                memspan_spec=memspan_spec,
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


def parse_expected_slots(specs: list[str] | None) -> dict[str, tuple[str, str]] | None:
    if specs is None:
        return None
    if not specs:
        die("--expected-slots must not be empty")
    out: dict[str, tuple[str, str]] = {}
    for spec in specs:
        if "=" not in spec:
            die(f"invalid --expected-slots entry `{spec}` (expected `<slot>=<os>/<arch>`)")
        slot_id, os_arch = spec.split("=", 1)
        slot_id = slot_id.strip()
        if not slot_id or "/" not in os_arch:
            die(f"invalid --expected-slots entry `{spec}` (expected `<slot>=<os>/<arch>`)")
        exp_os, exp_arch = (part.strip().lower() for part in os_arch.split("/", 1))
        if not exp_os or not exp_arch:
            die(f"invalid --expected-slots entry `{spec}` (empty os or arch)")
        if slot_id in out:
            die(f"duplicate slot `{slot_id}` in --expected-slots")
        out[slot_id] = (exp_os, exp_arch)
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
        seen_slots[slot_id] = (h["os"].strip().lower(), h["arch"].strip().lower())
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

    if expected_slots is not None:
        observed_ids = set(seen_slots.keys())
        expected_ids = set(expected_slots.keys())
        if observed_ids != expected_ids:
            missing = sorted(expected_ids - observed_ids)
            extra = sorted(observed_ids - expected_ids)
            die(
                f"incomplete or unexpected runner fleet: missing={missing} extra={extra}"
            )
        for sid, exp_platform in sorted(expected_slots.items()):
            obs_platform = seen_slots[sid]
            if obs_platform != exp_platform:
                die(
                    f"slot `{sid}` reported platform {obs_platform[0]}/{obs_platform[1]}, "
                    f"expected {exp_platform[0]}/{exp_platform[1]}"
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
        "schema_version": SLOT_SCHEMA_VERSION,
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
    """Compute contender-deduplicated competition ranks only when EVERY canonical non-floor row is present and met >= 20 ms."""
    non_floor_rows = [r for r in rows if not r["is_reference_floor"]]
    has_fulmar = any(r["is_fulmar"] for r in non_floor_rows)
    timing_complete = all(bool(r.get("target_met", False)) for r in non_floor_rows)
    missing_participants: list[tuple[str, str]] = []
    unexpected_participants: list[tuple[str, str]] = []
    if rows:
        swg = (rows[0]["suite_id"], rows[0]["workload_id"], rows[0]["operation_group"])
        required = CANONICAL_GROUP_PARTICIPANTS.get(swg)
        if required is not None:
            observed = {(r["binary"], r["implementation"]) for r in non_floor_rows}
            missing_participants = sorted(required - observed)
            unexpected_participants = sorted(observed - required)
    participants_complete = len(missing_participants) == 0 and len(unexpected_participants) == 0
    ranking_complete = timing_complete and participants_complete

    has_invalid_fulmar = any(
        r["is_fulmar"] and (not bool(r.get("target_met", False))) for r in non_floor_rows
    )
    has_invalid_comp = any(
        (not r["is_fulmar"]) and (not bool(r.get("target_met", False))) for r in non_floor_rows
    )

    if not ranking_complete:
        rank_map: dict[tuple[str, str], str] = {}
        for r in rows:
            rk = (r["binary"], r["implementation"])
            if r["is_reference_floor"]:
                rank_map[rk] = "floor"
            elif not bool(r.get("target_met", False)):
                rank_map[rk] = "invalid"
            else:
                rank_map[rk] = "unranked"
        return {
            "ranking_complete": False,
            "timing_complete": timing_complete,
            "participants_complete": participants_complete,
            "missing_participants": missing_participants,
            "unexpected_participants": unexpected_participants,
            "has_fulmar": has_fulmar,
            "best_fulmar": None,
            "best_comp": None,
            "fulmar_rank": None,
            "fulmar_tied_first": False,
            "fulmar_wins": False,
            "has_invalid_fulmar": has_invalid_fulmar,
            "has_invalid_comp": has_invalid_comp,
            "rank_map": rank_map,
        }

    by_contender: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in non_floor_rows:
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

    rank_map = {}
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
        "ranking_complete": True,
        "timing_complete": True,
        "participants_complete": True,
        "missing_participants": [],
        "unexpected_participants": [],
        "has_fulmar": has_fulmar,
        "best_fulmar": best_fulmar,
        "best_comp": best_comp,
        "fulmar_rank": fulmar_rank,
        "fulmar_tied_first": fulmar_tied_first,
        "fulmar_wins": fulmar_wins,
        "has_invalid_fulmar": False,
        "has_invalid_comp": False,
        "rank_map": rank_map,
    }


def format_resolved_for_markdown(res_val: str) -> str:
    """Abbreviate full Cargo source provenance for human-readable Markdown tables only."""
    if res_val.endswith(" (workspace)"):
        return res_val
    m = re.match(r"^([^\s]+)\s+\(([^)]+)\)\s*$", res_val.strip())
    if not m:
        return res_val
    ver, inner = m.group(1), m.group(2)
    parts = [p.strip() for p in inner.split(";")]
    src = parts[0]
    chk = next((p for p in parts[1:] if p.startswith("sha256:")), "")
    if src == "registry+https://github.com/rust-lang/crates.io-index":
        return f"{ver} (crates.io, {chk[:15]}…)" if chk else f"{ver} (crates.io)"
    if src.startswith("git+") and "#" in src:
        rev = src.rsplit("#", 1)[1][:12]
        return f"{ver} (git {rev})"
    return res_val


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
    incomplete_participant_groups = sum(
        1
        for g in groups
        for w in group_order
        if g["workloads"].get(w["group_key"])
        and not evaluate_group(g["workloads"][w["group_key"]])["participants_complete"]
    )
    if incomplete_participant_groups:
        lines.append(
            f"- **WARNING — Incomplete operation groups:** {incomplete_participant_groups} "
            "operation group(s) are missing canonical binary/variant participant(s); "
            "competitive ranks and headline scores are withheld for those groups."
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
            evaluate_group(g["workloads"].get(gkey, []))["has_fulmar"]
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
            if not ev["has_fulmar"]:
                cells.append("—")
                continue
            if not ev["ranking_complete"]:
                reasons: list[str] = []
                if ev["missing_participants"]:
                    reasons.append(f"missing {len(ev['missing_participants'])} canonical row(s)")
                if ev["unexpected_participants"]:
                    reasons.append(f"{len(ev['unexpected_participants'])} unexpected row(s)")
                if not ev["timing_complete"]:
                    reasons.append(f"< {MIN_VALID_ROUND_MS:.0f} ms")
                cells.append(f"incomplete ({'; '.join(reasons)})")
                continue
            bf = ev["best_fulmar"]
            bc = ev["best_comp"]
            rank = ev["fulmar_rank"]
            assert bf is not None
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
        ("suite1::1a_get_browser::head_parse_walk_trusted", "memspan_relaxed", "swar_relaxed", "1a `get_browser` Relaxed (trusted)"),
        ("suite1::1a_get_browser::head_parse_walk", "memspan_strict", "swar_strict", "1a `get_browser` Strict"),
        ("suite1::1b_request_fields::head_parse_walk_trusted", "memspan_relaxed", "swar_relaxed", "1b `request_fields` Relaxed (trusted)"),
        ("suite1::1b_request_fields::head_parse_walk", "memspan_strict", "swar_strict", "1b `request_fields` Strict"),
        ("suite1::1c_response::head_parse_walk_trusted", "memspan_relaxed", "swar_relaxed", "1c `response` Relaxed (trusted)"),
        ("suite1::1c_response::head_parse_walk", "memspan_strict", "swar_strict", "1c `response` Strict"),
        ("suite1::1d_classic_httparse::head_parse_walk_trusted", "memspan_relaxed", "swar_relaxed", "1d Classic `httparse` Relaxed (trusted)"),
        ("suite1::1d_classic_httparse::head_parse_walk", "memspan_strict", "swar_strict", "1d Classic `httparse` Strict"),
        ("suite1::1e_minimal_api_get::head_parse_walk_trusted", "memspan_relaxed", "swar_relaxed", "1e Minimal GET Relaxed (trusted)"),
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
            mrow = next(
                (r for r in rows if r["binary"] == "bench-h1" and r["fulmar_variant"] == mv),
                None,
            )
            srow = next(
                (r for r in rows if r["binary"] == "bench-h1-swar" and r["fulmar_variant"] == sv),
                None,
            )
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
            if not ev["participants_complete"]:
                notes_parts: list[str] = []
                if ev["missing_participants"]:
                    missing_str = ", ".join(
                        f"`{b}:{impl}`" for b, impl in ev["missing_participants"][:4]
                    )
                    extra_cnt = len(ev["missing_participants"]) - 4
                    if extra_cnt > 0:
                        missing_str += f" (+{extra_cnt} more)"
                    notes_parts.append(
                        f"missing {len(ev['missing_participants'])} canonical participant(s): {missing_str}"
                    )
                if ev["unexpected_participants"]:
                    unexp_str = ", ".join(
                        f"`{b}:{impl}`" for b, impl in ev["unexpected_participants"][:4]
                    )
                    notes_parts.append(
                        f"{len(ev['unexpected_participants'])} unexpected participant(s): {unexp_str}"
                    )
                lines.append(
                    f"> *Competitive ranks withheld — {'; '.join(notes_parts)}.*"
                )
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
                if ev["ranking_complete"] and bc is not None and bool(r.get("target_met", False)):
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
            rv = f"`{format_resolved_for_markdown(resolved_versions[k])}`" if k in resolved_versions else "—"
            dv = f"`{declared_versions[k]}`" if k in declared_versions else "—"
            lines.append(f"| `{k}` | {rv} | {dv} |")
        lines.append("")

    return "\n".join(lines)


def _selftest() -> int:
    """Self-test combination, filtering, grouping, ranking, and fail-closed refusals."""

    def make_host(
        os_name: str,
        arch: str,
        cpu: str,
        isa: str,
        slot: str,
        sha: str = "deadbeef1234",
        isa_features: str | None = None,
    ) -> dict[str, str]:
        if isa_features is None:
            if arch == "x86_64":
                if isa == "avx512":
                    isa_features = ",".join(sorted(X86_64_KNOWN_FEATURES))
                elif isa == "avx2":
                    isa_features = ",".join(sorted(X86_64_V3_FEATURES))
                elif isa == "sse2":
                    isa_features = "sse,sse2"
                else:
                    isa_features = ""
            elif arch == "aarch64":
                isa_features = "neon,crc,aes,pmull,sha2,dotprod"
            else:
                isa_features = ""
        return {
            "os": os_name,
            "arch": arch,
            "cpu_model": cpu,
            "cpu_family": "25",
            "cpu_model_id": "1",
            "hypervisor": "Microsoft" if os_name == "linux" else "Apple",
            "best_isa": isa,
            "isa_features": isa_features,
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
        r_elapsed_ns = [max(1, int(round(ns * iters_each))) for ns in samples]
        r_ms = [round(el / 1e6, 3) for el in r_elapsed_ns]
        min_el_ns = min(r_elapsed_ns)
        min_ms = round(min_el_ns / 1e6, 3)
        target_met = min_el_ns >= MIN_VALID_ROUND_NS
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
            "min_round_ms": min_ms,
            "target_met": target_met,
            "round_ids": rids,
            "round_iters": r_iters,
            "round_elapsed_ns": r_elapsed_ns,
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
        chk_httparse = "a" * 64
        chk_mime = "b" * 64
        chk_simoom_a = "c" * 64
        chk_simoom_b = "d" * 64
        chk_alt = "e" * 64

        lock_h1 = os.path.join(tmp, "h1.lock")
        with open(lock_h1, "w", encoding="utf-8") as fh:
            fh.write(
                '[[package]]\nname = "bench-synth-h1"\nversion = "0.0.0"\n'
                'dependencies = [\n "h1-proto",\n "httparse",\n]\n'
                '[[package]]\nname = "h1-proto"\nversion = "0.0.1"\n'
                'dependencies = [\n "memspan",\n]\n'
                '[[package]]\nname = "memspan"\nversion = "0.1.3"\n'
                'source = "git+https://github.com/al8n/memspan?rev=3d5ccf1ce453#3d5ccf1ce4539c672f8ba8dc0cf453013083f11d"\n'
                '[[package]]\nname = "httparse"\nversion = "1.10.1"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                f'checksum = "{chk_httparse}"\n'
            )
        lock_sem = os.path.join(tmp, "sem.lock")
        with open(lock_sem, "w", encoding="utf-8") as fh:
            fh.write(
                '[[package]]\nname = "bench-semantics"\nversion = "0.0.0"\n'
                'dependencies = [\n "mime",\n]\n'
                '[[package]]\nname = "mime"\nversion = "0.3.18"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                f'checksum = "{chk_mime}"\n'
            )
        lock_empty = os.path.join(tmp, "empty.lock")
        with open(lock_empty, "w", encoding="utf-8") as fh:
            fh.write("# empty\n")
        lock_wrong_ver = os.path.join(tmp, "wrong_ver.lock")
        with open(lock_wrong_ver, "w", encoding="utf-8") as fh:
            fh.write(
                '[[package]]\nname = "bench-synth-h1"\nversion = "0.0.0"\n'
                'dependencies = [\n "h1-proto",\n "httparse",\n]\n'
                '[[package]]\nname = "h1-proto"\nversion = "0.0.1"\n'
                'dependencies = [\n "memspan",\n]\n'
                '[[package]]\nname = "memspan"\nversion = "0.1.3"\n'
                'source = "git+https://github.com/al8n/memspan?rev=3d5ccf1ce453#3d5ccf1ce4539c672f8ba8dc0cf453013083f11d"\n'
                '[[package]]\nname = "httparse"\nversion = "2.0.0"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                f'checksum = "{chk_httparse}"\n'
            )
        lock_prerelease = os.path.join(tmp, "prerelease.lock")
        with open(lock_prerelease, "w", encoding="utf-8") as fh:
            fh.write(
                '[[package]]\nname = "bench-synth-h1"\nversion = "0.0.0"\n'
                'dependencies = [\n "h1-proto",\n "httparse",\n]\n'
                '[[package]]\nname = "h1-proto"\nversion = "0.0.1"\n'
                'dependencies = [\n "memspan",\n]\n'
                '[[package]]\nname = "memspan"\nversion = "0.1.3"\n'
                'source = "git+https://github.com/al8n/memspan?rev=3d5ccf1ce453#3d5ccf1ce4539c672f8ba8dc0cf453013083f11d"\n'
                '[[package]]\nname = "httparse"\nversion = "1.10.1-beta.1"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                f'checksum = "{chk_httparse}"\n'
            )
        lock_registry_root = os.path.join(tmp, "registry_root.lock")
        with open(lock_registry_root, "w", encoding="utf-8") as fh:
            fh.write(
                '[[package]]\nname = "bench-synth-h1"\nversion = "0.0.0"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index" # trailing comment\n'
                f'checksum = "{chk_httparse}"\n'
                'dependencies = [\n "h1-proto",\n "httparse",\n]\n'
                '[[package]]\nname = "h1-proto"\nversion = "0.0.1"\n'
                'dependencies = [\n "memspan",\n]\n'
                '[[package]]\nname = "memspan"\nversion = "0.1.3"\n'
                '[[package]]\nname = "httparse"\nversion = "1.10.1"\n'
            )
        lock_comment_dep = os.path.join(tmp, "comment_dep.lock")
        with open(lock_comment_dep, "w", encoding="utf-8") as fh:
            fh.write(
                '[[package]]\nname = "bench-synth-h1"\nversion = "0.0.0"\n'
                'dependencies = [\n "bench-common", # "h1-proto", "httparse"\n]\n'
                '[[package]]\nname = "bench-common"\nversion = "0.0.0"\n'
                '[[package]]\nname = "h1-proto"\nversion = "0.0.1"\n'
                'dependencies = [\n "memspan",\n]\n'
                '[[package]]\nname = "memspan"\nversion = "0.1.3"\n'
                '[[package]]\nname = "httparse"\nversion = "1.10.1"\n'
            )
        lock_workspace_from_registry = os.path.join(tmp, "ws_reg.lock")
        with open(lock_workspace_from_registry, "w", encoding="utf-8") as fh:
            fh.write(
                '[[package]]\nname = "bench-synth-h1"\nversion = "0.0.0"\n'
                'dependencies = [\n "h1-proto",\n "httparse",\n]\n'
                '[[package]]\nname = "h1-proto"\nversion = "0.0.1"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                f'checksum = "{chk_httparse}"\n'
                'dependencies = [\n "memspan",\n]\n'
                '[[package]]\nname = "memspan"\nversion = "0.1.3"\n'
                'source = "git+https://github.com/al8n/memspan?rev=3d5ccf1ce453#3d5ccf1ce4539c672f8ba8dc0cf453013083f11d"\n'
                '[[package]]\nname = "httparse"\nversion = "1.10.1"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                f'checksum = "{chk_httparse}"\n'
            )
        lock_unlinked_root = os.path.join(tmp, "unlinked_root.lock")
        with open(lock_unlinked_root, "w", encoding="utf-8") as fh:
            fh.write(
                '[[package]]\nname = "bench-synth-h1"\nversion = "0.0.0"\n'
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
            locks: list[str] = [f"bench-synth-h1={lock_h1}"]
            if split_rounds:
                for ri in range(3):
                    tf = os.path.join(tmp, f"{name}_h1_time_{ri}.json")
                    with open(tf, "w", encoding="utf-8") as fh:
                        json.dump(
                            {
                                "schema_version": BINARY_SCHEMA_VERSION, "binary": "bench-synth-h1", "mode": "time",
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
                            "schema_version": BINARY_SCHEMA_VERSION, "binary": "bench-synth-h1", "mode": "time",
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
                        "schema_version": BINARY_SCHEMA_VERSION, "binary": "bench-synth-h1", "mode": "alloc",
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
                                    "schema_version": BINARY_SCHEMA_VERSION, "binary": "bench-semantics", "mode": "time",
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
                                "schema_version": BINARY_SCHEMA_VERSION, "binary": "bench-semantics", "mode": "time",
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
                            "schema_version": BINARY_SCHEMA_VERSION, "binary": "bench-semantics", "mode": "alloc",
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
                        "schema_version": BINARY_SCHEMA_VERSION, "binary": "bench-h1", "mode": "time",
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
                    "schema_version": BINARY_SCHEMA_VERSION, "binary": "bench-h1", "mode": "alloc",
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
                [f"bench-synth-h1={lock_h1}", f"bench-phantom={lock_sem}"],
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
        bd["rows"][0]["round_elapsed_ns"] = [2000, 2000, 2000]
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
        expect_fail("forged min_round_ms inconsistent with round_elapsed_ns", lambda: load_slot(bad_dur))

        # 7b. Impossible target_met=True on 99.9980 ns * 200_000 iters (19,999,600 ns < 20,000,000 ns) exits 1!
        forged_199996 = os.path.join(tmp, "forged_199996.json")
        with open(s_feat_a, encoding="utf-8") as fh:
            f99 = json.load(fh)
        f99["rows"][0]["round_ns"] = [99.9980, 99.9980, 99.9980]
        f99["rows"][0]["round_iters"] = [200_000, 200_000, 200_000]
        f99["rows"][0]["iters_per_round"] = 200_000
        f99["rows"][0]["round_elapsed_ns"] = [19_999_600, 19_999_600, 19_999_600]
        f99["rows"][0]["round_ms"] = [20.000, 20.000, 20.000]
        f99["rows"][0]["min_round_ms"] = 20.000
        f99["rows"][0]["target_met"] = True
        f99["rows"][0]["median_ns"] = 99.9980
        f99["rows"][0]["min_ns"] = 99.9980
        f99["rows"][0]["max_ns"] = 99.9980
        f99["rows"][0]["mean_ns"] = 99.9980
        f99["rows"][0]["throughput_mib_s"] = round(compute_throughput(658, 99.9980, "test"), 2)
        with open(forged_199996, "w", encoding="utf-8") as fh:
            json.dump(f99, fh)
        expect_fail("impossible target_met=true on 19,999,600 ns batch", lambda: load_slot(forged_199996))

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
                "head_parse_walk", "fulmar", "h1-proto HeaderSlots Strict (memspan)",
                [10.0, 10.0, 10.0], round_ids=[0, 1, 2], iters_each=1000,
                is_fulmar=True, variant="memspan_strict",
            ),
            binary="bench-synth-h1", ops=100, allocs_per_op=0.0, bytes_per_op=0.0, peak_bytes=0,
        )
        sb["rows"].append(
            dict(
                make_time_row(
                    "suite1", "1a_get_browser", "1a. get_browser (658 B, 14h)",
                    "head_parse_walk", "fulmar", "h1-proto HeaderSlots Strict (SWAR)",
                    [200.0, 200.0, 200.0], round_ids=[0, 1, 2], iters_each=500_000,
                    is_fulmar=True, variant="swar_strict",
                ),
                binary="bench-synth-h1", ops=100, allocs_per_op=0.0, bytes_per_op=0.0, peak_bytes=0,
            )
        )
        with open(short_slot_path, "w", encoding="utf-8") as fh:
            json.dump(sb, fh)
        sb_merged = merge_slots([load_slot(short_slot_path)])
        sb_ev = evaluate_group(sb_merged["groups"][0]["workloads"]["suite1::1a_get_browser::head_parse_walk"])
        assert not sb_ev["ranking_complete"], "group with sub-floor row must withhold competitive ranking"
        assert not sb_ev["timing_complete"]
        assert sb_ev["rank_map"][("bench-synth-h1", "h1-proto HeaderSlots Strict (memspan)")] == "invalid"
        assert sb_ev["rank_map"][("bench-synth-h1", "h1-proto HeaderSlots Strict (SWAR)")] == "unranked"
        assert not sb_ev["fulmar_wins"]
        sb_md = render_markdown(sb_merged)
        assert "| **Ecosystem #1 Score** | **0/0 #1** |" in sb_md
        assert "< 20 ms" in sb_md
        print("  ok: sub-floor (< 20 ms) row withholds group ranking")

        # 21b. One sub-floor competitor batch across two matching slots MUST NOT reverse pooled winner!
        rev_a = os.path.join(tmp, "rev_a.json")
        rev_b = os.path.join(tmp, "rev_b.json")
        for out_p, slot_name, fast_comp_iters in [(rev_a, "x86_64-r1", 500_000), (rev_b, "x86_64-r2", 19_999)]:
            with open(s_feat_a, encoding="utf-8") as fh:
                rd = json.load(fh)
            rd["host"]["runner_slot"] = slot_name
            rd["rows"] = [
                dict(
                    make_time_row(
                        "suite1", "1a_get_browser", "1a. get_browser (658 B, 14h)",
                        "head_parse_walk", "fulmar", "h1-proto HeaderSlots Relaxed (memspan)",
                        [1000.0] * 3, round_ids=[0, 1, 2], iters_each=500_000,
                        is_fulmar=True, variant="memspan_relaxed",
                    ),
                    binary="bench-synth-h1", ops=100, allocs_per_op=0.0, bytes_per_op=0.0, peak_bytes=0,
                ),
                dict(
                    make_time_row(
                        "suite1", "1a_get_browser", "1a. get_browser (658 B, 14h)",
                        "head_parse_walk", "verilith-http", "verilith-http parse_request + walk",
                        [800.0] * 3, round_ids=[0, 1, 2], iters_each=fast_comp_iters,
                    ),
                    binary="bench-synth-h1", ops=100, allocs_per_op=0.0, bytes_per_op=0.0, peak_bytes=0,
                ),
                dict(
                    make_time_row(
                        "suite1", "1a_get_browser", "1a. get_browser (658 B, 14h)",
                        "head_parse_walk", "httparse", "httparse SIMD (parse + walk)",
                        [1250.0] * 3, round_ids=[0, 1, 2], iters_each=500_000,
                    ),
                    binary="bench-synth-h1", ops=100, allocs_per_op=0.0, bytes_per_op=0.0, peak_bytes=0,
                ),
            ]
            with open(out_p, "w", encoding="utf-8") as fh:
                json.dump(rd, fh)
        rev_merged = merge_slots([load_slot(rev_a), load_slot(rev_b)])
        rev_ev = evaluate_group(rev_merged["groups"][0]["workloads"]["suite1::1a_get_browser::head_parse_walk"])
        assert not rev_ev["ranking_complete"] and not rev_ev["fulmar_wins"]
        assert "| **Ecosystem #1 Score** | **0/0 #1** |" in render_markdown(rev_merged)
        print("  ok: short competitor batch in pooled slot cannot reverse headline winner")

        # 22. Different CPU family/model/ISA features or unknown CPUs MUST NOT pool together,
        # while identical CPUs with differently-ordered isa_features DO pool cleanly!
        v3_sorted = ",".join(sorted(X86_64_V3_FEATURES))
        v3_rev = ",".join(reversed(sorted(X86_64_V3_FEATURES)))
        v3_plus_aes = ",".join(sorted(X86_64_V3_FEATURES | {"aes"}))
        h_cpu_a = make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-c1", isa_features=v3_sorted)
        h_cpu_a["cpu_family"] = "25"
        h_cpu_a["cpu_model_id"] = "1"
        h_cpu_a_dup = make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-c1b", isa_features=v3_rev)
        h_cpu_a_dup["cpu_family"] = "25"
        h_cpu_a_dup["cpu_model_id"] = "1"
        h_cpu_b = make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-c2", isa_features=v3_sorted)
        h_cpu_b["cpu_family"] = "25"
        h_cpu_b["cpu_model_id"] = "2"
        h_cpu_c = make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-c3", isa_features=v3_plus_aes)
        h_cpu_c["cpu_family"] = "25"
        h_cpu_c["cpu_model_id"] = "1"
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
            {"h1-proto": "0.0.1 (workspace)"},
            "selftest-swar",
        )
        validate_binary_lock_provenance(
            "bench-httparse-scalar",
            {"httparse-scalar": "1.10.1 (no_std)"},
            {
                "httparse": f"1.10.1 (registry+https://github.com/rust-lang/crates.io-index; sha256:{chk_httparse})"
            },
            "selftest-scalar",
        )
        # Alternate registry source MUST NOT merge with crates.io source for the same crate version!
        lock_alt_reg = os.path.join(tmp, "alt_reg.lock")
        with open(lock_alt_reg, "w", encoding="utf-8") as fh:
            fh.write(
                '[[package]]\nname = "bench-synth-h1"\nversion = "0.0.0"\n'
                'dependencies = [\n "h1-proto",\n "httparse",\n]\n'
                '[[package]]\nname = "h1-proto"\nversion = "0.0.1"\n'
                'dependencies = [\n "memspan",\n]\n'
                '[[package]]\nname = "memspan"\nversion = "0.1.3"\n'
                'source = "git+https://github.com/al8n/memspan?rev=3d5ccf1ce453#3d5ccf1ce4539c672f8ba8dc0cf453013083f11d"\n'
                '[[package]]\nname = "httparse"\nversion = "1.10.1"\n'
                'source = "registry+https://other.example/index"\n'
                f'checksum = "{chk_alt}"\n'
            )
        alt_slot = os.path.join(tmp, "alt_reg_slot.json")
        alt_h1_t = os.path.join(tmp, "alt_reg_t.json")
        alt_h1_a = os.path.join(tmp, "alt_reg_a.json")
        with open(os.path.join(tmp, "feat_a_h1_time_0.json"), encoding="utf-8") as fh:
            d_t = json.load(fh)
        d_t["host"]["runner_slot"] = "x86_64-altreg"
        with open(alt_h1_t, "w", encoding="utf-8") as fh:
            json.dump(d_t, fh)
        with open(os.path.join(tmp, "feat_a_h1_alloc.json"), encoding="utf-8") as fh:
            d_a = json.load(fh)
        d_a["host"]["runner_slot"] = "x86_64-altreg"
        with open(alt_h1_a, "w", encoding="utf-8") as fh:
            json.dump(d_a, fh)
        combine_slot([alt_h1_t], [alt_h1_a], [f"bench-synth-h1={lock_alt_reg}"], alt_slot, expected_rounds=3)
        expect_fail(
            "conflicting registry source for same crate version across slots",
            lambda: merge_slots([load_slot(s_feat_a), load_slot(alt_slot)]),
        )
        # Workspace manifest memspan rev mismatch MUST fail!
        fake_manifest = os.path.join(tmp, "Cargo.toml")
        with open(fake_manifest, "w", encoding="utf-8") as fh:
            fh.write(
                '[workspace.dependencies]\n'
                'memspan = { git = "https://github.com/al8n/memspan", rev = "ffffffffffff", default-features = false }\n'
            )
        expect_fail(
            "memspan git rev mismatch against --workspace-manifest",
            lambda: load_slot(s_feat_a, workspace_manifest=fake_manifest),
        )
        # Unknown selector in mixed suites_filter ("suite1,suite4b") MUST fail!
        bad_sel_slot = os.path.join(tmp, "bad_selector_slot.json")
        with open(s_feat_a, encoding="utf-8") as fh:
            bsd = json.load(fh)
        bsd["suites_filter"] = "1a,suite4b"
        with open(bad_sel_slot, "w", encoding="utf-8") as fh:
            json.dump(bsd, fh)
        expect_fail(
            "unknown selector `suite4b` in mixed suites_filter",
            lambda: load_slot(bad_sel_slot),
        )
        # Mixed `all,suite4b` selector MUST fail before collapsing to `all`!
        bad_all_slot = os.path.join(tmp, "bad_all_selector_slot.json")
        with open(s_feat_a, encoding="utf-8") as fh:
            bas = json.load(fh)
        bas["suites_filter"] = "all,suite4b"
        with open(bad_all_slot, "w", encoding="utf-8") as fh:
            json.dump(bas, fh)
        expect_fail(
            "mixed `all,suite4b` selector exits 1",
            lambda: load_slot(bad_all_slot),
        )
        # Transitive non-allowlisted scanner dep (`simoom-sys`) diff MUST fail cross-slot merge via lock_graph_sha256!
        lock_tr_a = os.path.join(tmp, "tr_a.lock")
        lock_tr_b = os.path.join(tmp, "tr_b.lock")
        for lp, sys_ver, sys_chk in [(lock_tr_a, "0.2.0", chk_simoom_a), (lock_tr_b, "0.2.1", chk_simoom_b)]:
            with open(lp, "w", encoding="utf-8") as fh:
                fh.write(
                    '[[package]]\nname = "bench-synth-h1"\nversion = "0.0.0"\n'
                    'dependencies = [\n "h1-proto",\n "httparse",\n "simoom-sys",\n]\n'
                    '[[package]]\nname = "h1-proto"\nversion = "0.0.1"\n'
                    'dependencies = [\n "memspan",\n]\n'
                    '[[package]]\nname = "memspan"\nversion = "0.1.3"\n'
                    'source = "git+https://github.com/al8n/memspan?rev=3d5ccf1ce453#3d5ccf1ce4539c672f8ba8dc0cf453013083f11d"\n'
                    '[[package]]\nname = "httparse"\nversion = "1.10.1"\n'
                    'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                    f'checksum = "{chk_httparse}"\n'
                    f'[[package]]\nname = "simoom-sys"\nversion = "{sys_ver}"\n'
                    'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                    f'checksum = "{sys_chk}"\n'
                )
        tr_slot_a = os.path.join(tmp, "tr_slot_a.json")
        tr_slot_b = os.path.join(tmp, "tr_slot_b.json")
        combine_slot(
            [os.path.join(tmp, "feat_a_h1_time_0.json")],
            [os.path.join(tmp, "feat_a_h1_alloc.json")],
            [f"bench-synth-h1={lock_tr_a}"],
            tr_slot_a,
            expected_rounds=3,
        )
        combine_slot([alt_h1_t], [alt_h1_a], [f"bench-synth-h1={lock_tr_b}"], tr_slot_b, expected_rounds=3)
        expect_fail(
            "conflicting transitive simoom-sys dep across slots via lock_graph_sha256",
            lambda: merge_slots([load_slot(tr_slot_a), load_slot(tr_slot_b)]),
        )
        # Forked git URL (`memspan-fork`) with pinned commit MUST fail exact repository check!
        expect_fail(
            "forked git URL memspan-fork rejected against al8n/memspan",
            lambda: validate_memspan_resolution(
                "0.1.3 (git+https://github.com/al8n/memspan-fork?rev=3d5ccf1ce453#3d5ccf1ce4539c672f8ba8dc0cf453013083f11d)",
                {"git": "https://github.com/al8n/memspan", "rev": "3d5ccf1ce4539c672f8ba8dc0cf453013083f11d"},
                "selftest-fork",
            ),
        )
        # Empty resolved maps cannot bypass --workspace-manifest!
        no_res_slot = os.path.join(tmp, "no_res_slot.json")
        with open(s_feat_a, encoding="utf-8") as fh:
            nr = json.load(fh)
        nr["resolved_crate_versions"] = {}
        nr["crate_versions"] = dict(nr["declared_crate_versions"])
        nr["binary_versions"]["bench-synth-h1"]["resolved"] = {}
        nr["binary_versions"]["bench-synth-h1"]["lock_graph_sha256"] = ""
        with open(no_res_slot, "w", encoding="utf-8") as fh:
            json.dump(nr, fh)
        expect_fail(
            "empty resolved provenance rejected under --workspace-manifest",
            lambda: load_slot(no_res_slot, workspace_manifest=fake_manifest),
        )
        # Removing +memspan from bench-h1 declaration cannot bypass --workspace-manifest!
        expect_fail(
            "bench-h1 missing +memspan annotation still enforces --workspace-manifest",
            lambda: validate_binary_lock_provenance(
                "bench-h1",
                {"h1-proto": "workspace (std)"},
                {
                    "h1-proto": "0.0.1 (workspace)",
                    "memspan": "0.1.3 (git+https://github.com/al8n/memspan?rev=0000000#0000000000000000000000000000000000000000)",
                },
                "selftest-no-ann",
                memspan_spec={"git": "https://github.com/al8n/memspan", "rev": "3d5ccf1ce4539c672f8ba8dc0cf453013083f11d"},
            ),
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
            "empty lockfile assigned to bench-synth-h1",
            lambda: combine_slot(
                [os.path.join(tmp, "feat_a_h1_time_0.json")],
                [os.path.join(tmp, "feat_a_h1_alloc.json")],
                [f"bench-synth-h1={lock_empty}"],
                os.path.join(tmp, "fail_empty_lock.json"),
            ),
        )
        expect_fail(
            "MIME-only lockfile assigned to bench-synth-h1",
            lambda: combine_slot(
                [os.path.join(tmp, "feat_a_h1_time_0.json")],
                [os.path.join(tmp, "feat_a_h1_alloc.json")],
                [f"bench-synth-h1={lock_sem}"],
                os.path.join(tmp, "fail_mime_lock.json"),
            ),
        )
        expect_fail(
            "incompatible lockfile semver (httparse 2.0.0 vs 1.10.1)",
            lambda: combine_slot(
                [os.path.join(tmp, "feat_a_h1_time_0.json")],
                [os.path.join(tmp, "feat_a_h1_alloc.json")],
                [f"bench-synth-h1={lock_wrong_ver}"],
                os.path.join(tmp, "fail_ver_lock.json"),
            ),
        )

        # 24. Unbounded requested_rounds (2**64) rejected in O(1) memory without OverflowError!
        huge_t = os.path.join(tmp, "huge_rounds_time.json")
        with open(huge_t, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "schema_version": BINARY_SCHEMA_VERSION, "binary": "bench-semantics", "mode": "time",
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
                    "schema_version": BINARY_SCHEMA_VERSION, "binary": "bench-semantics", "mode": "alloc",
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
                    "schema_version": BINARY_SCHEMA_VERSION, "binary": "bench-synth-h1", "mode": "time",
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
                    "schema_version": BINARY_SCHEMA_VERSION, "binary": "bench-synth-h1", "mode": "alloc",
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
                    "schema_version": BINARY_SCHEMA_VERSION, "binary": "bench-httparse-scalar", "mode": "time",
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
                    "schema_version": BINARY_SCHEMA_VERSION, "binary": "bench-httparse-scalar", "mode": "alloc",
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
                    "schema_version": BINARY_SCHEMA_VERSION, "binary": "bench-httparse-scalar", "mode": "time",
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
                    "schema_version": BINARY_SCHEMA_VERSION, "binary": "bench-httparse-scalar", "mode": "alloc",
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

        # 27. Prerelease semver, registry root with trailing comment, commented dep,
        # workspace resolved from registry, and unlinked root MUST fail!
        expect_fail(
            "prerelease 1.10.1-beta.1 against stable 1.10.1 declaration",
            lambda: combine_slot(
                [os.path.join(tmp, "feat_a_h1_time_0.json")],
                [os.path.join(tmp, "feat_a_h1_alloc.json")],
                [f"bench-synth-h1={lock_prerelease}"],
                os.path.join(tmp, "fail_pre_lock.json"),
            ),
        )
        expect_fail(
            "registry-sourced root with trailing comment in lockfile",
            lambda: combine_slot(
                [os.path.join(tmp, "feat_a_h1_time_0.json")],
                [os.path.join(tmp, "feat_a_h1_alloc.json")],
                [f"bench-synth-h1={lock_registry_root}"],
                os.path.join(tmp, "fail_reg_root.json"),
            ),
        )
        expect_fail(
            "commented dependency in lockfile not treated as reachable",
            lambda: combine_slot(
                [os.path.join(tmp, "feat_a_h1_time_0.json")],
                [os.path.join(tmp, "feat_a_h1_alloc.json")],
                [f"bench-synth-h1={lock_comment_dep}"],
                os.path.join(tmp, "fail_comment_dep.json"),
            ),
        )
        expect_fail(
            "workspace crate resolved from registry in lockfile",
            lambda: combine_slot(
                [os.path.join(tmp, "feat_a_h1_time_0.json")],
                [os.path.join(tmp, "feat_a_h1_alloc.json")],
                [f"bench-synth-h1={lock_workspace_from_registry}"],
                os.path.join(tmp, "fail_ws_reg.json"),
            ),
        )
        expect_fail(
            "unlinked local root package in lockfile (unreachable deps)",
            lambda: combine_slot(
                [os.path.join(tmp, "feat_a_h1_time_0.json")],
                [os.path.join(tmp, "feat_a_h1_alloc.json")],
                [f"bench-synth-h1={lock_unlinked_root}"],
                os.path.join(tmp, "fail_unlinked_root.json"),
            ),
        )

        # 28. Removing a single competitor variant (dropping HttpDate in 4c while keeping
        # convenience String API) MUST fail canonical row inventory validation!
        sem4c_drop_t = os.path.join(tmp, "sem4c_drop_time.json")
        sem4c_rows_incomplete = [
            make_time_row(
                "suite4", "4c_http_date", "4c. HTTP-Date (8 timestamps)",
                "http_date", "fulmar", "http-semantics::date", [100.0] * 3,
                is_fulmar=True, variant="default", input_bytes=240,
            ),
            make_time_row(
                "suite4", "4c_http_date", "4c. HTTP-Date (8 timestamps)",
                "http_date", "httpdate", "httpdate (parse_http_date + fmt_http_date)", [200.0] * 3,
                input_bytes=240,
            ),
        ]
        with open(sem4c_drop_t, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "schema_version": BINARY_SCHEMA_VERSION, "binary": "bench-semantics", "mode": "time",
                    "host": host_w, "crate_versions": {"http-semantics": "workspace", "httpdate": "1.0.4"},
                    "suites_filter": "4c", "round_seed": 0, "requested_rounds": 3,
                    "rows": sem4c_rows_incomplete,
                },
                fh,
            )
        sem4c_drop_a = os.path.join(tmp, "sem4c_drop_alloc.json")
        with open(sem4c_drop_a, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "schema_version": BINARY_SCHEMA_VERSION, "binary": "bench-semantics", "mode": "alloc",
                    "host": host_w, "crate_versions": {"http-semantics": "workspace", "httpdate": "1.0.4"},
                    "suites_filter": "4c",
                    "rows": [
                        make_alloc_row(r["suite_id"], r["workload_id"], r["operation_group"], r["contender_id"], r["implementation"])
                        for r in sem4c_rows_incomplete
                    ],
                },
                fh,
            )
        expect_fail(
            "silent contender variant removal in 4c (dropping httpdate::HttpDate)",
            lambda: combine_slot(
                [sem4c_drop_t], [sem4c_drop_a], [], os.path.join(tmp, "fail_4c_drop.json"),
                expected_rounds=3,
            ),
        )

        # 29. --expected-slots rejects missing slot or platform mismatch!
        expect_fail(
            "missing expected slot in cross-CPU merge",
            lambda: merge_slots(
                [load_slot(s_filt)],
                expected_slots=parse_expected_slots(
                    ["x86_64-1=linux/x86_64", "aarch64-macos-aarch64=macos/aarch64"]
                ),
            ),
        )
        expect_fail(
            "mismatched slot OS/arch in cross-CPU merge",
            lambda: merge_slots(
                [load_slot(s_filt)],
                expected_slots=parse_expected_slots(["x86_64-1=macos/aarch64"]),
            ),
        )

        # Explicitly empty --workspace-manifest "" MUST fail rather than silently disabling checks!
        expect_fail(
            "explicitly empty --workspace-manifest '' rejected in combine_slot",
            lambda: combine_slot(
                [os.path.join(tmp, "feat_a_h1_time_0.json")],
                [os.path.join(tmp, "feat_a_h1_alloc.json")],
                [],
                os.path.join(tmp, "fail_empty_manifest.json"),
                expected_rounds=3,
                workspace_manifest="",
            ),
        )
        expect_fail(
            "explicitly empty --workspace-manifest '' rejected in load_slot",
            lambda: load_slot(no_res_slot, workspace_manifest=""),
        )
        # Runners differing only in VAES availability MUST NOT be pooled!
        h_vaes_yes = make_host(
            "linux", "x86_64", "INTEL(R) XEON(R) PLATINUM 8573C", "avx512", "x86_64-v1",
            isa_features=",".join(sorted(X86_64_KNOWN_FEATURES)),
        )
        h_vaes_yes["cpu_family"] = "6"
        h_vaes_yes["cpu_model_id"] = "207"
        h_vaes_no = make_host(
            "linux", "x86_64", "INTEL(R) XEON(R) PLATINUM 8573C", "avx2", "x86_64-v2",
            isa_features=",".join(sorted(X86_64_KNOWN_FEATURES - {"vaes"})),
        )
        h_vaes_no["cpu_family"] = "6"
        h_vaes_no["cpu_model_id"] = "207"
        s_vy = write_slot("vy", h_vaes_yes, fulmar_1a_mem=120.0, verilith_1a=160.0, httparse_simd_walk=130.0, httparse_scalar_walk=125.0)
        s_vn = write_slot("vn", h_vaes_no, fulmar_1a_mem=150.0, verilith_1a=160.0, httparse_simd_walk=130.0, httparse_scalar_walk=125.0)
        m_vaes = merge_slots([load_slot(s_vy), load_slot(s_vn)])
        assert m_vaes["distinct_cpu_models"] == 2, f"VAES mismatch pooled into {m_vaes['distinct_cpu_models']} group(s)"
        print("  ok: runners differing in VAES / memspan tier stay in separate CPU groups")

        # 30. Legacy schema versions & contradictory/partial ISA metadata MUST fail!
        legacy_slot = os.path.join(tmp, "legacy_v5_slot.json")
        with open(s_vy, encoding="utf-8") as fh:
            lv5 = json.load(fh)
        lv5["schema_version"] = 5
        with open(legacy_slot, "w", encoding="utf-8") as fh:
            json.dump(lv5, fh)
        expect_fail("legacy schema_version=5 slot rejected", lambda: load_slot(legacy_slot))

        legacy_raw = os.path.join(tmp, "legacy_v1_time.json")
        with open(os.path.join(tmp, "feat_a_h1_time_0.json"), encoding="utf-8") as fh:
            lv1 = json.load(fh)
        lv1["schema_version"] = 1
        with open(legacy_raw, "w", encoding="utf-8") as fh:
            json.dump(lv1, fh)
        expect_fail(
            "legacy schema_version=1 raw time JSON rejected",
            lambda: combine_slot(
                [legacy_raw],
                [os.path.join(tmp, "feat_a_h1_alloc.json")],
                [],
                os.path.join(tmp, "fail_lv1.json"),
                expected_rounds=3,
            ),
        )

        # Even if schema_version is bumped to 6, legacy 19-feature avx512 record MUST fail!
        legacy_19_feats = (
            "sse2,ssse3,sse4.1,sse4.2,popcnt,avx,avx2,bmi1,bmi2,"
            "avx512f,avx512cd,avx512bw,avx512dq,avx512vl,avx512vbmi,"
            "avx512vbmi2,avx512bitalg,avx512vnni,avx512vpopcntdq"
        )
        for bad_label, bad_host_mut in [
            ("19-feature x86_64 claiming avx512", lambda h: h.update({"best_isa": "avx512", "isa_features": legacy_19_feats})),
            ("partial v3 x86_64 claiming avx2", lambda h: h.update({"best_isa": "avx2", "isa_features": "sse2,avx2"})),
            ("full 34-feature x86_64 claiming avx2", lambda h: h.update({"best_isa": "avx2", "isa_features": ",".join(sorted(X86_64_KNOWN_FEATURES))})),
            ("unknown x86_64 feature token", lambda h: h.update({"best_isa": "avx2", "isa_features": v3_sorted + ",avx512_bogus"})),
            ("aarch64 claiming avx2", lambda h: h.update({"arch": "aarch64", "best_isa": "avx2", "isa_features": "neon"})),
            ("aarch64 missing neon", lambda h: h.update({"arch": "aarch64", "best_isa": "neon", "isa_features": "crc"})),
        ]:
            bad_hp = os.path.join(tmp, f"bad_host_{abs(hash(bad_label))}.json")
            with open(s_vy, encoding="utf-8") as fh:
                bh = json.load(fh)
            bad_host_mut(bh["host"])
            with open(bad_hp, "w", encoding="utf-8") as fh:
                json.dump(bh, fh)
            expect_fail(bad_label, lambda p=bad_hp: load_slot(p))

        # 31. Omitted binary MUST withhold competitive ranks & headline scores (no false victories),
        # while a complete canonical cohort awards exact competition ranks!
        def write_canonical_2a_slot(name: str, include_scalar: bool) -> str:
            h2a = make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", f"x86_64-{name}")
            bins_rows: dict[str, list[dict[str, Any]]] = {
                "bench-h1": [
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_raw_body", "fulmar", "h1-proto parse_chunk + parse_chunk_trailers_into (memspan)",
                        [110.0] * 3, is_fulmar=True, variant="memspan_stateless_chunked", input_bytes=4096,
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_size_line", "fulmar", "h1-proto parse_chunk_size (memspan)",
                        [120.0] * 3, is_fulmar=True, variant="memspan_chunk_size", input_bytes=4096,
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_full_request", "fulmar", "h1-proto Connection::handle head+chunked (memspan)",
                        [250.0] * 3, is_fulmar=True, variant="memspan", input_bytes=4096,
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_size_line", "httparse", "httparse::parse_chunk_size (default binary)",
                        [130.0] * 3, input_bytes=4096,
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_raw_body_copy", "picohttpparser-sys", "picohttpparser-sys phr_decode_chunked (incl memcpy)",
                        [300.0] * 3, input_bytes=4096,
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_raw_body", "simoom-http1", "simoom-http1 BodyDecoder::chunked",
                        [140.0] * 3, input_bytes=4096,
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_raw_body_copy", "verilith-http", "verilith-http ChunkedDecoder (incl memcpy)",
                        [310.0] * 3, input_bytes=4096,
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_raw_body_copy", "chunked_transfer", "chunked_transfer::Decoder",
                        [320.0] * 3, input_bytes=4096,
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_full_request_owned", "httpcodec", "httpcodec BodyDecoder (alloc Vec)",
                        [500.0] * 3, input_bytes=4096,
                    ),
                ],
                "bench-h1-swar": [
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_raw_body", "fulmar", "h1-proto parse_chunk + parse_chunk_trailers_into (SWAR)",
                        [115.0] * 3, is_fulmar=True, variant="swar_stateless_chunked", input_bytes=4096,
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_size_line", "fulmar", "h1-proto parse_chunk_size (SWAR)",
                        [125.0] * 3, is_fulmar=True, variant="swar_chunk_size", input_bytes=4096,
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_full_request", "fulmar", "h1-proto Connection::handle head+chunked (SWAR)",
                        [260.0] * 3, is_fulmar=True, variant="swar", input_bytes=4096,
                    ),
                ],
            }
            if include_scalar:
                bins_rows["bench-httparse-scalar"] = [
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_size_line", "httparse", "httparse::parse_chunk_size scalar/SWAR (no_std)",
                        [100.0] * 3, input_bytes=4096,
                    ),
                ]
            tfs, afs = [], []
            for bname, brows in bins_rows.items():
                cv = {"h1-proto": "workspace (std+memspan)"} if bname == "bench-h1" else (
                    {"h1-proto-swar": "workspace (std, no memspan)"} if bname == "bench-h1-swar" else {"httparse-scalar": "1.10.1 (no_std)"}
                )
                tf = os.path.join(tmp, f"{name}_{bname}_t.json")
                af = os.path.join(tmp, f"{name}_{bname}_a.json")
                with open(tf, "w", encoding="utf-8") as fh:
                    json.dump(
                        {
                            "schema_version": BINARY_SCHEMA_VERSION, "binary": bname, "mode": "time",
                            "host": h2a, "crate_versions": cv, "suites_filter": "2a",
                            "round_seed": 0, "requested_rounds": 3, "rows": brows,
                        },
                        fh,
                    )
                with open(af, "w", encoding="utf-8") as fh:
                    json.dump(
                        {
                            "schema_version": BINARY_SCHEMA_VERSION, "binary": bname, "mode": "alloc",
                            "host": h2a, "crate_versions": cv, "suites_filter": "2a",
                            "rows": [
                                make_alloc_row(r["suite_id"], r["workload_id"], r["operation_group"], r["contender_id"], r["implementation"])
                                for r in brows
                            ],
                        },
                        fh,
                    )
                tfs.append(tf)
                afs.append(af)
            out_s = os.path.join(tmp, f"slot_{name}.json")
            combine_slot(tfs, afs, [], out_s, expected_rounds=3)
            return out_s

        s_2a_full = write_canonical_2a_slot("2a_full", include_scalar=True)
        m_2a_full = merge_slots([load_slot(s_2a_full, expected_rounds=3)])
        md_2a_full = render_markdown(m_2a_full)
        assert "| **Ecosystem #1 Score** | **1/2 #1** |" in md_2a_full, md_2a_full
        s_2a_omitted = write_canonical_2a_slot("2a_omitted", include_scalar=False)
        m_2a_omitted = merge_slots([load_slot(s_2a_omitted, expected_rounds=3)])
        ev_2a_sz = evaluate_group(m_2a_omitted["groups"][0]["workloads"]["suite2::2a_chunked_4k::chunked_size_line"])
        assert not ev_2a_sz["participants_complete"] and not ev_2a_sz["ranking_complete"]
        assert ev_2a_sz["missing_participants"] == [
            ("bench-httparse-scalar", "httparse::parse_chunk_size scalar/SWAR (no_std)")
        ]
        md_2a_omitted = render_markdown(m_2a_omitted)
        assert "| **Ecosystem #1 Score** | **1/1 #1** |" in md_2a_omitted, md_2a_omitted
        assert "incomplete (missing 1 canonical row(s))" in md_2a_omitted
        print("  ok: omitting bench-httparse-scalar withholds Suite 2a size-line rank instead of flipping 1/2 to 2/2")

        # 32. httpcodec head decoders live in head_parse_owned (excluded from headline borrowed head_parse_walk).
        assert "head_parse_owned" in HEADLINE_EXCLUDED_GROUPS
        h1_httpcodec_specs = [
            spec for spec in KNOWN_BINARY_ROW_INVENTORY["bench-h1"]
            if spec[0] == "suite1" and spec[3] == "httpcodec"
        ]
        assert len(h1_httpcodec_specs) == 5
        assert all(spec[2] == "head_parse_owned" for spec in h1_httpcodec_specs)
        for wid in ("1a_get_browser", "1b_request_fields", "1c_response", "1d_classic_httparse", "1e_minimal_api_get"):
            walk_parts = CANONICAL_GROUP_PARTICIPANTS[("suite1", wid, "head_parse_walk")]
            assert not any("httpcodec" in impl for _, impl in walk_parts)
        print("  ok: httpcodec NoBody head decoders separated into head_parse_owned")

        # 33. Missing or malformed registry checksums and git rev fragments MUST fail!
        lock_no_chk = os.path.join(tmp, "no_chk.lock")
        with open(lock_no_chk, "w", encoding="utf-8") as fh:
            fh.write(
                '[[package]]\nname = "bench-synth-h1"\nversion = "0.0.0"\n'
                'dependencies = [\n "h1-proto",\n "httparse",\n]\n'
                '[[package]]\nname = "h1-proto"\nversion = "0.0.1"\n'
                'dependencies = [\n "memspan",\n]\n'
                '[[package]]\nname = "memspan"\nversion = "0.1.3"\n'
                'source = "git+https://github.com/al8n/memspan?rev=3d5ccf1ce453#3d5ccf1ce4539c672f8ba8dc0cf453013083f11d"\n'
                '[[package]]\nname = "httparse"\nversion = "1.10.1"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            )
        lock_bad_chk = os.path.join(tmp, "bad_chk.lock")
        with open(lock_bad_chk, "w", encoding="utf-8") as fh:
            fh.write(
                '[[package]]\nname = "bench-synth-h1"\nversion = "0.0.0"\n'
                'dependencies = [\n "h1-proto",\n "httparse",\n "simoom-sys",\n]\n'
                '[[package]]\nname = "h1-proto"\nversion = "0.0.1"\n'
                'dependencies = [\n "memspan",\n]\n'
                '[[package]]\nname = "memspan"\nversion = "0.1.3"\n'
                'source = "git+https://github.com/al8n/memspan?rev=3d5ccf1ce453#3d5ccf1ce4539c672f8ba8dc0cf453013083f11d"\n'
                '[[package]]\nname = "httparse"\nversion = "1.10.1"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                f'checksum = "{chk_httparse}"\n'
                '[[package]]\nname = "simoom-sys"\nversion = "0.2.0"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                'checksum = "x"\n'
            )
        lock_bad_git = os.path.join(tmp, "bad_git.lock")
        with open(lock_bad_git, "w", encoding="utf-8") as fh:
            fh.write(
                '[[package]]\nname = "bench-synth-h1"\nversion = "0.0.0"\n'
                'dependencies = [\n "h1-proto",\n "httparse",\n]\n'
                '[[package]]\nname = "h1-proto"\nversion = "0.0.1"\n'
                'dependencies = [\n "memspan",\n]\n'
                '[[package]]\nname = "memspan"\nversion = "0.1.3"\n'
                'source = "git+https://github.com/al8n/memspan?rev=3d5ccf1ce453#3d5ccf1ce453"\n'
                '[[package]]\nname = "httparse"\nversion = "1.10.1"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                f'checksum = "{chk_httparse}"\n'
            )
        expect_fail("lockfile missing registry checksum rejected", lambda: parse_single_lockfile(lock_no_chk, "bench-synth-h1"))
        expect_fail("lockfile malformed checksum='x' on transitive dep rejected", lambda: parse_single_lockfile(lock_bad_chk, "bench-synth-h1"))
        expect_fail("lockfile non-40-hex git fragment rejected", lambda: parse_single_lockfile(lock_bad_git, "bench-synth-h1"))
        for bad_res_lbl, bad_res_val in [
            ("slot JSON registry missing sha256", "1.10.1 (registry+https://github.com/rust-lang/crates.io-index)"),
            ("slot JSON registry malformed sha256:x", "1.10.1 (registry+https://github.com/rust-lang/crates.io-index; sha256:x)"),
        ]:
            bad_rp = os.path.join(tmp, f"bad_res_{abs(hash(bad_res_lbl))}.json")
            with open(s_feat_a, encoding="utf-8") as fh:
                br = json.load(fh)
            br["binary_versions"]["bench-synth-h1"]["resolved"]["httparse"] = bad_res_val
            br["resolved_crate_versions"]["httparse"] = bad_res_val
            br["crate_versions"]["httparse"] = bad_res_val
            with open(bad_rp, "w", encoding="utf-8") as fh:
                json.dump(br, fh)
            expect_fail(bad_res_lbl, lambda p=bad_rp: load_slot(p))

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
        default=None,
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
    parser.add_argument(
        "--expected-slots",
        nargs="+",
        default=None,
        help="Expected runner fleet as `<slot_id>=<os>/<arch>` entries for --json merge/render",
    )
    parser.add_argument(
        "--workspace-manifest",
        default=None,
        help="Optional root Cargo.toml to verify resolved memspan source/revision provenance",
    )
    parser.add_argument("--out", help="Output slot JSON path for --combine-slot")
    parser.add_argument("--json", nargs="+", default=[], help="Combined slot JSON file(s) to merge/render")
    parser.add_argument("--out-md", help="Write rendered Markdown report to this path")
    parser.add_argument("--out-merged-json", help="Write merged cross-CPU JSON to this path")
    args = parser.parse_args(argv)

    if args.selftest:
        return _selftest()

    if args.combine_slot:
        if args.out is None or not args.out.strip():
            die("--combine-slot requires a non-empty --out path")
        if args.lockfile is not None and len(args.lockfile) == 0:
            die("--lockfile requires at least one `<binary>=<path>` entry when specified")
        combine_slot(
            args.time,
            args.alloc,
            args.lockfile or [],
            args.out,
            expected_rounds=args.expected_rounds,
            expected_binaries=args.expected_binaries,
            workspace_manifest=args.workspace_manifest,
        )
        return 0

    if not args.json:
        die("specify --selftest, --combine-slot, or --json <slot.json ...>")

    if args.out_merged_json is not None and not args.out_merged_json.strip():
        die("--out-merged-json must not be empty")
    if args.out_md is not None and not args.out_md.strip():
        die("--out-md must not be empty")

    slots = [
        load_slot(
            p,
            expected_rounds=args.expected_rounds,
            expected_binaries=args.expected_binaries,
            workspace_manifest=args.workspace_manifest,
        )
        for p in args.json
    ]
    merged = merge_slots(slots, expected_slots=parse_expected_slots(args.expected_slots))
    md = render_markdown(merged)

    if args.out_merged_json is not None:
        parent = os.path.dirname(args.out_merged_json)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.out_merged_json, "w", encoding="utf-8") as fh:
            json.dump(merged, fh, indent=2, allow_nan=False)
            fh.write("\n")

    if args.out_md is not None:
        parent = os.path.dirname(args.out_md)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.out_md, "w", encoding="utf-8") as fh:
            fh.write(md)

    sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
