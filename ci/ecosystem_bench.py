#!/usr/bin/env python3
"""Combine, validate, and render cross-CPU HTTP ecosystem benchmark results.

Run by `.github/workflows/ecosystem-bench.yml` after the isolated benchmark
binaries (`bench-h1`, `bench-h1-swar`, `bench-httparse-scalar`,
`bench-semantics`, `bench-qpack`) emit timing and allocation JSON files.
Python 3.11+ stdlib only (`tomllib` required for verified manifest provenance);
`--selftest` verifies combination, grouping, ranking, cross-CPU matrix
rendering, and fail-closed refusal checks on synthetic fixtures.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import os
import re
import shlex
import subprocess
import sys
import tempfile
from collections import defaultdict, deque
from statistics import median
from typing import Any
from urllib.parse import unquote, urlsplit

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:
    tomllib = None

MIN_VALID_NS = 1e-9
MIN_VALID_ROUND_NS = 20_000_000
MIN_VALID_ROUND_MS = 20.0
MIN_ROUND_MS_TOL = 0.002

BINARY_SCHEMA_VERSION = 6
SLOT_SCHEMA_VERSION = 12

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
GIT_REV_HEX_RE = re.compile(r"^[0-9a-f]{40}$")
GIT_REV_PREFIX_HEX_RE = re.compile(r"^[0-9a-f]{7,40}$")
GIT_SHA_VALID_RE = re.compile(r"^[0-9a-f]{7,40}$")
RUSTC_VERSION_VALID_RE = re.compile(
    r"^rustc \d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\s+\(.+\))?$"
)
CRATES_IO_REGISTRY_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
RESOLVED_LABEL_RE = re.compile(r"^([^\s]+)\s+\(([^)]+)\)$")
FULL_SEMVER_RE = re.compile(
    r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)
VERSION_REQ_RE = re.compile(
    r"^([=^~]?)(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)
MEMSPAN_DISALLOWED_KEYS = frozenset({"path", "branch", "tag", "registry", "registry-index"})
MEMSPAN_ALLOWED_KEYS = frozenset(
    {"git", "rev", "version", "default-features", "features", "optional", "package"}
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
}

# Secondary reference groups shown in Section 4 (ranked only within themselves)
# but excluded from the Section 2 headline win matrix so trusted-input framing,
# parse-only scans, stateful exchanges, transport-backed parsers, and
# allocating/copying/owned decoders never mix with zero-alloc borrowed parsers.
HEADLINE_EXCLUDED_GROUPS = {
    "head_parse_walk_trusted",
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
            ("suite3", wid, "head_encode_owned", "http", "http::Request + BytesMut writer", False, "", False),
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
        ("suite4", "4a_content_type", "media_type_owned", "mime", "mime::Mime::from_str", False, "", False),
        ("suite4", "4a_content_type", "media_type_alloc", "mediatype", "mediatype::MediaType::parse", False, "", False),
        ("suite4", "4b_accept", "accept_list", "fulmar", "http-semantics::media::accept", True, "default", False),
        ("suite4", "4b_accept", "accept_list_alloc", "mediatype", "mediatype::MediaTypeList", False, "", False),
        ("suite4", "4c_http_date", "http_date", "fulmar", "http-semantics::date", True, "default", False),
        ("suite4", "4c_http_date", "http_date", "httpdate", "httpdate::HttpDate (FromStr + Display)", False, "", False),
        ("suite4", "4c_http_date", "http_date_owned", "httpdate", "httpdate (parse_http_date + fmt_http_date)", False, "", False),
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

# Independent required package, backend declaration, source, and active feature inventory
# per canonical benchmark binary. Enforced against declared crate_versions, Cargo.lock
# provenance, and active cargo-tree feature graphs.
CANONICAL_BINARY_PACKAGES: dict[str, dict[str, Any]] = {
    "bench-h1": {
        "declared": {
            "h1-proto": "workspace (std+memspan)",
            "verilith-http": "0.1.0",
            "thhp": "0.2.0",
            "httparse": "1.10.1 (std+simd)",
            "simoom-http1": "0.2.0",
            "picohttpparser-sys": "1.0.0 (scalar)",
            "httpcodec": "0.2.3",
            "trillium-http": "1.8.4",
            "chunked_transfer": "1.5.0",
            "http": "1.6.0",
        },
        "resolved_sources": {
            "h1-proto": "workspace",
            "memspan": "memspan",
            "verilith-http": "registry",
            "thhp": "registry",
            "httparse": "registry",
            "simoom-http1": "registry",
            "picohttpparser-sys": "registry",
            "httpcodec": "registry",
            "bytecodec": "registry",
            "trillium-http": "registry",
            "chunked_transfer": "registry",
            "http": "registry",
            "bytes": "registry",
        },
        "feature_rules": {
            "required_active": frozenset(
                {
                    "h1-proto",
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
                }
            ),
            "forbidden_active": frozenset(),
            "required_features": {
                "h1-proto": frozenset({"std", "memspan"}),
                "memspan": frozenset({"std"}),
                "httparse": frozenset({"std"}),
            },
            "forbidden_features": {
                "picohttpparser-sys": "*",
            },
        },
    },
    "bench-h1-swar": {
        "declared": {
            "h1-proto-swar": "workspace (std, no memspan)",
        },
        "resolved_sources": {
            "h1-proto": "workspace",
        },
        "feature_rules": {
            "required_active": frozenset({"h1-proto"}),
            "forbidden_active": frozenset({"memspan"}),
            "required_features": {
                "h1-proto": frozenset({"std"}),
            },
            "forbidden_features": {
                "h1-proto": frozenset({"memspan"}),
            },
        },
    },
    "bench-httparse-scalar": {
        "declared": {
            "httparse-scalar": "1.10.1 (no_std)",
        },
        "resolved_sources": {
            "httparse": "registry",
        },
        "feature_rules": {
            "required_active": frozenset({"httparse"}),
            "forbidden_active": frozenset(),
            "required_features": {},
            "forbidden_features": {
                "httparse": "*",
            },
        },
    },
    "bench-semantics": {
        "declared": {
            "http-semantics": "workspace",
            "mime": "0.3.18",
            "mediatype": "0.23.0",
            "httpdate": "1.0.4",
            "multer": "3.1.0",
        },
        "resolved_sources": {
            "http-semantics": "workspace",
            "mime": "registry",
            "mediatype": "registry",
            "httpdate": "registry",
            "multer": "registry",
            "bytes": "registry",
        },
        "feature_rules": {
            "required_active": frozenset(
                {
                    "http-semantics",
                    "mime",
                    "mediatype",
                    "httpdate",
                    "multer",
                    "bytes",
                }
            ),
            "forbidden_active": frozenset(),
            "required_features": {
                "http-semantics": frozenset({"std"}),
            },
            "forbidden_features": {},
        },
    },
    "bench-qpack": {
        "declared": {
            "h3-proto": "workspace",
            "h3": "0.0.9",
            "qpack": "0.1.0",
        },
        "resolved_sources": {
            "h3-proto": "workspace",
            "h3": "registry",
            "qpack": "registry",
            "bytes": "registry",
        },
        "feature_rules": {
            "required_active": frozenset({"h3-proto", "h3", "qpack", "bytes"}),
            "forbidden_active": frozenset(),
            "required_features": {
                "h3-proto": frozenset({"std"}),
            },
            "forbidden_features": {},
        },
    },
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

EXPECTED_WORKSPACE_REL_PATHS: dict[str, str] = {
    "h1-proto": "workspace:h1-proto",
    "http-semantics": "workspace:http-semantics",
    "h3-proto": "workspace:h3-proto",
    "uri-proto": "workspace:uri-proto",
    "bench-common": "workspace:ecosystem-bench/bench-common",
}

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
BUILD_RECORD_SCHEMA_VERSION = 3

RUSTC_ALLOWED_VALUE_LONG_OPTS = frozenset(
    {
        "--allow",
        "--cap-lints",
        "--check-cfg",
        "--color",
        "--deny",
        "--diagnostic-width",
        "--edition",
        "--emit",
        "--error-format",
        "--extern",
        "--forbid",
        "--force-warn",
        "--json",
        "--out-dir",
        "--remap-path-prefix",
        "--sysroot",
        "--target",
        "--warn",
    }
)

RUSTC_FORBIDDEN_CODEGEN_OPTS = frozenset(
    {
        "no-vectorize-loops",
        "no-vectorize-slp",
        "no-prepopulate-passes",
        "inline-threshold",
        "llvm-args",
        "passes",
        "instrument-coverage",
        "profile-generate",
        "profile-use",
        "prefer-dynamic",
        "soft-float",
        "control-flow-guard",
    }
)

VALID_MEMSPAN_TIERS = frozenset({"avx512", "avx2", "sse2", "neon", "simd128", "scalar"})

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

    os_name = out["os"]
    if os_name != os_name.strip().lower():
        die(f"`{path}` host.os must be trimmed lowercase, got {os_name!r}")
    arch = out["arch"]
    if arch != arch.strip().lower():
        die(f"`{path}` host.arch must be trimmed lowercase, got {arch!r}")
    if out["runner_slot"] != out["runner_slot"].strip():
        die(f"`{path}` host.runner_slot must not have leading/trailing whitespace, got {out['runner_slot']!r}")
    if out["git_sha"] != out["git_sha"].strip():
        die(f"`{path}` host.git_sha must not have leading/trailing whitespace, got {out['git_sha']!r}")
    if out["rustc_version"] != out["rustc_version"].strip():
        die(f"`{path}` host.rustc_version must not have leading/trailing whitespace, got {out['rustc_version']!r}")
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

    for b in sorted(all_bins):
        if b not in KNOWN_BINARY_ROW_INVENTORY:
            die(
                f"{ctx}: unregistered benchmark binary `{b}` "
                f"(allowed: {sorted(KNOWN_BINARY_ROW_INVENTORY.keys())})"
            )

    for b, specs in active_specs_by_bin.items():
        for spec in sorted(specs):
            sid, wid = spec[0], spec[1]
            if not suite_filter_matches(suites_filter, sid, wid):
                die(
                    f"{ctx}: binary `{b}` emitted row ({sid}, {wid}, {spec[4]}) that does not match "
                    f"suites_filter={suites_filter!r}"
                )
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


def parse_version_req(raw: str, ctx: str) -> tuple[str, tuple[int, int, int, str | None]]:
    """Parse a strict single Cargo semver requirement (`X.Y.Z`, `^X.Y.Z`, `=X.Y.Z`, or `~X.Y.Z`)."""
    s = raw.strip()
    m = VERSION_REQ_RE.match(s)
    if not m:
        die(
            f"{ctx}: unsupported or unparseable semver requirement {raw!r} "
            "(expected `X.Y.Z`, `^X.Y.Z`, `=X.Y.Z`, or `~X.Y.Z`)"
        )
    op = m.group(1) or "^"
    ver = (int(m.group(2)), int(m.group(3)), int(m.group(4)), m.group(5))
    return op, ver


def semver_req_matches(
    op: str,
    req_ver: tuple[int, int, int, str | None],
    resolved: tuple[int, int, int, str | None],
) -> bool:
    if op == "=":
        return resolved == req_ver
    if op == "^":
        return semver_caret_compatible(req_ver, resolved)
    if op == "~":
        dmaj, dmin, dpat, dpre = req_ver
        rmaj, rmin, rpat, rpre = resolved
        if dpre is None:
            if rpre is not None:
                return False
        else:
            if rpre is not None:
                return (rmaj, rmin, rpat) == (dmaj, dmin, dpat) and _prerelease_ge(rpre, dpre)
        return (rmaj, rmin) == (dmaj, dmin) and rpat >= dpat
    die(f"unsupported semver requirement operator {op!r}")


def _validate_memspan_spec_dict(raw_keys: set[str], spec: dict[str, str], ctx: str) -> dict[str, str]:
    disallowed = sorted(raw_keys & MEMSPAN_DISALLOWED_KEYS)
    if disallowed:
        die(
            f"{ctx}: unsupported memspan dependency key(s) {disallowed} "
            "(only pinned `git`+`rev` or published crates.io `version` is supported)"
        )
    unknown = sorted(raw_keys - MEMSPAN_ALLOWED_KEYS)
    if unknown:
        die(f"{ctx}: unrecognized memspan dependency key(s) {unknown}")
    has_git = "git" in spec
    has_rev = "rev" in spec
    has_ver = "version" in spec
    if has_git:
        if has_ver:
            die(f"{ctx}: memspan entry cannot combine `git` with `version`")
        if not has_rev or not GIT_REV_PREFIX_HEX_RE.match(spec["rev"].strip()):
            die(
                f"{ctx}: git memspan dependency must pin a hex `rev` "
                f"(7..40 lowercase hex chars), got {spec.get('rev', '')!r}"
            )
        return {"git": spec["git"].strip(), "rev": spec["rev"].strip()}
    if has_rev:
        die(f"{ctx}: memspan entry specifies `rev` without `git`")
    if has_ver:
        parse_version_req(spec["version"], ctx)
        return {"version": spec["version"].strip()}
    die(f"{ctx}: memspan entry must specify either pinned `git`+`rev` or published `version`")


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

    ctx = f"workspace manifest `{manifest_path}`"
    if tomllib is None:
        die(f"{ctx}: --workspace-manifest verification requires Python 3.11+ with stdlib `tomllib`")
    try:
        doc = tomllib.loads(text)
    except Exception as exc:
        die(f"invalid TOML in {ctx}: {exc}")
    deps = doc.get("workspace", {}).get("dependencies", {})
    if not isinstance(deps, dict) or "memspan" not in deps:
        die(f"{ctx} lacks `[workspace.dependencies].memspan`")
    entry = deps["memspan"]
    if isinstance(entry, str):
        return _validate_memspan_spec_dict({"version"}, {"version": entry}, ctx)
    if isinstance(entry, dict):
        spec: dict[str, str] = {}
        for key in ("git", "rev", "version"):
            if key in entry:
                spec[key] = require_str(entry[key], f"{ctx} memspan.{key}", nonempty=True)
        return _validate_memspan_spec_dict(set(entry.keys()), spec, ctx)
    die(f"unsupported memspan dependency entry in {ctx}: {entry!r}")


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
    clean_spec = _validate_memspan_spec_dict(set(memspan_spec.keys()), memspan_spec, ctx)
    if "git" in clean_spec:
        if not src.startswith("git+"):
            die(
                f"{ctx}: resolved `memspan` source {src!r} is not a git source matching "
                f"workspace manifest git={clean_spec['git']!r}"
            )
        got_url = src[len("git+"):]
        got_id = _canonical_git_repo_identity(got_url)
        exp_id = _canonical_git_repo_identity(clean_spec["git"])
        if got_id != exp_id:
            die(
                f"{ctx}: resolved `memspan` repository {got_id} does not match workspace "
                f"manifest repository {exp_id} ({src!r})"
            )
        got_rev = urlsplit(got_url).fragment.strip()
        exp_rev = clean_spec["rev"].strip()
        ok_rev = (got_rev == exp_rev) if len(exp_rev) == 40 else got_rev.startswith(exp_rev)
        if not ok_rev:
            die(
                f"{ctx}: resolved `memspan` git rev {got_rev!r} does not match workspace "
                f"manifest rev {exp_rev!r}"
            )
    else:
        if src != CRATES_IO_REGISTRY_SOURCE:
            die(
                f"{ctx}: workspace manifest requires published crates.io `memspan` "
                f"{clean_spec['version']!r} (`{CRATES_IO_REGISTRY_SOURCE}`), got source {src!r}"
            )
        req_op, req_ver = parse_version_req(clean_spec["version"], ctx)
        if not semver_req_matches(req_op, req_ver, res_ver):
            die(
                f"{ctx}: resolved `memspan` {res_val!r} does not satisfy workspace manifest "
                f"version requirement {clean_spec['version']!r}"
            )


def validate_binary_declared_inventory(
    binary: str,
    declared: dict[str, str],
    ctx: str,
) -> None:
    if binary not in CANONICAL_BINARY_PACKAGES:
        die(
            f"{ctx}: unregistered benchmark binary `{binary}` "
            f"(allowed: {sorted(CANONICAL_BINARY_PACKAGES.keys())})"
        )
    exp_declared = CANONICAL_BINARY_PACKAGES[binary]["declared"]
    if declared != exp_declared:
        missing = sorted(set(exp_declared.keys()) - set(declared.keys()))
        extra = sorted(set(declared.keys()) - set(exp_declared.keys()))
        mismatched = {
            k: (declared[k], exp_declared[k])
            for k in sorted(set(exp_declared.keys()) & set(declared.keys()))
            if declared[k] != exp_declared[k]
        }
        die(
            f"{ctx}: declared crate_versions for `{binary}` do not match canonical backend "
            f"declarations: missing={missing} extra={extra} mismatched={mismatched}"
        )


def compute_feature_tree_sha256(active_features: dict[str, dict[str, Any]]) -> str:
    canonical = json.dumps(active_features, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _validate_feature_source_id(source_id: str, ctx: str) -> None:
    if source_id == "registry":
        return
    if source_id.startswith("workspace:"):
        rel = source_id[len("workspace:"):]
        if not rel or rel.startswith("/") or "\\" in rel:
            die(f"{ctx}: invalid workspace relative source identity {source_id!r}")
        parts = rel.split("/")
        if any(p in ("", ".", "..") for p in parts):
            die(f"{ctx}: invalid workspace relative source path {source_id!r}")
        return
    if source_id.startswith("registry+"):
        if len(source_id) <= len("registry+"):
            die(f"{ctx}: empty alternate registry source {source_id!r}")
        return
    if source_id.startswith("git:"):
        rest = source_id[len("git:"):]
        if "#" not in rest:
            die(f"{ctx}: git feature-tree source {source_id!r} lacks `#<rev>`")
        repo_url, frag = rest.rsplit("#", 1)
        if not repo_url or not GIT_REV_PREFIX_HEX_RE.match(frag):
            die(f"{ctx}: invalid git feature-tree source {source_id!r}")
        return
    die(f"{ctx}: unsupported feature-tree source identity {source_id!r}")


def _cross_check_tree_entry_against_lock(
    pkg: str,
    entry: dict[str, Any],
    res_val: str,
    ctx: str,
) -> None:
    lock_ver_tuple, lock_src, _chk = validate_resolved_version_label(pkg, res_val, ctx)
    lock_ver_str = res_val.split()[0]
    tree_ver = entry["version"]
    tree_src = entry["source"]
    if tree_ver != lock_ver_str:
        die(
            f"{ctx}: active feature-tree version `{tree_ver}` for `{pkg}` disagrees with "
            f"Cargo.lock version `{lock_ver_str}`"
        )
    if lock_src == "workspace":
        exp_ws = EXPECTED_WORKSPACE_REL_PATHS.get(pkg)
        if exp_ws is not None:
            if tree_src != exp_ws:
                die(
                    f"{ctx}: active feature-tree source `{tree_src}` for workspace package `{pkg}` "
                    f"disagrees with expected checkout-relative source `{exp_ws}`"
                )
        elif not tree_src.startswith("workspace:"):
            die(
                f"{ctx}: active feature-tree source `{tree_src}` for workspace package `{pkg}` "
                f"disagrees with Cargo.lock workspace resolution"
            )
    elif lock_src == CRATES_IO_REGISTRY_SOURCE:
        if tree_src != "registry":
            die(
                f"{ctx}: active feature-tree source `{tree_src}` for crates.io package `{pkg}` "
                f"disagrees with Cargo.lock crates.io resolution"
            )
    elif lock_src.startswith("registry+"):
        if tree_src not in ("registry", lock_src):
            die(
                f"{ctx}: active feature-tree source `{tree_src}` for registry package `{pkg}` "
                f"disagrees with Cargo.lock source `{lock_src}`"
            )
    elif lock_src.startswith("git+"):
        if not tree_src.startswith("git:"):
            die(
                f"{ctx}: active feature-tree source `{tree_src}` for git package `{pkg}` "
                f"disagrees with Cargo.lock git source `{lock_src}`"
            )
        tree_url, tree_frag = tree_src[len("git:"):].rsplit("#", 1)
        lock_url = lock_src[len("git+"):]
        lock_frag = urlsplit(lock_url).fragment.strip()
        if _canonical_git_repo_identity(tree_url) != _canonical_git_repo_identity(lock_url):
            die(
                f"{ctx}: active feature-tree git repo `{tree_url}` for `{pkg}` disagrees with "
                f"Cargo.lock git repo `{lock_url}`"
            )
        if not lock_frag.startswith(tree_frag):
            die(
                f"{ctx}: active feature-tree git rev `{tree_frag}` for `{pkg}` disagrees with "
                f"Cargo.lock commit `{lock_frag}`"
            )
    else:
        die(f"{ctx}: unsupported Cargo.lock source `{lock_src}` for `{pkg}`")
    _ = lock_ver_tuple


def validate_binary_feature_provenance(
    binary: str,
    active_features: dict[str, dict[str, Any]],
    feature_sha: str,
    resolved: dict[str, str],
    ctx: str,
) -> None:
    if binary not in CANONICAL_BINARY_PACKAGES:
        die(f"{ctx}: unregistered benchmark binary `{binary}`")
    if not active_features:
        die(f"{ctx}: empty active_features map for `{binary}`")
    exp_sha = compute_feature_tree_sha256(active_features)
    if feature_sha != exp_sha:
        die(
            f"{ctx}: feature_tree_sha256 {feature_sha!r} for `{binary}` does not match "
            f"canonical active_features digest {exp_sha!r}"
        )
    rules = CANONICAL_BINARY_PACKAGES[binary]["feature_rules"]
    for forbidden in sorted(rules["forbidden_active"]):
        if forbidden in active_features:
            die(
                f"{ctx}: forbidden dependency `{forbidden}` is active in `{binary}` feature tree"
            )
    for req_pkg in sorted(rules["required_active"]):
        if req_pkg not in active_features:
            die(
                f"{ctx}: required package `{req_pkg}` is missing from `{binary}` active feature tree"
            )
    req_sources = CANONICAL_BINARY_PACKAGES[binary]["resolved_sources"]
    for pkg, exp_kind in sorted(req_sources.items()):
        if exp_kind == "workspace" and pkg in active_features:
            exp_ws = EXPECTED_WORKSPACE_REL_PATHS.get(pkg)
            got_src = active_features[pkg]["source"]
            if exp_ws is not None and got_src != exp_ws:
                die(
                    f"{ctx}: workspace dependency `{pkg}` in `{binary}` must resolve to "
                    f"`{exp_ws}`, got `{got_src}`"
                )
    for pkg, req_feats in sorted(rules["required_features"].items()):
        got = set(active_features.get(pkg, {}).get("features", []))
        missing_f = sorted(req_feats - got)
        if missing_f:
            die(
                f"{ctx}: package `{pkg}` in `{binary}` missing required active feature(s) "
                f"{missing_f} (got {sorted(got)})"
            )
    for pkg, forbid in sorted(rules["forbidden_features"].items()):
        got = active_features.get(pkg, {}).get("features", [])
        if forbid == "*":
            if got:
                die(
                    f"{ctx}: package `{pkg}` in `{binary}` must have zero active features, "
                    f"got {got}"
                )
        else:
            bad = sorted(set(got) & set(forbid))
            if bad:
                die(
                    f"{ctx}: package `{pkg}` in `{binary}` enabled forbidden feature(s) {bad}"
                )
    if resolved:
        for pkg, entry in sorted(active_features.items()):
            if pkg not in resolved:
                die(
                    f"{ctx}: active feature-tree package `{pkg}` in `{binary}` is absent from "
                    "resolved Cargo.lock provenance"
                )
            _cross_check_tree_entry_against_lock(pkg, entry, resolved[pkg], f"{ctx} ({binary})")


def parse_feature_tree_spec(spec: str) -> tuple[str, str]:
    if "=" not in spec:
        die(f"--feature-tree requires `<binary>=<path>`, got `{spec}`")
    binary, path = spec.split("=", 1)
    binary = binary.strip()
    if not binary or not path.strip():
        die(f"invalid --feature-tree `{spec}` (expected `<binary>=<path>`)")
    return binary, path


def parse_manifest_spec(spec: str) -> tuple[str, str]:
    if "=" not in spec:
        die(f"--manifest requires `<binary>=<path>`, got `{spec}`")
    binary, path = spec.split("=", 1)
    binary = binary.strip()
    if not binary or not path.strip():
        die(f"invalid --manifest `{spec}` (expected `<binary>=<path>`)")
    return binary, path


def parse_build_record_spec(spec: str) -> tuple[str, str]:
    if "=" not in spec:
        die(f"--build-record requires `<binary>=<path>`, got `{spec}`")
    binary, path = spec.split("=", 1)
    binary = binary.strip()
    if not binary or not path.strip():
        die(f"invalid --build-record `{spec}` (expected `<binary>=<path>`)")
    return binary, path


def sha256_file(path: str, ctx: str) -> str:
    if not os.path.isfile(path):
        die(f"{ctx} does not exist: `{path}`")
    try:
        with open(path, "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    except OSError as exc:
        die(f"cannot read {ctx} `{path}`: {exc}")


def validate_binary_build(
    raw: Any,
    binary: str,
    host: dict[str, str],
    ctx: str,
    *,
    is_slot_record: bool = False,
) -> dict[str, Any]:
    expected_keys = {
        "profile",
        "opt_level",
        "debug_assertions",
        "target",
        "target_features",
        "lockfile_sha256",
        "manifest_sha256",
        "source_sha256",
        "git_dirty",
        "crate_features",
        "memspan_tier",
        "httparse_backend",
    }
    if is_slot_record:
        expected_keys.update(
            {
                "time_exe_sha256",
                "alloc_exe_sha256",
                "manifest_verified",
                "build_log_verified",
                "build_record_schema_version",
            }
        )
    else:
        expected_keys.add("exe_sha256")
    if not isinstance(raw, dict):
        die(f"{ctx} missing `build` object")
    if set(raw.keys()) != expected_keys:
        die(
            f"{ctx}.build must have exact keys {sorted(expected_keys)}, "
            f"got {sorted(raw.keys())}"
        )
    profile = require_str(raw["profile"], f"{ctx}.build.profile", nonempty=True)
    opt_level = require_str(raw["opt_level"], f"{ctx}.build.opt_level", nonempty=True)
    debug_assertions = require_bool(raw["debug_assertions"], f"{ctx}.build.debug_assertions")
    target = require_str(raw["target"], f"{ctx}.build.target", nonempty=True)
    target_features = require_str(raw["target_features"], f"{ctx}.build.target_features")
    lock_sha = require_str(raw["lockfile_sha256"], f"{ctx}.build.lockfile_sha256", nonempty=True)
    man_sha = require_str(raw["manifest_sha256"], f"{ctx}.build.manifest_sha256", nonempty=True)
    src_sha = require_str(raw["source_sha256"], f"{ctx}.build.source_sha256", nonempty=True)
    git_dirty = require_bool(raw["git_dirty"], f"{ctx}.build.git_dirty")
    crate_features = require_str(raw["crate_features"], f"{ctx}.build.crate_features")
    memspan_tier = require_str(raw["memspan_tier"], f"{ctx}.build.memspan_tier", nonempty=True)
    httparse_backend = require_str(
        raw["httparse_backend"], f"{ctx}.build.httparse_backend", nonempty=True
    )

    if profile != "release" or opt_level != "3" or debug_assertions is not False:
        die(
            f"{ctx}.build requires release profile with opt_level=3 and debug_assertions=false, "
            f"got profile={profile!r}, opt_level={opt_level!r}, debug_assertions={debug_assertions!r}"
        )
    if not SHA256_HEX_RE.match(lock_sha):
        die(f"{ctx}.build.lockfile_sha256 must be a 64-char lowercase hex sha256, got {lock_sha!r}")
    if not SHA256_HEX_RE.match(man_sha):
        die(f"{ctx}.build.manifest_sha256 must be a 64-char lowercase hex sha256, got {man_sha!r}")
    if not SHA256_HEX_RE.match(src_sha):
        die(f"{ctx}.build.source_sha256 must be a 64-char lowercase hex sha256, got {src_sha!r}")
    if crate_features != "":
        die(
            f"{ctx}.build.crate_features must be empty for canonical binary `{binary}`, "
            f"got {crate_features!r}"
        )

    if target_features:
        tf_parts = target_features.split(",")
        if any(not t or t != t.strip().lower() for t in tf_parts) or tf_parts != sorted(set(tf_parts)):
            die(
                f"{ctx}.build.target_features must be sorted unique lowercase tokens, "
                f"got {target_features!r}"
            )

    if not target.startswith(f"{host['arch']}-"):
        die(f"{ctx}.build.target `{target}` disagrees with host arch `{host['arch']}`")
    if host["os"] == "linux" and "linux" not in target:
        die(f"{ctx}.build.target `{target}` disagrees with host os `linux`")
    if host["os"] == "macos" and "apple-darwin" not in target:
        die(f"{ctx}.build.target `{target}` disagrees with host os `macos`")

    if binary == "bench-h1":
        if memspan_tier not in VALID_MEMSPAN_TIERS:
            die(f"{ctx}.build.memspan_tier `{memspan_tier}` is not a recognized memspan tier")
        if memspan_tier != host["best_isa"]:
            die(
                f"{ctx}.build.memspan_tier `{memspan_tier}` disagrees with detected host ISA "
                f"`{host['best_isa']}`"
            )
        if httparse_backend != "std":
            die(
                f"{ctx}.build.httparse_backend must be `std` for `bench-h1`, "
                f"got {httparse_backend!r}"
            )
    else:
        if memspan_tier != "none":
            die(
                f"{ctx}.build.memspan_tier must be `none` for non-memspan binary `{binary}`, "
                f"got {memspan_tier!r}"
            )
        exp_hp = "no_std" if binary == "bench-httparse-scalar" else "none"
        if httparse_backend != exp_hp:
            die(
                f"{ctx}.build.httparse_backend must be `{exp_hp}` for `{binary}`, "
                f"got {httparse_backend!r}"
            )

    out: dict[str, Any] = {
        "profile": profile,
        "opt_level": opt_level,
        "debug_assertions": debug_assertions,
        "target": target,
        "target_features": target_features,
        "lockfile_sha256": lock_sha,
        "manifest_sha256": man_sha,
        "source_sha256": src_sha,
        "git_dirty": git_dirty,
        "crate_features": crate_features,
        "memspan_tier": memspan_tier,
        "httparse_backend": httparse_backend,
    }
    if is_slot_record:
        t_exe = require_str(raw["time_exe_sha256"], f"{ctx}.build.time_exe_sha256", nonempty=True)
        a_exe = require_str(raw["alloc_exe_sha256"], f"{ctx}.build.alloc_exe_sha256", nonempty=True)
        if not SHA256_HEX_RE.match(t_exe):
            die(f"{ctx}.build.time_exe_sha256 must be a 64-char lowercase hex sha256, got {t_exe!r}")
        if not SHA256_HEX_RE.match(a_exe):
            die(f"{ctx}.build.alloc_exe_sha256 must be a 64-char lowercase hex sha256, got {a_exe!r}")
        out["time_exe_sha256"] = t_exe
        out["alloc_exe_sha256"] = a_exe
        out["manifest_verified"] = require_bool(
            raw["manifest_verified"], f"{ctx}.build.manifest_verified"
        )
        bl_ver = require_bool(
            raw["build_log_verified"], f"{ctx}.build.build_log_verified"
        )
        br_sv = require_int(
            raw["build_record_schema_version"],
            f"{ctx}.build.build_record_schema_version",
            min_val=0,
        )
        if bl_ver:
            if br_sv != BUILD_RECORD_SCHEMA_VERSION:
                die(
                    f"{ctx}.build.build_record_schema_version={br_sv} is incompatible with "
                    f"required policy version {BUILD_RECORD_SCHEMA_VERSION} when build_log_verified=true"
                )
        elif br_sv != 0:
            die(
                f"{ctx}.build.build_record_schema_version must be 0 when build_log_verified=false, "
                f"got {br_sv}"
            )
        out["build_log_verified"] = bl_ver
        out["build_record_schema_version"] = br_sv
    else:
        exe_sha = require_str(raw["exe_sha256"], f"{ctx}.build.exe_sha256", nonempty=True)
        if not SHA256_HEX_RE.match(exe_sha):
            die(f"{ctx}.build.exe_sha256 must be a 64-char lowercase hex sha256, got {exe_sha!r}")
        out["exe_sha256"] = exe_sha
    return out


def _dep_features_set(dep_entry: Any, ctx: str) -> tuple[bool | None, set[str]]:
    if isinstance(dep_entry, str):
        return None, set()
    if not isinstance(dep_entry, dict):
        die(f"{ctx}: invalid Cargo dependency entry {dep_entry!r}")
    df = dep_entry.get("default-features")
    if df is not None and type(df) is not bool:
        die(f"{ctx}: `default-features` must be boolean, got {df!r}")
    raw_f = dep_entry.get("features", [])
    if not isinstance(raw_f, list) or not all(type(x) is str for x in raw_f):
        die(f"{ctx}: `features` must be a list of strings, got {raw_f!r}")
    return df, set(raw_f)


def validate_binary_manifest_file(
    path: str,
    expected_binary: str,
    memspan_spec: dict[str, str] | None,
) -> str:
    """Validate a benchmark crate Cargo.toml release profile and backend isolation, returning its SHA-256."""
    if expected_binary not in CANONICAL_BINARY_PACKAGES:
        die(f"unregistered binary `{expected_binary}` for --manifest `{path}`")
    if not os.path.isfile(path):
        die(f"binary manifest does not exist: `{path}`")
    if tomllib is None:
        die(f"binary manifest `{path}` verification requires Python 3.11+ with stdlib `tomllib`")
    try:
        with open(path, "rb") as handle:
            raw_bytes = handle.read()
    except OSError as exc:
        die(f"cannot read binary manifest `{path}`: {exc}")
    digest = hashlib.sha256(raw_bytes).hexdigest()
    ctx = f"--manifest `{path}` ({expected_binary})"
    try:
        doc = tomllib.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        die(f"invalid TOML in {ctx}: {exc}")

    if "patch" in doc or "replace" in doc:
        die(f"{ctx}: canonical benchmark manifest forbids [patch] and [replace] tables")
    if "target" in doc:
        die(f"{ctx}: canonical benchmark manifest forbids [target] dependency tables")
    allowed_top_keys = {"workspace", "package", "dependencies", "build-dependencies", "profile"}
    extra_top_keys = sorted(set(doc.keys()) - allowed_top_keys)
    if extra_top_keys:
        die(
            f"{ctx}: canonical benchmark manifest forbids top-level table(s) {extra_top_keys} "
            "(no custom [lib]/[[bin]]/[[bench]]/[features]/[lints] overrides)"
        )
    ws = doc.get("workspace")
    if not isinstance(ws, dict) or ws != {}:
        die(
            f"{ctx}: canonical benchmark manifest must declare an empty `[workspace]` table "
            f"(no workspace.dependencies/members/patch inheritance), got {ws!r}"
        )

    pkg = doc.get("package", {})
    if not isinstance(pkg, dict) or pkg.get("name") != expected_binary or pkg.get("version") != "0.0.0":
        die(f"{ctx}: [package] must declare name={expected_binary!r}, version='0.0.0'")
    allowed_pkg_keys = {"name", "version", "edition", "publish", "description"}
    extra_pkg_keys = sorted(set(pkg.keys()) - allowed_pkg_keys)
    if extra_pkg_keys:
        die(
            f"{ctx}: [package] forbids extra key(s) {extra_pkg_keys} "
            "(no redirected build script or target auto-discovery overrides)"
        )

    profiles = doc.get("profile", {})
    if not isinstance(profiles, dict) or set(profiles.keys()) != {"release"}:
        die(
            f"{ctx}: [profile] must declare only [profile.release] with no custom profiles, "
            f"got {sorted(profiles.keys()) if isinstance(profiles, dict) else profiles!r}"
        )
    rel = profiles["release"]
    if not isinstance(rel, dict):
        die(f"{ctx}: missing [profile.release] table")
    if set(rel.keys()) != {"opt-level", "lto", "codegen-units"}:
        die(
            f"{ctx}: [profile.release] must set only opt-level, lto, codegen-units "
            f"(no package/build-override sub-tables or extra keys), got {sorted(rel.keys())}"
        )
    if rel.get("opt-level") != 3 or rel.get("lto") != "fat" or rel.get("codegen-units") != 1:
        die(
            f"{ctx}: [profile.release] must set opt-level=3, lto='fat', codegen-units=1; "
            f"got {rel!r}"
        )

    deps = doc.get("dependencies", {})
    if not isinstance(deps, dict):
        die(f"{ctx}: missing [dependencies] table")

    bc = deps.get("bench-common")
    if not isinstance(bc, dict) or set(bc.keys()) != {"path"} or bc.get("path") != "../bench-common":
        die(f"{ctx}: `bench-common` must be declared strictly as `{{ path = \"../bench-common\" }}`")

    allowed_local_paths: dict[str, str] = {"bench-common": "../bench-common"}
    if expected_binary in ("bench-h1", "bench-h1-swar"):
        allowed_local_paths["h1-proto"] = "../../h1-proto"
    elif expected_binary == "bench-semantics":
        allowed_local_paths["http-semantics"] = "../../http-semantics"
    elif expected_binary == "bench-qpack":
        allowed_local_paths["h3-proto"] = "../../h3-proto"

    disallowed_path_combo_keys = frozenset(
        {"package", "git", "rev", "branch", "tag", "version", "registry", "registry-index"}
    )
    for dname, dval in deps.items():
        if isinstance(dval, dict) and "workspace" in dval:
            die(f"{ctx}: dependency `{dname}` forbids `workspace = true` inheritance")
        if isinstance(dval, dict) and "path" in dval:
            exp_rel = allowed_local_paths.get(dname)
            if exp_rel is None or dval.get("path") != exp_rel:
                die(
                    f"{ctx}: dependency `{dname}` uses unhashed or non-canonical local path "
                    f"{dval.get('path')!r} (allowed local deps: {allowed_local_paths})"
                )
            bad_k = sorted(set(dval.keys()) & disallowed_path_combo_keys)
            if bad_k:
                die(f"{ctx}: local path dependency `{dname}` forbids key(s) {bad_k}")

    for dep_tbl_name in ("build-dependencies", "dev-dependencies"):
        sub_deps = doc.get(dep_tbl_name, {})
        if isinstance(sub_deps, dict):
            for dname, dval in sub_deps.items():
                if isinstance(dval, dict) and "workspace" in dval:
                    die(
                        f"{ctx}: [{dep_tbl_name}] dependency `{dname}` forbids `workspace = true` inheritance"
                    )
                if isinstance(dval, dict) and "path" in dval:
                    die(
                        f"{ctx}: [{dep_tbl_name}] dependency `{dname}` forbids unhashed local "
                        f"path {dval.get('path')!r}"
                    )

    if expected_binary == "bench-h1":
        h1 = deps.get("h1-proto")
        if not isinstance(h1, dict) or h1.get("path") != "../../h1-proto":
            die(f"{ctx}: `h1-proto` must reference path `../../h1-proto`")
        df, fs = _dep_features_set(h1, f"{ctx} h1-proto")
        if df is not False or fs != {"std", "memspan"}:
            die(f"{ctx}: `h1-proto` must set default-features=false, features=['std','memspan']")
        ms = deps.get("memspan")
        if not isinstance(ms, dict):
            die(f"{ctx}: `bench-h1` must declare direct `memspan` dependency with default-features=false")
        ms_df, ms_fs = _dep_features_set(ms, f"{ctx} memspan")
        if ms_df is not False or ms_fs:
            die(f"{ctx}: `bench-h1` direct `memspan` dependency must keep default-features=false and no features")
        ms_spec_vals = {
            k: require_str(ms[k], f"{ctx} memspan.{k}", nonempty=True)
            for k in ("git", "rev", "version")
            if k in ms
        }
        ms_norm = _validate_memspan_spec_dict(set(ms.keys()), ms_spec_vals, f"{ctx} memspan")
        if memspan_spec is not None and ms_norm != memspan_spec:
            die(
                f"{ctx}: `bench-h1` memspan spec {ms_norm} disagrees with workspace manifest "
                f"{memspan_spec}"
            )
        pico = deps.get("picohttpparser-sys")
        pico_df, pico_fs = _dep_features_set(pico, f"{ctx} picohttpparser-sys")
        if pico_df is not False or pico_fs:
            die(f"{ctx}: `picohttpparser-sys` must disable default-features and enable no features")
        hp = deps.get("httparse")
        hp_df, hp_fs = _dep_features_set(hp, f"{ctx} httparse")
        if hp_df is False and "std" not in hp_fs:
            die(f"{ctx}: `httparse` in bench-h1 must enable `std`")
    elif expected_binary == "bench-h1-swar":
        if "memspan" in deps:
            die(f"{ctx}: `bench-h1-swar` must not depend on `memspan`")
        h1 = deps.get("h1-proto")
        if not isinstance(h1, dict) or h1.get("path") != "../../h1-proto":
            die(f"{ctx}: `h1-proto` must reference path `../../h1-proto`")
        df, fs = _dep_features_set(h1, f"{ctx} h1-proto")
        if df is not False or fs != {"std"}:
            die(f"{ctx}: `h1-proto` in bench-h1-swar must set default-features=false, features=['std']")
    elif expected_binary == "bench-httparse-scalar":
        hp = deps.get("httparse")
        hp_df, hp_fs = _dep_features_set(hp, f"{ctx} httparse")
        if hp_df is not False or hp_fs:
            die(f"{ctx}: `httparse` in bench-httparse-scalar must set default-features=false with no features")
    elif expected_binary == "bench-semantics":
        hs = deps.get("http-semantics")
        if not isinstance(hs, dict) or hs.get("path") != "../../http-semantics":
            die(f"{ctx}: `http-semantics` must reference path `../../http-semantics`")
        df, fs = _dep_features_set(hs, f"{ctx} http-semantics")
        if df is not False or fs != {"std"}:
            die(f"{ctx}: `http-semantics` must set default-features=false, features=['std']")
    elif expected_binary == "bench-qpack":
        h3p = deps.get("h3-proto")
        if not isinstance(h3p, dict) or h3p.get("path") != "../../h3-proto":
            die(f"{ctx}: `h3-proto` must reference path `../../h3-proto`")
        df, fs = _dep_features_set(h3p, f"{ctx} h3-proto")
        if df is not False or fs != {"std"}:
            die(f"{ctx}: `h3-proto` must set default-features=false, features=['std']")

    return digest


def _parse_cargo_pkg_id(pkg_id: str, ctx: str) -> tuple[str, str, str, str]:
    """Parse Cargo JSON package_id into (name, version, source_kind, source_detail)."""
    s = pkg_id.strip()
    if "#" not in s:
        die(f"{ctx}: unsupported Cargo package_id `{pkg_id}`")
    base, frag = s.rsplit("#", 1)
    if base.startswith("path+"):
        parsed = urlsplit(base[len("path+"):])
        raw_path = unquote(parsed.path)
        if len(raw_path) >= 3 and raw_path[0] == "/" and raw_path[1].isalpha() and raw_path[2] == ":":
            raw_path = raw_path[1:]
        if "@" in frag:
            name, ver = frag.split("@", 1)
        else:
            ver = frag
            name = raw_path.rstrip("/").rsplit("/", 1)[-1]
        if not name or not FULL_SEMVER_RE.match(ver):
            die(f"{ctx}: malformed path package_id `{pkg_id}`")
        return name, ver, "path", raw_path
    if base.startswith("registry+"):
        if "@" not in frag:
            die(f"{ctx}: malformed registry package_id `{pkg_id}`")
        name, ver = frag.split("@", 1)
        if not name or not FULL_SEMVER_RE.match(ver):
            die(f"{ctx}: malformed registry package_id `{pkg_id}`")
        return name, ver, "registry", base
    if base.startswith("git+"):
        if "@" in frag:
            name, ver = frag.split("@", 1)
        else:
            ver = frag
            gpath = urlsplit(base[len("git+"):]).path.rstrip("/")
            if gpath.endswith(".git"):
                gpath = gpath[:-4]
            name = gpath.rsplit("/", 1)[-1]
        if not name or not FULL_SEMVER_RE.match(ver):
            die(f"{ctx}: malformed git package_id `{pkg_id}`")
        return name, ver, "git", base
    die(f"{ctx}: unsupported Cargo package_id scheme `{pkg_id}`")


def _parse_rustc_bool(val: str | None) -> bool | None:
    if val is None:
        return True
    low = val.lower()
    if low in ("y", "yes", "on", "true"):
        return True
    if low in ("n", "no", "off", "false"):
        return False
    return None


def _parse_rustc_invocations(stderr_path: str, ctx: str) -> dict[str, list[dict[str, Any]]]:
    """Parse `Running ... rustc ...` lines from `cargo build -v` stderr in argument order."""
    if not os.path.isfile(stderr_path):
        die(f"{ctx}: build stderr file does not exist: `{stderr_path}`")
    try:
        with open(stderr_path, encoding="utf-8") as handle:
            raw_lines = handle.readlines()
    except OSError as exc:
        die(f"{ctx}: cannot read build stderr `{stderr_path}`: {exc}")

    by_crate: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for lineno, raw in enumerate(raw_lines, 1):
        clean = ANSI_ESCAPE_RE.sub("", raw).strip()
        if not clean.startswith("Running "):
            continue
        first_bt = clean.find("`")
        last_bt = clean.rfind("`")
        if first_bt < 0 or last_bt <= first_bt:
            continue
        cmd_str = clean[first_bt + 1 : last_bt]
        try:
            argv = shlex.split(cmd_str)
        except ValueError as exc:
            die(f"{ctx}: malformed `Running` command at `{stderr_path}`:{lineno}: {exc}")

        crate_name = ""
        crate_types: list[str] = []
        cfgs: list[str] = []
        opt_level = ""
        lto = ""
        codegen_units = ""
        embed_bitcode = ""
        debug_assertions = False
        overflow_checks = False
        disabled_target_features: list[str] = []
        forbidden_flags: list[str] = []

        def apply_codegen_opt(opt: str) -> None:
            nonlocal opt_level, lto, codegen_units, embed_bitcode, debug_assertions, overflow_checks
            if "=" in opt:
                raw_k, raw_v = opt.split("=", 1)
                val_opt: str | None = raw_v
            else:
                raw_k, val_opt = opt, None
            key = raw_k.strip().replace("_", "-").lower()
            if key == "opt-level":
                opt_level = val_opt if val_opt is not None else ""
            elif key == "lto":
                if val_opt is None:
                    lto = "fat"
                else:
                    vlow = val_opt.lower()
                    lto = "fat" if vlow in ("y", "yes", "on", "true", "fat") else vlow
            elif key == "codegen-units":
                codegen_units = val_opt if val_opt is not None else ""
            elif key == "embed-bitcode":
                bval = _parse_rustc_bool(val_opt)
                if bval is True:
                    embed_bitcode = "yes"
                elif bval is False:
                    embed_bitcode = "no"
                else:
                    forbidden_flags.append(f"-C {opt}")
            elif key == "debug-assertions":
                bval = _parse_rustc_bool(val_opt)
                if bval is None:
                    forbidden_flags.append(f"-C {opt}")
                else:
                    debug_assertions = bval
            elif key == "overflow-checks":
                bval = _parse_rustc_bool(val_opt)
                if bval is None:
                    forbidden_flags.append(f"-C {opt}")
                else:
                    overflow_checks = bval
            elif key == "panic":
                if val_opt is None or val_opt.lower() != "unwind":
                    forbidden_flags.append(f"-C {opt}")
            elif key == "force-frame-pointers":
                if _parse_rustc_bool(val_opt) is not False:
                    forbidden_flags.append(f"-C {opt}")
            elif key == "target-feature":
                if val_opt:
                    for item in val_opt.split(","):
                        t = item.strip().lower()
                        if t.startswith("-"):
                            disabled_target_features.append(t[1:])
            elif key in RUSTC_FORBIDDEN_CODEGEN_OPTS:
                forbidden_flags.append(f"-C {opt}")

        # Pre-pass: rustc expands `@file` response files at ANY argv position
        # before option parsing (including as an operand to `-C @file`).
        for tok in argv:
            if tok.startswith("@"):
                forbidden_flags.append(tok)

        i = 0
        while i < len(argv):
            tok = argv[i]
            if tok == "--":
                break
            if tok.startswith("--"):
                if "=" in tok:
                    opt_name, eq_val = tok.split("=", 1)
                else:
                    opt_name, eq_val = tok, None
                if opt_name == "--crate-name":
                    if eq_val is not None:
                        crate_name = eq_val
                        i += 1
                    elif i + 1 < len(argv):
                        crate_name = argv[i + 1]
                        i += 2
                    else:
                        forbidden_flags.append(tok)
                        i += 1
                    continue
                if opt_name == "--crate-type":
                    if eq_val is not None:
                        crate_types.extend(eq_val.split(","))
                        i += 1
                    elif i + 1 < len(argv):
                        crate_types.extend(argv[i + 1].split(","))
                        i += 2
                    else:
                        forbidden_flags.append(tok)
                        i += 1
                    continue
                if opt_name == "--codegen":
                    if eq_val is not None:
                        apply_codegen_opt(eq_val)
                        i += 1
                    elif i + 1 < len(argv):
                        apply_codegen_opt(argv[i + 1])
                        i += 2
                    else:
                        forbidden_flags.append(tok)
                        i += 1
                    continue
                if opt_name == "--cfg":
                    if eq_val is not None:
                        cfgs.append(eq_val)
                        i += 1
                    elif i + 1 < len(argv):
                        cfgs.append(argv[i + 1])
                        i += 2
                    else:
                        forbidden_flags.append(tok)
                        i += 1
                    continue
                if opt_name in RUSTC_ALLOWED_VALUE_LONG_OPTS:
                    if eq_val is not None:
                        i += 1
                    elif i + 1 < len(argv):
                        i += 2
                    else:
                        forbidden_flags.append(tok)
                        i += 1
                    continue
                # Reject EVERY non-allowlisted long option (including --C, --C=, --O, --g, --Z, --test).
                forbidden_flags.append(tok)
                i += 1
                continue
            if tok.startswith("-") and len(tok) > 1:
                short_ch = tok[1]
                if short_ch == "C":
                    if len(tok) > 2:
                        apply_codegen_opt(tok[2:])
                        i += 1
                    elif i + 1 < len(argv):
                        apply_codegen_opt(argv[i + 1])
                        i += 2
                    else:
                        forbidden_flags.append(tok)
                        i += 1
                    continue
                if short_ch in ("L", "l", "A", "W", "D", "F", "o"):
                    i += 2 if len(tok) == 2 else 1
                    continue
                if tok == "-O":
                    opt_level = "2"
                    forbidden_flags.append(tok)
                    i += 1
                    continue
                # Reject -Z, -g, and any grouped short options (e.g. -gCpanic=abort, -gO, -vO).
                forbidden_flags.append(tok)
                if short_ch == "Z" and len(tok) == 2 and i + 1 < len(argv):
                    i += 2
                else:
                    i += 1
                continue
            i += 1

        if not crate_name or crate_name == "build_script_build":
            continue
        if "proc-macro" in crate_types:
            continue

        by_crate[crate_name].append(
            {
                "crate_types": crate_types,
                "opt_level": opt_level,
                "lto": lto,
                "codegen_units": codegen_units,
                "embed_bitcode": embed_bitcode,
                "debug_assertions": debug_assertions,
                "overflow_checks": overflow_checks,
                "cfgs": cfgs,
                "disabled_target_features": disabled_target_features,
                "forbidden_flags": forbidden_flags,
            }
        )
    return by_crate


def _check_rustc_forbidden_flags(
    inv: dict[str, Any], expected_binary: str, crate_name: str, ctx: str
) -> None:
    if inv["forbidden_flags"]:
        die(
            f"{ctx}: rustc invocation for `{crate_name}` passed forbidden flag(s): "
            f"{inv['forbidden_flags']}"
        )
    if inv["overflow_checks"] is not False:
        die(f"{ctx}: rustc invocation for `{crate_name}` enabled overflow-checks in release build")
    if inv["debug_assertions"] is not False:
        die(f"{ctx}: rustc invocation for `{crate_name}` enabled debug-assertions in release build")
    for cfg_expr in inv["cfgs"]:
        cname = cfg_expr.split("=", 1)[0].strip()
        if cname == "miri":
            die(f"{ctx}: rustc invocation for `{crate_name}` enabled forbidden `--cfg miri`")
        if expected_binary == "bench-h1" and (
            cname.startswith("memspan_")
            or cname.startswith("httparse_disable_")
        ):
            die(
                f"{ctx}: rustc invocation for `{crate_name}` enabled forbidden override "
                f"`--cfg {cfg_expr}`"
            )
    if expected_binary == "bench-h1":
        for feat in inv["disabled_target_features"]:
            if feat in ("sse2", "neon") or feat.startswith(("avx2", "avx512")):
                die(
                    f"{ctx}: rustc invocation for `{crate_name}` disabled SIMD feature `-{feat}`"
                )


def _path_is_within_dir(parent_dir: str, child_path: str, ctx: str) -> bool:
    p_real = os.path.realpath(parent_dir) if os.path.exists(parent_dir) else parent_dir
    c_real = os.path.realpath(child_path) if os.path.exists(child_path) else child_path
    p_prefix, p_parts = _normalize_abs_fs_path(p_real, f"{ctx} target_dir")
    c_prefix, c_parts = _normalize_abs_fs_path(c_real, f"{ctx} exe_path")
    return (
        p_prefix == c_prefix
        and len(c_parts) > len(p_parts)
        and c_parts[: len(p_parts)] == p_parts
    )


def capture_build(
    binary: str,
    manifest_path: str,
    out_log: str,
    out_stderr: str,
    out_tree: str,
    out_record: str,
    *,
    target_dir: str | None = None,
    workspace_manifest: str | None = None,
) -> dict[str, Any]:
    """Build into a fresh private target dir, freeze exe/log hashes, and verify completeness immediately."""
    if binary not in CANONICAL_BINARY_PACKAGES:
        die(f"--capture-build: unregistered binary `{binary}`")
    if not os.path.isfile(manifest_path):
        die(f"--capture-build: manifest does not exist: `{manifest_path}`")
    for p in (out_log, out_stderr, out_tree, out_record):
        parent = os.path.dirname(p)
        if parent:
            os.makedirs(parent, exist_ok=True)

    record_parent = os.path.dirname(os.path.abspath(out_record)) or os.getcwd()
    if target_dir is not None:
        if not target_dir.strip():
            die("--capture-build: --target-dir must not be empty")
        abs_target_dir = os.path.realpath(os.path.abspath(target_dir))
        if os.path.exists(abs_target_dir):
            die(
                f"--capture-build: --target-dir `{abs_target_dir}` already exists; "
                "verified captures require a fresh empty private target directory"
            )
        parent_td = os.path.dirname(abs_target_dir)
        if parent_td:
            os.makedirs(parent_td, exist_ok=True)
        try:
            os.makedirs(abs_target_dir, mode=0o700, exist_ok=False)
        except FileExistsError:
            die(
                f"--capture-build: --target-dir `{abs_target_dir}` was created concurrently; "
                "verified captures require a fresh empty private target directory"
            )
    else:
        abs_target_dir = os.path.realpath(
            tempfile.mkdtemp(prefix=f"capture-{binary}-", dir=record_parent)
        )
        os.chmod(abs_target_dir, 0o700)

    build_env = dict(os.environ)
    build_env["CARGO_TARGET_DIR"] = abs_target_dir
    build_cmd = [
        "cargo",
        "build",
        "--release",
        "-v",
        "--color",
        "never",
        "--manifest-path",
        manifest_path,
        "--bins",
        "--message-format=json-render-diagnostics",
    ]
    proc = subprocess.run(
        build_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=build_env, check=False
    )
    if proc.stderr:
        sys.stderr.buffer.write(proc.stderr)
        sys.stderr.buffer.flush()
    if proc.returncode != 0:
        die(f"--capture-build: `cargo build` failed for `{binary}` (exit {proc.returncode})")

    with open(out_log, "wb") as fh:
        fh.write(proc.stdout)
    with open(out_stderr, "wb") as fh:
        fh.write(proc.stderr)

    # Immediately locate and hash the executables inside our private target directory
    # before running any follow-up command (`cargo tree`).
    base_name = binary.replace("-", "_")
    exp_time_bin = f"{base_name}_time"
    exp_alloc_bin = f"{base_name}_alloc"
    bins_found: dict[str, str] = {}
    for line in proc.stdout.decode("utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        if msg.get("reason") != "compiler-artifact":
            continue
        pname, _pver, _sk, _sd = _parse_cargo_pkg_id(msg["package_id"], f"--capture-build ({binary})")
        target = msg.get("target", {})
        if pname == binary and "bin" in target.get("kind", []):
            if msg.get("fresh") is not False:
                die(
                    f"--capture-build: binary `{target.get('name')}` was reused from cache "
                    "(fresh!=false); verified captures require a fresh build"
                )
            exe = msg.get("executable")
            if isinstance(exe, str) and exe:
                abs_exe = os.path.realpath(os.path.abspath(exe))
                if not _path_is_within_dir(abs_target_dir, abs_exe, f"--capture-build ({binary})"):
                    die(
                        f"--capture-build: compiled executable `{abs_exe}` lies outside private "
                        f"target_dir `{abs_target_dir}`"
                    )
                bins_found[target["name"]] = abs_exe

    if exp_time_bin not in bins_found or exp_alloc_bin not in bins_found:
        die(
            f"--capture-build: missing compiled `{exp_time_bin}` / `{exp_alloc_bin}` in "
            f"`{out_log}` (found {sorted(bins_found.keys())})"
        )

    time_exe_path = bins_found[exp_time_bin]
    alloc_exe_path = bins_found[exp_alloc_bin]
    time_exe_sha = sha256_file(time_exe_path, f"captured `{exp_time_bin}`")
    alloc_exe_sha = sha256_file(alloc_exe_path, f"captured `{exp_alloc_bin}`")

    tree_cmd = [
        "cargo",
        "tree",
        "--locked",
        "--color",
        "never",
        "-e",
        "normal,no-proc-macro",
        "--prefix",
        "none",
        "--format",
        "{p} | {f}",
        "--manifest-path",
        manifest_path,
    ]
    tproc = subprocess.run(tree_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if tproc.returncode != 0:
        if tproc.stderr:
            sys.stderr.buffer.write(tproc.stderr)
        die(f"--capture-build: `cargo tree` failed for `{binary}` (exit {tproc.returncode})")
    with open(out_tree, "wb") as fh:
        fh.write(tproc.stdout)

    lock_path = os.path.join(os.path.dirname(os.path.abspath(manifest_path)), "Cargo.lock")
    record = {
        "schema_version": BUILD_RECORD_SCHEMA_VERSION,
        "binary": binary,
        "target_dir": abs_target_dir,
        "time_exe_path": time_exe_path,
        "alloc_exe_path": alloc_exe_path,
        "build_log_path": os.path.abspath(out_log),
        "build_stderr_path": os.path.abspath(out_stderr),
        "build_log_sha256": sha256_file(out_log, "captured build log"),
        "build_stderr_sha256": sha256_file(out_stderr, "captured build stderr"),
        "tree_sha256": sha256_file(out_tree, "captured feature tree"),
        "lockfile_sha256": sha256_file(lock_path, "captured Cargo.lock"),
        "manifest_sha256": sha256_file(manifest_path, "captured Cargo.toml"),
        "time_exe_sha256": time_exe_sha,
        "alloc_exe_sha256": alloc_exe_sha,
    }
    with open(out_record, "w", encoding="utf-8") as fh:
        json.dump(record, fh, indent=2, allow_nan=False)
        fh.write("\n")

    # Fail fast before measurements start: validate manifest, lockfile provenance,
    # runtime tree, fresh compiler artifacts, and effective rustc flags immediately.
    try:
        memspan_spec = parse_workspace_memspan_spec(workspace_manifest)
        resolved_map, _graph_sha = parse_single_lockfile(lock_path, expected_root_pkg=binary)
        validate_binary_lock_provenance(
            binary,
            CANONICAL_BINARY_PACKAGES[binary]["declared"],
            resolved_map,
            f"--capture-build `{lock_path}`",
            memspan_spec=memspan_spec,
        )
        man_sha = validate_binary_manifest_file(manifest_path, binary, memspan_spec)
        active_feats, _fsha, croot, normal_pkgs = parse_feature_tree(
            out_tree, expected_root_pkg=binary, resolved=resolved_map
        )
        validate_binary_build_record(
            out_record,
            expected_binary=binary,
            active_features=active_feats,
            normal_runtime_pkgs=normal_pkgs,
            checkout_root=croot,
            lockfile_sha=record["lockfile_sha256"],
            manifest_sha=man_sha,
            tree_sha=record["tree_sha256"],
            time_exe_sha=time_exe_sha,
            alloc_exe_sha=alloc_exe_sha,
        )
    except SystemExit:
        try:
            os.remove(out_record)
        except OSError:
            pass
        raise
    return record


def validate_binary_build_record(
    record_path: str,
    expected_binary: str,
    active_features: dict[str, dict[str, Any]],
    normal_runtime_pkgs: dict[tuple[str, str], tuple[str, list[str]]],
    checkout_root: tuple[str, tuple[str, ...]] | None,
    lockfile_sha: str,
    manifest_sha: str,
    tree_sha: str,
    time_exe_sha: str,
    alloc_exe_sha: str,
) -> None:
    """Verify build-time-frozen executable hashes, fresh Cargo JSON artifacts, and effective rustc flags."""
    if expected_binary not in CANONICAL_BINARY_PACKAGES:
        die(f"unregistered binary `{expected_binary}` for --build-record `{record_path}`")
    doc = read_json(record_path)
    ctx = f"--build-record `{record_path}` ({expected_binary})"
    expected_keys = {
        "schema_version",
        "binary",
        "target_dir",
        "time_exe_path",
        "alloc_exe_path",
        "build_log_path",
        "build_stderr_path",
        "build_log_sha256",
        "build_stderr_sha256",
        "tree_sha256",
        "lockfile_sha256",
        "manifest_sha256",
        "time_exe_sha256",
        "alloc_exe_sha256",
    }
    if set(doc.keys()) != expected_keys:
        die(f"{ctx}: must have exact keys {sorted(expected_keys)}, got {sorted(doc.keys())}")
    if require_int(doc["schema_version"], f"{ctx}.schema_version", min_val=1) != BUILD_RECORD_SCHEMA_VERSION:
        die(f"{ctx}: unsupported build record schema_version={doc['schema_version']!r}")
    if require_str(doc["binary"], f"{ctx}.binary", nonempty=True) != expected_binary:
        die(f"{ctx}: binary `{doc['binary']}` != expected `{expected_binary}`")

    target_dir = require_str(doc["target_dir"], f"{ctx}.target_dir", nonempty=True)
    rec_time_exe_path = require_str(doc["time_exe_path"], f"{ctx}.time_exe_path", nonempty=True)
    rec_alloc_exe_path = require_str(doc["alloc_exe_path"], f"{ctx}.alloc_exe_path", nonempty=True)
    if not _path_is_within_dir(target_dir, rec_time_exe_path, ctx):
        die(f"{ctx}: time_exe_path `{rec_time_exe_path}` lies outside target_dir `{target_dir}`")
    if not _path_is_within_dir(target_dir, rec_alloc_exe_path, ctx):
        die(f"{ctx}: alloc_exe_path `{rec_alloc_exe_path}` lies outside target_dir `{target_dir}`")

    log_path = require_str(doc["build_log_path"], f"{ctx}.build_log_path", nonempty=True)
    stderr_path = require_str(doc["build_stderr_path"], f"{ctx}.build_stderr_path", nonempty=True)
    rec_log_sha = require_str(doc["build_log_sha256"], f"{ctx}.build_log_sha256", nonempty=True)
    rec_err_sha = require_str(doc["build_stderr_sha256"], f"{ctx}.build_stderr_sha256", nonempty=True)
    rec_tree_sha = require_str(doc["tree_sha256"], f"{ctx}.tree_sha256", nonempty=True)
    rec_lock_sha = require_str(doc["lockfile_sha256"], f"{ctx}.lockfile_sha256", nonempty=True)
    rec_man_sha = require_str(doc["manifest_sha256"], f"{ctx}.manifest_sha256", nonempty=True)
    rec_time_exe_sha = require_str(doc["time_exe_sha256"], f"{ctx}.time_exe_sha256", nonempty=True)
    rec_alloc_exe_sha = require_str(doc["alloc_exe_sha256"], f"{ctx}.alloc_exe_sha256", nonempty=True)

    for fld, hval in (
        ("build_log_sha256", rec_log_sha),
        ("build_stderr_sha256", rec_err_sha),
        ("tree_sha256", rec_tree_sha),
        ("lockfile_sha256", rec_lock_sha),
        ("manifest_sha256", rec_man_sha),
        ("time_exe_sha256", rec_time_exe_sha),
        ("alloc_exe_sha256", rec_alloc_exe_sha),
    ):
        if not SHA256_HEX_RE.match(hval):
            die(f"{ctx}.{fld} must be 64-char lowercase hex sha256, got {hval!r}")

    # Compare directly against build-time-frozen hashes (never re-hash executable paths on disk).
    if rec_time_exe_sha != time_exe_sha:
        die(
            f"{ctx}: build-time frozen time_exe_sha256 `{rec_time_exe_sha}` disagrees with "
            f"measured time build.exe_sha256 `{time_exe_sha}`"
        )
    if rec_alloc_exe_sha != alloc_exe_sha:
        die(
            f"{ctx}: build-time frozen alloc_exe_sha256 `{rec_alloc_exe_sha}` disagrees with "
            f"measured alloc build.exe_sha256 `{alloc_exe_sha}`"
        )
    if lockfile_sha and rec_lock_sha != lockfile_sha:
        die(f"{ctx}: lockfile_sha256 `{rec_lock_sha}` disagrees with --lockfile `{lockfile_sha}`")
    if manifest_sha and rec_man_sha != manifest_sha:
        die(f"{ctx}: manifest_sha256 `{rec_man_sha}` disagrees with --manifest `{manifest_sha}`")
    if tree_sha and rec_tree_sha != tree_sha:
        die(f"{ctx}: tree_sha256 `{rec_tree_sha}` disagrees with --feature-tree `{tree_sha}`")

    actual_log_sha = sha256_file(log_path, f"{ctx} build_log_path")
    if actual_log_sha != rec_log_sha:
        die(f"{ctx}: build_log_path `{log_path}` SHA-256 `{actual_log_sha}` != `{rec_log_sha}`")
    actual_err_sha = sha256_file(stderr_path, f"{ctx} build_stderr_path")
    if actual_err_sha != rec_err_sha:
        die(f"{ctx}: build_stderr_path `{stderr_path}` SHA-256 `{actual_err_sha}` != `{rec_err_sha}`")

    try:
        with open(log_path, encoding="utf-8") as handle:
            raw_lines = handle.readlines()
    except OSError as exc:
        die(f"{ctx}: cannot read build log `{log_path}`: {exc}")

    rules = CANONICAL_BINARY_PACKAGES[expected_binary]["feature_rules"]
    strict_single_profile_pkgs = LOCK_CRATES_OF_INTEREST | {"bench-common", "uri-proto", expected_binary}
    base_name = expected_binary.replace("-", "_")
    exp_time_bin = f"{base_name}_time"
    exp_alloc_bin = f"{base_name}_alloc"
    exp_bin_paths = {
        exp_time_bin: _normalize_abs_fs_path(
            os.path.realpath(rec_time_exe_path) if os.path.exists(rec_time_exe_path) else rec_time_exe_path,
            f"{ctx} time_exe_path",
        ),
        exp_alloc_bin: _normalize_abs_fs_path(
            os.path.realpath(rec_alloc_exe_path) if os.path.exists(rec_alloc_exe_path) else rec_alloc_exe_path,
            f"{ctx} alloc_exe_path",
        ),
    }

    saw_finished_ok = False
    seen_bins: set[str] = set()
    # (pkg_name, pkg_ver) -> list of (target_name, feats, is_release_prof, is_fresh, skind, sdetail)
    lib_artifacts: dict[tuple[str, str], list[tuple[str, list[str], bool, bool, str, str]]] = defaultdict(list)
    seen_tracked_libs: dict[str, tuple[str, list[str]]] = {}
    httparse_cfgs: list[list[str]] = []

    for lineno, raw in enumerate(raw_lines, 1):
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            die(f"{ctx}: invalid JSON line at `{log_path}`:{lineno}: {exc}")
        if not isinstance(msg, dict):
            die(f"{ctx}: build log entry must be a JSON object at `{log_path}`:{lineno}")
        reason = msg.get("reason")
        if reason == "build-finished":
            if msg.get("success") is not True:
                die(f"{ctx}: Cargo build did not finish successfully at `{log_path}`:{lineno}")
            saw_finished_ok = True
            continue
        def _verify_local_path_pkg(
            pname_chk: str,
            sdetail_chk: str,
            loc_ctx: str,
            src_path_chk: str | None = None,
        ) -> None:
            if checkout_root is None:
                return
            dep_prefix, dep_parts = _normalize_abs_fs_path(sdetail_chk, loc_ctx)
            root_prefix, root_parts = checkout_root
            if (
                dep_prefix != root_prefix
                or len(dep_parts) <= len(root_parts)
                or dep_parts[: len(root_parts)] != root_parts
            ):
                die(
                    f"{loc_ctx}: compiled local crate `{pname_chk}` at `{sdetail_chk}` lies "
                    "outside checkout root"
                )
            rel_ws = f"workspace:{'/'.join(dep_parts[len(root_parts) :])}"
            if pname_chk == expected_binary:
                exp_ws = f"workspace:ecosystem-bench/{expected_binary}"
            else:
                exp_ws = EXPECTED_WORKSPACE_REL_PATHS.get(pname_chk)
            if exp_ws is None or rel_ws != exp_ws:
                die(
                    f"{loc_ctx}: compiled local crate `{pname_chk}` resolved `{rel_ws}`, "
                    f"expected `{exp_ws}` (unhashed local path crates are forbidden)"
                )
            if src_path_chk is not None:
                dep_real = os.path.realpath(sdetail_chk) if os.path.exists(sdetail_chk) else sdetail_chk
                sp_real = os.path.realpath(src_path_chk) if os.path.exists(src_path_chk) else src_path_chk
                dr_prefix, dr_parts = _normalize_abs_fs_path(dep_real, f"{loc_ctx}.package_dir")
                sp_prefix, sp_parts = _normalize_abs_fs_path(sp_real, f"{loc_ctx}.target.src_path")
                if (
                    sp_prefix != dr_prefix
                    or len(sp_parts) <= len(dr_parts)
                    or sp_parts[: len(dr_parts)] != dr_parts
                ):
                    die(
                        f"{loc_ctx}: local target src_path `{src_path_chk}` for `{pname_chk}` "
                        f"escapes canonical package directory `{sdetail_chk}`"
                    )
                rel_in_pkg = sp_parts[len(dr_parts) :]
                if pname_chk in ("h1-proto", "http-semantics", "uri-proto", "h3-proto"):
                    if not rel_in_pkg or rel_in_pkg[0] != "src":
                        die(
                            f"{loc_ctx}: workspace crate `{pname_chk}` target src_path "
                            f"`{src_path_chk}` lies outside hashed `src/` directory"
                        )

        if reason == "build-script-executed":
            pkg_id = require_str(msg.get("package_id"), f"{ctx}:{lineno}.package_id", nonempty=True)
            pname, _pver, skind, sdetail = _parse_cargo_pkg_id(pkg_id, f"{ctx}:{lineno}")
            if skind == "path":
                _verify_local_path_pkg(pname, sdetail, f"{ctx}:{lineno}")
            raw_cfgs = msg.get("cfgs", [])
            if not isinstance(raw_cfgs, list) or not all(type(c) is str for c in raw_cfgs):
                die(f"{ctx}:{lineno}: build-script-executed cfgs must be a list of strings")
            if pname == "httparse":
                httparse_cfgs.append(list(raw_cfgs))
            continue
        if reason != "compiler-artifact":
            continue

        pkg_id = require_str(msg.get("package_id"), f"{ctx}:{lineno}.package_id", nonempty=True)
        pname, pver, skind, sdetail = _parse_cargo_pkg_id(pkg_id, f"{ctx}:{lineno}")
        target = msg.get("target")
        if not isinstance(target, dict):
            die(f"{ctx}:{lineno}: compiler-artifact missing `target` object")
        kinds = target.get("kind")
        if not isinstance(kinds, list) or not all(type(k) is str for k in kinds):
            die(f"{ctx}:{lineno}: compiler-artifact target.kind must be a list of strings")

        # Validate local path AND target.src_path provenance BEFORE skipping proc-macro /
        # custom-build artifacts so external local files cannot escape the hashed source digest.
        if skind == "path":
            src_path = require_str(target.get("src_path"), f"{ctx}:{lineno}.target.src_path", nonempty=True)
            _verify_local_path_pkg(pname, sdetail, f"{ctx}:{lineno}", src_path_chk=src_path)

        if any(k in ("custom-build", "proc-macro") for k in kinds):
            continue

        tname = require_str(target.get("name"), f"{ctx}:{lineno}.target.name", nonempty=True)
        raw_feats = msg.get("features")
        if not isinstance(raw_feats, list) or not all(type(f) is str for f in raw_feats):
            die(f"{ctx}:{lineno}: compiler-artifact features must be a list of strings")
        feats = sorted(set(raw_feats))
        is_fresh_cached = msg.get("fresh") is not False

        if pname in rules["forbidden_active"]:
            die(
                f"{ctx}:{lineno}: forbidden dependency `{pname}` v{pver} was compiled into "
                f"`{expected_binary}`"
            )

        prof = msg.get("profile")
        if not isinstance(prof, dict):
            die(f"{ctx}:{lineno}: compiler-artifact for `{pname}` missing `profile` object")
        is_rel_prof = (
            prof.get("opt_level") == "3"
            and prof.get("debug_assertions") is False
            and prof.get("overflow_checks") is False
            and prof.get("test") is False
        )
        if pname in strict_single_profile_pkgs and not is_rel_prof:
            die(
                f"{ctx}:{lineno}: runtime crate `{pname}` v{pver} compiled with non-release "
                f"profile {prof!r} (expected opt_level='3', debug_assertions=false, "
                "overflow_checks=false, test=false)"
            )

        if "bin" in kinds and pname == expected_binary:
            if not is_rel_prof:
                die(f"{ctx}:{lineno}: binary `{tname}` compiled with non-release profile {prof!r}")
            if is_fresh_cached:
                die(f"{ctx}:{lineno}: binary `{tname}` was reused from cache (fresh!=false)")
            exe_str = require_str(msg.get("executable"), f"{ctx}:{lineno}.executable", nonempty=True)
            if tname in exp_bin_paths:
                norm_exe = _normalize_abs_fs_path(
                    os.path.realpath(exe_str) if os.path.exists(exe_str) else exe_str,
                    f"{ctx}:{lineno}.executable",
                )
                if norm_exe != exp_bin_paths[tname]:
                    die(
                        f"{ctx}:{lineno}: binary `{tname}` executable `{exe_str}` disagrees "
                        "with build record executable path"
                    )
            seen_bins.add(tname)
            continue

        if any(k in ("lib", "rlib", "staticlib", "cdylib", "dylib") for k in kinds):
            lib_artifacts[(pname, pver)].append(
                (tname, feats, is_rel_prof, is_fresh_cached, skind, sdetail)
            )

        if pname in LOCK_CRATES_OF_INTEREST:
            entry = (pver, feats)
            if pname in seen_tracked_libs and seen_tracked_libs[pname] != entry:
                die(
                    f"{ctx}:{lineno}: conflicting compiled artifacts for `{pname}`: "
                    f"{seen_tracked_libs[pname]} vs {entry}"
                )
            seen_tracked_libs[pname] = entry
            if active_features:
                if pname not in active_features:
                    die(
                        f"{ctx}:{lineno}: compiled tracked crate `{pname}` v{pver} is absent "
                        "from --feature-tree"
                    )
                if pver != active_features[pname]["version"]:
                    die(
                        f"{ctx}:{lineno}: compiled `{pname}` version `{pver}` disagrees with "
                        f"--feature-tree version `{active_features[pname]['version']}`"
                    )
                if feats != active_features[pname]["features"]:
                    die(
                        f"{ctx}:{lineno}: compiled `{pname}` features {feats} disagree with "
                        f"--feature-tree features {active_features[pname]['features']}"
                    )
            req_f = rules["required_features"].get(pname)
            if req_f is not None:
                miss_f = sorted(req_f - set(feats))
                if miss_f:
                    die(
                        f"{ctx}:{lineno}: compiled `{pname}` missing required feature(s) "
                        f"{miss_f} (got {feats})"
                    )
            forb_f = rules["forbidden_features"].get(pname)
            if forb_f == "*":
                if feats:
                    die(f"{ctx}:{lineno}: compiled `{pname}` must have zero features, got {feats}")
            elif forb_f:
                bad_f = sorted(set(feats) & set(forb_f))
                if bad_f:
                    die(f"{ctx}:{lineno}: compiled `{pname}` enabled forbidden feature(s) {bad_f}")

    if not saw_finished_ok:
        die(f"{ctx}: missing `build-finished` success record in `{log_path}`")
    if exp_time_bin not in seen_bins or exp_alloc_bin not in seen_bins:
        die(
            f"{ctx}: missing compiled `{exp_time_bin}` / `{exp_alloc_bin}` artifacts in "
            f"`{log_path}` (found {sorted(seen_bins)})"
        )
    for req_pkg in sorted(rules["required_active"]):
        if req_pkg not in seen_tracked_libs:
            die(
                f"{ctx}: required runtime dependency `{req_pkg}` did not appear as a compiled "
                f"artifact in `{log_path}`"
            )

    # Every normal runtime crate from `cargo tree -e normal,no-proc-macro` (including
    # bench-common, uri-proto, futures-lite, futures-core, libc, etc.) plus the benchmark
    # crate's own lib must have a fresh release compiler-artifact AND verified rustc invocation.
    required_runtime_libs: dict[tuple[str, str], tuple[str, list[str]]] = dict(normal_runtime_pkgs)
    bc_entries = [
        (pv, src)
        for (pn, pv), (src, _f) in required_runtime_libs.items()
        if pn == "bench-common"
    ]
    if not bc_entries or any(src != EXPECTED_WORKSPACE_REL_PATHS["bench-common"] for _pv, src in bc_entries):
        die(
            f"{ctx}: canonical `bench-common` ({EXPECTED_WORKSPACE_REL_PATHS['bench-common']}) "
            f"is missing or redirected in normal runtime dependency graph (got {bc_entries!r})"
        )
    required_runtime_libs[(expected_binary, "0.0.0")] = (
        f"workspace:ecosystem-bench/{expected_binary}",
        [],
    )

    verified_rustc_crates: list[tuple[str, str]] = []
    for (pname, pver), (exp_src, exp_feats) in sorted(required_runtime_libs.items()):
        cands = lib_artifacts.get((pname, pver), [])
        matching = [
            c for c in cands if c[2] is True and c[3] is False and c[1] == exp_feats
        ]
        if not matching:
            die(
                f"{ctx}: runtime dependency `{pname}` v{pver} lacks a fresh release "
                f"(opt_level='3', fresh=false) artifact matching features {exp_feats} in "
                f"`{log_path}` (observed={cands!r})"
            )
        tname, _f, _rel, _cached, skind, sdetail = matching[0]
        if pname in EXPECTED_WORKSPACE_REL_PATHS:
            if skind != "path":
                die(
                    f"{ctx}: canonical workspace crate `{pname}` must compile from local path, "
                    f"got {skind!r} ({sdetail!r})"
                )
        if skind == "path" and checkout_root is not None:
            dep_prefix, dep_parts = _normalize_abs_fs_path(sdetail, f"{ctx} ({pname})")
            root_prefix, root_parts = checkout_root
            if (
                dep_prefix != root_prefix
                or len(dep_parts) <= len(root_parts)
                or dep_parts[: len(root_parts)] != root_parts
            ):
                die(f"{ctx}: compiled local crate `{pname}` at `{sdetail}` lies outside checkout root")
            rel_ws = f"workspace:{'/'.join(dep_parts[len(root_parts) :])}"
            exp_canon = (
                f"workspace:ecosystem-bench/{expected_binary}"
                if pname == expected_binary
                else EXPECTED_WORKSPACE_REL_PATHS.get(pname)
            )
            if exp_canon is None or rel_ws != exp_canon or (exp_src.startswith("workspace:") and rel_ws != exp_src):
                die(f"{ctx}: compiled local crate `{pname}` resolved `{rel_ws}` != `{exp_canon}`")
        verified_rustc_crates.append((pname, tname.replace("-", "_")))

    # Verify effective rustc CLI arguments (opt-level=3, lto=fat on bins, codegen-units=1 on all
    # runtime crates, no embed-bitcode=no, no debug-assertions, no overflow-checks, no override flags).
    rustc_by_crate = _parse_rustc_invocations(stderr_path, ctx)
    for bname in (exp_time_bin, exp_alloc_bin):
        invs = [inv for inv in rustc_by_crate.get(bname, []) if "bin" in inv["crate_types"]]
        if len(invs) != 1:
            die(
                f"{ctx}: expected exactly 1 fresh rustc bin invocation for `{bname}` in "
                f"`{stderr_path}`, found {len(invs)}"
            )
        inv = invs[0]
        if (
            inv["opt_level"] != "3"
            or inv["lto"] != "fat"
            or inv["codegen_units"] != "1"
            or inv["debug_assertions"] is not False
            or inv["overflow_checks"] is not False
        ):
            die(
                f"{ctx}: final binary `{bname}` compiled with non-canonical rustc flags "
                f"(opt_level={inv['opt_level']!r}, lto={inv['lto']!r}, "
                f"codegen_units={inv['codegen_units']!r}, "
                f"debug_assertions={inv['debug_assertions']!r}, "
                f"overflow_checks={inv['overflow_checks']!r}; expected 3/fat/1/False/False)"
            )
        _check_rustc_forbidden_flags(inv, expected_binary, bname, ctx)

    cname_counts: dict[str, int] = defaultdict(int)
    for _pname, cname in verified_rustc_crates:
        cname_counts[cname] += 1

    for pname, cname in verified_rustc_crates:
        lib_invs = [
            inv
            for inv in rustc_by_crate.get(cname, [])
            if any(k in ("lib", "rlib", "staticlib", "cdylib", "dylib") for k in inv["crate_types"])
        ]
        rel_invs = [inv for inv in lib_invs if inv["opt_level"] == "3"]
        good_invs = [
            inv
            for inv in rel_invs
            if inv["codegen_units"] == "1"
            and inv["lto"] in ("", "fat")
            and inv["embed_bitcode"] not in ("n", "no", "false", "off")
            and inv["debug_assertions"] is False
            and inv["overflow_checks"] is False
            and not inv["forbidden_flags"]
        ]
        if len(good_invs) < cname_counts[cname] or len(good_invs) != len(rel_invs):
            die(
                f"{ctx}: runtime library `{pname}` (`--crate-name {cname}`) lacks verified "
                f"release rustc invocation(s) with `-C opt-level=3 -C codegen-units=1` and "
                f"bitcode enabled in `{stderr_path}` (need >= {cname_counts[cname]}, observed={lib_invs!r})"
            )
        if pname in strict_single_profile_pkgs and len(good_invs) != len(lib_invs):
            die(
                f"{ctx}: tracked runtime library `{pname}` (`--crate-name {cname}`) has "
                f"non-canonical rustc invocation(s) in `{stderr_path}`: {lib_invs!r}"
            )
        for inv in good_invs:
            _check_rustc_forbidden_flags(inv, expected_binary, cname, ctx)

    if expected_binary == "bench-h1":
        if not httparse_cfgs or not all("httparse_simd" in cfgs for cfgs in httparse_cfgs):
            die(
                f"{ctx}: `httparse` build-script-executed must enable `httparse_simd` in "
                f"bench-h1 (got {httparse_cfgs!r})"
            )
    elif expected_binary == "bench-httparse-scalar":
        if not httparse_cfgs:
            die(f"{ctx}: missing `httparse` build-script-executed entry in bench-httparse-scalar")
        for cfgs in httparse_cfgs:
            bad_cfgs = [c for c in cfgs if c.startswith("httparse_simd")]
            if bad_cfgs:
                die(
                    f"{ctx}: `httparse` build-script-executed enabled SIMD cfg(s) {bad_cfgs} in "
                    "bench-httparse-scalar"
                )


TREE_PKG_HEADER_RE = re.compile(r"^([^\s]+)\s+v([^\s(]+)(?:\s+\((.+)\))?$")


def _normalize_abs_fs_path(raw_path: str, ctx: str) -> tuple[str, tuple[str, ...]]:
    s = raw_path.strip()
    if s.startswith("/"):
        if "\\" in s:
            die(f"{ctx}: unexpected backslash in POSIX path `{s}`")
        raw_parts = [p for p in s.split("/") if p != ""]
        if any(p in (".", "..") for p in raw_parts) or not raw_parts:
            die(f"{ctx}: non-canonical local path `{s}`")
        return "/", tuple(raw_parts)
    if len(s) >= 3 and s[0].isalpha() and s[1] == ":" and s[2] in ("/", "\\"):
        prefix = f"{s[0].lower()}:"
        rest = s[3:].replace("\\", "/")
        raw_parts = [p for p in rest.split("/") if p != ""]
        if any(p in (".", "..") for p in raw_parts) or not raw_parts:
            die(f"{ctx}: non-canonical Windows local path `{s}`")
        return prefix, tuple(raw_parts)
    die(f"{ctx}: expected absolute local filesystem path, got `{s}`")


def _parse_tree_source_id(
    loc: str | None,
    ctx: str,
    checkout_root: tuple[str, tuple[str, ...]],
) -> str:
    if loc is None:
        return "registry"
    s = loc.strip()
    if not s:
        die(f"{ctx}: empty parenthesized package source")
    if s.startswith("registry+"):
        return s
    if s.startswith(("https://", "http://", "ssh://", "git://")):
        frag = urlsplit(s).fragment.strip()
        if not GIT_REV_PREFIX_HEX_RE.match(frag):
            die(f"{ctx}: git package source `{s}` lacks valid commit hash fragment `#<rev>`")
        scheme, netloc, path = _canonical_git_repo_identity(s)
        return f"git:{scheme}://{netloc}{path}#{frag}"
    if s.startswith("/") or (len(s) >= 3 and s[0].isalpha() and s[1] == ":" and s[2] in ("/", "\\")):
        dep_prefix, dep_parts = _normalize_abs_fs_path(s, ctx)
        root_prefix, root_parts = checkout_root
        if (
            dep_prefix != root_prefix
            or len(dep_parts) <= len(root_parts)
            or dep_parts[: len(root_parts)] != root_parts
        ):
            die(
                f"{ctx}: local dependency path `{s}` lies outside checkout root "
                f"`{root_prefix}{'/'.join(root_parts)}`"
            )
        rel = "/".join(dep_parts[len(root_parts) :])
        return f"workspace:{rel}"
    die(f"{ctx}: unrecognized package source `{s}` in cargo tree output")


def parse_feature_tree(
    path: str,
    expected_root_pkg: str,
    resolved: dict[str, str],
) -> tuple[
    dict[str, dict[str, Any]],
    str,
    tuple[str, tuple[str, ...]],
    dict[tuple[str, str], tuple[str, list[str]]],
]:
    """Parse `cargo tree --locked --color never -e normal,no-proc-macro --prefix none --format '{p} | {f}'`."""
    if not os.path.isfile(path):
        die(f"feature tree file does not exist: `{path}`")
    try:
        with open(path, encoding="utf-8") as handle:
            raw_lines = handle.readlines()
    except OSError as exc:
        die(f"cannot read feature tree `{path}`: {exc}")

    if expected_root_pkg not in CANONICAL_BINARY_PACKAGES:
        die(f"unregistered binary `{expected_root_pkg}` for feature tree `{path}`")
    rules = CANONICAL_BINARY_PACKAGES[expected_root_pkg]["feature_rules"]
    forbidden_active = rules["forbidden_active"]

    active_features: dict[str, dict[str, Any]] = {}
    normal_runtime_pkgs: dict[tuple[str, str], tuple[str, list[str]]] = {}
    checkout_root: tuple[str, tuple[str, ...]] | None = None
    for lineno, raw in enumerate(raw_lines, 1):
        if "\x1b" in raw:
            die(
                f"ANSI escape sequence in feature tree `{path}`:{lineno}; "
                "export `cargo tree` with `--color never`"
            )
        line = raw.strip()
        if not line:
            continue
        if line.endswith("(*)"):
            line = line[:-3].rstrip()
        if "|" not in line:
            die(
                f"malformed feature-tree line at `{path}`:{lineno} "
                f"(expected `<pkg> v<ver> [...] | <features>`): {raw!r}"
            )
        left, right = line.split("|", 1)
        left_clean = left.strip()
        is_proc_macro = left_clean.endswith(" (proc-macro)")
        if is_proc_macro:
            left_clean = left_clean[: -len(" (proc-macro)")].rstrip()
        hm = TREE_PKG_HEADER_RE.match(left_clean)
        if not hm:
            die(f"malformed package header at `{path}`:{lineno}: {left!r}")
        pkg_name, pkg_ver, loc = hm.group(1), hm.group(2), hm.group(3)
        if not FULL_SEMVER_RE.match(pkg_ver):
            die(f"invalid package version `{pkg_ver}` at `{path}`:{lineno}")
        feats = sorted({tok.strip() for tok in right.split(",") if tok.strip()})
        if checkout_root is None:
            if pkg_name != expected_root_pkg or pkg_ver != "0.0.0" or loc is None:
                die(
                    f"feature tree `{path}` root must be local `{expected_root_pkg} v0.0.0 (<path>)`, "
                    f"got `{pkg_name} v{pkg_ver}` ({loc!r})"
                )
            r_prefix, r_parts = _normalize_abs_fs_path(loc, f"`{path}`:{lineno}")
            if len(r_parts) < 3 or r_parts[-2:] != ("ecosystem-bench", expected_root_pkg):
                die(
                    f"feature tree `{path}` root path `{loc}` must match "
                    f"`<checkout>/ecosystem-bench/{expected_root_pkg}`"
                )
            checkout_root = (r_prefix, r_parts[:-2])
            continue
        source_id = _parse_tree_source_id(loc, f"`{path}`:{lineno}", checkout_root)
        if pkg_name in forbidden_active:
            die(
                f"feature tree `{path}` for `{expected_root_pkg}` activates forbidden "
                f"dependency `{pkg_name}` (v{pkg_ver})"
            )
        if not is_proc_macro:
            exp_ws = EXPECTED_WORKSPACE_REL_PATHS.get(pkg_name)
            if exp_ws is not None and source_id != exp_ws:
                die(
                    f"feature tree `{path}`:{lineno} for `{expected_root_pkg}` resolved "
                    f"canonical workspace crate `{pkg_name}` from `{source_id}`, expected `{exp_ws}`"
                )
            if source_id.startswith("workspace:") and exp_ws is None:
                die(
                    f"feature tree `{path}`:{lineno} for `{expected_root_pkg}` resolved "
                    f"unhashed local workspace crate `{pkg_name}` at `{source_id}`"
                )
            rt_key = (pkg_name, pkg_ver)
            rt_val = (source_id, feats)
            if rt_key in normal_runtime_pkgs and normal_runtime_pkgs[rt_key] != rt_val:
                die(
                    f"conflicting runtime tree entry for `{pkg_name}` v{pkg_ver} in `{path}`: "
                    f"{normal_runtime_pkgs[rt_key]} vs {rt_val}"
                )
            normal_runtime_pkgs[rt_key] = rt_val
        if pkg_name in LOCK_CRATES_OF_INTEREST:
            entry = {"version": pkg_ver, "source": source_id, "features": feats}
            if pkg_name in active_features:
                if active_features[pkg_name] != entry:
                    die(
                        f"conflicting active entry for `{pkg_name}` in `{path}`: "
                        f"{active_features[pkg_name]} vs {entry}"
                    )
            else:
                active_features[pkg_name] = entry

    if checkout_root is None:
        die(f"feature tree `{path}` is empty")
    ordered_features = dict(sorted(active_features.items()))
    fsha = compute_feature_tree_sha256(ordered_features)
    validate_binary_feature_provenance(
        expected_root_pkg, ordered_features, fsha, resolved, f"--feature-tree `{path}`"
    )
    return ordered_features, fsha, checkout_root, normal_runtime_pkgs


def validate_binary_lock_provenance(
    binary: str,
    declared: dict[str, str],
    resolved: dict[str, str],
    ctx: str,
    memspan_spec: dict[str, str] | None = None,
) -> None:
    validate_binary_declared_inventory(binary, declared, ctx)
    if not resolved:
        die(f"{ctx}: empty resolved crate set for binary `{binary}`")
    parsed_resolved: dict[str, tuple[tuple[int, int, int, str | None], str, str]] = {}
    for pkg_name, res_val in sorted(resolved.items()):
        parsed_resolved[pkg_name] = validate_resolved_version_label(
            pkg_name, res_val, f"{ctx} ({binary})"
        )
    req_sources = CANONICAL_BINARY_PACKAGES[binary]["resolved_sources"]
    for req_pkg, exp_kind in sorted(req_sources.items()):
        if req_pkg not in resolved:
            die(
                f"{ctx}: canonical binary `{binary}` lockfile does not resolve required package "
                f"`{req_pkg}`"
            )
        _rver, rsrc, _rchk = parsed_resolved[req_pkg]
        if exp_kind == "workspace":
            if rsrc != "workspace":
                die(
                    f"{ctx}: canonical workspace package `{req_pkg}` in `{binary}` must resolve "
                    f"locally, got {resolved[req_pkg]!r}"
                )
        elif exp_kind == "registry":
            if rsrc != CRATES_IO_REGISTRY_SOURCE:
                die(
                    f"{ctx}: canonical competitor package `{req_pkg}` in `{binary}` must resolve "
                    f"from crates.io (`{CRATES_IO_REGISTRY_SOURCE}`), got {resolved[req_pkg]!r}"
                )
        elif exp_kind == "memspan":
            validate_memspan_resolution(resolved[req_pkg], memspan_spec, ctx)
        else:
            die(f"{ctx}: internal error: unknown source kind {exp_kind!r}")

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
            if name != expected_root_pkg and name not in EXPECTED_WORKSPACE_REL_PATHS:
                die(
                    f"lockfile `{path}` reachable local package `{name}` {ver} is outside the "
                    "canonical hashed workspace set"
                )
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
    feature_tree_specs: list[str] | None = None,
    manifest_specs: list[str] | None = None,
    build_record_specs: list[str] | None = None,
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
    slot_target_ref: tuple[str, str] | None = None
    slot_source_ref: tuple[str, bool] | None = None
    binary_build_info: dict[str, dict[str, Any]] = {}
    binary_alloc_exe_sha: dict[str, str] = {}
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

        build = validate_binary_build(doc.get("build"), binary, host, f"`{tp}`")
        t_pair = (build["target"], build["target_features"])
        if slot_target_ref is None:
            slot_target_ref = t_pair
        elif t_pair != slot_target_ref:
            die(
                f"compile target/features mismatch across binaries in slot (`{tp}` binary `{binary}`): "
                f"{t_pair} != {slot_target_ref}"
            )
        s_pair = (build["source_sha256"], build["git_dirty"])
        if slot_source_ref is None:
            slot_source_ref = s_pair
        elif s_pair != slot_source_ref:
            die(
                f"local source provenance mismatch across binaries in slot (`{tp}` binary `{binary}`): "
                f"{s_pair} != {slot_source_ref}"
            )
        if binary in binary_build_info:
            if binary_build_info[binary] != build:
                die(
                    f"build provenance mismatch across round files for binary `{binary}` "
                    f"(`{tp}`): {build} != {binary_build_info[binary]}"
                )
        else:
            binary_build_info[binary] = build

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
        validate_binary_declared_inventory(binary, cv_map, f"`{tp}`")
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
        alloc_build = validate_binary_build(doc.get("build"), binary, host, f"`{ap}`")
        time_non_exe = {k: v for k, v in binary_build_info[binary].items() if k != "exe_sha256"}
        alloc_non_exe = {k: v for k, v in alloc_build.items() if k != "exe_sha256"}
        if alloc_non_exe != time_non_exe:
            die(
                f"build provenance mismatch between time and alloc for binary `{binary}` "
                f"(`{ap}`): {alloc_non_exe} != {time_non_exe}"
            )
        binary_alloc_exe_sha[binary] = alloc_build["exe_sha256"]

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

    # Resolve per-binary lockfile versions, manifests, feature trees, and build logs while preserving provenance.
    memspan_spec = parse_workspace_memspan_spec(workspace_manifest)
    if memspan_spec is not None and not lock_specs:
        die("--workspace-manifest requires --lockfile for every participating binary")
    if memspan_spec is not None and not feature_tree_specs:
        die("--workspace-manifest requires --feature-tree for every participating binary")
    if memspan_spec is not None and not manifest_specs:
        die("--workspace-manifest requires --manifest for every participating binary")
    if memspan_spec is not None and not build_record_specs:
        die("--workspace-manifest requires --build-record for every participating binary")
    if memspan_spec is not None and slot_source_ref is not None and slot_source_ref[1]:
        die("--workspace-manifest requires a clean Git checkout (build.git_dirty=false)")
    resolved_by_binary: dict[str, dict[str, str]] = {}
    graph_digest_by_binary: dict[str, str] = {}
    lock_sha_by_binary: dict[str, str] = {}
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
            actual_lock_sha = sha256_file(lock_path, f"--lockfile for `{lock_bin}`")
            embedded_lock_sha = binary_build_info[lock_bin]["lockfile_sha256"]
            if actual_lock_sha != embedded_lock_sha:
                die(
                    f"stale or mismatched binary `{lock_bin}`: embedded build.lockfile_sha256 "
                    f"`{embedded_lock_sha}` disagrees with --lockfile `{lock_path}` SHA-256 "
                    f"`{actual_lock_sha}`"
                )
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
            lock_sha_by_binary[lock_bin] = actual_lock_sha
        missing_locks = sorted(all_binaries - set(resolved_by_binary.keys()))
        if missing_locks:
            die(f"missing --lockfile for participating binary(ies): {missing_locks}")

    verified_manifests: set[str] = set()
    manifest_sha_by_binary: dict[str, str] = {}
    if manifest_specs:
        for spec in manifest_specs:
            man_bin, man_path = parse_manifest_spec(spec)
            if man_bin not in all_binaries:
                die(
                    f"--manifest specifies unknown binary `{man_bin}` "
                    f"(participating binaries: {sorted(all_binaries)})"
                )
            if man_bin in verified_manifests:
                die(f"duplicate --manifest for binary `{man_bin}`")
            actual_man_sha = validate_binary_manifest_file(man_path, man_bin, memspan_spec)
            embedded_man_sha = binary_build_info[man_bin]["manifest_sha256"]
            if actual_man_sha != embedded_man_sha:
                die(
                    f"stale or mismatched binary `{man_bin}`: embedded build.manifest_sha256 "
                    f"`{embedded_man_sha}` disagrees with --manifest `{man_path}` SHA-256 "
                    f"`{actual_man_sha}`"
                )
            verified_manifests.add(man_bin)
            manifest_sha_by_binary[man_bin] = actual_man_sha
        missing_mans = sorted(all_binaries - verified_manifests)
        if missing_mans:
            die(f"missing --manifest for participating binary(ies): {missing_mans}")

    features_by_binary: dict[str, dict[str, dict[str, Any]]] = {}
    feature_digest_by_binary: dict[str, str] = {}
    normal_runtime_by_binary: dict[str, dict[tuple[str, str], tuple[str, list[str]]]] = {}
    tree_sha_by_binary: dict[str, str] = {}
    slot_checkout_root: tuple[str, tuple[str, ...]] | None = None
    if feature_tree_specs:
        for spec in feature_tree_specs:
            tree_bin, tree_path = parse_feature_tree_spec(spec)
            if tree_bin not in all_binaries:
                die(
                    f"--feature-tree specifies unknown binary `{tree_bin}` "
                    f"(participating binaries: {sorted(all_binaries)})"
                )
            if tree_bin in features_by_binary:
                die(f"duplicate --feature-tree for binary `{tree_bin}`")
            active_feats, fsha, croot, normal_pkgs = parse_feature_tree(
                tree_path,
                expected_root_pkg=tree_bin,
                resolved=resolved_by_binary.get(tree_bin, {}),
            )
            if slot_checkout_root is None:
                slot_checkout_root = croot
            elif croot != slot_checkout_root:
                die(
                    f"feature tree `{tree_path}` for `{tree_bin}` comes from checkout root "
                    f"`{croot[0]}{'/'.join(croot[1])}`, disagreeing with slot checkout root "
                    f"`{slot_checkout_root[0]}{'/'.join(slot_checkout_root[1])}`"
                )
            features_by_binary[tree_bin] = active_feats
            feature_digest_by_binary[tree_bin] = fsha
            normal_runtime_by_binary[tree_bin] = normal_pkgs
            tree_sha_by_binary[tree_bin] = sha256_file(tree_path, f"--feature-tree for `{tree_bin}`")
        missing_trees = sorted(all_binaries - set(features_by_binary.keys()))
        if missing_trees:
            die(f"missing --feature-tree for participating binary(ies): {missing_trees}")

    verified_build_logs: set[str] = set()
    if build_record_specs:
        if not feature_tree_specs:
            die("--build-record requires --feature-tree for every participating binary")
        for spec in build_record_specs:
            rec_bin, rec_path = parse_build_record_spec(spec)
            if rec_bin not in all_binaries:
                die(
                    f"--build-record specifies unknown binary `{rec_bin}` "
                    f"(participating binaries: {sorted(all_binaries)})"
                )
            if rec_bin in verified_build_logs:
                die(f"duplicate --build-record for binary `{rec_bin}`")
            validate_binary_build_record(
                rec_path,
                expected_binary=rec_bin,
                active_features=features_by_binary.get(rec_bin, {}),
                normal_runtime_pkgs=normal_runtime_by_binary.get(rec_bin, {}),
                checkout_root=slot_checkout_root,
                lockfile_sha=lock_sha_by_binary.get(rec_bin, ""),
                manifest_sha=manifest_sha_by_binary.get(rec_bin, ""),
                tree_sha=tree_sha_by_binary.get(rec_bin, ""),
                time_exe_sha=binary_build_info[rec_bin]["exe_sha256"],
                alloc_exe_sha=binary_alloc_exe_sha[rec_bin],
            )
            verified_build_logs.add(rec_bin)
        missing_recs = sorted(all_binaries - verified_build_logs)
        if missing_recs:
            die(f"missing --build-record for participating binary(ies): {missing_recs}")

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

    def _slot_build_record(b: str) -> dict[str, Any]:
        rec = {k: v for k, v in binary_build_info[b].items() if k != "exe_sha256"}
        rec["time_exe_sha256"] = binary_build_info[b]["exe_sha256"]
        rec["alloc_exe_sha256"] = binary_alloc_exe_sha[b]
        rec["manifest_verified"] = b in verified_manifests
        rec["build_log_verified"] = b in verified_build_logs
        rec["build_record_schema_version"] = (
            BUILD_RECORD_SCHEMA_VERSION if b in verified_build_logs else 0
        )
        return rec

    binary_versions: dict[str, dict[str, Any]] = {}
    for b in sorted(active_binaries):
        binary_versions[b] = {
            "declared": dict(sorted(binary_declared_versions[b].items())),
            "resolved": dict(sorted(resolved_by_binary.get(b, {}).items())),
            "lock_graph_sha256": graph_digest_by_binary.get(b, ""),
            "active_features": dict(sorted(features_by_binary.get(b, {}).items())),
            "feature_tree_sha256": feature_digest_by_binary.get(b, ""),
            "build": _slot_build_record(b),
        }

    filtered_out_versions: dict[str, dict[str, Any]] = {}
    for b in filtered_out_binaries:
        filtered_out_versions[b] = {
            "declared": dict(sorted(binary_declared_versions[b].items())),
            "resolved": dict(sorted(resolved_by_binary.get(b, {}).items())),
            "lock_graph_sha256": graph_digest_by_binary.get(b, ""),
            "active_features": dict(sorted(features_by_binary.get(b, {}).items())),
            "feature_tree_sha256": feature_digest_by_binary.get(b, ""),
            "build": _slot_build_record(b),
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


def validate_binary_version_record(
    raw: Any,
    binary: str,
    host: dict[str, str],
    ctx: str,
) -> dict[str, Any]:
    expected_keys = {
        "declared",
        "resolved",
        "lock_graph_sha256",
        "active_features",
        "feature_tree_sha256",
        "build",
    }
    if not isinstance(raw, dict):
        die(f"{ctx} must be an object with keys {sorted(expected_keys)}")
    if set(raw.keys()) != expected_keys:
        die(
            f"{ctx} must have exact keys {sorted(expected_keys)}, "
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

    raw_af = raw["active_features"]
    if not isinstance(raw_af, dict):
        die(f"{ctx}.active_features must be a JSON object")
    active_features: dict[str, dict[str, Any]] = {}
    for pkg, raw_entry in raw_af.items():
        pname = require_str(pkg, f"{ctx}.active_features key", nonempty=True)
        if not isinstance(raw_entry, dict) or set(raw_entry.keys()) != {
            "version",
            "source",
            "features",
        }:
            die(
                f"{ctx}.active_features[{pname}] must be an object with exact keys "
                "{'version', 'source', 'features'}"
            )
        pver = require_str(raw_entry["version"], f"{ctx}.active_features[{pname}].version", nonempty=True)
        if not FULL_SEMVER_RE.match(pver):
            die(f"{ctx}.active_features[{pname}].version is not valid semver: {pver!r}")
        psrc = require_str(raw_entry["source"], f"{ctx}.active_features[{pname}].source", nonempty=True)
        _validate_feature_source_id(psrc, f"{ctx}.active_features[{pname}].source")
        raw_flist = raw_entry["features"]
        if not isinstance(raw_flist, list):
            die(f"{ctx}.active_features[{pname}].features must be a list of strings")
        flist = [
            require_str(f, f"{ctx}.active_features[{pname}].features[{fi}]", nonempty=True)
            for fi, f in enumerate(raw_flist)
        ]
        if flist != sorted(set(flist)):
            die(f"{ctx}.active_features[{pname}].features must be sorted unique feature names: {flist!r}")
        active_features[pname] = {"version": pver, "source": psrc, "features": flist}
    fsha = require_str(raw["feature_tree_sha256"], f"{ctx}.feature_tree_sha256")
    if active_features:
        if not SHA256_HEX_RE.match(fsha):
            die(
                f"{ctx}.feature_tree_sha256 must be a 64-char lowercase hex sha256 when "
                f"active_features is non-empty, got {fsha!r}"
            )
    elif fsha != "":
        die(f"{ctx}.feature_tree_sha256 must be empty when active_features is empty, got {fsha!r}")

    build = validate_binary_build(
        raw["build"],
        binary,
        host,
        ctx,
        is_slot_record=True,
    )

    return {
        "declared": declared,
        "resolved": resolved,
        "lock_graph_sha256": digest,
        "active_features": dict(sorted(active_features.items())),
        "feature_tree_sha256": fsha,
        "build": build,
    }


def portable_binary_versions(bv: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Extract cross-architecture portable provenance for cross-slot equality checks."""
    out: dict[str, dict[str, Any]] = {}
    for b in sorted(bv.keys()):
        rec = bv[b]
        binfo = rec["build"]
        out[b] = {
            "declared": rec["declared"],
            "resolved": rec["resolved"],
            "lock_graph_sha256": rec["lock_graph_sha256"],
            "active_features": rec["active_features"],
            "feature_tree_sha256": rec["feature_tree_sha256"],
            "build_portable": {
                "profile": binfo["profile"],
                "opt_level": binfo["opt_level"],
                "debug_assertions": binfo["debug_assertions"],
                "manifest_sha256": binfo["manifest_sha256"],
                "source_sha256": binfo["source_sha256"],
                "git_dirty": binfo["git_dirty"],
                "crate_features": binfo["crate_features"],
                "httparse_backend": binfo["httparse_backend"],
                "manifest_verified": binfo["manifest_verified"],
                "build_log_verified": binfo["build_log_verified"],
                "build_record_schema_version": binfo["build_record_schema_version"],
            },
        }
    return out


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
    binary_versions: dict[str, dict[str, Any]] = {}
    for bk, bv in raw_bv.items():
        bname = require_str(bk, f"`{path}`.binary_versions key", nonempty=True)
        binary_versions[bname] = validate_binary_version_record(
            bv, bname, host, f"`{path}`.binary_versions[{bname}]"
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
        b: validate_binary_version_record(raw_fv[b], b, host, f"`{path}`.filtered_out_versions[{b}]")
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
    slot_target_pairs = {
        (v["build"]["target"], v["build"]["target_features"])
        for v in all_bin_versions.values()
    }
    if len(slot_target_pairs) > 1:
        die(
            f"`{path}` inconsistent compile target/features across binaries in slot: "
            f"{sorted(slot_target_pairs)}"
        )
    slot_source_pairs = {
        (v["build"]["source_sha256"], v["build"]["git_dirty"])
        for v in all_bin_versions.values()
    }
    if len(slot_source_pairs) > 1:
        die(
            f"`{path}` inconsistent local source provenance across binaries in slot: "
            f"{sorted(slot_source_pairs)}"
        )
    has_resolved_flags = {bool(v["resolved"]) for v in all_bin_versions.values()}
    if len(has_resolved_flags) > 1:
        die(
            f"`{path}` inconsistent lockfile resolution across binaries: "
            f"some binaries have resolved versions while others are empty"
        )
    has_feature_flags = {bool(v["active_features"]) for v in all_bin_versions.values()}
    if len(has_feature_flags) > 1:
        die(
            f"`{path}` inconsistent feature-tree provenance across binaries: "
            f"some binaries have active_features while others are empty"
        )
    has_manifest_flags = {bool(v["build"]["manifest_verified"]) for v in all_bin_versions.values()}
    if len(has_manifest_flags) > 1:
        die(
            f"`{path}` inconsistent manifest verification across binaries: "
            f"some binaries are manifest-verified while others are not"
        )
    has_log_flags = {bool(v["build"]["build_log_verified"]) for v in all_bin_versions.values()}
    if len(has_log_flags) > 1:
        die(
            f"`{path}` inconsistent build-log verification across binaries: "
            f"some binaries are build-log-verified while others are not"
        )
    memspan_spec = parse_workspace_memspan_spec(workspace_manifest)
    if memspan_spec is not None and not all(bool(v["resolved"]) for v in all_bin_versions.values()):
        die(
            f"`{path}`: --workspace-manifest requires non-empty resolved lockfile provenance "
            f"for every binary"
        )
    if memspan_spec is not None and not all(
        bool(v["active_features"]) for v in all_bin_versions.values()
    ):
        die(
            f"`{path}`: --workspace-manifest requires non-empty active feature-tree provenance "
            f"for every binary"
        )
    if memspan_spec is not None and not all(
        bool(v["build"]["manifest_verified"]) for v in all_bin_versions.values()
    ):
        die(
            f"`{path}`: --workspace-manifest requires verified Cargo.toml manifest provenance "
            f"for every binary"
        )
    if memspan_spec is not None and not all(
        bool(v["build"]["build_log_verified"]) for v in all_bin_versions.values()
    ):
        die(
            f"`{path}`: --workspace-manifest requires verified Cargo build-log provenance "
            f"for every binary"
        )
    if memspan_spec is not None and any(
        bool(v["build"]["git_dirty"]) for v in all_bin_versions.values()
    ):
        die(f"`{path}`: --workspace-manifest requires a clean Git checkout (git_dirty=false)")
    expected_declared: dict[str, str] = {}
    expected_resolved: dict[str, str] = {}
    for b in sorted(all_bin_versions.keys()):
        validate_binary_declared_inventory(
            b, all_bin_versions[b]["declared"], f"`{path}` binary_versions[{b}]"
        )
        if all_bin_versions[b]["resolved"]:
            validate_binary_lock_provenance(
                b,
                all_bin_versions[b]["declared"],
                all_bin_versions[b]["resolved"],
                f"`{path}` binary_versions[{b}]",
                memspan_spec=memspan_spec,
            )
        if all_bin_versions[b]["active_features"]:
            validate_binary_feature_provenance(
                b,
                all_bin_versions[b]["active_features"],
                all_bin_versions[b]["feature_tree_sha256"],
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

    host_provenance_ok = bool(GIT_SHA_VALID_RE.match(host["git_sha"])) and bool(
        RUSTC_VERSION_VALID_RE.match(host["rustc_version"])
    )
    provenance_verified = (
        tomllib is not None
        and host_provenance_ok
        and memspan_spec is not None
        and bool(all_bin_versions)
        and all(
            bool(v["resolved"])
            and bool(v["lock_graph_sha256"])
            and bool(v["active_features"])
            and bool(v["feature_tree_sha256"])
            and bool(v["build"]["manifest_verified"])
            and bool(v["build"]["build_log_verified"])
            and (not bool(v["build"]["git_dirty"]))
            for v in all_bin_versions.values()
        )
    )

    return {
        "host": host,
        "suites_filter": suites_filter,
        "expected_rounds": slot_expected_rounds,
        "provenance_verified": provenance_verified,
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
        if not slot_id or slot_id != slot_id.strip() or "/" not in os_arch:
            die(f"invalid --expected-slots entry `{spec}` (expected `<slot>=<os>/<arch>`)")
        exp_os, exp_arch = os_arch.split("/", 1)
        if (
            not exp_os
            or not exp_arch
            or exp_os != exp_os.strip().lower()
            or exp_arch != exp_arch.strip().lower()
        ):
            die(
                f"invalid --expected-slots entry `{spec}` "
                "(os and arch must be trimmed lowercase)"
            )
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
    ref_binary_versions = portable_binary_versions(slots[0]["binary_versions"])
    ref_filtered_out = slots[0]["filtered_out_binaries"]
    ref_filtered_ver = portable_binary_versions(slots[0]["filtered_out_versions"])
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
        seen_slots[slot_id] = (h["os"], h["arch"])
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
        cur_portable_bv = portable_binary_versions(s["binary_versions"])
        if cur_portable_bv != ref_binary_versions:
            die(
                f"binary_versions mismatch in slot `{slot_id}`: "
                f"{cur_portable_bv} != {ref_binary_versions}"
            )
        if s["filtered_out_binaries"] != ref_filtered_out:
            die(
                f"filtered_out_binaries mismatch in slot `{slot_id}`: "
                f"{s['filtered_out_binaries']} != {ref_filtered_out}"
            )
        cur_portable_fv = portable_binary_versions(s["filtered_out_versions"])
        if cur_portable_fv != ref_filtered_ver:
            die(
                f"filtered_out_versions mismatch in slot `{slot_id}`: "
                f"{cur_portable_fv} != {ref_filtered_ver}"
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

        # Every slot pooled into the same CPU group must share identical per-binary target,
        # compile-time target features, and effective memspan dispatch tier.
        def _host_build_sig(slot_doc: dict[str, Any]) -> dict[str, tuple[str, str, str]]:
            sig: dict[str, tuple[str, str, str]] = {}
            for bmap in (slot_doc["binary_versions"], slot_doc["filtered_out_versions"]):
                for bk, brec in bmap.items():
                    bi = brec["build"]
                    sig[bk] = (bi["target"], bi["target_features"], bi["memspan_tier"])
            return sig

        ref_host_sig = _host_build_sig(entries[0])
        for e in entries[1:]:
            esig = _host_build_sig(e)
            if esig != ref_host_sig:
                die(
                    f"build target/features/memspan_tier mismatch within CPU group `{cpu_model}` "
                    f"({e['host']['runner_slot']}): {esig} != {ref_host_sig}"
                )
        any_bi = next(iter(entries[0]["binary_versions"].values()))["build"]
        group_memspan_tier = (
            entries[0]["binary_versions"]["bench-h1"]["build"]["memspan_tier"]
            if "bench-h1" in entries[0]["binary_versions"]
            else "none"
        )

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
                "build_target": any_bi["target"],
                "build_target_features": any_bi["target_features"],
                "memspan_tier": group_memspan_tier,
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
        "provenance_verified": all(bool(s.get("provenance_verified", False)) for s in slots),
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


def evaluate_group(
    rows: list[dict[str, Any]],
    *,
    provenance_verified: bool = True,
) -> dict[str, Any]:
    """Compute contender-deduplicated competition ranks only when EVERY canonical non-floor row is present, verified, and met >= 20 ms."""
    non_floor_rows = [r for r in rows if not r["is_reference_floor"]]
    has_fulmar = any(r["is_fulmar"] for r in non_floor_rows)
    timing_complete = all(bool(r.get("target_met", False)) for r in non_floor_rows)
    missing_participants: list[tuple[str, str]] = []
    unexpected_participants: list[tuple[str, str]] = []
    known_roster = False
    if rows:
        swg = (rows[0]["suite_id"], rows[0]["workload_id"], rows[0]["operation_group"])
        required = CANONICAL_GROUP_PARTICIPANTS.get(swg)
        if required is not None:
            known_roster = True
            observed = {(r["binary"], r["implementation"]) for r in non_floor_rows}
            missing_participants = sorted(required - observed)
            unexpected_participants = sorted(observed - required)
        else:
            unexpected_participants = sorted(
                {(r["binary"], r["implementation"]) for r in non_floor_rows}
            )
    participants_complete = (
        known_roster and len(missing_participants) == 0 and len(unexpected_participants) == 0
    )
    is_zero_alloc_group = bool(rows) and (rows[0]["operation_group"] not in HEADLINE_EXCLUDED_GROUPS)
    alloc_contract_ok = (
        not is_zero_alloc_group
        or all(
            float(r.get("allocs_per_op", 0.0)) == 0.0
            and float(r.get("bytes_per_op", 0.0)) == 0.0
            and int(r.get("peak_bytes", 0)) == 0
            for r in non_floor_rows
        )
    )
    ranking_complete = (
        timing_complete
        and participants_complete
        and provenance_verified
        and alloc_contract_ok
    )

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
            "known_roster": known_roster,
            "provenance_verified": provenance_verified,
            "alloc_contract_ok": alloc_contract_ok,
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
        "known_roster": True,
        "provenance_verified": True,
        "alloc_contract_ok": True,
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
    provenance_verified = bool(merged.get("provenance_verified", False))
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
    if not provenance_verified:
        lines.append(
            "- **WARNING — Unverified provenance (exploratory mode):** missing "
            "`--workspace-manifest` and/or complete `Cargo.lock` provenance; competitive ranks, "
            "headline scores, and `memspan` vs SWAR A/B ratios are withheld."
        )
    incomplete_participant_groups = sum(
        1
        for g in groups
        for w in group_order
        if g["workloads"].get(w["group_key"])
        and not evaluate_group(
            g["workloads"][w["group_key"]], provenance_verified=provenance_verified
        )["participants_complete"]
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
            evaluate_group(
                g["workloads"].get(gkey, []), provenance_verified=provenance_verified
            )["has_fulmar"]
            for g in groups
        ):
            continue
        cells: list[str] = []
        for gi, g in enumerate(groups):
            rows = g["workloads"].get(gkey, [])
            if not rows:
                cells.append("—")
                continue
            ev = evaluate_group(rows, provenance_verified=provenance_verified)
            if not ev["has_fulmar"]:
                cells.append("—")
                continue
            if not ev["ranking_complete"]:
                reasons: list[str] = []
                if not ev["provenance_verified"]:
                    reasons.append("unverified provenance")
                if not ev["known_roster"]:
                    reasons.append("unknown operation group")
                if ev["missing_participants"]:
                    reasons.append(f"missing {len(ev['missing_participants'])} canonical row(s)")
                if ev["known_roster"] and ev["unexpected_participants"]:
                    reasons.append(f"{len(ev['unexpected_participants'])} unexpected row(s)")
                if not ev["alloc_contract_ok"]:
                    reasons.append("allocating row in zero-alloc group")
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
                if not provenance_verified:
                    row_cells.append("unverified provenance")
                    continue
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
            ev = evaluate_group(rows, provenance_verified=provenance_verified)
            bc = ev["best_comp"]
            rank_map = ev["rank_map"]
            lines.append(f"**{w['display_label']}**")
            lines.append("")
            if not ev["ranking_complete"]:
                notes_parts: list[str] = []
                if not ev["provenance_verified"]:
                    notes_parts.append("unverified provenance (--workspace-manifest and Cargo.lock required)")
                if not ev["known_roster"]:
                    notes_parts.append("unknown operation group")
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
                if ev["known_roster"] and ev["unexpected_participants"]:
                    unexp_str = ", ".join(
                        f"`{b}:{impl}`" for b, impl in ev["unexpected_participants"][:4]
                    )
                    notes_parts.append(
                        f"{len(ev['unexpected_participants'])} unexpected participant(s): {unexp_str}"
                    )
                if not ev["alloc_contract_ok"]:
                    notes_parts.append("allocating row in zero-alloc group")
                if not ev["timing_complete"]:
                    notes_parts.append(f"sub-{MIN_VALID_ROUND_MS:.0f} ms batch")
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
    """Self-test combination, filtering, grouping, ranking, provenance, and fail-closed refusals."""

    chk = lambda ch: ch * 64
    valid_memspan_rev = "3d5ccf1ce4539c672f8ba8dc0cf453013083f11d"
    valid_memspan_src = f"git+https://github.com/al8n/memspan?rev=3d5ccf1ce453#{valid_memspan_rev}"

    def make_host(
        os_name: str,
        arch: str,
        cpu: str,
        isa: str,
        slot: str,
        sha: str = "deadbeef1234",
        rustc: str = "rustc 1.96.0 (test)",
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
            "rustc_version": rustc,
            "git_sha": sha,
            "runner_slot": slot,
        }

    def canonical_declared(binary: str) -> dict[str, str]:
        return dict(CANONICAL_BINARY_PACKAGES[binary]["declared"])

    def write_canonical_lock(
        out_path: str,
        binary: str,
        *,
        memspan_src: str = valid_memspan_src,
        httparse_ver: str = "1.10.1",
        httparse_src: str = CRATES_IO_REGISTRY_SOURCE,
        httparse_chk: str | None = None,
        extra_pkg: tuple[str, str, str, str] | None = None,
        omit_pkgs: set[str] | None = None,
        swar_optional_memspan: bool = True,
    ) -> str:
        omit = omit_pkgs or set()
        h_chk = chk("a") if httparse_chk is None else httparse_chk
        if binary == "bench-h1":
            deps = [
                ("h1-proto", "0.0.1", "", "", ["memspan"]),
                ("memspan", "0.1.3", memspan_src, "", []),
                ("verilith-http", "0.1.0", CRATES_IO_REGISTRY_SOURCE, chk("1"), []),
                ("thhp", "0.2.0", CRATES_IO_REGISTRY_SOURCE, chk("2"), []),
                ("httparse", httparse_ver, httparse_src, h_chk, []),
                ("simoom-http1", "0.2.0", CRATES_IO_REGISTRY_SOURCE, chk("3"), []),
                ("picohttpparser-sys", "1.0.0", CRATES_IO_REGISTRY_SOURCE, chk("4"), []),
                ("httpcodec", "0.2.3", CRATES_IO_REGISTRY_SOURCE, chk("5"), []),
                ("bytecodec", "0.4.15", CRATES_IO_REGISTRY_SOURCE, chk("6"), []),
                ("trillium-http", "1.8.4", CRATES_IO_REGISTRY_SOURCE, chk("7"), []),
                ("chunked_transfer", "1.5.0", CRATES_IO_REGISTRY_SOURCE, chk("8"), []),
                ("http", "1.6.0", CRATES_IO_REGISTRY_SOURCE, chk("9"), []),
                ("bytes", "1.12.2", CRATES_IO_REGISTRY_SOURCE, chk("0"), []),
            ]
        elif binary == "bench-h1-swar":
            # Real Cargo.lock lists optional memspan under h1-proto even when disabled.
            if swar_optional_memspan:
                deps = [
                    ("h1-proto", "0.0.1", "", "", ["memspan"]),
                    ("memspan", "0.1.3", memspan_src, "", []),
                ]
            else:
                deps = [("h1-proto", "0.0.1", "", "", [])]
        elif binary == "bench-httparse-scalar":
            deps = [("httparse", httparse_ver, httparse_src, h_chk, [])]
        elif binary == "bench-semantics":
            deps = [
                ("http-semantics", "0.0.1", "", "", []),
                ("mime", "0.3.18", CRATES_IO_REGISTRY_SOURCE, chk("b"), []),
                ("mediatype", "0.23.0", CRATES_IO_REGISTRY_SOURCE, chk("c"), []),
                ("httpdate", "1.0.4", CRATES_IO_REGISTRY_SOURCE, chk("d"), []),
                ("multer", "3.1.0", CRATES_IO_REGISTRY_SOURCE, chk("e"), []),
                ("bytes", "1.12.2", CRATES_IO_REGISTRY_SOURCE, chk("0"), []),
            ]
        elif binary == "bench-qpack":
            deps = [
                ("h3-proto", "0.0.1", "", "", []),
                ("h3", "0.0.9", CRATES_IO_REGISTRY_SOURCE, chk("f"), []),
                ("qpack", "0.1.0", CRATES_IO_REGISTRY_SOURCE, chk("a"), []),
                ("bytes", "1.12.2", CRATES_IO_REGISTRY_SOURCE, chk("0"), []),
            ]
        else:
            raise AssertionError(f"unknown binary {binary}")
        deps = [d for d in deps if d[0] not in omit]
        if extra_pkg is not None:
            deps.append((extra_pkg[0], extra_pkg[1], extra_pkg[2], extra_pkg[3], []))
        root_deps = [d[0] for d in deps if d[0] != "memspan"]
        lines = [
            f'[[package]]\nname = "{binary}"\nversion = "0.0.0"\n'
            + "dependencies = [\n"
            + "".join(f' "{rd}",\n' for rd in root_deps)
            + "]\n"
        ]
        for pname, pver, psrc, pchk, pdeps in deps:
            block = f'[[package]]\nname = "{pname}"\nversion = "{pver}"\n'
            if psrc:
                block += f'source = "{psrc}"\n'
            if pchk:
                block += f'checksum = "{pchk}"\n'
            if pdeps:
                kept = [pd for pd in pdeps if pd not in omit]
                if kept:
                    block += "dependencies = [\n" + "".join(f' "{pd}",\n' for pd in kept) + "]\n"
            lines.append(block)
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write("".join(lines))
        return out_path

    def write_canonical_manifest(
        out_path: str,
        binary: str,
        *,
        lto: str = "fat",
        memspan_rev: str = valid_memspan_rev,
        bench_common_path: str = "../bench-common",
        extra_deps: str = "",
        extra_toml: str = "",
    ) -> str:
        lines = [
            "[workspace]\n\n",
            "[package]\n",
            f'name = "{binary}"\n',
            'version = "0.0.0"\n',
            'edition = "2024"\n',
            "publish = false\n\n",
            "[dependencies]\n",
            f'bench-common = {{ path = "{bench_common_path}" }}\n',
        ]
        if extra_deps:
            lines.append(extra_deps)
        if binary == "bench-h1":
            lines.extend([
                'h1-proto = { path = "../../h1-proto", default-features = false, features = ["std", "memspan"] }\n',
                f'memspan = {{ git = "https://github.com/al8n/memspan", rev = "{memspan_rev}", default-features = false }}\n',
                'httparse = { version = "1.10.1", features = ["std"] }\n',
                'picohttpparser-sys = { version = "1.0.0", default-features = false }\n',
            ])
        elif binary == "bench-h1-swar":
            lines.append(
                'h1-proto = { path = "../../h1-proto", default-features = false, features = ["std"] }\n'
            )
        elif binary == "bench-httparse-scalar":
            lines.append('httparse = { version = "1.10.1", default-features = false }\n')
        elif binary == "bench-semantics":
            lines.append(
                'http-semantics = { path = "../../http-semantics", default-features = false, features = ["std"] }\n'
            )
        elif binary == "bench-qpack":
            lines.append(
                'h3-proto = { path = "../../h3-proto", default-features = false, features = ["std"] }\n'
            )
        else:
            raise AssertionError(f"unknown binary {binary}")
        lines.extend([
            "\n[profile.release]\n",
            "opt-level = 3\n",
            f'lto = "{lto}"\n',
            "codegen-units = 1\n",
        ])
        if extra_toml:
            lines.append("\n" + extra_toml + "\n")
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write("".join(lines))
        return out_path

    valid_source_sha = chk("7")

    def write_dummy_exe(out_path: str, tag: str) -> str:
        with open(out_path, "wb") as fh:
            fh.write(f"dummy-exe:{tag}\n".encode("utf-8"))
        return out_path

    def write_canonical_build_record(
        prefix: str,
        binary: str,
        time_exe_path: str,
        alloc_exe_path: str,
        tree_path: str,
        lock_path: str,
        manifest_path: str,
        *,
        checkout_root: str = "/repo",
        httparse_opt_level: str = "3",
        futures_lite_opt_level: str = "3",
        futures_lite_cgu: str = "1",
        futures_lite_embed_bitcode: str = "",
        bin_lto: str = "fat",
        bin_cgu: str = "1",
        extra_bin_flags: str = "",
        extra_lib_flags: str = "",
        cached_httparse: bool = False,
        bench_common_path_override: str | None = None,
        target_dir_override: str | None = None,
        lib_src_path_override: str | None = None,
        h1_src_path_override: str | None = None,
        extra_jsonl_entry: dict[str, Any] | None = None,
        omit_bench_common: bool = False,
        scalar_leak_std_artifact: bool = False,
        scalar_leak_simd_cfg: bool = False,
        swar_leak_memspan_artifact: bool = False,
    ) -> str:
        log_path = f"{prefix}.jsonl"
        stderr_path = f"{prefix}.stderr"
        rec_path = f"{prefix}.record.json"
        rel_prof = {
            "opt_level": "3",
            "debuginfo": None,
            "debug_assertions": False,
            "overflow_checks": False,
            "test": False,
        }
        base = binary.replace("-", "_")
        entries: list[dict[str, Any]] = [
            {
                "reason": "compiler-artifact",
                "package_id": "registry+https://github.com/rust-lang/crates.io-index#syn@2.0.119",
                "target": {"kind": ["lib"], "name": "syn"},
                "profile": {
                    "opt_level": "0",
                    "debuginfo": 2,
                    "debug_assertions": True,
                    "overflow_checks": True,
                    "test": False,
                },
                "features": ["full"],
                "executable": None,
                "fresh": False,
            },
        ]
        stderr_lines: list[str] = [
            "     Running `rustc --crate-name syn --crate-type lib -C debug-assertions=on src/lib.rs`"
        ]

        def add_lib(
            pkg_id: str,
            name: str,
            feats: list[str],
            opt_lvl: str = "3",
            cgu: str = "1",
            embed_bc: str = "",
            fresh: bool = False,
            extra_flags: str = "",
            src_path: str | None = None,
        ) -> None:
            cname = name.replace("-", "_")
            prof = dict(rel_prof)
            prof["opt_level"] = opt_lvl
            target_obj: dict[str, Any] = {"kind": ["lib"], "name": cname}
            if src_path is not None:
                target_obj["src_path"] = src_path
            elif pkg_id.startswith("path+file://"):
                pkg_dir = pkg_id[len("path+file://"):].rsplit("#", 1)[0]
                target_obj["src_path"] = f"{pkg_dir}/src/lib.rs"
            entries.append(
                {
                    "reason": "compiler-artifact",
                    "package_id": pkg_id,
                    "target": target_obj,
                    "profile": prof,
                    "features": feats,
                    "executable": None,
                    "fresh": fresh,
                }
            )
            bc_flag = f" -C embed-bitcode={embed_bc}" if embed_bc else ""
            xf = f" {extra_flags}" if extra_flags else ""
            if not fresh:
                stderr_lines.append(
                    f"     Running `rustc --crate-name {cname} --crate-type lib "
                    f"-C opt-level={opt_lvl} -C codegen-units={cgu}{bc_flag}{xf} src/lib.rs`"
                )

        reg = CRATES_IO_REGISTRY_SOURCE
        if not omit_bench_common:
            bc_path = bench_common_path_override or f"{checkout_root}/ecosystem-bench/bench-common"
            add_lib(
                f"path+file://{bc_path}#0.0.0",
                "bench-common",
                [],
            )
        if binary == "bench-h1":
            add_lib(
                f"path+file://{checkout_root}/h1-proto#0.0.1",
                "h1-proto",
                ["memspan", "std"],
                src_path=h1_src_path_override,
            )
            add_lib("git+https://github.com/al8n/memspan?rev=3d5ccf1ce453#0.1.3", "memspan", ["std"])
            add_lib(f"{reg}#verilith-http@0.1.0", "verilith-http", ["default", "std"])
            add_lib(f"{reg}#thhp@0.2.0", "thhp", ["default", "std"])
            add_lib(
                f"{reg}#httparse@1.10.1",
                "httparse",
                ["default", "std"],
                opt_lvl=httparse_opt_level,
                fresh=cached_httparse,
                extra_flags=extra_lib_flags,
            )
            add_lib(f"{reg}#simoom-http1@0.2.0", "simoom-http1", ["default", "std"])
            add_lib(f"{reg}#picohttpparser-sys@1.0.0", "picohttpparser-sys", [])
            add_lib(f"{reg}#httpcodec@0.2.3", "httpcodec", ["default", "std"])
            add_lib(f"{reg}#bytecodec@0.4.15", "bytecodec", ["default", "std"])
            add_lib(f"{reg}#trillium-http@1.8.4", "trillium-http", ["parse", "unstable"])
            add_lib(f"{reg}#chunked_transfer@1.5.0", "chunked_transfer", [])
            add_lib(f"{reg}#http@1.6.0", "http", ["default", "std"])
            add_lib(f"{reg}#bytes@1.12.2", "bytes", ["default", "std"])
            add_lib(
                f"{reg}#futures-lite@2.7.0",
                "futures-lite",
                ["default", "std"],
                opt_lvl=futures_lite_opt_level,
                cgu=futures_lite_cgu,
                embed_bc=futures_lite_embed_bitcode,
            )
            entries.append(
                {
                    "reason": "build-script-executed",
                    "package_id": f"{reg}#httparse@1.10.1",
                    "cfgs": ["httparse_simd_neon_intrinsics", "httparse_simd"],
                }
            )
        elif binary == "bench-h1-swar":
            if swar_leak_memspan_artifact:
                add_lib(f"path+file://{checkout_root}/h1-proto#0.0.1", "h1-proto", ["memspan", "std"])
                add_lib("git+https://github.com/al8n/memspan?rev=3d5ccf1ce453#0.1.3", "memspan", ["std"])
            else:
                add_lib(f"path+file://{checkout_root}/h1-proto#0.0.1", "h1-proto", ["std"])
        elif binary == "bench-httparse-scalar":
            add_lib(
                f"{reg}#httparse@1.10.1",
                "httparse",
                ["std"] if scalar_leak_std_artifact else [],
            )
            entries.append(
                {
                    "reason": "build-script-executed",
                    "package_id": f"{reg}#httparse@1.10.1",
                    "cfgs": ["httparse_simd"] if scalar_leak_simd_cfg else [],
                }
            )
        elif binary == "bench-semantics":
            add_lib(f"path+file://{checkout_root}/http-semantics#0.0.1", "http-semantics", ["std"])
            add_lib(f"{reg}#mime@0.3.18", "mime", [])
            add_lib(f"{reg}#mediatype@0.23.0", "mediatype", ["std"])
            add_lib(f"{reg}#httpdate@1.0.4", "httpdate", [])
            add_lib(f"{reg}#multer@3.1.0", "multer", ["default"])
            add_lib(f"{reg}#bytes@1.12.2", "bytes", ["default", "std"])
        elif binary == "bench-qpack":
            add_lib(f"path+file://{checkout_root}/h3-proto#0.0.1", "h3-proto", ["std"])
            add_lib(f"{reg}#h3@0.0.9", "h3", [])
            add_lib(f"{reg}#qpack@0.1.0", "qpack", [])
            add_lib(f"{reg}#bytes@1.12.2", "bytes", ["default", "std"])

        root_pkg_id = f"path+file://{checkout_root}/ecosystem-bench/{binary}#0.0.0"
        add_lib(root_pkg_id, binary, [], src_path=lib_src_path_override)
        lto_flag = f"-C lto={bin_lto}" if bin_lto else ""
        xbf = f" {extra_bin_flags}" if extra_bin_flags else ""
        abs_time_exe = os.path.abspath(time_exe_path)
        abs_alloc_exe = os.path.abspath(alloc_exe_path)
        rec_target_dir = (
            os.path.abspath(target_dir_override)
            if target_dir_override is not None
            else os.path.dirname(abs_time_exe)
        )
        for bname, bpath in ((f"{base}_time", abs_time_exe), (f"{base}_alloc", abs_alloc_exe)):
            entries.append(
                {
                    "reason": "compiler-artifact",
                    "package_id": root_pkg_id,
                    "target": {
                        "kind": ["bin"],
                        "name": bname,
                        "src_path": f"{checkout_root}/ecosystem-bench/{binary}/src/bin/{bname}.rs",
                    },
                    "profile": rel_prof,
                    "features": [],
                    "executable": bpath,
                    "fresh": False,
                }
            )
            stderr_lines.append(
                f"     Running `rustc --crate-name {bname} --crate-type bin "
                f"-C opt-level=3 {lto_flag} -C codegen-units={bin_cgu}{xbf} src/bin/{bname}.rs`"
            )
        if extra_jsonl_entry is not None:
            entries.append(extra_jsonl_entry)
        entries.append({"reason": "build-finished", "success": True})
        with open(log_path, "w", encoding="utf-8") as fh:
            for item in entries:
                fh.write(json.dumps(item) + "\n")
        with open(stderr_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(stderr_lines) + "\n")
        record = {
            "schema_version": BUILD_RECORD_SCHEMA_VERSION,
            "binary": binary,
            "target_dir": rec_target_dir,
            "time_exe_path": abs_time_exe,
            "alloc_exe_path": abs_alloc_exe,
            "build_log_path": os.path.abspath(log_path),
            "build_stderr_path": os.path.abspath(stderr_path),
            "build_log_sha256": sha256_file(log_path, "selftest build log"),
            "build_stderr_sha256": sha256_file(stderr_path, "selftest build stderr"),
            "tree_sha256": sha256_file(tree_path, "selftest tree"),
            "lockfile_sha256": sha256_file(lock_path, "selftest lock"),
            "manifest_sha256": sha256_file(manifest_path, "selftest manifest"),
            "time_exe_sha256": sha256_file(abs_time_exe, "selftest time exe"),
            "alloc_exe_sha256": sha256_file(abs_alloc_exe, "selftest alloc exe"),
        }
        with open(rec_path, "w", encoding="utf-8") as fh:
            json.dump(record, fh, indent=2, allow_nan=False)
            fh.write("\n")
        return rec_path

    def make_build(
        binary: str,
        host: dict[str, str],
        lock_path: str,
        manifest_path: str,
        exe_path: str,
        *,
        profile: str = "release",
        opt_level: str = "3",
        debug_assertions: bool = False,
        target_features: str | None = None,
        memspan_tier: str | None = None,
        source_sha256: str = valid_source_sha,
        git_dirty: bool = False,
        httparse_backend: str | None = None,
    ) -> dict[str, Any]:
        if host["os"] == "macos":
            target = f"{host['arch']}-apple-darwin"
            tf = "aes,crc,neon" if target_features is None else target_features
        elif host["arch"] == "aarch64":
            target = "aarch64-unknown-linux-gnu"
            tf = "neon" if target_features is None else target_features
        else:
            target = "x86_64-unknown-linux-gnu"
            tf = "fxsr,sse,sse2" if target_features is None else target_features
        ms_tier = (
            (host["best_isa"] if binary == "bench-h1" else "none")
            if memspan_tier is None
            else memspan_tier
        )
        hp_back = (
            ("std" if binary == "bench-h1" else ("no_std" if binary == "bench-httparse-scalar" else "none"))
            if httparse_backend is None
            else httparse_backend
        )
        return {
            "profile": profile,
            "opt_level": opt_level,
            "debug_assertions": debug_assertions,
            "target": target,
            "target_features": tf,
            "lockfile_sha256": sha256_file(lock_path, "selftest lock"),
            "manifest_sha256": sha256_file(manifest_path, "selftest manifest"),
            "source_sha256": source_sha256,
            "git_dirty": git_dirty,
            "crate_features": "",
            "memspan_tier": ms_tier,
            "httparse_backend": hp_back,
            "exe_sha256": sha256_file(exe_path, "selftest exe"),
        }

    def write_canonical_tree(
        out_path: str,
        binary: str,
        *,
        checkout_root: str = "/repo",
        swar_leak_memspan: bool = False,
        scalar_leak_std: bool = False,
        pico_leak_sse4: bool = False,
        memspan_feats: str = "std",
        h1_proto_path_override: str | None = None,
        bench_common_path_override: str | None = None,
        extra_line: str | None = None,
        include_bench_common: bool = True,
    ) -> str:
        h1_path = h1_proto_path_override or f"{checkout_root}/h1-proto"
        bc_path = bench_common_path_override or f"{checkout_root}/ecosystem-bench/bench-common"
        lines = [f"{binary} v0.0.0 ({checkout_root}/ecosystem-bench/{binary}) | "]
        if include_bench_common:
            lines.append(f"bench-common v0.0.0 ({bc_path}) | ")
        if extra_line:
            lines.append(extra_line)
        if binary == "bench-h1":
            pico_f = "default,sse4" if pico_leak_sse4 else ""
            lines.extend([
                f"h1-proto v0.0.1 ({h1_path}) | memspan,std",
                f"memspan v0.1.3 (https://github.com/al8n/memspan?rev=3d5ccf1ce453#3d5ccf1ce4539c67) | {memspan_feats}",
                "verilith-http v0.1.0 | default,std",
                "thhp v0.2.0 | default,std",
                "httparse v1.10.1 | default,std",
                "simoom-http1 v0.2.0 | default,std",
                f"picohttpparser-sys v1.0.0 | {pico_f}",
                "httpcodec v0.2.3 | default,std",
                "bytecodec v0.4.15 | default,std",
                "trillium-http v1.8.4 | parse,unstable",
                "chunked_transfer v1.5.0 | ",
                "http v1.6.0 | default,std",
                "bytes v1.12.2 | default,std (*)",
                "futures-lite v2.7.0 | default,std",
            ])
        elif binary == "bench-h1-swar":
            if swar_leak_memspan:
                lines.append(f"h1-proto v0.0.1 ({h1_path}) | memspan,std")
                lines.append("memspan v0.1.3 (https://github.com/al8n/memspan?rev=3d5ccf1ce453#3d5ccf1ce4539c67) | std")
            else:
                lines.append(f"h1-proto v0.0.1 ({h1_path}) | std")
        elif binary == "bench-httparse-scalar":
            lines.append(f"httparse v1.10.1 | {'std' if scalar_leak_std else ''}")
        elif binary == "bench-semantics":
            lines.extend([
                f"http-semantics v0.0.1 ({checkout_root}/http-semantics) | std",
                "mime v0.3.18 | ",
                "mediatype v0.23.0 | std",
                "httpdate v1.0.4 | ",
                "multer v3.1.0 | default",
                "bytes v1.12.2 | default,std",
            ])
        elif binary == "bench-qpack":
            lines.extend([
                f"h3-proto v0.0.1 ({checkout_root}/h3-proto) | std",
                "h3 v0.0.9 | ",
                "qpack v0.1.0 | ",
                "bytes v1.12.2 | default,std",
            ])
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        return out_path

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
        input_bytes: int = 4096,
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
        good_manifest = os.path.join(tmp, "Cargo.toml")
        with open(good_manifest, "w", encoding="utf-8") as fh:
            fh.write(
                '[workspace.dependencies]\n'
                f'memspan = {{ git = "https://github.com/al8n/memspan", rev = "{valid_memspan_rev}", default-features = false }}\n'
            )
        wrong_manifest = os.path.join(tmp, "Cargo_wrong.toml")
        with open(wrong_manifest, "w", encoding="utf-8") as fh:
            fh.write(
                '[workspace.dependencies]\n'
                'memspan = { git = "https://github.com/al8n/memspan", rev = "ffffffffffff", default-features = false }\n'
            )
        floating_manifest = os.path.join(tmp, "Cargo_floating.toml")
        with open(floating_manifest, "w", encoding="utf-8") as fh:
            fh.write(
                '[workspace.dependencies]\n'
                'memspan = { git = "https://github.com/al8n/memspan", branch = "main" }\n'
            )
        path_manifest = os.path.join(tmp, "Cargo_path.toml")
        with open(path_manifest, "w", encoding="utf-8") as fh:
            fh.write('[workspace.dependencies]\nmemspan = { path = "../memspan" }\n')
        exact_manifest = os.path.join(tmp, "Cargo_exact.toml")
        with open(exact_manifest, "w", encoding="utf-8") as fh:
            fh.write('[workspace.dependencies]\nmemspan = "=0.1.3"\n')
        bad_req_manifest = os.path.join(tmp, "Cargo_badreq.toml")
        with open(bad_req_manifest, "w", encoding="utf-8") as fh:
            fh.write('[workspace.dependencies]\nmemspan = ">=0.1.3, <0.2"\n')

        lock_h1 = write_canonical_lock(os.path.join(tmp, "h1.lock"), "bench-h1")
        lock_swar = write_canonical_lock(os.path.join(tmp, "swar.lock"), "bench-h1-swar")
        lock_scalar = write_canonical_lock(os.path.join(tmp, "scalar.lock"), "bench-httparse-scalar")
        lock_sem = write_canonical_lock(os.path.join(tmp, "sem.lock"), "bench-semantics")

        man_h1 = write_canonical_manifest(os.path.join(tmp, "h1.toml"), "bench-h1")
        man_swar = write_canonical_manifest(os.path.join(tmp, "swar.toml"), "bench-h1-swar")
        man_scalar = write_canonical_manifest(os.path.join(tmp, "scalar.toml"), "bench-httparse-scalar")
        man_sem = write_canonical_manifest(os.path.join(tmp, "sem.toml"), "bench-semantics")

        tree_h1 = write_canonical_tree(os.path.join(tmp, "h1.tree"), "bench-h1")
        tree_swar = write_canonical_tree(os.path.join(tmp, "swar.tree"), "bench-h1-swar")
        tree_scalar = write_canonical_tree(os.path.join(tmp, "scalar.tree"), "bench-httparse-scalar")
        tree_sem = write_canonical_tree(os.path.join(tmp, "sem.tree"), "bench-semantics")

        exe_time_map = {
            b: write_dummy_exe(os.path.join(tmp, f"{b}_time.bin"), f"{b}:time")
            for b in ("bench-h1", "bench-h1-swar", "bench-httparse-scalar", "bench-semantics")
        }
        exe_alloc_map = {
            b: write_dummy_exe(os.path.join(tmp, f"{b}_alloc.bin"), f"{b}:alloc")
            for b in ("bench-h1", "bench-h1-swar", "bench-httparse-scalar", "bench-semantics")
        }
        rec_h1 = write_canonical_build_record(
            os.path.join(tmp, "h1"), "bench-h1", exe_time_map["bench-h1"], exe_alloc_map["bench-h1"], tree_h1, lock_h1, man_h1
        )
        rec_swar = write_canonical_build_record(
            os.path.join(tmp, "swar"), "bench-h1-swar", exe_time_map["bench-h1-swar"], exe_alloc_map["bench-h1-swar"], tree_swar, lock_swar, man_swar
        )
        rec_scalar = write_canonical_build_record(
            os.path.join(tmp, "scalar"), "bench-httparse-scalar", exe_time_map["bench-httparse-scalar"], exe_alloc_map["bench-httparse-scalar"], tree_scalar, lock_scalar, man_scalar
        )
        rec_sem = write_canonical_build_record(
            os.path.join(tmp, "sem"), "bench-semantics", exe_time_map["bench-semantics"], exe_alloc_map["bench-semantics"], tree_sem, lock_sem, man_sem
        )

        def build_2a_rows(
            binary: str,
            rids: list[int],
            *,
            fulmar_chunk_ns: float = 110.0,
            fulmar_sz_ns: float = 120.0,
            simoom_ns: float = 140.0,
            scalar_sz_ns: float = 100.0,
            fulmar_iters: int = 500_000,
            simoom_iters: int = 500_000,
        ) -> list[dict[str, Any]]:
            n = len(rids)
            if binary == "bench-h1":
                return [
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_raw_body", "fulmar", "h1-proto parse_chunk + parse_chunk_trailers_into (memspan)",
                        [fulmar_chunk_ns] * n, round_ids=rids, iters_each=fulmar_iters,
                        is_fulmar=True, variant="memspan_stateless_chunked",
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_size_line", "fulmar", "h1-proto parse_chunk_size (memspan)",
                        [fulmar_sz_ns] * n, round_ids=rids, is_fulmar=True, variant="memspan_chunk_size",
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_full_request", "fulmar", "h1-proto Connection::handle head+chunked (memspan)",
                        [250.0] * n, round_ids=rids, is_fulmar=True, variant="memspan",
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_size_line", "httparse", "httparse::parse_chunk_size (default binary)",
                        [130.0] * n, round_ids=rids,
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_raw_body_copy", "picohttpparser-sys", "picohttpparser-sys phr_decode_chunked (incl memcpy)",
                        [300.0] * n, round_ids=rids,
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_raw_body", "simoom-http1", "simoom-http1 BodyDecoder::chunked",
                        [simoom_ns] * n, round_ids=rids, iters_each=simoom_iters,
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_raw_body_copy", "verilith-http", "verilith-http ChunkedDecoder (incl memcpy)",
                        [310.0] * n, round_ids=rids,
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_raw_body_copy", "chunked_transfer", "chunked_transfer::Decoder",
                        [320.0] * n, round_ids=rids,
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_full_request_owned", "httpcodec", "httpcodec BodyDecoder (alloc Vec)",
                        [500.0] * n, round_ids=rids,
                    ),
                ]
            if binary == "bench-h1-swar":
                return [
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_raw_body", "fulmar", "h1-proto parse_chunk + parse_chunk_trailers_into (SWAR)",
                        [115.0] * n, round_ids=rids, is_fulmar=True, variant="swar_stateless_chunked",
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_size_line", "fulmar", "h1-proto parse_chunk_size (SWAR)",
                        [125.0] * n, round_ids=rids, is_fulmar=True, variant="swar_chunk_size",
                    ),
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_full_request", "fulmar", "h1-proto Connection::handle head+chunked (SWAR)",
                        [260.0] * n, round_ids=rids, is_fulmar=True, variant="swar",
                    ),
                ]
            if binary == "bench-httparse-scalar":
                return [
                    make_time_row(
                        "suite2", "2a_chunked_4k", "2a. Chunked 4 KiB (64x64 B)",
                        "chunked_size_line", "httparse", "httparse::parse_chunk_size scalar/SWAR (no_std)",
                        [scalar_sz_ns] * n, round_ids=rids,
                    )
                ]
            return []

        def write_2a_slot(
            name: str,
            host: dict[str, str],
            *,
            include_scalar: bool = True,
            include_empty_sem: bool = False,
            split_rounds: bool = False,
            with_locks: bool = True,
            with_trees: bool = True,
            with_manifests: bool = True,
            with_build_records: bool = True,
            manifest: str | None = good_manifest,
            h1_lock: str = lock_h1,
            h1_embedded_lock: str | None = None,
            h1_man: str = man_h1,
            swar_tree: str = tree_swar,
            h1_tree: str = tree_h1,
            scalar_tree: str = tree_scalar,
            sem_tree: str = tree_sem,
            h1_rec: str = rec_h1,
            swar_rec: str = rec_swar,
            scalar_rec: str = rec_scalar,
            sem_rec: str = rec_sem,
            h1_decl_override: dict[str, str] | None = None,
            h1_build_override: dict[str, Any] | None = None,
            h1_alloc_build_override: dict[str, Any] | None = None,
            scalar_build_override: dict[str, Any] | None = None,
            all_git_dirty: bool = False,
            fulmar_chunk_ns: float = 110.0,
            simoom_ns: float = 140.0,
            fulmar_iters: int = 500_000,
            simoom_iters: int = 500_000,
            simoom_allocs: float = 0.0,
        ) -> tuple[str, list[str], list[str], list[str], list[str]]:
            bins = ["bench-h1", "bench-h1-swar"]
            if include_scalar:
                bins.append("bench-httparse-scalar")
            if include_empty_sem:
                bins.append("bench-semantics")
            lock_map = {
                "bench-h1": h1_lock,
                "bench-h1-swar": lock_swar,
                "bench-httparse-scalar": lock_scalar,
                "bench-semantics": lock_sem,
            }
            man_map = {
                "bench-h1": h1_man,
                "bench-h1-swar": man_swar,
                "bench-httparse-scalar": man_scalar,
                "bench-semantics": man_sem,
            }
            tree_map = {
                "bench-h1": h1_tree,
                "bench-h1-swar": swar_tree,
                "bench-httparse-scalar": scalar_tree,
                "bench-semantics": sem_tree,
            }
            rec_map = {
                "bench-h1": h1_rec,
                "bench-h1-swar": swar_rec,
                "bench-httparse-scalar": scalar_rec,
                "bench-semantics": sem_rec,
            }
            tfs: list[str] = []
            afs: list[str] = []
            locks: list[str] = []
            trees: list[str] = []
            mans: list[str] = []
            recs: list[str] = []
            for b in bins:
                cv = h1_decl_override if (b == "bench-h1" and h1_decl_override is not None) else canonical_declared(b)
                emb_lock = h1_embedded_lock if (b == "bench-h1" and h1_embedded_lock is not None) else lock_map[b]
                binfo = make_build(
                    b, host, emb_lock, man_map[b], exe_time_map[b], git_dirty=all_git_dirty
                )
                if b == "bench-h1" and h1_build_override is not None:
                    binfo.update(h1_build_override)
                if b == "bench-httparse-scalar" and scalar_build_override is not None:
                    binfo.update(scalar_build_override)
                alloc_binfo = make_build(
                    b, host, emb_lock, man_map[b], exe_alloc_map[b], git_dirty=all_git_dirty
                )
                if b == "bench-h1" and h1_build_override is not None:
                    alloc_binfo.update({k: v for k, v in h1_build_override.items() if k != "exe_sha256"})
                if b == "bench-h1" and h1_alloc_build_override is not None:
                    alloc_binfo.update(h1_alloc_build_override)
                if b == "bench-httparse-scalar" and scalar_build_override is not None:
                    alloc_binfo.update({k: v for k, v in scalar_build_override.items() if k != "exe_sha256"})
                if split_rounds:
                    for ri in range(3):
                        tf = os.path.join(tmp, f"{name}_{b}_t_{ri}.json")
                        rows = build_2a_rows(
                            b, [ri],
                            fulmar_chunk_ns=fulmar_chunk_ns, simoom_ns=simoom_ns,
                            fulmar_iters=fulmar_iters, simoom_iters=simoom_iters,
                        )
                        with open(tf, "w", encoding="utf-8") as fh:
                            json.dump(
                                {
                                    "schema_version": BINARY_SCHEMA_VERSION, "binary": b, "mode": "time",
                                    "host": host, "build": binfo, "crate_versions": cv, "suites_filter": "2a",
                                    "round_seed": ri, "requested_rounds": 1, "rows": rows,
                                },
                                fh, allow_nan=False,
                            )
                        tfs.append(tf)
                else:
                    tf = os.path.join(tmp, f"{name}_{b}_t_0.json")
                    rows = build_2a_rows(
                        b, [0, 1, 2],
                        fulmar_chunk_ns=fulmar_chunk_ns, simoom_ns=simoom_ns,
                        fulmar_iters=fulmar_iters, simoom_iters=simoom_iters,
                    )
                    with open(tf, "w", encoding="utf-8") as fh:
                        json.dump(
                            {
                                "schema_version": BINARY_SCHEMA_VERSION, "binary": b, "mode": "time",
                                "host": host, "build": binfo, "crate_versions": cv, "suites_filter": "2a",
                                "round_seed": 0, "requested_rounds": 3, "rows": rows,
                            },
                            fh, allow_nan=False,
                        )
                    tfs.append(tf)
                af = os.path.join(tmp, f"{name}_{b}_a.json")
                arows = [
                    make_alloc_row(
                        r["suite_id"], r["workload_id"], r["operation_group"],
                        r["contender_id"], r["implementation"],
                        allocs=simoom_allocs if r["contender_id"] == "simoom-http1" else 0.0,
                        bpo=(64.0 * simoom_allocs) if r["contender_id"] == "simoom-http1" else 0.0,
                        peak=(64 if simoom_allocs > 0.0 and r["contender_id"] == "simoom-http1" else 0),
                    )
                    for r in build_2a_rows(b, [0])
                ]
                with open(af, "w", encoding="utf-8") as fh:
                    json.dump(
                        {
                            "schema_version": BINARY_SCHEMA_VERSION, "binary": b, "mode": "alloc",
                            "host": host, "build": alloc_binfo, "crate_versions": cv, "suites_filter": "2a", "rows": arows,
                        },
                        fh, allow_nan=False,
                    )
                afs.append(af)
                if with_locks:
                    locks.append(f"{b}={lock_map[b]}")
                if with_trees:
                    trees.append(f"{b}={tree_map[b]}")
                if with_manifests:
                    mans.append(f"{b}={man_map[b]}")
                if with_build_records:
                    recs.append(f"{b}={rec_map[b]}")
            out_s = os.path.join(tmp, f"slot_{name}.json")
            combine_slot(
                tfs, afs, locks, out_s,
                expected_rounds=3,
                workspace_manifest=manifest if (with_locks and with_trees and with_manifests and with_build_records) else None,
                feature_tree_specs=trees,
                manifest_specs=mans,
                build_record_specs=recs,
            )
            return out_s, tfs, afs, locks, trees

        # 1. Manifest + lockfile + feature-tree verified canonical Suite 2a run (with optional memspan in SWAR Cargo.lock) scores 1/2 #1!
        s_full, t_full, a_full, _, _ = write_2a_slot(
            "full",
            make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-1"),
            include_scalar=True, include_empty_sem=True, split_rounds=True,
        )
        loaded_full = load_slot(s_full, expected_rounds=3, workspace_manifest=good_manifest)
        assert loaded_full["provenance_verified"] is True
        assert loaded_full["filtered_out_binaries"] == ["bench-semantics"]
        md_full = render_markdown(merge_slots([loaded_full]))
        assert "0.00 allocs/op" in md_full
        assert "| **Ecosystem #1 Score** | **1/2 #1** |" in md_full, md_full
        assert "vs `115.00`" in md_full
        print("  ok: fully verified canonical Suite 2a run combines, loads, and scores 1/2 #1")

        # 2. Unknown/unverified-build git_sha or rustc_version disqualifies verified status (R12 #4 + R13 #4)!
        for unk_label, unk_host in [
            ("unknown git_sha", make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-ug", sha="unknown")),
            ("unverified-build git_sha", make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-ubg", sha="unverified-build")),
            ("unknown rustc_version", make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-ur", rustc="unknown")),
            ("unverified-build rustc_version", make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-ubr", rustc="unverified-build")),
        ]:
            s_unk, _, _, _, _ = write_2a_slot(unk_label.replace(" ", "_").replace("-", "_"), unk_host)
            ld_unk = load_slot(s_unk, expected_rounds=3, workspace_manifest=good_manifest)
            assert ld_unk["provenance_verified"] is False, f"{unk_label} must not be verified"
            md_unk = render_markdown(merge_slots([ld_unk]))
            assert "| **Ecosystem #1 Score** | **0/0 #1** |" in md_unk
            assert "unverified provenance" in md_unk
        print("  ok: unknown or unverified-build git_sha / rustc_version withholds competitive scores and A/B ratios")

        # 3. Active memspan in bench-h1-swar, std in bench-httparse-scalar, sse4 in Pico, or altered backend declaration MUST fail (R12 #2)!
        bad_tree_swar = write_canonical_tree(os.path.join(tmp, "swar_bad.tree"), "bench-h1-swar", swar_leak_memspan=True)
        bad_tree_scalar = write_canonical_tree(os.path.join(tmp, "scalar_bad.tree"), "bench-httparse-scalar", scalar_leak_std=True)
        bad_tree_pico = write_canonical_tree(os.path.join(tmp, "pico_bad.tree"), "bench-h1", pico_leak_sse4=True)
        expect_fail(
            "bench-h1-swar active memspan rejected in combine_slot",
            lambda: write_2a_slot("bad_swar_tree", make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-bs"), swar_tree=bad_tree_swar),
        )
        expect_fail(
            "bench-httparse-scalar std feature rejected in combine_slot",
            lambda: write_2a_slot("bad_scalar_tree", make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-bsc"), scalar_tree=bad_tree_scalar),
        )
        expect_fail(
            "bench-h1 picohttpparser-sys sse4 feature rejected in combine_slot",
            lambda: write_2a_slot("bad_pico_tree", make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-bp"), h1_tree=bad_tree_pico),
        )
        # Tampered slot JSON adding memspan to bench-h1-swar active_features rejected in load_slot!
        bad_swar_slot = os.path.join(tmp, "bad_swar_slot.json")
        with open(s_full, encoding="utf-8") as fh:
            bsj = json.load(fh)
        bsj["binary_versions"]["bench-h1-swar"]["active_features"]["memspan"] = {
            "version": "0.1.3",
            "source": f"git:https://github.com/al8n/memspan#{valid_memspan_rev[:16]}",
            "features": ["std"],
        }
        bsj["binary_versions"]["bench-h1-swar"]["feature_tree_sha256"] = compute_feature_tree_sha256(
            bsj["binary_versions"]["bench-h1-swar"]["active_features"]
        )
        with open(bad_swar_slot, "w", encoding="utf-8") as fh:
            json.dump(bsj, fh)
        expect_fail("tampered bench-h1-swar active_features with memspan rejected in load_slot", lambda: load_slot(bad_swar_slot))

        # ANSI escape codes, stale git rev, or local path substitution in feature tree MUST fail (R13 #1 + #3)!
        ansi_tree = os.path.join(tmp, "ansi.tree")
        with open(tree_h1, encoding="utf-8") as fh:
            ansi_text = fh.read().replace("(*)", "\x1b[1m(*)\x1b[0m")
        with open(ansi_tree, "w", encoding="utf-8") as fh:
            fh.write(ansi_text)
        expect_fail(
            "ANSI colored cargo tree output rejected",
            lambda: write_2a_slot("ansi_tree", make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-an"), h1_tree=ansi_tree),
        )
        stale_rev_tree = os.path.join(tmp, "stale_rev.tree")
        with open(tree_h1, encoding="utf-8") as fh:
            stale_text = fh.read().replace("3d5ccf1ce4539c67", "9642008a00000000")
        with open(stale_rev_tree, "w", encoding="utf-8") as fh:
            fh.write(stale_text)
        expect_fail(
            "stale git rev #9642008a in feature tree against 3d5ccf1c lockfile rejected",
            lambda: write_2a_slot("stale_tree", make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-st"), h1_tree=stale_rev_tree),
        )
        local_ms_tree = os.path.join(tmp, "local_ms.tree")
        with open(tree_h1, encoding="utf-8") as fh:
            local_text = fh.read().replace(
                "(https://github.com/al8n/memspan?rev=3d5ccf1ce453#3d5ccf1ce4539c67)",
                "(/tmp/local-memspan)",
            )
        with open(local_ms_tree, "w", encoding="utf-8") as fh:
            fh.write(local_text)
        expect_fail(
            "local path memspan in feature tree against git lockfile rejected",
            lambda: write_2a_slot("local_tree", make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-lt"), h1_tree=local_ms_tree),
        )
        # Tampered slot JSON swapping memspan source rev in active_features rejected in load_slot!
        bad_src_slot = os.path.join(tmp, "bad_src_slot.json")
        with open(s_full, encoding="utf-8") as fh:
            bss = json.load(fh)
        bss["binary_versions"]["bench-h1"]["active_features"]["memspan"]["source"] = "git:https://github.com/al8n/memspan#9642008a"
        bss["binary_versions"]["bench-h1"]["feature_tree_sha256"] = compute_feature_tree_sha256(
            bss["binary_versions"]["bench-h1"]["active_features"]
        )
        with open(bad_src_slot, "w", encoding="utf-8") as fh:
            json.dump(bss, fh)
        expect_fail("tampered memspan rev in slot active_features rejected in load_slot", lambda: load_slot(bad_src_slot, workspace_manifest=good_manifest))

        bad_decl = canonical_declared("bench-h1")
        bad_decl["picohttpparser-sys"] = "1.0.0 (sse4.2)"
        expect_fail(
            "contradictory Pico backend declaration rejected",
            lambda: write_2a_slot("bad_pico_decl", make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-pd"), h1_decl_override=bad_decl),
        )

        # 4. Unsupported memspan manifest specs (path, branch, unparseable req, wrong registry, exact mismatch) MUST fail (R12 #3)!
        expect_fail("path-only memspan manifest rejected", lambda: parse_workspace_memspan_spec(path_manifest))
        expect_fail("floating git branch memspan manifest rejected", lambda: parse_workspace_memspan_spec(floating_manifest))
        expect_fail("unparseable memspan version req rejected", lambda: parse_workspace_memspan_spec(bad_req_manifest))
        expect_fail(
            "path-only memspan spec dict rejected in validate_memspan_resolution",
            lambda: validate_memspan_resolution(f"0.1.3 ({valid_memspan_src})", {"path": "../memspan"}, "selftest-path"),
        )
        exact_spec = parse_workspace_memspan_spec(exact_manifest)
        validate_memspan_resolution(
            f"0.1.3 ({CRATES_IO_REGISTRY_SOURCE}; sha256:{chk('a')})",
            exact_spec,
            "selftest-exact-ok",
        )
        expect_fail(
            "exact =0.1.3 rejecting 5.0.0 from crates.io",
            lambda: validate_memspan_resolution(
                f"5.0.0 ({CRATES_IO_REGISTRY_SOURCE}; sha256:{chk('a')})", exact_spec, "selftest-exact-5"
            ),
        )
        expect_fail(
            "published memspan rejecting alternate registry",
            lambda: validate_memspan_resolution(
                f"0.1.3 (registry+https://other.example/index; sha256:{chk('a')})", exact_spec, "selftest-alt-reg"
            ),
        )

        # 5. Allocating non-floor row inside zero-alloc headline group withholds ranking (R12 #1)!
        s_alloc_viol, _, _, _, _ = write_2a_slot(
            "alloc_viol",
            make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-av"),
            simoom_allocs=1.0,
        )
        m_av = merge_slots([load_slot(s_alloc_viol, expected_rounds=3, workspace_manifest=good_manifest)])
        ev_av = evaluate_group(m_av["groups"][0]["workloads"]["suite2::2a_chunked_4k::chunked_raw_body"], provenance_verified=True)
        assert not ev_av["alloc_contract_ok"] and not ev_av["ranking_complete"] and not ev_av["fulmar_wins"]
        md_av = render_markdown(m_av)
        assert "allocating row in zero-alloc group" in md_av
        print("  ok: allocating row inside zero-alloc headline group withholds competitive ranking")

        # 6. Omitting --workspace-manifest or --feature-tree withholds competitive scores & A/B ratios!
        loaded_unver = load_slot(s_full, expected_rounds=3, workspace_manifest=None)
        assert loaded_unver["provenance_verified"] is False
        assert "| **Ecosystem #1 Score** | **0/0 #1** |" in render_markdown(merge_slots([loaded_unver]))
        s_notree, _, _, _, _ = write_2a_slot(
            "notree",
            make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-nt"),
            with_trees=False, with_build_records=False, manifest=None,
        )
        assert load_slot(s_notree, expected_rounds=3)["provenance_verified"] is False
        expect_fail(
            "missing feature-tree provenance rejected under --workspace-manifest",
            lambda: load_slot(s_notree, expected_rounds=3, workspace_manifest=good_manifest),
        )
        print("  ok: unverified provenance / missing manifest or feature tree withholds scores")

        # 7. Omitting bench-httparse-scalar withholds Suite 2a size-line rank instead of flipping 1/2 -> 2/2!
        s_omit, _, _, _, _ = write_2a_slot(
            "omit_scalar",
            make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-om"),
            include_scalar=False,
        )
        m_omit = merge_slots([load_slot(s_omit, expected_rounds=3, workspace_manifest=good_manifest)])
        ev_sz = evaluate_group(m_omit["groups"][0]["workloads"]["suite2::2a_chunked_4k::chunked_size_line"], provenance_verified=True)
        assert not ev_sz["participants_complete"] and not ev_sz["ranking_complete"]
        assert "| **Ecosystem #1 Score** | **1/1 #1** |" in render_markdown(m_omit)

        # 8. Unregistered binary rejected & unknown operation group ineligible for ranking!
        bad_bin_t = os.path.join(tmp, "unreg_t.json")
        bad_bin_a = os.path.join(tmp, "unreg_a.json")
        with open(t_full[0], encoding="utf-8") as fh:
            ut = json.load(fh)
        ut["binary"] = "bench-custom"
        ut["requested_rounds"] = 3
        ut["rows"] = build_2a_rows("bench-h1", [0, 1, 2])
        with open(bad_bin_t, "w", encoding="utf-8") as fh:
            json.dump(ut, fh)
        with open(a_full[0], encoding="utf-8") as fh:
            ua = json.load(fh)
        ua["binary"] = "bench-custom"
        with open(bad_bin_a, "w", encoding="utf-8") as fh:
            json.dump(ua, fh)
        expect_fail(
            "unregistered binary rejected in combine_slot",
            lambda: combine_slot([bad_bin_t], [bad_bin_a], [], os.path.join(tmp, "fail_unreg.json"), expected_rounds=3),
        )
        ev_unk = evaluate_group(
            [
                dict(make_time_row("suite2", "2a_chunked_4k", "2a", "chunked_size_line_custom", "fulmar", "f", [100.0] * 3, is_fulmar=True), binary="bench-h1", allocs_per_op=0.0, bytes_per_op=0.0, peak_bytes=0),
                dict(make_time_row("suite2", "2a_chunked_4k", "2a", "chunked_size_line_custom", "httparse", "h", [120.0] * 3), binary="bench-h1", allocs_per_op=0.0, bytes_per_op=0.0, peak_bytes=0),
            ],
            provenance_verified=True,
        )
        assert not ev_unk["known_roster"] and not ev_unk["ranking_complete"] and not ev_unk["fulmar_wins"]

        # 9. Missing scored competitor from declared+lockfile & transitive dep diff via lock_graph_sha256!
        lock_no_simoom = write_canonical_lock(os.path.join(tmp, "h1_no_simoom.lock"), "bench-h1", omit_pkgs={"simoom-http1"})
        decl_no_simoom = canonical_declared("bench-h1")
        del decl_no_simoom["simoom-http1"]
        expect_fail(
            "bench-h1 omitting simoom-http1 rejected",
            lambda: write_2a_slot("no_simoom", make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-ns"), h1_lock=lock_no_simoom, h1_decl_override=decl_no_simoom),
        )
        lock_tr_a = write_canonical_lock(os.path.join(tmp, "tr_a.lock"), "bench-h1", extra_pkg=("simoom-sys", "0.2.0", CRATES_IO_REGISTRY_SOURCE, chk("c")))
        lock_tr_b = write_canonical_lock(os.path.join(tmp, "tr_b.lock"), "bench-h1", extra_pkg=("simoom-sys", "0.2.1", CRATES_IO_REGISTRY_SOURCE, chk("d")))
        rec_tr_a = write_canonical_build_record(os.path.join(tmp, "tr_a"), "bench-h1", exe_time_map["bench-h1"], exe_alloc_map["bench-h1"], tree_h1, lock_tr_a, man_h1)
        rec_tr_b = write_canonical_build_record(os.path.join(tmp, "tr_b"), "bench-h1", exe_time_map["bench-h1"], exe_alloc_map["bench-h1"], tree_h1, lock_tr_b, man_h1)
        s_tra, _, _, _, _ = write_2a_slot("tra", make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-t1"), h1_lock=lock_tr_a, h1_rec=rec_tr_a)
        s_trb, _, _, _, _ = write_2a_slot("trb", make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-t2"), h1_lock=lock_tr_b, h1_rec=rec_tr_b)
        expect_fail(
            "conflicting transitive simoom-sys dep across slots via lock_graph_sha256",
            lambda: merge_slots([load_slot(s_tra, workspace_manifest=good_manifest), load_slot(s_trb, workspace_manifest=good_manifest)]),
        )

        # 10. Exact timing consistency, sub-floor withholding, CPU grouping, schema/ISA/host/checksum checks!
        h_a = make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-a")
        s_a, t_a, a_a, _, _ = write_2a_slot("a", h_a)
        forged_199 = os.path.join(tmp, "forged_199.json")
        with open(s_a, encoding="utf-8") as fh:
            f99 = json.load(fh)
        f99["rows"][0]["round_ns"] = [99.9980] * 3
        f99["rows"][0]["round_iters"] = [200_000] * 3
        f99["rows"][0]["iters_per_round"] = 200_000
        f99["rows"][0]["round_elapsed_ns"] = [19_999_600] * 3
        f99["rows"][0]["round_ms"] = [20.000] * 3
        f99["rows"][0]["min_round_ms"] = 20.000
        f99["rows"][0]["target_met"] = True
        f99["rows"][0]["median_ns"] = 99.9980
        f99["rows"][0]["min_ns"] = 99.9980
        f99["rows"][0]["max_ns"] = 99.9980
        f99["rows"][0]["mean_ns"] = 99.9980
        f99["rows"][0]["throughput_mib_s"] = round(compute_throughput(4096, 99.9980, "test"), 2)
        with open(forged_199, "w", encoding="utf-8") as fh:
            json.dump(f99, fh)
        expect_fail("impossible target_met=true on 19,999,600 ns batch", lambda: load_slot(forged_199))

        s_short, _, _, _, _ = write_2a_slot("short_fulmar", make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-sf"), fulmar_chunk_ns=10.0, fulmar_iters=1000)
        m_short = merge_slots([load_slot(s_short, expected_rounds=3, workspace_manifest=good_manifest)])
        assert not evaluate_group(m_short["groups"][0]["workloads"]["suite2::2a_chunked_4k::chunked_raw_body"], provenance_verified=True)["ranking_complete"]

        v3_sorted = ",".join(sorted(X86_64_V3_FEATURES))
        h_vaes_y = make_host("linux", "x86_64", "INTEL(R) XEON(R) PLATINUM 8573C", "avx512", "x86_64-v1", isa_features=",".join(sorted(X86_64_KNOWN_FEATURES)))
        h_vaes_n = make_host("linux", "x86_64", "INTEL(R) XEON(R) PLATINUM 8573C", "avx2", "x86_64-v2", isa_features=",".join(sorted(X86_64_KNOWN_FEATURES - {"vaes"})))
        m_vaes = merge_slots([
            load_slot(write_2a_slot("vy", h_vaes_y)[0], workspace_manifest=good_manifest),
            load_slot(write_2a_slot("vn", h_vaes_n)[0], workspace_manifest=good_manifest),
        ])
        assert m_vaes["distinct_cpu_models"] == 2

        quoted_path_manifest = os.path.join(tmp, "Cargo_qpath.toml")
        with open(quoted_path_manifest, "w", encoding="utf-8") as fh:
            fh.write('[workspace.dependencies]\nmemspan = { version = "0.1.3", "path" = "../memspan" }\n')
        expect_fail("quoted path key alongside version rejected", lambda: parse_workspace_memspan_spec(quoted_path_manifest))
        # Without tomllib, --workspace-manifest must fail closed (no regex TOML fallback).
        global tomllib
        saved_tomllib = tomllib
        try:
            tomllib = None
            expect_fail("parse_workspace_memspan_spec without tomllib exits 1", lambda: parse_workspace_memspan_spec(good_manifest))
        finally:
            tomllib = saved_tomllib

        legacy_v7 = os.path.join(tmp, "legacy_v7.json")
        with open(s_a, encoding="utf-8") as fh:
            d7 = json.load(fh)
        d7["schema_version"] = 7
        with open(legacy_v7, "w", encoding="utf-8") as fh:
            json.dump(d7, fh)
        expect_fail("legacy schema_version=7 slot rejected", lambda: load_slot(legacy_v7))

        legacy_19 = (
            "sse2,ssse3,sse4.1,sse4.2,popcnt,avx,avx2,bmi1,bmi2,"
            "avx512f,avx512cd,avx512bw,avx512dq,avx512vl,avx512vbmi,"
            "avx512vbmi2,avx512bitalg,avx512vnni,avx512vpopcntdq"
        )
        for bad_label, mut in [
            ("19-feature x86_64 claiming avx512", lambda h: h.update({"best_isa": "avx512", "isa_features": legacy_19})),
            ("uppercase AARCH64 scalar bypass", lambda h: h.update({"arch": "AARCH64", "best_isa": "scalar", "isa_features": ""})),
            ("mixed-case OS Linux", lambda h: h.update({"os": "Linux"})),
            ("aarch64 claiming avx2", lambda h: h.update({"arch": "aarch64", "best_isa": "avx2", "isa_features": "neon"})),
        ]:
            bp = os.path.join(tmp, f"bad_host_{abs(hash(bad_label))}.json")
            with open(s_a, encoding="utf-8") as fh:
                bh = json.load(fh)
            mut(bh["host"])
            with open(bp, "w", encoding="utf-8") as fh:
                json.dump(bh, fh)
            expect_fail(bad_label, lambda p=bp: load_slot(p))

        lock_no_chk = write_canonical_lock(os.path.join(tmp, "no_chk.lock"), "bench-httparse-scalar", httparse_chk="")
        lock_bad_chk = write_canonical_lock(os.path.join(tmp, "bad_chk.lock"), "bench-h1", extra_pkg=("simoom-sys", "0.2.0", CRATES_IO_REGISTRY_SOURCE, "x"))
        expect_fail("lockfile missing registry checksum rejected", lambda: parse_single_lockfile(lock_no_chk, "bench-httparse-scalar"))
        expect_fail("lockfile malformed checksum='x' rejected", lambda: parse_single_lockfile(lock_bad_chk, "bench-h1"))
        expect_fail("memspan rev mismatch against --workspace-manifest", lambda: load_slot(s_a, workspace_manifest=wrong_manifest))
        expect_fail("empty --workspace-manifest '' rejected", lambda: load_slot(s_a, workspace_manifest=""))

        # 11. All allocating/owned/copying decoders cleanly separated from zero-alloc headline groups (R10 #3 + R11 #5 + R12 #1)!
        for grp in ("head_parse_owned", "head_encode_owned", "media_type_alloc", "media_type_owned", "accept_list_alloc", "http_date_owned"):
            assert grp in HEADLINE_EXCLUDED_GROUPS, f"{grp} must be excluded from headline"
        assert ("bench-semantics", "mediatype::MediaType::parse") not in CANONICAL_GROUP_PARTICIPANTS[("suite4", "4a_content_type", "media_type")]
        assert ("bench-semantics", "mime::Mime::from_str") not in CANONICAL_GROUP_PARTICIPANTS[("suite4", "4a_content_type", "media_type")]
        assert ("bench-semantics", "mediatype::MediaTypeList") not in CANONICAL_GROUP_PARTICIPANTS[("suite4", "4b_accept", "accept_list")]
        assert ("bench-semantics", "httpdate (parse_http_date + fmt_http_date)") not in CANONICAL_GROUP_PARTICIPANTS[("suite4", "4c_http_date", "http_date")]
        print("  ok: all allocating/owned decoders cleanly separated from zero-alloc headline groups")

        # 12. R14 #1: Bind binaries to exact Cargo.lock, Cargo.toml, and release profile!
        lock_h1_old_hp = write_canonical_lock(
            os.path.join(tmp, "h1_hp100.lock"), "bench-h1", httparse_ver="1.10.0", httparse_chk=chk("9")
        )
        expect_fail(
            "stale bench-h1 binary built against httparse 1.10.1 rejected with 1.10.0 Cargo.lock",
            lambda: write_2a_slot(
                "stale_lock",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-sl"),
                h1_lock=lock_h1_old_hp,
                h1_embedded_lock=lock_h1,
            ),
        )
        expect_fail(
            "debug profile binary rejected in combine_slot",
            lambda: write_2a_slot(
                "dbg_prof",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-dp"),
                h1_build_override={"profile": "debug", "opt_level": "0", "debug_assertions": True},
            ),
        )
        expect_fail(
            "mismatched build provenance between time and alloc rejected",
            lambda: write_2a_slot(
                "ta_build_diff",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-tb"),
                h1_alloc_build_override={"lockfile_sha256": chk("f")},
            ),
        )
        expect_fail(
            "mismatched compile target_features across binaries in slot rejected",
            lambda: write_2a_slot(
                "tf_diff",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-tf"),
                h1_build_override={"target_features": "avx2,fxsr,sse,sse2"},
            ),
        )
        man_h1_thin = write_canonical_manifest(os.path.join(tmp, "h1_thin.toml"), "bench-h1", lto="thin")
        expect_fail(
            "non-fat LTO manifest rejected in combine_slot",
            lambda: write_2a_slot(
                "thin_lto",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-tl"),
                h1_man=man_h1_thin,
            ),
        )
        s_noman, _, _, _, _ = write_2a_slot(
            "noman",
            make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-nm"),
            with_manifests=False,
            manifest=None,
        )
        assert load_slot(s_noman, expected_rounds=3)["provenance_verified"] is False
        expect_fail(
            "slot without verified manifests rejected under --workspace-manifest",
            lambda: load_slot(s_noman, expected_rounds=3, workspace_manifest=good_manifest),
        )

        # 13. R14 #2: Effective memspan/std feature and runtime tier enforcement!
        tree_h1_no_ms_std = write_canonical_tree(
            os.path.join(tmp, "h1_no_ms_std.tree"), "bench-h1", memspan_feats=""
        )
        expect_fail(
            "bench-h1 with empty memspan features rejected on AVX-512 slot",
            lambda: write_2a_slot(
                "no_ms_std",
                make_host("linux", "x86_64", "INTEL(R) XEON(R) PLATINUM 8573C", "avx512", "x86_64-ms"),
                h1_tree=tree_h1_no_ms_std,
            ),
        )
        expect_fail(
            "lowered memspan_tier=sse2 on AVX-512 host rejected",
            lambda: write_2a_slot(
                "low_ms_tier",
                make_host("linux", "x86_64", "INTEL(R) XEON(R) PLATINUM 8573C", "avx512", "x86_64-mt"),
                h1_build_override={"memspan_tier": "sse2"},
            ),
        )

        # 14. R14 #3: Checkout-relative local dependency path validation + cross-runner portability!
        tree_swar_outside = write_canonical_tree(
            os.path.join(tmp, "swar_outside.tree"),
            "bench-h1-swar",
            h1_proto_path_override="/another/h1-proto",
        )
        expect_fail(
            "out-of-checkout /another/h1-proto rejected in feature tree",
            lambda: write_2a_slot(
                "swar_out",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-so"),
                swar_tree=tree_swar_outside,
            ),
        )
        tree_swar_reloc = write_canonical_tree(
            os.path.join(tmp, "swar_reloc.tree"),
            "bench-h1-swar",
            h1_proto_path_override="/repo/evil-copy/h1-proto",
        )
        expect_fail(
            "relocated /repo/evil-copy/h1-proto rejected against workspace:h1-proto",
            lambda: write_2a_slot(
                "swar_reloc",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-sr"),
                swar_tree=tree_swar_reloc,
            ),
        )
        tree_swar_other_co = write_canonical_tree(
            os.path.join(tmp, "swar_other_co.tree"),
            "bench-h1-swar",
            checkout_root="/other-checkout",
        )
        expect_fail(
            "mixed checkout roots across binaries in same slot rejected",
            lambda: write_2a_slot(
                "mixed_co",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-mc"),
                swar_tree=tree_swar_other_co,
            ),
        )
        # Cross-runner merge across Linux x86_64 AVX-512 (/home/runner/work/fulmar/fulmar)
        # and macOS aarch64 NEON (/Users/runner/work/fulmar/fulmar) succeeds!
        lin_root = "/home/runner/work/fulmar/fulmar"
        mac_root = "/Users/runner/work/fulmar/fulmar"
        lin_h1_t = write_canonical_tree(os.path.join(tmp, "lin_h1.tree"), "bench-h1", checkout_root=lin_root)
        lin_sw_t = write_canonical_tree(os.path.join(tmp, "lin_sw.tree"), "bench-h1-swar", checkout_root=lin_root)
        lin_sc_t = write_canonical_tree(os.path.join(tmp, "lin_sc.tree"), "bench-httparse-scalar", checkout_root=lin_root)
        mac_h1_t = write_canonical_tree(os.path.join(tmp, "mac_h1.tree"), "bench-h1", checkout_root=mac_root)
        mac_sw_t = write_canonical_tree(os.path.join(tmp, "mac_sw.tree"), "bench-h1-swar", checkout_root=mac_root)
        mac_sc_t = write_canonical_tree(os.path.join(tmp, "mac_sc.tree"), "bench-httparse-scalar", checkout_root=mac_root)
        s_lin, _, _, _, _ = write_2a_slot(
            "xrun_lin",
            make_host("linux", "x86_64", "INTEL(R) XEON(R) PLATINUM 8573C", "avx512", "x86_64-1"),
            h1_tree=lin_h1_t,
            swar_tree=lin_sw_t,
            scalar_tree=lin_sc_t,
            h1_rec=write_canonical_build_record(os.path.join(tmp, "lin_h1"), "bench-h1", exe_time_map["bench-h1"], exe_alloc_map["bench-h1"], lin_h1_t, lock_h1, man_h1, checkout_root=lin_root),
            swar_rec=write_canonical_build_record(os.path.join(tmp, "lin_sw"), "bench-h1-swar", exe_time_map["bench-h1-swar"], exe_alloc_map["bench-h1-swar"], lin_sw_t, lock_swar, man_swar, checkout_root=lin_root),
            scalar_rec=write_canonical_build_record(os.path.join(tmp, "lin_sc"), "bench-httparse-scalar", exe_time_map["bench-httparse-scalar"], exe_alloc_map["bench-httparse-scalar"], lin_sc_t, lock_scalar, man_scalar, checkout_root=lin_root),
        )
        s_mac, _, _, _, _ = write_2a_slot(
            "xrun_mac",
            make_host("macos", "aarch64", "Apple M2 (Virtual)", "neon", "aarch64-macos-aarch64"),
            h1_tree=mac_h1_t,
            swar_tree=mac_sw_t,
            scalar_tree=mac_sc_t,
            h1_rec=write_canonical_build_record(os.path.join(tmp, "mac_h1"), "bench-h1", exe_time_map["bench-h1"], exe_alloc_map["bench-h1"], mac_h1_t, lock_h1, man_h1, checkout_root=mac_root),
            swar_rec=write_canonical_build_record(os.path.join(tmp, "mac_sw"), "bench-h1-swar", exe_time_map["bench-h1-swar"], exe_alloc_map["bench-h1-swar"], mac_sw_t, lock_swar, man_swar, checkout_root=mac_root),
            scalar_rec=write_canonical_build_record(os.path.join(tmp, "mac_sc"), "bench-httparse-scalar", exe_time_map["bench-httparse-scalar"], exe_alloc_map["bench-httparse-scalar"], mac_sc_t, lock_scalar, man_scalar, checkout_root=mac_root),
        )
        m_xrun = merge_slots(
            [
                load_slot(s_lin, expected_rounds=3, workspace_manifest=good_manifest),
                load_slot(s_mac, expected_rounds=3, workspace_manifest=good_manifest),
            ],
            expected_slots={
                "x86_64-1": ("linux", "x86_64"),
                "aarch64-macos-aarch64": ("macos", "aarch64"),
            },
        )
        assert m_xrun["provenance_verified"] is True and m_xrun["distinct_cpu_models"] == 2
        assert m_xrun["groups"][0]["memspan_tier"] == "avx512"
        assert m_xrun["groups"][1]["memspan_tier"] == "neon"
        assert m_xrun["binary_versions"]["bench-h1"]["active_features"]["h1-proto"]["source"] == "workspace:h1-proto"
        print("  ok: cross-runner Linux AVX-512 + macOS NEON verified merge succeeds with checkout-relative sources")

        # 15. R15 #1: Dependency-specific release profile overrides ([profile.release.package.*] & build log opt_level=0)!
        man_pkg_ovr = write_canonical_manifest(
            os.path.join(tmp, "h1_pkg_ovr.toml"),
            "bench-h1",
            extra_toml="[profile.release.package.httparse]\nopt-level = 0\ncodegen-units = 256\n",
        )
        expect_fail(
            "[profile.release.package.httparse] rejected in manifest validation",
            lambda: write_2a_slot(
                "pkg_ovr",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-po"),
                h1_man=man_pkg_ovr,
            ),
        )
        man_patch = write_canonical_manifest(
            os.path.join(tmp, "h1_patch.toml"),
            "bench-h1",
            extra_toml='[patch.crates-io]\nhttparse = { path = "../fake" }\n',
        )
        expect_fail(
            "[patch.crates-io] rejected in manifest validation",
            lambda: write_2a_slot(
                "man_patch",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-mp"),
                h1_man=man_patch,
            ),
        )
        rec_hp_opt0 = write_canonical_build_record(
            os.path.join(tmp, "h1_opt0"),
            "bench-h1",
            exe_time_map["bench-h1"],
            exe_alloc_map["bench-h1"],
            tree_h1,
            lock_h1,
            man_h1,
            httparse_opt_level="0",
        )
        expect_fail(
            "httparse compiled with opt_level=0 in Cargo build log rejected",
            lambda: write_2a_slot(
                "blog_opt0",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-o0"),
                h1_rec=rec_hp_opt0,
            ),
        )

        # 16. R15 #2: Dependency feature provenance bound to executable & build log!
        expect_fail(
            "bench-httparse-scalar reporting httparse_backend=std rejected in validate_binary_build",
            lambda: write_2a_slot(
                "scalar_std_back",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-sb"),
                scalar_build_override={"httparse_backend": "std"},
            ),
        )
        rec_sc_std = write_canonical_build_record(
            os.path.join(tmp, "sc_std"),
            "bench-httparse-scalar",
            exe_time_map["bench-httparse-scalar"],
            exe_alloc_map["bench-httparse-scalar"],
            tree_scalar,
            lock_scalar,
            man_scalar,
            scalar_leak_std_artifact=True,
        )
        expect_fail(
            "bench-httparse-scalar built with --features httparse/std rejected via build record",
            lambda: write_2a_slot(
                "sc_std_blog",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-ss"),
                scalar_rec=rec_sc_std,
            ),
        )
        rec_sc_cfg = write_canonical_build_record(
            os.path.join(tmp, "sc_cfg"),
            "bench-httparse-scalar",
            exe_time_map["bench-httparse-scalar"],
            exe_alloc_map["bench-httparse-scalar"],
            tree_scalar,
            lock_scalar,
            man_scalar,
            scalar_leak_simd_cfg=True,
        )
        expect_fail(
            "bench-httparse-scalar httparse_simd cfg in build-script-executed rejected",
            lambda: write_2a_slot(
                "sc_cfg_blog",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-sc"),
                scalar_rec=rec_sc_cfg,
            ),
        )
        rec_swar_ms = write_canonical_build_record(
            os.path.join(tmp, "swar_ms"),
            "bench-h1-swar",
            exe_time_map["bench-h1-swar"],
            exe_alloc_map["bench-h1-swar"],
            tree_swar,
            lock_swar,
            man_swar,
            swar_leak_memspan_artifact=True,
        )
        expect_fail(
            "bench-h1-swar compiled with memspan artifact rejected via build record",
            lambda: write_2a_slot(
                "swar_ms_blog",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-sm"),
                swar_rec=rec_swar_ms,
            ),
        )

        # 17. R15 #3: Source-only rebuilds pairing stale alloc binary with new timing binary + dirty checkout!
        expect_fail(
            "stale alloc binary with older source_sha256 rejected against rebuilt time binary",
            lambda: write_2a_slot(
                "stale_alloc_src",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-sa"),
                h1_alloc_build_override={"source_sha256": chk("8")},
            ),
        )
        expect_fail(
            "stale alloc executable SHA-256 disagreeing with build record rejected",
            lambda: write_2a_slot(
                "stale_alloc_exe",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-se"),
                h1_alloc_build_override={"exe_sha256": chk("e")},
            ),
        )
        expect_fail(
            "dirty git checkout rejected under --workspace-manifest",
            lambda: write_2a_slot(
                "dirty_git",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-dg"),
                all_git_dirty=True,
            ),
        )
        s_dirty_exp, _, _, _, _ = write_2a_slot(
            "dirty_exp",
            make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-de"),
            all_git_dirty=True,
            with_build_records=False,
            manifest=None,
        )
        assert load_slot(s_dirty_exp, expected_rounds=3)["provenance_verified"] is False
        expect_fail(
            "dirty exploratory slot rejected under --workspace-manifest in load_slot",
            lambda: load_slot(s_dirty_exp, expected_rounds=3, workspace_manifest=good_manifest),
        )
        print("  ok: R15 profile overrides, dependency feature build-record binding, and stale alloc/dirty source checks verified")

        # 18. R16: Same-path executable overwrite, rustc effective LTO/CGU flags, and full runtime dep coverage!
        # (a) Same-path overwrite after build_record.json was frozen: time_exe changes on disk,
        #     measured JSON reports the rebuilt exe_sha256, old build_record.json STILL catches it!
        ovw_time_exe = write_dummy_exe(os.path.join(tmp, "ovw_h1_time.bin"), "ovw:initial")
        rec_ovw = write_canonical_build_record(
            os.path.join(tmp, "h1_ovw"),
            "bench-h1",
            ovw_time_exe,
            exe_alloc_map["bench-h1"],
            tree_h1,
            lock_h1,
            man_h1,
        )
        write_dummy_exe(ovw_time_exe, "ovw:rebuilt-with-different-flags")
        rebuilt_sha = sha256_file(ovw_time_exe, "rebuilt ovw exe")
        expect_fail(
            "same-path exe overwrite after --capture-build rejected against frozen time_exe_sha256",
            lambda: write_2a_slot(
                "same_path_ovw",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-ov"),
                h1_rec=rec_ovw,
                h1_build_override={"exe_sha256": rebuilt_sha},
            ),
        )
        # (b) Effective rustc flags: non-fat LTO or codegen-units != 1 on final bin rejected!
        rec_thin_lto = write_canonical_build_record(
            os.path.join(tmp, "h1_thin_rustc"),
            "bench-h1",
            exe_time_map["bench-h1"],
            exe_alloc_map["bench-h1"],
            tree_h1,
            lock_h1,
            man_h1,
            bin_lto="thin",
        )
        expect_fail(
            "rustc `-C lto=thin` on final bin rejected in build record",
            lambda: write_2a_slot(
                "rustc_thin",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-rt"),
                h1_rec=rec_thin_lto,
            ),
        )
        rec_cgu8 = write_canonical_build_record(
            os.path.join(tmp, "h1_cgu8"),
            "bench-h1",
            exe_time_map["bench-h1"],
            exe_alloc_map["bench-h1"],
            tree_h1,
            lock_h1,
            man_h1,
            bin_cgu="8",
        )
        expect_fail(
            "rustc `-C codegen-units=8` on final bin rejected in build record",
            lambda: write_2a_slot(
                "rustc_cgu8",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-rc"),
                h1_rec=rec_cgu8,
            ),
        )
        # (c) Untracked normal runtime dep (futures-lite) degraded opt_level / codegen-units / embed-bitcode rejected!
        rec_fl_opt0 = write_canonical_build_record(
            os.path.join(tmp, "h1_fl_opt0"),
            "bench-h1",
            exe_time_map["bench-h1"],
            exe_alloc_map["bench-h1"],
            tree_h1,
            lock_h1,
            man_h1,
            futures_lite_opt_level="0",
        )
        expect_fail(
            "runtime dep futures-lite compiled with opt_level=0 rejected",
            lambda: write_2a_slot(
                "fl_opt0",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-f0"),
                h1_rec=rec_fl_opt0,
            ),
        )
        rec_fl_cgu = write_canonical_build_record(
            os.path.join(tmp, "h1_fl_cgu"),
            "bench-h1",
            exe_time_map["bench-h1"],
            exe_alloc_map["bench-h1"],
            tree_h1,
            lock_h1,
            man_h1,
            futures_lite_cgu="256",
        )
        expect_fail(
            "runtime dep futures-lite compiled with codegen-units=256 rejected",
            lambda: write_2a_slot(
                "fl_cgu",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-fc"),
                h1_rec=rec_fl_cgu,
            ),
        )
        rec_fl_nobc = write_canonical_build_record(
            os.path.join(tmp, "h1_fl_nobc"),
            "bench-h1",
            exe_time_map["bench-h1"],
            exe_alloc_map["bench-h1"],
            tree_h1,
            lock_h1,
            man_h1,
            futures_lite_embed_bitcode="no",
        )
        expect_fail(
            "runtime dep futures-lite compiled with embed-bitcode=no rejected",
            lambda: write_2a_slot(
                "fl_nobc",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-fb"),
                h1_rec=rec_fl_nobc,
            ),
        )
        # (d) Missing bench-common from normal runtime tree or build log rejected!
        tree_no_bc = write_canonical_tree(
            os.path.join(tmp, "h1_nobc.tree"), "bench-h1", include_bench_common=False
        )
        rec_no_bc = write_canonical_build_record(
            os.path.join(tmp, "h1_nobc"),
            "bench-h1",
            exe_time_map["bench-h1"],
            exe_alloc_map["bench-h1"],
            tree_no_bc,
            lock_h1,
            man_h1,
            omit_bench_common=True,
        )
        expect_fail(
            "missing bench-common from runtime dep graph rejected",
            lambda: write_2a_slot(
                "no_bc",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-nb"),
                h1_tree=tree_no_bc,
                h1_rec=rec_no_bc,
            ),
        )
        # (e) Tampered build.stderr after build_record.json freeze rejected!
        rec_tamper = write_canonical_build_record(
            os.path.join(tmp, "h1_tamp"),
            "bench-h1",
            exe_time_map["bench-h1"],
            exe_alloc_map["bench-h1"],
            tree_h1,
            lock_h1,
            man_h1,
        )
        with open(os.path.join(tmp, "h1_tamp.stderr"), "a", encoding="utf-8") as fh:
            fh.write("\n# tampered\n")
        expect_fail(
            "tampered build.stderr post-freeze rejected by build_stderr_sha256",
            lambda: write_2a_slot(
                "tamp_err",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-te"),
                h1_rec=rec_tamper,
            ),
        )
        print("  ok: R16 frozen exe-hash binding, effective rustc LTO/CGU flags, and full runtime dep checks verified")

        # 19. R17: Alternative rustc spellings, isolated target dir / fresh artifacts, and bench-common path lock!
        for flag_label, xbf, xlf in [
            ("--codegen=opt-level=1 on bin", "--codegen=opt-level=1", ""),
            ("--codegen opt_level=1 on bin", "--codegen opt_level=1", ""),
            ("-Ccodegen_units=8 on bin", "-Ccodegen_units=8", ""),
            ("-O alias on bin", "-O", ""),
            ("-Z mir-opt-level=0 on bin", "-Z mir-opt-level=0", ""),
            ("-C overflow_checks=yes on bin", "-C overflow_checks=yes", ""),
            ("@flags.rsp response file on bin", "@flags.rsp", ""),
            ("--codegen=opt_level=0 on httparse lib", "", "--codegen=opt_level=0"),
            ("-Ccodegen_units=8 on httparse lib", "", "-Ccodegen_units=8"),
        ]:
            slug = f"r17_{abs(hash(flag_label))}"
            rec_bad_flag = write_canonical_build_record(
                os.path.join(tmp, slug),
                "bench-h1",
                exe_time_map["bench-h1"],
                exe_alloc_map["bench-h1"],
                tree_h1,
                lock_h1,
                man_h1,
                extra_bin_flags=xbf,
                extra_lib_flags=xlf,
            )
            expect_fail(
                f"rustc spelling `{flag_label}` rejected",
                lambda r=rec_bad_flag, s=slug: write_2a_slot(
                    s,
                    make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-rf"),
                    h1_rec=r,
                ),
            )

        rec_cached_hp = write_canonical_build_record(
            os.path.join(tmp, "h1_cached_hp"),
            "bench-h1",
            exe_time_map["bench-h1"],
            exe_alloc_map["bench-h1"],
            tree_h1,
            lock_h1,
            man_h1,
            cached_httparse=True,
        )
        expect_fail(
            "warm cached httparse artifact (fresh=true) rejected",
            lambda: write_2a_slot(
                "cached_hp",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-ch"),
                h1_rec=rec_cached_hp,
            ),
        )

        existing_td = os.path.join(tmp, "existing_target_dir")
        os.makedirs(existing_td, exist_ok=True)
        expect_fail(
            "capture_build rejects pre-existing --target-dir",
            lambda: capture_build(
                "bench-h1",
                man_h1,
                os.path.join(tmp, "cb.jsonl"),
                os.path.join(tmp, "cb.stderr"),
                os.path.join(tmp, "cb.tree"),
                os.path.join(tmp, "cb.rec.json"),
                target_dir=existing_td,
            ),
        )

        outside_td = os.path.join(tmp, "other_target_dir")
        os.makedirs(outside_td, exist_ok=True)
        rec_out_td = write_canonical_build_record(
            os.path.join(tmp, "h1_out_td"),
            "bench-h1",
            exe_time_map["bench-h1"],
            exe_alloc_map["bench-h1"],
            tree_h1,
            lock_h1,
            man_h1,
            target_dir_override=outside_td,
        )
        expect_fail(
            "executable path outside build record target_dir rejected",
            lambda: write_2a_slot(
                "out_td",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-ot"),
                h1_rec=rec_out_td,
            ),
        )

        man_redir_bc = write_canonical_manifest(
            os.path.join(tmp, "h1_redir_bc.toml"),
            "bench-h1",
            bench_common_path="../../vendor/bench-common",
        )
        expect_fail(
            "manifest redirecting bench-common to ../../vendor/bench-common rejected",
            lambda: validate_binary_manifest_file(man_redir_bc, "bench-h1", parse_workspace_memspan_spec(good_manifest)),
        )
        man_extra_local = write_canonical_manifest(
            os.path.join(tmp, "h1_extra_local.toml"),
            "bench-h1",
            extra_deps='vendor-shim = { path = "../../vendor/shim" }\n',
        )
        expect_fail(
            "manifest adding unhashed local path dependency rejected",
            lambda: validate_binary_manifest_file(man_extra_local, "bench-h1", parse_workspace_memspan_spec(good_manifest)),
        )
        tree_redir_bc = write_canonical_tree(
            os.path.join(tmp, "h1_redir_bc.tree"),
            "bench-h1",
            bench_common_path_override="/repo/vendor/bench-common",
        )
        expect_fail(
            "feature tree resolving bench-common to /repo/vendor/bench-common rejected",
            lambda: write_2a_slot(
                "tree_redir_bc",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-rb"),
                h1_tree=tree_redir_bc,
            ),
        )
        tree_extra_local = write_canonical_tree(
            os.path.join(tmp, "h1_extra_local.tree"),
            "bench-h1",
            extra_line="vendor-shim v0.1.0 (/repo/vendor/shim) | ",
        )
        expect_fail(
            "feature tree resolving unhashed local crate /repo/vendor/shim rejected",
            lambda: write_2a_slot(
                "tree_extra_local",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-el"),
                h1_tree=tree_extra_local,
            ),
        )
        rec_redir_bc = write_canonical_build_record(
            os.path.join(tmp, "h1_redir_bc_rec"),
            "bench-h1",
            exe_time_map["bench-h1"],
            exe_alloc_map["bench-h1"],
            tree_h1,
            lock_h1,
            man_h1,
            bench_common_path_override="/repo/vendor/bench-common",
        )
        expect_fail(
            "build log compiling bench-common from /repo/vendor/bench-common rejected",
            lambda: write_2a_slot(
                "rec_redir_bc",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-rr"),
                h1_rec=rec_redir_bc,
            ),
        )
        print("  ok: R17 alternate rustc spellings, isolated target dir / fresh artifacts, and canonical bench-common path lock verified")

        # 20. R18: Grouped short rustc options, response-file operands, external local proc-macros,
        #          legacy v10 slot rejection, build_record_schema_version lock, and lock provenance!
        for flag_label, xbf in [
            ("-gCpanic=abort grouped short option", "-gCpanic=abort"),
            ("-gO grouped short option", "-gO"),
            ("-vCopt-level=1 grouped short option", "-vCopt-level=1"),
            ("-C @/dev/stdin response-file operand", "-C @/dev/stdin"),
            ("--codegen @/dev/stdin response-file operand", "--codegen @/dev/stdin"),
            ("--cfg @/dev/stdin response-file operand", "--cfg @/dev/stdin"),
            ("-L @/dev/stdin response-file operand", "-L @/dev/stdin"),
            ("--test flag in release build", "--test"),
        ]:
            slug = f"r18_{abs(hash(flag_label))}"
            rec_r18_flag = write_canonical_build_record(
                os.path.join(tmp, slug),
                "bench-h1",
                exe_time_map["bench-h1"],
                exe_alloc_map["bench-h1"],
                tree_h1,
                lock_h1,
                man_h1,
                extra_bin_flags=xbf,
            )
            expect_fail(
                f"rustc `{flag_label}` rejected",
                lambda r=rec_r18_flag, s=slug: write_2a_slot(
                    s,
                    make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-r8"),
                    h1_rec=r,
                ),
            )

        man_ws_inh = write_canonical_manifest(
            os.path.join(tmp, "h1_ws_inh.toml"),
            "bench-h1",
            extra_deps='evil-macro = { workspace = true }\n',
            extra_toml='[workspace.dependencies]\nevil-macro = { path = "../../vendor/evil-macro" }\n',
        )
        expect_fail(
            "manifest with [workspace.dependencies] + workspace = true rejected",
            lambda: validate_binary_manifest_file(
                man_ws_inh, "bench-h1", parse_workspace_memspan_spec(good_manifest)
            ),
        )
        rec_local_pm = write_canonical_build_record(
            os.path.join(tmp, "h1_local_pm"),
            "bench-h1",
            exe_time_map["bench-h1"],
            exe_alloc_map["bench-h1"],
            tree_h1,
            lock_h1,
            man_h1,
            extra_jsonl_entry={
                "reason": "compiler-artifact",
                "package_id": "path+file:///repo/vendor/evil-macro#0.1.0",
                "target": {
                    "kind": ["proc-macro"],
                    "name": "evil_macro",
                    "src_path": "/repo/vendor/evil-macro/src/lib.rs",
                },
                "profile": {
                    "opt_level": "0",
                    "debuginfo": 2,
                    "debug_assertions": True,
                    "overflow_checks": True,
                    "test": False,
                },
                "features": [],
                "executable": None,
                "fresh": False,
            },
        )
        expect_fail(
            "external local proc-macro artifact rejected in build record",
            lambda: write_2a_slot(
                "local_pm",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-pm"),
                h1_rec=rec_local_pm,
            ),
        )
        rec_local_bs = write_canonical_build_record(
            os.path.join(tmp, "h1_local_bs"),
            "bench-h1",
            exe_time_map["bench-h1"],
            exe_alloc_map["bench-h1"],
            tree_h1,
            lock_h1,
            man_h1,
            extra_jsonl_entry={
                "reason": "build-script-executed",
                "package_id": "path+file:///repo/vendor/evil-build#0.1.0",
                "cfgs": [],
            },
        )
        expect_fail(
            "external local build-script-executed rejected in build record",
            lambda: write_2a_slot(
                "local_bs",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-bs"),
                h1_rec=rec_local_bs,
            ),
        )
        lock_local_pm = write_canonical_lock(
            os.path.join(tmp, "h1_local_pm.lock"),
            "bench-h1",
            extra_pkg=("evil-macro", "0.1.0", "", ""),
        )
        expect_fail(
            "lockfile with unhashed local proc-macro package rejected",
            lambda: parse_single_lockfile(lock_local_pm, "bench-h1"),
        )

        legacy_v10 = os.path.join(tmp, "legacy_v10.json")
        with open(s_full, encoding="utf-8") as fh:
            d10 = json.load(fh)
        d10["schema_version"] = 10
        with open(legacy_v10, "w", encoding="utf-8") as fh:
            json.dump(d10, fh)
        expect_fail("legacy schema_version=10 slot rejected under v11 policy", lambda: load_slot(legacy_v10))

        bad_brsv = os.path.join(tmp, "bad_brsv.json")
        with open(s_full, encoding="utf-8") as fh:
            dbs = json.load(fh)
        dbs["binary_versions"]["bench-h1"]["build"]["build_record_schema_version"] = 1
        with open(bad_brsv, "w", encoding="utf-8") as fh:
            json.dump(dbs, fh)
        expect_fail(
            "slot claiming build_log_verified=true with legacy build_record_schema_version=1 rejected",
            lambda: load_slot(bad_brsv, workspace_manifest=good_manifest),
        )

        lock_old_hp_sc = write_canonical_lock(
            os.path.join(tmp, "sc_hp100.lock"),
            "bench-httparse-scalar",
            httparse_ver="1.10.0",
            httparse_chk=chk("9"),
        )
        res_old_hp, _ = parse_single_lockfile(lock_old_hp_sc, "bench-httparse-scalar")
        expect_fail(
            "canonical lock provenance rejects httparse 1.10.0 vs declared 1.10.1 at capture stage",
            lambda: validate_binary_lock_provenance(
                "bench-httparse-scalar",
                CANONICAL_BINARY_PACKAGES["bench-httparse-scalar"]["declared"],
                res_old_hp,
                "selftest-capture-lock",
            ),
        )
        print("  ok: R18 grouped options, @response-files, local proc-macros, slot v11 policy, and capture lock validation verified")

        # 21. R19: Double-dash rustc aliases, target.src_path confinement, and slot v12 / build record v3 policy!
        for flag_label, xbf in [
            ("--C=panic=abort double-dash alias", "--C=panic=abort"),
            ("--C panic=abort double-dash alias", "--C panic=abort"),
            ("--C=no-vectorize-loops double-dash alias", "--C=no-vectorize-loops"),
            ("--O double-dash alias", "--O"),
            ("--g double-dash alias", "--g"),
            ("--Z=mir-opt-level=0 double-dash alias", "--Z=mir-opt-level=0"),
            ("--unknown-flag non-allowlisted long opt", "--unknown-flag"),
        ]:
            slug = f"r19_{abs(hash(flag_label))}"
            rec_r19_flag = write_canonical_build_record(
                os.path.join(tmp, slug),
                "bench-h1",
                exe_time_map["bench-h1"],
                exe_alloc_map["bench-h1"],
                tree_h1,
                lock_h1,
                man_h1,
                extra_bin_flags=xbf,
            )
            expect_fail(
                f"rustc `{flag_label}` rejected",
                lambda r=rec_r19_flag, s=slug: write_2a_slot(
                    s,
                    make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-r9"),
                    h1_rec=r,
                ),
            )

        man_lib_redir = write_canonical_manifest(
            os.path.join(tmp, "sc_lib_redir.toml"),
            "bench-httparse-scalar",
            extra_toml='[lib]\npath = "../../generated/harness.rs"\n',
        )
        expect_fail(
            "manifest with [lib] path = '../../generated/harness.rs' rejected",
            lambda: validate_binary_manifest_file(
                man_lib_redir, "bench-httparse-scalar", parse_workspace_memspan_spec(good_manifest)
            ),
        )
        rec_ext_src = write_canonical_build_record(
            os.path.join(tmp, "h1_ext_src"),
            "bench-h1",
            exe_time_map["bench-h1"],
            exe_alloc_map["bench-h1"],
            tree_h1,
            lock_h1,
            man_h1,
            lib_src_path_override="/repo/generated/harness.rs",
        )
        expect_fail(
            "local artifact with target.src_path=/repo/generated/harness.rs rejected",
            lambda: write_2a_slot(
                "ext_src",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-es"),
                h1_rec=rec_ext_src,
            ),
        )
        rec_h1_non_src = write_canonical_build_record(
            os.path.join(tmp, "h1_non_src"),
            "bench-h1",
            exe_time_map["bench-h1"],
            exe_alloc_map["bench-h1"],
            tree_h1,
            lock_h1,
            man_h1,
            h1_src_path_override="/repo/h1-proto/examples/alt.rs",
        )
        expect_fail(
            "workspace h1-proto target.src_path outside src/ rejected",
            lambda: write_2a_slot(
                "h1_non_src",
                make_host("linux", "x86_64", "AMD EPYC 7763", "avx2", "x86_64-ns"),
                h1_rec=rec_h1_non_src,
            ),
        )

        legacy_v11 = os.path.join(tmp, "legacy_v11.json")
        with open(s_full, encoding="utf-8") as fh:
            d11 = json.load(fh)
        d11["schema_version"] = 11
        with open(legacy_v11, "w", encoding="utf-8") as fh:
            json.dump(d11, fh)
        expect_fail("legacy schema_version=11 slot rejected under v12 policy", lambda: load_slot(legacy_v11))

        bad_brsv2 = os.path.join(tmp, "bad_brsv2.json")
        with open(s_full, encoding="utf-8") as fh:
            dbs2 = json.load(fh)
        dbs2["binary_versions"]["bench-h1"]["build"]["build_record_schema_version"] = 2
        with open(bad_brsv2, "w", encoding="utf-8") as fh:
            json.dump(dbs2, fh)
        expect_fail(
            "slot claiming build_log_verified=true with legacy build_record_schema_version=2 rejected",
            lambda: load_slot(bad_brsv2, workspace_manifest=good_manifest),
        )
        print("  ok: R19 double-dash rustc allowlist, target.src_path confinement, and slot v12 / build record v3 policy verified")

    print("selftest: ok")
    return 0

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Combine, validate, and render cross-CPU HTTP ecosystem benchmarks."
    )
    parser.add_argument("--selftest", action="store_true", help="Run built-in self-tests")
    parser.add_argument(
        "--capture-build",
        action="store_true",
        help="Build one isolated benchmark crate and atomically capture build logs, rustc flags, tree, and exe hashes",
    )
    parser.add_argument("--binary", help="Target benchmark binary name for --capture-build")
    parser.add_argument("--target-dir", help="Optional fresh private CARGO_TARGET_DIR path for --capture-build")
    parser.add_argument("--out-log", help="Output Cargo JSONL build log path for --capture-build")
    parser.add_argument("--out-stderr", help="Output Cargo `-v` stderr log path for --capture-build")
    parser.add_argument("--out-tree", help="Output `cargo tree` path for --capture-build")
    parser.add_argument("--out-record", help="Output build record JSON path for --capture-build")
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
        "--feature-tree",
        nargs="*",
        default=None,
        help="Active `cargo tree` feature dump(s) as `<binary>=<path>` for --combine-slot",
    )
    parser.add_argument(
        "--manifest",
        nargs="*",
        default=None,
        help="Per-binary Cargo.toml manifest(s) as `<binary>=<path>` for --combine-slot (or single path for --capture-build)",
    )
    parser.add_argument(
        "--build-record",
        nargs="*",
        default=None,
        help="Per-binary build record JSON(s) from `--capture-build` as `<binary>=<path>` for --combine-slot",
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

    if args.capture_build:
        if not args.binary or not args.manifest or len(args.manifest) != 1:
            die("--capture-build requires --binary <name> and a single --manifest <path>")
        if not args.out_log or not args.out_stderr or not args.out_tree or not args.out_record:
            die("--capture-build requires --out-log, --out-stderr, --out-tree, and --out-record")
        capture_build(
            args.binary,
            args.manifest[0],
            args.out_log,
            args.out_stderr,
            args.out_tree,
            args.out_record,
            target_dir=args.target_dir,
            workspace_manifest=args.workspace_manifest,
        )
        return 0

    if args.combine_slot:
        if args.out is None or not args.out.strip():
            die("--combine-slot requires a non-empty --out path")
        if args.lockfile is not None and len(args.lockfile) == 0:
            die("--lockfile requires at least one `<binary>=<path>` entry when specified")
        if args.feature_tree is not None and len(args.feature_tree) == 0:
            die("--feature-tree requires at least one `<binary>=<path>` entry when specified")
        if args.manifest is not None and len(args.manifest) == 0:
            die("--manifest requires at least one `<binary>=<path>` entry when specified")
        if args.build_record is not None and len(args.build_record) == 0:
            die("--build-record requires at least one `<binary>=<path>` entry when specified")
        combine_slot(
            args.time,
            args.alloc,
            args.lockfile or [],
            args.out,
            expected_rounds=args.expected_rounds,
            expected_binaries=args.expected_binaries,
            workspace_manifest=args.workspace_manifest,
            feature_tree_specs=args.feature_tree or [],
            manifest_specs=args.manifest or [],
            build_record_specs=args.build_record or [],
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
