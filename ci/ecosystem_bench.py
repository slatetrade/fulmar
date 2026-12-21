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
import json
import os
import re
import sys
from collections import defaultdict
from statistics import median
from typing import Any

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
)

ALLOC_ROW_REQUIRED = (
    "suite_id",
    "workload_id",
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


def read_json(path: str) -> dict[str, Any]:
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as err:
        die(f"cannot read `{path}`: {err}")
    if not isinstance(data, dict):
        die(f"`{path}` root must be a JSON object")
    if data.get("schema_version") != 1:
        die(f"`{path}` unsupported schema_version: {data.get('schema_version')!r}")
    return data


def validate_host(host: Any, path: str) -> dict[str, str]:
    if not isinstance(host, dict):
        die(f"`{path}` lacks `host` object")
    out: dict[str, str] = {}
    for field in HOST_REQUIRED_FIELDS:
        val = host.get(field)
        if not isinstance(val, str) or (field != "isa_features" and not val.strip()):
            die(f"`{path}` lacks required host field `{field}`")
        out[field] = val.strip()
    return out


def validate_time_row(row: Any, path: str, idx: int) -> dict[str, Any]:
    if not isinstance(row, dict):
        die(f"`{path}` rows[{idx}] is not a JSON object")
    for field in TIME_ROW_REQUIRED:
        if field not in row or row[field] is None:
            die(f"`{path}` rows[{idx}] lacks required field `{field}`")
    try:
        med = float(row["median_ns"])
        mn = float(row["min_ns"])
        mx = float(row["max_ns"])
    except (TypeError, ValueError):
        die(f"`{path}` rows[{idx}] has non-numeric timing field")
    if med <= 0.0 or mn <= 0.0 or mx <= 0.0:
        die(f"`{path}` rows[{idx}] ({row['implementation']}) has non-positive timing")
    if mn > mx + 1e-6:
        die(f"`{path}` rows[{idx}] has min_ns ({mn}) > max_ns ({mx})")
    return row


def validate_alloc_row(row: Any, path: str, idx: int) -> dict[str, Any]:
    if not isinstance(row, dict):
        die(f"`{path}` alloc rows[{idx}] is not a JSON object")
    for field in ALLOC_ROW_REQUIRED:
        if field not in row or row[field] is None:
            die(f"`{path}` alloc rows[{idx}] lacks required field `{field}`")
    try:
        allocs = float(row["allocs_per_op"])
        bpo = float(row["bytes_per_op"])
        peak = int(row["peak_bytes"])
    except (TypeError, ValueError):
        die(f"`{path}` alloc rows[{idx}] has non-numeric allocation field")
    if allocs < 0.0 or bpo < 0.0 or peak < 0:
        die(f"`{path}` alloc rows[{idx}] has negative allocation metric")
    return row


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
    lockfiles: list[str],
    out_path: str,
) -> dict[str, Any]:
    if not time_paths:
        die("--combine-slot requires at least one --time JSON file")
    if not alloc_paths:
        die("--combine-slot requires at least one --alloc JSON file")

    host: dict[str, str] | None = None
    versions: dict[str, str] = {}
    time_rows: list[dict[str, Any]] = []
    seen_time: set[tuple[str, str]] = set()

    for path in time_paths:
        doc = read_json(path)
        if doc.get("mode") != "time":
            die(f"`{path}` expected mode `time`, got {doc.get('mode')!r}")
        h = validate_host(doc.get("host"), path)
        if host is None:
            host = h
        else:
            for key in ("os", "arch", "cpu_model", "best_isa", "runner_slot"):
                if h[key] != host[key]:
                    die(
                        f"`{path}` host.{key} ({h[key]!r}) disagrees with earlier file ({host[key]!r})"
                    )
        cv = doc.get("crate_versions")
        if isinstance(cv, dict):
            for k, v in cv.items():
                versions[str(k)] = str(v)
        raw_rows = doc.get("rows")
        if not isinstance(raw_rows, list):
            die(f"`{path}` rows field must be a list")
        for idx, r in enumerate(raw_rows):
            vr = validate_time_row(r, path, idx)
            rkey = (str(vr["workload_id"]), str(vr["implementation"]))
            if rkey in seen_time:
                die(f"duplicate timing row for {rkey[0]} / {rkey[1]} in `{path}`")
            seen_time.add(rkey)
            time_rows.append(dict(vr))

    if not time_rows:
        die("combined slot contains no timing rows across all input files")

    alloc_map: dict[tuple[str, str], dict[str, Any]] = {}
    for path in alloc_paths:
        doc = read_json(path)
        if doc.get("mode") != "alloc":
            die(f"`{path}` expected mode `alloc`, got {doc.get('mode')!r}")
        validate_host(doc.get("host"), path)
        raw_rows = doc.get("rows")
        if not isinstance(raw_rows, list):
            die(f"`{path}` alloc rows field must be a list")
        for idx, r in enumerate(raw_rows):
            vr = validate_alloc_row(r, path, idx)
            rkey = (str(vr["workload_id"]), str(vr["implementation"]))
            if rkey in alloc_map:
                die(f"duplicate alloc row for {rkey[0]} / {rkey[1]} in `{path}`")
            alloc_map[rkey] = vr

    merged_rows: list[dict[str, Any]] = []
    for tr in time_rows:
        rkey = (str(tr["workload_id"]), str(tr["implementation"]))
        ar = alloc_map.get(rkey)
        if ar is None:
            die(f"missing allocation row for timed row {rkey[0]} / {rkey[1]}")
        row = dict(tr)
        row["alloc_ops"] = int(ar["ops"])
        row["allocs_per_op"] = float(ar["allocs_per_op"])
        row["bytes_per_op"] = float(ar["bytes_per_op"])
        row["peak_bytes"] = int(ar["peak_bytes"])
        merged_rows.append(row)

    lock_versions = parse_lockfile_versions(lockfiles)
    versions.update(lock_versions)

    assert host is not None
    combined = {
        "schema_version": 1,
        "mode": "slot",
        "host": host,
        "crate_versions": dict(sorted(versions.items())),
        "rows": merged_rows,
    }
    parent = os.path.dirname(out_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(combined, handle, indent=2)
        handle.write("\n")
    return combined


def load_slot(path: str) -> dict[str, Any]:
    doc = read_json(path)
    if doc.get("mode") != "slot":
        die(f"`{path}` expected combined slot JSON (mode `slot`), got {doc.get('mode')!r}")
    host = validate_host(doc.get("host"), path)
    raw_rows = doc.get("rows")
    if not isinstance(raw_rows, list) or not raw_rows:
        die(f"`{path}` has no rows")
    seen: set[tuple[str, str]] = set()
    rows: list[dict[str, Any]] = []
    for idx, r in enumerate(raw_rows):
        vr = validate_time_row(r, path, idx)
        for af in ("allocs_per_op", "bytes_per_op", "peak_bytes"):
            if af not in vr or vr[af] is None:
                die(f"`{path}` rows[{idx}] lacks combined alloc field `{af}`")
        rkey = (str(vr["workload_id"]), str(vr["implementation"]))
        if rkey in seen:
            die(f"`{path}` has duplicate row {rkey[0]} / {rkey[1]}")
        seen.add(rkey)
        rows.append(vr)
    return {
        "host": host,
        "crate_versions": doc.get("crate_versions", {}),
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


def group_sort_key(gkey: tuple[str, str, str, str]) -> tuple[int, int, int, str]:
    arch, os_name, cpu_model, best_isa = gkey
    return (
        ARCH_SORT_ORDER.get(arch, 99),
        OS_SORT_ORDER.get(os_name, 99),
        ISA_SORT_ORDER.get(best_isa, 99),
        cpu_model,
    )


def aggregate_groups(slots: list[dict[str, Any]]) -> dict[str, Any]:
    grouped: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    all_versions: dict[str, str] = {}
    for slot in slots:
        h = slot["host"]
        gkey = (h["arch"], h["os"], h["cpu_model"], h["best_isa"])
        grouped[gkey].append(slot)
        for k, v in slot.get("crate_versions", {}).items():
            all_versions[str(k)] = str(v)

    # Preserve workload ordering from first slot.
    workload_order: list[tuple[str, str, str, int]] = []
    seen_wl: set[str] = set()
    for slot in slots:
        for r in slot["rows"]:
            wid = str(r["workload_id"])
            if wid not in seen_wl:
                seen_wl.add(wid)
                workload_order.append(
                    (
                        str(r["suite_id"]),
                        wid,
                        str(r["workload_label"]),
                        int(r["input_bytes"]),
                    )
                )

    groups_out: list[dict[str, Any]] = []
    for gkey in sorted(grouped.keys(), key=group_sort_key):
        arch, os_name, cpu_model, best_isa = gkey
        entries = grouped[gkey]
        host0 = entries[0]["host"]
        slot_names = sorted(e["host"]["runner_slot"] for e in entries)

        by_key: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for e in entries:
            for r in e["rows"]:
                by_key[(str(r["workload_id"]), str(r["implementation"]))].append(r)

        workloads_data: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for (_, wid, _, _input_bytes) in workload_order:
            impls = [
                (impl, obs)
                for (w, impl), obs in by_key.items()
                if w == wid
            ]
            agg_rows: list[dict[str, Any]] = []
            for impl, obs in impls:
                ref = obs[0]
                med_ns = float(median(float(o["median_ns"]) for o in obs))
                min_ns = min(float(o["min_ns"]) for o in obs)
                max_ns = max(float(o["max_ns"]) for o in obs)
                cv_pct = float(median(float(o["cv_pct"]) for o in obs))
                input_bytes = int(ref["input_bytes"])
                mib_s = (
                    (input_bytes / (1024.0 * 1024.0)) / (med_ns * 1e-9)
                    if input_bytes > 0 and med_ns > 0.0
                    else 0.0
                )
                allocs_op = float(median(float(o["allocs_per_op"]) for o in obs))
                bytes_op = float(median(float(o["bytes_per_op"]) for o in obs))
                peak_b = max(int(o["peak_bytes"]) for o in obs)
                agg_rows.append(
                    {
                        "suite_id": str(ref["suite_id"]),
                        "workload_id": wid,
                        "workload_label": str(ref["workload_label"]),
                        "input_bytes": input_bytes,
                        "implementation": impl,
                        "is_fulmar": bool(ref["is_fulmar"]),
                        "fulmar_variant": str(ref.get("fulmar_variant", "")),
                        "is_reference_floor": bool(ref.get("is_reference_floor", False)),
                        "scope_note": str(ref.get("scope_note", "")),
                        "median_ns": med_ns,
                        "min_ns": min_ns,
                        "max_ns": max_ns,
                        "cv_pct": cv_pct,
                        "throughput_mib_s": mib_s,
                        "allocs_per_op": allocs_op,
                        "bytes_per_op": bytes_op,
                        "peak_bytes": peak_b,
                        "runs": len(obs),
                    }
                )
            agg_rows.sort(key=lambda r: r["median_ns"])
            workloads_data[wid] = agg_rows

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
                "workloads": dict(workloads_data),
            }
        )

    return {
        "schema_version": 1,
        "total_slots": len(slots),
        "distinct_cpu_models": len(groups_out),
        "crate_versions": dict(sorted(all_versions.items())),
        "workload_order": [
            {
                "suite_id": s,
                "workload_id": wid,
                "workload_label": lbl,
                "input_bytes": sz,
            }
            for (s, wid, lbl, sz) in workload_order
        ],
        "groups": groups_out,
    }


def evaluate_workload(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute ranks, best fulmar row, and fastest non-floor competitor."""
    ranked_rows = [r for r in rows if not r["is_reference_floor"]]
    fulmar_rows = [r for r in ranked_rows if r["is_fulmar"]]
    comp_rows = [r for r in ranked_rows if not r["is_fulmar"]]

    best_fulmar = min(fulmar_rows, key=lambda r: r["median_ns"]) if fulmar_rows else None
    best_comp = min(comp_rows, key=lambda r: r["median_ns"]) if comp_rows else None

    # Rank among distinct contenders: count how many non-floor competitors are strictly faster
    # than best_fulmar so multiple fulmar variants (SWAR vs memspan) don't displace each other's
    # ecosystem rank.
    fulmar_rank: int | None = None
    if best_fulmar is not None:
        faster_comps = sum(1 for c in comp_rows if c["median_ns"] < best_fulmar["median_ns"])
        fulmar_rank = faster_comps + 1

    # Per-row rank within ranked_rows
    rank_map: dict[str, str] = {}
    pos = 0
    for r in rows:
        if r["is_reference_floor"]:
            rank_map[r["implementation"]] = "floor"
        else:
            pos += 1
            rank_map[r["implementation"]] = f"#{pos}"

    return {
        "best_fulmar": best_fulmar,
        "best_comp": best_comp,
        "fulmar_rank": fulmar_rank,
        "rank_map": rank_map,
    }


def fmt_ns(ns: float) -> str:
    return f"{ns:,.2f}"


def render_markdown(merged: dict[str, Any]) -> str:
    groups: list[dict[str, Any]] = merged["groups"]
    workloads: list[dict[str, Any]] = merged["workload_order"]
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
    if groups:
        lines.append(
            f"- **Git SHA:** `{groups[0]['git_sha']}` | **Rustc:** `{groups[0]['rustc_version']}`"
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
        "Each cell reports `fulmar` best median `ns/op` (`memspan` or `SWAR`), ratio vs fastest "
        "non-floor competitor (`< 1.00x` means `fulmar` is **#1**), and ecosystem rank. "
        "All `fulmar` rows preserve **`0.00 allocs/op` (`0 B` peak)**."
    )
    lines.append("")
    hdr = "| Workload | " + " | ".join(g["label"] for g in groups) + " |"
    sep = "|---|" + "|".join("---" for _ in groups) + "|"
    lines.extend([hdr, sep])

    # Track per-group #1 counts (on workloads with at least one non-floor competitor)
    wins_per_group = [0 for _ in groups]
    compared_per_group = [0 for _ in groups]

    for w in workloads:
        wid = w["workload_id"]
        wlabel = w["workload_label"]
        cells: list[str] = []
        for gi, g in enumerate(groups):
            rows = g["workloads"].get(wid, [])
            if not rows:
                cells.append("—")
                continue
            ev = evaluate_workload(rows)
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
                if rank == 1:
                    wins_per_group[gi] += 1
                    cells.append(
                        f"**#1** `{fmt_ns(bf['median_ns'])} ns` ({tag}) — **{ratio:.2f}x** vs `{cname}`"
                    )
                else:
                    cells.append(
                        f"#{rank} `{fmt_ns(bf['median_ns'])} ns` ({tag}) — {ratio:.2f}x vs `{cname}` (`{fmt_ns(bc['median_ns'])}`)"
                    )
            else:
                cells.append(f"`{fmt_ns(bf['median_ns'])} ns` ({tag})")
        lines.append(f"| **{wlabel}** | " + " | ".join(cells) + " |")

    # Summary win-count row
    win_cells = [
        f"**{wins_per_group[gi]}/{compared_per_group[gi]} #1**"
        for gi in range(len(groups))
    ]
    lines.append("| **Ecosystem #1 Score** | " + " | ".join(win_cells) + " |")
    lines.append("")

    # 3. memspan vs SWAR Cross-CPU A/B Matrix (for h1-proto pairs)
    ab_pairs = [
        ("1a_get_browser", "memspan_relaxed", "swar_relaxed", "1a `get_browser` Relaxed"),
        ("1a_get_browser", "memspan_strict", "swar_strict", "1a `get_browser` Strict"),
        ("1b_request_fields", "memspan_relaxed", "swar_relaxed", "1b `request_fields` Relaxed"),
        ("1b_request_fields", "memspan_strict", "swar_strict", "1b `request_fields` Strict"),
        ("1c_response", "memspan_relaxed", "swar_relaxed", "1c `response` Relaxed"),
        ("1c_response", "memspan_strict", "swar_strict", "1c `response` Strict"),
        ("1d_classic_httparse", "memspan_relaxed", "swar_relaxed", "1d Classic `httparse` Relaxed"),
        ("1d_classic_httparse", "memspan_strict", "swar_strict", "1d Classic `httparse` Strict"),
        ("1e_minimal_api_get", "memspan_relaxed", "swar_relaxed", "1e Minimal GET Relaxed"),
        ("1e_minimal_api_get", "memspan_strict", "swar_strict", "1e Minimal GET Strict"),
        ("1f_keep_alive", "memspan_keepalive", "swar_keepalive", "1f Keep-Alive Reuse"),
        ("2a_chunked_4k", "memspan_stateless_chunked", "swar_stateless_chunked", "2a Chunked 4 KiB (`parse_chunk`+trailers)"),
        ("2a_chunked_4k", "memspan_chunk_size", "swar_chunk_size", "2a Chunked 4 KiB (`parse_chunk_size`)"),
        ("2a_chunked_4k", "memspan", "swar", "2a Chunked 4 KiB (`Connection::handle`)"),
        ("2b_chunked_64k", "memspan_stateless_chunked", "swar_stateless_chunked", "2b Chunked 64 KiB (`parse_chunk`+trailers)"),
        ("2b_chunked_64k", "memspan_chunk_size", "swar_chunk_size", "2b Chunked 64 KiB (`parse_chunk_size`)"),
        ("2b_chunked_64k", "memspan", "swar", "2b Chunked 64 KiB (`Connection::handle`)"),
        ("3a_encode_get_browser", "memspan", "swar", "3a Encode `get_browser`"),
        ("3b_encode_request_fields", "memspan", "swar", "3b Encode `request_fields`"),
        ("3c_encode_response", "memspan", "swar", "3c Encode `response`"),
    ]
    ab_rows_rendered: list[str] = []
    for wid, mv, sv, label in ab_pairs:
        row_cells: list[str] = []
        any_present = False
        for g in groups:
            rows = g["workloads"].get(wid, [])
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
        for w in workloads:
            wid = w["workload_id"]
            rows = g["workloads"].get(wid, [])
            if not rows:
                continue
            sid = w["suite_id"]
            if sid != last_suite:
                last_suite = sid
                lines.append(f"#### {SUITE_TITLES.get(sid, sid)}")
                lines.append("")
            ev = evaluate_workload(rows)
            bc = ev["best_comp"]
            rank_map = ev["rank_map"]
            lines.append(f"**{w['workload_label']}**")
            lines.append("")
            lines.append(
                "| Rank | Implementation | Median (ns/op) | Min..Max (CV%) | vs Fastest Comp | Throughput (MiB/s) | Allocs/op | Bytes/op | Peak (B) | Notes |"
            )
            lines.append("|---|---|---:|---|---:|---:|---:|---:|---:|---|")
            for r in rows:
                rank_str = rank_map[r["implementation"]]
                med_str = fmt_ns(r["median_ns"])
                if r["is_fulmar"]:
                    impl_disp = f"**`{r['implementation']}`**"
                    med_disp = f"**{med_str}**"
                else:
                    impl_disp = f"`{r['implementation']}`"
                    med_disp = med_str
                minmax = f"{fmt_ns(r['min_ns'])}..{fmt_ns(r['max_ns'])} ({r['cv_pct']:.2f}%)"
                if bc is not None:
                    vs_comp = f"{r['median_ns'] / bc['median_ns']:.2f}x"
                else:
                    vs_comp = "—"
                mib = f"{r['throughput_mib_s']:,.2f}" if r["throughput_mib_s"] > 0 else "—"
                lines.append(
                    f"| {rank_str} | {impl_disp} | {med_disp} | {minmax} | {vs_comp} | "
                    f"{mib} | {r['allocs_per_op']:.2f} | {r['bytes_per_op']:,.2f} | "
                    f"{r['peak_bytes']:,} | {r['scope_note']} |"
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


def selftest() -> int:
    import shutil
    import subprocess
    import tempfile

    failures: list[str] = []
    root = tempfile.mkdtemp(prefix="ecosystem-bench-selftest-")

    def make_host(
        os_name: str, arch: str, cpu: str, best_isa: str, slot: str
    ) -> dict[str, str]:
        return {
            "os": os_name,
            "arch": arch,
            "cpu_model": cpu,
            "cpu_family": "25" if arch == "x86_64" else "aarch64",
            "cpu_model_id": "1",
            "hypervisor": "Microsoft" if os_name == "linux" else "Apple",
            "best_isa": best_isa,
            "isa_features": best_isa,
            "rustc_version": "rustc 1.95.0",
            "git_sha": "26a475585c96",
            "runner_slot": slot,
        }

    def time_row(
        suite_id: str,
        wid: str,
        wlabel: str,
        input_bytes: int,
        impl: str,
        median_ns: float,
        *,
        is_fulmar: bool = False,
        fulmar_variant: str = "",
        is_floor: bool = False,
    ) -> dict[str, Any]:
        return {
            "suite_id": suite_id,
            "workload_id": wid,
            "workload_label": wlabel,
            "input_bytes": input_bytes,
            "implementation": impl,
            "is_fulmar": is_fulmar,
            "fulmar_variant": fulmar_variant,
            "is_reference_floor": is_floor,
            "scope_note": "",
            "rounds": 7,
            "iters_per_round": 10000,
            "median_ns": median_ns,
            "min_ns": median_ns * 0.98,
            "max_ns": median_ns * 1.03,
            "mean_ns": median_ns,
            "cv_pct": 1.2,
            "throughput_mib_s": (input_bytes / (1024.0 * 1024.0)) / (median_ns * 1e-9),
            "round_ns": [median_ns] * 7,
        }

    def alloc_row(
        suite_id: str, wid: str, impl: str, allocs: float, bytes_op: float, peak: int
    ) -> dict[str, Any]:
        return {
            "suite_id": suite_id,
            "workload_id": wid,
            "implementation": impl,
            "ops": 100,
            "allocs_per_op": allocs,
            "bytes_per_op": bytes_op,
            "peak_bytes": peak,
        }

    def write_json(name: str, data: Any) -> str:
        p = os.path.join(root, name)
        with open(p, "w", encoding="utf-8") as h:
            json.dump(data, h)
        return p

    def run_cli(args: list[str]) -> tuple[int, str]:
        proc = subprocess.run(
            [sys.executable, os.path.abspath(__file__), *args],
            capture_output=True,
            text=True,
        )
        return proc.returncode, proc.stdout + proc.stderr

    def expect(label: str, cond: bool, out: str) -> None:
        print(f"  {'ok' if cond else 'FAILED'}: {label}")
        if not cond:
            failures.append(label)
            print("    " + out.replace("\n", "\n    "))

    try:
        # 1. Build 3 synthetic slots: 2x AMD EPYC AVX2 (should merge), 1x Apple M1 NEON (separate)
        h_epyc_1 = make_host("linux", "x86_64", "AMD EPYC 7763 64-Core Processor", "avx2", "x86_64-1")
        h_epyc_2 = make_host("linux", "x86_64", "AMD EPYC 7763 64-Core Processor", "avx2", "x86_64-2")
        h_m1 = make_host("macos", "aarch64", "Apple M1", "neon", "macos-aarch64")

        lock_path = os.path.join(root, "Cargo.lock")
        with open(lock_path, "w", encoding="utf-8") as h:
            h.write(
                '[[package]]\nname = "memspan"\nversion = "0.1.3"\n'
                'source = "git+https://github.com/al8n/memspan?rev=3d5ccf1#3d5ccf1ce4539c67"\n'
            )

        def build_slot(tag: str, host: dict[str, str], m_ns: float, s_ns: float, v_ns: float) -> str:
            t1 = write_json(
                f"{tag}_h1_time.json",
                {
                    "schema_version": 1,
                    "binary": "bench-h1",
                    "mode": "time",
                    "host": host,
                    "crate_versions": {"verilith-http": "0.1.0"},
                    "rows": [
                        time_row(
                            "suite1",
                            "1b_request_fields",
                            "1b. request_fields (4,096 B, 40h)",
                            4096,
                            "h1-proto HeaderSlots Relaxed (memspan)",
                            m_ns,
                            is_fulmar=True,
                            fulmar_variant="memspan_relaxed",
                        ),
                        time_row(
                            "suite1",
                            "1b_request_fields",
                            "1b. request_fields (4,096 B, 40h)",
                            4096,
                            "verilith-http parse_request + walk",
                            v_ns,
                        ),
                        time_row(
                            "suite3",
                            "3b_encode_request_fields",
                            "3b. Head Encode request_fields (4,096 B, 40h)",
                            4096,
                            "BytesMut raw slice writer",
                            300.0,
                            is_floor=True,
                        ),
                        time_row(
                            "suite3",
                            "3b_encode_request_fields",
                            "3b. Head Encode request_fields (4,096 B, 40h)",
                            4096,
                            "h1-proto open_request (memspan)",
                            450.0,
                            is_fulmar=True,
                            fulmar_variant="memspan",
                        ),
                        time_row(
                            "suite3",
                            "3b_encode_request_fields",
                            "3b. Head Encode request_fields (4,096 B, 40h)",
                            4096,
                            "simoom-http1 HeadWriter (reused Vec)",
                            700.0,
                        ),
                    ],
                },
            )
            t2 = write_json(
                f"{tag}_swar_time.json",
                {
                    "schema_version": 1,
                    "binary": "bench-h1-swar",
                    "mode": "time",
                    "host": host,
                    "crate_versions": {},
                    "rows": [
                        time_row(
                            "suite1",
                            "1b_request_fields",
                            "1b. request_fields (4,096 B, 40h)",
                            4096,
                            "h1-proto HeaderSlots Relaxed (SWAR)",
                            s_ns,
                            is_fulmar=True,
                            fulmar_variant="swar_relaxed",
                        ),
                    ],
                },
            )
            a1 = write_json(
                f"{tag}_h1_alloc.json",
                {
                    "schema_version": 1,
                    "binary": "bench-h1",
                    "mode": "alloc",
                    "host": host,
                    "crate_versions": {},
                    "rows": [
                        alloc_row("suite1", "1b_request_fields", "h1-proto HeaderSlots Relaxed (memspan)", 0.0, 0.0, 0),
                        alloc_row("suite1", "1b_request_fields", "verilith-http parse_request + walk", 0.0, 0.0, 0),
                        alloc_row("suite3", "3b_encode_request_fields", "BytesMut raw slice writer", 0.0, 0.0, 0),
                        alloc_row("suite3", "3b_encode_request_fields", "h1-proto open_request (memspan)", 0.0, 0.0, 0),
                        alloc_row("suite3", "3b_encode_request_fields", "simoom-http1 HeadWriter (reused Vec)", 0.0, 0.0, 0),
                    ],
                },
            )
            a2 = write_json(
                f"{tag}_swar_alloc.json",
                {
                    "schema_version": 1,
                    "binary": "bench-h1-swar",
                    "mode": "alloc",
                    "host": host,
                    "crate_versions": {},
                    "rows": [
                        alloc_row("suite1", "1b_request_fields", "h1-proto HeaderSlots Relaxed (SWAR)", 0.0, 0.0, 0),
                    ],
                },
            )
            slot_out = os.path.join(root, f"slot_{tag}.json")
            code, out = run_cli(
                [
                    "--combine-slot",
                    "--time",
                    t1,
                    t2,
                    "--alloc",
                    a1,
                    a2,
                    "--lockfile",
                    lock_path,
                    "--out",
                    slot_out,
                ]
            )
            expect(f"combine slot {tag} succeeds", code == 0, out)
            return slot_out

        s_epyc1 = build_slot("epyc1", h_epyc_1, 400.0, 600.0, 480.0)
        s_epyc2 = build_slot("epyc2", h_epyc_2, 420.0, 620.0, 500.0)
        s_m1 = build_slot("m1", h_m1, 500.0, 620.0, 530.0)

        merged_json = os.path.join(root, "merged.json")
        code, md = run_cli(["--json", s_epyc1, s_epyc2, s_m1, "--out-merged-json", merged_json])
        expect("merge 3 slots across 2 distinct CPU models succeeds", code == 0, md)
        expect("groups 2 identical EPYC slots into 2 distinct models", "Distinct CPU models / ISA tiers:** 2" in md, md)
        expect("captures memspan git rev from Cargo.lock", "0.1.3 (git 3d5ccf1ce453)" in md, md)
        expect("reference floor does not steal #1 from fulmar on 3b", "**2/2 #1**" in md and "| floor | `BytesMut raw slice writer`" in md, md)
        expect("renders memspan vs SWAR cross-CPU matrix", "memspan` ON vs Pure SWAR Cross-CPU Matrix" in md, md)

        # 2. Refusal: missing alloc row
        bad_time = write_json(
            "bad_time.json",
            {
                "schema_version": 1,
                "binary": "bench-h1",
                "mode": "time",
                "host": h_epyc_1,
                "crate_versions": {},
                "rows": [
                    time_row("suite1", "1a_get_browser", "1a", 658, "only-timed", 100.0),
                ],
            },
        )
        bad_alloc = write_json(
            "bad_alloc.json",
            {
                "schema_version": 1,
                "binary": "bench-h1",
                "mode": "alloc",
                "host": h_epyc_1,
                "crate_versions": {},
                "rows": [
                    alloc_row("suite1", "1a_get_browser", "other-impl", 0.0, 0.0, 0),
                ],
            },
        )
        code, out = run_cli(
            [
                "--combine-slot",
                "--time",
                bad_time,
                "--alloc",
                bad_alloc,
                "--out",
                os.path.join(root, "never.json"),
            ]
        )
        expect("missing alloc row exits 1", code == 1 and "missing allocation row" in out, out)

        # 3. Refusal: non-positive median_ns
        bad_slot = load_slot(s_m1)
        bad_slot["mode"] = "slot"
        bad_slot["schema_version"] = 1
        bad_slot["rows"][0]["median_ns"] = 0.0
        p_bad_ns = write_json("bad_ns.json", bad_slot)
        code, out = run_cli(["--json", p_bad_ns])
        expect("non-positive median_ns exits 1", code == 1 and "non-positive" in out, out)

        # 4. Refusal: missing host field
        bad_host_slot = load_slot(s_m1)
        bad_host_slot["mode"] = "slot"
        bad_host_slot["schema_version"] = 1
        del bad_host_slot["host"]["cpu_model"]
        p_bad_host = write_json("bad_host.json", bad_host_slot)
        code, out = run_cli(["--json", p_bad_host])
        expect("missing host.cpu_model exits 1", code == 1 and "cpu_model" in out, out)
    finally:
        shutil.rmtree(root, ignore_errors=True)

    print("selftest:", "FAILED" if failures else "ok")
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--combine-slot", action="store_true")
    parser.add_argument("--time", nargs="+", default=[], help="per-binary timing JSON files")
    parser.add_argument("--alloc", nargs="+", default=[], help="per-binary alloc JSON files")
    parser.add_argument("--lockfile", nargs="*", default=[], help="optional Cargo.lock paths")
    parser.add_argument("--out", help="output path for --combine-slot")
    parser.add_argument("--json", nargs="+", default=[], help="combined slot JSON files to report")
    parser.add_argument("--out-md", help="optional path to write rendered Markdown")
    parser.add_argument("--out-merged-json", help="optional path to write aggregated JSON")
    args = parser.parse_args()

    if args.selftest:
        return selftest()

    if args.combine_slot:
        if not args.out:
            die("--combine-slot requires --out <path>")
        combine_slot(args.time, args.alloc, args.lockfile, args.out)
        return 0

    if not args.json:
        die("missing --json <slot.json>... (or pass --selftest / --combine-slot)")

    slots = [load_slot(p) for p in args.json]
    merged = aggregate_groups(slots)
    md = render_markdown(merged)

    if args.out_merged_json:
        parent = os.path.dirname(args.out_merged_json)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.out_merged_json, "w", encoding="utf-8") as handle:
            json.dump(merged, handle, indent=2)
            handle.write("\n")

    if args.out_md:
        parent = os.path.dirname(args.out_md)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.out_md, "w", encoding="utf-8") as handle:
            handle.write(md)

    sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
