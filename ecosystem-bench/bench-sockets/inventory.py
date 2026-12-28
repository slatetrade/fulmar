#!/usr/bin/env python3
"""Collect small-exchange inventory measurements for Fulmar and ntex on one host."""

import argparse
from collections import defaultdict
import gzip
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time

import cases
import diagnostics
import full
import native
import profile as socket_profile
import run

SYMBOL = re.compile(r"^\((\d+)\)(?:\s+(.*))?$")
POSITION = re.compile(r"^(?:0x[0-9a-fA-F]+|\d+|\*|[+-]\d+)$")
ADDR_PREFIX = re.compile(r"^0x[0-9a-fA-F]+:\s*")
MAX_CALLGRIND_BYTES = 128 * 1024 * 1024


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _num(token: str) -> int:
    if not re.fullmatch(r"(?:0x[0-9a-fA-F]+|\d+)", token):
        raise ValueError(f"invalid Callgrind number: {token!r}")
    return int(token, 16 if token.startswith("0x") else 10)


def _sym(value: str, table: dict) -> str:
    match = SYMBOL.fullmatch(value)
    if not match:
        return value
    idx, name = match.groups()
    if name is not None:
        table[idx] = name
        return name
    if idx not in table:
        raise ValueError(f"undefined Callgrind symbol ID ({idx})")
    return table[idx]


def parse_callgrind_with_callers(text: str, max_summary_skew: int = 64):
    """Parse exclusive Ir and direct caller/callee edges from a raw Callgrind dump.

    Validates that exclusive self_ir sums exactly to the final totals line and that
    summary and totals agree within max_summary_skew instructions.
    Call-edge costs are never added to exclusive self_ir.
    """
    events = None
    ir_idx = None
    positions = ["line"]
    summary = None
    totals = None
    symbols = {}
    current_fn = None
    pending_callee = None
    pending_calls = None
    self_ir = defaultdict(int)
    # callers[callee][caller] = [call_count, inclusive_ir]
    callers = defaultdict(lambda: defaultdict(lambda: [0, 0]))
    callees = defaultdict(lambda: defaultdict(lambda: [0, 0]))

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if totals is not None:
            raise ValueError("Callgrind totals are not the final line")
        if line.startswith("positions:"):
            positions = line.partition(":")[2].split()
            if not positions or any(x not in ("instr", "line", "bb") for x in positions):
                raise ValueError("invalid Callgrind positions")
        elif line.startswith("events:"):
            if events is not None:
                raise ValueError("combined Callgrind parts are not supported")
            events = line.partition(":")[2].split()
            if events.count("Ir") != 1:
                raise ValueError("Callgrind has no unique Ir event")
            ir_idx = events.index("Ir")
        elif line.startswith("summary:"):
            if summary is not None:
                raise ValueError("duplicate Callgrind summary")
            summary = [_num(tok) for tok in line.partition(":")[2].split()]
        elif line.startswith("totals:"):
            totals = [_num(tok) for tok in line.partition(":")[2].split()]
        elif line.startswith("fn="):
            current_fn = _sym(line[3:], symbols)
            if not current_fn:
                raise ValueError("empty Callgrind function name")
            pending_callee = None
            pending_calls = None
        elif line.startswith("cfn="):
            pending_callee = _sym(line[4:], symbols)
        elif line.startswith("calls="):
            if pending_calls is not None:
                raise ValueError("missing Callgrind call cost")
            parts = line[6:].split()
            if not parts:
                raise ValueError("empty Callgrind calls= line")
            pending_calls = _num(parts[0])
        elif POSITION.fullmatch(line.split()[0]):
            parts = line.split()
            if events is None or len(parts) < len(positions) or any(
                not POSITION.fullmatch(part) for part in parts[:len(positions)]
            ):
                raise ValueError("invalid Callgrind cost line")
            counters = [_num(tok) for tok in parts[len(positions):]]
            if len(counters) > len(events):
                raise ValueError("too many Callgrind event counters")
            ir = counters[ir_idx] if ir_idx < len(counters) else 0
            if pending_calls is not None:
                if current_fn is None or pending_callee is None:
                    raise ValueError("Callgrind call edge missing caller or callee")
                edge = callers[pending_callee][current_fn]
                edge[0] += pending_calls
                edge[1] += ir
                out_edge = callees[current_fn][pending_callee]
                out_edge[0] += pending_calls
                out_edge[1] += ir
                pending_calls = None
                pending_callee = None
            else:
                if current_fn is None:
                    raise ValueError("Callgrind self cost has no function")
                self_ir[current_fn] += ir

    if pending_calls is not None or events is None or summary is None or totals is None:
        raise ValueError("incomplete Callgrind dump")
    summary_fields = summary + [0] * (len(events) - len(summary))
    total_fields = totals + [0] * (len(events) - len(totals))
    summary_ir = summary_fields[ir_idx]
    total_ir = total_fields[ir_idx]
    if summary_ir <= 0 or total_ir <= 0 or not self_ir:
        raise ValueError("empty Callgrind Ir totals")
    if sum(self_ir.values()) != total_ir:
        raise ValueError(
            f"Callgrind exclusive Ir sum {sum(self_ir.values())} != totals {total_ir}"
        )
    if any(abs(left - right) > max_summary_skew for left, right in zip(summary_fields, total_fields)):
        raise ValueError(f"Callgrind summary and totals differ by more than {max_summary_skew}")
    return {
        "total_ir": total_ir,
        "summary_ir": summary_ir,
        "delta_ir": total_ir - summary_ir,
        "self_ir": dict(self_ir),
        "callers": {
            callee: {caller: list(vals) for caller, vals in cmap.items()}
            for callee, cmap in callers.items()
        },
        "callees": {
            caller: {callee: list(vals) for callee, vals in cmap.items()}
            for caller, cmap in callees.items()
        },
    }


def demangle_all(symbols):
    unique = sorted(set(symbols))
    if not unique:
        return {}
    names = {}
    for start in range(0, len(unique), 128):
        names.update(socket_profile.demangle(unique[start:start + 128]))
    unresolved = [s for s in unique if s.startswith(("_R", "_ZN")) and names.get(s, s) == s]
    tool = shutil.which("c++filt")
    if unresolved and tool:
        for start in range(0, len(unresolved), 128):
            chunk = unresolved[start:start + 128]
            try:
                res = subprocess.run([tool, *chunk], capture_output=True, text=True, timeout=15, check=False)
            except (OSError, subprocess.TimeoutExpired):
                continue
            decoded = res.stdout.splitlines()
            if res.returncode == 0 and len(decoded) == len(chunk):
                names.update(zip(chunk, decoded))
    return names


def build_callgrind_report(diagnostic: dict, output: Path, max_summary_skew: int = 64) -> dict:
    """Parse all validated Callgrind dumps for a run, retaining callers and full symbols."""
    if diagnostic.get("status") != "ok":
        raise ValueError(diagnostic.get("reason", "Callgrind profile unavailable"))
    completed = diagnostic.get("completed")
    if not isinstance(completed, int) or isinstance(completed, bool) or completed <= 0:
        raise ValueError("Callgrind completion count missing")
    directory = Path(diagnostic["artifact_dir"])
    sources = diagnostic.get("callgrind_sources") or []
    if not sources:
        raise ValueError("Callgrind sources missing")

    total_ir = 0
    summary_ir = 0
    self_ir = defaultdict(int)
    callers = defaultdict(lambda: defaultdict(lambda: [0, 0]))
    callees = defaultdict(lambda: defaultdict(lambda: [0, 0]))

    for source in sources:
        path = directory / source["path"]
        with (gzip.open(path, "rb") if path.suffix == ".gz" else path.open("rb")) as stream:
            raw = stream.read(MAX_CALLGRIND_BYTES + 1)
        if len(raw) > MAX_CALLGRIND_BYTES or hashlib.sha256(raw).hexdigest() != source.get("sha256"):
            raise ValueError(f"Callgrind source hash or size mismatch: {path}")
        parsed = parse_callgrind_with_callers(raw.decode("utf-8"), max_summary_skew=max_summary_skew)
        total_ir += parsed["total_ir"]
        summary_ir += parsed["summary_ir"]
        for fn, ir in parsed["self_ir"].items():
            if ir:
                self_ir[fn] += ir
        for callee, cmap in parsed["callers"].items():
            for caller, (cnt, inc) in cmap.items():
                edge = callers[callee][caller]
                edge[0] += cnt
                edge[1] += inc
        for caller, cmap in parsed["callees"].items():
            for callee, (cnt, inc) in cmap.items():
                edge = callees[caller][callee]
                edge[0] += cnt
                edge[1] += inc

    if total_ir != diagnostic.get("total_ir") or sum(self_ir.values()) != total_ir:
        raise ValueError("reconstructed Callgrind exclusive Ir sum does not match totals")

    all_syms = set(self_ir.keys())
    for callee, cmap in callers.items():
        all_syms.add(callee)
        all_syms.update(cmap.keys())
    names = demangle_all(all_syms)
    unresolved = [s for s in sorted(all_syms) if s.startswith(("_R", "_ZN")) and names.get(s, s) == s]

    entries = []
    for raw_fn, ir in sorted(self_ir.items(), key=lambda kv: (-kv[1], kv[0])):
        caller_rows = [
            {
                "raw_name": raw_caller,
                "name": names.get(raw_caller, raw_caller),
                "calls": cnt,
                "inclusive_ir": inc,
            }
            for raw_caller, (cnt, inc) in sorted(
                callers.get(raw_fn, {}).items(),
                key=lambda kv: (-kv[1][1], -kv[1][0], kv[0]),
            )
        ]
        entries.append({
            "raw_name": raw_fn,
            "name": names.get(raw_fn, raw_fn),
            "self_ir": ir,
            "self_ir_per_exchange": ir / completed,
            "fraction": ir / total_ir,
            "callers": caller_rows,
        })

    # Also retain direct caller edges for allocator / deallocator symbols even if low self_ir
    alloc_symbols = {}
    for sym in sorted(all_syms):
        demangled = names.get(sym, sym)
        low = demangled.lower()
        if any(tok in low for tok in ("malloc", "calloc", "realloc", "free", "__rust_alloc", "__rust_dealloc", "__rust_realloc")):
            if callers.get(sym):
                alloc_symbols[sym] = {
                    "name": demangled,
                    "self_ir": self_ir.get(sym, 0),
                    "callers": [
                        {
                            "raw_name": rc,
                            "name": names.get(rc, rc),
                            "calls": cnt,
                            "inclusive_ir": inc,
                        }
                        for rc, (cnt, inc) in sorted(
                            callers[sym].items(),
                            key=lambda kv: (-kv[1][0], -kv[1][1], kv[0]),
                        )
                    ],
                }

    payload = {
        "completed": completed,
        "total_ir": total_ir,
        "summary_ir": summary_ir,
        "delta_ir": total_ir - summary_ir,
        "ir_per_exchange": total_ir / completed,
        "unresolved_symbols": unresolved,
        "functions": entries,
        "allocator_callers": alloc_symbols,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("wb") as raw_out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, mtime=0) as gz:
            gz.write((json.dumps(payload, indent=2) + "\n").encode("utf-8"))
    return {
        "status": "ok",
        "path": str(output),
        "completed": completed,
        "total_ir": total_ir,
        "summary_ir": summary_ir,
        "delta_ir": total_ir - summary_ir,
        "ir_per_exchange": total_ir / completed,
        "function_count": len(entries),
        "unresolved_count": len(unresolved),
        "top25": [
            {
                "rank": idx,
                "name": e["name"],
                "raw_name": e["raw_name"],
                "self_ir": e["self_ir"],
                "self_ir_per_exchange": e["self_ir_per_exchange"],
                "fraction": e["fraction"],
                "top_callers": e["callers"][:5],
            }
            for idx, e in enumerate(entries[:25], 1)
        ],
    }


def await_port(proc, port: int, timeout: float = 60.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited before readiness: {proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError("server did not become ready within timeout")


def strip_addr(frame: str) -> str:
    return ADDR_PREFIX.sub("", frame).strip()


def dhat_aggregate(data: dict) -> dict:
    """Group DHAT program points by address-stripped call stack."""
    ftbl = data["ftbl"]
    groups = defaultdict(lambda: [0, 0])  # [blocks, bytes]
    total_blocks = 0
    total_bytes = 0
    for pp in data["pps"]:
        tbk = int(pp["tbk"])
        tb = int(pp["tb"])
        total_blocks += tbk
        total_bytes += tb
        stack = tuple(strip_addr(ftbl[idx]) for idx in pp["fs"])
        groups[stack][0] += tbk
        groups[stack][1] += tb
    return {
        "total_blocks": total_blocks,
        "total_bytes": total_bytes,
        "stacks": groups,
    }


def diff_dhat(low_data: dict, high_data: dict, delta_exchanges: int) -> dict:
    """Compute per-stack allocation differences between high and low request counts."""
    low = dhat_aggregate(low_data)
    high = dhat_aggregate(high_data)
    all_stacks = set(low["stacks"].keys()) | set(high["stacks"].keys())
    rows = []
    for stack in all_stacks:
        lb, lbytes = low["stacks"].get(stack, (0, 0))
        hb, hbytes = high["stacks"].get(stack, (0, 0))
        db = hb - lb
        dbytes = hbytes - lbytes
        if db != 0 or dbytes != 0:
            rows.append({
                "delta_blocks": db,
                "delta_bytes": dbytes,
                "blocks_per_exchange": db / delta_exchanges,
                "bytes_per_block": (dbytes / db) if db else 0.0,
                "bytes_per_exchange": dbytes / delta_exchanges,
                "low_blocks": lb,
                "high_blocks": hb,
                "stack": list(stack),
            })
    rows.sort(key=lambda r: (-abs(r["delta_blocks"]), -abs(r["delta_bytes"]), r["stack"]))
    return {
        "delta_exchanges": delta_exchanges,
        "low_total_blocks": low["total_blocks"],
        "high_total_blocks": high["total_blocks"],
        "delta_total_blocks": high["total_blocks"] - low["total_blocks"],
        "delta_blocks_per_exchange": (high["total_blocks"] - low["total_blocks"]) / delta_exchanges,
        "low_total_bytes": low["total_bytes"],
        "high_total_bytes": high["total_bytes"],
        "delta_total_bytes": high["total_bytes"] - low["total_bytes"],
        "delta_bytes_per_exchange": (high["total_bytes"] - low["total_bytes"]) / delta_exchanges,
        "sites": rows,
    }


def run_dhat_pass(name: str, binary: Path, case: dict, fixture: dict, cpus: dict,
                  h2load: Path, warm_requests: int, batch_requests: int, out_dir: Path, label: str) -> dict:
    """Run server under Valgrind DHAT for warmup + optional measured batch and retain JSON."""
    out_dir.mkdir(parents=True, exist_ok=True)
    port = run.free_port()
    dhat_json = out_dir / f"dhat-{label}.json"
    vg_log = out_dir / f"dhat-{label}.valgrind.log"
    srv_log = out_dir / f"dhat-{label}.server.log"
    dhat_json.unlink(missing_ok=True)

    server_cmd = native.server_command(name, binary, port, case, fixture)
    vg_cmd = [
        "valgrind",
        "--tool=dhat",
        f"--dhat-out-file={dhat_json}",
        f"--log-file={vg_log}",
        "--read-inline-info=yes",
        "--num-callers=32",
        *server_cmd,
    ]
    env = native.environment(fixture)
    with srv_log.open("w") as log:
        proc = subprocess.Popen(
            vg_cmd,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=log,
            env=env,
            start_new_session=True,
            preexec_fn=run.affinity(cpus["server"]),
        )
    try:
        await_port(proc, port, timeout=90.0)
        warm_case = {**case, "connections": 1, "streams": 1}
        warm_cmd = full.h2load_args(h2load, name, warm_case, port, fixture, warm_requests)
        warm_res = full.command(warm_cmd, out=out_dir / f"dhat-{label}.warmup.json",
                                env=env, cpus=cpus["load"], timeout=120)
        full.verify_protocol(warm_res.stdout, warm_case)
        warm_done = run.parse_load(warm_res.stdout, warm_requests)

        batch_done = 0
        if batch_requests > 0:
            batch_cmd = full.h2load_args(h2load, name, case, port, fixture, batch_requests)
            batch_res = full.command(batch_cmd, out=out_dir / f"dhat-{label}.batch.json",
                                     env=env, cpus=cpus["load"], timeout=240)
            full.verify_protocol(batch_res.stdout, case)
            batch_done = run.parse_load(batch_res.stdout, batch_requests)

        if proc.poll() is not None:
            raise RuntimeError(f"DHAT server exited prematurely: {proc.returncode}")
        proc.terminate()
        try:
            proc.wait(timeout=90)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise RuntimeError("DHAT server did not exit cleanly after SIGTERM")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    if not dhat_json.is_file() or dhat_json.stat().st_size == 0:
        raise RuntimeError(f"DHAT output missing or empty: {dhat_json}")
    raw_bytes = dhat_json.read_bytes()
    parsed = json.loads(raw_bytes.decode("utf-8"))
    if "dhatFileVersion" not in parsed or "pps" not in parsed or "ftbl" not in parsed:
        raise ValueError(f"invalid DHAT JSON structure in {dhat_json}")
    agg = dhat_aggregate(parsed)
    gz_path = out_dir / f"dhat-{label}.json.gz"
    with gz_path.open("wb") as f:
        with gzip.GzipFile(filename="", mode="wb", fileobj=f, mtime=0) as gz:
            gz.write(raw_bytes)
    dhat_json.unlink()
    return {
        "label": label,
        "status": "ok",
        "warm_completed": warm_done,
        "batch_completed": batch_done,
        "total_blocks": agg["total_blocks"],
        "total_bytes": agg["total_bytes"],
        "program_points": len(parsed["pps"]),
        "dhat_file": str(gz_path),
        "dhat_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "parsed": parsed,
    }


def recover_multiworker_callgrind(diag: dict, expected_requests: int, expected_proto: str) -> tuple[dict, int]:
    """Validate an explicit multi-worker Callgrind dump whose summary skew exceeds 64 Ir.

    Requires clean callgrind_control sequence, exact h2load completion count, exact equality
    between the sum of exclusive self Ir and final totals, and |summary - totals| <= 0.05% of totals.
    """
    directory = Path(diag["artifact_dir"])
    ctrl = (directory / "callgrind-control.log").read_text(errors="replace")
    load = (directory / "load.stdout").read_text(errors="replace")
    completed = run.parse_load(load, expected_requests)
    if f"Application protocol: {expected_proto}" not in load:
        raise RuntimeError(f"unexpected protocol in load.stdout, expected {expected_proto}")
    dumps = sorted(directory.glob("callgrind.*.1*"))
    if len(dumps) != 1:
        raise RuntimeError(f"expected one explicit dump in {directory}, found {len(dumps)}")
    dump = dumps[0]
    match = re.fullmatch(r"callgrind\.(\d+)\.1(?:\.gz)?", dump.name)
    if not match:
        raise RuntimeError(f"unexpected Callgrind dump filename: {dump.name}")
    pid = match.group(1)
    for action in ("instrumentation on", "zero", "dump workload", "instrumentation off"):
        if f"sending command {action} to pid {pid}" not in ctrl:
            raise RuntimeError(f"missing Callgrind control command {action!r} for pid {pid}")
    with (gzip.open(dump, "rb") if dump.suffix == ".gz" else dump.open("rb")) as f:
        raw = f.read(MAX_CALLGRIND_BYTES + 1)
    if len(raw) > MAX_CALLGRIND_BYTES:
        raise RuntimeError("Callgrind dump exceeds size limit")
    # Probe total first with generous skew, then enforce 0.05% cap
    text = raw.decode("utf-8")
    tot_match = re.findall(r"^totals:\s*(\d+)", text, re.MULTILINE)
    if len(tot_match) != 1:
        raise RuntimeError("missing unique totals line in Callgrind dump")
    total_ir = int(tot_match[0])
    skew_cap = max(64, int(total_ir * 0.0005))
    parsed = parse_callgrind_with_callers(text, max_summary_skew=skew_cap)
    recovered = {
        **diag,
        "status": "ok",
        "reason": None,
        "completed": completed,
        "total_ir": parsed["total_ir"],
        "summary_ir": parsed["summary_ir"],
        "delta_ir": parsed["delta_ir"],
        "summary_skew_note": "multi-worker explicit dump summary skew within 0.05%; exclusive sum equals totals",
        "callgrind_sources": [{
            "path": dump.name,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "summary_ir": parsed["summary_ir"],
            "totals_ir": parsed["total_ir"],
            "delta_ir": parsed["delta_ir"],
        }],
    }
    return recovered, skew_cap


def summarize_timing(rounds: list, contenders: tuple) -> dict:
    summary = {}
    for name in contenders:
        valid = [r for r in rounds if r["contender"] == name and r.get("valid")]
        if not valid:
            continue
        def stats(fn):
            vals = [fn(r) for r in valid]
            return {"median": statistics.median(vals), "min": min(vals), "max": max(vals), "values": vals}
        summary[name] = {
            "rounds": len(valid),
            "cpu_ns_per_exchange": stats(lambda r: r["cpu_ns_per_exchange"]),
            "user_ns_per_exchange": stats(lambda r: r["user_ns"] / r["completed"]),
            "sys_ns_per_exchange": stats(lambda r: r["sys_ns"] / r["completed"]),
            "rps": stats(lambda r: r["rps"]),
        }
    if "fulmar" in summary and "ntex" in summary:
        f_med = summary["fulmar"]["cpu_ns_per_exchange"]["median"]
        n_med = summary["ntex"]["cpu_ns_per_exchange"]["median"]
        summary["fulmar_over_ntex_cpu"] = f_med / n_med if n_med else None
    return summary


def run_workload(label: str, case: dict, fulmar_bin: Path, fulmar_count: Path,
                 ntex_bin: Path, ntex_count: Path, h2load: Path, fixture: dict,
                 cpus: dict, out_dir: Path, rounds: int,
                 alloc_counts: tuple, profile_requests: int,
                 dhat_batches: tuple) -> dict:
    for sub in ("timing", "alloc", "callgrind", "strace", "dhat"):
        (out_dir / sub).mkdir(parents=True, exist_ok=True)
    record = {
        "label": label,
        "case": case,
        "binaries": {
            "fulmar": {"path": str(fulmar_bin), "sha256": sha256(fulmar_bin)},
            "fulmar_count": {"path": str(fulmar_count), "sha256": sha256(fulmar_count)},
            "ntex": {"path": str(ntex_bin), "sha256": sha256(ntex_bin)},
            "ntex_count": {"path": str(ntex_count), "sha256": sha256(ntex_count)},
        },
        "calibration": [],
        "timing_rounds": [],
        "timing_summary": {},
        "allocations": {},
        "callgrind": {},
        "strace": {},
        "dhat": {},
        "failures": [],
    }
    timing_bins = {"fulmar": fulmar_bin, "ntex": ntex_bin}
    count_bins = {"fulmar": fulmar_count, "ntex": ntex_count}

    # 1. Calibration + paired saturated CPU timing (5 rotated rounds)
    cal_n = 2000
    cal_rps = []
    for name in ("fulmar", "ntex"):
        try:
            _, sample = full.server_sample(
                name, timing_bins[name], case, fixture, cpus,
                out_dir / "timing" / f"cal-{name}.json", cal_n, None, h2load,
            )
            valid, reason = full.valid_sample(sample)
            record["calibration"].append({"contender": name, "valid": valid, "invalid_reason": reason, **sample})
            if sample.get("rps", 0) > 0:
                cal_rps.append(sample["rps"])
        except Exception as exc:
            record["failures"].append({"stage": "calibration", "contender": name, "error": repr(exc)})

    if len(cal_rps) == 2:
        sat_n = max(cal_n, math.ceil(max(cal_rps) * 1.0))
        record["saturated_requests"] = sat_n
        for rno in range(1, rounds + 1):
            order = ("fulmar", "ntex") if rno % 2 == 1 else ("ntex", "fulmar")
            for name in order:
                try:
                    _, sample = full.server_sample(
                        name, timing_bins[name], case, fixture, cpus,
                        out_dir / "timing" / f"round-{rno}-{name}.json", sat_n, None, h2load,
                    )
                    valid, reason = full.valid_sample(sample)
                    record["timing_rounds"].append({
                        "round": rno, "contender": name, "valid": valid, "invalid_reason": reason, **sample,
                    })
                except Exception as exc:
                    record["failures"].append({"stage": "timing", "round": rno, "contender": name, "error": repr(exc)})
        record["timing_summary"] = summarize_timing(record["timing_rounds"], ("fulmar", "ntex"))

    # 2. Allocation counting (stats_alloc) at standard and steady-state request counts
    for name in ("fulmar", "ntex"):
        record["allocations"][name] = {}
        for req_n in alloc_counts:
            try:
                diag = full.server_allocations(
                    name, count_bins[name], case, fixture, cpus,
                    out_dir / "alloc" / f"{name}-n{req_n}.json", req_n, h2load,
                )
                record["allocations"][name][str(req_n)] = diag
            except Exception as exc:
                record["failures"].append({"stage": "allocations", "contender": name, "n": req_n, "error": repr(exc)})
        low_n, high_n = alloc_counts
        if str(low_n) in record["allocations"][name] and str(high_n) in record["allocations"][name]:
            a_low = record["allocations"][name][str(low_n)]["allocations"]
            a_high = record["allocations"][name][str(high_n)]["allocations"]
            delta_per_ex = (a_high - a_low) / (high_n - low_n)
            record["allocations"][name]["steady_state_per_exchange"] = delta_per_ex
            record["allocations"][name]["amortized_setup_blocks"] = a_low - low_n * delta_per_ex

    # 3. Callgrind (with full caller edges) for both fulmar and ntex
    prof_case = {**case, "profile_requests": profile_requests}
    expected_proto = full.expected_protocol(case)
    for name in ("fulmar", "ntex"):
        try:
            port = run.free_port()
            cg_raw_dir = out_dir / "callgrind" / name
            cg_raw_dir.mkdir(parents=True, exist_ok=True)
            diag = diagnostics.invoke(
                "callgrind", name, "server", timing_bins[name],
                prof_case, fixture, cpus, h2load, port, cg_raw_dir,
            )
            skew_cap = 64
            if diag.get("status") != "ok":
                if (name == "ntex"
                        and diag.get("reason") == "Callgrind summary and totals differ by more than 64"):
                    diag, skew_cap = recover_multiworker_callgrind(diag, profile_requests, expected_proto)
                else:
                    raise RuntimeError(diag.get("reason", "callgrind failed"))
            report = build_callgrind_report(diag, cg_raw_dir / "callgrind-callers.json.gz", max_summary_skew=skew_cap)
            # Compress any uncompressed raw callgrind dump files so artifacts stay compact
            for src in diag.get("callgrind_sources", []):
                p = Path(diag["artifact_dir"]) / src["path"]
                if p.is_file() and p.suffix != ".gz":
                    gz = p.with_name(p.name + ".gz")
                    with p.open("rb") as f_in, gzip.open(gz, "wb") as f_out:
                        shutil.copyfileobj(f_in, f_out)
                    p.unlink()
                    src["path"] = gz.name
            record["callgrind"][name] = {"diagnostic": diag, "report": report}
        except Exception as exc:
            record["failures"].append({"stage": "callgrind", "contender": name, "error": repr(exc)})

    # 4. strace -c -f for both fulmar and ntex
    for name in ("fulmar", "ntex"):
        try:
            port = run.free_port()
            st_dir = out_dir / "strace" / name
            st_dir.mkdir(parents=True, exist_ok=True)
            diag = diagnostics.invoke(
                "strace", name, "server", timing_bins[name],
                prof_case, fixture, cpus, h2load, port, st_dir,
            )
            record["strace"][name] = diag
        except Exception as exc:
            record["failures"].append({"stage": "strace", "contender": name, "error": repr(exc)})

    # 5. Valgrind DHAT differential per-line allocation attribution for fulmar
    warm_n, low_b, high_b = dhat_batches
    dhat_runs = {}
    for dlabel, bn in (("warm", 0), (f"n{low_b}", low_b), (f"n{high_b}", high_b)):
        try:
            res = run_dhat_pass(
                "fulmar", fulmar_bin, case, fixture, cpus, h2load,
                warm_n, bn, out_dir / "dhat", dlabel,
            )
            dhat_runs[dlabel] = res
            record["dhat"][dlabel] = {k: v for k, v in res.items() if k != "parsed"}
        except Exception as exc:
            record["failures"].append({"stage": "dhat", "label": dlabel, "error": repr(exc)})

    if f"n{low_b}" in dhat_runs and f"n{high_b}" in dhat_runs:
        diff = diff_dhat(dhat_runs[f"n{low_b}"]["parsed"], dhat_runs[f"n{high_b}"]["parsed"], high_b - low_b)
        diff_path = out_dir / "dhat" / "dhat-diff-steady.json.gz"
        with diff_path.open("wb") as f:
            with gzip.GzipFile(filename="", mode="wb", fileobj=f, mtime=0) as gz:
                gz.write((json.dumps(diff, indent=2) + "\n").encode("utf-8"))
        record["dhat"]["steady_diff"] = {
            "path": str(diff_path),
            "delta_exchanges": diff["delta_exchanges"],
            "delta_total_blocks": diff["delta_total_blocks"],
            "delta_blocks_per_exchange": diff["delta_blocks_per_exchange"],
            "delta_total_bytes": diff["delta_total_bytes"],
            "delta_bytes_per_exchange": diff["delta_bytes_per_exchange"],
            "top_sites": diff["sites"][:30],
        }
    if "warm" in dhat_runs and f"n{low_b}" in dhat_runs:
        diff_setup = diff_dhat(dhat_runs["warm"]["parsed"], dhat_runs[f"n{low_b}"]["parsed"], low_b)
        setup_path = out_dir / "dhat" / "dhat-diff-with-setup.json.gz"
        with setup_path.open("wb") as f:
            with gzip.GzipFile(filename="", mode="wb", fileobj=f, mtime=0) as gz:
                gz.write((json.dumps(diff_setup, indent=2) + "\n").encode("utf-8"))
        record["dhat"]["with_setup_diff"] = {
            "path": str(setup_path),
            "delta_exchanges": diff_setup["delta_exchanges"],
            "delta_total_blocks": diff_setup["delta_total_blocks"],
            "delta_blocks_per_exchange": diff_setup["delta_blocks_per_exchange"],
            "delta_total_bytes": diff_setup["delta_total_bytes"],
            "delta_bytes_per_exchange": diff_setup["delta_bytes_per_exchange"],
        }

    full.save(out_dir / "workload.json", record)
    return record


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--arch", required=True)
    parser.add_argument("--paired-build", required=True, type=Path)
    parser.add_argument("--paired-load", required=True, type=Path)
    parser.add_argument("--ntex-build", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args()

    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    cpus = run.topology()
    h2load = (args.paired_load / "bin" / "h2load").resolve()
    fulmar_h2 = (args.paired_build / "bin" / "32" / "server-fulmar").resolve()
    fulmar_h2_count = (args.paired_build / "bin" / "32" / "server-fulmar-count").resolve()
    fulmar_h1 = (args.paired_build / "bin" / "base" / "server-fulmar").resolve()
    fulmar_h1_count = (args.paired_build / "bin" / "base" / "server-fulmar-count").resolve()
    ntex_bin = (args.ntex_build / "bin" / "server-ntex").resolve()
    ntex_count = (args.ntex_build / "bin" / "server-ntex-count").resolve()

    for path in (h2load, fulmar_h2, fulmar_h2_count, fulmar_h1, fulmar_h1_count, ntex_bin, ntex_count):
        if not path.is_file():
            raise FileNotFoundError(f"required binary missing: {path}")

    source_meta = {}
    src_json = args.paired_build / "provenance" / "source.json"
    if src_json.is_file():
        source_meta = json.loads(src_json.read_text())

    machine = {
        "arch": args.arch,
        "platform": platform.platform(),
        "kernel": platform.release(),
        "runner": os.environ.get("RUNNER_NAME", ""),
        "run_id": os.environ.get("GITHUB_RUN_ID", ""),
        "job_id": os.environ.get("GITHUB_JOB", ""),
        "clock_ticks_per_second": os.sysconf("SC_CLK_TCK"),
        "cpu_topology": cpus,
        "lscpu": run.command_output(["lscpu"]),
        "h2load_version": run.command_output([str(h2load), "--version"]),
        "h2load_sha256": sha256(h2load),
        "valgrind_version": run.command_output(["valgrind", "--version"]),
        "fulmar_source": source_meta,
    }

    summary = {
        "schema_version": 1,
        "kind": "exchange-inventory",
        "machine": machine,
        "workloads": {},
        "finished": False,
    }
    full.save(out / "inventory.json", summary)

    with tempfile.TemporaryDirectory(prefix="exchange-inventory-fixture-") as tmp:
        fixture = native.prepare(Path(tmp))

        h2_case = cases.case("8a", "h2", False, connections=1, streams=100)
        summary["workloads"]["h2-plain-c1-m100"] = run_workload(
            label="h2-plain-c1-m100",
            case=h2_case,
            fulmar_bin=fulmar_h2,
            fulmar_count=fulmar_h2_count,
            ntex_bin=ntex_bin,
            ntex_count=ntex_count,
            h2load=h2load,
            fixture=fixture,
            cpus=cpus,
            out_dir=out / "h2-plain-c1-m100",
            rounds=args.rounds,
            alloc_counts=(1000, 10000),
            profile_requests=1000,
            dhat_batches=(200, 400, 1400),
        )
        full.save(out / "inventory.json", summary)

        h1_case = cases.case("8a", "h1", False, connections=32, streams=1)
        summary["workloads"]["h1-plain-c32-m1"] = run_workload(
            label="h1-plain-c32-m1",
            case=h1_case,
            fulmar_bin=fulmar_h1,
            fulmar_count=fulmar_h1_count,
            ntex_bin=ntex_bin,
            ntex_count=ntex_count,
            h2load=h2load,
            fixture=fixture,
            cpus=cpus,
            out_dir=out / "h1-plain-c32-m1",
            rounds=args.rounds,
            alloc_counts=(320, 3200),
            profile_requests=1600,
            dhat_batches=(200, 320, 3520),
        )

    summary["finished"] = True
    full.save(out / "inventory.json", summary)

    failures = []
    for wl, data in summary["workloads"].items():
        for f in data.get("failures", []):
            failures.append((wl, f))
    if failures:
        sys.stderr.write(f"Inventory recorded failures: {json.dumps(failures, indent=2)}\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
