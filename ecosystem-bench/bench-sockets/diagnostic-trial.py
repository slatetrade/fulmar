#!/usr/bin/env python3
"""Measure exact heap allocations of idle HTTP/2 (and HTTP/1.1 control) connections via valgrind massif."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import native
import run


def run_massif_case(server_bin, protocol, tls, fixture, out_dir, count=1000):
    label = f"{protocol}-{'tls' if tls else 'plain'}"
    case_dir = out_dir / label
    case_dir.mkdir(parents=True, exist_ok=True)
    massif_out = case_dir / "massif.out"
    valgrind_log = case_dir / "valgrind.log"
    port = run.free_port()
    case = {"protocol": protocol, "tls": tls}
    srv_cmd = native.server_command("fulmar", server_bin, port, case, fixture)
    vg_cmd = [
        "valgrind",
        "--tool=massif",
        f"--massif-out-file={massif_out}",
        "--stacks=no",
        "--heap=yes",
        "--depth=20",
        "--threshold=0.05",
        "--detailed-freq=1",
        "--max-snapshots=200",
        "--time-unit=B",
        f"--log-file={valgrind_log}",
    ] + srv_cmd

    proc = subprocess.Popen(
        vg_cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        env=native.environment(fixture),
        start_new_session=True,
    )
    try:
        # Wait up to 30s for valgrind-instrumented server to listen.
        deadline = time.monotonic() + 30.0
        while True:
            if proc.poll() is not None:
                err = proc.stderr.read().decode("utf-8", "replace")
                raise RuntimeError(f"server exited early under massif: {err}")
            try:
                import socket
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    break
            except OSError:
                if time.monotonic() > deadline:
                    raise RuntimeError("timed out waiting for massif server")
                time.sleep(0.2)

        # Open `count` idle connections using idle.py (1 GET /small each, held open).
        idle_cmd = [
            "/usr/bin/python3",
            str(Path(__file__).with_name("idle.py").resolve()),
            "--port", str(port),
            "--protocol", protocol,
            "--count", str(count),
            "--rate", "200",
        ]
        if tls:
            idle_cmd += ["--tls", "--ca", str(fixture["ca"])]

        idle = subprocess.Popen(
            idle_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=native.environment(fixture),
        )
        try:
            ready = idle.stdout.readline()
            if not ready.startswith("READY "):
                raise RuntimeError(f"idle.py failed: {ready!r} stderr={idle.stderr.read()!r}")
            time.sleep(2.0)
            # Trigger one more detailed snapshot at steady state via vgdb if available,
            # and also sample /proc/pid/smaps_rollup for completeness.
            idle.stdin.write("status\n")
            idle.stdin.flush()
            status = idle.stdout.readline()
            subprocess.run(["vgdb", f"--pid={proc.pid}", "detailed_snapshot", str(case_dir / "steady.massif")],
                           capture_output=True, text=True, timeout=15)
            idle.stdin.write("stop\n")
            idle.stdin.flush()
            idle.wait(timeout=30)
        finally:
            if idle.poll() is None:
                idle.kill()
                idle.wait()
    finally:
        native.stop_server(proc)

    for target_name in ("steady.massif", "massif.out"):
        path = case_dir / target_name
        if path.is_file() and path.stat().st_size > 0:
            ms = subprocess.run(
                ["ms_print", "--threshold=0.05", str(path)],
                capture_output=True, text=True, timeout=30
            )
            txt = ms.stdout
            # Demangle Rust symbols with rustfilt if installed.
            rf = subprocess.run(["rustfilt"], input=txt, capture_output=True, text=True, timeout=30)
            if rf.returncode == 0:
                txt = rf.stdout
            (case_dir / f"{target_name}.txt").write_text(txt)
    return {"label": label, "count": count, "status": status.strip(), "files": sorted(p.name for p in case_dir.iterdir())}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binaries", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.binaries = args.binaries.resolve()
    args.out.mkdir(parents=True, exist_ok=True)
    server = args.binaries / "server-fulmar"
    results = []
    with tempfile.TemporaryDirectory(prefix="idle-massif-", dir=os.environ.get("RUNNER_TEMP")) as tmp:
        fixture = native.prepare(tmp)
        for protocol, tls, count in (
            ("h1", False, 500),
            ("h2", False, 500),
            ("h2", True, 500),
        ):
            results.append(run_massif_case(server, protocol, tls, fixture, args.out, count=count))
    (args.out / "summary.json").write_text(json.dumps(results, indent=2) + "\n")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
