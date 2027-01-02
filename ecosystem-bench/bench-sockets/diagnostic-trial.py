#!/usr/bin/env python3
"""Measure exact heap allocations of idle HTTP/2 (and HTTP/1.1 control) connections via valgrind massif."""

import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

import cases
import full
import native
import nginx_ab
import run


def nginx_upload_checks(nginx, fixture, cpus, directory):
    directory.mkdir(parents=True, exist_ok=True)
    output = directory / "upload-checks.json"
    checks = []
    for path, length in (("/up", 500000), ("/small", 200)):
        label = path[1:]
        case = {"protocol": "h2", "tls": False, "method": "POST", "path": path}
        entry = {"path": path, "declared_bytes": length, "status": "failed",
                 "nginx_fixture_id": native.nginx_fixture_id(case),
                 "server_log": str(directory / f"{label}.server.log"),
                 "raw": str(directory / f"{label}.command.json")}
        try:
            with full.server("nginx", nginx, case, fixture, cpus["server"],
                             directory / f"{label}.server.log") as (_, port, server_command):
                entry["server_command"] = server_command
                argv = ["/usr/bin/python3", str(Path(__file__).with_name("verify-upload.py").resolve()),
                        "--port", str(port), "--path", path, "--bytes", str(length)]
                result = full.command(argv, out=directory / f"{label}.command.json",
                                      cpus=cpus["load"], timeout=45)
                proof = json.loads(result.stdout)
                (directory / f"{label}.proof.json").write_text(json.dumps(proof, indent=2) + "\n")
                entry["proof"] = proof
                entry["status"] = "ok"
        except Exception as exc:
            entry["error"] = repr(exc)
        checks.append(entry)
        output.write_text(json.dumps({"ranked": False, "checks": checks}, indent=2) + "\n")
    result = {"ranked": False, "checks": checks,
              "status": "ok" if all(item["status"] == "ok" for item in checks) else "failed"}
    output.write_text(json.dumps(result, indent=2) + "\n")
    return result


def mixed_timing_checks(server, h2load, case, fixture, cpus, directory, shaping):
    directory.mkdir(parents=True, exist_ok=True)
    out = directory / "mixed-timing.json"
    checks = []
    saturated_rps = None
    for mode in ("saturated", "fixed"):
        entry = {"mode": mode, "ranked": False, "status": "failed"}
        try:
            if mode == "fixed" and saturated_rps is None:
                raise ValueError("fixed-rate trial needs a successful saturated trial")
            rate = max(1, int(saturated_rps / 3)) if mode == "fixed" else None
            verified, sample, evidence = full.mixed_sample(
                "fulmar", server, case, fixture, cpus, directory / f"mixed-{mode}.json", rate, h2load, shaping)
            valid, reason = full.valid_sample(sample)
            entry.update(validation=verified, sample=sample, evidence=evidence, valid=valid, invalid_reason=reason)
            if not valid:
                raise ValueError(f"invalid mixed sample: {reason}")
            if mode == "saturated":
                saturated_rps = sample["rps"]
            entry["status"] = "ok"
        except Exception as exc:
            entry["error"] = repr(exc)
        checks.append(entry)
        out.write_text(json.dumps({"ranked": False, "samples": checks}, indent=2) + "\n")
    return checks


def read_smaps(pid):
    try:
        return Path(f"/proc/{pid}/smaps_rollup").read_text()
    except OSError as exc:
        return f"error: {exc}\n"


def parse_smaps_kb(text):
    out = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        parts = v.strip().split()
        if len(parts) == 2 and parts[1] == "kB":
            out[k] = int(parts[0]) * 1024
    return out


def wait_port(proc, port, timeout=45.0):
    deadline = time.monotonic() + timeout
    while True:
        if proc.poll() is not None:
            err = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
            raise RuntimeError(f"server exited early ({proc.returncode}): {err}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            if time.monotonic() > deadline:
                raise RuntimeError(f"timed out waiting for server on port {port}")
            time.sleep(0.1)


def run_native_case(server_bin, protocol, tls, fixture, cpus, out_dir, count=1000):
    label = f"native-{protocol}-{'tls' if tls else 'plain'}"
    case_dir = out_dir / label
    case_dir.mkdir(parents=True, exist_ok=True)
    port = run.free_port()
    case = {"protocol": protocol, "tls": tls}
    srv_cmd = native.server_command("fulmar", server_bin, port, case, fixture)
    proc = subprocess.Popen(
        srv_cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        env=native.environment(fixture),
        preexec_fn=run.affinity(cpus["server"]),
        start_new_session=True,
    )
    try:
        wait_port(proc, port, timeout=20.0)
        time.sleep(0.5)
        smaps_before = read_smaps(proc.pid)
        pss_before = full.process_pss(proc.pid)
        (case_dir / "smaps_before.txt").write_text(smaps_before)

        idle_cmd = [
            "/usr/bin/python3",
            str(Path(__file__).with_name("idle.py").resolve()),
            "--port", str(port),
            "--protocol", protocol,
            "--count", str(count),
            "--rate", "200",
            "--settle-seconds", "2.0",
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
            preexec_fn=run.affinity(cpus["load"]),
        )
        try:
            ready = idle.stdout.readline()
            if not ready.startswith("READY "):
                raise RuntimeError(f"native idle.py failed: {ready!r} stderr={idle.stderr.read()!r}")
            smaps_after = read_smaps(proc.pid)
            pss_after = full.process_pss(proc.pid)
            (case_dir / "smaps_after.txt").write_text(smaps_after)
            idle.stdin.write("status\n")
            idle.stdin.flush()
            status = idle.stdout.readline()
            idle.stdin.write("stop\n")
            idle.stdin.flush()
            idle.wait(timeout=30)
        finally:
            if idle.poll() is None:
                idle.kill()
                idle.wait()
    finally:
        native.stop_server(proc)

    b_map = parse_smaps_kb(smaps_before)
    a_map = parse_smaps_kb(smaps_after)
    delta = {k: (a_map.get(k, 0) - b_map.get(k, 0)) / count for k in ("Rss", "Pss", "Anonymous", "Private_Dirty")}
    res = {
        "label": label,
        "count": count,
        "ready": ready.strip(),
        "status": status.strip(),
        "pss_before_bytes": pss_before["total_bytes"],
        "pss_after_bytes": pss_after["total_bytes"],
        "pss_bytes_per_conn": (pss_after["total_bytes"] - pss_before["total_bytes"]) / count,
        "smaps_bytes_per_conn": delta,
    }
    (case_dir / "result.json").write_text(json.dumps(res, indent=2) + "\n")
    return res


def run_massif_case(server_bin, protocol, tls, fixture, cpus, out_dir, count=500):
    label = f"massif-{protocol}-{'tls' if tls else 'plain'}"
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
        "--vgdb=yes",
        f"--massif-out-file={massif_out}",
        "--stacks=no",
        "--heap=yes",
        "--depth=25",
        "--threshold=0.02",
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
        preexec_fn=run.affinity(cpus["server"]),
        start_new_session=True,
    )
    vgdb_logs = {}
    try:
        wait_port(proc, port, timeout=60.0)
        time.sleep(0.5)
        r0 = subprocess.run(
            ["vgdb", f"--pid={proc.pid}", "detailed_snapshot", str(case_dir / "baseline.massif")],
            capture_output=True, text=True, timeout=20,
        )
        vgdb_logs["baseline"] = {"rc": r0.returncode, "out": r0.stdout, "err": r0.stderr}
        smaps_before = read_smaps(proc.pid)
        (case_dir / "smaps_before.txt").write_text(smaps_before)

        idle_cmd = [
            "/usr/bin/python3",
            str(Path(__file__).with_name("idle.py").resolve()),
            "--port", str(port),
            "--protocol", protocol,
            "--count", str(count),
            "--rate", "100" if tls else "200",
            "--settle-seconds", "2.0",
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
            preexec_fn=run.affinity(cpus["load"]),
        )
        try:
            ready = idle.stdout.readline()
            if not ready.startswith("READY "):
                raise RuntimeError(f"massif idle.py failed: {ready!r} stderr={idle.stderr.read()!r}")
            r1 = subprocess.run(
                ["vgdb", f"--pid={proc.pid}", "detailed_snapshot", str(case_dir / "steady.massif")],
                capture_output=True, text=True, timeout=20,
            )
            vgdb_logs["steady"] = {"rc": r1.returncode, "out": r1.stdout, "err": r1.stderr}
            smaps_after = read_smaps(proc.pid)
            (case_dir / "smaps_after.txt").write_text(smaps_after)
            idle.stdin.write("status\n")
            idle.stdin.flush()
            status = idle.stdout.readline()
            idle.stdin.write("stop\n")
            idle.stdin.flush()
            idle.wait(timeout=30)
        finally:
            if idle.poll() is None:
                idle.kill()
                idle.wait()
    finally:
        native.stop_server(proc)

    (case_dir / "vgdb.json").write_text(json.dumps(vgdb_logs, indent=2) + "\n")
    for target_name in ("baseline.massif", "steady.massif", "massif.out"):
        path = case_dir / target_name
        if path.is_file() and path.stat().st_size > 0:
            ms = subprocess.run(
                ["ms_print", "--threshold=0.02", str(path)],
                capture_output=True, text=True, timeout=30,
            )
            txt = ms.stdout
            rf = subprocess.run(["rustfilt"], input=txt, capture_output=True, text=True, timeout=30)
            if rf.returncode == 0:
                txt = rf.stdout
            (case_dir / f"{target_name}.txt").write_text(txt)
    res = {
        "label": label,
        "count": count,
        "ready": ready.strip(),
        "status": status.strip(),
        "vgdb_rc": {k: v["rc"] for k, v in vgdb_logs.items()},
        "files": sorted(p.name for p in case_dir.iterdir()),
    }
    (case_dir / "result.json").write_text(json.dumps(res, indent=2) + "\n")
    return res


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binaries", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.binaries = args.binaries.resolve()
    args.out.mkdir(parents=True, exist_ok=True)
    cpus = run.topology()
    server = args.binaries / "server-fulmar"
    results = []
    with tempfile.TemporaryDirectory(prefix="idle-massif-", dir=os.environ.get("RUNNER_TEMP")) as tmp:
        fixture = native.prepare(tmp)
        for protocol, tls in (("h1", False), ("h1", True), ("h2", False), ("h2", True)):
            results.append(run_native_case(server, protocol, tls, fixture, cpus, args.out, count=1000))
        for protocol, tls in (("h1", False), ("h1", True), ("h2", False), ("h2", True)):
            results.append(run_massif_case(server, protocol, tls, fixture, cpus, args.out, count=500))
    (args.out / "summary.json").write_text(json.dumps(results, indent=2) + "\n")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
