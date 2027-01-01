#!/usr/bin/env python3
"""Measure the socket servers on one machine and retain the individual samples."""

import argparse
import http.client
import json
import math
import os
from pathlib import Path
import platform
import re
import resource
import socket
import subprocess
import sys
import time


CONTENDERS = ("fulmar", "hyper")
REQUESTS = re.compile(
    r"requests:\s*(\d+) total,\s*(\d+) started,\s*(\d+) done,\s*"
    r"(\d+) succeeded,\s*(\d+) failed"
)
STATUSES = re.compile(r"status codes:\s*(\d+) 2xx,\s*(\d+) 3xx,\s*(\d+) 4xx,\s*(\d+) 5xx")


def command_output(argv):
    return subprocess.run(argv, check=True, text=True, capture_output=True).stdout.strip()


def topology():
    allowed = os.sched_getaffinity(0)
    lines = command_output(["lscpu", "-p=CPU,CORE,SOCKET"]).splitlines()
    cores = {}
    for line in lines:
        if not line or line.startswith("#"):
            continue
        cpu, core, package = (int(value) for value in line.split(",")[:3])
        if cpu in allowed:
            cores.setdefault((package, core), []).append(cpu)
    groups = [sorted(cpus) for _, cpus in sorted(cores.items())]
    if len(groups) < 2:
        raise RuntimeError("two physical cores are required to separate server and load")
    middle = len(groups) // 2
    server = sorted(cpu for group in groups[:middle] for cpu in group)
    load = sorted(cpu for group in groups[middle:] for cpu in group)
    return {"allowed": sorted(allowed), "physical_cores": groups, "server": server, "load": load}


def affinity(cpus, min_nofile=None):
    def apply():
        os.sched_setaffinity(0, cpus)
        if min_nofile is not None:
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            target = min_nofile if hard == resource.RLIM_INFINITY else min(min_nofile, hard)
            if soft != resource.RLIM_INFINITY and soft < target:
                resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
    return apply


def cpu_ticks(pid):
    stat = Path(f"/proc/{pid}/stat").read_text()
    fields = stat[stat.rfind(")") + 2 :].split()
    return int(fields[11]), int(fields[12])


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def await_server(proc, port):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited before readiness: {proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.02)
    raise TimeoutError("server did not become ready")


def validate(port):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("GET", "/small")
        response = conn.getresponse()
        headers = list(response.getheaders())
        body = response.read()
        if response.version != 11 or response.status != 200 or body != b"a" * 400:
            raise ValueError(f"unexpected status or body: {response.status}, {len(body)} bytes")
        if response.getheader("content-type", "").lower() != "application/octet-stream":
            raise ValueError("unexpected content-type")
        if response.getheader("content-length") != "400":
            raise ValueError("unexpected content-length")
        return {"status": response.status, "http_version": response.version,
                "headers": headers, "body_bytes": len(body), "body": "400 x a"}
    finally:
        conn.close()


def quantile(values, fraction):
    values.sort()
    return values[max(0, math.ceil(fraction * len(values)) - 1)]


def parse_load(text, requested):
    counts = REQUESTS.search(text)
    codes = STATUSES.search(text)
    if not counts or not codes:
        raise ValueError("could not parse h2load request/status counts")
    total, started, done, succeeded, failed = map(int, counts.groups())
    statuses = tuple(map(int, codes.groups()))
    if (total, started, done, succeeded, failed) != (requested, requested, requested, requested, 0):
        raise ValueError(f"incomplete h2load run: {counts.group(0)}")
    if statuses != (requested, 0, 0, 0):
        raise ValueError(f"unexpected HTTP statuses: {codes.group(0)}")
    return done


def run_load(binary, port, cpus, n, out, rate=None):
    argv = ["h2load", "--h1", "-c1", "-m1", "-t1", f"-n{n}", "-N10s"]
    samples = out.with_suffix(".tsv")
    if rate is not None:
        samples.unlink(missing_ok=True)
        argv.extend([f"--rps={rate}", f"--log-file={samples}"])
    argv.append(f"http://127.0.0.1:{port}/small")
    before_user, before_sys = cpu_ticks(binary.pid)
    start = time.monotonic_ns()
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=60,
                                preexec_fn=affinity(cpus))
    except subprocess.TimeoutExpired as exc:
        out.write_text(json.dumps({"argv": argv, "timeout_seconds": 60,
                                   "stdout": str(exc.stdout), "stderr": str(exc.stderr)}, indent=2) + "\n")
        raise
    elapsed = time.monotonic_ns() - start
    out.write_text(json.dumps({"argv": argv, "returncode": result.returncode,
                               "stdout": result.stdout, "stderr": result.stderr}, indent=2) + "\n")
    after_user, after_sys = cpu_ticks(binary.pid)
    if result.returncode:
        raise RuntimeError(f"h2load exited {result.returncode}; see {out}")
    done = parse_load(result.stdout, n)
    ticks = os.sysconf("SC_CLK_TCK")
    sample = {"completed": done, "errors": 0, "elapsed_ns": elapsed,
              "user_ns": (after_user - before_user) * 1_000_000_000 // ticks,
              "sys_ns": (after_sys - before_sys) * 1_000_000_000 // ticks,
              "rps": done * 1_000_000_000 / elapsed, "rate_per_connection": rate,
              "p50_us": None, "p99_us": None, "raw": str(out)}
    if rate is not None:
        rows = [line.split() for line in samples.read_text().splitlines() if line.strip()]
        if len(rows) != n or any(len(row) < 3 or row[1] != "200" for row in rows):
            raise ValueError(f"invalid fixed-rate request log: {samples}")
        durations = [int(row[2]) for row in rows]
        sample.update(p50_us=quantile(durations[:], 0.50), p99_us=quantile(durations, 0.99),
                      request_log=str(samples))
    return sample


def measure(name, args, cpus, out, rate):
    port = free_port()
    binary = args.binaries / f"server-{name}"
    log_path = out.with_name(out.stem + "-server.log")
    with log_path.open("w") as log:
        proc = subprocess.Popen([str(binary), str(port), "h1", "-", "-"],
                                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                preexec_fn=affinity(cpus["server"]))
        try:
            await_server(proc, port)
            validation = validate(port)
            run_load(proc, port, cpus["load"], 200, out.with_name(out.stem + "-warmup.json"))
            sample = run_load(proc, port, cpus["load"], args.requests, out, rate)
            return validation, sample
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binaries", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--requests", type=int, default=3000)
    args = parser.parse_args()
    if args.rounds < 5 or args.requests < 100:
        parser.error("at least five rounds and 100 requests are required")
    args.binaries = args.binaries.resolve()
    args.out.mkdir(parents=True, exist_ok=True)
    cpus = topology()
    run = {"schema_version": 1, "run": {"pilot": True, "git_sha": os.getenv("GITHUB_SHA"),
           "run_id": os.getenv("GITHUB_RUN_ID"), "runner": os.getenv("RUNNER_NAME"),
           "arch": platform.machine(), "kernel": platform.release(),
           "cpu_topology": cpus, "lscpu": command_output(["lscpu"]),
           "h2load": command_output(["h2load", "--version"]),
           "clock_ticks_per_second": os.sysconf("SC_CLK_TCK")},
           "case": {"row": "8a", "protocol": "h1", "tls": False,
                    "connections": 1, "streams": 1, "method": "GET", "path": "/small"},
           "contenders": list(CONTENDERS), "validation": {}, "rounds": [],
           "failures": [], "omissions": [], "allocations": [], "strace": [], "callgrind": []}
    result_path = args.out / "result.json"
    try:
        for round_no in range(args.rounds):
            order = CONTENDERS[round_no % len(CONTENDERS):] + CONTENDERS[:round_no % len(CONTENDERS)]
            for contender in order:
                out = args.out / f"sat-{round_no + 1}-{contender}.json"
                try:
                    validation, sample = measure(contender, args, cpus, out, None)
                    run["validation"][contender] = validation
                    run["rounds"].append({"round": round_no + 1, "mode": "saturated",
                                          "contender": contender, **sample})
                except Exception as exc:
                    run["failures"].append({"round": round_no + 1, "mode": "saturated",
                                            "contender": contender, "error": repr(exc), "raw": str(out)})
        rates = [r["rps"] for r in run["rounds"] if r["mode"] == "saturated"]
        if len(rates) != len(CONTENDERS) * args.rounds:
            raise RuntimeError("cannot choose a fixed load after a failed saturated round")
        rate = max(1, int(min(rates) / 3))
        run["case"]["fixed_rate_per_connection"] = rate
        for round_no in range(args.rounds):
            order = CONTENDERS[round_no % len(CONTENDERS):] + CONTENDERS[:round_no % len(CONTENDERS)]
            for contender in order:
                out = args.out / f"fixed-{round_no + 1}-{contender}.json"
                try:
                    validation, sample = measure(contender, args, cpus, out, rate)
                    run["validation"][contender] = validation
                    run["rounds"].append({"round": round_no + 1, "mode": "fixed",
                                          "contender": contender, **sample})
                except Exception as exc:
                    run["failures"].append({"round": round_no + 1, "mode": "fixed",
                                            "contender": contender, "error": repr(exc), "raw": str(out)})
    finally:
        result_path.write_text(json.dumps(run, indent=2) + "\n")
    print(f"wrote {result_path}")
    if run["failures"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
