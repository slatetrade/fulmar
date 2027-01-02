#!/usr/bin/env python3
"""Run selected socket cases on one runner, preserving each individual sample."""

import argparse
import contextlib
import gzip
import json
import math
import os
from pathlib import Path
import platform
import re
import selectors
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import uuid

import cases
import diagnostics
import native
import run
import traffic

SERVER_NAMES = ("fulmar", "hyper", "actix", "ntex", "nginx", "monoio", "nghttpd")
ASYNC_CLIENTS = ("fulmar", "hyper", "reqwest", "curl")
BLOCKING_CLIENTS = ("fulmar-blocking", "ureq", "curl-blocking")
TICK = os.sysconf("SC_CLK_TCK")


def command(argv, *, out=None, env=None, cpus=None, timeout=60, stdin=None):
    try:
        result = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=timeout,
                                env=env, preexec_fn=run.affinity(cpus) if cpus else None)
        record = {"argv": argv, "returncode": result.returncode,
                  "stdout": result.stdout, "stderr": result.stderr}
    except subprocess.TimeoutExpired as exc:
        record = {"argv": argv, "timeout_seconds": timeout,
                  "stdout": str(exc.stdout), "stderr": str(exc.stderr)}
        if out:
            out.write_text(json.dumps(record, indent=2) + "\n")
        raise
    if out:
        out.write_text(json.dumps(record, indent=2) + "\n")
    if result.returncode:
        raise RuntimeError(f"{Path(argv[0]).name} exited {result.returncode}: {result.stderr[-1000:]}")
    return result


def process_tree(pid):
    pending, seen = [pid], set()
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        try:
            children = Path(f"/proc/{current}/task/{current}/children").read_text().split()
        except FileNotFoundError:
            continue
        pending.extend(map(int, children))
    return sorted(seen)


def cpu_snapshot(pid):
    values = {}
    for child in process_tree(pid):
        try:
            text = Path(f"/proc/{child}/stat").read_text()
            fields = text[text.rfind(")") + 2:].split()
            values[str(child)] = {"user_ticks": int(fields[11]), "sys_ticks": int(fields[12]),
                                  "start_ticks": int(fields[19])}
        except FileNotFoundError:
            raise RuntimeError(f"process {child} exited while sampling CPU")
    return values


def cpu_delta(before, after):
    if before.keys() != after.keys():
        raise RuntimeError("server process tree changed during the measurement")
    user = system = 0
    for pid, first in before.items():
        last = after[pid]
        if first["start_ticks"] != last["start_ticks"]:
            raise RuntimeError("server process identity changed during the measurement")
        user += last["user_ticks"] - first["user_ticks"]
        system += last["sys_ticks"] - first["sys_ticks"]
    return user * 1_000_000_000 // TICK, system * 1_000_000_000 // TICK


def process_pss(pid):
    total = 0
    per_process = {}
    for child in process_tree(pid):
        for line in Path(f"/proc/{child}/smaps_rollup").read_text().splitlines():
            if line.startswith("Pss:"):
                value = int(line.split()[1]) * 1024
                per_process[str(child)] = value
                total += value
                break
        else:
            raise RuntimeError(f"PSS not available for {child}")
    return {"total_bytes": total, "processes": per_process}


@contextlib.contextmanager
def server(name, binary, case, fixture, cpus, log_path, counting=False):
    port = run.free_port()
    argv = native.server_command(name, binary, port, case, fixture)
    idle_count = case.get("idle_connections", 0)
    min_nofile = max(8192, idle_count + 1024) if idle_count else None
    with log_path.open("w") as log:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE if counting else subprocess.DEVNULL,
                                stdout=subprocess.PIPE if counting else log, stderr=log,
                                text=counting, env=native.environment(fixture), start_new_session=True,
                                preexec_fn=run.affinity(cpus, min_nofile=min_nofile))
        try:
            run.await_server(proc, port)
            yield proc, port, argv
        finally:
            native.stop_server(proc)


def url(case, port, name):
    scheme = "https" if case["tls"] else "http"
    return f"{scheme}://127.0.0.1:{port}{native.path_for(name, case['path'])}"


def validate(name, case, port, fixture, out, cpus, keep_body=False):
    body_path, head_path = out.with_suffix(".body"), out.with_suffix(".headers")
    argv = ["/usr/bin/curl", "--silent", "--show-error", "--max-time", "15",
            "--output", str(body_path), "--dump-header", str(head_path),
            "--write-out", "%{http_version} %{http_code}"]
    if case["protocol"] == "h1":
        argv.append("--http1.1")
    else:
        argv.append("--http2" if case["tls"] else "--http2-prior-knowledge")
    if case["tls"]:
        argv += ["--cacert", str(fixture["ca"]), "--tlsv1.3", "--tls-max", "1.3",
                 "--tls13-ciphers", "TLS_AES_128_GCM_SHA256"]
    if case["method"] == "POST":
        data = "upload-200" if case["request_bytes"] == 200 else "upload-500k"
        argv += ["--data-binary", "@" + str(fixture["root"] / data)]
    argv.append(url(case, port, name))
    response = command(argv, out=out, env=native.environment(fixture), cpus=cpus, timeout=20)
    expected_version = "2" if case["protocol"] == "h2" else "1.1"
    if response.stdout.strip() != f"{expected_version} 200":
        raise ValueError(f"unexpected protocol/status: {response.stdout!r}")
    header_text = head_path.read_text()
    last_head = header_text.strip().split("\n\n")[-1]
    headers = []
    for line in last_head.splitlines()[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers.append((key.lower(), value.strip()))
    values = dict(headers)
    body = body_path.read_bytes()
    if values.get("content-type", "").lower() != "application/octet-stream":
        raise ValueError("content type differs")
    if values.get("content-length") != str(case["response_bytes"]):
        raise ValueError("content length differs or is absent")
    if len(body) != case["response_bytes"] or body != b"a" * case["response_bytes"]:
        raise ValueError(f"response body differs: {len(body)} bytes")
    if not keep_body:
        body_path.unlink()
    verified = {"status": 200, "http_version": expected_version,
                "content_type": "application/octet-stream", "body_bytes": len(body),
                "body_verified": True, "headers": headers,
                "additional_fields": [list(item) for item in headers if item[0] not in ("content-type", "content-length")],
                "headers_file": str(head_path), "raw": str(out)}
    if keep_body:
        verified["body_file"] = str(body_path)
    if name == "nginx":
        identity = native.nginx_fixture_id(case, fixture.get("nginx_small_mode", "literal"),
                                           fixture.get("nginx_body_mode", "buffered"))
        if identity is not None:
            verified["nginx_fixture_id"] = identity
    return verified


def expected_protocol(case):
    if case["protocol"] == "h1":
        return "http/1.1"
    return "h2" if case["tls"] else "h2c"


def verify_protocol(text, case):
    match = re.search(r"^Application protocol:\s*(\S+)\s*$", text, re.MULTILINE)
    expected = expected_protocol(case)
    if not match or match.group(1) != expected:
        raise ValueError(f"h2load protocol differs: expected {expected}, got {match.group(1) if match else 'missing'}")
    return expected


def h2load_args(h2load, name, case, port, fixture, requests, rate=None, logfile=None):
    argv = [str(h2load), f'-c{case["connections"]}', f'-m{case["streams"]}',
            "-t1", f"-n{requests}", "-N10s"]
    if case["protocol"] == "h1":
        argv.append("--h1")
    elif case["tls"]:
        argv.append("--alpn-list=h2")
    else:
        argv.append("--no-tls-proto=h2c")
    if case["tls"]:
        argv.append("--tls13-ciphers=TLS_AES_128_GCM_SHA256")
    if case["method"] == "POST":
        data = "upload-200" if case["request_bytes"] == 200 else "upload-500k"
        argv += ["-d", str(fixture["root"] / data)]
    if rate is not None:
        argv += [f"--rps={rate}", f"--log-file={logfile}"]
    argv.append(url(case, port, name))
    return argv


def request_log(path, expected):
    rows = [line.split() for line in path.read_text().splitlines() if line.strip()]
    if len(rows) != expected or any(len(row) < 3 or row[1] != "200" for row in rows):
        raise ValueError(f"invalid request log {path}")
    samples = [int(row[2]) for row in rows]
    p50, p99 = run.quantile(samples[:], .50), run.quantile(samples, .99)
    compressed = path.with_suffix(path.suffix + ".gz")
    with path.open("rb") as source, gzip.open(compressed, "wb") as target:
        while chunk := source.read(1024 * 1024):
            target.write(chunk)
    path.unlink()
    return p50, p99, str(compressed)


@contextlib.contextmanager
def idle_connections(proc, port, case, cpus, out):
    if case["row"] != "8b":
        yield None
        return
    before = process_pss(proc.pid)
    script = Path(__file__).with_name("idle.py")
    argv = ["/usr/bin/python3", str(script), "--port", str(port),
            "--protocol", case["protocol"], "--count", str(case["idle_connections"])]
    with out.with_suffix(".idle.log").open("w") as log:
        holder = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log,
                                  text=True, preexec_fn=run.affinity(cpus["load"]))
        try:
            ready = read_control(holder, 90)
            if not ready.startswith("READY "):
                raise ValueError(f"unexpected idle response: {ready}")
            state = json.loads(ready.removeprefix("READY "))
            if state != {"opened": case["idle_connections"], "closed": 0}:
                raise ValueError(f"idle setup failed: {state}")
            after = process_pss(proc.pid)
            if before["processes"].keys() != after["processes"].keys():
                raise RuntimeError("server process tree changed during idle measurement")
            evidence = {"status": "ok", "idle_connections": case["idle_connections"],
                        "opened": state["opened"], "closed": state["closed"],
                        "pss_before_bytes": before["total_bytes"], "pss_after_bytes": after["total_bytes"],
                        "pss_bytes_per_idle_connection": (after["total_bytes"] - before["total_bytes"]) / state["opened"],
                        "pss_before": before, "pss_after": after, "raw": str(out.with_suffix(".idle.log"))}
            yield evidence
            holder.stdin.write("status\n")
            holder.stdin.flush()
            status_line = read_control(holder)
            if not status_line.startswith("STATUS "):
                raise ValueError(f"unexpected idle status: {status_line}")
            status = json.loads(status_line.removeprefix("STATUS "))
            evidence["closed"] = status["closed"]
            if status["opened"] != case["idle_connections"] or status["closed"]:
                raise ValueError(f"idle connections did not remain open: {status}")
            holder.stdin.write("stop\n")
            holder.stdin.flush()
            final_line = read_control(holder, 10)
            if not final_line.startswith("FINAL "):
                raise ValueError(f"unexpected final idle status: {final_line}")
            final = json.loads(final_line.removeprefix("FINAL "))
            if final["opened"] != case["idle_connections"] or final["closed"] or holder.wait(timeout=10):
                raise ValueError(f"idle holder failed: {final}")
        finally:
            if holder.poll() is None:
                holder.terminate()
                try:
                    holder.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    holder.kill()
                    holder.wait()


def steady_idle_sample(name, binary, case, fixture, cpus, out, h2load, counting=False):
    expected = case["idle_connections"]
    rate = case["arrival_rate"]
    settle = case["settle_seconds"]
    with server(name, binary, case, fixture, cpus["server"], out.with_suffix(".server.log"), counting) as (proc, port, _):
        startup_total = read_count(proc) if counting else None
        verified = validate(name, case, port, fixture, out.with_suffix(".validation.json"), cpus["load"])
        warm = h2load_args(h2load, name, case, port, fixture, 200)
        warm_result = command(warm, out=out.with_suffix(".warmup.json"), env=native.environment(fixture), cpus=cpus["load"])
        verify_protocol(warm_result.stdout, case)
        warm_total = read_count(proc) if counting else None
        before_pss = process_pss(proc.pid)
        before_cpu = cpu_snapshot(proc.pid)
        start_total = read_count(proc) if counting else None
        start = time.monotonic_ns()
        script = Path(__file__).with_name("idle.py")
        argv = ["/usr/bin/python3", str(script), "--port", str(port),
                "--protocol", case["protocol"], "--path", native.path_for(name, case["path"]),
                "--count", str(expected), "--rate", str(rate), "--settle-seconds", str(settle)]
        if case["tls"]:
            argv += ["--tls", "--ca", str(fixture["ca"])]
        ready_timeout = max(90, int(expected / rate + settle + 60))
        with out.with_suffix(".idle.log").open("w") as log:
            holder = subprocess.Popen(
                argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log,
                text=True, env=native.environment(fixture),
                preexec_fn=run.affinity(cpus["load"], min_nofile=max(8192, expected + 1024)),
            )
            try:
                ready = read_control(holder, ready_timeout)
                if not ready.startswith("READY "):
                    raise ValueError(f"unexpected idle response: {ready}")
                state = json.loads(ready.removeprefix("READY "))
                if state.get("opened") != expected or state.get("closed") != 0:
                    raise ValueError(f"steady idle setup failed: {state}")
                after_pss = process_pss(proc.pid)
                after_cpu = cpu_snapshot(proc.pid)
                end_total = read_count(proc) if counting else None
                elapsed = time.monotonic_ns() - start
                if before_pss["processes"].keys() != after_pss["processes"].keys():
                    raise RuntimeError("server process tree changed during idle measurement")
                evidence = {
                    "status": "ok",
                    "idle_connections": expected,
                    "arrival_rate": rate,
                    "settle_seconds": settle,
                    "arrival_seconds": state.get("arrival_seconds"),
                    "opened": state["opened"],
                    "closed": state["closed"],
                    "pss_before_bytes": before_pss["total_bytes"],
                    "pss_after_bytes": after_pss["total_bytes"],
                    "pss_bytes_per_idle_connection": (after_pss["total_bytes"] - before_pss["total_bytes"]) / state["opened"],
                    "pss_before": before_pss,
                    "pss_after": after_pss,
                    "raw": str(out.with_suffix(".idle.log")),
                }
                holder.stdin.write("status\n")
                holder.stdin.flush()
                status_line = read_control(holder)
                if not status_line.startswith("STATUS "):
                    raise ValueError(f"unexpected idle status: {status_line}")
                status = json.loads(status_line.removeprefix("STATUS "))
                evidence["closed"] = status["closed"]
                if status["opened"] != expected or status["closed"]:
                    raise ValueError(f"idle connections did not remain open: {status}")
                holder.stdin.write("stop\n")
                holder.stdin.flush()
                final_line = read_control(holder, 15)
                if not final_line.startswith("FINAL "):
                    raise ValueError(f"unexpected final idle status: {final_line}")
                final = json.loads(final_line.removeprefix("FINAL "))
                if final["opened"] != expected or final["closed"] or holder.wait(timeout=15):
                    raise ValueError(f"idle holder failed: {final}")
            finally:
                if holder.poll() is None:
                    holder.terminate()
                    try:
                        holder.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        holder.kill()
                        holder.wait()
        user_ns, sys_ns = cpu_delta(before_cpu, after_cpu)
        sample = {
            "requested": expected, "completed": expected, "errors": 0, "elapsed_ns": elapsed,
            "user_ns": user_ns, "sys_ns": sys_ns, "rps": expected * 1e9 / elapsed,
            "cpu_ns_per_exchange": (user_ns + sys_ns) / expected,
            "response_bytes": case["response_bytes"],
            "application_protocol": expected_protocol(case),
            "p50_us": None, "p99_us": None, "raw": str(out.with_suffix(".idle.log")),
            "cpu_before": before_cpu, "cpu_after": after_cpu,
            "idle_evidence": evidence,
        }
        if counting:
            sample["allocation_evidence"] = {
                "contender": name, "family": "server", "status": "ok", "completed": expected,
                "allocations": end_total - start_total,
                "allocations_per_exchange": (end_total - start_total) / expected,
                "startup_total": startup_total, "warm_total": warm_total,
                "start_total": start_total, "end_total": end_total,
                "idle_evidence": evidence, "raw": str(out.with_suffix(".idle.log")),
            }
        return verified, sample, evidence


def server_sample(name, binary, case, fixture, cpus, out, requests, rate, h2load):
    with server(name, binary, case, fixture, cpus["server"], out.with_suffix(".server.log")) as (proc, port, argv):
        verified = validate(name, case, port, fixture, out.with_suffix(".validation.json"), cpus["load"])
        warm = h2load_args(h2load, name, case, port, fixture, min(200, requests))
        warm_result = command(warm, out=out.with_suffix(".warmup.json"), env=native.environment(fixture), cpus=cpus["load"])
        verify_protocol(warm_result.stdout, case)
        log = out.with_suffix(".tsv")
        log.unlink(missing_ok=True)
        load = h2load_args(h2load, name, case, port, fixture, requests, rate, log)
        with idle_connections(proc, port, case, cpus, out) as idle:
            before = cpu_snapshot(proc.pid)
            start = time.monotonic_ns()
            result = command(load, out=out, env=native.environment(fixture), cpus=cpus["load"], timeout=90)
            elapsed = time.monotonic_ns() - start
            after = cpu_snapshot(proc.pid)
        protocol = verify_protocol(result.stdout, case)
        completed = run.parse_load(result.stdout, requests)
        user_ns, sys_ns = cpu_delta(before, after)
        sample = {"requested": requests, "completed": completed, "errors": 0, "elapsed_ns": elapsed,
                  "user_ns": user_ns, "sys_ns": sys_ns, "rps": completed * 1e9 / elapsed,
                  "cpu_ns_per_exchange": (user_ns + sys_ns) / completed,
                  "response_bytes": case["response_bytes"], "application_protocol": protocol,
                  "p50_us": None, "p99_us": None,
                  "rate_per_connection": rate, "raw": str(out), "cpu_before": before, "cpu_after": after,
                  "idle_evidence": idle}
        if rate is not None:
            sample["p50_us"], sample["p99_us"], sample["request_log"] = request_log(log, requests)
        return verified, sample


def client_sample(name, binary, nginx, case, fixture, cpus, out, requests, rate):
    with server("nginx", nginx, case, fixture, cpus["server"], out.with_suffix(".origin.log")) as (_, port, _):
        verified = validate("nginx", case, port, fixture, out.with_suffix(".validation.json"), cpus["load"])
        ca = str(fixture["ca"]) if case["tls"] else "-"
        argv = [str(binary), url(case, port, "nginx"), case["protocol"], case["method"],
                str(case["concurrency"]), str(case["workers"]), str(requests), str(rate or 0), ca]
        result = command(argv, out=out, env=native.environment(fixture), cpus=cpus["load"], timeout=90)
        data = json.loads(result.stdout.strip().splitlines()[-1])
        expected = {"completed", "errors", "elapsed_ns", "user_ns", "sys_ns", "p50_us", "p99_us", "allocations"}
        if not expected <= data.keys() or data["completed"] != requests or data["errors"] != 0:
            raise ValueError(f"incomplete client result: {data}")
        elapsed = data["elapsed_ns"]
        if elapsed <= 0:
            raise ValueError("client reported an empty measurement window")
        sample = {"requested": requests, "completed": requests, "errors": 0,
                  "elapsed_ns": elapsed, "user_ns": data["user_ns"], "sys_ns": data["sys_ns"],
                  "rps": requests * 1e9 / elapsed,
                  "cpu_ns_per_exchange": (data["user_ns"] + data["sys_ns"]) / requests,
                  "response_bytes": case["response_bytes"], "p50_us": data["p50_us"] if rate else None,
                  "p99_us": data["p99_us"] if rate else None, "rate_total": rate, "raw": str(out)}
        return verified, sample


def read_control(proc, timeout=30):
    poll = selectors.DefaultSelector()
    try:
        poll.register(proc.stdout, selectors.EVENT_READ)
        if not poll.select(timeout):
            raise TimeoutError("control channel did not respond")
        line = proc.stdout.readline()
        if not line:
            raise RuntimeError(f"control channel closed: exit={proc.poll()}")
        return line.strip()
    finally:
        poll.close()


def read_count(proc):
    proc.stdin.write("count\n")
    proc.stdin.flush()
    line = read_control(proc)
    if not line.startswith("COUNT "):
        raise ValueError(f"unexpected count reply: {line}")
    return int(line.split()[1])


def server_allocations(name, binary, case, fixture, cpus, out, requests, h2load):
    with server(name, binary, case, fixture, cpus["server"], out.with_suffix(".server.log"), True) as (proc, port, _):
        startup_total = read_count(proc)
        validate(name, case, port, fixture, out.with_suffix(".validation.json"), cpus["load"])
        warm = h2load_args(h2load, name, case, port, fixture, 200)
        warm_result = command(warm, out=out.with_suffix(".warmup.json"), env=native.environment(fixture), cpus=cpus["load"])
        verify_protocol(warm_result.stdout, case)
        warm_total = read_count(proc)
        with idle_connections(proc, port, case, cpus, out) as idle:
            start = read_count(proc)
            load = h2load_args(h2load, name, case, port, fixture, requests)
            result = command(load, out=out, env=native.environment(fixture), cpus=cpus["load"])
            verify_protocol(result.stdout, case)
            done = run.parse_load(result.stdout, requests)
            end = read_count(proc)
        return {"contender": name, "family": "server", "status": "ok", "completed": done,
                "allocations": end - start, "allocations_per_exchange": (end - start) / done,
                "startup_total": startup_total, "warm_total": warm_total,
                "start_total": start, "end_total": end, "idle_evidence": idle, "raw": str(out)}


def client_allocations(name, binary, nginx, case, fixture, cpus, out, requests):
    with server("nginx", nginx, case, fixture, cpus["server"], out.with_suffix(".origin.log")) as (_, port, _):
        validate("nginx", case, port, fixture, out.with_suffix(".validation.json"), cpus["load"])
        ca = str(fixture["ca"]) if case["tls"] else "-"
        argv = [str(binary), url(case, port, "nginx"), case["protocol"], case["method"],
                str(case["concurrency"]), str(case["workers"]), str(requests), "0", ca]
        result = command(argv, out=out, env=native.environment(fixture), cpus=cpus["load"], timeout=90)
        data = json.loads(result.stdout.strip().splitlines()[-1])
        if data["completed"] != requests or data["errors"]:
            raise ValueError(f"incomplete allocation run: {data}")
        family = "blocking" if name in BLOCKING_CLIENTS else "async"
        count = data["allocations"]
        return {"contender": name, "family": family, "status": "ok" if count is not None else "unavailable",
                "reason": None if count is not None else "C allocations are not counted",
                "completed": requests, "allocations": count, "startup_total": None, "warm_total": None,
                "allocations_per_exchange": count / requests if count is not None else None, "raw": str(out)}


@contextlib.contextmanager
def shaped_loopback(out):
    with traffic.Shaper(out) as shaper:
        yield shaper


def mixed_sample(name, binary, case, fixture, cpus, out, rate, h2load, shaping, counting=False):
    interval = cases.mixed_duration(case)
    with server(name, binary, case, fixture, cpus["server"], out.with_suffix(".server.log"), counting) as (proc, port, _):
        with shaping.port(port) as shaping_info:
            startup_total = read_count(proc) if counting else None
            probe = ["/usr/bin/python3", str(Path(__file__).with_name("verify-mixed.py")),
                     "--port", str(port)]
            if name == "nghttpd":
                probe += ["--suffix", ".bin"]
            checked = command(probe, out=out.with_suffix(".preflight-command.json"), cpus=cpus["load"], timeout=30)
            proof = json.loads(checked.stdout)
            preflight = out.with_suffix(".preflight.json")
            preflight.write_text(json.dumps(proof, indent=2) + "\n")
            long_url = url({**case, "path": "/long"}, port, name)
            small_url = url({**case, "path": "/small"}, port, name)
            uris = fixture["root"] / f"mixed-{name}.txt"
            with uris.open("w") as stream:
                stream.write((long_url + "\n") * cases.MIXED_LONG_STREAMS)
                stream.write((small_url + "\n") * cases.MIXED_SMALL_URIS)
            log = out.with_suffix(".tsv")
            log.unlink(missing_ok=True)
            stats_path = out.with_suffix(".tc.json").resolve()
            argv = ["/usr/bin/python3", str(Path(__file__).with_name("tc-load.py").resolve()),
                    "--stats", str(stats_path), "--port", str(port), "--", str(h2load),
                    "-c1", "-m5", "-t1", f"-D{interval}s", "-N10s", "-w16", "-W20", "--no-tls-proto=h2c",
                    "-i", str(uris), f"--log-file={log}"]
            if rate is not None:
                argv.append(f"--rps={rate}")
            count_before = read_count(proc) if counting else None
            before = cpu_snapshot(proc.pid)
            start = time.monotonic_ns()
            result = command(argv, out=out, env=native.environment(fixture), cpus=cpus["load"], timeout=40)
            elapsed = time.monotonic_ns() - start
            after = cpu_snapshot(proc.pid)
            count_after = read_count(proc) if counting else None
            protocol = verify_protocol(result.stdout, case)
            tc_evidence = json.loads(stats_path.read_text())
            if tc_evidence.get("drops_delta") != 0:
                raise ValueError("shaping queue dropped packets")
            elapsed = tc_evidence["elapsed_ns"]
            match = run.REQUESTS.search(result.stdout)
            if not match:
                raise ValueError("could not parse mixed request counts")
            total, started, done, succeeded, failed = map(int, match.groups())
            if started > cases.MIXED_MAX_STARTED:
                raise ValueError("mixed request count exceeds the URI list")
            rows = [line.split() for line in log.read_text().splitlines() if line.strip()]
            successful = [row for row in rows if len(row) >= 3 and row[1] == "200"]
            if len(successful) < 20 or any(len(row) < 3 or row[1] not in ("200", "-1") for row in rows):
                raise ValueError("mixed request log has insufficient small responses or invalid statuses")
            if succeeded != len(successful):
                raise ValueError("mixed success count differs from completed 200 responses")
            traffic = re.search(r"traffic:\s+\S+\s+\((\d+)\) total,.*?,\s+\S+\s+\((\d+)\) data", result.stdout)
            if not traffic:
                raise ValueError("mixed traffic byte totals are missing")
            data_bytes = int(traffic.group(2))
            if tc_evidence.get("data_bytes") != data_bytes:
                raise ValueError("traffic-control DATA byte record differs from h2load")
            outstanding = started - done
            if outstanding not in (4, 5):
                raise ValueError(f"unexpected streams in flight: started={started}, done={done}")
            long_bytes = data_bytes - (len(successful) + outstanding - 4) * 400
            if long_bytes <= 0 or data_bytes >= cases.MIXED_LONG_BYTES:
                raise ValueError("mixed DATA bytes do not demonstrate active unfinished long streams")
            p50 = run.quantile([int(row[2]) for row in successful], .50)
            p99 = run.quantile([int(row[2]) for row in successful], .99)
            compressed = log.with_suffix(".tsv.gz")
            with log.open("rb") as source, gzip.open(compressed, "wb") as target:
                while chunk := source.read(1024 * 1024):
                    target.write(chunk)
            log.unlink()
            user_ns, sys_ns = cpu_delta(before, after)
            completed = len(successful)
            sample = {"requested": total, "started": started, "done": done, "completed": completed,
                      "errors": max(0, failed), "intentional_incomplete_streams": 4,
                      "cutoff_small_streams": outstanding - 4, "traffic_data_bytes": data_bytes,
                      "long_data_bytes_at_least": long_bytes, "interval_seconds": interval,
                      "elapsed_ns": elapsed, "user_ns": user_ns, "sys_ns": sys_ns,
                      "rps": completed * 1e9 / elapsed, "cpu_ns_per_exchange": (user_ns + sys_ns) / completed,
                      "response_bytes": 400, "application_protocol": protocol,
                      "p50_us": p50 if rate is not None else None,
                      "p99_us": p99 if rate is not None else None, "rate_per_connection": rate,
                      "raw": str(out), "request_log": str(compressed), "cpu_before": before, "cpu_after": after}
            if counting:
                sample["allocation_evidence"] = {"contender": name, "family": "server", "status": "ok",
                    "completed": completed, "allocations": count_after - count_before,
                    "allocations_per_exchange": (count_after - count_before) / completed,
                    "startup_total": startup_total, "warm_total": count_before,
                    "start_total": count_before, "end_total": count_after, "raw": str(out)}
            evidence = {"family": "server", "status": "ok", "preflight": proof,
                        "flow_control": {"stream_window_bytes": 65535, "connection_window_bytes": 1048575},
                        "shaping": {**shaping_info, "raw": str(out.with_suffix(".tc.json")), "drops_delta": tc_evidence["drops_delta"]},
                        "interval_seconds": interval, "started": started, "done": done,
                        "intentional_incomplete_streams": 4, "cutoff_small_streams": outstanding - 4,
                        "traffic_data_bytes": data_bytes, "long_data_bytes_at_least": long_bytes,
                        "raw": str(preflight)}
            verified = {"status": 200, "http_version": "2", "content_type": "application/octet-stream",
                        "body_verified": True, "body_bytes": 400, "preflight": str(preflight)}
            if name == "nginx":
                identity = native.nginx_fixture_id(case, fixture.get("nginx_small_mode", "literal"),
                                                   fixture.get("nginx_body_mode", "buffered"))
                if identity is not None:
                    verified["nginx_fixture_id"] = identity
            return verified, sample, evidence


def run_profile(metric, contender, case, fixture, cpus, raw, h2load, nginx, shaping=None):
    name, family, binary = contender
    if family == "server":
        port = run.free_port()
        if case["row"] == "8c":
            if shaping is None:
                raise ValueError("mixed profile requires a shaped link")
            with shaping.port(port) as shaping_info:
                result = diagnostics.invoke(metric, name, family, binary, case, fixture, cpus, h2load, port, raw)
                result["shaping"] = shaping_info
                return result
        return diagnostics.invoke(metric, name, family, binary, case, fixture, cpus, h2load, port, raw)
    with server("nginx", nginx, case, fixture, cpus["server"], raw / f"profile-{metric}-{name}-origin.log") as (_, port, _):
        return diagnostics.invoke(metric, name, family, binary, case, fixture, cpus, h2load, port, raw)


def diagnose(record, active, case, args, fixture, cpus, raw, h2load, nginx, shaping):
    def safe_profile(metric, contender):
        name, family, _ = contender
        try:
            return run_profile(metric, contender, case, fixture, cpus, raw, h2load, nginx, shaping)
        except Exception as exc:
            return {"contender": name, "family": family, "status": "failed", "reason": repr(exc)}

    for contender in active:
        record["strace"].append(safe_profile("strace", contender))
        save(args.out / case["id"] / "result.json", record)
    for family in {family for _, family, _ in active}:
        ours_name = "fulmar-blocking" if family == "blocking" else "fulmar"
        ours = next((item for item in active if item[0] == ours_name and item[1] == family), None)
        if ours is None:
            continue
        medians = {}
        expected = {name for name, current_family, _ in active if current_family == family}
        for name in expected:
            values = [item["cpu_ns_per_exchange"] for item in record["rounds"]
                      if item["contender"] == name and item["family"] == family and
                      item["mode"] == "saturated" and item["valid"]]
            if len(values) >= 5:
                medians[name] = statistics.median(values)
        rivals = [value for name, value in medians.items() if name != ours_name]
        if set(medians) == expected and ours_name in medians and rivals and not needs_profile(medians[ours_name], min(rivals)):
            diag = {"contender": ours_name, "family": family, "status": "not_required",
                    "reason": "at least five percent faster than every available rival"}
        else:
            diag = safe_profile("callgrind", ours)
        record["callgrind"].append(diag)
        save(args.out / case["id"] / "result.json", record)


def contenders_for(case, binaries):
    row = case["row"]
    if row in ("8a", "8b-steady", "8d"):
        universe = SERVER_NAMES
    elif row == "8b":
        universe = ("fulmar", "hyper", "actix", "ntex", "nginx")
    elif row == "8c":
        universe = ("fulmar", "hyper", "nghttpd", "nginx")
    elif row == "8e":
        universe = ASYNC_CLIENTS + BLOCKING_CLIENTS
    else:
        universe = ("fulmar", "hyper", "reqwest")
    result, omissions = [], []
    for name in universe:
        family = "server" if row in ("8a", "8b", "8b-steady", "8c", "8d") else (
            "blocking" if name in BLOCKING_CLIENTS else "async")
        reason = None
        if name == "monoio" and case["protocol"] == "h2":
            reason = "HTTP/2 is unsupported"
        elif name == "nghttpd" and case["protocol"] != "h2":
            reason = "nghttpd serves HTTP/2 only"
        elif family == "blocking" and case["protocol"] == "h2" and name in ("fulmar-blocking", "ureq"):
            reason = "HTTP/2 is unsupported"
        elif name == "curl-blocking" and case["protocol"] == "h2" and case["concurrency"] > 1:
            reason = "the blocking curl client cannot multiplex on one connection"
        filename = name if name in ("nginx", "nghttpd") else f'{"server" if family == "server" else "client"}-{name}'
        binary = binaries / filename
        if reason is None and not binary.is_file():
            reason = "build unavailable"
        if reason:
            omissions.append({"contender": name, "family": family, "reason": reason})
        else:
            result.append((name, family, binary))
    return list(universe), result, omissions


def save(path, value):
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(value, indent=2) + "\n")
    tmp.replace(path)


def rotated_order(active, round_no):
    groups = {}
    for entry in active:
        groups.setdefault(entry[1], []).append(entry)
    families = list(groups)
    offset = (round_no - 1) % len(families)
    order = []
    for family in families[offset:] + families[:offset]:
        members = groups[family]
        shift = (round_no - 1) % len(members)
        order.extend(members[shift:] + members[:shift])
    return order


def needs_profile(ours, rival):
    return ours > rival * 0.95


def valid_sample(sample):
    if sample["errors"]:
        return False, "request failures during the measurement"
    if sample["elapsed_ns"] < 20_000_000:
        return False, "measurement window shorter than 20 ms"
    if sample["user_ns"] + sample["sys_ns"] < 2_000_000_000 // TICK:
        return False, "CPU time below two clock ticks"
    return True, None


def saturated_count(case, calibration_requests, fastest, slowest):
    if case["row"] == "8c":
        return 0
    if case["row"] == "8d" and case["protocol"] == "h2" and not case["tls"]:
        return max(40, min(math.ceil(fastest), math.floor(20 * slowest)))
    return max(calibration_requests, math.ceil(fastest * 1.0))


def case_evidence(case):
    evidence = {**case, "group": cases.group(case)}
    identity = native.nginx_fixture_id(case)
    if identity is not None:
        evidence["nginx_fixture_id"] = identity
    return evidence


def case_run(case, args, fixture, cpus, machine, h2load, shaping):
    compact = args.out / case["id"]
    raw = args.raw / case["id"]
    compact.mkdir(parents=True, exist_ok=True)
    raw.mkdir(parents=True, exist_ok=True)
    result_path = compact / "result.json"
    universe, available, omissions = contenders_for(case, args.binaries)
    record = {"schema_version": 1, "run": machine, "case": case_evidence(case),
              "contenders": universe, "validation": {}, "rounds": [], "calibration": [],
              "allocations": [], "strace": [], "callgrind": [], "idle": [], "mixed": [],
              "failures": [], "omissions": omissions}
    save(result_path, record)
    nginx = args.binaries / "nginx"

    if case["row"] == "8b-steady":
        for round_no in range(1, args.rounds + 1):
            for contender in rotated_order(available, round_no):
                name, family, binary = contender
                try:
                    verified, measured, evidence = steady_idle_sample(
                        name, binary, case, fixture, cpus,
                        raw / f"steady-{round_no}-{name}.json", h2load,
                    )
                    record["validation"][name] = verified
                    valid, reason = valid_sample(measured)
                    record["rounds"].append({
                        "round": round_no, "mode": "steady", "contender": name,
                        "family": family, "valid": valid, "invalid_reason": reason, **measured,
                    })
                    record["idle"].append({
                        "contender": name, "family": family, "round": round_no,
                        "mode": "steady", **evidence,
                    })
                except Exception as exc:
                    record["failures"].append({
                        "round": round_no, "mode": "steady", "contender": name,
                        "family": family, "stage": "measure", "error": repr(exc),
                    })
                save(result_path, record)
        for name, family, binary in available:
            counted = binary.with_name(binary.name + "-count")
            if name in ("nginx", "nghttpd"):
                record["allocations"].append({
                    "contender": name, "family": family, "status": "unavailable",
                    "reason": "native server allocations are not counted",
                })
            elif not counted.is_file():
                record["allocations"].append({
                    "contender": name, "family": family, "status": "unavailable",
                    "reason": "counting build unavailable",
                })
            else:
                try:
                    _, sample_count, _ = steady_idle_sample(
                        name, counted, case, fixture, cpus,
                        raw / f"alloc-{name}.json", h2load, counting=True,
                    )
                    record["allocations"].append(sample_count["allocation_evidence"])
                except Exception as exc:
                    record["allocations"].append({
                        "contender": name, "family": family, "status": "failed", "reason": repr(exc),
                    })
            save(result_path, record)
        return record

    def sample(contender, requests, rate, file):
        name, family, binary = contender
        if case["row"] == "8c":
            verified, measured, evidence = mixed_sample(name, binary, case, fixture, cpus, file, rate, h2load, shaping)
            return verified, measured, evidence
        if family == "server":
            verified, measured = server_sample(name, binary, case, fixture, cpus, file, requests, rate, h2load)
            return verified, measured, measured.get("idle_evidence")
        verified, measured = client_sample(name, binary, nginx, case, fixture, cpus, file, requests, rate)
        return verified, measured, None

    calibration_requests = 40 if case["row"] == "8d" else max(
        2000, case["concurrency"], case["connections"] * case["streams"])
    speeds = []
    for contender in available:
        name, family, _ = contender
        try:
            verified, measured, evidence = sample(contender, calibration_requests, None, raw / f"calibration-{name}.json")
            record["validation"][name] = verified
            record["calibration"].append({"contender": name, "family": family, **measured})
            speeds.append(measured["rps"])
        except Exception as exc:
            record["failures"].append({"contender": name, "family": family, "stage": "calibration", "error": repr(exc)})
        save(result_path, record)
    calibrated = {x["contender"] for x in record["calibration"]}
    active = [entry for entry in available if entry[0] in calibrated]
    if not active:
        record["failures"].append({"stage": "case", "error": "no contender completed calibration"})
        save(result_path, record)
        return record
    fastest, slowest = max(speeds), min(speeds)
    saturated_requests = saturated_count(case, calibration_requests, fastest, slowest)
    if case["row"] in ("8a", "8b", "8d"):
        rate = max(1, int(slowest / 3 / case["connections"]))
        fixed_requests = max(200, rate * case["connections"])
        record["case"]["fixed_rate_per_connection"] = rate
    else:
        rate = max(1, int(slowest / 3))
        fixed_requests = max(200, rate)
        record["case"]["rate_total"] = rate
    save(result_path, record)
    for mode in ("saturated", "fixed"):
        for round_no in range(1, args.rounds + 1):
            for contender in rotated_order(active, round_no):
                name, family, _ = contender
                measured_rate = rate if mode == "fixed" else None
                requests = fixed_requests if mode == "fixed" else saturated_requests
                try:
                    verified, measured, evidence = sample(contender, requests, measured_rate,
                                                           raw / f"{mode}-{round_no}-{name}.json")
                    record["validation"][name] = verified
                    valid, reason = valid_sample(measured)
                    record["rounds"].append({"round": round_no, "mode": mode, "contender": name,
                                             "family": family, "valid": valid, "invalid_reason": reason, **measured})
                    if evidence is not None:
                        target = "mixed" if case["row"] == "8c" else "idle"
                        record[target].append({"contender": name, "family": family, "round": round_no,
                                               "mode": mode, **evidence})
                except Exception as exc:
                    record["failures"].append({"round": round_no, "mode": mode, "contender": name,
                                                "family": family, "stage": "measure", "error": repr(exc)})
                save(result_path, record)

    for name, family, binary in active:
        counted = binary.with_name(binary.name + "-count")
        if family == "server" and name in ("nginx", "nghttpd"):
            record["allocations"].append({"contender": name, "family": family, "status": "unavailable",
                                          "reason": "native server allocations are not counted"})
        elif not counted.is_file():
            record["allocations"].append({"contender": name, "family": family, "status": "unavailable",
                                          "reason": "counting build unavailable"})
        else:
            try:
                n = max(200, case["concurrency"], 10 * case["connections"] * case["streams"])
                if case["row"] == "8c":
                    _, sample_count, evidence = mixed_sample(name, counted, case, fixture, cpus,
                        raw / f"alloc-{name}.json", None, h2load, shaping, counting=True)
                    diag = sample_count["allocation_evidence"]
                    diag["mixed_evidence"] = evidence
                elif family == "server":
                    diag = server_allocations(name, counted, case, fixture, cpus, raw / f"alloc-{name}.json", n, h2load)
                else:
                    diag = client_allocations(name, counted, nginx, case, fixture, cpus, raw / f"alloc-{name}.json", n)
                record["allocations"].append(diag)
            except Exception as exc:
                record["allocations"].append({"contender": name, "family": family, "status": "failed", "reason": repr(exc)})
        save(result_path, record)
    diagnose(record, active, case, args, fixture, cpus, raw, h2load, nginx, shaping)
    return record


def build_metadata(root):
    out = {}
    for path in sorted(root.glob("*/provenance/build.json")):
        item = json.loads(path.read_text())
        out[item["program"]] = {key: item.get(key) for key in
                                ("git_sha", "source_fingerprint", "rustc", "cc", "openssl")}
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binaries", type=Path, required=True)
    parser.add_argument("--builds", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--raw", type=Path, required=True)
    parser.add_argument("--group", required=True)
    parser.add_argument("--slot", required=True)
    parser.add_argument("--select", default="suite8")
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args()
    if args.rounds < 5:
        parser.error("at least five rounds are required")
    args.binaries = args.binaries.resolve()
    args.builds = args.builds.resolve()
    args.out.mkdir(parents=True, exist_ok=True)
    args.raw.mkdir(parents=True, exist_ok=True)
    selected = [case for case in cases.select(cases.cases(), args.select) if cases.group(case) == args.group]
    if not selected:
        parser.error("the selected group has no matching cases")
    cpus = run.topology()
    os.sched_setaffinity(0, cpus["load"])
    h2load = args.binaries / "h2load"
    if not h2load.is_file():
        h2load = Path("/usr/bin/h2load")
    if not h2load.is_file():
        raise RuntimeError("h2load is unavailable")
    machine = {"pilot": False, "smoke": False, "slot": args.slot,
               "machine_id": f'{os.getenv("GITHUB_RUN_ID", "local")}:{args.slot}:{uuid.uuid4()}',
               "git_sha": os.getenv("GITHUB_SHA"), "run_id": os.getenv("GITHUB_RUN_ID"),
               "runner": os.getenv("RUNNER_NAME"), "arch": platform.machine(),
               "kernel": platform.release(), "cpu_topology": cpus, "lscpu": run.command_output(["lscpu"]),
               "clock_ticks_per_second": TICK,
               "toolchain": {"builds": build_metadata(args.builds),
                             "h2load": run.command_output([str(h2load), "--version"]),
                             "curl": run.command_output(["/usr/bin/curl", "--version"]),
                             "openssl": run.command_output(["openssl", "version", "-a"])}}
    failed = False
    with tempfile.TemporaryDirectory(prefix="socket-fixture-", dir=os.environ.get("RUNNER_TEMP")) as tmp:
        fixture = native.prepare(tmp)
        for case in selected:
            try:
                if case["row"] == "8c":
                    with shaped_loopback(args.raw / f'{case["id"]}-qdisc.json') as shaping:
                        result = case_run(case, args, fixture, cpus, machine, h2load, shaping)
                else:
                    result = case_run(case, args, fixture, cpus, machine, h2load, None)
                failed |= bool(result["failures"])
            except Exception as exc:
                failed = True
                directory = args.out / case["id"]
                directory.mkdir(parents=True, exist_ok=True)
                path = directory / "result.json"
                if path.exists():
                    result = json.loads(path.read_text())
                else:
                    universe, _, omissions = contenders_for(case, args.binaries)
                    result = {"schema_version": 1, "run": machine, "case": case_evidence(case),
                              "contenders": universe, "validation": {}, "rounds": [],
                              "allocations": [], "strace": [], "callgrind": [], "idle": [], "mixed": [],
                              "failures": [], "omissions": omissions}
                result["failures"].append({"stage": "case", "error": repr(exc)})
                save(path, result)
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
