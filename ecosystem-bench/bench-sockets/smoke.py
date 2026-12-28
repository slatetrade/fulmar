#!/usr/bin/env python3
"""Check available socket contenders before scheduling measurements."""

import argparse
import contextlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

import native
import run

SERVERS = ("fulmar", "hyper", "actix", "ntex", "monoio", "nginx", "nghttpd")
CLIENTS = ("fulmar", "hyper", "reqwest", "curl", "fulmar-blocking", "ureq", "curl-blocking")


@contextlib.contextmanager
def server(name, binary, case, fixture, cpus, logfile):
    port = run.free_port()
    command = native.server_command(name, binary, port, case, fixture)
    with logfile.open("w") as log:
        proc = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                env=native.environment(fixture), start_new_session=True,
                                preexec_fn=run.affinity(cpus))
        try:
            run.await_server(proc, port)
            yield port, command
        finally:
            native.stop_server(proc)


def validate_server(name, port, case, fixture, out):
    path = native.path_for(name, case["path"])
    scheme = "https" if case["tls"] else "http"
    body_path = out.with_suffix(".body")
    header_path = out.with_suffix(".headers")
    command = ["curl", "--silent", "--show-error", "--max-time", "10", "--output", str(body_path),
               "--dump-header", str(header_path), "--write-out", "%{http_version} %{http_code}"]
    if case["protocol"] == "h2":
        command.append("--http2" if case["tls"] else "--http2-prior-knowledge")
    else:
        command.append("--http1.1")
    if case["tls"]:
        command.extend(["--tlsv1.3", "--tls-max", "1.3", "--tls13-ciphers", "TLS_AES_128_GCM_SHA256",
                        "--cacert", str(fixture["ca"])])
    command.append(f"{scheme}://localhost:{port}{path}")
    result = subprocess.run(command, capture_output=True, text=True, timeout=15,
                            env=native.environment(fixture))
    out.write_text(json.dumps({"argv": command, "exit": result.returncode, "stdout": result.stdout,
                               "stderr": result.stderr}, indent=2) + "\n")
    expected = "2" if case["protocol"] == "h2" else "1.1"
    if result.returncode or result.stdout.strip() != f"{expected} 200":
        raise ValueError(f"response protocol/status failed: {result.stdout!r}; see {out}")
    body = body_path.read_bytes()
    last_head = header_path.read_text().strip().split("\n\n")[-1]
    headers = []
    for line in last_head.splitlines()[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers.append((key.lower(), value.strip()))
    values = dict(headers)
    if (values.get("content-type", "").lower() != "application/octet-stream"
            or values.get("content-length") != "400" or body != b"a" * 400):
        raise ValueError(f"response headers/body differ; see {out}")
    verified = {"http_version": expected, "status": 200, "body_bytes": len(body),
                "content_type": "application/octet-stream", "body_verified": True,
                "headers": headers,
                "additional_fields": [list(item) for item in headers if item[0] not in ("content-type", "content-length")],
                "headers_file": str(header_path)}
    if name == "nginx":
        identity = native.nginx_fixture_id(case, fixture.get("nginx_small_mode", "literal"),
                                           fixture.get("nginx_body_mode", "buffered"))
        if identity is not None:
            verified["nginx_fixture_id"] = identity
    return verified


def check_partial_upload(port):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
        sock.sendall(b"POST /up HTTP/1.1\r\nHost: localhost\r\nContent-Length: 500000\r\n\r\n" + b"a" * 1000)
        sock.settimeout(0.2)
        try:
            response = sock.recv(1)
        except TimeoutError:
            response = None
        if response is not None:
            raise ValueError("server answered before the upload was complete")
        sock.settimeout(5)
        sock.sendall(b"a" * 499000)
        response = b""
        while b"\r\n\r\n" not in response:
            part = sock.recv(4096)
            if not part:
                raise ValueError("connection ended during upload response")
            response += part
        if not response.startswith(b"HTTP/1.1 200 "):
            raise ValueError(f"upload response: {response[:80]!r}")
        head, body = response.split(b"\r\n\r\n", 1)
        if b"content-length: 400" not in head.lower().split(b"\r\n"):
            raise ValueError("upload response has no 400-byte content length")
        while len(body) < 400:
            part = sock.recv(400 - len(body))
            if not part:
                raise ValueError("connection ended during upload response body")
            body += part
        if body != b"a" * 400:
            raise ValueError("upload response body differs")


def check_client(binary, port, protocol, tls, method, fixture, out, cpus):
    scheme = "https" if tls else "http"
    ca = str(fixture["ca"]) if tls else "-"
    command = [str(binary), f"{scheme}://localhost:{port}/small", protocol, method, "1", "1", "30", "0", ca]
    result = subprocess.run(command, capture_output=True, text=True, timeout=30,
                            env=native.environment(fixture), preexec_fn=run.affinity(cpus))
    out.write_text(json.dumps({"argv": command, "exit": result.returncode,
                               "stdout": result.stdout, "stderr": result.stderr}, indent=2) + "\n")
    if result.returncode:
        raise RuntimeError(f"client exited {result.returncode}; see {out}")
    data = json.loads(result.stdout.strip().splitlines()[-1])
    required = {"completed", "errors", "elapsed_ns", "user_ns", "sys_ns", "p50_us", "p99_us", "allocations"}
    if not required <= data.keys() or data["completed"] != 30 or data["errors"] != 0:
        raise ValueError(f"invalid client result: {data}")
    return data


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binaries", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.binaries = args.binaries.resolve()
    args.out.mkdir(parents=True, exist_ok=True)
    cpus = run.topology()
    results = {"schema_version": 1, "mode": "smoke", "cpu_topology": cpus,
               "servers": {}, "clients": {}, "failures": [], "omissions": []}
    out_path = args.out / "smoke.json"
    try:
        with tempfile.TemporaryDirectory(prefix="socket-fixture-", dir=os.environ.get("RUNNER_TEMP")) as tmp:
            fixture = native.prepare(tmp)
            for name in SERVERS:
                binary = args.binaries / (name if name in ("nginx", "nghttpd") else f"server-{name}")
                if not binary.is_file():
                    results["omissions"].append({"program": name, "reason": "build unavailable"})
                    continue
                variants = [("h1", False), ("h1", True), ("h2", False), ("h2", True)]
                if name == "monoio":
                    variants = [("h1", False), ("h1", True)]
                    results["omissions"].append({"program": name, "reason": "HTTP/2 is unsupported"})
                elif name == "nghttpd":
                    variants = [("h2", False), ("h2", True)]
                    results["omissions"].append({"program": name, "reason": "HTTP/1.1 is unsupported"})
                for protocol, tls in variants:
                    label = f"server-{name}-{protocol}-{'tls' if tls else 'plain'}"
                    case = {"protocol": protocol, "tls": tls, "path": "/small"}
                    try:
                        with server(name, binary, case, fixture, cpus["server"], args.out / f"{label}.log") as (port, cmd):
                            details = validate_server(name, port, case, fixture, args.out / f"{label}.json")
                            if protocol == "h1" and not tls:
                                check_partial_upload(port)
                            results["servers"][label] = {"command": cmd, "validation": details}
                    except Exception as exc:
                        results["failures"].append({"program": label, "error": repr(exc)})
            nginx = args.binaries / "nginx"
            if nginx.is_file():
                for protocol, tls in (("h1", False), ("h1", True), ("h2", False), ("h2", True)):
                    case = {"protocol": protocol, "tls": tls}
                    try:
                        with server("nginx", nginx, case, fixture, cpus["server"], args.out / f"client-origin-{protocol}-{'tls' if tls else 'plain'}.log") as (port, _):
                            for name in CLIENTS:
                                binary = args.binaries / f"client-{name}"
                                for method in ("GET", "POST"):
                                    label = f"client-{name}-{protocol}-{'tls' if tls else 'plain'}-{method.lower()}"
                                    if not binary.is_file():
                                        results["omissions"].append({"program": label, "reason": "build unavailable"})
                                        continue
                                    if protocol == "h2" and name in ("fulmar-blocking", "ureq"):
                                        results["omissions"].append({"program": label, "reason": "HTTP/2 is unsupported"})
                                        continue
                                    try:
                                        results["clients"][label] = check_client(binary, port, protocol, tls, method,
                                                                                 fixture, args.out / f"{label}.json", cpus["load"])
                                    except Exception as exc:
                                        results["failures"].append({"program": label, "error": repr(exc)})
                    except Exception as exc:
                        results["failures"].append({"program": f"nginx-{protocol}", "error": repr(exc)})
            else:
                results["failures"].append({"program": "nginx", "error": "client origin unavailable"})
    finally:
        out_path.write_text(json.dumps(results, indent=2) + "\n")
    print(f"wrote {out_path}")
    if results["failures"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
