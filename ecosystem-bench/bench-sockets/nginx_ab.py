"""Keep short, unranked comparisons of nginx response fixtures."""

import json
from pathlib import Path
import re
import time

import full
import native
import run


def h2load_duration_ns(text):
    match = re.search(r"^finished in\s+([0-9]+(?:\.[0-9]+)?)(us|ms|s|m|h)\b", text, re.MULTILINE)
    if not match:
        raise ValueError("h2load elapsed time is missing")
    factors = {"us": 1_000, "ms": 1_000_000, "s": 1_000_000_000,
               "m": 60_000_000_000, "h": 3_600_000_000_000}
    return int(float(match.group(1)) * factors[match.group(2)])


def run_control(nginx, h2load, fixture, cpus, out):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    results = {"ranked": False, "protocol": "h2c", "samples": []}
    output = out / "nginx-ab.json"
    workloads = [
        ("8a", "GET", "/small", 1, 64, 0, 400, "nginx_small_mode", ("file", "literal")),
        ("8a", "GET", "/small", 32, 2000, 0, 400, "nginx_small_mode", ("file", "literal")),
        ("8d", "GET", "/down", 1, 40, 0, 500000, "nginx_body_mode", ("file", "buffered")),
        ("8d", "POST", "/up", 1, 40, 500000, 400, "nginx_body_mode", ("file", "buffered")),
    ]
    for row, method, path, connections, requests, request_bytes, response_bytes, mode_key, modes in workloads:
        for mode in modes:
            label = f"{row}-h2c-{method.lower()}-c{connections}-m1-{mode}"
            case = {"row": row, "protocol": "h2", "tls": False, "method": method,
                    "path": path, "connections": connections, "streams": 1,
                    "request_bytes": request_bytes, "response_bytes": response_bytes}
            variant = {**fixture, mode_key: mode}
            identity = native.nginx_fixture_id(case, variant.get("nginx_small_mode", "literal"),
                                                variant.get("nginx_body_mode", "buffered"))
            entry = {"row": row, "method": method, "path": path, "mode": mode,
                     "request_bytes": request_bytes, "response_bytes": response_bytes,
                     "connections": connections, "streams": 1, "requested": requests,
                     "nginx_fixture_id": identity, "status": "failed",
                     "server_log": str(out / f"{label}.server.log"), "raw": str(out / f"{label}.load.json")}
            try:
                with full.server("nginx", nginx, case, variant, cpus["server"],
                                 out / f"{label}.server.log") as (_, port, server_command):
                    entry["server_command"] = server_command
                    entry["validation"] = full.validate("nginx", case, port, variant,
                                                        out / f"{label}.validation.json",
                                                        cpus["load"], keep_body=True)
                    argv = full.h2load_args(h2load, "nginx", case, port, variant, requests)
                    start = time.monotonic_ns()
                    result = full.command(argv, out=out / f"{label}.load.json",
                                          env=native.environment(variant), cpus=cpus["load"], timeout=60)
                    entry["wall_elapsed_ns"] = time.monotonic_ns() - start
                    entry["application_protocol"] = full.verify_protocol(result.stdout, case)
                    entry["completed"] = run.parse_load(result.stdout, requests)
                    entry["h2load_elapsed_ns"] = h2load_duration_ns(result.stdout)
                    entry["status"] = "ok"
            except Exception as exc:
                entry["error"] = repr(exc)
            results["samples"].append(entry)
            output.write_text(json.dumps(results, indent=2) + "\n")
    results["status"] = "ok" if all(item["status"] == "ok" for item in results["samples"]) else "failed"
    output.write_text(json.dumps(results, indent=2) + "\n")
    return results
