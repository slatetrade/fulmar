"""Keep a short, unranked comparison of the two nginx small-response fixtures."""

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
    results = {"ranked": False, "protocol": "h2c", "method": "GET", "path": "/small", "samples": []}
    output = out / "nginx-ab.json"
    for connections, requests in ((1, 64), (32, 2000)):
        for mode in ("file", "literal"):
            label = f"h2c-c{connections}-m1-{mode}"
            case = {"row": "8a", "protocol": "h2", "tls": False, "method": "GET",
                    "path": "/small", "connections": connections, "streams": 1,
                    "request_bytes": 0, "response_bytes": 400}
            variant = {**fixture, "nginx_small_mode": mode}
            entry = {"mode": mode, "connections": connections, "streams": 1, "requested": requests,
                     "nginx_fixture_id": native.nginx_fixture_id(case, mode), "status": "failed",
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
                    entry["raw"] = str(out / f"{label}.load.json")
                    entry["status"] = "ok"
            except Exception as exc:
                entry["error"] = repr(exc)
            results["samples"].append(entry)
            output.write_text(json.dumps(results, indent=2) + "\n")
    results["status"] = "ok" if all(item["status"] == "ok" for item in results["samples"]) else "failed"
    output.write_text(json.dumps(results, indent=2) + "\n")
    return results
