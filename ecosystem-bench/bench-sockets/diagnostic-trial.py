#!/usr/bin/env python3
"""Exercise profiler and workload paths on one runner before a measurement fleet."""

import argparse
import json
import os
from pathlib import Path
import tempfile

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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binaries", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.binaries = args.binaries.resolve()
    args.out.mkdir(parents=True, exist_ok=True)
    cpus = run.topology()
    os.sched_setaffinity(0, cpus["load"])
    h2load = args.binaries / "h2load"
    if not h2load.is_file():
        h2load = Path("/usr/bin/h2load")
    nginx = args.binaries / "nginx"
    server = args.binaries / "server-fulmar"
    client = args.binaries / "client-fulmar"
    for binary in (h2load, nginx, server, client):
        if not binary.is_file():
            raise RuntimeError(f"required executable unavailable: {binary}")
    table = {entry["id"]: entry for entry in cases.cases()}
    h1 = table["8a-h1-plain-c1-m1"]
    idle = table["8b-h1-plain"]
    mixed = table["8c-h2-plain"]
    h2client = table["8e-h2-tls-get-c1"]
    results = []
    ab = {"status": "failed"}
    upload = {"status": "failed"}
    mixed_checks = []
    try:
        with tempfile.TemporaryDirectory(prefix="socket-diagnostics-", dir=os.environ.get("RUNNER_TEMP")) as tmp:
            fixture = native.prepare(tmp)
            upload = nginx_upload_checks(nginx, fixture, cpus, args.out / "nginx-upload")
            ab = nginx_ab.run_control(nginx, h2load, fixture, cpus, args.out / "nginx-ab")
            for metric, family, binary, case in (
                ("strace", "server", server, h1),
                ("callgrind", "server", server, h1),
                ("strace", "server", server, idle),
                ("strace", "async", client, h2client),
                ("callgrind", "async", client, h2client),
            ):
                directory = args.out / f'{case["id"]}-{metric}-{family}'
                directory.mkdir(parents=True, exist_ok=True)
                try:
                    results.append(full.run_profile(metric, ("fulmar", family, binary), case, fixture,
                                                    cpus, directory, h2load, nginx))
                except Exception as exc:
                    results.append({"metric": metric, "family": family, "status": "failed", "reason": repr(exc)})
            directory = args.out / f'{mixed["id"]}-strace-server'
            directory.mkdir(parents=True, exist_ok=True)
            try:
                with full.shaped_loopback(directory / "qdisc.json") as shaping:
                    mixed_checks = mixed_timing_checks(server, h2load, mixed, fixture, cpus, directory, shaping)
                    results.append(full.run_profile("strace", ("fulmar", "server", server), mixed, fixture,
                                                    cpus, directory, h2load, nginx, shaping))
            except Exception as exc:
                mixed_checks.append({"status": "failed", "stage": "shaping", "error": repr(exc)})
                (directory / "mixed-timing.json").write_text(json.dumps({"ranked": False, "samples": mixed_checks}, indent=2) + "\n")
                if len(results) < 6:
                    results.append({"metric": "strace", "family": "server", "status": "failed", "reason": repr(exc)})
    finally:
        (args.out / "diagnostic-trial.json").write_text(json.dumps(results, indent=2) + "\n")
    if (len(results) != 6 or any(item.get("status") != "ok" for item in results)
            or ab.get("status") != "ok" or upload.get("status") != "ok" or len(mixed_checks) != 2
            or any(item.get("status") != "ok" for item in mixed_checks)):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
