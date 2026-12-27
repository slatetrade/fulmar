#!/usr/bin/env python3
"""Exercise profiler control paths on one runner before a measurement fleet."""

import argparse
import json
import os
from pathlib import Path
import tempfile

import cases
import full
import native
import run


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
    try:
        with tempfile.TemporaryDirectory(prefix="socket-diagnostics-", dir=os.environ.get("RUNNER_TEMP")) as tmp:
            fixture = native.prepare(tmp)
            for metric, family, binary, case in (
                ("strace", "server", server, h1),
                ("callgrind", "server", server, h1),
                ("strace", "server", server, idle),
                ("strace", "async", client, h2client),
                ("callgrind", "async", client, h2client),
            ):
                directory = args.out / f'{case["id"]}-{metric}-{family}'
                directory.mkdir(parents=True, exist_ok=True)
                results.append(full.run_profile(metric, ("fulmar", family, binary), case, fixture,
                                                cpus, directory, h2load, nginx))
            directory = args.out / f'{mixed["id"]}-strace-server'
            directory.mkdir(parents=True, exist_ok=True)
            with full.shaped_loopback(directory / "qdisc.json"):
                results.append(full.run_profile("strace", ("fulmar", "server", server), mixed, fixture,
                                                cpus, directory, h2load, nginx))
    finally:
        (args.out / "diagnostic-trial.json").write_text(json.dumps(results, indent=2) + "\n")
    if len(results) != 6 or any(item.get("status") != "ok" for item in results):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
