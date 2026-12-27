#!/usr/bin/env python3
"""Run one mixed load while recording traffic-control counters around it."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import time

import traffic


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--stats", type=Path, required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    argv = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not argv or "-w16" not in argv or "-W20" not in argv:
        parser.error("mixed h2load needs stream window 16 and connection window 20")
    args.stats.parent.mkdir(parents=True, exist_ok=True)
    record = {"server_port": args.port, "before": None, "after": None,
              "elapsed_ns": None, "data_bytes": None, "returncode": None}
    result = None
    try:
        record["before"] = traffic.snapshot(args.port)
        start = time.monotonic_ns()
        try:
            result = subprocess.run(argv, capture_output=True, text=True, timeout=15)
            record["returncode"] = result.returncode
            match = re.search(r"traffic:\s+\S+\s+\((\d+)\) total,.*?,\s+\S+\s+\((\d+)\) data", result.stdout)
            if match:
                record["data_bytes"] = int(match.group(2))
        except subprocess.TimeoutExpired as error:
            record["error"] = f"h2load timed out: {error}"
            record["stdout_partial"] = str(error.stdout)
            record["stderr_partial"] = str(error.stderr)
        finally:
            record["elapsed_ns"] = time.monotonic_ns() - start
            record["after"] = traffic.snapshot(args.port)
            record["drops_delta"] = record["after"]["tbf"]["dropped"] - record["before"]["tbf"]["dropped"]
            record["shaped_bytes"] = record["after"]["tbf"]["sent_bytes"] - record["before"]["tbf"]["sent_bytes"]
    finally:
        args.stats.write_text(json.dumps(record, indent=2) + "\n")
    if result is None:
        print(record.get("error", "h2load did not run"), file=sys.stderr)
        return 1
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    if record["data_bytes"] is not None and record["shaped_bytes"] < record["data_bytes"]:
        print("shaped qdisc did not carry all observed DATA", file=sys.stderr)
        return 1
    if record["drops_delta"] != 0:
        print(f"shaping queue dropped {record['drops_delta']} packets", file=sys.stderr)
        return 1
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
