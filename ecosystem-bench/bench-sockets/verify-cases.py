#!/usr/bin/env python3
"""Record cases that did not produce a compact result in a runner job."""

import argparse
import json
import os
from pathlib import Path

import cases


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--group", required=True)
    parser.add_argument("--slot", required=True)
    parser.add_argument("--select", default="suite8")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    expected = [entry["id"] for entry in cases.select(cases.cases(), args.select)
                if cases.group(entry) == args.group]
    missing = [ident for ident in expected if not (args.out / ident / "result.json").is_file()]
    if missing:
        args.out.mkdir(parents=True, exist_ok=True)
        marker = {"slot": args.slot, "group": args.group, "run_id": os.getenv("GITHUB_RUN_ID"),
                  "missing_cases": missing, "error": "runner did not produce a case result"}
        (args.out / "infrastructure.json").write_text(json.dumps(marker, indent=2) + "\n")
        print(f"Missing case outputs: {', '.join(missing)}")
    else:
        print("All case output files exist")


if __name__ == "__main__":
    main()
