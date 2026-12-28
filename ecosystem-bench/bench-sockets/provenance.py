#!/usr/bin/env python3
"""Identify build inputs and reject stale or mislabelled benchmark artifacts."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess


def fingerprint():
    raw = subprocess.check_output(["git", "ls-tree", "-r", "-z", "HEAD"])
    digest = hashlib.sha256()
    included = []
    for item in raw.split(b"\0"):
        if not item:
            continue
        meta, name = item.split(b"\t", 1)
        path = name.decode()
        if path.endswith((".rs", ".toml", ".c", ".h", ".S", ".asm")) or path in (
            "ecosystem-bench/bench-sockets/build-native.sh",
            "ecosystem-bench/bench-sockets/build-rust.sh",
        ):
            digest.update(meta + b"\t" + name + b"\0")
            included.append(path)
    if not included:
        raise RuntimeError("no source inputs found")
    return digest.hexdigest()


def output(argv):
    try:
        return subprocess.check_output(argv, text=True, stderr=subprocess.STDOUT).strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def write_metadata(program, out):
    out.mkdir(parents=True, exist_ok=True)
    value = {"program": program, "source_fingerprint": fingerprint(),
             "repository": os.getenv("GITHUB_REPOSITORY"), "branch": os.getenv("GITHUB_REF_NAME"),
             "git_sha": os.getenv("GITHUB_SHA"), "run_id": os.getenv("GITHUB_RUN_ID"),
             "runner_os": os.getenv("RUNNER_OS"), "runner_arch": os.getenv("RUNNER_ARCH"),
             "architecture": platform.machine(), "rustc": output(["rustc", "-vV"]),
             "cc": output(["cc", "--version"]), "openssl": output(["openssl", "version", "-a"])}
    (out / "build.json").write_text(json.dumps(value, indent=2) + "\n")


def verify(root, os_name, branch, repository, rustc):
    expected = fingerprint()
    checked = []
    for directory in sorted(root.glob(f"sockets-{os_name}--*")):
        path = directory / "provenance" / "build.json"
        if not path.is_file():
            raise ValueError(f"missing build identity: {directory}")
        meta = json.loads(path.read_text())
        if meta.get("source_fingerprint") != expected:
            raise ValueError(f"source fingerprint mismatch: {directory}")
        if meta.get("branch") != branch or meta.get("repository") != repository:
            raise ValueError(f"repository/branch mismatch: {directory}")
        if meta.get("program") != directory.name.split("--", 1)[1]:
            raise ValueError(f"program name mismatch: {directory}")
        if meta.get("program") not in ("nginx", "nghttp2") and meta.get("rustc") != rustc:
            raise ValueError(f"Rust toolchain mismatch: {directory}")
        sums = directory / "provenance" / "binaries.sha256"
        bin_dir = directory / "bin"
        actual = {item.name for item in bin_dir.iterdir() if item.is_file()} if bin_dir.is_dir() else set()
        if actual and not sums.is_file():
            raise ValueError(f"missing binary hashes: {directory}")
        recorded_names = set()
        if sums.is_file():
            for line in sums.read_text().splitlines():
                expected_sum, recorded = line.split(maxsplit=1)
                binary = bin_dir / Path(recorded.strip().lstrip("*")).name
                if binary.name in recorded_names:
                    raise ValueError(f"duplicate binary digest: {binary}")
                recorded_names.add(binary.name)
                if not binary.is_file() or hashlib.sha256(binary.read_bytes()).hexdigest() != expected_sum:
                    raise ValueError(f"binary digest mismatch: {binary}")
        if actual != recorded_names:
            raise ValueError(f"binary/hash set differs: {directory}")
        expected_arch = "ARM64" if os_name.endswith("-arm") else "X64"
        if meta.get("runner_arch") != expected_arch:
            raise ValueError(f"runner architecture mismatch: {directory}")
        checked.append(meta["program"])
    if not checked:
        raise ValueError("no matching build artifacts")
    required = {"server-fulmar", "server-hyper", "client-fulmar", "client-hyper", "nginx"}
    if not required <= set(checked):
        raise ValueError(f"required build artifacts missing: {sorted(required - set(checked))}")
    for program in required:
        binary = root / f"sockets-{os_name}--{program}" / "bin" / program
        if not binary.is_file():
            raise ValueError(f"required executable missing: {binary}")
    return checked


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", type=Path)
    parser.add_argument("--program")
    parser.add_argument("--verify", type=Path)
    parser.add_argument("--os")
    args = parser.parse_args()
    if args.write:
        if not args.program:
            parser.error("--write requires --program")
        write_metadata(args.program, args.write)
    elif args.verify:
        if not args.os:
            parser.error("--verify requires --os")
        print(json.dumps(verify(args.verify, args.os, os.environ["GITHUB_REF_NAME"],
                                os.environ["GITHUB_REPOSITORY"], output(["rustc", "-vV"]))))
    else:
        parser.error("specify --write or --verify")


if __name__ == "__main__":
    main()
