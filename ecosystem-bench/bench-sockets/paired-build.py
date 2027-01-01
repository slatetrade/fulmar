#!/usr/bin/env python3
"""Prepare isolated source copies for the paired server benchmark."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess

BASE = "abfe0f1c1789193b18430cb884c6c454615c8f1e"
SERVE = Path("fulmar-http/src/server/serve.rs")
ADAPTER = Path("ecosystem-bench/bench-sockets")
VARIANTS = ("base", "16", "32", "64")
LIMIT = re.compile(r"(?m)^const H2_READY_LIMIT: usize = (\d+);$")
A_FILES = {SERVE.as_posix(), "fulmar-proto/src/mux.rs", "fulmar-proto/src/mux/tests.rs",
           "fulmar-proto/tests/loom_mux.rs"}
B_FILES = re.compile(r"fulmar-h1/src/driver/server/(?:core\.rs|futures\.rs|tests\.rs|tests/[^/]+\.rs)")
C_FILES = re.compile(r"(?:fulmar-proto|fulmar-h2|fulmar-http)/(?:src|tests)/.+")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def git(directory, *args):
    return subprocess.run(["git", "-C", str(directory), *args], check=True, text=True,
                          stdout=subprocess.PIPE).stdout.strip()


def adapter_digest(harness):
    root = harness / ADAPTER
    files = []
    for name in ("server-fulmar", "server-common"):
        directory = root / name
        if not directory.is_dir():
            raise ValueError(f"missing adapter directory: {name}")
        files.extend(path for path in directory.rglob("*") if path.is_file()
                     and "target" not in path.relative_to(directory).parts and path.name != "Cargo.lock")
    if not files:
        raise ValueError("adapter has no source files")
    hasher = hashlib.sha256()
    for path in sorted(files, key=lambda value: value.relative_to(root).as_posix()):
        hasher.update(path.relative_to(root).as_posix().encode() + b"\0")
        hasher.update(path.read_bytes())
        hasher.update(b"\0")
    return hasher.hexdigest()


def rewrite_limit(source, limit):
    matches = list(LIMIT.finditer(source))
    if limit not in (16, 32, 64) or len(matches) != 1 or int(matches[0].group(1)) not in (16, 32, 64):
        raise ValueError("candidate must contain one supported handler limit")
    return LIMIT.sub(f"const H2_READY_LIMIT: usize = {limit};", source, count=1)


def copy_checkout(source, destination):
    def ignore(directory, names):
        return {".git"} if Path(directory) == source and ".git" in names else set()
    shutil.copytree(source, destination, symlinks=True, ignore=ignore)


def tree_digest(root):
    hasher = hashlib.sha256()
    for path in sorted(root.rglob("*"), key=lambda value: value.relative_to(root).as_posix()):
        if path.is_symlink():
            raise ValueError("benchmark overlay must not contain symlinks")
        if path.is_file():
            hasher.update(path.relative_to(root).as_posix().encode() + b"\0")
            hasher.update(path.read_bytes())
            hasher.update(b"\0")
    return hasher.hexdigest()


def changed_allowed(comparison, changed):
    if not changed or len(changed) != len(set(changed)):
        return False
    if comparison == "A":
        return SERVE.as_posix() in changed and set(changed) <= A_FILES
    if comparison == "B":
        return (all(B_FILES.fullmatch(name) and "loom" not in name.lower() for name in changed)
                and any(name.endswith(("/core.rs", "/futures.rs")) for name in changed))
    if comparison == "D":
        return True
    if comparison == "C":
        return all(C_FILES.fullmatch(name) for name in changed)
    return False


def file_digest(root, name):
    path = root / name
    if path.is_symlink():
        raise ValueError(f"changed source is a symlink: {name}")
    if not path.exists():
        return None
    if not path.is_file():
        raise ValueError(f"changed source is not a file: {name}")
    return digest(path.read_bytes())


def prepare_pinned(baseline, candidate, harness, destination, base_sha, candidate_sha, comparison):
    baseline, candidate, harness = (path.resolve(strict=True) for path in (baseline, candidate, harness))
    destination = destination.resolve()
    if any(not re.fullmatch(r"[0-9a-f]{40}", value) for value in (base_sha, candidate_sha)):
        raise ValueError("base and candidate must be full lowercase commit SHAs")
    if base_sha == candidate_sha or comparison not in ("A", "B", "C", "D"):
        raise ValueError("an A, B, C or D comparison needs distinct commits")
    if destination.exists() or any(destination.is_relative_to(source) or source.is_relative_to(destination)
                                   for source in (baseline, candidate, harness)):
        raise ValueError("destination must be new and separate from the checkouts")
    if git(baseline, "rev-parse", "HEAD") != base_sha or git(candidate, "rev-parse", "HEAD") != candidate_sha:
        raise ValueError("checkout SHA does not match the requested commits")
    changed = git(candidate, "diff", "--name-only", "--no-renames", base_sha, candidate_sha, "--").splitlines()
    if not changed_allowed(comparison, changed):
        raise ValueError(f"candidate changes files outside comparison {comparison}")
    for checkout in (baseline, candidate, harness):
        if git(checkout, "status", "--porcelain", "--untracked-files=all"):
            raise ValueError("checkout has tracked or untracked modifications")
    if comparison in ("A", "C", "D"):
        source = (candidate / SERVE).read_text()
        matches = list(LIMIT.finditer(source))
        if len(matches) != 1 or int(matches[0].group(1)) != 32:
            raise ValueError(f"comparison {comparison} requires the exact 32-limit candidate")
    label = "32" if comparison in ("A", "C", "D") else "h1"
    changed_hashes = {name: {"base_sha256": file_digest(baseline, name),
                             "candidate_sha256": file_digest(candidate, name)} for name in sorted(changed)}
    adapter = adapter_digest(harness)
    overlay = tree_digest(harness / ADAPTER)
    destination.mkdir(parents=True)
    manifest = {"comparison": comparison, "base_sha": base_sha, "candidate_sha": candidate_sha,
                "harness_sha": git(harness, "rev-parse", "HEAD"), "adapter_sha256": adapter,
                "harness_sha256": overlay, "changed_files": changed_hashes, "variants": {}}
    for variant, checkout in (("base", baseline), (label, candidate)):
        target = destination / variant
        copy_checkout(checkout, target)
        bench = target / ADAPTER
        if bench.is_symlink() or (bench.exists() and not bench.is_dir()):
            raise ValueError("benchmark overlay destination is not a directory")
        if bench.exists():
            shutil.rmtree(bench)
        shutil.copytree(harness / ADAPTER, bench)
        if adapter_digest(target) != adapter or tree_digest(bench) != overlay:
            raise ValueError("benchmark harness differs between source copies")
        hashes = {name: file_digest(target, name) for name in changed_hashes}
        side = "base_sha256" if variant == "base" else "candidate_sha256"
        if any(hashes[name] != changed_hashes[name][side] for name in changed_hashes):
            raise ValueError("prepared source differs from its pinned checkout")
        manifest["variants"][variant] = {"changed_files": hashes, "adapter_sha256": adapter,
                                         "harness_sha256": overlay}
    return manifest


def prepare(baseline, candidate, harness, destination, candidate_sha):
    baseline, candidate, harness = (path.resolve(strict=True) for path in (baseline, candidate, harness))
    destination = destination.resolve()
    if not re.fullmatch(r"[0-9a-f]{40}", candidate_sha):
        raise ValueError("candidate must be a full lowercase commit SHA")
    if destination.exists() or any(destination.is_relative_to(source) or source.is_relative_to(destination)
                                   for source in (baseline, candidate, harness)):
        raise ValueError("destination must be new and separate from the checkouts")
    if git(baseline, "rev-parse", "HEAD") != BASE or git(candidate, "rev-parse", "HEAD") != candidate_sha:
        raise ValueError("checkout SHA does not match the requested commits")
    changed = git(candidate, "diff", "--name-only", "--no-renames", BASE, candidate_sha, "--").splitlines()
    if changed != [SERVE.as_posix()]:
        raise ValueError("candidate must change only the server dispatch source")
    for checkout in (baseline, candidate, harness):
        if git(checkout, "status", "--porcelain", "--untracked-files=no"):
            raise ValueError("checkout has tracked modifications")
    candidate_source = (candidate / SERVE).read_text()
    rewrite_limit(candidate_source, 16)
    candidate_limit = int(LIMIT.search(candidate_source).group(1))
    adapter = adapter_digest(harness)
    destination.mkdir(parents=True)
    manifest = {"base_sha": BASE, "candidate_sha": candidate_sha,
                "harness_sha": git(harness, "rev-parse", "HEAD"),
                "adapter_sha256": adapter, "candidate_limit": candidate_limit,
                "candidate_serve_sha256": digest(candidate_source.encode()), "variants": {}}
    for variant in VARIANTS:
        target = destination / variant
        copy_checkout(baseline if variant == "base" else candidate, target)
        bench = target / ADAPTER
        if bench.exists():
            raise ValueError("benchmark overlay destination already exists")
        shutil.copytree(harness / ADAPTER, bench)
        if adapter_digest(target) != adapter:
            raise ValueError("benchmark adapter differs between source copies")
        serve = target / SERVE
        if variant != "base":
            serve.write_text(rewrite_limit(candidate_source, int(variant)))
        manifest["variants"][variant] = {"serve_sha256": digest(serve.read_bytes()),
                                         "adapter_sha256": adapter}
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--harness", type=Path, required=True)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--candidate-sha", required=True)
    parser.add_argument("--base-sha", default=BASE)
    parser.add_argument("--comparison", choices=("legacy", "A", "B", "C", "D"), default="legacy")
    parser.add_argument("--manifest", type=Path, required=True)
    args = parser.parse_args()
    if args.comparison == "legacy":
        if args.base_sha != BASE:
            parser.error("the legacy screen requires its original base")
        result = prepare(args.baseline, args.candidate, args.harness, args.destination, args.candidate_sha)
    else:
        result = prepare_pinned(args.baseline, args.candidate, args.harness, args.destination,
                                args.base_sha, args.candidate_sha, args.comparison)
    args.manifest.parent.mkdir(parents=True, exist_ok=True)
    args.manifest.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
