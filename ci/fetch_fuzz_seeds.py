#!/usr/bin/env python3
"""Fetch, verify, and stage external HTTP/3 & QPACK fuzz seed corpora for nightly fuzzing.

Seeds are never checked into this repository. This script checks out only the
selected corpus directories from pinned upstream commits into a temporary work
directory, verifies the exact Git commit SHA and canonical SHA-256 manifest
checksum of every corpus file (failing closed on any mismatch), and stages
target-adapted seeds into `--out-dir/<target>/`.
"""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys

SOURCES: tuple[dict[str, object], ...] = (
    {
        "name": "quiche",
        "repo": "cloudflare/quiche",
        "url": "https://github.com/cloudflare/quiche.git",
        "commit": "39247d722b59b470723cc4dad51ed2bad9f63d46",
        "licence": "BSD-2-Clause",
        "paths": (
            "fuzz/corpus/qpack_decode",
        ),
        "expected_files": 486,
        "expected_bytes": 188545,
        "expected_sha256": "f0d5f18f7b1f8d8cf1e85cd15b2958a8d0d1e4490b8bfe9f2e77bccf3ca542cd",
    },
    {
        "name": "neqo",
        "repo": "mozilla/neqo",
        "url": "https://github.com/mozilla/neqo.git",
        "commit": "13a1df0d653c807d11c7f6148ac13225550a4e5f",
        "licence": "MIT OR Apache-2.0",
        "paths": (
            "fuzz/corpus/hframe",
            "fuzz/corpus/wtframe",
            "fuzz/corpus/hsettings",
            "fuzz/corpus/qpack",
            "fuzz/corpus/priority",
        ),
        "expected_files": 1254,
        "expected_bytes": 3113905,
        "expected_sha256": "44ed2b7e984798063702d85d4321b375ec63c5c42a055ef27aaa3185a82bbba1",
    },
)


def encode_quic_varint(val: int) -> bytes:
    if val < 0x40:
        return bytes([val])
    if val < 0x4000:
        return (0x4000 | val).to_bytes(2, "big")
    if val < 0x4000_0000:
        return (0x8000_0000 | val).to_bytes(4, "big")
    if val < 0x4000_0000_0000_0000:
        return (0xC000_0000_0000_0000 | val).to_bytes(8, "big")
    raise ValueError(f"varint out of range: {val}")


def run_git(repo_dir: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        check=True,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return proc.stdout.strip()


def sparse_checkout(src: dict[str, object], dest: Path) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    url = str(src["url"])
    commit = str(src["commit"])
    paths = tuple(src["paths"])  # type: ignore[arg-type]

    run_git(dest, "init", "-q")
    run_git(dest, "config", "core.symlinks", "false")
    run_git(dest, "remote", "add", "origin", url)
    run_git(dest, "sparse-checkout", "init", "--cone")
    run_git(dest, "sparse-checkout", "set", *paths)
    run_git(dest, "fetch", "--depth=1", "--filter=blob:none", "origin", commit)
    run_git(dest, "checkout", "-q", "--detach", "FETCH_HEAD")

    actual_head = run_git(dest, "rev-parse", "HEAD")
    if actual_head != commit:
        raise RuntimeError(
            f"{src['repo']}: checked out {actual_head}, expected pinned commit {commit}"
        )


def verify_manifest(src: dict[str, object], root: Path) -> dict[str, list[bytes]]:
    paths = tuple(src["paths"])  # type: ignore[arg-type]
    entries: list[str] = []
    corpora: dict[str, list[bytes]] = {}
    total_bytes = 0

    for rel_dir in sorted(paths):
        full_dir = root / rel_dir
        if not full_dir.is_dir():
            raise RuntimeError(f"{src['repo']}: missing corpus directory {rel_dir}")
        corpus_blobs: list[bytes] = []
        for dirpath, dirnames, filenames in os.walk(full_dir):
            dirnames.sort()
            for fn in sorted(filenames):
                p = Path(dirpath) / fn
                if p.is_symlink():
                    raise RuntimeError(f"{src['repo']}: unexpected symlink {p}")
                if not p.is_file():
                    continue
                data = p.read_bytes()
                rel_file = p.relative_to(root).as_posix()
                digest = hashlib.sha256(data).hexdigest()
                entries.append(f"{digest}  {rel_file}\n")
                total_bytes += len(data)
                corpus_blobs.append(data)
        corpora[rel_dir] = corpus_blobs

    entries.sort()
    actual_sha256 = hashlib.sha256("".join(entries).encode("utf-8")).hexdigest()
    expected_files = int(src["expected_files"])  # type: ignore[arg-type]
    expected_bytes = int(src["expected_bytes"])  # type: ignore[arg-type]
    expected_sha256 = str(src["expected_sha256"])

    if (
        len(entries) != expected_files
        or total_bytes != expected_bytes
        or actual_sha256 != expected_sha256
    ):
        raise RuntimeError(
            f"{src['repo']} manifest mismatch: "
            f"files={len(entries)} (expected {expected_files}), "
            f"bytes={total_bytes} (expected {expected_bytes}), "
            f"sha256={actual_sha256} (expected {expected_sha256})"
        )

    print(
        f"verified {src['repo']} @ {str(src['commit'])[:12]}: "
        f"{len(entries)} files, {total_bytes} B, sha256={actual_sha256[:16]}..."
    )
    return corpora


def stage_blob(out_dir: Path, target: str, data: bytes, seen: dict[str, set[str]]) -> None:
    if not data:
        return
    digest = hashlib.sha256(data).hexdigest()
    bucket = seen.setdefault(target, set())
    if digest in bucket:
        return
    bucket.add(digest)
    target_dir = out_dir / target
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / digest[:24]).write_bytes(data)


def stage_all(loaded: dict[str, dict[str, list[bytes]]], out_dir: Path) -> dict[str, int]:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    seen: dict[str, set[str]] = {}

    # 1. QPACK encoded field sections -> qpack_decode & validate_section
    for blob in loaded["quiche"]["fuzz/corpus/qpack_decode"]:
        stage_blob(out_dir, "qpack_decode", blob, seen)
        stage_blob(out_dir, "validate_section", blob, seen)

    # neqo/qpack envelope: [stream_id: u64 LE][enc_len: u16 LE][encoder_stream][header_block]
    for blob in loaded["neqo"]["fuzz/corpus/qpack"]:
        if len(blob) < 10:
            continue
        enc_len = int.from_bytes(blob[8:10], "little")
        body = blob[10:]
        header_block = body[enc_len:] if enc_len <= len(body) else body
        if header_block:
            stage_blob(out_dir, "qpack_decode", header_block, seen)
            stage_blob(out_dir, "validate_section", header_block, seen)

    # 2. HTTP/3 frame streams -> frame_decode & connection_handle
    for corpus_path in ("fuzz/corpus/hframe", "fuzz/corpus/wtframe"):
        for blob in loaded["neqo"][corpus_path]:
            stage_blob(out_dir, "frame_decode", blob, seen)
            stage_blob(out_dir, "connection_handle", blob, seen)

    # neqo/hsettings stores raw SETTINGS payload; wrap as RFC 9114 SETTINGS frame (0x04)
    for payload in loaded["neqo"]["fuzz/corpus/hsettings"]:
        framed = b"\x04" + encode_quic_varint(len(payload)) + payload
        stage_blob(out_dir, "frame_decode", framed, seen)
        stage_blob(out_dir, "connection_handle", framed, seen)

    # neqo/priority stores raw RFC 9218 Priority value; wrap as PRIORITY_UPDATE (0x0f0700)
    priority_type = encode_quic_varint(0x0F0700)
    for payload in loaded["neqo"]["fuzz/corpus/priority"]:
        framed = priority_type + encode_quic_varint(1 + len(payload)) + b"\x00" + payload
        stage_blob(out_dir, "connection_handle", framed, seen)

    return {target: len(digests) for target, digests in sorted(seen.items())}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-dir",
        required=True,
        type=Path,
        help="Destination directory where <target>/ seed folders will be staged",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=None,
        help="Temporary directory for sparse Git checkouts (required without --local-root)",
    )
    parser.add_argument(
        "--local-root",
        type=Path,
        default=None,
        help="Optional directory containing pre-fetched <name>/ checkouts for offline verification",
    )
    args = parser.parse_args()

    if args.local_root is None and args.work_dir is None:
        parser.error("either --work-dir or --local-root must be provided")

    loaded: dict[str, dict[str, list[bytes]]] = {}
    for src in SOURCES:
        name = str(src["name"])
        if args.local_root is not None:
            repo_dir = args.local_root / name
        else:
            assert args.work_dir is not None
            repo_dir = args.work_dir / name
            sparse_checkout(src, repo_dir)
        loaded[name] = verify_manifest(src, repo_dir)

    counts = stage_all(loaded, args.out_dir)
    print("staged unique seeds per target:")
    for target, count in counts.items():
        print(f"  {target}: {count}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
