#!/usr/bin/env python3
"""Select workspace crates whose tests must run for a pull request.

Rules:
1. Changed files come from `git diff --name-only HEAD^1 HEAD` (or `--base`/`--head`,
   or `--files` for direct inspection).
2. A file belongs to the workspace member (`cargo metadata --no-deps`) with the
   longest matching directory prefix.
3. Transitive reverse dependents are added over all workspace dependency kinds
   (normal, dev, and build).
4. Root manifests, lockfile, `.cargo/`, toolchain files, this script,
   `pull-request.yml`, `no-panic.yml`, and any unknown path select ALL crates.
5. Only a fixed allowlist selects NO crate: out-of-workspace directories
   (`ecosystem-bench/`, `tests/h3-oracle/`, `tests/h3-tls-diff/`), other
   workflow files under `.github/workflows/`, root `*.md`, root licence files,
   and top-level `*/fuzz/` directories of workspace members. A `README.md`
   inside a crate counts as that crate.
6. `--selftest` verifies every rule on small synthetic workspaces.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ALL_CRATES_EXACT = frozenset({
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain",
    "rust-toolchain.toml",
    "ci/changed_crates.py",
    ".github/workflows/pull-request.yml",
    ".github/workflows/no-panic.yml",
})

ALL_CRATES_PREFIXES = (".cargo/",)

IGNORED_PREFIXES = (
    "ecosystem-bench/",
    "tests/h3-oracle/",
    "tests/h3-tls-diff/",
    ".github/workflows/",
)

ROOT_LICENCE_EXACT = frozenset({"COPYRIGHT", "LICENSE", "COPYING"})
ROOT_LICENCE_PREFIXES = ("LICENSE-", "LICENSE.", "COPYING-", "COPYING.")

# Partition of workspace members into `pull-request.yml`'s test jobs.
PROTOCOLS = frozenset({
    "websocket-proto",
    "http-semantics",
    "formdata-proto",
    "jsonrpc-proto",
    "uri-proto",
    "h1-proto",
    "h2-proto",
    "h3-proto",
    "fulmar-trace",
    "auth-corpus",
    "coding-corpus",
    "jsonrpc-oracle",
    "handshake-corpus",
})

DRIVERS = frozenset({
    "fulmar-h1",
    "fulmar-h2",
    "fulmar-h3",
    "http-sim",
    "quic-sim",
    "grpc-probe",
})

ENDS = frozenset({
    "fulmar-proto",
    "fulmar-net",
    "fulmar-http",
    "fulmar-tls",
    "fulmar-compio",
    "fulmar-reactor",
    "fulmar",
    "fulmar-jsonrpc",
    "unsafe-canary",
})

# Workspace members that are tested in `check`, `perf.yml`, or `h3-interop.yml`
# rather than the three `test` jobs.
OTHER_MEMBERS = frozenset({
    "xtask",
    "perf",
    "h3-interop",
})


def normalize_path(path: str) -> str:
    norm = path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.rstrip("/")


def changed_files_from_git(
    repo_root: Path, base: str = "HEAD^1", head: str = "HEAD"
) -> list[str]:
    out = subprocess.check_output(
        ["git", "-c", "core.quotePath=false", "diff", "--name-only", base, head],
        cwd=repo_root,
        text=True,
    )
    return [normalize_path(line) for line in out.splitlines() if line.strip()]


def load_workspace_metadata(repo_root: Path) -> tuple[Path, list[dict]]:
    out = subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=repo_root,
        text=True,
    )
    meta = json.loads(out)
    root = Path(os.path.realpath(meta["workspace_root"]))
    return root, meta["packages"]


def build_workspace_graph(
    workspace_root: Path, packages: list[dict]
) -> tuple[list[tuple[str, str]], dict[str, set[str]], set[str]]:
    root_real = Path(os.path.realpath(workspace_root))
    ws_names = {pkg["name"] for pkg in packages}
    dir_to_name: dict[str, str] = {}
    rev_deps: dict[str, set[str]] = {name: set() for name in ws_names}

    for pkg in packages:
        name = pkg["name"]
        manifest_dir = Path(os.path.realpath(pkg["manifest_path"])).parent
        rel = os.path.relpath(manifest_dir, root_real)
        rel_norm = "" if rel == "." else normalize_path(rel)
        dir_to_name[rel_norm] = name
        for dep in pkg.get("dependencies", []):
            dep_name = dep["name"]
            if dep_name in ws_names:
                rev_deps[dep_name].add(name)

    sorted_dirs = sorted(dir_to_name.items(), key=lambda kv: len(kv[0]), reverse=True)
    top_level_dirs = {d for d in dir_to_name if d and "/" not in d}
    return sorted_dirs, rev_deps, top_level_dirs


def is_all_crates_path(path: str) -> bool:
    if path in ALL_CRATES_EXACT:
        return True
    return path.startswith(ALL_CRATES_PREFIXES)


def is_ignored_path(path: str, top_level_member_dirs: set[str]) -> bool:
    if path.startswith(IGNORED_PREFIXES):
        return True
    if "/" not in path:
        if path.endswith(".md"):
            return True
        if path in ROOT_LICENCE_EXACT or path.startswith(ROOT_LICENCE_PREFIXES):
            return True
    parts = path.split("/")
    if len(parts) >= 3 and parts[0] in top_level_member_dirs and parts[1] == "fuzz":
        return True
    return False


def owner_crate(path: str, sorted_dirs: list[tuple[str, str]]) -> str | None:
    for rel_dir, name in sorted_dirs:
        if rel_dir == "":
            return name
        if path == rel_dir or path.startswith(rel_dir + "/"):
            return name
    return None


def reverse_closure(seeds: set[str], rev_deps: dict[str, set[str]]) -> list[str]:
    seen = set(seeds)
    stack = list(seeds)
    while stack:
        cur = stack.pop()
        for dep in rev_deps.get(cur, ()):
            if dep not in seen:
                seen.add(dep)
                stack.append(dep)
    return sorted(seen)


def select_crates(
    changed_files: list[str], workspace_root: Path, packages: list[dict]
) -> tuple[list[str], str]:
    sorted_dirs, rev_deps, top_level_dirs = build_workspace_graph(
        workspace_root, packages
    )
    all_names = sorted(pkg["name"] for pkg in packages)
    direct: set[str] = set()

    for raw in changed_files:
        path = normalize_path(raw)
        if not path:
            continue
        if is_all_crates_path(path):
            return all_names, f"all crates ({path})"
        if is_ignored_path(path, top_level_dirs):
            continue
        owner = owner_crate(path, sorted_dirs)
        if owner is None:
            return all_names, f"all crates (unknown path: {path})"
        direct.add(owner)

    if not direct:
        return [], "no crates affected"

    selected = reverse_closure(direct, rev_deps)
    direct_s = ", ".join(sorted(direct))
    return selected, f"direct: [{direct_s}] -> {len(selected)} crate(s)"


def needs_no_panic(selected: list[str], packages: list[dict]) -> bool:
    selected_set = set(selected)
    if "xtask" in selected_set:
        return True
    for pkg in packages:
        if pkg["name"] not in selected_set:
            continue
        proof = Path(pkg["manifest_path"]).parent / "tests" / "no_panic.rs"
        if proof.is_file():
            return True
    return False


def verify_workspace_partition(packages: list[dict]) -> None:
    groups = [
        ("PROTOCOLS", PROTOCOLS),
        ("DRIVERS", DRIVERS),
        ("ENDS", ENDS),
        ("OTHER_MEMBERS", OTHER_MEMBERS),
    ]
    seen: dict[str, str] = {}
    for gname, members in groups:
        for m in members:
            if m in seen:
                raise RuntimeError(
                    f"workspace member {m!r} listed in both {seen[m]} and {gname}"
                )
            seen[m] = gname
    actual = {pkg["name"] for pkg in packages}
    missing = sorted(actual - set(seen))
    extra = sorted(set(seen) - actual)
    if missing or extra:
        raise RuntimeError(
            f"workspace member partition drift: missing={missing}, extra={extra}"
        )


def compute_result(
    selected: list[str], reason: str, packages: list[dict]
) -> dict[str, object]:
    selected_set = set(selected)
    return {
        "crates": selected,
        "protocols": bool(selected_set & PROTOCOLS),
        "drivers": bool(selected_set & DRIVERS),
        "ends": bool(selected_set & ENDS),
        "no_panic": needs_no_panic(selected, packages),
        "reason": reason,
    }


def write_github_output(path: str, result: dict[str, object]) -> None:
    crates_json = json.dumps(result["crates"], separators=(",", ":"))
    with open(path, "a", encoding="utf-8") as f:
        f.write(f"crates={crates_json}\n")
        f.write(f"protocols={'true' if result['protocols'] else 'false'}\n")
        f.write(f"drivers={'true' if result['drivers'] else 'false'}\n")
        f.write(f"ends={'true' if result['ends'] else 'false'}\n")
        f.write(f"no_panic={'true' if result['no_panic'] else 'false'}\n")


def _make_pkg(
    root: Path,
    name: str,
    rel_dir: str,
    deps: list[tuple[str, str | None]] | None = None,
) -> dict:
    manifest = root / rel_dir / "Cargo.toml"
    manifest.parent.mkdir(parents=True, exist_ok=True)
    return {
        "name": name,
        "manifest_path": str(manifest),
        "dependencies": [
            {"name": dname, "kind": kind} for dname, kind in (deps or [])
        ],
    }


def run_selftest() -> None:
    # Rule 1: `git diff --name-only HEAD^1 HEAD` on a real merge commit (PR checkout shape).
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        git_env = {
            "PATH": os.environ.get("PATH", ""),
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "selftest",
            "GIT_AUTHOR_EMAIL": "selftest@example.invalid",
            "GIT_COMMITTER_NAME": "selftest",
            "GIT_COMMITTER_EMAIL": "selftest@example.invalid",
        }
        git = lambda *args: subprocess.check_call(
            ["git", *args],
            cwd=repo,
            env=git_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        git("init", "-b", "main")
        (repo / "base_only.txt").write_text("v1\n", encoding="utf-8")
        (repo / "keep.txt").write_text("v1\n", encoding="utf-8")
        (repo / "to_delete.txt").write_text("bye\n", encoding="utf-8")
        git("add", ".")
        git("commit", "-m", "base")
        git("checkout", "-b", "pr")
        (repo / "keep.txt").write_text("v2\n", encoding="utf-8")
        (repo / "added.txt").write_text("new\n", encoding="utf-8")
        (repo / "to_delete.txt").unlink()
        git("add", "-A")
        git("commit", "-m", "pr change")
        git("checkout", "main")
        (repo / "base_only.txt").write_text("v2\n", encoding="utf-8")
        git("add", "base_only.txt")
        git("commit", "-m", "advance main")
        git("merge", "--no-ff", "pr", "-m", "merge pr")
        got = sorted(changed_files_from_git(repo))
        expected = ["added.txt", "keep.txt", "to_delete.txt"]
        assert got == expected, f"Rule 1 failed: expected {expected}, got {got}"

    # Rules 2-6 on synthetic workspaces.
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        packages = [
            _make_pkg(root, "leaf", "leaf"),
            _make_pkg(root, "leaf-sub", "leaf/sub"),
            _make_pkg(root, "leaf-extra", "leaf-extra"),
            _make_pkg(root, "mid", "mid", [("leaf", None)]),
            _make_pkg(root, "top", "top", [("mid", None)]),
            _make_pkg(root, "dev-user", "dev-user", [("leaf", "dev")]),
            _make_pkg(root, "above-dev", "above-dev", [("dev-user", None)]),
            _make_pkg(root, "build-user", "build-user", [("leaf", "build")]),
            _make_pkg(root, "nested-test", "tests/nested"),
            _make_pkg(root, "island", "island"),
            _make_pkg(root, "xtask", "xtask"),
        ]
        # Give `leaf` a `tests/no_panic.rs` file for Rule 6.
        (root / "leaf" / "tests").mkdir(parents=True, exist_ok=True)
        (root / "leaf" / "tests" / "no_panic.rs").write_text("", encoding="utf-8")
        all_names = sorted(p["name"] for p in packages)

        # Rule 2: longest matching member directory & directory boundary check.
        sel, _ = select_crates(["leaf/sub/src/lib.rs"], root, packages)
        assert sel == ["leaf-sub"], f"Rule 2 longest match failed: {sel}"

        sel, _ = select_crates(["leaf-extra/src/lib.rs"], root, packages)
        assert sel == ["leaf-extra"], f"Rule 2 boundary failed: {sel}"

        sel, _ = select_crates(["tests/nested/src/lib.rs"], root, packages)
        assert sel == ["nested-test"], f"Rule 2 nested dir failed: {sel}"

        # Rule 3: transitive reverse-dependency closure including dev and build deps.
        sel, _ = select_crates(["leaf/src/lib.rs"], root, packages)
        expected_leaf = [
            "above-dev",
            "build-user",
            "dev-user",
            "leaf",
            "mid",
            "top",
        ]
        assert sel == expected_leaf, f"Rule 3 closure failed: {sel}"

        sel, _ = select_crates(["mid/src/lib.rs"], root, packages)
        assert sel == ["mid", "top"], f"Rule 3 partial closure failed: {sel}"

        sel, _ = select_crates(["island/src/lib.rs"], root, packages)
        assert sel == ["island"], f"Rule 3 isolated crate failed: {sel}"

        # Rule 4: all-crates triggers + unknown paths.
        for path in [
            "Cargo.toml",
            "Cargo.lock",
            ".cargo/config.toml",
            "rust-toolchain",
            "rust-toolchain.toml",
            "ci/changed_crates.py",
            ".github/workflows/pull-request.yml",
            ".github/workflows/no-panic.yml",
            "rustfmt.toml",
            "guides/intro.md",
            "ci/loom_h1.sh",
            "ecosystem-bench-other/src/lib.rs",
            "tests/h3-oracle-extra/src/lib.rs",
            "not-a-member/fuzz/Cargo.toml",
            "completely/unknown/file.txt",
        ]:
            sel, _ = select_crates([path], root, packages)
            assert sel == all_names, f"Rule 4 failed for {path!r}: {sel}"

        # Rule 5: fixed allowlist selects no crate; crate README.md selects crate.
        for path in [
            "ecosystem-bench/bench-h1/src/main.rs",
            "tests/h3-oracle/src/lib.rs",
            "tests/h3-tls-diff/src/lib.rs",
            ".github/workflows/ci.yml",
            ".github/workflows/docs.yml",
            "README.md",
            "CHANGELOG.md",
            "LICENSE-APACHE",
            "LICENSE-MIT",
            "COPYRIGHT",
            "leaf/fuzz/Cargo.toml",
            "leaf/fuzz/fuzz_targets/parse.rs",
        ]:
            sel, _ = select_crates([path], root, packages)
            assert sel == [], f"Rule 5 ignore failed for {path!r}: {sel}"

        # Crate README.md counts as that crate (doctests).
        sel, _ = select_crates(["leaf/README.md"], root, packages)
        assert sel == expected_leaf, f"Rule 5 crate README failed: {sel}"

        # Nested member `tests/nested/fuzz/...` is NOT top-level `*/fuzz/`,
        # so it falls through to `nested-test` rather than being ignored.
        sel, _ = select_crates(["tests/nested/fuzz/Cargo.toml"], root, packages)
        assert sel == ["nested-test"], f"Rule 5 nested fuzz failed: {sel}"

        # Rule 6: no-panic trigger (crate with tests/no_panic.rs, or xtask).
        assert needs_no_panic(["leaf"], packages) is True, "Rule 6 no_panic crate failed"
        assert needs_no_panic(["xtask"], packages) is True, "Rule 6 xtask failed"
        assert needs_no_panic(["island", "mid"], packages) is False, "Rule 6 non-proof crate failed"

    print("changed_crates.py selftest: all 6 rules passed")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="Run built-in self-tests on synthetic workspaces and exit",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Select all workspace crates regardless of git diff",
    )
    parser.add_argument(
        "--base",
        default="HEAD^1",
        help="Base revision for git diff (default: HEAD^1)",
    )
    parser.add_argument(
        "--head",
        default="HEAD",
        help="Head revision for git diff (default: HEAD)",
    )
    parser.add_argument(
        "--files",
        nargs="*",
        default=None,
        help="Explicit list of changed repo-relative paths instead of git diff",
    )
    parser.add_argument(
        "--github-output",
        default=None,
        help="Append GitHub Actions outputs to this file",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured JSON result to stdout",
    )
    args = parser.parse_args(argv)

    if args.selftest:
        run_selftest()
        return 0

    repo_root = Path(__file__).resolve().parent.parent
    workspace_root, packages = load_workspace_metadata(repo_root)
    verify_workspace_partition(packages)

    if args.all:
        selected = sorted(pkg["name"] for pkg in packages)
        reason = "all crates (--all)"
    else:
        if args.files is not None:
            changed = [normalize_path(f) for f in args.files]
        else:
            changed = changed_files_from_git(repo_root, args.base, args.head)
        selected, reason = select_crates(changed, workspace_root, packages)

    result = compute_result(selected, reason, packages)

    if args.github_output:
        write_github_output(args.github_output, result)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"scope: {result['reason']}")
        print(f"crates ({len(selected)}): {' '.join(selected) if selected else '(none)'}")
        print(
            "jobs: "
            f"protocols={result['protocols']} "
            f"drivers={result['drivers']} "
            f"ends={result['ends']} "
            f"no_panic={result['no_panic']}"
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
