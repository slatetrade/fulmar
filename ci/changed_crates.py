#!/usr/bin/env python3
"""Select workspace crates whose tests must run for a pull request.

Rules:
1. Changed files come from `git diff --no-renames --name-only HEAD^1 HEAD` (or
   `--base`/`--head`, or `--files` for direct inspection), so a rename counts
   under both its old and new paths.
2. A file belongs to the workspace member (`cargo metadata --no-deps`) with the
   longest matching directory prefix, plus any workspace member that compiles it
   across crate boundaries via `#[path = "..."]`, `include!(...)`,
   `include_str!(...)`, or `include_bytes!(...)`, plus any explicit path-to-crate
   edge in `EXTRA_PATH_CRATES`.
3. Transitive reverse dependents are added over all workspace dependency kinds
   (normal, dev, and build).
4. Root manifests, lockfile, `.cargo/`, toolchain files, this script,
   `pull-request.yml`, `no-panic.yml`, and any unknown path select ALL crates
   and all standalone test workspaces.
5. Standalone test workspaces (`tests/h3-oracle/`, `tests/h3-tls-diff/`) declare
   their own path dependencies on workspace crates. A standalone workspace runs
   when any file inside its folder changes, when any workspace crate it depends
   on is selected, or when all crates are selected.
6. Only a fixed allowlist selects NO crate and NO standalone workspace:
   `ecosystem-bench/`, other workflow files under `.github/workflows/`, root
   `*.md`, root licence files, and top-level `*/fuzz/` directories of workspace
   members. A `README.md` inside a crate counts as that crate.
7. `--selftest` verifies every rule on small synthetic workspaces.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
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
    ".github/workflows/",
)

# Standalone test workspaces outside the root Cargo workspace that depend on
# workspace crates via `path = "../../..."`. Each tuple is (output_key, rel_dir).
STANDALONE_WORKSPACES: tuple[tuple[str, str], ...] = (
    ("h3_oracle", "tests/h3-oracle"),
    ("h3_tls_diff", "tests/h3-tls-diff"),
)

# Extra workspace crates selected when specific manifest paths change, without
# widening reverse-dependency edges for those crates' source files.
# `tests/h3-interop/tests/h3_interop.rs` (`hq_is_not_in_a_release`) runs
# `cargo tree` on `fulmar` and `fulmar-http` to verify `__interop` and
# `__test-harness` are not enabled by their manifests.
EXTRA_PATH_CRATES: dict[str, tuple[str, ...]] = {
    "fulmar/Cargo.toml": ("h3-interop",),
    "fulmar-http/Cargo.toml": ("h3-interop",),
}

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
    "h3-interop",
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

# Workspace members that are tested in `check` or `perf.yml` rather than the
# three `test` jobs.
OTHER_MEMBERS = frozenset({
    "xtask",
    "perf",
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
        [
            "git",
            "-c",
            "core.quotePath=false",
            "diff",
            "--no-renames",
            "--name-only",
            base,
            head,
        ],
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


_CROSS_CRATE_INCLUDE_RE = re.compile(
    r'(?:#\s*\[\s*path\s*=\s*"([^"\\]+)"\s*\]'
    r'|\binclude(?:_str|_bytes)?!\s*\(\s*"([^"\\]+)"\s*\))'
)


def scan_cross_crate_includes(
    workspace_root: Path,
    packages: list[dict],
    sorted_dirs: list[tuple[str, str]],
) -> dict[str, set[str]]:
    """Find files compiled across crate boundaries via `#[path]` or `include*!`."""
    root_real = Path(os.path.realpath(workspace_root))
    extra_owners: dict[str, set[str]] = {}
    for pkg in packages:
        name = pkg["name"]
        manifest_dir = Path(os.path.realpath(pkg["manifest_path"])).parent
        if not manifest_dir.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(manifest_dir):
            rel_dir = os.path.relpath(dirpath, root_real)
            rel_dir_norm = "" if rel_dir == "." else normalize_path(rel_dir)
            if rel_dir_norm and owner_crate(rel_dir_norm, sorted_dirs) != name:
                dirnames[:] = []
                continue
            dirnames[:] = [d for d in dirnames if d not in ("target", "fuzz", ".git")]
            for fname in filenames:
                if not fname.endswith(".rs"):
                    continue
                rs_path = Path(dirpath) / fname
                try:
                    text = rs_path.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                cleaned = "\n".join(line.split("//", 1)[0] for line in text.splitlines())
                for match in _CROSS_CRATE_INCLUDE_RE.finditer(cleaned):
                    raw = match.group(1) or match.group(2)
                    target = Path(os.path.normpath(rs_path.parent / raw))
                    try:
                        rel = normalize_path(target.relative_to(root_real).as_posix())
                    except ValueError:
                        continue
                    if owner_crate(rel, sorted_dirs) != name:
                        extra_owners.setdefault(rel, set()).add(name)
    return extra_owners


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


def load_standalone_workspace_deps(
    workspace_root: Path, packages: list[dict]
) -> dict[str, set[str]]:
    """Read each standalone test workspace's Cargo.toml and find the workspace crates it depends on."""
    root_real = Path(os.path.realpath(workspace_root))
    ws_names = {pkg["name"] for pkg in packages}
    dir_to_name: dict[Path, str] = {}
    for pkg in packages:
        dir_to_name[Path(os.path.realpath(pkg["manifest_path"])).parent] = pkg["name"]

    result: dict[str, set[str]] = {}
    for key, rel_dir in STANDALONE_WORKSPACES:
        manifest = root_real / rel_dir / "Cargo.toml"
        deps: set[str] = set()
        if manifest.is_file():
            with open(manifest, "rb") as f:
                data = tomllib.load(f)
            tables: list[dict] = []
            for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                sec = data.get(section)
                if isinstance(sec, dict):
                    tables.append(sec)
            targets = data.get("target")
            if isinstance(targets, dict):
                for target_cfg in targets.values():
                    if not isinstance(target_cfg, dict):
                        continue
                    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                        sec = target_cfg.get(section)
                        if isinstance(sec, dict):
                            tables.append(sec)
            for table in tables:
                for dep_key, spec in table.items():
                    if not isinstance(spec, dict):
                        continue
                    raw_path = spec.get("path")
                    if isinstance(raw_path, str):
                        target_dir = Path(os.path.realpath(manifest.parent / raw_path))
                        if target_dir in dir_to_name:
                            deps.add(dir_to_name[target_dir])
                            continue
                    pkg_name = spec.get("package", dep_key)
                    if isinstance(pkg_name, str) and pkg_name in ws_names:
                        deps.add(pkg_name)
        result[key] = deps
    return result


def verify_standalone_workspaces(
    workspace_root: Path, standalone_deps: dict[str, set[str]]
) -> None:
    root_real = Path(os.path.realpath(workspace_root))
    for key, rel_dir in STANDALONE_WORKSPACES:
        manifest = root_real / rel_dir / "Cargo.toml"
        if not manifest.is_file():
            raise RuntimeError(f"standalone workspace manifest missing: {rel_dir}/Cargo.toml")
        if not standalone_deps.get(key):
            raise RuntimeError(
                f"standalone workspace {rel_dir} has no detected workspace dependencies"
            )


def verify_extra_path_crates(
    workspace_root: Path, packages: list[dict]
) -> None:
    root_real = Path(os.path.realpath(workspace_root))
    ws_names = {pkg["name"] for pkg in packages}
    for rel_path, crates in EXTRA_PATH_CRATES.items():
        if not (root_real / rel_path).is_file():
            raise RuntimeError(f"EXTRA_PATH_CRATES path missing: {rel_path}")
        for crate in crates:
            if crate not in ws_names:
                raise RuntimeError(
                    f"EXTRA_PATH_CRATES target crate unknown for {rel_path}: {crate!r}"
                )


def owner_standalone(path: str) -> str | None:
    for key, rel_dir in STANDALONE_WORKSPACES:
        if path == rel_dir or path.startswith(rel_dir + "/"):
            return key
    return None


def select_scope(
    changed_files: list[str], workspace_root: Path, packages: list[dict]
) -> tuple[list[str], set[str], str]:
    sorted_dirs, rev_deps, top_level_dirs = build_workspace_graph(
        workspace_root, packages
    )
    extra_owners = scan_cross_crate_includes(workspace_root, packages, sorted_dirs)
    ws_names = {pkg["name"] for pkg in packages}
    all_names = sorted(ws_names)
    all_standalone = {key for key, _ in STANDALONE_WORKSPACES}
    direct: set[str] = set()
    direct_standalone: set[str] = set()

    for raw in changed_files:
        path = normalize_path(raw)
        if not path:
            continue
        if is_all_crates_path(path):
            return all_names, all_standalone, f"all crates ({path})"
        standalone = owner_standalone(path)
        if standalone is not None:
            direct_standalone.add(standalone)
            continue
        included_by = extra_owners.get(path)
        if included_by:
            direct.update(included_by)
        extra_crates = tuple(
            c for c in EXTRA_PATH_CRATES.get(path, ()) if c in ws_names
        )
        if extra_crates:
            direct.update(extra_crates)
        if is_ignored_path(path, top_level_dirs):
            continue
        owner = owner_crate(path, sorted_dirs)
        if owner is None:
            if included_by or extra_crates:
                continue
            return all_names, all_standalone, f"all crates (unknown path: {path})"
        direct.add(owner)

    if not direct and not direct_standalone:
        return [], set(), "no crates affected"

    selected = reverse_closure(direct, rev_deps) if direct else []
    parts: list[str] = []
    if direct:
        parts.append(f"direct: [{', '.join(sorted(direct))}] -> {len(selected)} crate(s)")
    if direct_standalone:
        parts.append(f"standalone: [{', '.join(sorted(direct_standalone))}]")
    return selected, direct_standalone, "; ".join(parts)


def select_crates(
    changed_files: list[str], workspace_root: Path, packages: list[dict]
) -> tuple[list[str], str]:
    selected, _, reason = select_scope(changed_files, workspace_root, packages)
    return selected, reason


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
    selected: list[str],
    reason: str,
    packages: list[dict],
    direct_standalone: set[str] | None = None,
    standalone_deps: dict[str, set[str]] | None = None,
) -> dict[str, object]:
    selected_set = set(selected)
    ds = direct_standalone or set()
    sdeps = standalone_deps or {}
    return {
        "crates": selected,
        "protocols": bool(selected_set & PROTOCOLS),
        "drivers": bool(selected_set & DRIVERS),
        "ends": bool(selected_set & ENDS),
        "no_panic": needs_no_panic(selected, packages),
        "h3_oracle": ("h3_oracle" in ds) or bool(selected_set & sdeps.get("h3_oracle", set())),
        "h3_tls_diff": ("h3_tls_diff" in ds) or bool(selected_set & sdeps.get("h3_tls_diff", set())),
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
        f.write(f"h3_oracle={'true' if result['h3_oracle'] else 'false'}\n")
        f.write(f"h3_tls_diff={'true' if result['h3_tls_diff'] else 'false'}\n")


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
    # Rule 1: `git diff --no-renames --name-only HEAD^1 HEAD` on a real merge
    # commit (PR checkout shape), including renames out of a crate and out of
    # all crates.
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
        (repo / "leaf" / "src").mkdir(parents=True)
        (repo / "leaf" / "src" / "moved.rs").write_text(
            "pub fn moved_between_crates() -> usize { 42 }\n", encoding="utf-8"
        )
        (repo / "mid" / "tests").mkdir(parents=True)
        (repo / "mid" / "tests" / "fixture.txt").write_text(
            "fixture payload moved out of all crates\n", encoding="utf-8"
        )
        git("add", ".")
        git("commit", "-m", "base")
        git("checkout", "-b", "pr")
        (repo / "keep.txt").write_text("v2\n", encoding="utf-8")
        (repo / "added.txt").write_text("new\n", encoding="utf-8")
        (repo / "to_delete.txt").unlink()
        (repo / "island" / "src").mkdir(parents=True)
        (repo / "leaf" / "src" / "moved.rs").rename(repo / "island" / "src" / "moved.rs")
        (repo / ".github" / "workflows").mkdir(parents=True)
        (repo / "mid" / "tests" / "fixture.txt").rename(
            repo / ".github" / "workflows" / "fixture.txt"
        )
        git("add", "-A")
        git("commit", "-m", "pr change")
        git("checkout", "main")
        (repo / "base_only.txt").write_text("v2\n", encoding="utf-8")
        git("add", "base_only.txt")
        git("commit", "-m", "advance main")
        git("merge", "--no-ff", "pr", "-m", "merge pr")
        got = sorted(changed_files_from_git(repo))
        expected = [
            ".github/workflows/fixture.txt",
            "added.txt",
            "island/src/moved.rs",
            "keep.txt",
            "leaf/src/moved.rs",
            "mid/tests/fixture.txt",
            "to_delete.txt",
        ]
        assert got == expected, f"Rule 1 failed: expected {expected}, got {got}"

        # End-to-end rename check: moving a file out of a crate into another
        # crate selects both; moving a file out of all crates into an ignored
        # path still selects the crate it left.
        rename_packages = [
            _make_pkg(repo, "leaf", "leaf"),
            _make_pkg(repo, "mid", "mid", [("leaf", None)]),
            _make_pkg(repo, "top", "top", [("mid", None)]),
            _make_pkg(repo, "island", "island"),
        ]
        sel_between, _ = select_crates(
            [p for p in got if p.endswith("moved.rs")], repo, rename_packages
        )
        assert sel_between == ["island", "leaf", "mid", "top"], (
            f"Rule 1 cross-crate rename failed: {sel_between}"
        )
        sel_out, _ = select_crates(
            [p for p in got if p.endswith("fixture.txt")], repo, rename_packages
        )
        assert sel_out == ["mid", "top"], (
            f"Rule 1 rename out of all crates failed: {sel_out}"
        )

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

        # Create synthetic standalone test workspaces for Rule 5.
        (root / "tests" / "h3-oracle").mkdir(parents=True, exist_ok=True)
        (root / "tests" / "h3-oracle" / "Cargo.toml").write_text(
            '[package]\nname = "h3-oracle"\nversion = "0.0.0"\n\n'
            '[dev-dependencies]\nmid = { path = "../../mid" }\n',
            encoding="utf-8",
        )
        (root / "tests" / "h3-tls-diff").mkdir(parents=True, exist_ok=True)
        (root / "tests" / "h3-tls-diff" / "Cargo.toml").write_text(
            '[package]\nname = "h3-tls-diff"\nversion = "0.0.0"\n\n'
            '[dependencies]\ntop = { path = "../../top" }\n',
            encoding="utf-8",
        )
        standalone_deps = load_standalone_workspace_deps(root, packages)
        assert standalone_deps == {"h3_oracle": {"mid"}, "h3_tls_diff": {"top"}}, (
            f"Rule 5 standalone dep parse failed: {standalone_deps}"
        )
        all_names = sorted(p["name"] for p in packages)

        # Rule 2: longest matching member directory & directory boundary check.
        sel, _ = select_crates(["leaf/sub/src/lib.rs"], root, packages)
        assert sel == ["leaf-sub"], f"Rule 2 longest match failed: {sel}"

        sel, _ = select_crates(["leaf-extra/src/lib.rs"], root, packages)
        assert sel == ["leaf-extra"], f"Rule 2 boundary failed: {sel}"

        sel, _ = select_crates(["tests/nested/src/lib.rs"], root, packages)
        assert sel == ["nested-test"], f"Rule 2 nested dir failed: {sel}"

        # Rule 2 (cross-crate #[path] and include_str!): a file compiled out of
        # another crate selects both its owning crate and the including crate(s)
        # plus their dependents.
        (root / "xtask" / "src").mkdir(parents=True, exist_ok=True)
        (root / "xtask" / "src" / "shared.rs").write_text("pub fn h() {}\n", encoding="utf-8")
        (root / "xtask" / "src" / "private.rs").write_text("pub fn p() {}\n", encoding="utf-8")
        (root / "island" / "src").mkdir(parents=True, exist_ok=True)
        (root / "island" / "src" / "main.rs").write_text(
            '#[path = "../../xtask/src/shared.rs"]\nmod shared;\n',
            encoding="utf-8",
        )
        (root / "island" / "data.txt").write_text("hello\n", encoding="utf-8")
        (root / "mid" / "src").mkdir(parents=True, exist_ok=True)
        (root / "mid" / "src" / "lib.rs").write_text(
            'const DATA: &str = include_str!(\n  "../../island/data.txt"\n);\n',
            encoding="utf-8",
        )
        sel, _ = select_crates(["xtask/src/shared.rs"], root, packages)
        assert sel == ["island", "xtask"], f"Rule 2 #[path] cross-crate failed: {sel}"
        sel, _ = select_crates(["xtask/src/private.rs"], root, packages)
        assert sel == ["xtask"], f"Rule 2 un-included sibling failed: {sel}"
        sel, _ = select_crates(["island/data.txt"], root, packages)
        assert sel == ["island", "mid", "top"], (
            f"Rule 2 include_str! cross-crate failed: {sel}"
        )

        # Rule 2 (EXTRA_PATH_CRATES): manifest-only edges select `h3-interop`
        # without adding it on source-file edits to `fulmar` or `fulmar-http`.
        manifest_packages = [
            _make_pkg(root, "fulmar-http", "fulmar-http"),
            _make_pkg(root, "fulmar", "fulmar", [("fulmar-http", None)]),
            _make_pkg(root, "h3-interop", "tests/h3-interop"),
        ]
        sel, _ = select_crates(["fulmar/Cargo.toml"], root, manifest_packages)
        assert sel == ["fulmar", "h3-interop"], (
            f"Rule 2 EXTRA_PATH_CRATES failed for fulmar/Cargo.toml: {sel}"
        )
        sel, _ = select_crates(["fulmar-http/Cargo.toml"], root, manifest_packages)
        assert sel == ["fulmar", "fulmar-http", "h3-interop"], (
            f"Rule 2 EXTRA_PATH_CRATES failed for fulmar-http/Cargo.toml: {sel}"
        )
        sel, _ = select_crates(["fulmar/src/lib.rs"], root, manifest_packages)
        assert sel == ["fulmar"], (
            f"Rule 2 EXTRA_PATH_CRATES leaked on fulmar/src/lib.rs: {sel}"
        )
        sel, _ = select_crates(["fulmar-http/src/lib.rs"], root, manifest_packages)
        assert sel == ["fulmar", "fulmar-http"], (
            f"Rule 2 EXTRA_PATH_CRATES leaked on fulmar-http/src/lib.rs: {sel}"
        )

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

        # Rule 5: standalone test workspaces follow transitive deps and own files.
        sel, ds, reason = select_scope(["leaf/src/lib.rs"], root, packages)
        res = compute_result(sel, reason, packages, ds, standalone_deps)
        assert res["h3_oracle"] is True and res["h3_tls_diff"] is True, (
            f"Rule 5 transitive dep failed for leaf: {res}"
        )

        sel, ds, reason = select_scope(["top/src/lib.rs"], root, packages)
        res = compute_result(sel, reason, packages, ds, standalone_deps)
        assert res["h3_oracle"] is False and res["h3_tls_diff"] is True, (
            f"Rule 5 selective dep failed for top: {res}"
        )

        sel, ds, reason = select_scope(["island/src/lib.rs"], root, packages)
        res = compute_result(sel, reason, packages, ds, standalone_deps)
        assert res["h3_oracle"] is False and res["h3_tls_diff"] is False, (
            f"Rule 5 unrelated crate failed for island: {res}"
        )

        sel, ds, reason = select_scope(["tests/h3-oracle/src/lib.rs"], root, packages)
        res = compute_result(sel, reason, packages, ds, standalone_deps)
        assert sel == [] and res["h3_oracle"] is True and res["h3_tls_diff"] is False, (
            f"Rule 5 direct h3-oracle edit failed: {res}"
        )

        sel, ds, reason = select_scope(["tests/h3-tls-diff/src/lib.rs"], root, packages)
        res = compute_result(sel, reason, packages, ds, standalone_deps)
        assert sel == [] and res["h3_oracle"] is False and res["h3_tls_diff"] is True, (
            f"Rule 5 direct h3-tls-diff edit failed: {res}"
        )

        sel, ds, reason = select_scope(["tests/h3-oracle-extra/src/lib.rs"], root, packages)
        res = compute_result(sel, reason, packages, ds, standalone_deps)
        assert sel == all_names and res["h3_oracle"] is True and res["h3_tls_diff"] is True, (
            f"Rule 5 boundary failed for h3-oracle-extra: {res}"
        )

        # Rule 6: fixed allowlist selects no crate and no standalone workspace.
        for path in [
            "ecosystem-bench/bench-h1/src/main.rs",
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
            sel, ds, reason = select_scope([path], root, packages)
            res = compute_result(sel, reason, packages, ds, standalone_deps)
            assert sel == [] and res["h3_oracle"] is False and res["h3_tls_diff"] is False, (
                f"Rule 6 ignore failed for {path!r}: {res}"
            )

        # Crate README.md counts as that crate (doctests).
        sel, _ = select_crates(["leaf/README.md"], root, packages)
        assert sel == expected_leaf, f"Rule 6 crate README failed: {sel}"

        # Nested member `tests/nested/fuzz/...` is NOT top-level `*/fuzz/`,
        # so it falls through to `nested-test` rather than being ignored.
        sel, _ = select_crates(["tests/nested/fuzz/Cargo.toml"], root, packages)
        assert sel == ["nested-test"], f"Rule 6 nested fuzz failed: {sel}"

        # Rule 7: no-panic trigger (crate with tests/no_panic.rs, or xtask).
        assert needs_no_panic(["leaf"], packages) is True, "Rule 7 no_panic crate failed"
        assert needs_no_panic(["xtask"], packages) is True, "Rule 7 xtask failed"
        assert needs_no_panic(["island", "mid"], packages) is False, "Rule 7 non-proof crate failed"

    print("changed_crates.py selftest: all 7 rules passed")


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
    verify_extra_path_crates(workspace_root, packages)
    standalone_deps = load_standalone_workspace_deps(workspace_root, packages)
    verify_standalone_workspaces(workspace_root, standalone_deps)

    if args.all:
        selected = sorted(pkg["name"] for pkg in packages)
        direct_standalone = {key for key, _ in STANDALONE_WORKSPACES}
        reason = "all crates (--all)"
    else:
        if args.files is not None:
            changed = [normalize_path(f) for f in args.files]
        else:
            changed = changed_files_from_git(repo_root, args.base, args.head)
        selected, direct_standalone, reason = select_scope(
            changed, workspace_root, packages
        )

    result = compute_result(
        selected, reason, packages, direct_standalone, standalone_deps
    )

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
            f"h3_oracle={result['h3_oracle']} "
            f"h3_tls_diff={result['h3_tls_diff']} "
            f"no_panic={result['no_panic']}"
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
