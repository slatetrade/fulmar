#!/usr/bin/env python3
"""The release plan `.github/workflows/release.yml` publishes from.

Which crates publish, in what order, and what crates.io already holds. Run from
the workspace root:

    release_plan.py selftest
        The ordering, the index reading and the plan, over synthetic inputs and
        offline. The release workflow runs it first, so a defect here reds a
        dry run rather than a publish.

    release_plan.py order [--metadata FILE] [--expect "name@version ..."]
        Every publishable workspace member, each after the members it depends
        on, read from `cargo metadata --no-deps`. Prints one `name version`
        line per crate and writes `order=name@version ...` to $GITHUB_OUTPUT.
        `--expect` fails unless the order is exactly the one given.

    release_plan.py plan --order "name@version ..." --commit SHA --names MODE
        Each crate's version against crates.io's sparse index:
          missing  not there yet, so this release publishes it;
          ours     there, uploaded through trusted publishing from this very
                   commit by this repository: an earlier attempt of this
                   release;
          present  there from anything else; versions are immutable, so it is
                   left alone.
        MODE `require` fails when a missing crate's NAME is not on crates.io at
        all, because trusted publishing cannot create a name, and says how to
        publish that first version locally; `report` prints the same finding as
        a warning; `skip` does not ask. Writes `missing` (names), `ours` and
        `present` (name@version) to $GITHUB_OUTPUT.

    release_plan.py gates --commit SHA [--workflows-dir DIR] [--dry-run]
        Checks every workflow under DIR (default `.github/workflows`) that
        starts on `main` by push or schedule: its newest non-cancelled run on
        `main` must have ended with `success`, unless a manual
        `workflow_dispatch` run on SHA itself has succeeded. With `--dry-run`,
        failures are reported as warnings instead of stopping the run.

    release_plan.py wait NAME VERSION [--timeout SECONDS]
        Polls the sparse index until NAME@VERSION is in it.

    release_plan.py cksum NAME VERSION
        Prints the index's SHA-256 of NAME@VERSION's archive.

Standard library only, Python 3.9 or newer.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

INDEX = "https://index.crates.io"
API = "https://crates.io/api/v1"
GITHUB_API = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
REPOSITORY = os.environ.get("GITHUB_REPOSITORY", "slatetrade/fulmar")
# crates.io asks every automated client to name itself.
USER_AGENT = f"{REPOSITORY.rsplit('/', 1)[-1]}-release (+https://github.com/{REPOSITORY})"
SHA256 = re.compile(r"^[0-9a-f]{64}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
# What cargo itself reads as "this crate is not in the index".
ABSENT = (404, 410, 451)
WORKFLOW_SUFFIXES = (".yml", ".yaml")


class PlanError(Exception):
    """A finding that stops the release."""


class Transient(Exception):
    """A network failure worth retrying."""


# ── The order ────────────────────────────────────────────────────────────────


def publishable(package: dict) -> bool:
    """`publish` is absent (null) or names crates.io; `publish = false` is []."""
    allowed = package.get("publish")
    return allowed is None or "crates-io" in allowed


def publish_order(packages: list[dict]) -> list[tuple[str, str]]:
    """Every publishable member, each after the members it depends on.

    An edge is a dependency with a `path` onto another workspace member, of
    any kind, except a dev-dependency with no version: cargo strips that from
    the published manifest, so crates.io never asks for it. Members come out
    in layers, each layer the members whose dependencies are all in earlier
    layers, alphabetical within a layer, so the order is the same on every run.
    """
    members = {package["name"]: package for package in packages}
    names = sorted(name for name, package in members.items() if publishable(package))
    edges: dict[str, set[str]] = {name: set() for name in names}
    problems = []
    for name in names:
        for dependency in members[name].get("dependencies", []):
            target = dependency.get("name")
            if dependency.get("path") is None or target not in members or target == name:
                continue
            if dependency.get("kind") == "dev" and dependency.get("req") in (None, "*"):
                continue
            if target not in edges:
                problems.append(f"{name} depends on {target}, which is not published")
                continue
            edges[name].add(target)
    if problems:
        raise PlanError("; ".join(problems))
    order = []
    while edges:
        layer = sorted(name for name, needs in edges.items() if not needs)
        if not layer:
            raise PlanError("a dependency cycle among: " + ", ".join(sorted(edges)))
        for name in layer:
            del edges[name]
            order.append((name, members[name]["version"]))
        for needs in edges.values():
            needs.difference_update(layer)
    return order


def read_metadata(path: str | None) -> list[dict]:
    if path:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)["packages"]
    output = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return json.loads(output)["packages"]


def parse_order(text: str) -> list[tuple[str, str]]:
    order = []
    for item in text.split():
        name, sep, version = item.partition("@")
        if not sep or not name or not version:
            raise PlanError(f"not a name@version pair: {item!r}")
        order.append((name, version))
    if not order:
        raise PlanError("the order is empty")
    return order


def format_order(order: list[tuple[str, str]]) -> str:
    return " ".join(f"{name}@{version}" for name, version in order)


# ── crates.io ────────────────────────────────────────────────────────────────


def sparse_path(name: str) -> str:
    """Where the sparse index keeps `name`, as cargo computes it."""
    lowered = name.lower()
    if len(lowered) <= 2:
        return f"{len(lowered)}/{lowered}"
    if len(lowered) == 3:
        return f"3/{lowered[0]}/{lowered}"
    return f"{lowered[:2]}/{lowered[2:4]}/{lowered}"


class Http:
    """GET with a name, a timeout, and no cached answer."""

    def __init__(self) -> None:
        self.last_api_call = 0.0

    def get(self, url: str) -> tuple[int, bytes]:
        if url.startswith(API):
            # crates.io's data-access policy: at most one request a second.
            pause = 1.0 - (time.monotonic() - self.last_api_call)
            if pause > 0:
                time.sleep(pause)
            self.last_api_call = time.monotonic()
        request = urllib.request.Request(
            url, headers={"User-Agent": USER_AGENT, "Cache-Control": "no-cache"}
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            if error.code == 429 or error.code >= 500:
                raise Transient(f"{url}: HTTP {error.code}") from error
            return error.code, error.read()
        # After HTTPError, which is one: every connection failure and timeout
        # is an OSError, on 3.9 as well as later.
        except (OSError, http.client.HTTPException) as error:
            raise Transient(f"{url}: {error}") from error


def retrying(call, attempts: int = 4, sleep=time.sleep):
    for attempt in range(attempts):
        try:
            return call()
        except Transient:
            if attempt == attempts - 1:
                raise
            sleep(2.0 * (attempt + 1))
    raise AssertionError("unreachable")


def index_entry(http, name: str, version: str) -> dict | None:
    """NAME@VERSION's line in the sparse index, or None when it has none."""
    # A query string the CDN has never seen, so the answer is not a cached one.
    fresh = urllib.parse.urlencode({"fresh": time.time_ns()})
    status, body = http.get(f"{INDEX}/{sparse_path(name)}?{fresh}")
    if status in ABSENT:
        return None
    if status != 200:
        raise PlanError(f"the sparse index answered HTTP {status} for {name}")
    for line in body.decode("utf-8").splitlines():
        if not line.strip():
            continue
        entry = json.loads(line)
        if entry.get("vers") != version:
            continue
        if str(entry.get("name", "")).lower() != name.lower():
            raise PlanError(f"the index entry for {name}@{version} names {entry.get('name')!r}")
        if not SHA256.fullmatch(str(entry.get("cksum", ""))):
            raise PlanError(f"the index entry for {name}@{version} has no valid checksum")
        return entry
    return None


def api_json(http, path: str) -> dict | None:
    status, body = http.get(f"{API}/{path}")
    if status in ABSENT:
        return None
    if status != 200:
        raise PlanError(f"crates.io answered HTTP {status} for {path}")
    return json.loads(body.decode("utf-8"))


def uploaded_from(record: dict | None, commit: str) -> bool:
    """Whether a version record says this repository's OIDC run at `commit` uploaded it."""
    data = (record or {}).get("trustpub_data")
    if not isinstance(data, dict):
        return False
    return (
        data.get("provider") == "github"
        and str(data.get("repository", "")).lower() == REPOSITORY.lower()
        and data.get("sha") == commit
    )


def plan(http, order, commit: str, names: str):
    """(rows, problems, warnings); each row is (name, version, state)."""
    rows, problems, warnings = [], [], []
    for name, version in order:
        if retrying(lambda: index_entry(http, name, version)) is None:
            rows.append((name, version, "missing"))
            if names == "skip":
                continue
            found = retrying(lambda: api_json(http, f"crates/{urllib.parse.quote(name)}"))
            if found is None:
                # smear's release stance: "bootstrap is local-only; never put a
                # manual publishing credential in Actions". The first version
                # goes out by hand, from the owner's machine.
                problems.append(
                    f"{name} is not on crates.io yet, and trusted publishing cannot create a "
                    "crate name. Publish its first version locally, never from Actions, in the "
                    "order this plan prints and after every crate it lists as missing before "
                    f"{name}: on a clean checkout of the release commit, `cargo publish -p "
                    f"{name}`; or, after a green dry run of release.yml on that commit, "
                    f"`cargo publish --no-verify -p {name}`. Then add its trusted publisher on "
                    f"crates.io (repository {REPOSITORY}, workflow release.yml, environment "
                    "crates-io)"
                )
            elif found.get("crate", {}).get("trustpub_only") is not True:
                warnings.append(
                    f"{name} still accepts API-token publishes; turn on 'Trusted Publishing "
                    "only' in its crates.io settings"
                )
            continue
        record = retrying(
            lambda: api_json(
                http, f"crates/{urllib.parse.quote(name)}/{urllib.parse.quote(version)}"
            )
        )
        state = "ours" if uploaded_from((record or {}).get("version"), commit) else "present"
        rows.append((name, version, state))
    return rows, problems, warnings


def wait(http, name: str, version: str, timeout: float, clock=time) -> None:
    deadline = clock.monotonic() + timeout
    delay = 2.0
    last = "not in the index yet"
    while True:
        try:
            if index_entry(http, name, version) is not None:
                print(f"ok: {name}@{version} is in the sparse index")
                return
        except Transient as error:
            last = str(error)
        now = clock.monotonic()
        if now >= deadline:
            raise PlanError(f"{name}@{version} did not reach the index in {timeout:.0f}s: {last}")
        clock.sleep(min(delay, deadline - now))
        delay = min(delay * 1.5, 15.0)


# ── Workflow gates ───────────────────────────────────────────────────────────


def _strip_yaml_comment(line: str) -> str:
    """Strip an unquoted `# ...` comment from a YAML line."""
    quote = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote == "'":
            if ch == "'":
                if i + 1 < len(line) and line[i + 1] == "'":
                    i += 2
                    continue
                quote = None
        elif quote == '"':
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                quote = None
        else:
            if ch in ("'", '"'):
                quote = ch
            elif ch == "#" and (i == 0 or line[i - 1].isspace()):
                return line[:i]
        i += 1
    return line


def _unquote_yaml_scalar(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
        return value[1:-1].replace("''", "'")
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return value


def _split_flow_items(text: str) -> list[str]:
    """Split a comma-separated YAML flow list or mapping body at depth 0."""
    items: list[str] = []
    depth = 0
    quote = None
    start = 0
    i = 0
    while i < len(text):
        ch = text[i]
        if quote == "'":
            if ch == "'":
                if i + 1 < len(text) and text[i + 1] == "'":
                    i += 2
                    continue
                quote = None
        elif quote == '"':
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                quote = None
        else:
            if ch in ("'", '"'):
                quote = ch
            elif ch in ("[", "{"):
                depth += 1
            elif ch in ("]", "}"):
                depth -= 1
            elif ch == "," and depth == 0:
                piece = text[start:i].strip()
                if piece:
                    items.append(piece)
                start = i + 1
        i += 1
    tail = text[start:].strip()
    if tail:
        items.append(tail)
    return items


def _find_key_colon(text: str) -> int:
    """Index of the mapping separator `:` outside quotes and flow brackets."""
    depth = 0
    quote = None
    i = 0
    while i < len(text):
        ch = text[i]
        if quote == "'":
            if ch == "'":
                if i + 1 < len(text) and text[i + 1] == "'":
                    i += 2
                    continue
                quote = None
        elif quote == '"':
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                quote = None
        else:
            if ch in ("'", '"'):
                quote = ch
            elif ch in ("[", "{"):
                depth += 1
            elif ch in ("]", "}"):
                depth -= 1
            elif ch == ":" and depth == 0 and (i + 1 == len(text) or text[i + 1].isspace()):
                return i
        i += 1
    return -1


def _parse_flow_value(text: str):
    """Parse a YAML flow scalar, list, or mapping used in `on:` blocks."""
    s = text.strip()
    if not s or s in ("null", "~"):
        return None
    if s.startswith("[") and s.endswith("]"):
        result = []
        for item in _split_flow_items(s[1:-1]):
            colon = _find_key_colon(item)
            if colon != -1 and not item.startswith(("{", "[")):
                key = _unquote_yaml_scalar(item[:colon])
                result.append({key: _parse_flow_value(item[colon + 1 :])})
            else:
                result.append(_parse_flow_value(item))
        return result
    if s.startswith("{") and s.endswith("}"):
        mapping = {}
        for item in _split_flow_items(s[1:-1]):
            colon = _find_key_colon(item)
            if colon == -1:
                mapping[_unquote_yaml_scalar(item)] = None
            else:
                key = _unquote_yaml_scalar(item[:colon])
                mapping[key] = _parse_flow_value(item[colon + 1 :])
        return mapping
    return _unquote_yaml_scalar(s)


def _parse_on_block(lines: list[tuple[int, str]], base_indent: int):
    """Parse the indented block belonging to `on:` (sequence or mapping)."""
    if not lines:
        return None
    first_indent = lines[0][0]
    if first_indent <= base_indent:
        return None
    if lines[0][1].startswith("-") and (len(lines[0][1]) == 1 or lines[0][1][1].isspace()):
        items = []
        for indent, content in lines:
            if indent == first_indent and content.startswith("-"):
                items.append(_parse_flow_value(content[1:].strip()))
        return items

    mapping = {}
    i = 0
    while i < len(lines):
        indent, content = lines[i]
        if indent != first_indent:
            i += 1
            continue
        colon = _find_key_colon(content)
        if colon == -1:
            i += 1
            continue
        key = _unquote_yaml_scalar(content[:colon])
        rest = content[colon + 1 :].strip()
        j = i + 1
        while j < len(lines) and lines[j][0] > first_indent:
            j += 1
        if rest:
            mapping[key] = _parse_flow_value(rest)
        else:
            mapping[key] = _parse_on_block(lines[i + 1 : j], first_indent)
        i = j
    return mapping


def _extract_on_value(text: str, source: str):
    """Extract the top-level `on:` trigger value from a workflow YAML file."""
    cleaned: list[tuple[int, str]] = []
    for raw in text.splitlines():
        stripped = _strip_yaml_comment(raw).rstrip()
        if not stripped.strip():
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        cleaned.append((indent, stripped.lstrip(" ")))

    for idx, (indent, content) in enumerate(cleaned):
        if indent != 0:
            continue
        colon = _find_key_colon(content)
        if colon == -1:
            continue
        key = _unquote_yaml_scalar(content[:colon])
        if key != "on":
            continue
        rest = content[colon + 1 :].strip()
        if rest:
            return _parse_flow_value(rest)
        end = idx + 1
        while end < len(cleaned) and cleaned[end][0] > 0:
            end += 1
        return _parse_on_block(cleaned[idx + 1 : end], 0)
    raise PlanError(f"{source}: no top-level 'on:' trigger found")


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile a GitHub Actions branch filter glob to a fullmatch regex."""
    parts = ["^"]
    i = 0
    while i < len(pattern):
        if pattern[i : i + 2] == "**":
            parts.append(".*")
            i += 2
        elif pattern[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(pattern[i]))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def _matches_filter_patterns(branch: str, patterns: list[str]) -> bool:
    matched = False
    for raw in patterns:
        pat = str(raw)
        if pat.startswith("!"):
            if _glob_to_regex(pat[1:]).fullmatch(branch):
                matched = False
        else:
            if _glob_to_regex(pat).fullmatch(branch):
                matched = True
    return matched


def _as_pattern_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value if item is not None]
    return [str(value)]


def _push_targets_main(push_config) -> bool:
    if push_config is None or not isinstance(push_config, dict):
        return True
    if "branches" in push_config:
        return _matches_filter_patterns("main", _as_pattern_list(push_config["branches"]))
    if "branches-ignore" in push_config:
        return not _matches_filter_patterns("main", _as_pattern_list(push_config["branches-ignore"]))
    if "tags" in push_config or "tags-ignore" in push_config:
        return False
    return True


def workflow_main_events(text: str, source: str = "<workflow>") -> set[str]:
    """Return the subset of `{'push', 'schedule'}` that starts the workflow on `main`."""
    on_value = _extract_on_value(text, source)
    events: set[str] = set()
    if isinstance(on_value, str):
        if on_value in ("push", "schedule"):
            events.add(on_value)
    elif isinstance(on_value, list):
        for item in on_value:
            if item in ("push", "schedule"):
                events.add(item)
    elif isinstance(on_value, dict):
        if "push" in on_value and _push_targets_main(on_value["push"]):
            events.add("push")
        if "schedule" in on_value and on_value["schedule"]:
            events.add("schedule")
    return events


def main_workflows(workflows_dir: str) -> list[tuple[str, set[str]]]:
    """Every workflow file under `workflows_dir` started on `main` by push or clock."""
    if not os.path.isdir(workflows_dir):
        raise PlanError(f"workflows directory not found: {workflows_dir}")
    selected: list[tuple[str, set[str]]] = []
    for name in sorted(os.listdir(workflows_dir)):
        if not name.endswith(WORKFLOW_SUFFIXES):
            continue
        path = os.path.join(workflows_dir, name)
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8") as handle:
            events = workflow_main_events(handle.read(), path)
        if events:
            selected.append((name, events))
    if not selected:
        raise PlanError(f"no workflows starting on main by push or schedule found in {workflows_dir}")
    return selected


class GitHubHttp:
    """GET against the GitHub REST API with bearer auth and transient retry."""

    def __init__(self, token: str | None) -> None:
        self.token = token or ""

    def get(self, url: str) -> tuple[int, bytes]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": USER_AGENT,
            "Cache-Control": "no-cache",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            if error.code == 429 or error.code >= 500:
                raise Transient(f"{url}: HTTP {error.code}") from error
            return error.code, error.read()
        except (OSError, http.client.HTTPException) as error:
            raise Transient(f"{url}: {error}") from error


def _is_cancelled(run: dict) -> bool:
    return run.get("status") == "completed" and run.get("conclusion") == "cancelled"


def _fetch_newest_non_cancelled(
    http,
    base_url: str,
    workflow: str,
    predicate,
    max_pages: int = 10,
) -> dict | None:
    """Walk GitHub workflow-run pages (newest first) until a matching non-cancelled run."""
    sep = "&" if "?" in base_url else "?"
    for page in range(1, max_pages + 1):
        url = f"{base_url}{sep}per_page=100&page={page}"
        status, body = retrying(lambda u=url: http.get(u))
        if status == 404:
            return None
        if status != 200:
            raise PlanError(f"GitHub API answered HTTP {status} for {workflow}")
        runs = json.loads(body.decode("utf-8")).get("workflow_runs", [])
        for run in runs:
            if not predicate(run):
                continue
            if _is_cancelled(run):
                continue
            return run
        if len(runs) < 100:
            return None
    raise PlanError(f"{workflow}: exceeded {max_pages} pages of runs without a non-cancelled match")


def check_workflow_gates(
    http,
    repo: str,
    workflows: list[tuple[str, set[str]]],
    commit: str,
    api_base: str = GITHUB_API,
) -> tuple[list[tuple[str, set[str], bool, str]], list[tuple[str, str]]]:
    """Check every main/scheduled workflow's newest non-cancelled run on `main`.

    A workflow passes when its newest non-cancelled `push`/`schedule` run on
    `main` completed with `success`, or when a manual `workflow_dispatch` run
    on `commit` itself completed with `success`.
    """
    rows: list[tuple[str, set[str], bool, str]] = []
    failures: list[tuple[str, str]] = []
    for workflow, allowed_events in workflows:
        encoded = urllib.parse.quote(workflow, safe="")
        main_url = f"{api_base}/repos/{repo}/actions/workflows/{encoded}/runs?branch=main"
        latest = _fetch_newest_non_cancelled(
            http,
            main_url,
            workflow,
            lambda run, allowed=allowed_events: run.get("event") in allowed,
        )
        if latest is not None and latest.get("status") == "completed" and latest.get("conclusion") == "success":
            sha = str(latest.get("head_sha", ""))[:12]
            detail = f"main {latest.get('event')} run {latest.get('id', '?')} on {sha} succeeded"
            rows.append((workflow, allowed_events, True, detail))
            continue

        if latest is None:
            reason = "no non-cancelled run on main"
        elif latest.get("status") != "completed":
            sha = str(latest.get("head_sha", ""))[:12]
            reason = (
                f"newest main {latest.get('event')} run {latest.get('id', '?')} on {sha} "
                f"is still {latest.get('status')}"
            )
        else:
            sha = str(latest.get("head_sha", ""))[:12]
            reason = (
                f"newest main {latest.get('event')} run {latest.get('id', '?')} on {sha} "
                f"ended with {latest.get('conclusion') or 'unknown'}"
            )

        dispatch_url = (
            f"{api_base}/repos/{repo}/actions/workflows/{encoded}/runs"
            f"?head_sha={commit}&event=workflow_dispatch"
        )
        manual = _fetch_newest_non_cancelled(
            http,
            dispatch_url,
            workflow,
            lambda run, sha=commit: run.get("event") == "workflow_dispatch" and run.get("head_sha") == sha,
        )
        if manual is not None and manual.get("status") == "completed" and manual.get("conclusion") == "success":
            detail = (
                f"workflow_dispatch run {manual.get('id', '?')} on {commit[:12]} succeeded "
                f"(overriding: {reason})"
            )
            rows.append((workflow, allowed_events, True, detail))
        else:
            rows.append((workflow, allowed_events, False, reason))
            failures.append((workflow, reason))
    return rows, failures


# ── Output ───────────────────────────────────────────────────────────────────


def write_output(values: dict[str, str]) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        for key, value in values.items():
            handle.write(f"{key}={value}\n")


def write_summary(lines: list[str]) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n\n")


# ── Commands ─────────────────────────────────────────────────────────────────


def cmd_order(args) -> None:
    order = publish_order(read_metadata(args.metadata))
    for name, version in order:
        print(f"{name} {version}")
    if args.expect is not None and parse_order(args.expect) != order:
        raise PlanError(
            f"the publish order is now {format_order(order)!r}, and verify derived "
            f"{args.expect!r} from the same commit"
        )
    write_output({"order": format_order(order)})
    write_summary(
        ["### Publish order", "", "| # | crate | version |", "|---|---|---|"]
        + [f"| {index} | `{name}` | {version} |" for index, (name, version) in enumerate(order, 1)]
    )


def cmd_plan(args) -> None:
    if not COMMIT.fullmatch(args.commit):
        raise PlanError(f"not a full commit SHA: {args.commit!r}")
    rows, problems, warnings = plan(Http(), parse_order(args.order), args.commit, args.names)
    for name, version, state in rows:
        print(f"{state:8s} {name}@{version}")
    for warning in warnings:
        print(f"::warning::{warning}")
    level = "error" if args.names == "require" else "warning"
    for problem in problems:
        print(f"::{level}::{problem}")
    write_output(
        {
            "missing": " ".join(name for name, _, state in rows if state == "missing"),
            "ours": " ".join(f"{n}@{v}" for n, v, state in rows if state == "ours"),
            "present": " ".join(f"{n}@{v}" for n, v, state in rows if state == "present"),
        }
    )
    write_summary(
        ["### crates.io now", "", "| crate | version | state |", "|---|---|---|"]
        + [f"| `{name}` | {version} | {state} |" for name, version, state in rows]
    )
    if problems and args.names == "require":
        raise PlanError(f"{len(problems)} crate name(s) cannot be published through OIDC yet")


def cmd_gates(args) -> None:
    if not COMMIT.fullmatch(args.commit):
        raise PlanError(f"not a full commit SHA: {args.commit!r}")
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    workflows = main_workflows(args.workflows_dir)
    rows, failures = check_workflow_gates(GitHubHttp(token), REPOSITORY, workflows, args.commit)
    for workflow, _events, ok, detail in rows:
        prefix = "ok" if ok else "fail"
        print(f"{prefix}: {workflow}: {detail}")
    write_summary(
        ["### Release workflow gates", "", "| workflow | triggers | status | detail |", "|---|---|---|---|"]
        + [
            f"| `{wf}` | {', '.join(sorted(events))} | {'ok' if ok else 'fail'} | {detail} |"
            for wf, events, ok, detail in rows
        ]
    )
    if failures:
        names = ", ".join(wf for wf, _ in failures)
        details = "; ".join(f"{wf} ({reason})" for wf, reason in failures)
        message = f"release gate failed for {names}: {details}"
        if args.dry_run:
            print(f"::warning::{message} (a publish stops here)")
        else:
            raise PlanError(message)


def cmd_wait(args) -> None:
    wait(Http(), args.name, args.version, args.timeout)


def cmd_cksum(args) -> None:
    entry = retrying(lambda: index_entry(Http(), args.name, args.version))
    if entry is None:
        raise PlanError(f"{args.name}@{args.version} is not in the sparse index")
    print(entry["cksum"])


# ── Selftest ─────────────────────────────────────────────────────────────────


def member(name, deps=(), publish=None, version="0.0.0"):
    return {
        "name": name,
        "version": version,
        "publish": publish,
        "dependencies": [
            {"name": dep, "path": f"/ws/{dep}", "kind": kind, "req": req}
            for dep, kind, req in (d if isinstance(d, tuple) else (d, None, "^0.0.0") for d in deps)
        ],
    }


class FakeHttp:
    def __init__(self, responses):
        self.responses = responses
        self.urls = []

    def get(self, url):
        self.urls.append(url)
        key = url.split("?")[0]
        answer = self.responses.get(key, (404, b""))
        if isinstance(answer, list):
            answer = answer.pop(0) if len(answer) > 1 else answer[0]
        if isinstance(answer, Exception):
            raise answer
        return answer


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def index_line(name, version, cksum="a" * 64):
    return json.dumps({"name": name, "vers": version, "cksum": cksum})


class SelfTest(unittest.TestCase):
    def test_the_order_of_this_workspaces_shape(self):
        packages = [
            member("fulmar", ["http-semantics", "formdata-proto", "jsonrpc-proto", "uri-proto",
                              "h1-proto", "h2-proto", "h3-proto", "websocket-proto", "fulmar-trace",
                              "fulmar-h1", "fulmar-h2", "fulmar-h3", "fulmar-reactor", "fulmar-compio"]),
            member("formdata-proto", ["http-semantics"]),
            member("http-semantics", ["uri-proto"]),
            member("jsonrpc-proto"),
            member("uri-proto"),
            member("fulmar-jsonrpc", ["jsonrpc-proto"]),
            member("fulmar-compio", ["websocket-proto", "uri-proto", "fulmar-trace"]),
            member("fulmar-trace"),
            member("websocket-proto", ["h1-proto", "http-semantics"]),
            member("h1-proto", ["http-semantics"]),
            member("fulmar-h1", ["h1-proto", "fulmar-trace"]),
            member("fulmar-h2", ["h2-proto", "fulmar-trace"]),
            member("h2-proto", ["http-semantics"]),
            member("fulmar-h3", ["h3-proto", "fulmar-trace"]),
            member("h3-proto"),
            member("fulmar-proto", ["http-semantics", "uri-proto", "fulmar-trace"]),
            member("fulmar-net"),
            member("fulmar-http"),
            member("fulmar-reactor", ["websocket-proto", "uri-proto", "fulmar-trace"]),
            member("xtask", publish=[]),
            member("auth-corpus", ["http-semantics"], publish=[]),
            member("coding-corpus", ["http-semantics", "h1-proto"], publish=[]),
            member("handshake-corpus", ["websocket-proto"], publish=[]),
            member("jsonrpc-oracle", ["jsonrpc-proto"], publish=[]),
        ]
        self.assertEqual(
            [name for name, _ in publish_order(packages)],
            ["fulmar-http", "fulmar-net", "fulmar-trace", "h3-proto", "jsonrpc-proto", "uri-proto",
             "fulmar-h3", "fulmar-jsonrpc", "http-semantics",
             "formdata-proto", "fulmar-proto", "h1-proto", "h2-proto",
             "fulmar-h1", "fulmar-h2", "websocket-proto",
             "fulmar-compio", "fulmar-reactor",
             "fulmar"],
        )

    def test_every_crate_comes_after_what_it_depends_on(self):
        packages = [member("c", ["b"]), member("b", ["a"]), member("a"), member("d", ["a", "c"])]
        order = [name for name, _ in publish_order(packages)]
        for package in packages:
            for dependency in package["dependencies"]:
                self.assertLess(order.index(dependency["name"]), order.index(package["name"]))

    def test_unpublished_members_are_left_out_and_cannot_be_depended_on(self):
        self.assertEqual(publish_order([member("a"), member("tool", publish=[])]), [("a", "0.0.0")])
        with self.assertRaisesRegex(PlanError, "a depends on tool, which is not published"):
            publish_order([member("a", ["tool"]), member("tool", publish=[])])

    def test_a_registry_list_naming_crates_io_is_published(self):
        order = publish_order([member("a", publish=["crates-io"]), member("b", publish=["other"])])
        self.assertEqual(order, [("a", "0.0.0")])

    def test_a_versionless_dev_dependency_orders_nothing(self):
        packages = [member("a", [("b", "dev", "*")]), member("b", [("a", None, "^0.0.0")])]
        self.assertEqual([name for name, _ in publish_order(packages)], ["a", "b"])
        with self.assertRaisesRegex(PlanError, "cycle among: a, b"):
            publish_order([member("a", [("b", "dev", "^0.0.0")]), member("b", ["a"])])

    def test_registry_dependencies_and_self_edges_are_not_edges(self):
        package = member("a")
        package["dependencies"].append({"name": "serde", "path": None, "kind": None, "req": "^1"})
        package["dependencies"].append({"name": "a", "path": "/ws/a", "kind": "dev", "req": "^0"})
        self.assertEqual(publish_order([package]), [("a", "0.0.0")])

    def test_order_round_trips(self):
        order = [("a", "0.1.0"), ("b-c", "1.0.0-rc.1")]
        self.assertEqual(parse_order(format_order(order)), order)
        for bad in ("", "a", "a@", "@1"):
            with self.assertRaises(PlanError):
                parse_order(bad)

    def test_sparse_path(self):
        self.assertEqual(sparse_path("a"), "1/a")
        self.assertEqual(sparse_path("ab"), "2/ab")
        self.assertEqual(sparse_path("abc"), "3/a/abc")
        self.assertEqual(sparse_path("H1-Proto"), "h1/-p/h1-proto")
        self.assertEqual(sparse_path("fulmar"), "fu/lm/fulmar")

    def test_index_entry(self):
        url = f"{INDEX}/h1/-p/h1-proto"
        body = "\n".join([index_line("h1-proto", "0.0.0"), index_line("h1-proto", "0.1.0", "b" * 64)])
        http = FakeHttp({url: (200, body.encode())})
        self.assertEqual(index_entry(http, "h1-proto", "0.1.0")["cksum"], "b" * 64)
        self.assertIsNone(index_entry(http, "h1-proto", "0.2.0"))
        self.assertIn("?fresh=", http.urls[0])
        self.assertIsNone(index_entry(FakeHttp({}), "h1-proto", "0.1.0"))
        with self.assertRaisesRegex(PlanError, "names 'h1_proto'"):
            index_entry(FakeHttp({url: (200, index_line("h1_proto", "0.1.0").encode())}),
                        "h1-proto", "0.1.0")
        with self.assertRaisesRegex(PlanError, "no valid checksum"):
            index_entry(FakeHttp({url: (200, index_line("h1-proto", "0.1.0", "x").encode())}),
                        "h1-proto", "0.1.0")
        with self.assertRaisesRegex(PlanError, "HTTP 403"):
            index_entry(FakeHttp({url: (403, b"")}), "h1-proto", "0.1.0")

    def test_plan_sorts_missing_ours_and_present(self):
        commit = "c" * 40
        ours = {"provider": "github", "repository": REPOSITORY, "sha": commit, "run_id": "1"}
        theirs = dict(ours, sha="d" * 40)
        http = FakeHttp({
            f"{INDEX}/aa/aa/aaaa": (200, index_line("aaaa", "0.1.0").encode()),
            f"{INDEX}/bb/bb/bbbb": (200, index_line("bbbb", "0.1.0").encode()),
            f"{INDEX}/cc/cc/cccc": (200, index_line("cccc", "0.1.0").encode()),
            f"{API}/crates/aaaa/0.1.0": (200, json.dumps({"version": {"trustpub_data": ours}}).encode()),
            f"{API}/crates/bbbb/0.1.0": (200, json.dumps({"version": {"trustpub_data": theirs}}).encode()),
            f"{API}/crates/cccc/0.1.0": (200, json.dumps({"version": {"trustpub_data": None}}).encode()),
            f"{API}/crates/eeee": (200, json.dumps({"crate": {"trustpub_only": False}}).encode()),
        })
        order = [("aaaa", "0.1.0"), ("bbbb", "0.1.0"), ("cccc", "0.1.0"),
                 ("dddd", "0.1.0"), ("eeee", "0.1.0")]
        rows, problems, warnings = plan(http, order, commit, "require")
        self.assertEqual([state for _, _, state in rows],
                         ["ours", "present", "present", "missing", "missing"])
        self.assertEqual(len(problems), 1)
        self.assertIn("dddd is not on crates.io yet", problems[0])
        # The refusal names the local bootstrap, both ways, and the publisher
        # to add after it; never a credential for this workflow.
        self.assertIn("`cargo publish -p dddd`", problems[0])
        self.assertIn("`cargo publish --no-verify -p dddd`", problems[0])
        self.assertIn("workflow release.yml, environment crates-io", problems[0])
        self.assertNotIn("token", problems[0])
        self.assertEqual(len(warnings), 1)
        self.assertIn("eeee still accepts API-token publishes", warnings[0])
        rows, problems, warnings = plan(FakeHttp({}), order[3:], commit, "skip")
        self.assertEqual(([s for _, _, s in rows], problems, warnings), (["missing"] * 2, [], []))

    def test_retrying_gives_up_after_its_attempts(self):
        calls = []

        def flaky():
            calls.append(1)
            raise Transient("down")

        with self.assertRaises(Transient):
            retrying(flaky, attempts=3, sleep=lambda _: None)
        self.assertEqual(len(calls), 3)
        answers = [Transient("down"), "ok"]

        def recovers():
            answer = answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer

        self.assertEqual(retrying(recovers, sleep=lambda _: None), "ok")

    def test_wait_polls_until_the_version_is_visible_and_then_gives_up(self):
        url = f"{INDEX}/aa/aa/aaaa"
        http = FakeHttp({url: [(200, b""), Transient("blip"), (200, index_line("aaaa", "0.1.0").encode())]})
        clock = FakeClock()
        wait(http, "aaaa", "0.1.0", 600, clock)
        self.assertEqual(len(http.urls), 3)
        clock = FakeClock()
        with self.assertRaisesRegex(PlanError, "did not reach the index in 30s"):
            wait(FakeHttp({url: (200, b"")}), "aaaa", "0.1.0", 30, clock)
        self.assertLessEqual(clock.now, 30)

    def test_workflow_main_events_parsing(self):
        self.assertEqual(workflow_main_events("on: push\n"), {"push"})
        self.assertEqual(workflow_main_events("on: [push, pull_request]\n"), {"push"})
        self.assertEqual(workflow_main_events("on: [schedule, workflow_dispatch]\n"), {"schedule"})
        self.assertEqual(workflow_main_events("on:\n  pull_request:\n  workflow_dispatch:\n"), set())
        self.assertEqual(workflow_main_events("on:\n  workflow_call:\n"), set())
        self.assertEqual(
            workflow_main_events("on:\n  push:\n    branches:\n      - main\n  schedule:\n    - cron: '0 4 * * *'\n"),
            {"push", "schedule"},
        )
        self.assertEqual(
            workflow_main_events("on:\n  push:\n    branches: [release/*]\n"),
            set(),
        )
        self.assertEqual(
            workflow_main_events("on:\n  push:\n    branches-ignore: [main]\n"),
            set(),
        )
        self.assertEqual(
            workflow_main_events("on:\n  push:\n    branches-ignore: [release/*]\n"),
            {"push"},
        )
        self.assertEqual(
            workflow_main_events("on:\n  push:\n    tags: ['v*']\n"),
            set(),
        )
        self.assertEqual(
            workflow_main_events("on:\n  push:\n    paths:\n      - 'src/**'\n"),
            {"push"},
        )
        self.assertEqual(
            workflow_main_events("on:\n  workflow_dispatch:\n  schedule: [cron: '0 4 * * 0'] # weekly\n"),
            {"schedule"},
        )
        self.assertEqual(
            workflow_main_events("'on':\n  push:\n    branches: ['*', '!main']\n"),
            set(),
        )
        with self.assertRaisesRegex(PlanError, "no top-level 'on:' trigger"):
            workflow_main_events("name: Broken\njobs: {}\n", "broken.yml")

    def test_main_workflows_discovers_repo_workflows(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = {
                "ci.yml": "on:\n  push:\n    branches: [main]\n  schedule:\n    - cron: '0 1 1 * *'\n",
                "advisories.yml": "on:\n  schedule:\n    - cron: '17 5 * * *'\n  pull_request:\n",
                "release.yml": "on:\n  workflow_dispatch:\n",
                "pull-request.yml": "on:\n  pull_request:\n  workflow_dispatch:\n",
                "no-op.yml": "on:\n  workflow_call:\n",
                "notes.txt": "ignored\n",
            }
            for name, body in files.items():
                with open(os.path.join(tmp, name), "w", encoding="utf-8") as handle:
                    handle.write(body)
            self.assertEqual(
                main_workflows(tmp),
                [("advisories.yml", {"schedule"}), ("ci.yml", {"push", "schedule"})],
            )

    def test_check_workflow_gates_rules(self):
        commit = "e" * 40
        older = "a" * 40
        repo = "slatetrade/fulmar"
        api = "https://api.example"

        def runs_body(runs):
            return (200, json.dumps({"workflow_runs": runs}).encode())

        class QueryFakeHttp:
            def __init__(self, responses):
                self.responses = responses
                self.urls = []

            def get(self, url):
                self.urls.append(url)
                return self.responses.get(url, (404, b""))

        def main_url(wf, page=1):
            return f"{api}/repos/{repo}/actions/workflows/{wf}/runs?branch=main&per_page=100&page={page}"

        def disp_url(wf, page=1):
            return (
                f"{api}/repos/{repo}/actions/workflows/{wf}/runs"
                f"?head_sha={commit}&event=workflow_dispatch&per_page=100&page={page}"
            )

        # 1. Cancelled newest run is skipped; newest non-cancelled succeeded -> ok.
        # 2. Failed newest run with no dispatch override -> refused with workflow name.
        # 3. Still-running newest run with no dispatch override -> refused.
        # 4. Failed newest run overridden by succeeded workflow_dispatch on commit -> ok.
        # 5. Missing runs (404 / empty) -> refused.
        # 6. Manual dispatch on an OLDER commit does NOT override a red main run.
        # 7. Push run succeeded, then newer nightly schedule run failed -> refused.
        responses = {
            main_url("h2spec.yml"): runs_body([
                {"id": 11, "event": "push", "status": "completed", "conclusion": "cancelled", "head_sha": commit},
                {"id": 10, "event": "push", "status": "completed", "conclusion": "success", "head_sha": older},
            ]),
            main_url("docs.yml"): runs_body([
                {"id": 20, "event": "push", "status": "completed", "conclusion": "failure", "head_sha": commit},
            ]),
            disp_url("docs.yml"): runs_body([]),
            main_url("ci.yml"): runs_body([
                {"id": 30, "event": "push", "status": "in_progress", "conclusion": None, "head_sha": commit},
                {"id": 29, "event": "push", "status": "completed", "conclusion": "success", "head_sha": older},
            ]),
            disp_url("ci.yml"): runs_body([]),
            main_url("autobahn.yml"): runs_body([
                {"id": 40, "event": "schedule", "status": "completed", "conclusion": "failure", "head_sha": older},
            ]),
            disp_url("autobahn.yml"): runs_body([
                {"id": 42, "event": "workflow_dispatch", "status": "completed", "conclusion": "cancelled", "head_sha": commit},
                {"id": 41, "event": "workflow_dispatch", "status": "completed", "conclusion": "success", "head_sha": commit},
            ]),
            main_url("h2-interop.yml"): (404, b""),
            disp_url("h2-interop.yml"): (404, b""),
            main_url("h3-interop.yml"): runs_body([
                {"id": 61, "event": "schedule", "status": "completed", "conclusion": "failure", "head_sha": commit},
                {"id": 60, "event": "push", "status": "completed", "conclusion": "success", "head_sha": commit},
            ]),
            disp_url("h3-interop.yml"): runs_body([
                {"id": 59, "event": "workflow_dispatch", "status": "completed", "conclusion": "success", "head_sha": older},
            ]),
        }
        workflows = [
            ("autobahn.yml", {"schedule"}),
            ("ci.yml", {"push", "schedule"}),
            ("docs.yml", {"push"}),
            ("h2-interop.yml", {"push"}),
            ("h2spec.yml", {"push", "schedule"}),
            ("h3-interop.yml", {"push", "schedule"}),
        ]
        rows, failures = check_workflow_gates(QueryFakeHttp(responses), repo, workflows, commit, api_base=api)
        by_name = {wf: (ok, detail) for wf, _, ok, detail in rows}
        self.assertTrue(by_name["h2spec.yml"][0])
        self.assertTrue(by_name["autobahn.yml"][0])
        self.assertIn("workflow_dispatch run 41", by_name["autobahn.yml"][1])
        self.assertEqual(
            [wf for wf, _ in failures],
            ["ci.yml", "docs.yml", "h2-interop.yml", "h3-interop.yml"],
        )
        self.assertIn("still in_progress", by_name["ci.yml"][1])
        self.assertIn("ended with failure", by_name["docs.yml"][1])
        self.assertIn("no non-cancelled run on main", by_name["h2-interop.yml"][1])
        self.assertIn("schedule run 61", by_name["h3-interop.yml"][1])

    def test_check_workflow_gates_paginates_past_cancelled_runs(self):
        commit = "f" * 40
        repo = "slatetrade/fulmar"
        api = "https://api.example"
        page1 = [
            {"id": 200 - i, "event": "push", "status": "completed", "conclusion": "cancelled", "head_sha": commit}
            for i in range(100)
        ]
        page2 = [
            {"id": 50, "event": "push", "status": "completed", "conclusion": "success", "head_sha": commit},
        ]

        class PagedHttp:
            def get(self, url):
                if url.endswith("&page=1"):
                    return (200, json.dumps({"workflow_runs": page1}).encode())
                if url.endswith("&page=2"):
                    return (200, json.dumps({"workflow_runs": page2}).encode())
                return (200, json.dumps({"workflow_runs": []}).encode())

        rows, failures = check_workflow_gates(
            PagedHttp(), repo, [("ci.yml", {"push"})], commit, api_base=api
        )
        self.assertEqual(failures, [])
        self.assertTrue(rows[0][2])
        self.assertIn("run 50", rows[0][3])

    def test_failed_or_running_dispatch_does_not_override_failed_main(self):
        commit = "d" * 40
        repo = "slatetrade/fulmar"
        api = "https://api.example"

        def runs_body(runs):
            return (200, json.dumps({"workflow_runs": runs}).encode())

        class MapHttp:
            def __init__(self, responses):
                self.responses = responses

            def get(self, url):
                return self.responses.get(url, (404, b""))

        def main_url(wf):
            return f"{api}/repos/{repo}/actions/workflows/{wf}/runs?branch=main&per_page=100&page=1"

        def disp_url(wf):
            return (
                f"{api}/repos/{repo}/actions/workflows/{wf}/runs"
                f"?head_sha={commit}&event=workflow_dispatch&per_page=100&page=1"
            )

        responses = {
            main_url("a.yml"): runs_body([
                {"id": 1, "event": "push", "status": "completed", "conclusion": "failure", "head_sha": commit},
            ]),
            disp_url("a.yml"): runs_body([
                {"id": 3, "event": "workflow_dispatch", "status": "completed", "conclusion": "failure", "head_sha": commit},
                {"id": 2, "event": "workflow_dispatch", "status": "completed", "conclusion": "success", "head_sha": commit},
            ]),
            main_url("b.yml"): runs_body([
                {"id": 10, "event": "schedule", "status": "completed", "conclusion": "failure", "head_sha": commit},
            ]),
            disp_url("b.yml"): runs_body([
                {"id": 11, "event": "workflow_dispatch", "status": "in_progress", "conclusion": None, "head_sha": commit},
            ]),
        }
        _rows, failures = check_workflow_gates(
            MapHttp(responses),
            repo,
            [("a.yml", {"push"}), ("b.yml", {"schedule"})],
            commit,
            api_base=api,
        )
        self.assertEqual([wf for wf, _ in failures], ["a.yml", "b.yml"])


def cmd_selftest(_args) -> None:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SelfTest)
    result = unittest.TextTestRunner(stream=sys.stdout, verbosity=2).run(suite)
    if not result.wasSuccessful():
        raise PlanError("the selftest failed")
    if result.testsRun == 0:
        raise PlanError("the selftest ran no tests")
    print(f"selftest: {result.testsRun} tests passed")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("selftest").set_defaults(run=cmd_selftest)
    order = commands.add_parser("order")
    order.add_argument("--metadata")
    order.add_argument("--expect")
    order.set_defaults(run=cmd_order)
    plan_cmd = commands.add_parser("plan")
    plan_cmd.add_argument("--order", required=True)
    plan_cmd.add_argument("--commit", required=True)
    plan_cmd.add_argument("--names", choices=("require", "report", "skip"), required=True)
    plan_cmd.set_defaults(run=cmd_plan)
    gates_cmd = commands.add_parser("gates")
    gates_cmd.add_argument("--commit", required=True)
    gates_cmd.add_argument("--workflows-dir", default=".github/workflows")
    gates_cmd.add_argument("--dry-run", action="store_true")
    gates_cmd.set_defaults(run=cmd_gates)
    wait_cmd = commands.add_parser("wait")
    wait_cmd.add_argument("name")
    wait_cmd.add_argument("version")
    wait_cmd.add_argument("--timeout", type=float, default=600.0)
    wait_cmd.set_defaults(run=cmd_wait)
    cksum = commands.add_parser("cksum")
    cksum.add_argument("name")
    cksum.add_argument("version")
    cksum.set_defaults(run=cmd_cksum)
    args = parser.parse_args(argv)
    try:
        args.run(args)
    except (PlanError, Transient) as error:
        print(f"::error::{error}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
