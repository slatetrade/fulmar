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
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

INDEX = "https://index.crates.io"
API = "https://crates.io/api/v1"
REPOSITORY = os.environ.get("GITHUB_REPOSITORY", "slatetrade/fulmar")
# crates.io asks every automated client to name itself.
USER_AGENT = f"{REPOSITORY.rsplit('/', 1)[-1]}-release (+https://github.com/{REPOSITORY})"
SHA256 = re.compile(r"^[0-9a-f]{64}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
# What cargo itself reads as "this crate is not in the index".
ABSENT = (404, 410, 451)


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
