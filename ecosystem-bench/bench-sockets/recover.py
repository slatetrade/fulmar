#!/usr/bin/env python3
"""Recover verified Callgrind diagnostics from a completed sockets run."""

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import sys
from urllib.parse import urlsplit
import zlib

import cases
import profile


FAILURE = "Callgrind self costs do not fit its Ir summary"
GAP_FAILURE = "Callgrind summary and totals differ by more than 64"
FAILURES = (FAILURE, GAP_FAILURE)
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z")
MAX_FILE = 128 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise profile.Invalid(message)


def safe_name(value):
    return isinstance(value, str) and SAFE_NAME.fullmatch(value) is not None and value not in (".", "..")


def read_file(root, *parts):
    path = root.joinpath(*parts).resolve(strict=True)
    require(path.is_relative_to(root) and path.is_file(), "evidence path escapes the input artifact")
    with path.open("rb") as stream:
        data = stream.read(MAX_FILE + 1)
    require(len(data) <= MAX_FILE, "evidence file is too large")
    return data


def text_file(root, *parts):
    return read_file(root, *parts).decode("utf-8", errors="replace")


def json_file(root, *parts):
    try:
        return json.loads(read_file(root, *parts))
    except (UnicodeDecodeError, ValueError) as error:
        raise profile.Invalid("invalid JSON evidence") from error


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check_url(url, case, path, port=None):
    parsed = urlsplit(url)
    require(parsed.scheme == ("https" if case["tls"] else "http") and parsed.hostname == "127.0.0.1"
            and parsed.path == path and not parsed.query and not parsed.fragment and parsed.port is not None
            and parsed.netloc == f"127.0.0.1:{parsed.port}",
            "profile command URL does not match its case")
    if port is not None:
        require(parsed.port == port, "profile command port differs from its server")


def check_h2load(command, case, port, *, warmup, count):
    require(isinstance(command, list) and command and Path(command[0]).name == "h2load",
            "profile load command is not h2load")
    option = ("--h1" if case["protocol"] == "h1" else
              ("--alpn-list=h2" if case["tls"] else "--no-tls-proto=h2c"))
    connections = 1 if warmup else case["connections"]
    streams = 1 if warmup else case["streams"]
    args = [f"-c{connections}", f"-m{streams}", "-t1", f"-n{count}", "-N10s", option]
    if case["tls"]:
        args.append("--tls13-ciphers=TLS_AES_128_GCM_SHA256")
    if not warmup and case.get("method") == "POST":
        require(case.get("request_bytes") in (200, 500000), "unexpected upload size")
        name = "upload-200" if case["request_bytes"] == 200 else "upload-500k"
        require(len(command) >= 3 and Path(command[-2]).name == name, "upload payload differs")
        args.extend(["-d", command[-2]])
    require(command[1:-1] == args, "h2load workload differs from the case")
    check_url(command[-1], case, "/small" if warmup else case["path"], port)


def h2load_counts(output, expected, protocol):
    counts = profile.parse_h2load(output, expected, protocol)
    require(re.search(r"\b0 failed,\s*0 errored,\s*0 timeout\b", output) is not None,
            "h2load reported errors or timeouts")
    return counts


def check_workload(root, directory, case, config, raw_result):
    require(case.get("protocol") in ("h1", "h2") and isinstance(case.get("tls"), bool),
            "invalid case protocol")
    protocol = "http/1.1" if case["protocol"] == "h1" else ("h2" if case["tls"] else "h2c")
    require(config.get("expected_protocol") == protocol, "profile and case protocols differ")
    for key in ("connections", "streams", "concurrency", "workers"):
        require(profile._uint(case.get(key)) and case[key] > 0, "invalid case workload")
    count = config["expected_completed"]
    require(count == max(200, case["concurrency"], 2 * case["connections"] * case["streams"]),
            "requested completion count differs from the case")
    command = config["command"]
    label = raw_result["contender"]
    if config["role"] == "client":
        require(case.get("row") in ("8e", "8f") and Path(command[0]).name == f"client-{label}"
                and len(command) == 9 and command[2:8] == [case["protocol"], case["method"],
                    str(case["concurrency"]), str(case["workers"]), str(count), "0"],
                "client command differs from its case")
        check_url(command[1], case, case["path"])
        require((command[8] != "-") == case["tls"], "client certificate setting differs")
        stdout = text_file(root, directory, "benchmark.stdout")
        lines = [line for line in stdout.splitlines() if line.strip()]
        require(len(lines) == 1, "client did not emit one result")
        data = json.loads(lines[0])
        require(isinstance(data, dict) and data.get("completed") == count and data.get("errors") == 0
                and profile._uint(data.get("elapsed_ns")) and data["elapsed_ns"] > 0,
                "client completion differs")
        return count

    require(case.get("row") in ("8a", "8b", "8d") and len(command) == 5
            and Path(command[0]).name == f"server-{label}" and command[1] == str(config["port"])
            and command[2] == case["protocol"], "server command differs from its case")
    require(all(item != "-" for item in command[3:]) if case["tls"] else command[3:] == ["-", "-"],
            "server certificate settings differ")
    check_h2load(config["warmup_command"], case, config["port"], warmup=True, count=200)
    check_h2load(config["load_command"], case, config["port"], warmup=False, count=count)
    h2load_counts(text_file(root, directory, "warmup.stdout"), 200, protocol)
    counts = h2load_counts(text_file(root, directory, "load.stdout"), count, protocol)
    if case.get("row") == "8b":
        lines = text_file(root, directory, "setup.stdout").splitlines()
        for prefix in ("READY ", "STATUS "):
            found = [line for line in lines if line.startswith(prefix)]
            require(len(found) == 1, "idle connection evidence is incomplete")
            profile.setup_state(found[0], prefix, 1000)
    return counts["done"]


def dump_parts(root, directory, raw_result, config):
    expression = (r"callgrind\.(\d+)\.1(?:\.gz)?" if config["role"] == "server"
                  else r"callgrind\.(\d+)(?:\.gz)?")
    names = [(name, re.fullmatch(expression, name)) for name in raw_result["raw"]]
    names = [(name, match) for name, match in names if match]
    require(len(names) == 1, "workload dump is missing or ambiguous")
    name, match = names[0]
    pid = int(match.group(1))
    content = read_file(root, directory, name)
    unpacked = content
    if name.endswith(".gz"):
        with gzip.GzipFile(fileobj=io.BytesIO(content)) as stream:
            unpacked = stream.read(MAX_FILE + 1)
        require(len(unpacked) <= MAX_FILE, "Callgrind dump is too large")
    text = unpacked.decode("utf-8", errors="replace")
    command = " ".join(config["command"])
    trigger = "dump workload" if config["role"] == "server" else "Program termination"
    for key, expected in (("pid", str(pid)), ("cmd", command), ("part", "1")):
        values = re.findall(rf"^{key}:\s*(.*?)\s*$", text, re.MULTILINE)
        require(values == [expected], f"Callgrind {key} differs from the profile")
    triggers = re.findall(r"^desc: Trigger:\s*(.*?)\s*$", text, re.MULTILINE)
    require(triggers == [trigger], "Callgrind dump phase differs")
    log = text_file(root, directory, "callgrind-control.log")
    commands = (("instrumentation on", "zero", "dump workload", "instrumentation off")
                if config["role"] == "server" else ("instrumentation on", "zero"))
    positions = []
    for item in commands:
        line = f"sending command {item} to pid {pid}"
        require(log.count(line) == 1, "Callgrind control evidence differs")
        positions.append(log.index(line))
    require(positions == sorted(positions), "Callgrind control events are out of order")
    headers = re.findall(r"^PID (\d+): (.*)$", log, re.MULTILINE)
    require(len(headers) >= len(commands) and all(value == (str(pid), command) for value in headers),
            "Callgrind control PID or command differs")
    require(f"valgrind.{pid}.log" in raw_result["raw"], "Valgrind log is not listed in the profile")
    valgrind_bytes = read_file(root, directory, f"valgrind.{pid}.log")
    valgrind = valgrind_bytes.decode("utf-8", errors="replace")
    require(f"=={pid}== Command: {command}\n" in valgrind, "Valgrind command or PID differs")
    if config["role"] == "client":
        ready = text_file(root, directory, "benchmark.stderr")
        total, functions, counters = profile.parse_client_callgrind(
            text, pid=pid, command=config["command"], ready=ready, control=log, valgrind=valgrind)
    else:
        total, functions, counters = profile.parse_callgrind(text)
    delta = counters["delta_ir"]
    require((raw_result["reason"] == FAILURE and delta > 0)
            or (raw_result["reason"] == GAP_FAILURE and abs(delta) > 64),
            "the original counter failure is not established")
    source = {"path": name, "pid": pid, "phase": trigger, "sha256": digest(unpacked),
              "artifact_sha256": digest(content), "valgrind_log_sha256": digest(valgrind_bytes), **counters}
    return total, functions, source


def recover_entry(root, raw_dir, case, entry, run_id, sha, compact_digest):
    label = entry.get("contender")
    family = entry.get("family")
    require((label, family) in (("fulmar", "server"), ("fulmar", "async"),
                                ("fulmar-blocking", "blocking")),
            "unsupported contender or family")
    case_id = case["id"]
    stem = f"profile-callgrind-{label}"
    directory = f"{case_id}/{stem}"
    raw_result = json_file(root, raw_dir, directory, "result.json")
    config = json_file(root, raw_dir, case_id, f"{stem}-config.json")
    launcher = json_file(root, raw_dir, case_id, f"{stem}-launcher.json")
    require(isinstance(raw_result, dict) and isinstance(launcher, dict), "invalid profiler evidence")
    profile.validate_config(config)
    require(config["metric"] == "callgrind" and config["contender"] == label
            and config["family"] == family and config["role"] == ("server" if family == "server" else "client"),
            "profile config labels differ")
    require(raw_result.get("status") == "failed" and raw_result.get("reason") in FAILURES
            and raw_result.get("reason") == entry.get("reason")
            and all(raw_result.get(key) == entry.get(key) for key in ("metric", "contender", "family", "completed")),
            "compact and original profiler results differ")
    require(launcher.get("returncode") == 1 and launcher.get("timed_out") is False,
            "profiler did not finish with the expected parser failure")
    raw_names = raw_result.get("raw")
    require(isinstance(raw_names, list) and all(safe_name(name) for name in raw_names)
            and len(raw_names) == len(set(raw_names)), "invalid original artifact names")
    needed = {"callgrind-control.log"}
    needed.update(("benchmark.stdout", "benchmark.stderr") if config["role"] == "client"
                  else ("warmup.stdout", "load.stdout"))
    if case.get("row") == "8b":
        needed.add("setup.stdout")
    require(needed <= set(raw_names), "workload evidence is not listed in the profile")
    artifact_dir = str(PurePosixPath("socket-raw", case_id, stem))
    require(entry.get("artifact_dir") == artifact_dir
            and entry.get("raw") == [f"{artifact_dir}/{name}" for name in raw_names],
            "compact artifact references differ")
    completed = check_workload(root / raw_dir, directory, case, config, raw_result)
    require(completed == entry["completed"] and completed > 0, "profile completion differs")
    total, costs, source = dump_parts(root / raw_dir, directory, raw_result, config)
    functions = profile.top_callgrind_functions(total, costs)
    source["artifact"] = str(PurePosixPath(raw_dir, directory, source["path"]))
    evidence = {"run_id": run_id, "git_sha": sha, "compact_sha256": compact_digest,
                "config_sha256": digest(read_file(root, raw_dir, case_id, f"{stem}-config.json")),
                "profile_result_sha256": digest(read_file(root, raw_dir, directory, "result.json")),
                "launcher_sha256": digest(read_file(root, raw_dir, case_id, f"{stem}-launcher.json")),
                "control_sha256": digest(read_file(root, raw_dir, directory, "callgrind-control.log")),
                "sources": [source], "original_reason": raw_result["reason"]}
    for name in sorted(needed - {"callgrind-control.log"}):
        evidence[f"{name}_sha256"] = digest(read_file(root, raw_dir, directory, name))
    updated = dict(entry)
    updated.pop("reason", None)
    updated.update(status="ok", total_ir=total, functions=functions, callgrind_sources=[source], recovery=evidence)
    return updated, evidence


def recover(input_root, output_root, run_id, sha):
    input_root = input_root.resolve(strict=True)
    output_root = output_root.resolve()
    require(input_root.is_dir() and not output_root.is_relative_to(input_root)
            and not input_root.is_relative_to(output_root), "input and output must be separate directories")
    require(not output_root.exists() or (output_root.is_dir() and not any(output_root.iterdir())),
            "output directory must be empty")
    require(re.fullmatch(r"\d+", run_id) is not None and re.fullmatch(r"[0-9a-f]{40}", sha) is not None,
            "run ID or original SHA is invalid")
    output_root.mkdir(parents=True, exist_ok=True)
    successes, exclusions = [], []
    results = sorted(input_root.glob("sockets-result-*/*/result.json"))
    require(results, "no compact result artifacts found")
    for path in results:
        artifact = path.parent.parent.name
        case_id = path.parent.name
        reference = str(PurePosixPath(artifact, case_id, "result.json"))
        try:
            require(safe_name(artifact) and safe_name(case_id), "invalid artifact or case name")
            original = read_file(input_root, artifact, case_id, "result.json")
            record = json.loads(original)
            require(isinstance(record, dict), "compact result is not an object")
            run, case = record["run"], record["case"]
            require(isinstance(run, dict) and isinstance(case, dict) and case.get("id") == case_id,
                    "compact case differs from its directory")
            slot, group = run.get("slot"), case.get("group")
            require(safe_name(slot) and safe_name(group) and artifact == f"sockets-result-{slot}-{group}",
                    "artifact slot or group differs")
            require(run.get("run_id") == run_id and run.get("git_sha") == sha
                    and run.get("arch") in ("aarch64", "x86_64") and slot.startswith(run["arch"] + "-")
                    and isinstance(run.get("machine_id"), str)
                    and run["machine_id"].startswith(f"{run_id}:{slot}:"), "run identity differs")
            if case.get("row") == "8c":
                exclusions.append({"compact": reference, "reason": "original mixed cohort is being repeated after shaping calibration"})
                continue
            matches = [known for known in cases.cases() if known["id"] == case_id]
            require(len(matches) == 1 and all(case.get(key) == value or (key == "nginx_fixture_id" and key not in case)
                    for key, value in matches[0].items())
                    and case.get("group") == cases.group(matches[0]), "compact case settings differ")
            raw_dir = f"sockets-raw-{slot}-{group}"
            entries = record.get("callgrind")
            require(isinstance(entries, list), "compact Callgrind entries are invalid")
            if not entries:
                exclusions.append({"compact": reference, "reason": "no Callgrind diagnostic recorded"})
            changed = False
            for index, entry in enumerate(entries):
                label = entry.get("contender") if isinstance(entry, dict) else None
                item = {"compact": reference, "contender": label}
                if not isinstance(entry, dict) or entry.get("status") != "failed" or entry.get("reason") not in FAILURES:
                    exclusions.append({**item, "reason": "not the targeted counter failure"})
                else:
                    try:
                        require(entry.get("metric") == "callgrind", "diagnostic metric differs")
                        require(isinstance(record.get("contenders"), list) and label in record["contenders"],
                                "diagnostic contender is not listed in the case")
                        updated, evidence = recover_entry(input_root, raw_dir, case, entry, run_id, sha, digest(original))
                        entries[index] = updated
                        successes.append({**item, "evidence": evidence})
                        changed = True
                    except (profile.Invalid, profile.Unavailable, OSError, ValueError, KeyError, TypeError,
                            EOFError, zlib.error) as error:
                        exclusions.append({**item, "reason": str(error)})
            if changed:
                destination = output_root / artifact / case_id / "result.json"
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(json.dumps(record, indent=2) + "\n")
        except (profile.Invalid, OSError, ValueError, KeyError, TypeError) as error:
            exclusions.append({"compact": reference, "reason": str(error)})
    ledger = {"run_id": run_id, "git_sha": sha, "successes": successes, "exclusions": exclusions}
    (output_root / "recovery-ledger.json").write_text(json.dumps(ledger, indent=2) + "\n")
    return ledger


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--sha", required=True)
    args = parser.parse_args()
    try:
        ledger = recover(args.input, args.output, args.run_id, args.sha)
    except (profile.Invalid, OSError, ValueError) as error:
        print(f"recovery failed: {error}", file=sys.stderr)
        return 1
    print(f'Recovered {len(ledger["successes"])} diagnostics; excluded {len(ledger["exclusions"])}.')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
