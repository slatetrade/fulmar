#!/usr/bin/env python3
"""Profile one already-built socket benchmark in an isolated run."""

import argparse
from collections import defaultdict
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

import cases


class Unavailable(RuntimeError):
    """A profiling tool or permission is unavailable."""


class Invalid(RuntimeError):
    """The workload or its results are invalid."""


REQUESTS = re.compile(
    r"requests:\s*(\d+) total,\s*(\d+) started,\s*(\d+) done,\s*"
    r"(\d+) succeeded,\s*(\d+) failed"
)
STATUSES = re.compile(r"status codes:\s*(\d+) 2xx,\s*(\d+) 3xx,\s*(\d+) 4xx,\s*(\d+) 5xx")
PROTOCOL = re.compile(r"^Application protocol:[ \t]*(\S+)[ \t]*$", re.MULTILINE)
SYMBOL = re.compile(r"^\((\d+)\)(?:\s+(.*))?$")
POSITION = re.compile(r"^(?:\*|[+-]?(?:\d+|0x[0-9a-fA-F]+))$")
READY = re.compile(r"^READY (\d+)$", re.MULTILINE)
FIXTURE_ENV = frozenset({
    "OPENSSL_CONF", "SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE", "LD_LIBRARY_PATH",
})
LONG_BYTES = 256 * 1024 * 1024


def _uint(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def validate_config(data):
    if not isinstance(data, dict):
        raise Invalid("config must be a JSON object")
    if data.get("metric") not in ("strace", "callgrind"):
        raise Invalid("metric must be strace or callgrind")
    if data.get("role") not in ("server", "client"):
        raise Invalid("role must be server or client")
    for key in ("contender", "family"):
        if not isinstance(data.get(key), str) or not data[key]:
            raise Invalid(f"{key} must be a nonempty string")
    for key in ("command", "warmup_command", "load_command"):
        value = data.get(key)
        if not isinstance(value, list) or any(not isinstance(x, str) or not x for x in value):
            raise Invalid(f"{key} must be an array of nonempty strings")
    for key in ("setup_command", "preflight_command"):
        value = data.get(key, [])
        if not isinstance(value, list) or any(not isinstance(x, str) or not x for x in value):
            raise Invalid(f"{key} must be an array of nonempty strings")
        if value and data["role"] != "server":
            raise Invalid(f"{key} is supported for server profiles only")
    if data.get("setup_command"):
        prefix = data.get("setup_ready_prefix")
        if not isinstance(prefix, str) or not prefix or "\n" in prefix:
            raise Invalid("setup_ready_prefix must be a nonempty single-line string")
    if not data["command"]:
        raise Invalid("command must not be empty")
    if data["role"] == "server" and (not data["warmup_command"] or not data["load_command"]):
        raise Invalid("server profiling requires warmup and load commands")
    protocol = data.get("expected_protocol")
    if (data["role"] == "server" or protocol is not None) and protocol not in ("http/1.1", "h2c", "h2"):
        raise Invalid("expected_protocol must be http/1.1, h2c, or h2")
    for key in ("target_cpus", "load_cpus"):
        value = data.get(key)
        if not isinstance(value, list) or not value or any(not _uint(cpu) for cpu in value):
            raise Invalid(f"{key} must be a nonempty array of CPU numbers")
        if len(value) != len(set(value)):
            raise Invalid(f"{key} contains a duplicate CPU")
    if set(data["target_cpus"]) & set(data["load_cpus"]):
        raise Invalid("target and load CPUs must be disjoint")
    port = data.get("port")
    if data["role"] == "server" and (not _uint(port) or not 1 <= port <= 65535):
        raise Invalid("server port must be between 1 and 65535")
    if data["role"] == "client" and port is not None and (not _uint(port) or not 1 <= port <= 65535):
        raise Invalid("client port must be null or between 1 and 65535")
    count = data.get("expected_completed")
    if count is not None and (not _uint(count) or count == 0):
        raise Invalid("expected_completed must be positive or null")
    if data["role"] == "client" and count is None:
        raise Invalid("client profiling requires expected_completed")
    env = data.get("env")
    if not isinstance(env, dict):
        raise Invalid("env must be an object")
    for key, value in env.items():
        if key not in FIXTURE_ENV or not isinstance(value, str) or "\0" in value:
            raise Invalid("env contains an unsupported fixture variable")
    timeout = data.get("timeout_seconds", 300)
    if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout) or not 1 <= timeout <= 900):
        raise Invalid("timeout_seconds must be between 1 and 900")
    if data["role"] == "server" and count is None and not isinstance(data.get("mixed"), dict):
        raise Invalid("a duration-limited server run needs mixed evidence")
    if data["role"] == "server" and count is None and not data.get("preflight_command"):
        raise Invalid("a mixed profile needs a preflight against its own server")
    return data


def parse_strace(text):
    """Return exact calls and errors per syscall from strace -c output."""
    calls = {}
    total = None
    for line in text.splitlines():
        parts = line.split()
        if len(parts) not in (5, 6) or not re.fullmatch(r"\d+(?:\.\d+)?", parts[0]):
            continue
        if not parts[3].isdigit() or (len(parts) == 6 and not parts[4].isdigit()):
            continue
        name = parts[-1]
        item = {"calls": int(parts[3]), "errors": int(parts[4]) if len(parts) == 6 else 0}
        if item["errors"] > item["calls"]:
            raise Invalid("strace errors exceed calls")
        if name == "total":
            total = item
        elif re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", name):
            if name in calls:
                raise Invalid("duplicate syscall in strace summary")
            calls[name] = item
    if not calls or total is None or total["calls"] <= 0:
        raise Invalid("strace summary is missing or empty")
    if sum(item["calls"] for item in calls.values()) != total["calls"]:
        raise Invalid("strace syscall counts do not match the total")
    if sum(item["errors"] for item in calls.values()) != total["errors"]:
        raise Invalid("strace error counts do not match the total")
    return calls


def _number(token):
    if not re.fullmatch(r"(?:0x[0-9a-fA-F]+|\d+)", token):
        raise Invalid("invalid Callgrind counter")
    return int(token, 16 if token.startswith("0x") else 10)


def _symbol(value, symbols):
    match = SYMBOL.fullmatch(value)
    if not match:
        return value
    number, name = match.groups()
    if name is not None:
        symbols[number] = name
        return name
    if number not in symbols:
        raise Invalid("Callgrind uses an undefined compressed function name")
    return symbols[number]


def _parse_callgrind(text):
    """Read complete Callgrind counters and exclusive function costs."""
    events = None
    positions = ["line"]
    summary = None
    totals = None
    symbols = {}
    current = None
    skip_call = False
    costs = defaultdict(int)
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if totals is not None:
            raise Invalid("Callgrind totals are not the final line")
        if line.startswith("#"):
            continue
        if line.startswith("positions:"):
            positions = line.partition(":")[2].split()
            if not positions or any(x not in ("instr", "line", "bb") for x in positions):
                raise Invalid("invalid Callgrind positions")
        elif line.startswith("events:"):
            if events is not None:
                raise Invalid("combined Callgrind parts are not supported")
            events = line.partition(":")[2].split()
            if events.count("Ir") != 1:
                raise Invalid("Callgrind has no unique Ir event")
        elif line.startswith("summary:"):
            if summary is not None:
                raise Invalid("duplicate Callgrind summary")
            summary_raw = line.partition(":")[2].strip()
            summary = summary_raw.split()
        elif line.startswith("totals:"):
            totals_raw = line.partition(":")[2].strip()
            totals = totals_raw.split()
        elif line.startswith("fn="):
            current = _symbol(line[3:], symbols)
            if not current:
                raise Invalid("empty Callgrind function name")
        elif line.startswith("cfn="):
            _symbol(line[4:], symbols)
        elif line.startswith("calls="):
            if skip_call:
                raise Invalid("missing Callgrind call cost")
            skip_call = True
        elif POSITION.fullmatch(line.split()[0]):
            parts = line.split()
            if events is None or len(parts) < len(positions) or any(
                not POSITION.fullmatch(part) for part in parts[:len(positions)]
            ):
                raise Invalid("invalid Callgrind cost line")
            counters = [_number(token) for token in parts[len(positions):]]
            if len(counters) > len(events):
                raise Invalid("too many Callgrind event counters")
            if skip_call:
                skip_call = False
                continue
            if current is None:
                raise Invalid("Callgrind cost has no function")
            index = events.index("Ir")
            costs[current] += counters[index] if index < len(counters) else 0
    if skip_call or events is None or summary is None or totals is None:
        raise Invalid("incomplete Callgrind data")
    if len(summary) > len(events) or len(totals) > len(events):
        raise Invalid("invalid Callgrind counter fields")
    summary = [_number(token) for token in summary]
    totals = [_number(token) for token in totals]
    summary_fields = summary + [0] * (len(events) - len(summary))
    total_fields = totals + [0] * (len(events) - len(totals))
    index = events.index("Ir")
    total = total_fields[index]
    if summary_fields[index] <= 0 or total <= 0 or not costs or sum(costs.values()) != total:
        raise Invalid("Callgrind self costs do not equal its Ir total")
    counters = {"events": events, "summary": summary, "totals": totals,
                "summary_raw": summary_raw, "totals_raw": totals_raw,
                "summary_ir": summary_fields[index], "totals_ir": total,
                "delta_ir": total - summary_fields[index]}
    return total, dict(costs), counters


def parse_callgrind(text):
    """Validate an explicit dump against its summary, event by event."""
    total, costs, counters = _parse_callgrind(text)
    count = len(counters["events"])
    summary = counters["summary"] + [0] * (count - len(counters["summary"]))
    totals = counters["totals"] + [0] * (count - len(counters["totals"]))
    if any(abs(left - right) > 64 for left, right in zip(summary, totals)):
        raise Invalid("Callgrind summary and totals differ by more than 64")
    return total, costs, counters


def parse_client_callgrind(text, *, pid, command, ready, control, valgrind):
    """Validate a client's termination dump using its process and final log."""
    if not _uint(pid) or pid == 0 or not isinstance(command, list) or not command or any(
        not isinstance(part, str) or not part for part in command
    ) or not Path(command[0]).name.startswith("client-"):
        raise Invalid("invalid Callgrind client identity")
    joined = " ".join(command)
    for key, expected in (("pid", str(pid)), ("cmd", joined), ("part", "1")):
        if re.findall(rf"^{key}:\s*(.*?)\s*$", text, re.MULTILINE) != [expected]:
            raise Invalid(f"Callgrind client {key} differs")
    if re.findall(r"^desc: Trigger:\s*(.*?)\s*$", text, re.MULTILINE) != ["Program termination"]:
        raise Invalid("Callgrind client dump phase differs")
    if READY.findall(ready) != [str(pid)]:
        raise Invalid("Callgrind client readiness PID differs")
    headers = re.findall(r"^PID (\d+): (.*)$", control, re.MULTILINE)
    if headers != [(str(pid), joined)] * 2:
        raise Invalid("Callgrind client control identity differs")
    lines = control.splitlines()
    header_lines = [index for index, line in enumerate(lines) if line == f"PID {pid}: {joined}"]
    ok_lines = [index for index, line in enumerate(lines) if line.strip() == "OK."]
    positions = []
    for action in ("instrumentation on", "zero"):
        line = f"sending command {action} to pid {pid}"
        found = [index for index, item in enumerate(lines) if item == line]
        if len(found) != 1:
            raise Invalid("Callgrind client control evidence differs")
        positions.append(found[0])
    if (len(header_lines) != 2 or len(ok_lines) != 2 or not
            (header_lines[0] < ok_lines[0] < positions[0] < header_lines[1] < ok_lines[1] < positions[1])):
        raise Invalid("Callgrind client control events are out of order")
    if re.findall(r"^==(\d+)== Command: (.*)$", valgrind, re.MULTILINE) != [(str(pid), joined)]:
        raise Invalid("Callgrind client log identity differs")
    events = re.findall(r"^==(\d+)==\s+Events\s*:\s*(\S.*?)\s*$", valgrind, re.MULTILINE)
    if events != [(str(pid), "Ir")]:
        raise Invalid("Callgrind client log events differ")

    def log_counter(label):
        values = re.findall(rf"^==(\d+)==\s+{label}\s*:\s*([\d,]+)\s*$", valgrind, re.MULTILINE)
        if len(values) != 1 or values[0][0] != str(pid):
            raise Invalid("Callgrind client log counters are missing or ambiguous")
        number = values[0][1]
        if not re.fullmatch(r"(?:\d+|\d{1,3}(?:,\d{3})+)", number):
            raise Invalid("invalid Callgrind client log counter")
        return int(number.replace(",", ""))

    collected = log_counter("Collected")
    refs = log_counter(r"I\s+refs")
    total, costs, counters = _parse_callgrind(text)
    if counters["events"] != ["Ir"] or total != collected or total != refs:
        raise Invalid("Callgrind client final counters differ")
    counters.update(collected_ir=collected, i_refs=refs, validation="client termination log")
    return total, costs, counters


def parse_h2load(text, expected=None, protocol=None):
    if protocol is not None:
        reported = PROTOCOL.findall(text)
        if len(reported) != 1 or reported[0] != protocol:
            raise Invalid(f"h2load application protocol differs from expected {protocol}")
    counts = REQUESTS.search(text)
    statuses = STATUSES.search(text)
    if not counts or not statuses:
        raise Invalid("h2load request or status summary is missing")
    total, started, done, succeeded, failed = map(int, counts.groups())
    codes = tuple(map(int, statuses.groups()))
    if expected is not None:
        if (total, started, done, succeeded, failed) != (expected, expected, expected, expected, 0):
            raise Invalid("h2load completed count differs from expected_completed")
        if codes != (expected, 0, 0, 0):
            raise Invalid("h2load reported an unexpected response status")
    elif not (0 <= succeeded <= done <= started and sum(codes) <= started):
        raise Invalid("inconsistent h2load request counts")
    return {"total": total, "started": started, "done": done, "succeeded": succeeded,
            "failed": failed, "statuses": codes}


def parse_request_log(text):
    counts = defaultdict(int)
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if (len(parts) < 3 or not parts[0].isdigit()
                or not re.fullmatch(r"-?\d+", parts[1]) or not parts[2].isdigit()):
            raise Invalid("invalid h2load request log")
        counts[int(parts[1])] += 1
    if not counts or any(status != 200 for status in counts):
        raise Invalid("h2load request log has an unexpected status")
    if counts.get(200, 0) == 0:
        raise Invalid("mixed request log has no small successes")
    return dict(counts)


def duration_from_command(command):
    for i, arg in enumerate(command):
        value = None
        if arg.startswith("--duration="):
            value = arg.split("=", 1)[1]
        elif arg in ("--duration", "-D"):
            value = command[i + 1] if i + 1 < len(command) else ""
        elif arg.startswith("-D") and len(arg) > 2:
            value = arg[2:]
        if value is not None:
            match = re.fullmatch(r"(\d+(?:\.\d+)?)(ms|s|m|h)?", value)
            if not match:
                raise Invalid("invalid h2load duration")
            scale = {None: 1, "ms": .001, "s": 1, "m": 60, "h": 3600}[match.group(2)]
            return float(match.group(1)) * scale
    raise Invalid("mixed h2load command has no duration")


def request_log_path(command):
    paths = []
    for i, arg in enumerate(command):
        if arg.startswith("--log-file="):
            paths.append(arg.split("=", 1)[1])
        elif arg == "--log-file" and i + 1 < len(command):
            paths.append(command[i + 1])
    if len(paths) != 1 or not Path(paths[0]).is_absolute():
        raise Invalid("mixed run needs one absolute h2load request log")
    return Path(paths[0])


def validate_mixed(mixed, command):
    link = mixed.get("link_mbit")
    duration = mixed.get("duration_seconds")
    if (not isinstance(link, (int, float)) or isinstance(link, bool)
            or not math.isfinite(link) or link <= 0):
        raise Invalid("mixed link_mbit must be positive")
    if (not isinstance(duration, (int, float)) or isinstance(duration, bool)
            or not math.isfinite(duration) or duration <= 0):
        raise Invalid("mixed duration_seconds must be positive")
    if (duration_from_command(command) != duration
            or duration * link * 1_000_000 + cases.MIXED_BURST_BYTES * 8 >= LONG_BYTES * 8):
        raise Invalid("mixed duration cannot establish that long transfers remain unfinished")
    path = mixed.get("preflight_path")
    if not isinstance(path, str) or not Path(path).is_absolute():
        raise Invalid("mixed preflight_path must be absolute")
    try:
        evidence = json.loads(Path(path).read_text())
    except (OSError, ValueError) as error:
        raise Invalid("cannot read mixed preflight evidence") from error
    long_bytes = evidence.get("long_stream_bytes") if isinstance(evidence, dict) else None
    if (not isinstance(long_bytes, dict) or len(long_bytes) != 4
            or any(not _uint(value) or value == 0 for value in long_bytes.values())
            or evidence.get("long_ended") is not False
            or evidence.get("small_status") != 200 or evidence.get("small_body_bytes") != 400):
        raise Invalid("mixed preflight did not establish four active long streams")
    return evidence


def legacy_rust_name(symbol):
    """Decode a legacy Rust symbol only when its Rust hash suffix is present."""
    if not symbol.startswith("_ZN") or not symbol.endswith("E"):
        return None
    body = symbol[3:-1]
    parts = []
    offset = 0
    while offset < len(body):
        match = re.match(r"\d+", body[offset:])
        if match is None:
            return None
        size = int(match.group())
        offset += len(match.group())
        if size == 0 or offset + size > len(body):
            return None
        parts.append(body[offset:offset + size])
        offset += size
    if not parts or not re.fullmatch(r"h[0-9a-f]{16}", parts[-1]):
        return None
    replacements = {"LT": "<", "GT": ">", "LP": "(", "RP": ")", "C": ",",
                    "SP": "@", "BP": "*", "RF": "&"}

    def unescape(part):
        if part.startswith("_$"):
            part = part[1:]

        def replace(match):
            escape = match.group(1)
            if escape in replacements:
                return replacements[escape]
            if re.fullmatch(r"u[0-9a-fA-F]+", escape):
                try:
                    return chr(int(escape[1:], 16))
                except ValueError:
                    pass
            return match.group(0)

        return re.sub(r"\$([^$]+)\$", replace, part.replace("..", "::"))

    return "::".join(unescape(part) for part in parts[:-1])


def demangle(names):
    """Use binutils for v0 symbols and retain an exact legacy-name fallback."""
    names = list(names)
    output = dict(zip(names, names))
    candidates = [name for name in names if name.startswith(("_R", "_ZN"))]
    if not candidates:
        return output
    pieces = {}
    for name in candidates:
        base, sep, suffix = name.partition(".llvm.")
        pieces[name] = (base, f"{sep}{suffix}" if sep else "")
    bases = list(dict.fromkeys(base for base, _ in pieces.values()))
    decoded = dict(zip(bases, bases))
    tool = shutil.which("c++filt")
    if tool:
        try:
            result = subprocess.run([tool, "--format=rust", *bases], capture_output=True,
                                    text=True, timeout=15, check=False)
        except (OSError, subprocess.TimeoutExpired):
            result = None
        if result is not None and result.returncode == 0:
            lines = result.stdout.splitlines()
            if len(lines) == len(bases):
                decoded.update(zip(bases, lines))
    for base in bases:
        if decoded[base] == base:
            legacy = legacy_rust_name(base)
            if legacy is not None:
                decoded[base] = legacy
    unresolved_v0 = [base for base in bases if base.startswith("_R") and decoded[base] == base]
    if unresolved_v0:
        fallback = shutil.which("rustfilt")
        if fallback:
            try:
                result = subprocess.run([fallback], input="\n".join(unresolved_v0) + "\n",
                                        capture_output=True, text=True, timeout=15, check=False)
            except (OSError, subprocess.TimeoutExpired):
                result = None
            if result is not None and result.returncode == 0:
                lines = result.stdout.splitlines()
                if len(lines) == len(unresolved_v0):
                    decoded.update(zip(unresolved_v0, lines))
        if any(decoded[base] == base for base in unresolved_v0):
            raise Unavailable("Rust v0 symbol demangling is unavailable")
    for name, (base, suffix) in pieces.items():
        output[name] = decoded[base] + suffix
    return output


def environment(extra):
    env = {"PATH": os.environ.get("PATH", os.defpath), "LANG": "C", "LC_ALL": "C"}
    env.update(extra)
    return env


def affinity(cpus):
    def apply():
        os.sched_setaffinity(0, set(cpus))
    return apply


def artifact(out, raw, name):
    path = out / name
    if name not in raw:
        raw.append(name)
    return path


def launch(command, cpus, env, stdout, stderr, *, stdin=False):
    try:
        with stdout.open("wb") as output, stderr.open("wb") as errors:
            return subprocess.Popen(command, stdin=subprocess.PIPE if stdin else subprocess.DEVNULL,
                                    stdout=output, stderr=errors, env=env,
                                    preexec_fn=affinity(cpus), start_new_session=True)
    except (OSError, subprocess.SubprocessError) as error:
        raise Invalid(f"could not start {Path(command[0]).name}: {type(error).__name__}") from error


def signal_process_group(proc, signum):
    if getattr(proc, "privileged_tracer", False):
        sudo = shutil.which("sudo")
        kill = shutil.which("kill")
        if not sudo or not kill:
            raise Unavailable("cannot stop elevated tracer")
        try:
            if os.getsid(proc.pid) != proc.pid:
                raise Unavailable("tracer process no longer owns its session")
            result = subprocess.run([sudo, "-n", kill, f"-{int(signum)}", "--", f"-{proc.pid}"],
                                    capture_output=True, timeout=10, check=False)
        except ProcessLookupError:
            return
        except (OSError, subprocess.TimeoutExpired) as failure:
            raise Unavailable("cannot stop elevated tracer") from failure
        if result.returncode != 0 and proc.poll() is None:
            raise Unavailable("cannot stop elevated tracer")
        return
    try:
        os.killpg(proc.pid, signum)
    except ProcessLookupError:
        pass
    except PermissionError as error:
        raise Unavailable("cannot stop owned process group") from error


def stop_process(proc, signum=signal.SIGTERM, members=()):
    if proc is None:
        return
    running = proc.poll() is None
    owned_member = False
    if not running:
        for pid in members:
            try:
                owned_member |= os.getsid(pid) == proc.pid
            except ProcessLookupError:
                continue
    if running or owned_member:
        signal_process_group(proc, signum)
    if running:
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            signal_process_group(proc, signal.SIGKILL)
            proc.wait(timeout=8)


def run_command(command, cpus, env, out, raw, stem, timeout):
    stdout = artifact(out, raw, f"{stem}.stdout")
    stderr = artifact(out, raw, f"{stem}.stderr")
    proc = launch(command, cpus, env, stdout, stderr)
    try:
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired as error:
            raise Invalid(f"{stem} timed out") from error
    finally:
        stop_process(proc)
    if proc.returncode != 0:
        raise Invalid(f"{stem} exited with status {proc.returncode}; see {stem}.stderr")
    return stdout.read_text(errors="replace")


def await_port(proc, port, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise Invalid(f"server exited before readiness ({proc.returncode})")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=.2):
                return
        except OSError:
            time.sleep(.02)
    raise Invalid("server readiness timed out")


def await_line(proc, path, prefix, timeout, start=0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        text = path.read_text(errors="replace")
        complete = text[start:text.rfind("\n") + 1]
        for line in complete.splitlines():
            if line.startswith(prefix):
                return line, len(text)
        if proc.poll() is not None:
            raise Invalid(f"process exited before {prefix.strip()} ({proc.returncode})")
        time.sleep(.02)
    raise Invalid(f"waiting for {prefix.strip()} timed out")


def child_pids(proc):
    """Find processes in the spawned process's own session, including existing workers."""
    if proc.poll() is not None or os.getsid(proc.pid) != proc.pid:
        raise Invalid("benchmark process exited before profiling")
    found = {proc.pid}
    todo = [proc.pid]
    while todo:
        parent = todo.pop()
        try:
            tasks = list(Path(f"/proc/{parent}/task").iterdir())
        except OSError as error:
            raise Invalid("cannot inspect benchmark process tree") from error
        for task in tasks:
            try:
                children = (task / "children").read_text().split()
            except FileNotFoundError:
                continue
            for value in children:
                if not value.isdigit():
                    raise Invalid("invalid process tree entry")
                child = int(value)
                try:
                    owned = os.getsid(child) == proc.pid
                except ProcessLookupError:
                    continue
                if owned and child not in found:
                    found.add(child)
                    todo.append(child)
    return sorted(found)


def benchmark_pids(proc, contender):
    if contender.removeprefix("server-") != "nginx":
        if proc.poll() is not None or os.getsid(proc.pid) != proc.pid:
            raise Invalid("benchmark process exited before profiling")
        return [proc.pid]
    pids = child_pids(proc)
    if len(pids) < 2:
        raise Invalid("nginx has no discoverable worker process")
    return pids


def require_tool(name):
    path = shutil.which(name)
    if not path:
        raise Unavailable(f"{name} is not installed")
    return path


def start_strace(target, pids, cpus, env, out, raw):
    tool = require_tool("strace")
    summary = artifact(out, raw, "strace.txt")
    sudo = shutil.which("sudo")
    for elevated in (False, True):
        if elevated and not sudo:
            break
        if target.poll() is not None or benchmark_pids(target, "nginx" if len(pids) > 1 else "") != pids:
            raise Invalid("benchmark process tree changed before strace attached")
        diag = artifact(out, raw, "strace-sudo.log" if elevated else "strace-attach.log")
        argv = ([sudo, "-n"] if elevated else []) + [tool, "-c", "-f", "-o", str(summary)]
        for pid in pids:
            argv.extend(["-p", str(pid)])
        tracer = launch(argv, cpus, env, out / "strace.stdout", diag)
        tracer.privileged_tracer = elevated
        deadline = time.monotonic() + 15
        permission = False
        attached = set()
        ready = False
        try:
            while time.monotonic() < deadline:
                text = diag.read_text(errors="replace")
                attached = {int(value) for value in re.findall(r"Process\s+(\d+)\s+attached", text)}
                permission = "operation not permitted" in text.lower() or "permission denied" in text.lower()
                if permission or tracer.poll() is not None:
                    break
                if set(pids) <= attached:
                    ready = True
                    return tracer, summary
                time.sleep(.02)
        finally:
            if not ready:
                stop_process(tracer, signal.SIGINT)
        if not permission:
            raise Unavailable("strace did not attach to every benchmark process; see its log")
        if elevated:
            raise Unavailable("strace attach was denied even with sudo -n; see its log")
    raise Unavailable("strace attach was denied and sudo -n is unavailable")


def stop_strace(tracer):
    if tracer.poll() is None:
        stop_process(tracer, signal.SIGINT)
    if tracer.returncode not in (0, 130, -signal.SIGINT):
        raise Unavailable(f"strace exited with status {tracer.returncode}")


def callgrind_control(control, prefix, pids, option, env, out, raw):
    log = artifact(out, raw, "callgrind-control.log")
    sudo = shutil.which("sudo")
    for pid in pids:
        command = [control, f"--vgdb-prefix={prefix}", option, str(pid)]
        try:
            result = subprocess.run(command, capture_output=True, text=True, env=env,
                                    timeout=20, check=False)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise Unavailable("Callgrind control could not reach the benchmark") from error
        output = result.stdout + result.stderr
        with log.open("a") as stream:
            stream.write(output)
        denied = "operation not permitted" in output.lower() or "permission denied" in output.lower()
        if denied and sudo:
            try:
                result = subprocess.run([sudo, "-n", *command], capture_output=True, text=True,
                                        env=env, timeout=20, check=False)
            except (OSError, subprocess.TimeoutExpired) as error:
                raise Unavailable("sudo -n could not control Callgrind") from error
            output = result.stdout + result.stderr
            with log.open("a") as stream:
                stream.write(output)
        text = output.lower()
        if (result.returncode != 0 or "permission denied" in text or "operation not permitted" in text
                or "no matching" in text or "no pid" in text or "no process" in text):
            raise Unavailable("Callgrind control failed for the benchmark; see callgrind-control.log")


def start_callgrind(control, prefix, pids, env, out, raw):
    callgrind_control(control, prefix, pids, "--instr=on", env, out, raw)
    callgrind_control(control, prefix, pids, "--zero", env, out, raw)


def callgrind_outputs(out, raw, pids, *, dumped):
    paths = []
    for pid in pids:
        name = f"callgrind.{pid}.1" if dumped else f"callgrind.{pid}"
        path = out / name
        deadline = time.monotonic() + 15
        while not path.is_file() and time.monotonic() < deadline:
            time.sleep(.02)
        if not path.is_file() or path.stat().st_size == 0:
            raise Unavailable(f"Callgrind output missing for benchmark PID {pid}")
        artifact(out, raw, name)
        paths.append(path)
    return paths


def top_callgrind_functions(total, merged):
    selected = sorted(merged.items(), key=lambda item: (-item[1], item[0]))[:10]
    if not selected or total <= 0:
        raise Invalid("Callgrind has no instruction counts")
    names = demangle(name for name, _ in selected)
    return [{"name": names[name], "raw_name": name, "self_ir": count,
             "fraction": count / total} for name, count in selected]


def collect_callgrind(paths, out, raw, env, *, client=None):
    annotate = require_tool("callgrind_annotate")
    totals = 0
    merged = defaultdict(int)
    sources = []
    if client is not None and (len(paths) != 1 or paths[0].name != f"callgrind.{client[0]}"):
        raise Invalid("Callgrind client termination dump is missing or ambiguous")
    for index, path in enumerate(paths):
        content = path.read_bytes()
        text = content.decode("utf-8", errors="replace")
        source = {"path": path.name, "sha256": hashlib.sha256(content).hexdigest()}
        if client is None:
            total, functions, counters = parse_callgrind(text)
        else:
            pid, command = client
            ready = (out / "benchmark.stderr").read_bytes()
            control = (out / "callgrind-control.log").read_bytes()
            valgrind = (out / f"valgrind.{pid}.log").read_bytes()
            total, functions, counters = parse_client_callgrind(
                text, pid=pid, command=command, ready=ready.decode("utf-8", errors="replace"),
                control=control.decode("utf-8", errors="replace"), valgrind=valgrind.decode("utf-8", errors="replace"))
            source.update(ready_sha256=hashlib.sha256(ready).hexdigest(),
                          control_sha256=hashlib.sha256(control).hexdigest(),
                          valgrind_log_sha256=hashlib.sha256(valgrind).hexdigest())
        sources.append({**source, **counters})
        totals += total
        for name, count in functions.items():
            merged[name] += count
        annotation = artifact(out, raw, f"callgrind-annotated-{index}.txt")
        try:
            with annotation.open("wb") as stream:
                result = subprocess.run([annotate, "--inclusive=no", "--auto=no", "--threshold=100", str(path)],
                                        stdout=stream, stderr=subprocess.STDOUT, env=env,
                                        timeout=60, check=False)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise Unavailable("Callgrind annotation failed") from error
        if result.returncode != 0:
            raise Unavailable("Callgrind annotation failed; see its output")
    return totals, top_callgrind_functions(totals, merged), sources


def setup_count(command):
    for i, arg in enumerate(command):
        if arg.startswith("--count="):
            value = arg.split("=", 1)[1]
        elif arg == "--count":
            value = command[i + 1] if i + 1 < len(command) else ""
        else:
            continue
        if not value.isdigit() or int(value) == 0:
            raise Invalid("invalid idle connection count")
        return int(value)
    return 1000


def setup_state(line, prefix, expected):
    try:
        data = json.loads(line[len(prefix):])
    except ValueError as error:
        raise Invalid("invalid idle setup status") from error
    if (not isinstance(data, dict) or not _uint(data.get("opened")) or not _uint(data.get("closed"))
            or data.get("opened") != expected or data.get("closed") != 0
            or data.get("errors", []) != []):
        raise Invalid("idle setup lost or failed to open connections")
    return data


def setup_write(proc, command):
    try:
        proc.stdin.write((command + "\n").encode())
        proc.stdin.flush()
    except (BrokenPipeError, OSError, ValueError) as error:
        raise Invalid("idle setup closed its control channel") from error


def start_setup(config, env, out, raw, timeout):
    command = config.get("setup_command", [])
    if not command:
        return None, None, None
    stdout = artifact(out, raw, "setup.stdout")
    stderr = artifact(out, raw, "setup.stderr")
    proc = launch(command, config["load_cpus"], env, stdout, stderr, stdin=True)
    try:
        prefix = config["setup_ready_prefix"]
        line, offset = await_line(proc, stdout, prefix, timeout)
        expected = setup_count(command)
        setup_state(line, prefix, expected)
        return proc, stdout, (offset, expected)
    except Exception:
        stop_process(proc)
        raise


def client_result(path, expected):
    lines = [line for line in path.read_text(errors="replace").splitlines() if line.strip()]
    if len(lines) != 1:
        raise Invalid("client did not emit exactly one JSON result")
    try:
        data = json.loads(lines[0])
    except ValueError as error:
        raise Invalid("invalid client JSON result") from error
    if (not isinstance(data, dict) or not _uint(data.get("completed"))
            or not _uint(data.get("errors")) or data.get("completed") != expected
            or data.get("errors") != 0 or not _uint(data.get("elapsed_ns"))
            or data["elapsed_ns"] == 0):
        raise Invalid("client result does not match the requested workload")
    return data["completed"]


def run_server_load(config, env, out, raw, timeout):
    command = config["load_command"]
    mixed = config.get("mixed") if config.get("expected_completed") is None else None
    if mixed is not None:
        evidence = validate_mixed(mixed, command)
        preflight = artifact(out, raw, "mixed-preflight.json")
        preflight.write_text(json.dumps(evidence, indent=2) + "\n")
    output = run_command(command, config["load_cpus"], env, out, raw, "load", timeout)
    counts = parse_h2load(output, config.get("expected_completed"), config["expected_protocol"])
    if mixed is None:
        return counts["done"], None
    if counts["started"] > cases.MIXED_MAX_STARTED:
        raise Invalid("mixed run exceeded its URI list")
    outstanding = counts["started"] - counts["done"]
    if outstanding not in (4, 5):
        raise Invalid("mixed run did not leave four long streams and at most one small stream")
    log = request_log_path(command)
    try:
        text = log.read_text()
    except OSError as error:
        raise Invalid("mixed request log is missing") from error
    retained = artifact(out, raw, "mixed-requests.tsv")
    retained.write_text(text)
    statuses = parse_request_log(text)
    completed = statuses.get(200, 0)
    codes = counts["statuses"]
    if (counts["done"] != completed or counts["succeeded"] != completed or counts["failed"] != 0
            or not completed <= codes[0] <= completed + outstanding or codes[1:] != (0, 0, 0)):
        raise Invalid("mixed success count differs from the request log")
    info = {"link_mbit": mixed["link_mbit"], "duration_seconds": mixed["duration_seconds"],
            "long_streams_expected_unfinished": 4, "cutoff_small_streams": outstanding - 4,
            "h2load_counts": counts, "link_cap_evidence": "provided by the runner"}
    return completed, info


def run_preflight(config, env, out, raw, timeout):
    command = config.get("preflight_command", [])
    if not command:
        return
    output = run_command(command, config["load_cpus"], env, out, raw, "preflight", timeout)
    mixed = config.get("mixed")
    if mixed is not None:
        path = mixed.get("preflight_path")
        if not isinstance(path, str) or not Path(path).is_absolute():
            raise Invalid("mixed preflight_path must be absolute")
        try:
            with Path(path).open("x") as stream:
                stream.write(output)
        except OSError as error:
            raise Invalid("cannot write fresh mixed preflight evidence") from error
        validate_mixed(mixed, config["load_command"])


def check_setup(proc, stdout, state, timeout):
    if proc is None:
        return None
    offset, expected = state
    setup_write(proc, "status")
    line, offset = await_line(proc, stdout, "STATUS ", timeout, offset)
    setup_state(line, "STATUS ", expected)
    return offset, expected


def finish_setup(proc, stdout, state, timeout):
    if proc is None:
        return
    offset, expected = state
    setup_write(proc, "stop")
    try:
        proc.wait(timeout=min(timeout, 20))
    except subprocess.TimeoutExpired as error:
        raise Invalid("idle setup did not stop") from error
    text = stdout.read_text(errors="replace")
    lines = [line for line in text[offset:].splitlines() if line.startswith("FINAL ")]
    if proc.returncode != 0 or len(lines) != 1:
        raise Invalid("idle setup did not finish cleanly")
    setup_state(lines[0], "FINAL ", expected)


def profile(config, out, result, raw, scratch):
    timeout = config.get("timeout_seconds", 300)
    startup = min(timeout, 120)
    env = environment(config["env"])
    command = config["command"]
    metric = config["metric"]
    control = None
    prefix = None
    target = None
    setup = None
    tracer = None
    pids = []
    if metric == "strace":
        require_tool("strace")
    else:
        valgrind = require_tool("valgrind")
        control = require_tool("callgrind_control")
        require_tool("callgrind_annotate")
        require_tool("vgdb")
        prefix = scratch / "vgdb"
        command = [valgrind, "--tool=callgrind", "--instr-atstart=no", "--collect-atstart=yes",
                   "--demangle=no", f"--vgdb-prefix={prefix}",
                   f"--callgrind-out-file={out / 'callgrind.%p'}",
                   f"--log-file={out / 'valgrind.%p.log'}", *command]
    if not hasattr(os, "sched_setaffinity"):
        raise Unavailable("CPU affinity is unavailable on this platform")
    allowed = os.sched_getaffinity(0)
    if not (set(config["target_cpus"]) | set(config["load_cpus"])) <= allowed:
        raise Invalid("configured CPUs are outside the allowed affinity set")
    stdout = artifact(out, raw, "benchmark.stdout")
    stderr = artifact(out, raw, "benchmark.stderr")
    if config["role"] == "client":
        env["BENCH_WAIT_FOR_START"] = "1"
    try:
        target = launch(command, config["target_cpus"], env, stdout, stderr,
                        stdin=config["role"] == "client")
        setup_stdout = None
        setup_status = None
        if config["role"] == "server":
            await_port(target, config["port"], startup)
            run_preflight(config, env, out, raw, startup)
            setup, setup_stdout, setup_status = start_setup(config, env, out, raw, startup)
            warmup = run_command(config["warmup_command"], config["load_cpus"], env,
                                 out, raw, "warmup", timeout)
            warm = parse_h2load(warmup, protocol=config["expected_protocol"])
            if (warm["done"] == 0 or warm["failed"] != 0 or warm["done"] != warm["succeeded"]
                    or warm["statuses"] != (warm["done"], 0, 0, 0)):
                raise Invalid("warmup did not complete successfully")
            pids = benchmark_pids(target, config["contender"])
        else:
            line, _ = await_line(target, stderr, "READY ", startup)
            match = READY.fullmatch(line)
            if not match or int(match.group(1)) != target.pid:
                raise Invalid("client readiness did not identify its own process")
            pids = benchmark_pids(target, config["contender"])

        if metric == "strace":
            tracer, trace_path = start_strace(target, pids, config["load_cpus"], env, out, raw)
        else:
            start_callgrind(control, prefix, pids, env, out, raw)

        mixed = None
        if config["role"] == "server":
            completed, mixed = run_server_load(config, env, out, raw, timeout)
            if target.poll() is not None or benchmark_pids(target, config["contender"]) != pids:
                raise Invalid("benchmark process tree changed during the workload")
            setup_status = check_setup(setup, setup_stdout, setup_status, min(timeout, 20))
        else:
            try:
                target.stdin.write(b"\n")
                target.stdin.flush()
                target.stdin.close()
                target.wait(timeout=timeout)
            except (BrokenPipeError, OSError, ValueError) as error:
                raise Invalid("client start gate failed") from error
            except subprocess.TimeoutExpired as error:
                raise Invalid("client workload timed out") from error
            if target.returncode != 0:
                raise Invalid(f"client exited with status {target.returncode}; see benchmark.stderr")
            completed = client_result(stdout, config["expected_completed"])

        result["completed"] = completed
        if mixed is not None:
            result["mixed"] = mixed
        if metric == "strace":
            if config["role"] == "client" and tracer.poll() is None:
                try:
                    tracer.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
            stop_strace(tracer)
            tracer = None
            try:
                syscalls = parse_strace(trace_path.read_text(errors="replace"))
            except OSError as error:
                raise Unavailable("strace summary was not written") from error
            result["syscalls"] = syscalls
            result["calls_per_exchange"] = {name: item["calls"] / completed
                                            for name, item in syscalls.items()}
        else:
            if config["role"] == "server":
                callgrind_control(control, prefix, pids, "--dump=workload", env, out, raw)
                callgrind_control(control, prefix, pids, "--instr=off", env, out, raw)
            paths = callgrind_outputs(out, raw, pids, dumped=config["role"] == "server")
            client = (pids[0], config["command"]) if config["role"] == "client" else None
            result["total_ir"], result["functions"], result["callgrind_sources"] = collect_callgrind(
                paths, out, raw, env, client=client)

        if setup is not None:
            finish_setup(setup, setup_stdout, setup_status, timeout)
            setup = None
        result["status"] = "ok"
    finally:
        try:
            stop_process(tracer, signal.SIGINT)
        finally:
            try:
                stop_process(setup)
            finally:
                try:
                    stop_process(target, members=pids)
                finally:
                    if metric == "callgrind":
                        for pid in pids or ([target.pid] if target is not None else []):
                            name = f"valgrind.{pid}.log"
                            if (out / name).is_file():
                                artifact(out, raw, name)
                            for path in out.glob(f"callgrind.{pid}*"):
                                if path.is_file() and re.fullmatch(rf"callgrind\.{pid}(?:\.\d+)?", path.name):
                                    artifact(out, raw, path.name)


def interrupted(signum, _frame):
    if signum == signal.SIGALRM:
        raise Invalid("profiling exceeded its aggregate timeout")
    raise Invalid(f"profiling interrupted by signal {signum}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    if (out / "result.json").exists():
        print("output directory already contains result.json", file=sys.stderr)
        return 1
    result = {"metric": None, "contender": None, "family": None, "status": "failed"}
    raw = []
    code = 1
    try:
        data = json.loads(args.config.read_text())
        if isinstance(data, dict):
            for key in ("metric", "contender", "family"):
                if isinstance(data.get(key), str):
                    result[key] = data[key]
        config = validate_config(data)
        if any(out.glob("callgrind.*")) or any(
            (out / name).exists() for name in ("benchmark.stdout", "benchmark.stderr", "strace.txt")
        ):
            raise Invalid("output directory contains previous profiler artifacts")
        previous_term = signal.signal(signal.SIGTERM, interrupted)
        previous_alarm = signal.signal(signal.SIGALRM, interrupted)
        signal.setitimer(signal.ITIMER_REAL, config.get("timeout_seconds", 240))
        try:
            with tempfile.TemporaryDirectory(prefix="socket-profile-", dir="/tmp") as scratch:
                profile(config, out, result, raw, Path(scratch))
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous_alarm)
            signal.signal(signal.SIGTERM, previous_term)
        code = 0
    except Unavailable as error:
        result.update(status="unavailable", reason=str(error))
        code = 2
    except (Invalid, OSError, ValueError) as error:
        result.update(status="failed", reason=str(error))
    finally:
        result["raw"] = [name for name in raw if (out / name).is_file()]
        (out / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
