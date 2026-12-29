"""Synthetic checks for profiler data parsing and validation."""

import importlib.util
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("socket_profile", Path(__file__).with_name("profile.py"))
profile = importlib.util.module_from_spec(spec)
spec.loader.exec_module(profile)


def client_evidence(summary=923):
    command = ["/fixtures/client-fulmar", "h1", "GET"]
    joined = " ".join(command)
    text = (f"pid: 42\ncmd: {joined}\npart: 1\ndesc: Trigger: Program termination\n"
            f"events: Ir\nsummary: {summary}\nfn=alpha\n1 1000\ntotals: 1000\n")
    control = "".join(f"PID 42: {joined}\n  OK.\nsending command {action} to pid 42\n"
                      for action in ("instrumentation on", "zero"))
    valgrind = (f"==42== Command: {joined}\n==42== Events    : Ir\n==42== Collected : 1000\n"
                "==42== I   refs:      1,000\n")
    return {"text": text, "pid": 42, "command": command, "ready": "READY 42\n",
            "control": control, "valgrind": valgrind}


class Parsers(unittest.TestCase):
    def test_strace_exact_counts_and_errors(self):
        text = """% time seconds usecs/call calls errors syscall
  70.00 0.000070 7 10 2 read
  30.00 0.000030 6 5 write
 ------ ----------- ----------- --------- --------- ----------------
 100.00 0.000100 6 15 2 total
"""
        self.assertEqual(profile.parse_strace(text), {
            "read": {"calls": 10, "errors": 2}, "write": {"calls": 5, "errors": 0},
        })
        with self.assertRaises(profile.Invalid):
            profile.parse_strace(text.replace("15 2 total", "16 2 total"))

    def test_callgrind_compressed_names_and_exclusive_ir(self):
        text = """# callgrind format
positions: instr line
events: Dr Ir Dw
summary: 10 275 20
ob=(1) ./server
fn=(1) alpha
0x10 1 0 20 0
cfn=(2) beta
calls=3 0x20 2
* * 0 700 0
+1 +1 0 30 0
fn=(2)
0x20 2 0 150 0
cfn=(1)
calls=1 0x10 1
* * 0 50 0
fn=(1)
0x11 2 0 75 0
totals: 10 275 20
"""
        total, costs, counters = profile.parse_callgrind(text)
        self.assertEqual(total, 275)
        self.assertEqual(costs, {"alpha": 125, "beta": 150})
        self.assertEqual(counters["summary_ir"], 275)
        self.assertEqual(counters["totals_ir"], 275)
        with self.assertRaises(profile.Invalid):
            profile.parse_callgrind(text.replace("fn=(2)\n", "fn=(3)\n"))
        with self.assertRaises(profile.Invalid):
            profile.parse_callgrind(text.replace("summary: 10 275 20", "summary: 10 100 20"))

    def test_callgrind_summary_and_final_total(self):
        text = "events: Ir Dr\nsummary: 96 2\nfn=alpha\n1 100 2\ntotals: 100 2\n"
        total, costs, counters = profile.parse_callgrind(text)
        self.assertEqual((total, costs), (100, {"alpha": 100}))
        self.assertEqual((counters["summary"], counters["totals"]), ([96, 2], [100, 2]))
        negative = text.replace("summary: 96 2", "summary: 104 2")
        self.assertEqual(profile.parse_callgrind(negative)[0], 100)
        for invalid in (
            text.replace("totals: 100 2\n", ""),
            text.replace("totals: 100 2", "totals: 99 2"),
            text.replace("summary: 96 2", "summary: 35 2"),
            text.replace("summary: 96 2", "summary: 96 67"),
            text + "totals: 100 2\n",
            text + "fn=after-total\n",
            text.replace("events: Ir Dr", "events: Ir Dr\nevents: Ir Dr"),
            text.replace("summary: 96 2", "summary: 96 2\nsummary: 96 2"),
            text.replace("summary: 96 2", "summary: 0 2"),
        ):
            with self.subTest(invalid=invalid), self.assertRaises(profile.Invalid):
                profile.parse_callgrind(invalid)

    def test_callgrind_collection_retains_raw_counter_fields_and_hash(self):
        content = b"events: Ir\nsummary: 96\nfn=alpha\n1 100\ntotals: 100\n"
        with tempfile.TemporaryDirectory(prefix="profile-fixture-") as temp:
            out = Path(temp)
            path = out / "callgrind.42.1"
            path.write_bytes(content)
            with patch.object(profile, "require_tool", return_value="annotate"), patch.object(
                profile.subprocess, "run", return_value=SimpleNamespace(returncode=0)
            ), patch.object(profile, "demangle", side_effect=lambda names: {name: name for name in names}):
                total, functions, sources = profile.collect_callgrind([path], out, [], {})
        self.assertEqual(total, 100)
        self.assertEqual(functions[0]["fraction"], 1)
        self.assertEqual(sources[0]["summary_raw"], "96")
        self.assertEqual(sources[0]["totals_raw"], "100")
        self.assertEqual(sources[0]["sha256"], hashlib.sha256(content).hexdigest())

    def test_client_termination_uses_corroborated_final_counters(self):
        for summary, delta in ((923, 77), (1077, -77), (1, 999)):
            evidence = client_evidence(summary)
            with self.assertRaisesRegex(profile.Invalid, "more than 64"):
                profile.parse_callgrind(evidence["text"])
            total, costs, counters = profile.parse_client_callgrind(**evidence)
            self.assertEqual((total, costs, counters["delta_ir"]), (1000, {"alpha": 1000}, delta))
            self.assertEqual((counters["summary_raw"], counters["totals_raw"]), (str(summary), "1000"))
            self.assertEqual((counters["collected_ir"], counters["i_refs"]), (1000, 1000))

    def test_client_termination_rejects_mismatched_evidence(self):
        valid = client_evidence()
        mutations = [
            ("text", "pid: 42", "pid: 43"),
            ("text", "pid: 42", "pid: 42\npid: 42"),
            ("text", "part: 1", "part: 2"),
            ("text", "part: 1", "part: 1\npart: 1"),
            ("text", "Program termination", "dump workload"),
            ("text", "cmd: /fixtures/client-fulmar", "cmd: /fixtures/client-other"),
            ("text", "events: Ir\n", "events: Ir Dr\n"),
            ("text", "summary: 923", "summary: 0"),
            ("text", "1 1000", "1 999"),
            ("text", "totals: 1000\n", ""),
            ("ready", "READY 42", "READY 43"),
            ("ready", "READY 42", "READY 42\nREADY 42"),
            ("control", "instrumentation on", "instrumentation off"),
            ("control", "PID 42:", "PID 43:"),
            ("control", "  OK.", "  ERROR."),
            ("valgrind", "Collected : 1000", "Collected : 999"),
            ("valgrind", "I   refs:      1,000", "I   refs:      999"),
            ("valgrind", "==42== Collected", "==43== Collected"),
            ("valgrind", "Collected : 1000", "Collected : 1000\n==42== Collected : 1000"),
            ("valgrind", "Events    : Ir", "Events    : Ir Dr"),
            ("valgrind", "==42== Command:", "==43== Command:"),
        ]
        for key, old, new in mutations:
            with self.subTest(key=key, old=old, new=new):
                altered = {**valid, key: valid[key].replace(old, new)}
                with self.assertRaises(profile.Invalid):
                    profile.parse_client_callgrind(**altered)
        with self.assertRaises(profile.Invalid):
            profile.parse_client_callgrind(**{**valid, "command": ["/fixtures/server-fulmar", "h1", "GET"]})

    def test_client_collection_keeps_log_provenance(self):
        evidence = client_evidence()
        with tempfile.TemporaryDirectory(prefix="profile-fixture-") as temp:
            out = Path(temp)
            path = out / "callgrind.42"
            path.write_text(evidence["text"])
            for name, key in (("benchmark.stderr", "ready"), ("callgrind-control.log", "control"),
                              ("valgrind.42.log", "valgrind")):
                (out / name).write_text(evidence[key])
            with patch.object(profile, "require_tool", return_value="annotate"), patch.object(
                profile.subprocess, "run", return_value=SimpleNamespace(returncode=0)
            ), patch.object(profile, "demangle", side_effect=lambda names: {name: name for name in names}):
                total, _, sources = profile.collect_callgrind(
                    [path], out, [], {}, client=(42, evidence["command"]))
                with self.assertRaises(profile.Invalid):
                    profile.collect_callgrind([path], out, [], {}, client=None)
                with self.assertRaises(profile.Invalid):
                    profile.collect_callgrind([out / "callgrind.42.1"], out, [], {}, client=(42, evidence["command"]))
        self.assertEqual((total, sources[0]["delta_ir"]), (1000, 77))
        self.assertEqual(sources[0]["sha256"], hashlib.sha256(evidence["text"].encode()).hexdigest())
        self.assertEqual(sources[0]["valgrind_log_sha256"], hashlib.sha256(evidence["valgrind"].encode()).hexdigest())

    def test_legacy_and_v0_demangling(self):
        legacy = "_ZN3foo3bar17h0123456789abcdefE"
        self.assertEqual(profile.legacy_rust_name(legacy), "foo::bar")
        self.assertIsNone(profile.legacy_rust_name("_ZN3foo3barE"))
        with patch.object(profile.shutil, "which", return_value="c++filt"), patch.object(
            profile.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="test::main\n")
        ) as run:
            self.assertEqual(profile.demangle(["_RNvCs_test4main"]), {"_RNvCs_test4main": "test::main"})
            self.assertEqual(run.call_args.args[0][1], "--format=rust")

    def test_demangling_llvm_suffixes_and_fallback(self):
        legacy = "_ZN3foo3bar17h0123456789abcdefE.llvm.12"
        v0 = "_RNvCs_test4main.llvm.34"
        outputs = [SimpleNamespace(returncode=0, stdout="_RNvCs_test4main\n"),
                   SimpleNamespace(returncode=0, stdout="test::main\n")]
        with patch.object(profile.shutil, "which", side_effect=[None]), patch.object(
            profile.subprocess, "run"
        ) as run:
            self.assertEqual(profile.demangle([legacy]), {legacy: "foo::bar.llvm.12"})
            run.assert_not_called()
        with patch.object(profile.shutil, "which", side_effect=["c++filt", "rustfilt"]), patch.object(
            profile.subprocess, "run", side_effect=outputs
        ) as run:
            self.assertEqual(profile.demangle([v0]), {v0: "test::main.llvm.34"})
            self.assertEqual(run.call_args_list[0].args[0][-1], "_RNvCs_test4main")
            self.assertEqual(run.call_args_list[1].kwargs["input"], "_RNvCs_test4main\n")

    def test_h2load_and_mixed_evidence(self):
        ordinary = "requests: 5 total, 5 started, 5 done, 5 succeeded, 0 failed\nstatus codes: 5 2xx, 0 3xx, 0 4xx, 0 5xx"
        self.assertEqual(profile.parse_h2load(ordinary, 5)["done"], 5)
        mixed = "requests: 5 total, 9 started, 5 done, 5 succeeded, 0 failed\nstatus codes: 9 2xx, 0 3xx, 0 4xx, 0 5xx"
        self.assertEqual(profile.parse_h2load(mixed)["statuses"], (9, 0, 0, 0))
        self.assertEqual(profile.parse_request_log("123 200 20\n124 200 21\n"), {200: 2})
        with tempfile.TemporaryDirectory(prefix="profile-fixture-") as temp:
            path = Path(temp) / "preflight.json"
            evidence = {"long_stream_bytes": {"1": 1, "3": 2, "5": 3, "7": 4},
                        "long_ended": False, "small_status": 200, "small_body_bytes": 400}
            path.write_text(json.dumps(evidence))
            settings = {"link_mbit": 100, "duration_seconds": 5, "preflight_path": str(path)}
            self.assertEqual(profile.validate_mixed(settings, ["h2load", "-D5"]), evidence)
            settings16 = {**settings, "duration_seconds": 16}
            self.assertEqual(profile.validate_mixed(settings16, ["h2load", "-D16s"]), evidence)
            with self.assertRaises(profile.Invalid):
                profile.validate_mixed({**settings, "duration_seconds": 21.46}, ["h2load", "-D21.46s"])
            with self.assertRaises(profile.Invalid):
                profile.validate_mixed(settings, ["h2load", "-D30"])

    def test_h2load_requires_the_expected_protocol(self):
        summary = ("requests: 5 total, 5 started, 5 done, 5 succeeded, 0 failed\n"
                   "status codes: 5 2xx, 0 3xx, 0 4xx, 0 5xx\n")
        for protocol in ("http/1.1", "h2c", "h2"):
            output = f"Application protocol: {protocol}\n" + summary
            self.assertEqual(profile.parse_h2load(output, 5, protocol)["done"], 5)
            with self.assertRaisesRegex(profile.Invalid, "application protocol"):
                profile.parse_h2load(output, 5, "wrong")
        with self.assertRaisesRegex(profile.Invalid, "application protocol"):
            profile.parse_h2load(summary, 5, "h2")
        with self.assertRaisesRegex(profile.Invalid, "application protocol"):
            profile.parse_h2load("Application protocol: h2\nApplication protocol: h2\n" + summary, 5, "h2")

    def test_config_rejects_secrets_and_overlapping_cpus(self):
        config = {"metric": "strace", "role": "server", "contender": "hyper", "family": "8a",
                  "command": ["server"], "warmup_command": ["h2load"], "load_command": ["h2load"],
                  "port": 8000, "target_cpus": [1], "load_cpus": [2], "env": {},
                  "expected_completed": 5, "expected_protocol": "h2c"}
        self.assertIs(profile.validate_config(config), config)
        with self.assertRaises(profile.Invalid):
            profile.validate_config({**config, "env": {"GH_TOKEN": "not-saved"}})
        with self.assertRaises(profile.Invalid):
            profile.validate_config({**config, "load_cpus": [1]})
        with self.assertRaises(profile.Invalid):
            profile.validate_config({**config, "expected_protocol": "http/1.0"})
        with self.assertRaises(profile.Invalid):
            profile.validate_config({key: value for key, value in config.items() if key != "expected_protocol"})

    def test_mixed_counts_allow_one_cutoff_small_but_no_failures(self):
        with tempfile.TemporaryDirectory(prefix="profile-fixture-") as temp:
            out = Path(temp)
            preflight = out / "preflight.json"
            preflight.write_text(json.dumps({
                "long_stream_bytes": {"1": 1, "3": 2, "5": 3, "7": 4},
                "long_ended": False, "small_status": 200, "small_body_bytes": 400,
            }))
            request_log = out / "requests.tsv"
            request_log.write_text("".join(f"{i} 200 20\n" for i in range(5)))
            config = {"load_command": ["h2load", "-D5", f"--log-file={request_log}"],
                      "load_cpus": [2], "expected_completed": None,
                      "expected_protocol": "h2c",
                      "mixed": {"link_mbit": 100, "duration_seconds": 5,
                                "preflight_path": str(preflight)}}
            summary = ("Application protocol: h2c\n"
                       "requests: 5 total, 10 started, 5 done, 5 succeeded, 0 failed\n"
                       "status codes: 10 2xx, 0 3xx, 0 4xx, 0 5xx")
            with patch.object(profile, "run_command", return_value=summary):
                completed, mixed = profile.run_server_load(config, {}, out, [], 1)
            self.assertEqual(completed, 5)
            self.assertEqual(mixed["long_streams_expected_unfinished"], 4)
            self.assertEqual(mixed["cutoff_small_streams"], 1)
            config16 = {**config, "load_command": ["h2load", "-D16s", f"--log-file={request_log}"],
                        "mixed": {**config["mixed"], "duration_seconds": 16}}
            with patch.object(profile, "run_command", return_value=summary):
                completed16, mixed16 = profile.run_server_load(config16, {}, out, [], 1)
            self.assertEqual((completed16, mixed16["duration_seconds"]), (5, 16))
            limit = profile.cases.MIXED_MAX_STARTED
            done = limit - 4
            boundary = (f"Application protocol: h2c\nrequests: {done} total, {limit} started, {done} done, "
                        f"{done} succeeded, 0 failed\nstatus codes: {limit} 2xx, 0 3xx, 0 4xx, 0 5xx")
            with patch.object(profile, "run_command", return_value=boundary), patch.object(
                profile, "parse_request_log", return_value={200: done}
            ):
                self.assertEqual(profile.run_server_load(config16, {}, out, [], 1)[0], done)
            excess = boundary.replace(f"{limit} started", f"{limit + 1} started")
            with patch.object(profile, "run_command", return_value=excess):
                with self.assertRaisesRegex(profile.Invalid, "URI list"):
                    profile.run_server_load(config16, {}, out, [], 1)
            with patch.object(profile, "run_command", return_value=summary.replace("0 failed", "1 failed")):
                with self.assertRaises(profile.Invalid):
                    profile.run_server_load(config, {}, out, [], 1)
            with patch.object(profile, "run_command", return_value=summary.replace("h2c", "http/1.1")):
                with self.assertRaisesRegex(profile.Invalid, "application protocol"):
                    profile.run_server_load(config, {}, out, [], 1)
            with self.assertRaises(profile.Invalid):
                profile.parse_request_log("123 -1 50\n")

    def test_server_attaches_after_warmup_and_keeps_normalized_counts(self):
        config = {"metric": "strace", "role": "server", "contender": "hyper", "family": "8a",
                  "command": ["server"], "warmup_command": ["h2load"], "load_command": ["h2load"],
                  "port": 8000, "target_cpus": [1], "load_cpus": [2], "env": {},
                  "expected_completed": 5, "expected_protocol": "h2c"}
        events = []
        target = SimpleNamespace(pid=42, returncode=None, poll=lambda: None)
        tracer = SimpleNamespace(pid=43, returncode=0, poll=lambda: 0)
        summary = "100.00 0.000100 6 15 2 read\n100.00 0.000100 6 15 2 total\n"
        warmup = ("Application protocol: h2c\nrequests: 5 total, 5 started, 5 done, 5 succeeded, 0 failed\n"
                  "status codes: 5 2xx, 0 3xx, 0 4xx, 0 5xx")
        with tempfile.TemporaryDirectory(prefix="profile-fixture-") as temp:
            out = Path(temp)

            def trace(*_args):
                events.append("attach")
                path = out / "strace.txt"
                path.write_text(summary)
                return tracer, path

            with patch.object(profile, "require_tool", return_value="tool"), patch.object(
                profile.os, "sched_setaffinity", create=True
            ), patch.object(profile.os, "sched_getaffinity", return_value={1, 2}, create=True), patch.object(
                profile, "launch", side_effect=lambda *_a, **_kw: (events.append("start"), target)[1]
            ), patch.object(profile, "await_port", side_effect=lambda *_a: events.append("ready")), patch.object(
                profile, "run_preflight"
            ), patch.object(profile, "run_command", side_effect=lambda *_a: (events.append("warmup"), warmup)[1]), patch.object(
                profile, "benchmark_pids", return_value=[42]
            ), patch.object(profile, "start_strace", side_effect=trace), patch.object(
                profile, "run_server_load", side_effect=lambda *_a: (events.append("load"), (5, None))[1]
            ), patch.object(profile, "stop_strace", side_effect=lambda *_a: events.append("detach")), patch.object(
                profile, "stop_process"
            ):
                result, raw = {}, []
                profile.profile(config, out, result, raw, out)
                with patch.object(profile, "run_command", return_value=warmup.replace("h2c", "http/1.1")):
                    with self.assertRaisesRegex(profile.Invalid, "application protocol"):
                        profile.profile(config, out, {}, [], out)
        self.assertEqual(events, ["start", "ready", "warmup", "attach", "load", "detach", "start", "ready"])
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["completed"], 5)
        self.assertEqual(result["calls_per_exchange"], {"read": 3})

    def test_client_is_released_only_after_attachment(self):
        config = {"metric": "strace", "role": "client", "contender": "hyper", "family": "8e",
                  "command": ["client"], "warmup_command": [], "load_command": [], "port": None,
                  "target_cpus": [1], "load_cpus": [2], "env": {}, "expected_completed": 5}
        events = []

        class Gate:
            def write(self, value):
                self.value = value
                events.append("release")

            def flush(self):
                pass

            def close(self):
                pass

        target = SimpleNamespace(pid=42, returncode=0, stdin=Gate(), poll=lambda: 0,
                                 wait=lambda **_kw: events.append("complete"))
        tracer = SimpleNamespace(pid=43, returncode=0, poll=lambda: 0)
        summary = "100.00 0.000100 6 15 2 read\n100.00 0.000100 6 15 2 total\n"
        with tempfile.TemporaryDirectory(prefix="profile-fixture-") as temp:
            out = Path(temp)

            def start(_command, _cpus, _env, stdout, stderr, **_kw):
                stdout.write_text(json.dumps({"completed": 5, "errors": 0, "elapsed_ns": 1}))
                stderr.write_text("READY 42\n")
                events.append("start")
                return target

            def trace(*_args):
                events.append("attach")
                path = out / "strace.txt"
                path.write_text(summary)
                return tracer, path

            with patch.object(profile, "require_tool", return_value="tool"), patch.object(
                profile.os, "sched_setaffinity", create=True
            ), patch.object(profile.os, "sched_getaffinity", return_value={1, 2}, create=True), patch.object(
                profile, "launch", side_effect=start
            ), patch.object(profile, "benchmark_pids", return_value=[42]), patch.object(
                profile, "start_strace", side_effect=trace
            ), patch.object(profile, "stop_strace", side_effect=lambda *_a: events.append("detach")), patch.object(
                profile, "stop_process"
            ):
                result, raw = {}, []
                profile.profile(config, out, result, raw, out)
        self.assertEqual(events, ["start", "attach", "release", "complete", "detach"])
        self.assertEqual(target.stdin.value, b"\n")
        self.assertEqual(result["completed"], 5)

    def test_aggregate_alarm_records_failure_and_is_cleared(self):
        config = {"metric": "strace", "role": "client", "contender": "hyper", "family": "8e",
                  "command": ["client"], "warmup_command": [], "load_command": [], "port": None,
                  "target_cpus": [1], "load_cpus": [2], "env": {}, "expected_completed": 5,
                  "timeout_seconds": 12}
        with tempfile.TemporaryDirectory(prefix="profile-fixture-") as temp:
            root = Path(temp)
            config_path = root / "config.json"
            config_path.write_text(json.dumps(config))
            out = root / "output"
            with patch.object(profile.sys, "argv", ["profile.py", "--config", str(config_path), "--out", str(out)]), patch.object(
                profile.signal, "signal", return_value=profile.signal.SIG_DFL
            ), patch.object(profile.signal, "setitimer") as timer, patch.object(
                profile, "profile", side_effect=lambda *_args: profile.interrupted(profile.signal.SIGALRM, None)
            ):
                self.assertEqual(profile.main(), 1)
            result = json.loads((out / "result.json").read_text())
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["reason"], "profiling exceeded its aggregate timeout")
        self.assertEqual([call.args[1] for call in timer.call_args_list], [12, 0])

    def test_sigterm_stops_started_target(self):
        config = {"metric": "strace", "role": "server", "contender": "hyper", "family": "8a",
                  "command": ["server"], "warmup_command": ["h2load"], "load_command": ["h2load"],
                  "port": 8000, "target_cpus": [1], "load_cpus": [2], "env": {},
                  "expected_completed": 5}
        target = SimpleNamespace(pid=42, poll=lambda: None)
        with tempfile.TemporaryDirectory(prefix="profile-fixture-") as temp:
            out = Path(temp)
            with patch.object(profile, "require_tool", return_value="tool"), patch.object(
                profile.os, "sched_setaffinity", create=True
            ), patch.object(profile.os, "sched_getaffinity", return_value={1, 2}, create=True), patch.object(
                profile, "launch", return_value=target
            ), patch.object(
                profile, "await_port", side_effect=lambda *_args: profile.interrupted(profile.signal.SIGTERM, None)
            ), patch.object(profile, "stop_process") as stop:
                with self.assertRaisesRegex(profile.Invalid, "interrupted by signal"):
                    profile.profile(config, out, {}, [], out)
            stop.assert_any_call(target, members=[])

    def test_interruption_stops_load_process(self):
        proc = SimpleNamespace(wait=lambda **_kw: profile.interrupted(profile.signal.SIGALRM, None))
        with tempfile.TemporaryDirectory(prefix="profile-fixture-") as temp:
            with patch.object(profile, "launch", return_value=proc), patch.object(profile, "stop_process") as stop:
                with self.assertRaisesRegex(profile.Invalid, "aggregate timeout"):
                    profile.run_command(["load"], [2], {}, Path(temp), [], "load", 12)
            stop.assert_called_once_with(proc)

    def test_elevated_tracer_shutdown_is_scoped_to_its_session(self):
        proc = SimpleNamespace(pid=42, privileged_tracer=True, poll=lambda: None)
        with patch.object(profile.shutil, "which", side_effect=["/usr/bin/sudo", "/usr/bin/kill"]), patch.object(
            profile.os, "getsid", return_value=42
        ), patch.object(profile.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            profile.signal_process_group(proc, profile.signal.SIGINT)
            self.assertEqual(run.call_args.args[0], ["/usr/bin/sudo", "-n", "/usr/bin/kill", "-2", "--", "-42"])
        with patch.object(profile.shutil, "which", side_effect=["/usr/bin/sudo", "/usr/bin/kill"]), patch.object(
            profile.os, "getsid", return_value=99
        ), patch.object(profile.subprocess, "run") as run:
            with self.assertRaisesRegex(profile.Unavailable, "owns its session"):
                profile.signal_process_group(proc, profile.signal.SIGINT)
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
