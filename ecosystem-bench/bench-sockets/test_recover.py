"""Synthetic recovery checks; no artifact commands are executed."""

import gzip
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import recover


class Recovery(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="recovery-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.input = self.root / "input"
        self.output = self.root / "output"
        self.input.mkdir()
        self.sha = "a" * 40
        self.run_id = "12345"
        self.artifact = "sockets-result-aarch64-2-8a-h1-plain"
        self.raw_artifact = "sockets-raw-aarch64-2-8a-h1-plain"
        self.case_id = "8a-h1-plain-c1-m1"
        self.stem = "profile-callgrind-fulmar"
        self.compact = self.input / self.artifact / self.case_id / "result.json"
        self.case_dir = self.input / self.raw_artifact / self.case_id
        self.raw_dir = self.case_dir / self.stem
        self.compact.parent.mkdir(parents=True)
        self.raw_dir.mkdir(parents=True)
        self.command = ["/fixtures/server-fulmar", "8000", "h1", "-", "-"]
        self.load = ["/fixtures/h2load", "-c1", "-m1", "-t1", "-n200", "-N10s", "--h1",
                     "http://127.0.0.1:8000/small"]
        self.config = {"metric": "callgrind", "role": "server", "family": "server", "contender": "fulmar",
                       "command": self.command, "warmup_command": self.load, "load_command": self.load,
                       "port": 8000, "target_cpus": [1], "load_cpus": [2], "env": {},
                       "expected_protocol": "http/1.1", "expected_completed": 200}
        self.dump = ("# callgrind format\npid: 42\ncmd:  " + " ".join(self.command) + "\npart: 1\n"
                     "desc: Trigger: dump workload\npositions: line\nevents: Ir\nsummary: 96\n"
                     "fn=alpha\n1 100\ntotals: 100\n")
        self.raw_names = ["benchmark.stdout", "benchmark.stderr", "warmup.stdout", "warmup.stderr",
                          "callgrind-control.log", "load.stdout", "load.stderr", "callgrind.42.1",
                          "valgrind.42.log", "callgrind.42"]
        self.raw_result = {"metric": "callgrind", "contender": "fulmar", "family": "server",
                           "status": "failed", "completed": 200, "reason": recover.FAILURE,
                           "raw": self.raw_names}
        artifact_dir = f"socket-raw/{self.case_id}/{self.stem}"
        entry = {**self.raw_result, "artifact_dir": artifact_dir,
                 "raw": [f"{artifact_dir}/{name}" for name in self.raw_names]}
        self.record = {"run": {"run_id": self.run_id, "slot": "aarch64-2", "arch": "aarch64",
                               "git_sha": self.sha, "machine_id": "12345:aarch64-2:fixture"},
                       "case": {"id": self.case_id, "group": "8a-h1-plain", "row": "8a", "tls": False,
                                "protocol": "h1", "method": "GET", "connections": 1, "streams": 1,
                                "concurrency": 1, "workers": 1, "path": "/small",
                                "request_bytes": 0, "response_bytes": 400},
                       "contenders": ["fulmar", "hyper"], "callgrind": [entry], "rounds": [{"untouched": True}]}
        self.write_json(self.compact, self.record)
        self.write_json(self.case_dir / f"{self.stem}-config.json", self.config)
        self.write_json(self.case_dir / f"{self.stem}-launcher.json", {"returncode": 1, "timed_out": False})
        self.write_json(self.raw_dir / "result.json", self.raw_result)
        workload = ("Application protocol: http/1.1\nrequests: 200 total, 200 started, 200 done, "
                    "200 succeeded, 0 failed, 0 errored, 0 timeout\n"
                    "status codes: 200 2xx, 0 3xx, 0 4xx, 0 5xx\n")
        (self.raw_dir / "warmup.stdout").write_text(workload)
        (self.raw_dir / "load.stdout").write_text(workload)
        (self.raw_dir / "callgrind.42.1").write_text(self.dump)
        # A termination dump must never contribute to the workload.
        (self.raw_dir / "callgrind.42").write_text("wrong phase and counter")
        control = "".join(f'PID 42: {" ".join(self.command)}\n  OK.\nsending command {command} to pid 42\n'
                          for command in ("instrumentation on", "zero", "dump workload", "instrumentation off"))
        (self.raw_dir / "callgrind-control.log").write_text(control)
        (self.raw_dir / "valgrind.42.log").write_text(f'==42== Command: {" ".join(self.command)}\n')

    def write_json(self, path, data):
        path.write_text(json.dumps(data) + "\n")

    def run_recovery(self, run_id=None, sha=None):
        with patch.object(recover.profile, "demangle", side_effect=lambda names: {name: name for name in names}):
            return recover.recover(self.input, self.output, run_id or self.run_id, sha or self.sha)

    def test_recovers_workload_with_provenance_and_preserves_original(self):
        original = self.compact.read_bytes()
        ledger = self.run_recovery()
        self.assertEqual(len(ledger["successes"]), 1)
        self.assertEqual(ledger["exclusions"], [])
        result = json.loads((self.output / self.artifact / self.case_id / "result.json").read_text())
        entry = result["callgrind"][0]
        self.assertEqual(entry["status"], "ok")
        self.assertEqual(entry["total_ir"], 100)
        self.assertEqual(entry["functions"], [{"name": "alpha", "raw_name": "alpha", "self_ir": 100, "fraction": 1}])
        source = entry["callgrind_sources"][0]
        self.assertEqual((source["summary_ir"], source["totals_ir"], source["phase"]), (96, 100, "dump workload"))
        self.assertEqual(source["sha256"], hashlib.sha256(self.dump.encode()).hexdigest())
        self.assertEqual(entry["recovery"]["compact_sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(result["rounds"], self.record["rounds"])
        self.assertEqual(self.compact.read_bytes(), original)

    def test_excludes_mismatched_run_command_phase_and_completion(self):
        for name in ("run", "sha", "command", "phase", "pid", "total", "completion"):
            with self.subTest(name=name):
                fixture = Recovery()
                fixture.setUp()
                try:
                    if name == "run":
                        fixture.record["run"]["run_id"] = "54321"
                        fixture.write_json(fixture.compact, fixture.record)
                    elif name == "sha":
                        fixture.record["run"]["git_sha"] = "b" * 40
                        fixture.write_json(fixture.compact, fixture.record)
                    elif name == "command":
                        fixture.config["command"][1] = "8001"
                        fixture.write_json(fixture.case_dir / f"{fixture.stem}-config.json", fixture.config)
                    elif name == "phase":
                        (fixture.raw_dir / "callgrind.42.1").write_text(fixture.dump.replace("dump workload", "Program termination"))
                    elif name == "pid":
                        (fixture.raw_dir / "callgrind.42.1").write_text(fixture.dump.replace("pid: 42", "pid: 43"))
                    elif name == "total":
                        (fixture.raw_dir / "callgrind.42.1").write_text(fixture.dump.replace("totals: 100\n", ""))
                    else:
                        (fixture.raw_dir / "load.stdout").write_text("bad load")
                    ledger = fixture.run_recovery()
                    self.assertEqual(len(ledger["successes"]), 0)
                    self.assertEqual(len(ledger["exclusions"]), 1)
                finally:
                    fixture.doCleanups()

    def test_excludes_original_mixed_case(self):
        case = next(item for item in recover.cases.cases() if item["row"] == "8c")
        case = {**case, "group": recover.cases.group(case)}
        mixed = {**self.record, "case": case}
        compact = self.input / "sockets-result-aarch64-2-8c-h2" / case["id"] / "result.json"
        compact.parent.mkdir(parents=True)
        self.write_json(compact, mixed)
        ledger = self.run_recovery()
        self.assertEqual(len(ledger["successes"]), 1)
        self.assertIn("shaping calibration", ledger["exclusions"][0]["reason"])

    def test_rejects_overlapping_or_nonempty_output(self):
        with self.assertRaisesRegex(recover.profile.Invalid, "separate directories"):
            recover.recover(self.input, self.input / "output", self.run_id, self.sha)
        self.output.mkdir()
        (self.output / "already-present").write_text("preserve")
        with self.assertRaisesRegex(recover.profile.Invalid, "must be empty"):
            self.run_recovery()
        self.assertEqual((self.output / "already-present").read_text(), "preserve")

    def test_recovers_compressed_dump_with_both_hashes(self):
        compressed = gzip.compress(self.dump.encode(), mtime=0)
        (self.raw_dir / "callgrind.42.1.gz").write_bytes(compressed)
        self.raw_result["raw"] = [name + ".gz" if name == "callgrind.42.1" else name for name in self.raw_names]
        self.write_json(self.raw_dir / "result.json", self.raw_result)
        entry = self.record["callgrind"][0]
        entry["raw"] = [f'{entry["artifact_dir"]}/{name}' for name in self.raw_result["raw"]]
        self.write_json(self.compact, self.record)
        ledger = self.run_recovery()
        source = ledger["successes"][0]["evidence"]["sources"][0]
        self.assertEqual(source["path"], "callgrind.42.1.gz")
        self.assertEqual(source["artifact_sha256"], hashlib.sha256(compressed).hexdigest())
        self.assertEqual(source["sha256"], hashlib.sha256(self.dump.encode()).hexdigest())

    def test_recovers_client_termination_phase_without_running_its_command(self):
        case = next(item for item in recover.cases.cases() if item["row"] == "8e" and item["protocol"] == "h1"
                    and not item["tls"] and item["method"] == "GET")
        case = {**case, "group": recover.cases.group(case)}
        result_root = self.input / f'sockets-result-aarch64-2-{case["group"]}' / case["id"]
        case_root = self.input / f'sockets-raw-aarch64-2-{case["group"]}' / case["id"]
        dump_root = case_root / self.stem
        result_root.mkdir(parents=True)
        dump_root.mkdir(parents=True)
        cmd = ["/fixtures/client-fulmar", "http://127.0.0.1:8000/small", "h1", "GET", "1", "1", "200", "0", "-"]
        config = {**self.config, "role": "client", "family": "async", "port": None, "command": cmd,
                  "warmup_command": [], "load_command": []}
        names = ["benchmark.stdout", "benchmark.stderr", "callgrind-control.log", "callgrind.42", "valgrind.42.log"]
        raw = {**self.raw_result, "family": "async", "raw": names}
        artifact_dir = f'socket-raw/{case["id"]}/{self.stem}'
        entry = {**raw, "artifact_dir": artifact_dir, "raw": [f"{artifact_dir}/{name}" for name in names]}
        self.write_json(result_root / "result.json", {**self.record, "case": case, "callgrind": [entry]})
        self.write_json(case_root / f"{self.stem}-config.json", config)
        self.write_json(case_root / f"{self.stem}-launcher.json", {"returncode": 1, "timed_out": False})
        self.write_json(dump_root / "result.json", raw)
        self.write_json(dump_root / "benchmark.stdout", {"completed": 200, "errors": 0, "elapsed_ns": 50})
        (dump_root / "benchmark.stderr").write_text("READY 42\n")
        (dump_root / "callgrind.42").write_text(self.dump.replace(" ".join(self.command), " ".join(cmd))
                                               .replace("dump workload", "Program termination"))
        control = "".join(f'PID 42: {" ".join(cmd)}\n  OK.\nsending command {item} to pid 42\n'
                          for item in ("instrumentation on", "zero"))
        (dump_root / "callgrind-control.log").write_text(control)
        (dump_root / "valgrind.42.log").write_text(f'==42== Command: {" ".join(cmd)}\n')
        with patch.object(recover.profile.subprocess, "run", side_effect=AssertionError("artifact command ran")):
            ledger = self.run_recovery()
        self.assertEqual(len(ledger["successes"]), 2)
        source = ledger["successes"][1]["evidence"]["sources"][0]
        self.assertEqual((source["path"], source["phase"]), ("callgrind.42", "Program termination"))


if __name__ == "__main__":
    unittest.main()
