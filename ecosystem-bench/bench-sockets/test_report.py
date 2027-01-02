#!/usr/bin/env python3
"""Focused checks for suite 8 report isolation and validity rules."""

from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

import report


def result():
    case = {"id": "8a-h1-plain-c1-m1", "row": "8a", "protocol": "h1", "tls": False,
            "method": "GET", "connections": 1, "streams": 1, "workers": 1, "concurrency": 1,
            "path": "/small", "request_bytes": 0, "response_bytes": 400}
    run = {"slot": 1, "machine_id": "job-1", "git_sha": "a" * 40, "arch": "x86_64",
           "cpu_model": "Example CPU", "toolchain": {"rustc": "rustc 1.100"},
           "pilot": False, "smoke": False}
    evidence = {"status": 200, "http_version": "1.1", "content_type": "application/octet-stream",
                "body_bytes": 400, "body_verified": True}
    output = {"schema_version": 1, "run": run, "case": case,
              "contenders": ["fulmar", "hyper"], "validation": {"fulmar": evidence, "hyper": dict(evidence)},
              "rounds": [], "failures": [], "omissions": [], "allocations": [], "strace": [],
              "callgrind": [], "idle": [], "mixed": []}
    for mode in ("saturated", "fixed"):
        for number in range(1, 6):
            order = ("fulmar", "hyper") if number % 2 else ("hyper", "fulmar")
            for name in order:
                user_ns = 1_000_000 if name == "fulmar" else 500_000
                sample = {"family": "server", "mode": mode, "round": number, "contender": name,
                          "requested": 1000, "completed": 1000, "errors": 0, "valid": True,
                          "elapsed_ns": 100_000_000, "user_ns": user_ns, "sys_ns": 500_000,
                          "p50_us": 12 if mode == "fixed" else 9_999,
                          "p99_us": 24 if mode == "fixed" else 99_999,
                          "rate_per_connection": 5000 if mode == "fixed" else None}
                output["rounds"].append(sample)
    return output


class ReportingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="report-tests-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.path = self.root / "result.json"

    def analyze(self, data):
        observations, errors = report.analyze(data, self.path, self.root)
        self.assertEqual(errors, [])
        return observations[0]

    def test_rank_uses_total_cpu_and_latency_uses_fixed_only(self):
        item = self.analyze(result())
        self.assertEqual(item["issues"], [])
        self.assertEqual(item["comparison"]["rank"], 2)
        self.assertEqual(item["comparison"]["best_rival"], "hyper")
        self.assertEqual(item["comparison"]["factor"], 1.5)
        self.assertEqual(item["contenders"]["fulmar"]["metrics"]["p99_us"]["median"], 24)

    def test_runner_results_stay_separate_when_same_cpu_reverses_rank(self):
        slow = self.analyze(result())
        fast_data = result()
        fast_data["run"]["machine_id"] = "job-2"
        fast_data["run"]["slot"] = 2
        for sample in fast_data["rounds"]:
            sample["user_ns"] = 1_000_000 if sample["contender"] == "hyper" else 100_000
        fast = self.analyze(fast_data)
        _, rows = report.collate([slow, fast])
        self.assertEqual(len(rows), 1)
        self.assertEqual(slow["comparison"]["rank"], 2)
        self.assertEqual(fast["comparison"]["rank"], 1)
        self.assertEqual(fast["comparison"]["best_rival"], "hyper")

    def test_same_id_different_workloads_do_not_merge(self):
        one = self.analyze(result())
        other = result()
        other["case"]["connections"] = 32
        other["run"]["slot"] = 2
        other["run"]["machine_id"] = "other"
        two = self.analyze(other)
        _, rows = report.collate([one, two])
        self.assertEqual(len(rows), 2)
        self.assertNotEqual(rows[0]["label"], rows[1]["label"])

    def test_smoke_pilot_and_short_round_are_never_ranked(self):
        for field in ("pilot", "smoke"):
            data = result()
            data["run"][field] = True
            self.assertFalse(self.analyze(data)["ranking"])
        data = result()
        data["rounds"][0]["elapsed_ns"] = 19_999_999
        self.assertFalse(self.analyze(data)["ranking"])

    def test_incomplete_unvalidated_and_unrotated_are_never_ranked(self):
        data = result()
        data["rounds"][0]["completed"] -= 1
        self.assertFalse(self.analyze(data)["ranking"])
        data = result()
        data["validation"]["hyper"] = False
        self.assertFalse(self.analyze(data)["ranking"])
        data = result()
        data["rounds"].sort(key=lambda r: (r["mode"], r["round"], r["contender"]))
        self.assertFalse(self.analyze(data)["ranking"])
        data = result()
        data["rounds"][-1]["rate_per_connection"] += 1
        self.assertFalse(self.analyze(data)["ranking"])
        data = result()
        data["case"].pop("concurrency")
        self.assertFalse(self.analyze(data)["ranking"])
        data = result()
        data["rounds"][0]["application_protocol"] = "h2"
        self.assertFalse(self.analyze(data)["ranking"])

    def test_failed_or_malformed_records_are_retained_and_excluded(self):
        data = result()
        data["rounds"][0]["errors"] = 1
        data["rounds"][1]["user_ns"] = "invalid"
        item = self.analyze(data)
        self.assertFalse(item["ranking"])
        self.assertTrue(item["contenders"]["fulmar"]["invalid_samples"])
        self.assertTrue(item["contenders"]["hyper"]["invalid_samples"])
        data = result()
        data["rounds"][0].update(valid=False, invalid_reason="CPU timer too coarse")
        item = self.analyze(data)
        self.assertFalse(item["ranking"])
        self.assertIn("CPU timer too coarse", item["contenders"]["fulmar"]["invalid_samples"][0]["reason"])

    def test_provenance_and_duplicate_records_fail_closed(self):
        data = result()
        data["run"].pop("toolchain")
        self.assertFalse(self.analyze(data)["ranking"])
        original = self.analyze(result())
        duplicate = deepcopy(original)
        report.collate([original, duplicate])
        self.assertFalse(original["ranking"])
        self.assertFalse(duplicate["ranking"])

    def test_families_are_separate(self):
        data = result()
        data["case"].update(id="8e-h1", row="8e")
        data["contenders"] += ["fulmar-blocking", "ureq"]
        data["validation"].update({"fulmar-blocking": dict(data["validation"]["fulmar"]),
                                   "ureq": dict(data["validation"]["hyper"])})
        existing = deepcopy(data["rounds"])
        for sample in data["rounds"]:
            sample["family"] = "async"
        for sample in existing:
            sample["family"] = "blocking"
            sample["contender"] = "fulmar-blocking" if sample["contender"] == "fulmar" else "ureq"
        data["rounds"].extend(existing)
        items, errors = report.analyze(data, self.path, self.root)
        self.assertFalse(errors)
        self.assertEqual({item["family"] for item in items}, {"async", "blocking"})
        self.assertTrue(all(len(item["ranking"]) == 2 for item in items))

    def test_diagnostics_preserve_named_calls_and_callgrind_order(self):
        data = result()
        data["strace"] = [{"contender": "fulmar", "family": "server", "status": "ok",
                           "completed": 100, "syscalls": {"read": {"calls": 200}, "write": 100}}]
        data["callgrind"] = [{"contender": "fulmar", "family": "server", "status": "ok",
                              "functions": [{"name": "small", "self_ir": 2}, {"name": "big", "self_ir": 8}]}]
        item = self.analyze(data)
        diag = item["contenders"]["fulmar"]["diagnostics"]
        self.assertEqual(report.calls_value(diag["strace"])["median"], 3)
        self.assertEqual(diag["callgrind"][0]["top_functions"][0]["name"], "big")

    def test_full_runner_validation_fields_must_agree(self):
        self.assertTrue(report.validated(result()["validation"]["fulmar"], result()["case"]))
        for field, value in (("status", 404), ("http_version", "2"), ("content_type", "text/plain"),
                             ("body_bytes", 399), ("body_verified", False)):
            data = result()
            data["validation"]["fulmar"][field] = value
            self.assertFalse(self.analyze(data)["ranking"], field)

    def test_mixed_and_idle_require_scenario_evidence(self):
        mixed = result()
        mixed["case"].update(id="8c-h2", row="8c", protocol="h2", link_mbit=100,
                             streams=5, long_streams=4, long_bytes=268435456)
        for verification in mixed["validation"].values():
            verification["http_version"] = "2"
        self.assertFalse(self.analyze(mixed)["ranking"])
        proof = {"family": "server", "status": "ok", "interval_seconds": 5,
                 "started": 1004, "done": 1000, "intentional_incomplete_streams": 4, "cutoff_small_streams": 0,
                 "traffic_data_bytes": 401000, "long_data_bytes_at_least": 1000,
                 "preflight": {"long_stream_bytes": {str(n): 100 for n in (1, 3, 5, 7)},
                               "long_ended": False, "small_status": 200, "small_body_bytes": 400},
                 "shaping": {"kind": "tbf", "rate_mbit": 100}}
        for sample in mixed["rounds"]:
            sample.update(started=1004, done=1000, intentional_incomplete_streams=4, cutoff_small_streams=0,
                          traffic_data_bytes=401000, long_data_bytes_at_least=1000)
            sample["mixed_evidence"] = deepcopy(proof)
            if sample["contender"] == "hyper":
                sample.update(requested=0, completed=900, started=904, done=900, traffic_data_bytes=361000)
                sample["mixed_evidence"].update(started=904, done=900, traffic_data_bytes=361000)
        self.assertTrue(self.analyze(mixed)["ranking"])
        mixed["rounds"][0]["mixed_evidence"]["preflight"]["long_ended"] = True
        self.assertFalse(self.analyze(mixed)["ranking"])

        idle = result()
        idle["case"].update(id="8b-h1", row="8b", idle_connections=1000, connections=20)
        self.assertFalse(self.analyze(idle)["ranking"])
        for sample in idle["rounds"]:
            sample["idle_evidence"] = {"status": "ok", "idle_connections": 1000,
                                       "opened": 1000, "closed": 0, "pss_before_bytes": 1000,
                                       "pss_after_bytes": 2000, "pss_bytes_per_idle_connection": 1}
        item = self.analyze(idle)
        self.assertTrue(item["ranking"])
        self.assertEqual(item["contenders"]["fulmar"]["metrics"]["idle_pss_bytes_per_connection"]["median"], 1)
        extra = deepcopy(idle["rounds"][0])
        extra.update(round=6, valid=False, invalid_reason="not measured")
        extra["idle_evidence"].update(pss_after_bytes=1_001_000, pss_bytes_per_idle_connection=1000)
        idle["rounds"].append(extra)
        item = self.analyze(idle)
        self.assertEqual(item["contenders"]["fulmar"]["metrics"]["idle_pss_bytes_per_connection"]["rounds"], 10)

    def test_steady_idle_validation_and_ranking(self):
        steady = result()
        steady["case"].update(
            id="8b-steady-h2-plain", row="8b-steady", protocol="h2", tls=False,
            connections=1, idle_connections=4000, arrival_rate=200, settle_seconds=2,
        )
        for verification in steady["validation"].values():
            verification["http_version"] = "2"
        steady["rounds"] = []
        for round_no in range(1, 6):
            order = ("fulmar", "hyper") if round_no % 2 else ("hyper", "fulmar")
            for name in order:
                per_conn = 12_288 if name == "fulmar" else 20_480
                evidence = {
                    "status": "ok", "idle_connections": 4000, "arrival_rate": 200,
                    "settle_seconds": 2, "opened": 4000, "closed": 0,
                    "pss_before_bytes": 10_000_000,
                    "pss_after_bytes": 10_000_000 + per_conn * 4000,
                    "pss_bytes_per_idle_connection": per_conn,
                }
                steady["rounds"].append({
                    "round": round_no, "mode": "steady", "contender": name, "family": "server",
                    "valid": True, "requested": 4000, "completed": 4000, "errors": 0,
                    "elapsed_ns": 22_000_000_000, "user_ns": 100_000_000, "sys_ns": 50_000_000,
                    "response_bytes": 400, "application_protocol": "h2c",
                    "idle_evidence": evidence,
                })
        item = self.analyze(steady)
        self.assertEqual(item["issues"], [])
        self.assertEqual(item["ranking"][0]["contender"], "fulmar")
        self.assertEqual(item["comparison"]["metric"], "idle_pss_bytes_per_connection")
        self.assertEqual(item["comparison"]["fulmar_bytes_per_connection"], 12_288)
        rendered = report.render([item], [])
        self.assertIn("12.00 KiB/conn", rendered)

        bad = deepcopy(steady)
        bad["rounds"][0]["idle_evidence"]["closed"] = 1
        self.assertFalse(self.analyze(bad)["ranking"])

    def test_mixed_accepts_one_recorded_cutoff_small_request_only(self):
        data = result()
        data["case"].update(id="8c-h2", row="8c", protocol="h2", link_mbit=100,
                            streams=5, long_streams=4, long_bytes=268435456)
        for verification in data["validation"].values():
            verification["http_version"] = "2"
        for sample in data["rounds"]:
            sample.update(started=1005, done=1000, completed=1000,
                          intentional_incomplete_streams=4, cutoff_small_streams=1,
                          traffic_data_bytes=401400, long_data_bytes_at_least=1000,
                          response_bytes=400)
            data["mixed"].append({
                "contender": sample["contender"], "family": "server", "status": "ok",
                "round": sample["round"], "mode": sample["mode"], "interval_seconds": 5,
                "started": 1005, "done": 1000, "intentional_incomplete_streams": 4,
                "cutoff_small_streams": 1, "traffic_data_bytes": 401400,
                "long_data_bytes_at_least": 1000,
                "preflight": {"long_stream_bytes": {str(n): 100 for n in (1, 3, 5, 7)},
                              "long_ended": False, "small_status": 200, "small_body_bytes": 400},
                "shaping": {"kind": "tbf", "rate_mbit": 100},
            })
        accepted = self.analyze(data)
        self.assertTrue(accepted["ranking"])
        self.assertEqual(accepted["rounds"][0]["cutoff_small_streams"], 1)
        self.assertEqual(accepted["rounds"][0]["errors"], 0)

        explicit_legacy = deepcopy(data)
        explicit_legacy["case"]["interval_seconds"] = 5
        self.assertEqual(report.case_identity(data["case"]), report.case_identity(explicit_legacy["case"]))
        self.assertTrue(self.analyze(explicit_legacy)["ranking"])
        current = deepcopy(data)
        current["case"]["interval_seconds"] = 16
        for sample in current["rounds"]:
            sample["interval_seconds"] = 16
        for evidence in current["mixed"]:
            evidence["interval_seconds"] = 16
        self.assertNotEqual(report.case_identity(data["case"]), report.case_identity(current["case"]))
        self.assertTrue(self.analyze(current)["ranking"])
        for invalid in (None, 0, True, "16", 22):
            bad = deepcopy(current)
            bad["case"]["interval_seconds"] = invalid
            self.assertFalse(self.analyze(bad)["ranking"], invalid)
        bad = deepcopy(current)
        bad["mixed"][0]["interval_seconds"] = 5
        self.assertFalse(self.analyze(bad)["ranking"])
        bad = deepcopy(current)
        bad["rounds"][0]["interval_seconds"] = 5
        self.assertFalse(self.analyze(bad)["ranking"])
        bad = deepcopy(current)
        del bad["case"]["interval_seconds"]
        self.assertFalse(self.analyze(bad)["ranking"])
        boundary = deepcopy(current)
        sample, evidence = boundary["rounds"][0], boundary["mixed"][0]
        sample.update(started=300004, done=300000, completed=300000, cutoff_small_streams=0,
                      traffic_data_bytes=120001000, long_data_bytes_at_least=1000)
        evidence.update(started=300004, done=300000, cutoff_small_streams=0,
                        traffic_data_bytes=120001000, long_data_bytes_at_least=1000)
        self.assertTrue(self.analyze(boundary)["ranking"])
        sample.update(started=300005, done=300001, completed=300001, traffic_data_bytes=120001400)
        evidence.update(started=300005, done=300001, traffic_data_bytes=120001400)
        self.assertFalse(self.analyze(boundary)["ranking"])

        bad = deepcopy(data)
        bad["rounds"][0]["errors"] = 1
        self.assertFalse(self.analyze(bad)["ranking"])
        bad = deepcopy(data)
        bad["rounds"][0]["completed"] -= 1
        self.assertFalse(self.analyze(bad)["ranking"])
        bad = deepcopy(data)
        bad["rounds"][0]["response_bytes"] = 500
        self.assertFalse(self.analyze(bad)["ranking"])
        bad = deepcopy(data)
        bad["rounds"][0]["cutoff_small_streams"] = 0
        self.assertFalse(self.analyze(bad)["ranking"])
        bad = deepcopy(data)
        bad["mixed"][0]["cutoff_small_streams"] = 0
        self.assertFalse(self.analyze(bad)["ranking"])
        bad = deepcopy(data)
        bad["rounds"][0].update(started=1006, cutoff_small_streams=2)
        bad["mixed"][0].update(started=1006, cutoff_small_streams=2)
        self.assertFalse(self.analyze(bad)["ranking"])
        bad = deepcopy(data)
        bad["rounds"][0].update(traffic_data_bytes=400001, long_data_bytes_at_least=1)
        bad["mixed"][0].update(traffic_data_bytes=400001, long_data_bytes_at_least=1)
        self.assertFalse(self.analyze(bad)["ranking"])

    def test_cli_produces_ranked_and_invalid_input_evidence(self):
        good = self.root / "runner-1" / "case"
        bad = self.root / "bad"
        good.mkdir(parents=True)
        bad.mkdir()
        (good / "result.json").write_text(json.dumps(result()))
        (bad / "result.json").write_text("{")
        output = self.root / "rendered"
        self.assertEqual(report.main(["--input", str(self.root), "--output", str(output)]), 0)
        summary = json.loads((output / "summary.json").read_text())
        self.assertEqual(summary["observations"][0]["comparison"]["rank"], 2)
        self.assertEqual(len(summary["input_errors"]), 1)
        self.assertIn("hyper 1.50×", (output / "summary.md").read_text())

    def test_cli_reports_missing_runner_case_markers(self):
        good = self.root / "runner-1" / "case"
        missing = self.root / "runner-2" / "group"
        good.mkdir(parents=True)
        missing.mkdir(parents=True)
        (good / "result.json").write_text(json.dumps(result()))
        marker = {"slot": "x86-2", "group": "8a-h1-plain", "run_id": "123",
                  "missing_cases": ["8a-h1-plain-c1-m1", "8a-h1-plain-c32-m1"],
                  "error": "runner did not produce a case result"}
        (missing / "infrastructure.json").write_text(json.dumps(marker))
        output = self.root / "rendered"
        self.assertEqual(report.main(["--input", str(self.root), "--output", str(output)]), 0)
        summary = json.loads((output / "summary.json").read_text())
        error = summary["input_errors"][0]
        self.assertEqual(error["kind"], "infrastructure")
        self.assertEqual(error["slot"], "x86-2")
        self.assertEqual(error["group"], "8a-h1-plain")
        self.assertEqual(error["missing_cases"], marker["missing_cases"])
        markdown = (output / "summary.md").read_text()
        for text in ("x86-2", "8a-h1-plain", marker["run_id"], *marker["missing_cases"]):
            self.assertIn(text, markdown)


if __name__ == "__main__":
    unittest.main()
