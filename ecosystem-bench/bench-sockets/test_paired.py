"""Synthetic checks for paired benchmark planning and result handling."""

import hashlib
import gzip
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import paired


def elf(arch, contents):
    header = bytearray(20)
    header[:6] = b"\x7fELF\x02\x01"
    header[18:20] = {"x86_64": 62, "aarch64": 183}[arch].to_bytes(2, "little")
    return bytes(header) + contents.encode()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Paired(unittest.TestCase):
    def test_plan_keeps_cases_and_hosts_separate(self):
        self.assertEqual(len(paired.selected_cases("screen", "all")), 4)
        self.assertEqual(len(paired.plan("screen", "all")["include"]), 24)
        self.assertEqual(len(paired.selected_cases("full", "all")), 25)
        self.assertEqual(len(paired.plan("full", "all")["include"]), 150)
        profile = paired.selected_cases("profile", "all")
        self.assertEqual({item["id"] for item in profile}, paired.SERIAL_PROFILE)
        self.assertEqual(len(paired.plan("profile", "all")["include"]), 12)
        cases = paired.selected_cases("full", "handler-*")
        self.assertEqual({item["handler"] for item in cases}, {"delay-1ms", "post-200"})
        self.assertTrue(all(item["protocol"] == "h2" and item["connections"] == 1
                            and item["streams"] == 20 and not item["tls"] for item in cases))
        self.assertEqual(next(item for item in cases if item["handler"] == "post-200")["request_bytes"], 200)

    def test_pinned_plan_batches_each_case_once_per_slot_and_retries_groups(self):
        for comparison in ("A", "B"):
            with self.subTest(comparison=comparison):
                matrix = paired.plan("full", "all", comparison)["include"]
                self.assertEqual(len(matrix), 48)
                expected = {item["id"] for item in paired.selected_cases("full", "all", comparison)}
                self.assertEqual(len(expected), 25)
                for arch, count in (("x86_64", 4), ("aarch64", 2)):
                    for slot in range(1, count + 1):
                        jobs = [job for job in matrix if job["arch"] == arch and job["slot"] == slot]
                        names = [name for job in jobs for name in job["case"].split(",")]
                        self.assertEqual(len(jobs), 8)
                        self.assertEqual(len(names), 25)
                        self.assertEqual(set(names), expected)
                        for job in jobs:
                            entries = paired.exact_cases("full", comparison, job["case"])
                            self.assertEqual({paired.batch_for(entry) for entry in entries}, {job["group"]})
                            if job["group"] == "mixed":
                                self.assertEqual(len(entries), 1)
                retry = paired.plan("full", "h2-bodies", comparison)["include"]
                self.assertEqual(len(retry), 6)
                self.assertTrue(all(job["group"] == "h2-bodies" for job in retry))
                self.assertEqual(len(retry[0]["case"].split(",")), 4)
                with self.assertRaises(ValueError):
                    paired.exact_cases("full", comparison, "8c-h2-plain,8a-h1-plain-c1-m1")
                with self.assertRaises(ValueError):
                    paired.exact_cases("full", comparison, "8a-h1-plain-c1-m1,8a-h1-plain-c1-m1")
        self.assertEqual({item["id"] for item in paired.selected_cases("profile", "all", "A")},
                         paired.SERIAL_PROFILE)
        self.assertEqual({item["id"] for item in paired.selected_cases("profile", "all", "B")},
                         paired.SERIAL_H1_PROFILE)

    def test_verified_build_rejects_wrong_candidate_or_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build, load = root / "build", root / "load"
            provenance = build / "provenance"
            provenance.mkdir(parents=True)
            (load / "provenance").mkdir(parents=True)
            (load / "bin").mkdir()
            sha = "a" * 40
            source = {"base_sha": paired.BASE, "candidate_sha": sha, "adapter_sha256": "adapter",
                      "candidate_limit": 16, "candidate_serve_sha256": "serve16",
                      "variants": {name: {"serve_sha256": "serve" + name} for name in paired.VARIANTS}}
            (provenance / "source.json").write_text(json.dumps(source))
            (provenance / "rustc.txt").write_text("rustc fixture\n")
            for name, contents in (("Cargo.lock", b"lock"), ("graph-base.txt", b"graph"),
                                   ("count-graph-base.txt", b"count graph")):
                (provenance / name).write_bytes(contents)
            for variant in paired.VARIANTS:
                (provenance / f"graph-{variant}.txt").write_bytes(b"graph")
                (provenance / f"count-graph-{variant}.txt").write_bytes(b"count graph")
            (provenance / "inputs.sha256").write_text("".join(
                f"{digest(provenance / name)}  {provenance / name}\n"
                for name in ("Cargo.lock", "graph-base.txt", "count-graph-base.txt")))
            recorded, timing = [], {}
            for variant in paired.VARIANTS:
                directory = build / "bin" / variant
                directory.mkdir(parents=True)
                for suffix in ("", "-count"):
                    binary = directory / ("server-fulmar" + suffix)
                    binary.write_bytes(elf("x86_64", variant + suffix))
                    recorded.append(f"{digest(binary)}  {binary}\n")
                    if not suffix:
                        timing[variant] = digest(binary)
            (provenance / "binaries.sha256").write_text("".join(recorded))
            (provenance / "timing-sha256.json").write_text(json.dumps(timing))
            h2load = load / "bin/h2load"
            h2load.write_bytes(elf("x86_64", "load"))
            (load / "provenance/binaries.sha256").write_text(f"{digest(h2load)}  {h2load}\n")
            with patch.object(paired, "adapter_digest", return_value="adapter"), \
                 patch.object(paired.run, "command_output", return_value="rustc fixture"):
                _, binaries, result = paired.verify_build(build, load, sha, "x86_64", "full", "16")
                self.assertEqual(set(binaries), set(paired.VARIANTS))
                self.assertEqual(result, h2load.resolve())
                with self.assertRaisesRegex(ValueError, "exact candidate"):
                    paired.verify_build(build, load, sha, "x86_64", "full", "32")
                with self.assertRaisesRegex(ValueError, "exact candidate"):
                    paired.verify_build(build, load, sha, "x86_64", "profile", "32")
                source["candidate_limit"] = 32
                source["candidate_serve_sha256"] = "serve32"
                (provenance / "source.json").write_text(json.dumps(source))
                paired.verify_build(build, load, sha, "x86_64", "profile", "32")
                binaries["16"].write_bytes(b"altered")
                with self.assertRaisesRegex(ValueError, "hash or architecture"):
                    paired.verify_build(build, load, sha, "x86_64", "screen", "16")

    def test_pinned_build_requires_matching_sources_and_binary_hashes(self):
        for comparison, label, changed in (("A", "32", "fulmar-http/src/server/serve.rs"),
                                            ("B", "h1", "fulmar-h1/src/driver/server/core.rs")):
            with self.subTest(comparison=comparison), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                build, load = root / "build", root / "load"
                provenance = build / "provenance"
                provenance.mkdir(parents=True)
                (load / "provenance").mkdir(parents=True)
                (load / "bin").mkdir()
                base, candidate = "a" * 40, "b" * 40
                adapter, harness = "adapter", "e" * 64
                before, after = "c" * 64, "d" * 64
                variants = ("base", label)
                source = {"comparison": comparison, "base_sha": base, "candidate_sha": candidate,
                          "harness_sha": "different-build-revision", "adapter_sha256": adapter,
                          "harness_sha256": harness,
                          "changed_files": {changed: {"base_sha256": before, "candidate_sha256": after}},
                          "variants": {name: {"changed_files": {changed: before if name == "base" else after},
                                              "adapter_sha256": adapter, "harness_sha256": harness}
                                       for name in variants}}
                (provenance / "source.json").write_text(json.dumps(source))
                (provenance / "rustc.txt").write_text("rustc fixture\n")
                for name, contents in (("Cargo.lock", b"lock"), ("graph-base.txt", b"graph"),
                                       ("count-graph-base.txt", b"count graph")):
                    (provenance / name).write_bytes(contents)
                for name in variants:
                    (provenance / f"graph-{name}.txt").write_bytes(b"graph")
                    (provenance / f"count-graph-{name}.txt").write_bytes(b"count graph")
                (provenance / "inputs.sha256").write_text("".join(
                    f"{digest(provenance / name)}  {provenance / name}\n"
                    for name in ("Cargo.lock", "graph-base.txt", "count-graph-base.txt")))
                hashes, timing = [], {}
                for name in variants:
                    directory = build / "bin" / name
                    directory.mkdir(parents=True)
                    for suffix in ("", "-count"):
                        binary = directory / ("server-fulmar" + suffix)
                        binary.write_bytes(elf("x86_64", name + suffix))
                        hashes.append(f"{digest(binary)}  {binary}\n")
                        if not suffix:
                            timing[name] = digest(binary)
                (provenance / "binaries.sha256").write_text("".join(hashes))
                (provenance / "timing-sha256.json").write_text(json.dumps(timing))
                h2load = load / "bin/h2load"
                h2load.write_bytes(elf("x86_64", "load"))
                (load / "provenance/binaries.sha256").write_text(f"{digest(h2load)}  {h2load}\n")
                with patch.object(paired, "adapter_digest", return_value=adapter), \
                     patch.object(paired.run, "command_output", return_value="rustc fixture"):
                    _, bins, _ = paired.verify_build(build, load, candidate, "x86_64", "full", "32", comparison, base)
                    self.assertEqual(set(bins), set(variants))
                    with self.assertRaisesRegex(ValueError, "commits"):
                        paired.verify_build(build, load, candidate, "x86_64", "full", "32", comparison, "0" * 40)
                    source["variants"][label]["changed_files"][changed] = "0" * 64
                    (provenance / "source.json").write_text(json.dumps(source))
                    with self.assertRaisesRegex(ValueError, "prepared source"):
                        paired.verify_build(build, load, candidate, "x86_64", "full", "32", comparison, base)

    def test_batch_preserves_case_outputs_and_continues_after_failure(self):
        chosen = paired.exact_cases("full", "A", "8a-h1-plain-c1-m1,8a-h1-plain-c32-m1")
        calls = []

        def fake_run(case, mode, variants, binaries, fixture, cpus, h2load, shaping, out, raw, machine, rounds):
            calls.append((case["id"], out, raw, tuple(variants), rounds))
            if len(calls) == 1:
                raise RuntimeError("synthetic failure")
            paired.full.save(out / "paired.json", {"finished": True})
            return {"failures": [], "summary": {"complete": True}}

        with tempfile.TemporaryDirectory() as tmp, patch.object(paired, "case_run", side_effect=fake_run):
            root = Path(tmp)
            failed = paired.execute_cases(chosen, "full", "A", ["base", "32"], {}, {}, {}, root / "h2load",
                                          root / "compact", root / "raw", {"slot": "x86_64-1"}, 5)
            self.assertTrue(failed)
            self.assertEqual(len(calls), 2)
            for ident, compact, raw, variants, rounds in calls:
                self.assertEqual(compact, root / "compact" / ident)
                self.assertEqual(raw, root / "raw" / ident)
                self.assertEqual(variants, ("base", "32"))
                self.assertEqual(rounds, 5)
            marker = json.loads((root / "compact" / chosen[0]["id"] / "infrastructure.json").read_text())
            self.assertEqual(marker["case"], chosen[0]["id"])
            self.assertTrue((root / "compact" / chosen[1]["id"] / "paired.json").is_file())

    def test_paired_rounds_rotate_and_incomplete_results_do_not_rank(self):
        case = next(item for item in paired.selected_cases("screen", "all") if item["connections"] == 1)
        calls = []

        def measure(variant, binary, case, fixture, cpus, out, requests, rate, h2load, shaping):
            calls.append((variant, rate, requests))
            elapsed = 1_000_000_000
            completed = max(2000, requests)
            cpu = {"base": 100_000_000, "16": 55_000_000, "32": 57_000_000, "64": 59_000_000}[variant]
            sample = {"completed": completed, "elapsed_ns": elapsed, "user_ns": cpu, "sys_ns": cpu,
                      "errors": 0, "response_bytes": 400, "application_protocol": paired.full.expected_protocol(case),
                      "cpu_ns_per_exchange": 2 * cpu / completed, "rps": completed * 1e9 / elapsed,
                      "p50_us": 20 if rate else None, "p99_us": 40 if rate else None}
            return {"status": 200}, sample, None

        def profile(variant, *args):
            return {"variant": variant, "status": "ok", "futex_per_exchange": 0.01}

        with tempfile.TemporaryDirectory() as tmp, patch.object(paired, "measure", side_effect=measure), \
             patch.object(paired, "profile", side_effect=profile):
            root = Path(tmp)
            binaries = {name: root / name / "server-fulmar" for name in paired.VARIANTS}
            record = paired.case_run(case, "screen", list(paired.VARIANTS), binaries, {}, {}, root / "h2load",
                                     None, root / "out", root / "raw", {}, 5)
            self.assertTrue(record["finished"])
            self.assertTrue(record["summary"]["complete"])
            self.assertEqual(record["summary"]["comparisons"]["16"]["paired_cpu_ratio"]["median"], 0.55)
            self.assertTrue(record["summary"]["comparisons"]["16"]["forty_percent_cpu_reduction"])
            self.assertTrue(record["summary"]["comparisons"]["16"]["futex_below_0_05"])
            for mode in ("saturated", "fixed"):
                order = [[entry["variant"] for entry in record["rounds"]
                          if entry["mode"] == mode and entry["round"] == number] for number in range(1, 6)]
                self.assertGreater(len({tuple(value) for value in order}), 1)
            record["rounds"][0]["valid"] = False
            self.assertFalse(paired.summarize(record)["complete"])

    def test_futex_counts_include_new_wait_variants(self):
        result = {"status": "ok", "completed": 1000,
                  "syscalls": {"futex": {"calls": 10}, "futex_waitv": {"calls": 5}}}
        self.assertEqual(paired.futex_per_exchange(result), 0.015)
        self.assertIsNone(paired.futex_per_exchange({"status": "failed"}))

    def test_whole_callgrind_retains_every_nonzero_function(self):
        rows = ([(f"function_{n}", n + 1) for n in range(130)] + [("tokio::inbox", 1000),
                ("tokio::worker::notify", 10), ("tokio::reactor::park", 10),
                ("tokio::task::schedule", 10), ("zero", 0)])
        total = sum(count for _, count in rows)
        text = "events: Ir\nsummary: {}\n".format(total)
        text += "".join(f"fn={name}\n1 {count}\n" for name, count in rows)
        text += f"totals: {total}\n"
        content = text.encode()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "callgrind.42.1.gz"
            with gzip.open(source, "wb") as stream:
                stream.write(content)
            diagnostic = {"status": "ok", "completed": 20, "total_ir": total, "artifact_dir": str(root),
                          "callgrind_sources": [{"path": source.name, "sha256": hashlib.sha256(content).hexdigest()}]}
            with patch.object(paired.socket_profile, "demangle", side_effect=lambda names: {n: n for n in names}) as demangle:
                summary = paired.whole_callgrind(diagnostic, root / "all.json.gz")
            with gzip.open(root / "all.json.gz", "rt") as stream:
                data = json.load(stream)
            self.assertEqual(summary["status"], "ok")
            self.assertEqual(summary["functions"], 134)
            self.assertEqual([len(call.args[0]) for call in demangle.call_args_list], [128, 6])
            self.assertEqual(data["total_ir"], total)
            self.assertEqual(data["self_ir_per_exchange"], total / 20)
            self.assertEqual(data["functions"][0]["name"], "tokio::inbox")
            self.assertEqual(data["functions"][0]["self_ir_per_exchange"], 50)
            self.assertEqual(data["matched_function_counts"], {"inbox": 1, "tokio-notification": 1,
                                                                "reactor-parking": 1, "tokio-scheduling": 2})
            diagnostic["callgrind_sources"][0]["sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "hash differs"):
                paired.whole_callgrind(diagnostic, root / "bad.json.gz")

    def test_whole_callgrind_resolves_other_mangled_names(self):
        content = b"events: Ir\nsummary: 100\nfn=_ZN3foo3barEv\n1 100\ntotals: 100\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "callgrind.42.1"
            source.write_bytes(content)
            diagnostic = {"status": "ok", "completed": 10, "total_ir": 100, "artifact_dir": str(root),
                          "callgrind_sources": [{"path": source.name, "sha256": hashlib.sha256(content).hexdigest()}]}
            with patch.object(paired.socket_profile, "demangle", side_effect=lambda names: {n: n for n in names}), \
                 patch.object(paired.shutil, "which", return_value="c++filt"), \
                 patch.object(paired.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="foo::bar()\n")):
                summary = paired.whole_callgrind(diagnostic, root / "all.json.gz")
            with gzip.open(root / "all.json.gz", "rt") as stream:
                data = json.load(stream)
            self.assertEqual(summary["unresolved_symbols"], 0)
            self.assertEqual(data["functions"][0]["name"], "foo::bar()")

    def test_serial_profile_is_unranked_and_fails_missing_evidence(self):
        case = paired.selected_cases("profile", "all")[0]
        calls = []
        def fake_profile(variant, binary, case, fixture, cpus, raw, h2load, shaping, metric, **kwargs):
            calls.append((variant, metric))
            return {"variant": variant, "status": "ok", "futex_per_exchange": 0.01}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binaries = {name: root / name / "server-fulmar" for name in ("base", "32")}
            with patch.object(paired, "profile", side_effect=fake_profile), \
                 patch.object(paired, "whole_callgrind", return_value={"status": "ok"}), \
                 patch.object(paired, "measure", side_effect=AssertionError("timing must not run")), \
                 patch.object(paired, "allocation", side_effect=AssertionError("allocation must not run")):
                record = paired.serial_profile(case, ["base", "32"], binaries, {}, {}, root / "h2load",
                                               root / "out", root / "raw", {})
            self.assertTrue(record["finished"])
            self.assertFalse(record["ranked"])
            self.assertNotIn("rounds", record)
            self.assertFalse(record["failures"])
            self.assertEqual(calls, [("base", "strace"), ("base", "callgrind"),
                                     ("32", "strace"), ("32", "callgrind")])
            with patch.object(paired, "profile", return_value={"status": "failed", "reason": "unavailable"}):
                failed = paired.serial_profile(case, ["base", "32"], binaries, {}, {}, root / "h2load",
                                               root / "failed-out", root / "failed-raw", {})
            self.assertEqual(len(failed["failures"]), 4)
            self.assertTrue(all(item["error"] == "unavailable" for item in failed["failures"]))


if __name__ == "__main__":
    unittest.main()
