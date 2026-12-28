"""Synthetic checks for paired benchmark planning and result handling."""

import hashlib
import json
from pathlib import Path
import tempfile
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
        cases = paired.selected_cases("full", "handler-*")
        self.assertEqual({item["handler"] for item in cases}, {"delay-1ms", "post-200"})
        self.assertTrue(all(item["protocol"] == "h2" and item["connections"] == 1
                            and item["streams"] == 20 and not item["tls"] for item in cases))
        self.assertEqual(next(item for item in cases if item["handler"] == "post-200")["request_bytes"], 200)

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
                binaries["16"].write_bytes(b"altered")
                with self.assertRaisesRegex(ValueError, "hash or architecture"):
                    paired.verify_build(build, load, sha, "x86_64", "screen", "16")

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


if __name__ == "__main__":
    unittest.main()
