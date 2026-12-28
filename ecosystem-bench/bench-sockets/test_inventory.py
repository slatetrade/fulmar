import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inventory


SAMPLE_CALLGRIND = """# callgrind format
version: 1
positions: line
events: Ir
summary: 300

fn=(1) caller_a
10 100
cfn=(2) callee_x
calls=5 20
10 120

fn=(3) caller_b
15 80
cfn=(2)
calls=3 20
15 60

fn=(2)
20 120

totals: 300
"""

SAMPLE_ARM64_SKEW = SAMPLE_CALLGRIND.replace("summary: 300", "summary: 296")


class InventoryTests(unittest.TestCase):
    def test_parse_callgrind_preserves_callers_and_excludes_call_edges_from_self(self):
        parsed = inventory.parse_callgrind_with_callers(SAMPLE_CALLGRIND)
        self.assertEqual(parsed["total_ir"], 300)
        self.assertEqual(parsed["delta_ir"], 0)
        self.assertEqual(parsed["self_ir"], {"caller_a": 100, "caller_b": 80, "callee_x": 120})
        self.assertEqual(sum(parsed["self_ir"].values()), 300)
        self.assertEqual(parsed["callers"]["callee_x"]["caller_a"], [5, 120])
        self.assertEqual(parsed["callers"]["callee_x"]["caller_b"], [3, 60])

    def test_parse_callgrind_accepts_small_arm64_summary_skew(self):
        parsed = inventory.parse_callgrind_with_callers(SAMPLE_ARM64_SKEW)
        self.assertEqual(parsed["total_ir"], 300)
        self.assertEqual(parsed["summary_ir"], 296)
        self.assertEqual(parsed["delta_ir"], 4)

    def test_parse_callgrind_rejects_large_skew(self):
        bad = SAMPLE_CALLGRIND.replace("summary: 300", "summary: 200")
        with self.assertRaises(ValueError):
            inventory.parse_callgrind_with_callers(bad)
        parsed = inventory.parse_callgrind_with_callers(bad, max_summary_skew=100)
        self.assertEqual(parsed["delta_ir"], 100)

    def test_diff_dhat_strips_aslr_addresses_and_isolates_delta(self):
        low = {
            "dhatFileVersion": 2,
            "ftbl": [
                "0x1000: malloc (vg_replace_malloc.c:446)",
                "0x2000: foo::bar (server.rs:42)",
                "0x3000: startup::init (main.rs:10)",
            ],
            "pps": [
                {"tb": 6400, "tbk": 100, "fs": [0, 1]},
                {"tb": 1024, "tbk": 1, "fs": [0, 2]},
            ],
        }
        high = {
            "dhatFileVersion": 2,
            "ftbl": [
                "0x9000: malloc (vg_replace_malloc.c:446)",
                "0xA000: foo::bar (server.rs:42)",
                "0xB000: startup::init (main.rs:10)",
            ],
            "pps": [
                {"tb": 70400, "tbk": 1100, "fs": [0, 1]},
                {"tb": 1024, "tbk": 1, "fs": [0, 2]},
            ],
        }
        diff = inventory.diff_dhat(low, high, 1000)
        self.assertEqual(diff["delta_total_blocks"], 1000)
        self.assertEqual(diff["delta_total_bytes"], 64000)
        self.assertAlmostEqual(diff["delta_blocks_per_exchange"], 1.0)
        self.assertEqual(len(diff["sites"]), 1)
        self.assertEqual(diff["sites"][0]["bytes_per_block"], 64.0)
        self.assertEqual(diff["sites"][0]["stack"][1], "foo::bar (server.rs:42)")

    def test_summarize_timing_computes_user_and_sys_per_exchange(self):
        rounds = [
            {"contender": "fulmar", "valid": True, "completed": 1000,
             "user_ns": 3_000_000, "sys_ns": 1_000_000,
             "cpu_ns_per_exchange": 4000.0, "rps": 250000.0},
            {"contender": "ntex", "valid": True, "completed": 1000,
             "user_ns": 1_500_000, "sys_ns": 500_000,
             "cpu_ns_per_exchange": 2000.0, "rps": 500000.0},
        ]
        summary = inventory.summarize_timing(rounds, ("fulmar", "ntex"))
        self.assertAlmostEqual(summary["fulmar"]["user_ns_per_exchange"]["median"], 3000.0)
        self.assertAlmostEqual(summary["fulmar"]["sys_ns_per_exchange"]["median"], 1000.0)
        self.assertAlmostEqual(summary["fulmar_over_ntex_cpu"], 2.0)


if __name__ == "__main__":
    unittest.main()
