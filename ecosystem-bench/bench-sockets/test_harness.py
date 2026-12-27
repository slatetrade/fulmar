"""Small checks for suite 8 selection, diagnostics and artifact validation."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import cases
import diagnostics
import full
import provenance


class Harness(unittest.TestCase):
    def test_matrix_and_worker_series(self):
        entries = cases.cases()
        self.assertEqual(len(entries), 65)
        self.assertEqual(len(cases.plan("suite8")["include"]), 126)
        self.assertLess(len(cases.plan("suite8")["include"]), 256)
        self.assertEqual(len(cases.select(entries, "8a-h2-tls-c32-m100")), 1)
        for protocol in ("h1", "h2"):
            for tls in (False, True):
                series = [entry for entry in entries if entry["row"] == "8f"
                          and entry["protocol"] == protocol and entry["tls"] == tls]
                self.assertEqual({entry["workers"] for entry in series}, set(range(1, 9)))
                self.assertEqual(len({cases.group(entry) for entry in series}), 1)

    def test_each_client_family_rotates(self):
        entries = [(name, "async", None) for name in ("fulmar", "hyper", "reqwest", "curl")]
        entries += [(name, "blocking", None) for name in ("fulmar-blocking", "ureq", "curl-blocking")]
        sequences = [full.rotated_order(entries, number) for number in range(1, 6)]
        for family in ("async", "blocking"):
            orders = [tuple(item[0] for item in order if item[1] == family) for order in sequences]
            self.assertGreater(len(set(orders)), 1)
        self.assertNotEqual(sequences[0][0][1], sequences[1][0][1])

    def test_profile_boundary_and_cpu_resolution(self):
        self.assertFalse(full.needs_profile(95, 100))
        self.assertTrue(full.needs_profile(95.001, 100))
        self.assertTrue(full.needs_profile(100, 100))
        self.assertTrue(full.needs_profile(105, 100))
        before = {"1": {"user_ticks": 10, "sys_ticks": 5, "start_ticks": 1}}
        after = {"1": {"user_ticks": 12, "sys_ticks": 6, "start_ticks": 1}}
        self.assertEqual(full.cpu_delta(before, after),
                         (2_000_000_000 // full.TICK, 1_000_000_000 // full.TICK))
        with self.assertRaises(RuntimeError):
            full.cpu_delta(before, {**after, "2": after["1"]})
        self.assertFalse(full.valid_sample({"errors": 1, "elapsed_ns": 1_000_000_000,
                                            "user_ns": 1_000_000_000, "sys_ns": 0})[0])

    def test_h2load_protocol_is_checked(self):
        for case, protocol in [({"protocol": "h1", "tls": False}, "http/1.1"),
                               ({"protocol": "h2", "tls": False}, "h2c"),
                               ({"protocol": "h2", "tls": True}, "h2")]:
            self.assertEqual(full.verify_protocol(f"Application protocol: {protocol}\n", case), protocol)
            with self.assertRaises(ValueError):
                full.verify_protocol("Application protocol: wrong\n", case)

    def test_nghttpd_post_and_unsupported_protocols(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "nghttpd").touch()
            h2 = next(c for c in cases.cases() if c["id"] == "8d-h2-plain-post")
            _, active, omissions = full.contenders_for(h2, root)
            self.assertIn("nghttpd", [entry[0] for entry in active])
            self.assertNotIn("nghttpd", [entry["contender"] for entry in omissions])
            h1 = next(c for c in cases.cases() if c["id"] == "8d-h1-plain-post")
            _, active, omissions = full.contenders_for(h1, root)
            self.assertNotIn("nghttpd", [entry[0] for entry in active])
            self.assertIn("nghttpd", [entry["contender"] for entry in omissions])

    def test_profiler_configs(self):
        root = Path("/tmp/fixture")
        fixture = {key: root / key for key in ("root", "www", "cert", "key", "ca", "openssl_conf")}
        fixture["root"] = root
        cpus = {"allowed": [0, 1], "server": [0], "load": [1]}
        by_id = {entry["id"]: entry for entry in cases.cases()}
        h2 = by_id["8a-h2-tls-c32-m100"]
        config = diagnostics.config("strace", "fulmar", "server", root / "server", h2, fixture,
                                    cpus, root / "h2load", 12345)
        self.assertGreaterEqual(config["expected_completed"], 2 * 32 * 100)
        self.assertEqual(config["target_cpus"], [0])
        self.assertEqual(config["load_cpus"], [1])
        idle = by_id["8b-h2-plain"]
        config = diagnostics.config("strace", "fulmar", "server", root / "server", idle, fixture,
                                    cpus, root / "h2load", 12345)
        self.assertEqual(config["setup_command"][-2:], ["--count", "1000"])

    def test_reuse_rejects_changed_sources_and_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            required = ("server-fulmar", "server-hyper", "client-fulmar", "client-hyper", "nginx")
            for name in required:
                artifact = root / f"sockets-ubuntu-24.04--{name}"
                (artifact / "bin").mkdir(parents=True)
                (artifact / "provenance").mkdir()
                binary = artifact / "bin" / name
                binary.write_bytes(name.encode())
                digest = hashlib.sha256(binary.read_bytes()).hexdigest()
                (artifact / "provenance" / "binaries.sha256").write_text(f"{digest}  {name}\n")
                metadata = {"program": name, "source_fingerprint": "one", "branch": "bench/branch",
                            "repository": "owner/repo", "runner_arch": "X64", "rustc": "rustc"}
                (artifact / "provenance" / "build.json").write_text(json.dumps(metadata))
            with patch.object(provenance, "fingerprint", return_value="one"):
                self.assertEqual(set(provenance.verify(root, "ubuntu-24.04", "bench/branch", "owner/repo", "rustc")), set(required))
                (root / "sockets-ubuntu-24.04--nginx" / "bin" / "nginx").write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    provenance.verify(root, "ubuntu-24.04", "bench/branch", "owner/repo", "rustc")
            with patch.object(provenance, "fingerprint", return_value="different"):
                with self.assertRaises(ValueError):
                    provenance.verify(root, "ubuntu-24.04", "bench/branch", "owner/repo", "rustc")


if __name__ == "__main__":
    unittest.main()
