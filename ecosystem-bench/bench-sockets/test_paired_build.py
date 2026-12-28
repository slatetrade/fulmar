"""Synthetic checks for isolated paired benchmark source preparation."""

import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("paired_build", Path(__file__).with_name("paired-build.py"))
paired = importlib.util.module_from_spec(spec)
spec.loader.exec_module(paired)


class PairedBuild(unittest.TestCase):
    def test_only_one_supported_limit_is_replaced(self):
        for original in (16, 32, 64):
            source = f"before\nconst H2_READY_LIMIT: usize = {original};\nafter\n"
            for target in (16, 32, 64):
                self.assertEqual(paired.rewrite_limit(source, target),
                                 f"before\nconst H2_READY_LIMIT: usize = {target};\nafter\n")
        for invalid in ("", "const H2_READY_LIMIT: usize = 15;",
                        "const H2_READY_LIMIT: usize = 16;\nconst H2_READY_LIMIT: usize = 16;\n"):
            with self.assertRaises(ValueError):
                paired.rewrite_limit(invalid, 16)

    def test_preparation_preserves_baseline_and_identical_adapter(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base, candidate, harness = (root / name for name in ("base", "candidate", "harness"))
            for checkout in (base, candidate):
                (checkout / paired.SERVE).parent.mkdir(parents=True)
            (base / paired.SERVE).write_text("baseline\n")
            original = "candidate\nconst H2_READY_LIMIT: usize = 32;\n"
            (candidate / paired.SERVE).write_text(original)
            for name in ("server-fulmar", "server-common"):
                directory = harness / paired.ADAPTER / name
                directory.mkdir(parents=True)
                (directory / "Cargo.toml").write_text("[workspace]\n")
            sha = "b" * 40

            def fake_git(directory, *args):
                if args[:2] == ("rev-parse", "HEAD"):
                    return paired.BASE if directory == base else sha if directory == candidate else "c" * 40
                if args[0] == "diff":
                    return paired.SERVE.as_posix()
                if args[0] == "status":
                    return ""
                raise AssertionError(args)

            with patch.object(paired, "git", side_effect=fake_git):
                info = paired.prepare(base, candidate, harness, root / "prepared", sha)
            self.assertEqual(info["candidate_limit"], 32)
            self.assertEqual(info["candidate_serve_sha256"], info["variants"]["32"]["serve_sha256"])
            self.assertEqual((root / "prepared/base" / paired.SERVE).read_text(), "baseline\n")
            for limit in (16, 32, 64):
                directory = root / "prepared" / str(limit)
                self.assertEqual((directory / paired.SERVE).read_text(), paired.rewrite_limit(original, limit))
                self.assertEqual(paired.adapter_digest(directory), info["adapter_sha256"])
            self.assertEqual((candidate / paired.SERVE).read_text(), original)


if __name__ == "__main__":
    unittest.main()
