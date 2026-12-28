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

    def test_pinned_pairs_overlay_existing_harness_and_hash_each_changed_file(self):
        for comparison, label, changed in (
                ("A", "32", [paired.SERVE.as_posix(), "fulmar-proto/src/mux.rs",
                             "fulmar-proto/tests/loom_mux.rs"]),
                ("B", "h1", ["fulmar-h1/src/driver/server/core.rs",
                              "fulmar-h1/src/driver/server/tests/new.rs"])):
            with self.subTest(comparison=comparison), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                base, candidate, harness = (root / name for name in ("base", "candidate", "harness"))
                for checkout in (base, candidate):
                    (checkout / paired.ADAPTER).mkdir(parents=True)
                    (checkout / paired.ADAPTER / "old.txt").write_text("old overlay")
                for name in changed:
                    for checkout in (base, candidate):
                        path = checkout / name
                        path.parent.mkdir(parents=True, exist_ok=True)
                        if name.endswith(("loom_mux.rs", "new.rs")) and checkout == base:
                            continue
                        path.write_text("const H2_READY_LIMIT: usize = 32;\n" if name == paired.SERVE.as_posix()
                                        and checkout == candidate else checkout.name + "\n")
                for name in ("server-fulmar", "server-common"):
                    directory = harness / paired.ADAPTER / name
                    directory.mkdir(parents=True)
                    (directory / "Cargo.toml").write_text("[workspace]\n")
                base_sha, candidate_sha = "a" * 40, "b" * 40

                def fake_git(directory, *args):
                    if args[:2] == ("rev-parse", "HEAD"):
                        return base_sha if directory == base else candidate_sha if directory == candidate else "c" * 40
                    if args[0] == "diff":
                        return "\n".join(changed)
                    if args[0] == "status":
                        return ""
                    raise AssertionError(args)

                with patch.object(paired, "git", side_effect=fake_git):
                    result = paired.prepare_pinned(base, candidate, harness, root / "prepared",
                                                   base_sha, candidate_sha, comparison)
                self.assertEqual(result["comparison"], comparison)
                self.assertEqual(set(result["variants"]), {"base", label})
                self.assertEqual(set(result["changed_files"]), set(changed))
                for name in changed:
                    self.assertEqual(result["changed_files"][name]["candidate_sha256"],
                                     paired.file_digest(candidate, name))
                    for variant, checkout in (("base", base), (label, candidate)):
                        self.assertEqual(result["variants"][variant]["changed_files"][name],
                                         paired.file_digest(checkout, name))
                self.assertIsNone(result["changed_files"][changed[-1]]["base_sha256"])
                for variant in ("base", label):
                    overlay = root / "prepared" / variant / paired.ADAPTER
                    self.assertFalse((overlay / "old.txt").exists())
                    self.assertEqual(paired.tree_digest(overlay), result["harness_sha256"])
                self.assertTrue((candidate / paired.ADAPTER / "old.txt").exists())

    def test_pinned_scope_rejects_unapproved_and_loom_files(self):
        serve = paired.SERVE.as_posix()
        core = "fulmar-h1/src/driver/server/core.rs"
        self.assertTrue(paired.changed_allowed("A", [serve, "fulmar-proto/src/mux/tests.rs"]))
        self.assertFalse(paired.changed_allowed("A", [serve, core]))
        self.assertFalse(paired.changed_allowed("A", ["fulmar-proto/src/mux.rs"]))
        self.assertTrue(paired.changed_allowed("B", [core, "fulmar-h1/src/driver/server/tests/driver.rs"]))
        self.assertFalse(paired.changed_allowed("B", [core, "fulmar-h1/src/driver/server/tests/loom.rs"]))
        self.assertFalse(paired.changed_allowed("B", [core, "fulmar-h1/src/driver/server/tests/nested/x.rs"]))


if __name__ == "__main__":
    unittest.main()
