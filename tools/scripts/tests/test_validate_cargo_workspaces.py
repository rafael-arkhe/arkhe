"""Unit tests for tools/scripts/validate_cargo_workspaces.py."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import validate_cargo_workspaces as validator  # noqa: E402


class ValidateCargoWorkspacesTest(unittest.TestCase):
    def _write_files(self, root: Path, files: dict[str, str]) -> None:
        for rel, content in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")

    def test_valid_workspace_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_files(
                root,
                {
                    "Cargo.toml": '[workspace]\nmembers = ["crates/*"]\nexclude = ["crates/ignored"]\n',
                    "Cargo.lock": 'version = 4\n\n[[package]]\nname = "crate-a"\nversion = "0.1.0"\n',
                    "crates/a/Cargo.toml": '[package]\nname = "crate-a"\nversion = "0.1.0"\n',
                    "crates/ignored/Cargo.toml": '[package]\nname = "crate-a"\nversion = "0.1.0"\n',
                },
            )
            errors, manifests, workspaces = validator.validate_repository(
                root,
                run_cargo_metadata=False,
                check_lockfile=True,
            )
            self.assertEqual(errors, [])
            self.assertEqual(manifests, 3)
            self.assertEqual(workspaces, 1)

    def test_duplicate_toml_key_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_files(
                root,
                {
                    "Cargo.toml": '[workspace]\nmembers = ["crates/a"]\n',
                    "crates/a/Cargo.toml": (
                        '[package]\nname = "crate-a"\nversion = "0.1.0"\n'
                        '[features]\nzk-prover = []\nzk-prover = ["full"]\n'
                    ),
                },
            )
            errors, _, _ = validator.validate_repository(root, run_cargo_metadata=False)
            self.assertTrue(errors)
            self.assertIn("invalid TOML syntax or duplicate key", errors[0])

    def test_missing_workspace_member_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_files(
                root,
                {
                    "Cargo.toml": '[workspace]\nmembers = ["crates/a", "crates/deleted"]\n',
                    "crates/a/Cargo.toml": '[package]\nname = "crate-a"\nversion = "0.1.0"\n',
                },
            )
            errors, _, _ = validator.validate_repository(root, run_cargo_metadata=False)
            self.assertTrue(errors)
            self.assertIn("crates/deleted", errors[0])

    def test_duplicate_package_name_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_files(
                root,
                {
                    "Cargo.toml": '[workspace]\nmembers = ["crates/a", "crates/b"]\n',
                    "crates/a/Cargo.toml": '[package]\nname = "dup-crate"\nversion = "0.1.0"\n',
                    "crates/b/Cargo.toml": '[package]\nname = "dup-crate"\nversion = "0.1.0"\n',
                },
            )
            errors, _, _ = validator.validate_repository(root, run_cargo_metadata=False)
            self.assertTrue(errors)
            self.assertIn("duplicate workspace package name", errors[0])

    def test_duplicate_lockfile_entry_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_files(
                root,
                {
                    "Cargo.toml": '[workspace]\nmembers = ["crates/a"]\n',
                    "Cargo.lock": (
                        "version = 4\n\n"
                        '[[package]]\nname = "crate-a"\nversion = "0.1.0"\n\n'
                        '[[package]]\nname = "crate-a"\nversion = "0.1.0"\n'
                    ),
                    "crates/a/Cargo.toml": '[package]\nname = "crate-a"\nversion = "0.1.0"\n',
                },
            )
            errors, _, _ = validator.validate_repository(
                root,
                run_cargo_metadata=False,
                check_lockfile=True,
            )
            self.assertTrue(errors)
            self.assertIn("duplicate [[package]] entry", errors[0])

    def test_cargo_metadata_invocation_and_uniqueness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_files(
                root,
                {
                    "Cargo.toml": '[workspace]\nmembers = ["crates/a"]\n',
                    "crates/a/Cargo.toml": '[package]\nname = "crate-a"\nversion = "0.1.0"\n',
                },
            )
            fake_proc = mock.Mock(
                returncode=0,
                stdout=json.dumps({"packages": [{"name": "crate-a"}]}),
                stderr="",
            )
            with mock.patch.object(validator.subprocess, "run", return_value=fake_proc) as run_mock:
                errors, _, _ = validator.validate_repository(
                    root,
                    run_cargo_metadata=True,
                    locked=True,
                )
            self.assertEqual(errors, [])
            called_cmd = run_mock.call_args[0][0]
            self.assertEqual(
                called_cmd[:5], ["cargo", "metadata", "--no-deps", "--format-version", "1"]
            )
            self.assertIn("--locked", called_cmd)


if __name__ == "__main__":
    unittest.main()
