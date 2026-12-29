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

    def test_tonic_0_12_mismatched_tonic_build_and_prost_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_files(
                root,
                {
                    "Cargo.toml": '[workspace]\nmembers = ["crates/a"]\n',
                    "crates/a/Cargo.toml": (
                        '[package]\nname = "crate-a"\nversion = "0.1.0"\n'
                        '[dependencies]\ntonic = { version = "0.12", features = ["tls"] }\n'
                        'prost = "0.14"\n'
                        '[build-dependencies]\ntonic-build = "0.14"\n'
                    ),
                },
            )
            errors, _, _ = validator.validate_repository(root, run_cargo_metadata=False)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("tonic/tonic-build version mismatch" in err for err in errors))
            self.assertTrue(any("tonic/prost version mismatch" in err for err in errors))

    def test_tonic_0_12_aligned_tonic_build_and_prost_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_files(
                root,
                {
                    "Cargo.toml": '[workspace]\nmembers = ["crates/a"]\n',
                    "crates/a/Cargo.toml": (
                        '[package]\nname = "crate-a"\nversion = "0.1.0"\n'
                        '[dependencies]\ntonic = { version = "0.12", features = ["tls"] }\n'
                        'prost = "0.13"\n'
                        '[build-dependencies]\ntonic-build = "0.12"\n'
                        '[dev-dependencies]\nprost = "0.13"\n'
                    ),
                },
            )
            errors, _, _ = validator.validate_repository(root, run_cargo_metadata=False)
            self.assertEqual(errors, [])

    def test_repo_tonic_prost_version_parity(self) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        root_manifest = repo_root / "Cargo.toml"
        root_data, parse_err = validator.parse_toml_file(root_manifest, repo_root)
        self.assertIsNone(parse_err)
        self.assertIsNotNone(root_data)
        ws_deps = (
            root_data.get("workspace", {}).get("dependencies")
            if isinstance(root_data, dict) and isinstance(root_data.get("workspace"), dict)
            else None
        )
        parity_errors: list[str] = []
        for manifest in validator.iter_cargo_manifests(repo_root):
            data, err = validator.parse_toml_file(manifest, repo_root)
            self.assertIsNone(err)
            if isinstance(data, dict):
                parity_errors.extend(
                    validator.validate_tonic_prost_parity(
                        manifest,
                        data,
                        repo_root,
                        workspace_deps=ws_deps if isinstance(ws_deps, dict) else None,
                    )
                )
        self.assertEqual(
            parity_errors,
            [],
            msg="Divergencia tonic/tonic-build/prost detectada nos manifestos:\n"
            + "\n".join(parity_errors),
        )


if __name__ == "__main__":
    unittest.main()
