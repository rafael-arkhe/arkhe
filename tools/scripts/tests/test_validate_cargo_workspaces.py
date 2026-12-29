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

    def test_tonic_prost_0_14_unified_contract(self) -> None:
        import tomllib

        repo_root = SCRIPTS_DIR.parent.parent
        root_manifest = tomllib.loads((repo_root / "Cargo.toml").read_text(encoding="utf-8"))
        ws_deps = root_manifest["workspace"]["dependencies"]

        for dep in ("prost", "tonic", "tonic-prost", "tonic-prost-build"):
            spec = ws_deps.get(dep)
            version = spec["version"] if isinstance(spec, dict) else spec
            self.assertEqual(
                version,
                "0.14",
                f"root [workspace.dependencies].{dep} deve fixar contrato unificado 0.14",
            )

        migrated_crates = (
            ("safe-core-monorepo/crates/arkhe-evidence-client", True),
            ("safe-core-monorepo/crates/arkhe-evidence-service", False),
            ("safe-core-monorepo/crates/arkhe-agi-daemon", True),
        )
        for rel_dir, has_build_rs in migrated_crates:
            crate_dir = repo_root / rel_dir
            manifest = tomllib.loads((crate_dir / "Cargo.toml").read_text(encoding="utf-8"))
            deps = manifest.get("dependencies", {})
            dev_deps = manifest.get("dev-dependencies", {})
            build_deps = manifest.get("build-dependencies", {})

            tonic_spec = deps.get("tonic")
            self.assertIsInstance(tonic_spec, dict, f"{rel_dir}: tonic deve herdar do workspace")
            self.assertTrue(
                tonic_spec.get("workspace"),
                f"{rel_dir}: tonic deve usar workspace = true (0.14)",
            )
            self.assertNotIn(
                "tls",
                tonic_spec.get("features", []),
                f"{rel_dir}: feature legada `tls` do tonic 0.12 deve ser migrada para `tls-ring`",
            )

            prost_spec = deps.get("prost") or dev_deps.get("prost")
            self.assertIsInstance(prost_spec, dict, f"{rel_dir}: prost deve herdar do workspace")
            self.assertTrue(
                prost_spec.get("workspace"),
                f"{rel_dir}: prost deve usar workspace = true (0.14)",
            )

            self.assertNotIn(
                "tonic-build",
                build_deps,
                f"{rel_dir}: tonic-build deve ser substituído por tonic-prost-build",
            )
            if has_build_rs:
                tonic_prost_spec = deps.get("tonic-prost")
                self.assertIsInstance(
                    tonic_prost_spec,
                    dict,
                    f"{rel_dir}: tonic-prost deve herdar do workspace",
                )
                self.assertTrue(
                    tonic_prost_spec.get("workspace"),
                    f"{rel_dir}: tonic-prost deve usar workspace = true (0.14)",
                )
                build_spec = build_deps.get("tonic-prost-build")
                self.assertIsInstance(
                    build_spec,
                    dict,
                    f"{rel_dir}: tonic-prost-build deve herdar do workspace",
                )
                self.assertTrue(
                    build_spec.get("workspace"),
                    f"{rel_dir}: tonic-prost-build deve usar workspace = true (0.14)",
                )
                build_rs = (crate_dir / "build.rs").read_text(encoding="utf-8")
                self.assertIn(
                    "tonic_prost_build::configure()",
                    build_rs,
                    f"{rel_dir}/build.rs deve chamar tonic_prost_build::configure()",
                )
                self.assertNotIn(
                    "tonic_build::configure()",
                    build_rs,
                    f"{rel_dir}/build.rs não deve chamar tonic_build::configure()",
                )


if __name__ == "__main__":
    unittest.main()
