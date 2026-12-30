"""Unit tests for tools/scripts/validate_cargo_workspaces.py."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import tomllib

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

    def test_cargo_metadata_rejects_template_placeholder_stderr(self) -> None:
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
                stderr=(
                    "error: invalid character `{` in package name: `{{project-name}}`, "
                    "the first character must be a Unicode XID start character"
                ),
            )
            with mock.patch.object(validator.subprocess, "run", return_value=fake_proc):
                errors, _, _ = validator.validate_repository(
                    root,
                    run_cargo_metadata=True,
                    locked=True,
                )
            self.assertEqual(len(errors), 1)
            self.assertIn("invalid template package name", errors[0])

    def test_arkhe_chain_pin_converged_post_liquid_template_fix(self) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        obsolete_pre_liquid_rev = "d792d8093628cef84e9e736d8f5b7ddffd7f0ed8"
        expected_git_url = "https://github.com/rafael-arkhe/arkhe-chain"

        root_manifest = tomllib.loads((repo_root / "Cargo.toml").read_text(encoding="utf-8"))
        ws_deps = root_manifest["workspace"]["dependencies"]
        verifier_manifest = tomllib.loads(
            (repo_root / "safe-core-monorepo/verifier-workspace/Cargo.toml").read_text(
                encoding="utf-8"
            )
        )
        verifier_deps = verifier_manifest["dependencies"]

        pinned_revs: dict[str, str] = {}
        for dep_name in ("arkhe-federation-proto", "arkhe-l10n", "arkhe-runtime-client"):
            spec = ws_deps.get(dep_name)
            self.assertIsInstance(spec, dict, f"Cargo.toml: {dep_name} deve ser tabela git")
            self.assertEqual(spec.get("git"), expected_git_url)
            rev = spec.get("rev")
            self.assertIsInstance(rev, str)
            pinned_revs[f"Cargo.toml:{dep_name}"] = rev

        verifier_spec = verifier_deps.get("arkhe-l10n")
        self.assertIsInstance(
            verifier_spec,
            dict,
            "safe-core-monorepo/verifier-workspace/Cargo.toml: arkhe-l10n deve ser tabela git",
        )
        self.assertEqual(verifier_spec.get("git"), expected_git_url)
        verifier_rev = verifier_spec.get("rev")
        self.assertIsInstance(verifier_rev, str)
        pinned_revs["safe-core-monorepo/verifier-workspace/Cargo.toml:arkhe-l10n"] = verifier_rev

        unique_revs = set(pinned_revs.values())
        self.assertEqual(
            len(unique_revs),
            1,
            f"Pins de rafael-arkhe/arkhe-chain devem convergir em um único SHA: {pinned_revs}",
        )
        active_rev = next(iter(unique_revs))
        self.assertRegex(
            active_rev,
            re.compile(r"^[0-9a-f]{40}$"),
            f"Pin de rafael-arkhe/arkhe-chain deve ser SHA completo de 40 hex: {active_rev!r}",
        )
        self.assertNotEqual(
            active_rev,
            obsolete_pre_liquid_rev,
            "Pin de rafael-arkhe/arkhe-chain ainda aponta para SHA pré-0b2ebaa37 "
            "(templates/rust-crate/Cargo.toml com {{project-name}})",
        )

        lock_text = (repo_root / "Cargo.lock").read_text(encoding="utf-8")
        self.assertNotIn(
            obsolete_pre_liquid_rev,
            lock_text,
            "Cargo.lock não deve conter referências ao SHA obsoleto pré-0b2ebaa37",
        )
        expected_lock_source = f'source = "git+{expected_git_url}?rev={active_rev}#{active_rev}"'
        self.assertIn(
            expected_lock_source,
            lock_text,
            f"Cargo.lock deve registrar {expected_lock_source}",
        )

    def test_cargo_metadata_locked_has_no_template_placeholder_error(self) -> None:
        if shutil.which("cargo") is None:
            self.skipTest("cargo não disponível no ambiente")

        repo_root = Path(__file__).resolve().parents[3]
        proc = subprocess.run(
            ["cargo", "metadata", "--locked", "--format-version", "1", "--offline"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotIn(
            "{{project-name}}",
            proc.stderr,
            f"cargo metadata --locked emitiu erro de template Cargo.toml:\n{proc.stderr}",
        )
        self.assertNotIn(
            "invalid character `{` in package name",
            proc.stderr,
            f"cargo metadata --locked emitiu erro de pacote inválido:\n{proc.stderr}",
        )
        if proc.returncode != 0:
            if "offline" in proc.stderr.lower() or "failed to get" in proc.stderr.lower():
                self.skipTest(
                    "cache Cargo offline indisponível neste ambiente para cargo metadata --locked"
                )
            self.fail(f"cargo metadata --locked falhou (exit {proc.returncode}):\n{proc.stderr}")


if __name__ == "__main__":
    unittest.main()
