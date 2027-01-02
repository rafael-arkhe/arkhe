#!/usr/bin/env python3
"""Unit tests for tools/scripts/audit_guardrails.py."""

from __future__ import annotations

import ast
import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_guardrails as audit  # noqa: E402


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class TestAuditGuardrailsCargoAndConflicts(unittest.TestCase):
    def test_valid_workspace_and_optional_feature_deps_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "Cargo.toml",
                '[workspace]\nmembers = ["crates/*"]\nexclude = ["crates/excluded"]\n',
            )
            _write(
                root / "crates" / "alpha" / "Cargo.toml",
                "\n".join(
                    [
                        "[package]",
                        'name = "alpha"',
                        'version = "0.1.0"',
                        "",
                        "[dependencies]",
                        'serde = { version = "1.0", optional = true }',
                        "",
                        "[build-dependencies]",
                        'cc = { version = "1.0", optional = true }',
                        "",
                        "[target.'cfg(not(target_arch = \"wasm32\"))'.dependencies]",
                        'risc0-binfmt = { version = "3.0.6", optional = true }',
                        "",
                        "[features]",
                        'full = ["dep:serde", "dep:cc", "dep:risc0-binfmt"]',
                        "",
                    ]
                ),
            )
            _write(
                root / "crates" / "excluded" / "Cargo.toml",
                '[package]\nname = "alpha"\nversion = "0.1.0"\n',
            )

            findings = audit.validate_cargo_toml_files(root)
            self.assertEqual(findings, [])
            self.assertEqual(audit.validate_conflict_markers(root), [])

    def test_rejects_duplicate_toml_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "Cargo.toml",
                "\n".join(
                    [
                        "[package]",
                        'name = "dup-key-crate"',
                        'version = "0.1.0"',
                        "",
                        "[features]",
                        'zk-prover = ["dep:foo"]',
                        'zk-prover = ["dep:bar"]',
                        "",
                    ]
                ),
            )

            findings = audit.validate_cargo_toml_files(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].category, "toml-preflight")
            self.assertEqual(findings[0].file, "Cargo.toml")
            self.assertEqual(findings[0].line, 7)

    def test_rejects_missing_workspace_member_and_unmatched_glob(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "Cargo.toml",
                "\n".join(
                    [
                        "[workspace]",
                        "members = [",
                        '    "crates/existing",',
                        '    "crates/deleted-crate",',
                        '    "nonexistent/*",',
                        "]",
                        "",
                    ]
                ),
            )
            _write(
                root / "crates" / "existing" / "Cargo.toml",
                '[package]\nname = "existing"\nversion = "0.1.0"\n',
            )

            findings = audit.validate_cargo_toml_files(root)
            self.assertEqual(len(findings), 2)
            self.assertEqual(findings[0].file, "Cargo.toml")
            self.assertEqual(findings[0].line, 4)
            self.assertIn("crates/deleted-crate", findings[0].message)
            self.assertEqual(findings[1].file, "Cargo.toml")
            self.assertEqual(findings[1].line, 5)
            self.assertIn("nonexistent/*", findings[1].message)

    def test_rejects_duplicate_workspace_package_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "Cargo.toml",
                '[workspace]\nmembers = ["crates/one", "crates/two"]\n',
            )
            _write(
                root / "crates" / "one" / "Cargo.toml",
                '[package]\nname = "shared-name"\nversion = "0.1.0"\n',
            )
            _write(
                root / "crates" / "two" / "Cargo.toml",
                '[package]\nname = "shared-name"\nversion = "0.1.0"\n',
            )

            findings = audit.validate_cargo_toml_files(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].category, "toml-preflight")
            self.assertEqual(findings[0].file, "crates/two/Cargo.toml")
            self.assertIn("shared-name", findings[0].message)

    def test_rejects_dangling_and_non_optional_dep_feature_references(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "Cargo.toml",
                "\n".join(
                    [
                        "[package]",
                        'name = "bad-features"',
                        'version = "0.1.0"',
                        "",
                        "[dependencies]",
                        'required-dep = "1.0"',
                        'optional-dep = { version = "1.0", optional = true }',
                        "",
                        "[features]",
                        'good = ["dep:optional-dep"]',
                        'bad-missing = ["dep:risc0-binfmt"]',
                        'bad-non-optional = ["dep:required-dep"]',
                        "",
                    ]
                ),
            )

            findings = audit.validate_cargo_toml_files(root)
            self.assertEqual(len(findings), 2)
            self.assertEqual(findings[0].file, "Cargo.toml")
            self.assertEqual(findings[0].line, 11)
            self.assertIn("dep:risc0-binfmt", findings[0].message)
            self.assertEqual(findings[1].file, "Cargo.toml")
            self.assertEqual(findings[1].line, 12)
            self.assertIn("dep:required-dep", findings[1].message)

    def test_rejects_unresolved_git_conflict_markers(self) -> None:
        left = "<" * 7
        base = "|" * 7
        mid = "=" * 7
        right = ">" * 7
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "src" / "lib.rs",
                "\n".join(
                    [
                        "fn main() {",
                        f"{left} HEAD",
                        "    let a = 1;",
                        f"{base} base",
                        "    let a = 0;",
                        f"{mid}",
                        "    let a = 2;",
                        f"{right} feature",
                        "}",
                        "",
                    ]
                ),
            )
            # Binary file containing NUL byte should be skipped.
            (root / "blob.bin").write_bytes(b"\x00" + (left + " HEAD\n").encode("utf-8"))

            findings = audit.validate_conflict_markers(root)
            self.assertEqual(len(findings), 4)
            self.assertEqual([f.line for f in findings], [2, 4, 6, 8])
            self.assertTrue(all(f.category == "conflict-markers" for f in findings))
            self.assertTrue(all(f.file == "src/lib.rs" for f in findings))

    def test_main_emits_report_json_with_conflict_marker_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "Cargo.toml",
                '[package]\nname = "clean"\nversion = "0.1.0"\n',
            )
            report_path = root / "out" / "report.json"

            rc = audit.main(
                [
                    "--repo-root",
                    str(root),
                    "--validate-precommit",
                    "false",
                    "--enforce-sha-pins",
                    "false",
                    "--validate-agents-jobs",
                    "false",
                    "--validate-pr-template",
                    "false",
                    "--validate-ci-parity",
                    "false",
                    "--report-out",
                    str(report_path),
                ]
            )
            self.assertEqual(rc, 0)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "pass")
            self.assertTrue(report["checks"]["validate_toml"])
            self.assertTrue(report["checks"]["validate_conflict_markers"])

    def test_rejects_stale_patch_version_in_cargo_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "safe-core-monorepo" / "crates" / "arkhe-pqc-core" / "Cargo.toml",
                '[package]\nname = "arkhe-pqc-core"\nversion = "0.2.0"\n',
            )
            _write(
                root / "safe-core-monorepo" / "crates" / "arkhe-mmr" / "Cargo.toml",
                '[package]\nname = "arkhe-mmr"\nversion = "0.3.0"\n',
            )
            _write(
                root / "verification" / "arkhe-proof-release" / "Cargo.toml",
                "\n".join(
                    [
                        "[package]",
                        'name = "arkhe-proof-release"',
                        'version = "0.1.0"',
                        "",
                        '[patch."https://github.com/rafael-arkhe/arkhe"]',
                        'arkhe-pqc-core = { path = "../../safe-core-monorepo/crates/arkhe-pqc-core" }',
                        'arkhe-mmr = { path = "../../safe-core-monorepo/crates/arkhe-mmr" }',
                        "",
                    ]
                ),
            )
            lock_path = root / "verification" / "arkhe-proof-release" / "Cargo.lock"
            _write(
                lock_path,
                "\n".join(
                    [
                        "version = 4",
                        "",
                        "[[package]]",
                        'name = "arkhe-mmr"',
                        'version = "0.2.0"',
                        'source = "git+https://github.com/rafael-arkhe/arkhe?rev=04dacb30#04dacb30"',
                        "",
                        "[[package]]",
                        'name = "arkhe-pqc-core"',
                        'version = "0.1.0"',
                        "",
                    ]
                ),
            )

            findings = audit.validate_cargo_patch_lockfiles(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].category, "toml-preflight")
            self.assertEqual(findings[0].file, "verification/arkhe-proof-release/Cargo.lock")
            self.assertEqual(findings[0].line, 10)
            self.assertIn("arkhe-pqc-core", findings[0].message)
            self.assertIn("0.1.0", findings[0].message)
            self.assertIn("0.2.0", findings[0].message)

            rc_stale = audit.main(
                [
                    "--repo-root",
                    str(root),
                    "--validate-precommit",
                    "false",
                    "--enforce-sha-pins",
                    "false",
                    "--validate-agents-jobs",
                    "false",
                    "--validate-pr-template",
                    "false",
                    "--validate-ci-parity",
                    "false",
                    "--validate-lint-coverage",
                    "false",
                ]
            )
            self.assertEqual(rc_stale, 1)

            # Updating Cargo.lock to 0.2.0 clears the finding while keeping unused git patch skipped.
            _write(
                lock_path,
                lock_path.read_text(encoding="utf-8").replace(
                    'version = "0.1.0"', 'version = "0.2.0"'
                ),
            )
            self.assertEqual(audit.validate_cargo_patch_lockfiles(root), [])

            rc_aligned = audit.main(
                [
                    "--repo-root",
                    str(root),
                    "--validate-precommit",
                    "false",
                    "--enforce-sha-pins",
                    "false",
                    "--validate-agents-jobs",
                    "false",
                    "--validate-pr-template",
                    "false",
                    "--validate-ci-parity",
                    "false",
                    "--validate-lint-coverage",
                    "false",
                ]
            )
            self.assertEqual(rc_aligned, 0)

    def test_rejects_duplicate_yaml_key_in_workflow_with_block(self) -> None:
        hub_sha = "82d2ff76c551d7d1caf29adddf77fe1c1bdc9634"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_path = root / ".github" / "workflows" / "ptbr-governance.yml"
            _write(
                wf_path,
                "\n".join(
                    [
                        "name: pt-BR Governance",
                        "on: [pull_request]",
                        "permissions:",
                        "  contents: read",
                        "jobs:",
                        "  ptbr-guard:",
                        f"    uses: rafael-arkhe/arkhe/.github/workflows/reusable-ptbr-guard.yml@{hub_sha} # main",
                        "    with:",
                        f"      glossary_ref: {hub_sha}",
                        "      baseline_path: .github/ptbr-baseline.json",
                        "      config_path: .github/ptbr-guard.json",
                        f"      glossary_ref: {hub_sha}",
                        "      artifact_name: ptbr-governance-report-demo",
                        "",
                    ]
                ),
            )

            findings = audit.validate_workflow_duplicate_keys(root, ".github/workflows")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].category, "yaml-duplicate-key")
            self.assertEqual(findings[0].file, ".github/workflows/ptbr-governance.yml")
            self.assertEqual(findings[0].line, 12)
            self.assertIn("glossary_ref", findings[0].message)
            self.assertIn("linha 9", findings[0].message)

            report_path = root / "report.json"
            rc_dup = audit.main(
                [
                    "--repo-root",
                    str(root),
                    "--validate-precommit",
                    "false",
                    "--enforce-sha-pins",
                    "false",
                    "--validate-agents-jobs",
                    "false",
                    "--validate-pr-template",
                    "false",
                    "--validate-toml",
                    "false",
                    "--validate-ci-parity",
                    "false",
                    "--validate-lint-coverage",
                    "false",
                    "--report-out",
                    str(report_path),
                ]
            )
            self.assertEqual(rc_dup, 1)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "fail")
            self.assertEqual(report["finding_count"], 1)
            self.assertEqual(report["findings"][0]["category"], "yaml-duplicate-key")

            # Removing the duplicate key clears the finding.
            _write(
                wf_path,
                "\n".join(
                    [
                        "name: pt-BR Governance",
                        "on: [pull_request]",
                        "permissions:",
                        "  contents: read",
                        "jobs:",
                        "  ptbr-guard:",
                        f"    uses: rafael-arkhe/arkhe/.github/workflows/reusable-ptbr-guard.yml@{hub_sha} # main",
                        "    with:",
                        "      baseline_path: .github/ptbr-baseline.json",
                        "      config_path: .github/ptbr-guard.json",
                        f"      glossary_ref: {hub_sha}",
                        "      artifact_name: ptbr-governance-report-demo",
                        "",
                    ]
                ),
            )
            self.assertEqual(audit.validate_workflow_duplicate_keys(root, ".github/workflows"), [])
            rc_clean = audit.main(
                [
                    "--repo-root",
                    str(root),
                    "--validate-precommit",
                    "false",
                    "--enforce-sha-pins",
                    "false",
                    "--validate-agents-jobs",
                    "false",
                    "--validate-pr-template",
                    "false",
                    "--validate-toml",
                    "false",
                    "--validate-ci-parity",
                    "false",
                    "--validate-lint-coverage",
                    "false",
                ]
            )
            self.assertEqual(rc_clean, 0)


class TestAuditGuardrailsCiLocalParity(unittest.TestCase):
    def _setup_repo(
        self,
        root: Path,
        *,
        workflow_yaml: str,
        precommit_yaml: str,
        agents_md: str,
        scripts: tuple[str, ...] = ("scripts/check_sample_guard.py",),
    ) -> None:
        for script_rel in scripts:
            _write(root / script_rel, "#!/usr/bin/env python3\nprint('ok')\n")
        _write(root / ".github" / "workflows" / "ci.yml", workflow_yaml)
        _write(root / ".pre-commit-config.yaml", precommit_yaml)
        _write(root / "AGENTS.md", agents_md)

    def test_ci_local_parity_passes_when_registered_and_documented(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._setup_repo(
                root,
                workflow_yaml=(
                    "name: CI\n"
                    "jobs:\n"
                    "  guard:\n"
                    "    steps:\n"
                    "      - run: python3 scripts/check_sample_guard.py --repo-root .\n"
                ),
                precommit_yaml=(
                    "repos:\n"
                    "  - repo: local\n"
                    "    hooks:\n"
                    "      - id: sample-guard\n"
                    "        name: Sample guard\n"
                    "        entry: python3 scripts/check_sample_guard.py --repo-root .\n"
                    "        language: system\n"
                    "        pass_filenames: false\n"
                ),
                agents_md=(
                    "# AGENTS.md\n\n"
                    "```bash\n"
                    "python3 scripts/check_sample_guard.py --repo-root .\n"
                    "```\n"
                ),
            )

            findings = audit.validate_ci_local_parity(
                root,
                ".github/workflows",
                ".pre-commit-config.yaml",
                "AGENTS.md",
            )
            self.assertEqual(findings, [])

    def test_ci_local_parity_fails_when_missing_from_precommit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._setup_repo(
                root,
                workflow_yaml=(
                    "name: CI\n"
                    "jobs:\n"
                    "  guard:\n"
                    "    steps:\n"
                    "      - run: python3 scripts/check_sample_guard.py\n"
                ),
                precommit_yaml="repos:\n  - repo: local\n    hooks: []\n",
                agents_md="Execute `python3 scripts/check_sample_guard.py`.\n",
            )

            findings = audit.validate_ci_local_parity(
                root,
                ".github/workflows",
                ".pre-commit-config.yaml",
                "AGENTS.md",
            )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].category, "ci-parity")
            self.assertEqual(findings[0].file, ".github/workflows/ci.yml")
            self.assertIn(".pre-commit-config.yaml", findings[0].message)
            self.assertIn("scripts/check_sample_guard.py", findings[0].message)

    def test_ci_local_parity_fails_when_missing_from_agents_md(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._setup_repo(
                root,
                workflow_yaml=(
                    "name: CI\n"
                    "jobs:\n"
                    "  guard:\n"
                    "    steps:\n"
                    "      - run: python3 scripts/check_sample_guard.py\n"
                ),
                precommit_yaml=(
                    "repos:\n"
                    "  - repo: local\n"
                    "    hooks:\n"
                    "      - id: sample-guard\n"
                    "        name: Sample guard\n"
                    "        entry: python3 scripts/check_sample_guard.py\n"
                    "        language: system\n"
                    "        pass_filenames: false\n"
                ),
                agents_md="# AGENTS.md\n\nSem referência ao script.\n",
            )

            findings = audit.validate_ci_local_parity(
                root,
                ".github/workflows",
                ".pre-commit-config.yaml",
                "AGENTS.md",
            )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].category, "ci-parity")
            self.assertEqual(findings[0].file, ".github/workflows/ci.yml")
            self.assertIn("AGENTS.md", findings[0].message)
            self.assertIn("scripts/check_sample_guard.py", findings[0].message)

    def test_ci_local_parity_fails_main_when_both_hook_and_agents_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._setup_repo(
                root,
                workflow_yaml=(
                    "name: CI\n"
                    "jobs:\n"
                    "  guard:\n"
                    "    steps:\n"
                    "      - run: python3 tools/scripts/check_missing_guard.py\n"
                ),
                precommit_yaml="repos:\n  - repo: local\n    hooks: []\n",
                agents_md="# AGENTS.md\n",
                scripts=("tools/scripts/check_missing_guard.py",),
            )
            report_path = root / "report.json"

            rc = audit.main(
                [
                    "--repo-root",
                    str(root),
                    "--validate-precommit",
                    "false",
                    "--enforce-sha-pins",
                    "false",
                    "--validate-agents-jobs",
                    "false",
                    "--validate-pr-template",
                    "false",
                    "--validate-toml",
                    "false",
                    "--validate-ci-parity",
                    "true",
                    "--validate-lint-coverage",
                    "false",
                    "--report-out",
                    str(report_path),
                ]
            )
            self.assertEqual(rc, 1)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "fail")
            self.assertEqual(report["finding_count"], 2)
            self.assertTrue(all(f["category"] == "ci-parity" for f in report["findings"]))

    def test_discover_ignores_dynamic_and_nonexistent_invocations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._setup_repo(
                root,
                workflow_yaml=(
                    "name: CI\n"
                    "jobs:\n"
                    "  guard:\n"
                    "    steps:\n"
                    "      - run: python3 scripts/check_dynamic.py --output /tmp/out.json\n"
                    "      - run: python3 scripts/check_dynamic.py --base ${{ github.base_ref }}\n"
                    "      - run: python3 scripts/check_nonexistent.py\n"
                ),
                precommit_yaml="repos:\n  - repo: local\n    hooks: []\n",
                agents_md="# AGENTS.md\n",
                scripts=("scripts/check_dynamic.py",),
            )

            discovered = audit.discover_ci_python_guardrails(root, ".github/workflows")
            self.assertEqual(discovered, {})


class TestMakefileLocalPipelineContract(unittest.TestCase):
    """Contract test for the canonical 7-stage local pipeline in Makefile."""

    REQUIRED_STAGES: tuple[str, ...] = (
        "validate",
        "compile",
        "test",
        "package",
        "verify",
        "install",
    )

    @staticmethod
    def _parse_makefile(makefile_path: Path) -> tuple[set[str], dict[str, tuple[str, list[str]]]]:
        raw_lines = makefile_path.read_text(encoding="utf-8").splitlines()
        logical_lines: list[str] = []
        buf = ""
        for line in raw_lines:
            if line.startswith("\t"):
                if buf:
                    logical_lines.append(buf)
                    buf = ""
                logical_lines.append(line)
                continue
            if line.rstrip().endswith("\\"):
                buf += line.rstrip()[:-1] + " "
            else:
                if buf:
                    logical_lines.append(buf + line)
                    buf = ""
                else:
                    logical_lines.append(line)
        if buf:
            logical_lines.append(buf)

        phony: set[str] = set()
        targets: dict[str, tuple[str, list[str]]] = {}
        current_target: str | None = None

        for line in logical_lines:
            if not line or line.lstrip().startswith("#"):
                continue
            if line.startswith("\t"):
                if current_target is not None:
                    targets[current_target][1].append(line.strip())
                continue
            if line.startswith(".PHONY:"):
                phony.update(line.split(":", 1)[1].split())
                current_target = None
                continue
            if ":" in line and not line.startswith((" ", "\t")):
                lhs, rhs = line.split(":", 1)
                if "=" in lhs:
                    current_target = None
                    continue
                target_name = lhs.strip()
                targets[target_name] = (rhs.strip(), [])
                current_target = target_name
            else:
                current_target = None

        return phony, targets

    def test_makefile_declares_and_wires_seven_stage_local_pipeline(self) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        makefile_path = repo_root / "Makefile"
        self.assertTrue(makefile_path.is_file(), "Makefile raiz ausente.")

        phony, targets = self._parse_makefile(makefile_path)
        expected_targets = (*self.REQUIRED_STAGES, "pipeline-local")

        for name in expected_targets:
            self.assertIn(name, phony, f"Alvo '{name}' ausente em .PHONY do Makefile.")
            self.assertIn(name, targets, f"Alvo '{name}' não definido no Makefile.")

        self.assertEqual(
            targets["pipeline-local"][0].split(),
            list(self.REQUIRED_STAGES),
            "pipeline-local deve orquestrar validate compile test package verify install em ordem.",
        )

        def _combined(target: str) -> str:
            prereqs, recipe = targets[target]
            return "\n".join([prereqs, *recipe])

        validate_text = _combined("validate")
        for token in (
            "preflight",
            "ruff",
            "check",
            "ci_supply_chain_guard.py",
            "workflow_permissions_guard.py",
            "validate_workflows.py",
            "check_workflow_hygiene.py",
            "audit_guardrails.py",
        ):
            self.assertIn(token, validate_text, f"Estágio 'validate' deve incluir '{token}'.")

        compile_text = _combined("compile")
        for token in ("$(SAFETY_LIB)", "$(SAFETY_SHARED_LIB)", "safety-check-headers"):
            self.assertIn(token, compile_text, f"Estágio 'compile' deve incluir '{token}'.")

        test_text = _combined("test")
        for token in ("test-safety", "pytest"):
            self.assertIn(token, test_text, f"Estágio 'test' deve incluir '{token}'.")

        self.assertIn(
            "test-safety-hardening",
            _combined("package"),
            "Estágio 'package' deve incluir 'test-safety-hardening'.",
        )

        verify_text = _combined("verify")
        for token in ("test-safety-asan", "test-safety-fuzz"):
            self.assertIn(token, verify_text, f"Estágio 'verify' deve incluir '{token}'.")

        self.assertIn(
            "bootstrap",
            _combined("install"),
            "Estágio 'install' deve incluir 'bootstrap'.",
        )


class TestWorkflowPermissionsGuardPersistCredentials(unittest.TestCase):
    def test_checkout_without_persist_credentials_false_fails_rc1(self) -> None:
        import workflow_permissions_guard as wpg

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / ".github" / "workflows" / "ci.yml",
                "\n".join(
                    [
                        "name: CI",
                        "on: [push, pull_request]",
                        "permissions:",
                        "  contents: read",
                        "jobs:",
                        "  test:",
                        "    runs-on: ubuntu-latest",
                        "    steps:",
                        "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                        "      - run: echo test",
                        "",
                    ]
                ),
            )
            rc = wpg.main(["--repo-root", str(root)])
            self.assertEqual(rc, 1)
            _, violations = wpg.audit_repository(root)
            self.assertEqual(len(violations), 1)
            self.assertEqual(violations[0].rule, "checkout-persist-credentials")
            self.assertEqual(violations[0].job, "test")

    def test_checkout_with_persist_credentials_false_passes(self) -> None:
        import workflow_permissions_guard as wpg

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / ".github" / "workflows" / "ci.yml",
                "\n".join(
                    [
                        "name: CI",
                        "on: [push, pull_request]",
                        "permissions:",
                        "  contents: read",
                        "jobs:",
                        "  test:",
                        "    runs-on: ubuntu-latest",
                        "    steps:",
                        "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                        "        with:",
                        "          persist-credentials: false",
                        "      - run: echo test",
                        "",
                    ]
                ),
            )
            self.assertEqual(wpg.main(["--repo-root", str(root)]), 0)

    def test_allowlist_requires_both_contents_write_and_git_push(self) -> None:
        import workflow_permissions_guard as wpg

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / ".github" / "workflows" / "sync.yml",
                "\n".join(
                    [
                        "name: Sync",
                        "on: workflow_dispatch",
                        "permissions:",
                        "  contents: read",
                        "jobs:",
                        "  push-job:",
                        "    runs-on: ubuntu-latest",
                        "    permissions:",
                        "      contents: write",
                        "    steps:",
                        "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                        "      - run: git push origin main",
                        "",
                    ]
                ),
            )
            self.assertEqual(wpg.main(["--repo-root", str(root)]), 0)

            _write(
                root / ".github" / "workflows" / "sync.yml",
                "\n".join(
                    [
                        "name: Sync",
                        "on: workflow_dispatch",
                        "permissions:",
                        "  contents: read",
                        "jobs:",
                        "  write-no-push:",
                        "    runs-on: ubuntu-latest",
                        "    permissions:",
                        "      contents: write",
                        "    steps:",
                        "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                        "      - run: echo no push here",
                        "",
                    ]
                ),
            )
            self.assertEqual(wpg.main(["--repo-root", str(root)]), 1)


class TestAuditGuardrailsPrTemplate(unittest.TestCase):
    def test_rejects_missing_empty_and_malformed_pr_template_markers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing = audit.validate_pr_template(root)
            self.assertEqual(len(missing), 1)
            self.assertEqual(missing[0].category, "pr-template")

            tpl = root / ".github" / "PULL_REQUEST_TEMPLATE.md"
            _write(tpl, "   \n")
            empty = audit.validate_pr_template(root)
            self.assertEqual(len(empty), 1)
            self.assertIn("vazio", empty[0].message)

            _write(
                tpl,
                f"{audit.PR_TEMPLATE_DECISION_BLOCK_END}\n{audit.PR_TEMPLATE_DECISION_BLOCK_START}\n",
            )
            reordered = audit.validate_pr_template(root)
            self.assertEqual(len(reordered), 1)
            self.assertIn("fora de ordem", reordered[0].message)

            _write(
                tpl,
                f"{audit.PR_TEMPLATE_DECISION_BLOCK_START}\n\n{audit.PR_TEMPLATE_DECISION_BLOCK_END}\n",
            )
            blank_block = audit.validate_pr_template(root)
            self.assertEqual(len(blank_block), 1)
            self.assertIn("vazio", blank_block[0].message)

    def test_real_repo_pr_template_passes_audit(self) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        self.assertEqual(audit.validate_pr_template(repo_root), [])


class TestAuditGuardrailsArchitectureGuardPinDrift(unittest.TestCase):
    OLD_SHA = "e25af7784dfcd2479c47d7306f4a9f99d8ae2c69"
    NEW_SHA = "6182cec2129092184e1d110f814b6178bb3439a3"

    def _write_guard_workflow(
        self,
        root: Path,
        *,
        uses_sha: str,
        registry_ref: str,
        registry_ref_comment: str = "",
    ) -> None:
        comment_suffix = f" {registry_ref_comment}" if registry_ref_comment else ""
        _write(
            root / ".github" / "workflows" / "architecture-registry-guard.yml",
            "\n".join(
                [
                    "name: Guarda do Registro Arquitetural Canônico",
                    "on: [push, pull_request]",
                    "permissions:",
                    "  contents: read",
                    "jobs:",
                    "  canonical-registry-guard:",
                    f"    uses: rafael-arkhe/arkhe-chain/.github/workflows/reusable-architecture-guard.yml@{uses_sha}",
                    "    with:",
                    "      repo: rafael-arkhe/arkhe",
                    f"      registry_ref: {registry_ref}{comment_suffix}",
                    "",
                ]
            ),
        )

    def test_rejects_cargo_rev_diverging_from_architecture_guard_registry_ref(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_guard_workflow(
                root,
                uses_sha=self.OLD_SHA,
                registry_ref=self.OLD_SHA,
            )
            _write(
                root / "Cargo.toml",
                "\n".join(
                    [
                        "[workspace]",
                        'members = ["crates/demo"]',
                        "",
                        "[workspace.dependencies]",
                        f'arkhe-strict-json = {{ git = "https://github.com/rafael-arkhe/arkhe-chain", rev = "{self.NEW_SHA}" }}',
                        "",
                    ]
                ),
            )
            _write(
                root / "crates" / "demo" / "Cargo.toml",
                "\n".join(
                    [
                        "[package]",
                        'name = "demo"',
                        'version = "0.1.0"',
                        "",
                        "[dependencies]",
                        f'arkhe-l10n = {{ git = "https://github.com/rafael-arkhe/arkhe-chain.git", rev = "{self.NEW_SHA}" }}',
                        "",
                    ]
                ),
            )

            findings = audit.validate_architecture_guard_pin_drift(root, ".github/workflows")
            self.assertEqual(len(findings), 2)
            self.assertTrue(all(f.category == "architecture-guard-pin-drift" for f in findings))
            self.assertEqual([f.file for f in findings], ["Cargo.toml", "crates/demo/Cargo.toml"])
            self.assertEqual(findings[0].line, 5)
            self.assertIn(self.OLD_SHA, findings[0].message)
            self.assertIn(self.NEW_SHA, findings[0].message)
            self.assertIn("arkhe-strict-json", findings[0].message)

            report_path = root / "report.json"
            rc = audit.main(
                [
                    "--repo-root",
                    str(root),
                    "--validate-precommit",
                    "false",
                    "--enforce-sha-pins",
                    "false",
                    "--validate-agents-jobs",
                    "false",
                    "--validate-pr-template",
                    "false",
                    "--validate-toml",
                    "false",
                    "--validate-ci-parity",
                    "false",
                    "--validate-lint-coverage",
                    "false",
                    "--validate-workflow-yaml",
                    "false",
                    "--report-out",
                    str(report_path),
                ]
            )
            self.assertEqual(rc, 1)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "fail")
            self.assertTrue(report["checks"]["validate_architecture_guard_pins"])
            self.assertEqual(report["finding_count"], 2)
            self.assertTrue(
                all(f["category"] == "architecture-guard-pin-drift" for f in report["findings"])
            )

    def test_rejects_uses_and_registry_ref_mismatch_and_empty_justification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_guard_workflow(
                root,
                uses_sha=self.NEW_SHA,
                registry_ref=self.OLD_SHA,
                registry_ref_comment="# architecture-guard-pin-drift-allow:   ",
            )
            _write(
                root / "Cargo.toml",
                "\n".join(
                    [
                        "[package]",
                        'name = "demo"',
                        'version = "0.1.0"',
                        "",
                        "[dependencies]",
                        f'arkhe-l10n = {{ git = "https://github.com/rafael-arkhe/arkhe-chain", rev = "{self.NEW_SHA}" }} # architecture-guard-pin-drift-allow:',
                        "",
                    ]
                ),
            )

            findings = audit.validate_architecture_guard_pin_drift(root, ".github/workflows")
            self.assertEqual(len(findings), 2)
            self.assertTrue(all(f.category == "architecture-guard-pin-drift" for f in findings))

    def test_allows_aligned_pins_and_explicit_non_empty_justification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_guard_workflow(
                root,
                uses_sha=self.NEW_SHA,
                registry_ref=self.NEW_SHA,
            )
            _write(
                root / "Cargo.toml",
                "\n".join(
                    [
                        "[workspace]",
                        'members = ["crates/demo"]',
                        "",
                        "[workspace.dependencies]",
                        f'arkhe-strict-json = {{ git = "https://github.com/rafael-arkhe/arkhe-chain", rev = "{self.NEW_SHA}" }}',
                        "",
                    ]
                ),
            )
            _write(
                root / "crates" / "demo" / "Cargo.toml",
                '[package]\nname = "demo"\nversion = "0.1.0"\n',
            )
            self.assertEqual(
                audit.validate_architecture_guard_pin_drift(root, ".github/workflows"),
                [],
            )

            # Explicit non-empty justification allows intentional divergence.
            self._write_guard_workflow(
                root,
                uses_sha=self.OLD_SHA,
                registry_ref=self.OLD_SHA,
                registry_ref_comment="# architecture-guard-pin-drift-allow: hotfix temporario aguardando PR #999",
            )
            self.assertEqual(
                audit.validate_architecture_guard_pin_drift(root, ".github/workflows"),
                [],
            )

    def test_ignores_repos_without_reusable_architecture_guard_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / ".github" / "workflows" / "architecture-registry-guard.yml",
                "name: Canonical Repo Guard\non: [push]\njobs:\n  local:\n    runs-on: ubuntu-latest\n",
            )
            _write(
                root / "Cargo.toml",
                '[package]\nname = "canonical"\nversion = "0.1.0"\n',
            )
            self.assertEqual(
                audit.validate_architecture_guard_pin_drift(root, ".github/workflows"),
                [],
            )

    def test_real_repo_architecture_guard_pins_aligned(self) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        self.assertEqual(
            audit.validate_architecture_guard_pin_drift(repo_root, ".github/workflows"),
            [],
        )


class TestValidatorRegexFullmatchGuardrail(unittest.TestCase):
    """Guarda estático AST proibindo `*_RE.match(...)` com âncora `$` em validadores de digest/ID."""

    DIGEST_ID_NAME_TOKENS: frozenset[str] = frozenset(
        {
            "HEX",
            "HEX40",
            "HEX64",
            "SHA",
            "SHA40",
            "SHA256",
            "HASH",
            "DIGEST",
            "ID",
            "DATE",
        }
    )

    @classmethod
    def _is_digest_or_id_regex_name(cls, var_name: str) -> bool:
        upper = var_name.upper()
        if not upper.endswith("_RE"):
            return False
        tokens = set(upper.split("_"))
        return bool(tokens & cls.DIGEST_ID_NAME_TOKENS)

    @staticmethod
    def _pattern_ends_with_unescaped_dollar(pattern: str) -> bool:
        if not pattern.endswith("$") or pattern.endswith(r"\Z"):
            return False
        backslashes = 0
        idx = len(pattern) - 2
        while idx >= 0 and pattern[idx] == "\\":
            backslashes += 1
            idx -= 1
        return backslashes % 2 == 0

    @classmethod
    def _find_dollar_anchored_match_in_validators(
        cls,
        repo_root: Path,
    ) -> list[tuple[str, int, str, str]]:
        findings: list[tuple[str, int, str, str]] = []
        for rel_dir in ("scripts", "tools/scripts"):
            base_dir = repo_root / rel_dir
            if not base_dir.is_dir():
                continue
            for py_path in sorted(base_dir.rglob("*.py")):
                if "tests" in py_path.parts:
                    continue
                tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
                regex_patterns: dict[str, str] = {}
                for node in ast.walk(tree):
                    value_node: ast.AST | None = None
                    target_names: list[str] = []
                    if isinstance(node, ast.Assign):
                        value_node = node.value
                        target_names = [t.id for t in node.targets if isinstance(t, ast.Name)]
                    elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                        value_node = node.value
                        target_names = [node.target.id]
                    if (
                        isinstance(value_node, ast.Call)
                        and isinstance(value_node.func, ast.Attribute)
                        and value_node.func.attr == "compile"
                        and value_node.args
                        and isinstance(value_node.args[0], ast.Constant)
                        and isinstance(value_node.args[0].value, str)
                    ):
                        pattern = value_node.args[0].value
                        for name in target_names:
                            if cls._is_digest_or_id_regex_name(name):
                                regex_patterns[name] = pattern

                rel_str = py_path.relative_to(repo_root).as_posix()
                for node in ast.walk(tree):
                    if (
                        isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute)
                        and node.func.attr == "match"
                        and isinstance(node.func.value, ast.Name)
                    ):
                        var_name = node.func.value.id
                        pattern = regex_patterns.get(var_name)
                        if pattern is not None and cls._pattern_ends_with_unescaped_dollar(pattern):
                            findings.append((rel_str, node.lineno, var_name, pattern))
        return sorted(findings)

    def test_ast_guard_detects_dollar_anchored_match_and_allows_fullmatch_with_backslash_z(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "scripts" / "bad_validator.py",
                "\n".join(
                    [
                        "import re",
                        'HEX64_RE = re.compile(r"^[0-9a-f]{64}$")',
                        'ENTRY_ID_RE = re.compile(r"^CBOM-[0-9]{3}$")',
                        "def check(a: str, b: str) -> bool:",
                        "    return bool(HEX64_RE.match(a) and ENTRY_ID_RE.match(b))",
                        "",
                    ]
                ),
            )
            _write(
                root / "tools" / "scripts" / "good_validator.py",
                "\n".join(
                    [
                        "import re",
                        'SHA256_RE = re.compile(r"\\A[0-9a-f]{64}\\Z", re.ASCII)',
                        'INVARIANT_ID_RE = re.compile(r"\\AINV-ARKHE-\\d{2}\\Z", re.ASCII)',
                        "def check(a: str, b: str) -> bool:",
                        "    return bool(SHA256_RE.fullmatch(a) and INVARIANT_ID_RE.fullmatch(b))",
                        "",
                    ]
                ),
            )

            findings = self._find_dollar_anchored_match_in_validators(root)
            self.assertEqual(len(findings), 2)
            self.assertEqual([f[0] for f in findings], ["scripts/bad_validator.py"] * 2)
            self.assertEqual([f[2] for f in findings], ["ENTRY_ID_RE", "HEX64_RE"])

    def test_real_repo_validators_forbid_dollar_anchored_match_on_digest_and_id_regexes(
        self,
    ) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        findings = self._find_dollar_anchored_match_in_validators(repo_root)
        formatted = "\n".join(
            f"  - {rel}:{line}: {name}.match(...) com padrão ancorado em '$' ({pattern!r}); "
            r"migre para '\A...\Z' + '.fullmatch()'"
            for rel, line, name, pattern in findings
        )
        self.assertEqual(
            findings,
            [],
            "Detectado uso proibido de `*_RE.match(...)` com âncora `$` em validadores de "
            f"digest/ID (aceita '\\n' final silenciosamente):\n{formatted}",
        )


if __name__ == "__main__":
    unittest.main()
