"""Unit tests for tools/scripts/audit_guardrails.py lint coverage checks."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "tools" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_guardrails  # noqa: E402


class TestAuditGuardrailsLintCoverage(unittest.TestCase):
    def _write(self, root: Path, rel: str, content: str) -> None:
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    def test_passes_when_foundry_and_js_packages_are_wired(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(root, "contracts/demo/foundry.toml", '[profile.default]\nsrc = "src"\n')
            self._write(
                root, "contracts/demo/.solhint.json", '{"extends": "solhint:recommended"}\n'
            )
            self._write(
                root,
                "web/package.json",
                json.dumps(
                    {
                        "name": "@arkhe/web",
                        "scripts": {
                            "lint": "biome check --error-on-warnings .",
                            "typecheck": "tsc --noEmit",
                        },
                    }
                ),
            )
            self._write(
                root,
                ".github/workflows/foundry.yml",
                (
                    "jobs:\n"
                    "  demo:\n"
                    "    uses: ./.github/workflows/reusable-foundry-lint-and-test.yml\n"
                    "    with:\n"
                    "      working_directory: contracts/demo\n"
                ),
            )
            self._write(
                root,
                ".github/workflows/js.yml",
                (
                    "jobs:\n"
                    "  web:\n"
                    "    uses: ./.github/workflows/reusable-js-lint.yml\n"
                    "    with:\n"
                    "      working_directory: web\n"
                    "      lint_command: npm run lint\n"
                    "      typecheck_command: npm run typecheck\n"
                ),
            )
            self._write(
                root,
                ".pre-commit-config.yaml",
                (
                    "repos:\n"
                    "  - repo: local\n"
                    "    hooks:\n"
                    "      - id: foundry-fmt-demo\n"
                    "        name: fmt\n"
                    "        entry: bash -c 'cd contracts/demo && forge fmt --check'\n"
                    "        language: system\n"
                    "      - id: solhint-demo\n"
                    "        name: solhint\n"
                    "        entry: bash -c 'cd contracts/demo && solhint \"src/**/*.sol\"'\n"
                    "        language: system\n"
                    "      - id: web-lint\n"
                    "        name: web lint\n"
                    "        entry: npm --prefix web run lint\n"
                    "        language: system\n"
                    "      - id: web-typecheck\n"
                    "        name: web typecheck\n"
                    "        entry: npm --prefix web run typecheck\n"
                    "        language: system\n"
                ),
            )

            findings = audit_guardrails.validate_lint_coverage(
                root, ".github/workflows", ".pre-commit-config.yaml"
            )
            self.assertEqual(findings, [])

    def test_fails_when_foundry_toml_is_unwired(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(root, "contracts/unwired/foundry.toml", '[profile.default]\nsrc = "src"\n')
            self._write(root, ".github/workflows/ci.yml", "name: CI\njobs: {}\n")
            self._write(root, ".pre-commit-config.yaml", "repos: []\n")

            findings = audit_guardrails.validate_lint_coverage(
                root, ".github/workflows", ".pre-commit-config.yaml"
            )
            messages = "\n".join(f.message for f in findings)
            self.assertIn("contracts/unwired", messages)
            self.assertIn(".solhint.json", messages)
            self.assertIn("reusable-foundry-lint-and-test.yml", messages)

    def test_fails_when_package_json_lint_script_is_unwired(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(
                root,
                "packages/unwired-ui/package.json",
                json.dumps(
                    {
                        "name": "@arkhe/unwired-ui",
                        "scripts": {"lint": "biome check --error-on-warnings ."},
                    }
                ),
            )
            self._write(root, ".github/workflows/ci.yml", "name: CI\njobs: {}\n")
            self._write(root, ".pre-commit-config.yaml", "repos: []\n")

            findings = audit_guardrails.validate_lint_coverage(
                root, ".github/workflows", ".pre-commit-config.yaml"
            )
            messages = "\n".join(f.message for f in findings)
            self.assertIn("packages/unwired-ui/package.json", messages)
            self.assertIn("reusable-js-lint.yml", messages)

    def _init_hub_repo(self, hub_root: Path) -> tuple[str, str]:
        """Create a minimal git repo with a merged main commit and an orphan side-branch commit."""

        def _git(*args: str) -> str:
            proc = subprocess.run(
                ["git", "-C", str(hub_root), *args],
                capture_output=True,
                text=True,
                check=True,
            )
            return proc.stdout.strip()

        _git("init", "-b", "main")
        _git("config", "user.email", "ci@arkhe.local")
        _git("config", "user.name", "Arkhe CI")
        self._write(hub_root, "README.md", "hub\n")
        _git("add", "README.md")
        _git("commit", "-m", "initial main commit")
        merged_sha = _git("rev-parse", "HEAD")

        _git("checkout", "-b", "unmerged-pr")
        self._write(hub_root, "orphan.txt", "pre-squash\n")
        _git("add", "orphan.txt")
        _git("commit", "-m", "pre-squash orphan commit")
        orphan_sha = _git("rev-parse", "HEAD")

        _git("checkout", "main")
        return merged_sha, orphan_sha

    def test_fails_when_hub_sha_is_orphan_or_yaml_has_duplicate_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            hub_root = base / "hub"
            hub_root.mkdir()
            _, orphan_sha = self._init_hub_repo(hub_root)

            spoke_root = base / "spoke"
            self._write(
                spoke_root,
                ".github/workflows/ptbr-governance.yml",
                (
                    "name: pt-BR Governance\n"
                    "jobs:\n"
                    "  ptbr-guard:\n"
                    f"    uses: rafael-arkhe/arkhe/.github/workflows/reusable-ptbr-guard.yml@{orphan_sha}\n"
                    "    with:\n"
                    "      glossary_ref: bf934663c24a79a98a0cbae56f98b40165807dde\n"
                    "      baseline_path: .github/ptbr-baseline.json\n"
                    f"      glossary_ref: {orphan_sha}\n"
                ),
            )

            self.assertFalse(
                audit_guardrails.verify_hub_sha_reachable(
                    orphan_sha, hub_repo_root=hub_root, hub_ref="main"
                )
            )

            pin_findings = audit_guardrails.validate_cross_repo_workflow_pins(
                spoke_root,
                ".github/workflows",
                hub_repo_root=hub_root,
                hub_ref="main",
            )
            self.assertTrue(
                any(f.category == "sha-pin" and orphan_sha in f.message for f in pin_findings),
                f"Expected sha-pin finding for orphan SHA, got: {pin_findings}",
            )

            dup_findings = audit_guardrails.validate_workflow_duplicate_keys(
                spoke_root,
                ".github/workflows",
            )
            self.assertTrue(
                any(
                    f.category == "yaml-duplicate-key" and "glossary_ref" in f.message
                    for f in dup_findings
                ),
                f"Expected yaml-duplicate-key finding for glossary_ref, got: {dup_findings}",
            )

    def test_passes_when_hub_sha_is_reachable_and_yaml_has_no_duplicate_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            hub_root = base / "hub"
            hub_root.mkdir()
            merged_sha, _ = self._init_hub_repo(hub_root)

            spoke_root = base / "spoke"
            self._write(
                spoke_root,
                ".github/workflows/ci.yml",
                (
                    "name: CI\n"
                    "jobs:\n"
                    "  ptbr-guard:\n"
                    f"    uses: rafael-arkhe/arkhe/.github/workflows/reusable-ptbr-guard.yml@{merged_sha}\n"
                    "    with:\n"
                    f"      glossary_ref: {merged_sha}\n"
                    "      baseline_path: .github/ptbr-baseline.json\n"
                    "  shell-check:\n"
                    "    runs-on: ubuntu-latest\n"
                    "    steps:\n"
                    "      - name: Step one\n"
                    "        run: |\n"
                    "          key: one\n"
                    "          key: two\n"
                    "      - name: Step two\n"
                    "        run: echo ok\n"
                ),
            )

            self.assertTrue(
                audit_guardrails.verify_hub_sha_reachable(
                    merged_sha, hub_repo_root=hub_root, hub_ref="main"
                )
            )
            self.assertEqual(
                audit_guardrails.validate_cross_repo_workflow_pins(
                    spoke_root,
                    ".github/workflows",
                    hub_repo_root=hub_root,
                    hub_ref="main",
                ),
                [],
            )
            self.assertEqual(
                audit_guardrails.validate_workflow_duplicate_keys(
                    spoke_root,
                    ".github/workflows",
                ),
                [],
            )


if __name__ == "__main__":
    unittest.main()
