"""Unit tests for tools/scripts/audit_guardrails.py lint coverage checks."""

from __future__ import annotations

import json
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


if __name__ == "__main__":
    unittest.main()
