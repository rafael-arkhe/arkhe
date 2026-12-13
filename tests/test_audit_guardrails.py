"""Unit tests for tools/scripts/audit_guardrails.py."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[1] / "tools" / "scripts" / "audit_guardrails.py"
SPEC = importlib.util.spec_from_file_location("audit_guardrails", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
audit_guardrails = importlib.util.module_from_spec(SPEC)
sys.modules["audit_guardrails"] = audit_guardrails
SPEC.loader.exec_module(audit_guardrails)


def _write_minimal_passing_repo(root: Path) -> None:
    (root / "Cargo.toml").write_text(
        '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"\n',
        encoding="utf-8",
    )
    (root / "scripts").mkdir(parents=True, exist_ok=True)
    (root / "scripts" / "check_demo.py").write_text("print('ok')\n", encoding="utf-8")
    (root / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    (root / ".github" / "workflows" / "ci.yml").write_text(
        "name: ci\n"
        "on: [pull_request]\n"
        "jobs:\n"
        "  lint:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: python3 scripts/check_demo.py\n",
        encoding="utf-8",
    )
    (root / ".pre-commit-config.yaml").write_text(
        "repos:\n"
        "  - repo: local\n"
        "    hooks:\n"
        "      - id: demo-check\n"
        "        name: Demo check\n"
        "        entry: python3 scripts/check_demo.py\n"
        "        language: system\n"
        "        pass_filenames: false\n",
        encoding="utf-8",
    )
    (root / "AGENTS.md").write_text(
        "# AGENTS.md\n\n"
        "Workflow: `.github/workflows/ci.yml` (job `lint`).\n\n"
        "```bash\n"
        "python3 scripts/check_demo.py\n"
        "```\n",
        encoding="utf-8",
    )


class AuditGuardrailsTests(unittest.TestCase):
    def test_valid_repo_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_minimal_passing_repo(root)
            rc = audit_guardrails.main(["--repo-root", str(root)])
            self.assertEqual(rc, 0)

    def test_duplicate_cargo_toml_key_fails_with_file_and_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_minimal_passing_repo(root)
            crate_dir = root / "crates" / "bad-crate"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                "[package]\n"
                'name = "bad-crate"\n'
                'version = "0.1.0"\n'
                "\n"
                "[dependencies]\n"
                'tracing = "0.1"\n'
                'tracing = "0.1"\n',
                encoding="utf-8",
            )
            findings = audit_guardrails.validate_cargo_toml_files(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].category, "toml-preflight")
            self.assertEqual(findings[0].file, "crates/bad-crate/Cargo.toml")
            self.assertEqual(findings[0].line, 7)
            self.assertEqual(audit_guardrails.main(["--repo-root", str(root)]), 1)

    def test_ci_parity_catches_missing_precommit_and_agents_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_minimal_passing_repo(root)
            (root / "scripts" / "check_unmapped.py").write_text("print('ok')\n", encoding="utf-8")
            (root / ".github" / "workflows" / "ci.yml").write_text(
                "name: ci\n"
                "on: [pull_request]\n"
                "jobs:\n"
                "  lint:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: python3 scripts/check_demo.py\n"
                "      - run: python3 scripts/check_unmapped.py\n",
                encoding="utf-8",
            )
            findings = audit_guardrails.validate_ci_local_parity(
                root, ".github/workflows", ".pre-commit-config.yaml", "AGENTS.md"
            )
            self.assertEqual(len(findings), 2)
            self.assertTrue(all(f.category == "ci-parity" for f in findings))
            self.assertEqual(audit_guardrails.main(["--repo-root", str(root)]), 1)


if __name__ == "__main__":
    unittest.main()
