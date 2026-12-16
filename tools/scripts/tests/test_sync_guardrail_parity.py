#!/usr/bin/env python3
"""Unit tests for tools/scripts/sync_guardrail_parity.py."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_guardrails as audit  # noqa: E402
import sync_guardrail_parity as sync_parity  # noqa: E402


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class TestSyncGuardrailParity(unittest.TestCase):
    def _create_sample_repo(self, root: Path) -> None:
        _write(
            root / ".github" / "workflows" / "ci.yml",
            "\n".join(
                [
                    "name: CI",
                    "on: [push]",
                    "jobs:",
                    "  guard:",
                    "    runs-on: ubuntu-latest",
                    "    steps:",
                    "      - run: python3 scripts/check_alpha.py --mode strict",
                    "      - run: python3 tools/scripts/check_beta.py --repo-root .",
                    "      - run: python3 scripts/check_existing.py --custom-arg",
                    "",
                ]
            ),
        )
        _write(root / "scripts" / "check_alpha.py", "print('alpha')\n")
        _write(root / "tools" / "scripts" / "check_beta.py", "print('beta')\n")
        _write(root / "scripts" / "check_existing.py", "print('existing')\n")
        _write(
            root / ".pre-commit-config.yaml",
            "\n".join(
                [
                    "# Header comment must be preserved",
                    "repos:",
                    "  - repo: https://github.com/astral-sh/ruff-pre-commit",
                    "    rev: 9026c9127e153371d7a78dfcb0c45ae2046a3d10 # v0.17.6",
                    "    hooks:",
                    "      - id: ruff-check",
                    "",
                    "  - repo: local",
                    "    hooks:",
                    "      # Existing custom hook comment",
                    "      - id: existing-custom",
                    "        name: Existing custom hook",
                    "        entry: python3 scripts/check_existing.py --custom-arg --extra",
                    "        language: system",
                    "        pass_filenames: false",
                    "",
                ]
            ),
        )
        _write(
            root / "AGENTS.md",
            "\n".join(
                [
                    "# AGENTS.md",
                    "",
                    "<!-- Existing comment -->",
                    "Run `python3 scripts/check_existing.py --custom-arg` locally.",
                    "",
                ]
            ),
        )

    def test_check_fails_when_hooks_or_docs_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_sample_repo(root)

            rc = sync_parity.main(["--repo-root", str(root), "--check"])
            self.assertEqual(rc, 1)

    def test_write_remediates_preserves_existing_and_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_sample_repo(root)

            rc_write = sync_parity.main(["--repo-root", str(root), "--write"])
            self.assertEqual(rc_write, 0)

            precommit_after_first = (root / ".pre-commit-config.yaml").read_text(encoding="utf-8")
            agents_after_first = (root / "AGENTS.md").read_text(encoding="utf-8")

            # Existing comments and custom arguments preserved
            self.assertIn("# Header comment must be preserved", precommit_after_first)
            self.assertIn("# Existing custom hook comment", precommit_after_first)
            self.assertIn(
                "entry: python3 scripts/check_existing.py --custom-arg --extra",
                precommit_after_first,
            )
            self.assertIn("<!-- Existing comment -->", agents_after_first)

            # New hooks and docs added with static CI flags
            self.assertIn(
                "entry: python3 scripts/check_alpha.py --mode strict",
                precommit_after_first,
            )
            self.assertIn(
                "entry: python3 tools/scripts/check_beta.py --repo-root .",
                precommit_after_first,
            )
            self.assertIn(sync_parity.MANAGED_BEGIN, agents_after_first)
            self.assertIn(sync_parity.MANAGED_END, agents_after_first)
            self.assertIn("python3 scripts/check_alpha.py --mode strict", agents_after_first)
            self.assertIn("python3 tools/scripts/check_beta.py --repo-root .", agents_after_first)

            # Audit parity passes with zero violations
            findings = audit.validate_ci_local_parity(
                root,
                ".github/workflows",
                ".pre-commit-config.yaml",
                "AGENTS.md",
            )
            self.assertEqual(findings, [])

            # --check passes with exit 0
            self.assertEqual(sync_parity.main(["--repo-root", str(root), "--check"]), 0)

            # Second --write produces zero diff
            self.assertEqual(sync_parity.main(["--repo-root", str(root), "--write"]), 0)
            self.assertEqual(
                (root / ".pre-commit-config.yaml").read_text(encoding="utf-8"),
                precommit_after_first,
            )
            self.assertEqual(
                (root / "AGENTS.md").read_text(encoding="utf-8"),
                agents_after_first,
            )

    def test_removing_generated_hook_fails_check_and_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_sample_repo(root)
            self.assertEqual(sync_parity.main(["--repo-root", str(root), "--write"]), 0)

            precommit_path = root / ".pre-commit-config.yaml"
            lines = precommit_path.read_text(encoding="utf-8").splitlines()
            # Remove the generated check_alpha.py hook lines
            filtered = [line for line in lines if "check_alpha.py" not in line]
            precommit_path.write_text("\n".join(filtered) + "\n", encoding="utf-8")

            self.assertEqual(sync_parity.main(["--repo-root", str(root), "--check"]), 1)
            findings = audit.validate_ci_local_parity(
                root,
                ".github/workflows",
                ".pre-commit-config.yaml",
                "AGENTS.md",
            )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].category, "ci-parity")
            self.assertIn("scripts/check_alpha.py", findings[0].message)

    def test_updates_existing_managed_section_without_duplication(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_sample_repo(root)
            self.assertEqual(sync_parity.main(["--repo-root", str(root), "--write"]), 0)

            # Add a new CI script and re-run --write
            _write(root / "scripts" / "check_gamma.py", "print('gamma')\n")
            ci_path = root / ".github" / "workflows" / "ci.yml"
            ci_path.write_text(
                ci_path.read_text(encoding="utf-8")
                + "      - run: python3 scripts/check_gamma.py\n",
                encoding="utf-8",
            )

            self.assertEqual(sync_parity.main(["--repo-root", str(root), "--check"]), 1)
            self.assertEqual(sync_parity.main(["--repo-root", str(root), "--write"]), 0)
            self.assertEqual(sync_parity.main(["--repo-root", str(root), "--check"]), 0)

            agents_text = (root / "AGENTS.md").read_text(encoding="utf-8")
            self.assertEqual(agents_text.count(sync_parity.MANAGED_BEGIN), 1)
            self.assertEqual(agents_text.count(sync_parity.MANAGED_END), 1)
            self.assertIn("python3 scripts/check_gamma.py", agents_text)


if __name__ == "__main__":
    unittest.main()
