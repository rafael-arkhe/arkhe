"""Testes unitários para tools/scripts/ci_supply_chain_guard.py."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "ci_supply_chain_guard.py"
SPEC = importlib.util.spec_from_file_location("ci_supply_chain_guard", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
GUARD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = GUARD
SPEC.loader.exec_module(GUARD)


class TestCiSupplyChainGuard(unittest.TestCase):
    def test_iter_workflow_files_includes_workflows_and_composite_actions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text("name: ci\n", encoding="utf-8")
            (wf_dir / "release.yaml").write_text("name: release\n", encoding="utf-8")

            act_a = root / ".github" / "actions" / "setup-rust-ci"
            act_a.mkdir(parents=True)
            (act_a / "action.yml").write_text("name: setup-rust-ci\n", encoding="utf-8")

            act_b = root / ".github" / "actions" / "nested" / "setup-py"
            act_b.mkdir(parents=True)
            (act_b / "action.yaml").write_text("name: setup-py\n", encoding="utf-8")

            found = [p.relative_to(root).as_posix() for p in GUARD.iter_workflow_files(root)]
            self.assertEqual(
                found,
                [
                    ".github/actions/nested/setup-py/action.yaml",
                    ".github/actions/setup-rust-ci/action.yml",
                    ".github/workflows/ci.yml",
                    ".github/workflows/release.yaml",
                ],
            )

    def test_mutable_tag_in_composite_action_fails_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            act_dir = root / ".github" / "actions" / "bad-action"
            act_dir.mkdir(parents=True)
            (act_dir / "action.yml").write_text(
                "name: bad\nruns:\n  using: composite\n  steps:\n    - uses: Swatinem/rust-cache@v2\n",
                encoding="utf-8",
            )
            exit_code = GUARD.main(["--repo-root", str(root)])
            self.assertEqual(exit_code, 1)

    def test_sha_pinned_composite_action_passes_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            act_dir = root / ".github" / "actions" / "good-action"
            act_dir.mkdir(parents=True)
            (act_dir / "action.yml").write_text(
                "name: good\nruns:\n  using: composite\n  steps:\n"
                "    - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3\n",
                encoding="utf-8",
            )
            exit_code = GUARD.main(["--repo-root", str(root)])
            self.assertEqual(exit_code, 0)


if __name__ == "__main__":
    unittest.main()
