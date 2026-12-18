"""Testes unitarios para tools/scripts/check_workflow_hygiene.py."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_workflow_hygiene as cwh  # noqa: E402


class CheckWorkflowHygieneTests(unittest.TestCase):
    def _audit_yaml(self, filename: str, content: str) -> list[cwh.Finding]:
        with tempfile.TemporaryDirectory() as tmp:
            wf = Path(tmp) / filename
            wf.write_text(content, encoding="utf-8")
            return cwh.audit_workflow_file(wf)

    def test_valid_pr_workflow_passes(self) -> None:
        wf = """\
name: CI
on:
  pull_request:
  push:
    branches: [main]
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  test:
    runs-on: ${{ matrix.os }}
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-latest, macos-latest]
    steps:
      - run: echo ok
"""
        self.assertEqual(self._audit_yaml("ci.yml", wf), [])

    def test_missing_concurrency_fails(self) -> None:
        wf = """\
name: Missing Concurrency
on: [push, pull_request]
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - run: echo lint
"""
        findings = self._audit_yaml("no-conc.yml", wf)
        self.assertEqual([f.rule for f in findings], ["missing-concurrency"])

    def test_fail_fast_true_fails(self) -> None:
        wf = """\
name: Fail Fast True
on: [push, pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  matrix-job:
    runs-on: ${{ matrix.os }}
    strategy:
      fail-fast: true
      matrix:
        os: [ubuntu-latest, windows-latest]
    steps:
      - run: echo test
"""
        findings = self._audit_yaml("ff-true.yml", wf)
        self.assertEqual([f.rule for f in findings], ["matrix-fail-fast"])

    def test_multiplatform_matrix_missing_fail_fast_fails(self) -> None:
        wf = """\
name: Omitted Fail Fast
on: [push, pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  matrix-job:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-latest, macos-latest]
    steps:
      - run: echo test
"""
        findings = self._audit_yaml("ff-omitted.yml", wf)
        self.assertEqual([f.rule for f in findings], ["matrix-fail-fast-missing"])

    def test_release_workflow_with_cancel_in_progress_true_fails(self) -> None:
        wf = """\
name: Release
on:
  push:
    tags:
      - "v*"
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - run: echo release
"""
        findings = self._audit_yaml("release.yml", wf)
        self.assertEqual([f.rule for f in findings], ["release-cancel-in-progress"])

    def test_workflow_hygiene_caller_exists_and_invokes_reusable_guard(self) -> None:
        caller = cwh.DEFAULT_WORKFLOWS_DIR / "workflow-hygiene.yml"
        self.assertTrue(
            caller.is_file(),
            f"Caller workflow ausente: {caller}",
        )
        content = caller.read_text(encoding="utf-8")
        self.assertIn(
            "./.github/workflows/reusable-workflow-hygiene.yml",
            content,
            "workflow-hygiene.yml deve invocar ./.github/workflows/reusable-workflow-hygiene.yml",
        )
        self.assertEqual(cwh.audit_workflow_file(caller), [])


if __name__ == "__main__":
    unittest.main()
