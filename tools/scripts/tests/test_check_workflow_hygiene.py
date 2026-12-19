"""Testes unitarios para tools/scripts/check_workflow_hygiene.py."""

from __future__ import annotations

import re
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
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

    def test_workflow_call_unprefixed_concurrency_group_fails(self) -> None:
        wf = """\
name: Reusable Guard
on:
  workflow_call:
  workflow_dispatch:
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - run: echo audit
"""
        findings = self._audit_yaml("reusable-guard.yml", wf)
        self.assertEqual([f.rule for f in findings], ["reusable-concurrency-collision"])

    def test_workflow_call_quoted_and_inline_unprefixed_concurrency_group_fails(self) -> None:
        wf = """\
name: Inline Reusable
on: [push, workflow_call]
concurrency:
  group: "${{ github.workflow }}-${{ github.ref }}"
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - run: echo audit
"""
        findings = self._audit_yaml("inline-reusable.yml", wf)
        self.assertEqual([f.rule for f in findings], ["reusable-concurrency-collision"])

    def test_workflow_call_prefixed_concurrency_group_passes(self) -> None:
        wf_static_prefix = """\
name: Reusable Prefixed
on:
  workflow_call:
concurrency:
  group: reusable-ci-supply-chain-guard-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - run: echo audit
"""
        wf_with_workflow_suffix = """\
name: Reusable Prefixed With Workflow
on:
  workflow_call:
concurrency:
  group: reusable-guard-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - run: echo audit
"""
        self.assertEqual(self._audit_yaml("reusable-prefixed.yml", wf_static_prefix), [])
        self.assertEqual(self._audit_yaml("reusable-prefixed-wf.yml", wf_with_workflow_suffix), [])

    def test_reusable_workflow_guard_wires_hygiene_checker(self) -> None:
        guard_path = REPO_ROOT / ".github" / "workflows" / "reusable-workflow-guard.yml"
        legacy_path = REPO_ROOT / ".github" / "workflows" / "reusable-workflow-hygiene.yml"
        legacy_caller = REPO_ROOT / ".github" / "workflows" / "workflow-hygiene.yml"

        self.assertTrue(guard_path.is_file(), f"Workflow ausente: {guard_path}")
        self.assertFalse(
            legacy_path.exists(),
            "reusable-workflow-hygiene.yml sem chamadores nao deve existir.",
        )
        self.assertFalse(
            legacy_caller.exists(),
            "workflow-hygiene.yml redundante nao deve existir apos incorporacao em reusable-workflow-guard.yml.",
        )

        lines = guard_path.read_text(encoding="utf-8").splitlines()

        sparse_entries: list[str] = []
        in_sparse = False
        sparse_indent = 0
        for raw in lines:
            cleaned = cwh._strip_comment(raw).rstrip()
            if not cleaned:
                continue
            indent = cwh._indent_of(cleaned)
            if in_sparse:
                if indent <= sparse_indent:
                    in_sparse = False
                else:
                    sparse_entries.append(cleaned.strip())
                    continue
            if re.match(r"^\s+sparse-checkout\s*:\s*\|", cleaned):
                in_sparse = True
                sparse_indent = indent

        self.assertIn(
            "tools/scripts/validate_workflows.py",
            sparse_entries,
            "sparse-checkout deve incluir tools/scripts/validate_workflows.py.",
        )
        self.assertIn(
            "tools/scripts/check_workflow_hygiene.py",
            sparse_entries,
            "sparse-checkout deve incluir tools/scripts/check_workflow_hygiene.py.",
        )

        exec_pattern = re.compile(
            r'^\s+python3\s+"?\$\{TOOL_ROOT\}/tools/scripts/check_workflow_hygiene\.py"?'
            r"\s+--workflows-dir\s+\.github/workflows\s*$"
        )
        has_hygiene_exec = any(
            exec_pattern.match(cwh._strip_comment(raw).rstrip()) for raw in lines
        )
        self.assertTrue(
            has_hygiene_exec,
            "reusable-workflow-guard.yml deve executar check_workflow_hygiene.py em modo estrito.",
        )


if __name__ == "__main__":
    unittest.main()
