"""Unit tests for tools/scripts/workflow_permissions_guard.py."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "scripts"))

import workflow_permissions_guard as guard  # noqa: E402


def _write_workflow(tmp_path: Path, name: str, content: str) -> Path:
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    wf = wf_dir / name
    wf.write_text(content, encoding="utf-8")
    return wf


def test_valid_least_privilege_workflow_passes(tmp_path: Path) -> None:
    _write_workflow(
        tmp_path,
        "ci.yml",
        """name: CI
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
""",
    )
    assert guard.main(["--repo-root", str(tmp_path)]) == 0


def test_valid_inline_top_level_permissions_passes(tmp_path: Path) -> None:
    _write_workflow(
        tmp_path,
        "inline.yml",
        """name: Inline
on: [push, pull_request]
permissions: { contents: read }
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
""",
    )
    assert guard.main(["--repo-root", str(tmp_path)]) == 0


def test_missing_top_level_permissions_fails(tmp_path: Path) -> None:
    _write_workflow(
        tmp_path,
        "missing.yml",
        """name: Missing Perms
on: [push, pull_request]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo build
""",
    )
    files, violations = guard.audit_repository(tmp_path)
    assert len(files) == 1
    assert any(v.rule == "missing-top-level-permissions" for v in violations)
    assert guard.main(["--repo-root", str(tmp_path)]) == 1


def test_top_level_write_scope_fails(tmp_path: Path) -> None:
    _write_workflow(
        tmp_path,
        "top-write.yml",
        """name: Release
on:
  push:
    tags: ["v*"]

permissions:
  contents: read
  packages: write
  id-token: write

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo build
""",
    )
    _, violations = guard.audit_repository(tmp_path)
    rules = {v.rule for v in violations}
    perms = {v.permission for v in violations}
    assert "top-level-write-permission" in rules
    assert "packages: write" in perms
    assert "id-token: write" in perms
    assert guard.main(["--repo-root", str(tmp_path)]) == 1


def test_top_level_write_all_fails(tmp_path: Path) -> None:
    _write_workflow(
        tmp_path,
        "write-all.yml",
        """name: WriteAll
on: workflow_dispatch
permissions: write-all
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
""",
    )
    _, violations = guard.audit_repository(tmp_path)
    assert any(v.rule == "invalid-top-level-permissions" for v in violations)
    assert guard.main(["--repo-root", str(tmp_path)]) == 1


def test_unguarded_pr_write_job_fails(tmp_path: Path) -> None:
    _write_workflow(
        tmp_path,
        "pr-write.yml",
        """name: PR Write
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

permissions:
  contents: read

jobs:
  build-and-sign:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    steps:
      - run: echo sign
""",
    )
    _, violations = guard.audit_repository(tmp_path)
    assert len(violations) == 1
    assert violations[0].rule == "unguarded-pr-write-permission"
    assert violations[0].job == "build-and-sign"
    assert violations[0].permission == "id-token: write"
    assert guard.main(["--repo-root", str(tmp_path)]) == 1


def test_guarded_pr_write_jobs_pass(tmp_path: Path) -> None:
    _write_workflow(
        tmp_path,
        "guarded.yml",
        """name: Guarded Signing & Publish
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
  release:
    types: [published]
  workflow_dispatch:

permissions:
  contents: read

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo build

  sign:
    needs: build
    if: github.event_name != 'pull_request'
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    steps:
      - run: echo sign

  publish:
    needs: build
    if: github.event_name == 'release'
    runs-on: ubuntu-latest
    permissions:
      contents: read
      packages: write
    steps:
      - run: echo publish

  attest:
    needs: build
    if: >-
      (github.event_name == 'push' || github.event_name == 'workflow_dispatch') &&
      github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
      attestations: write
    steps:
      - run: echo attest
""",
    )
    _, violations = guard.audit_repository(tmp_path)
    assert violations == []
    assert guard.main(["--repo-root", str(tmp_path)]) == 0


def test_non_pr_workflow_with_job_level_write_passes(tmp_path: Path) -> None:
    _write_workflow(
        tmp_path,
        "release.yml",
        """name: Release
on:
  push:
    tags: ["v*"]

permissions:
  contents: read

jobs:
  publish:
    runs-on: ubuntu-latest
    permissions:
      contents: write
      id-token: write
    steps:
      - run: echo release
""",
    )
    assert guard.main(["--repo-root", str(tmp_path)]) == 0


def test_json_report_output(tmp_path: Path) -> None:
    _write_workflow(
        tmp_path,
        "bad.yml",
        """name: Bad
on: pull_request
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
""",
    )
    report_file = tmp_path / "out" / "report.json"
    code = guard.main(
        [
            "--repo-root",
            str(tmp_path),
            "--report-out",
            str(report_file),
            "--repository-name",
            "rafael-arkhe/test",
        ]
    )
    assert code == 1
    data = json.loads(report_file.read_text(encoding="utf-8"))
    assert data["repository"] == "rafael-arkhe/test"
    assert data["status"] == "fail"
    assert data["violations_count"] == 1
    assert data["violations"][0]["rule"] == "missing-top-level-permissions"


def test_checkout_without_persist_credentials_false_fails(tmp_path: Path) -> None:
    _write_workflow(
        tmp_path,
        "missing-persist.yml",
        """name: CI
on: [push, pull_request]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - run: echo ok
""",
    )
    _, violations = guard.audit_repository(tmp_path)
    assert len(violations) == 1
    assert violations[0].rule == "checkout-persist-credentials"
    assert violations[0].job == "test"
    assert guard.main(["--repo-root", str(tmp_path)]) == 1


def test_checkout_with_persist_credentials_true_fails(tmp_path: Path) -> None:
    _write_workflow(
        tmp_path,
        "true-persist.yml",
        """name: CI
on: push
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: true
""",
    )
    assert guard.main(["--repo-root", str(tmp_path)]) == 1


def test_checkout_with_inline_and_multiline_with_passes(tmp_path: Path) -> None:
    _write_workflow(
        tmp_path,
        "inline-with.yml",
        """name: CI
on: push
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with: {persist-credentials: false}
      - name: Sparse checkout
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          sparse-checkout: |
            tools/scripts
          persist-credentials: false
""",
    )
    assert guard.main(["--repo-root", str(tmp_path)]) == 0


def test_checkout_allowlist_contents_write_with_git_push(tmp_path: Path) -> None:
    _write_workflow(
        tmp_path,
        "git-push-allowlist.yml",
        """name: Sync
on: workflow_dispatch
permissions:
  contents: read
jobs:
  sync:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - name: Push changes
        run: |
          set -euo pipefail
          git push origin main
""",
    )
    assert guard.main(["--repo-root", str(tmp_path)]) == 0


def test_checkout_allowlist_rejects_partial_or_commented_git_push(tmp_path: Path) -> None:
    _write_workflow(
        tmp_path,
        "partial-allowlist.yml",
        """name: Sync
on: workflow_dispatch
permissions:
  contents: read
jobs:
  push-without-write:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - run: git push origin main
  commented-push:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - run: |
          # git push origin main
          echo dry-run
""",
    )
    _, violations = guard.audit_repository(tmp_path)
    assert {v.job for v in violations} == {"push-without-write", "commented-push"}
    assert guard.main(["--repo-root", str(tmp_path)]) == 1
