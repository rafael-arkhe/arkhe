"""Unit tests for centralized guardrail audit and diff-scoped Ruff scripts."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
AUDIT_SCRIPT = REPO_ROOT / "tools" / "scripts" / "audit_guardrails.py"
RUFF_DIFF_SCRIPT = REPO_ROOT / "tools" / "scripts" / "ruff_diff_check.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


audit_guardrails = _load_module("audit_guardrails", AUDIT_SCRIPT)
ruff_diff_check = _load_module("ruff_diff_check", RUFF_DIFF_SCRIPT)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )


def test_audit_guardrails_passes_on_valid_repo(tmp_path: Path) -> None:
    sha = "a" * 40
    _write(
        tmp_path / ".pre-commit-config.yaml",
        f"""repos:
  - repo: https://github.com/astral-sh/ruff-pre-commit
    rev: {sha} # v0.17.6
    hooks:
      - id: ruff-check
  - repo: local
    hooks:
      - id: ptbr-hygiene
        name: Higiene pt-BR
        entry: python3 tools/scripts/check_ptbr_hygiene.py
        language: system
""",
    )
    _write(
        tmp_path / ".github" / "workflows" / "ci.yml",
        """name: CI
on: [pull_request]
jobs:
  ptbr-localization:
    runs-on: ubuntu-latest
    steps: []
""",
    )
    _write(
        tmp_path / ".github" / "workflows" / "guardrail-audit.yml",
        f"""name: Guardrail Audit
on: [pull_request]
jobs:
  guardrail-audit:
    uses: rafael-arkhe/arkhe/.github/workflows/reusable-guardrail-audit.yml@{sha}
""",
    )
    _write(
        tmp_path / "AGENTS.md",
        "Workflow de CI: job `ptbr-localization` em `.github/workflows/ci.yml`.\n",
    )

    report_path = tmp_path / "report.json"
    rc = audit_guardrails.main(
        [
            "--repo-root",
            str(tmp_path),
            "--report-out",
            str(report_path),
        ]
    )
    assert rc == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["status"] == "pass"
    assert report["finding_count"] == 0


def test_audit_guardrails_rejects_mutable_precommit_tag(tmp_path: Path) -> None:
    _write(
        tmp_path / ".pre-commit-config.yaml",
        """repos:
  - repo: https://github.com/astral-sh/ruff-pre-commit
    rev: v0.17.6
    hooks:
      - id: ruff-check
""",
    )
    _write(tmp_path / "AGENTS.md", "# AGENTS.md\n")

    rc = audit_guardrails.main(["--repo-root", str(tmp_path)])
    assert rc == 1


def test_audit_guardrails_rejects_nonexistent_agents_job(tmp_path: Path) -> None:
    sha = "b" * 40
    _write(
        tmp_path / ".pre-commit-config.yaml",
        f"""repos:
  - repo: https://github.com/astral-sh/ruff-pre-commit
    rev: {sha}
    hooks:
      - id: ruff-check
""",
    )
    _write(
        tmp_path / ".github" / "workflows" / "ci.yml",
        """name: CI
on: [pull_request]
jobs:
  ptbr-localization:
    runs-on: ubuntu-latest
    steps: []
""",
    )
    _write(
        tmp_path / "AGENTS.md",
        "Workflow de CI: job `ptbr-hygiene` em `.github/workflows/ci.yml`.\n",
    )

    rc = audit_guardrails.main(["--repo-root", str(tmp_path)])
    assert rc == 1


def test_audit_guardrails_rejects_unpinned_cross_repo_workflow(tmp_path: Path) -> None:
    sha = "c" * 40
    _write(
        tmp_path / ".pre-commit-config.yaml",
        f"""repos:
  - repo: https://github.com/astral-sh/ruff-pre-commit
    rev: {sha}
    hooks:
      - id: ruff-check
""",
    )
    _write(
        tmp_path / ".github" / "workflows" / "guardrail-audit.yml",
        """name: Guardrail Audit
on: [pull_request]
jobs:
  guardrail-audit:
    uses: rafael-arkhe/arkhe/.github/workflows/reusable-guardrail-audit.yml@main
""",
    )
    _write(tmp_path / "AGENTS.md", "# AGENTS.md\n")

    rc = audit_guardrails.main(["--repo-root", str(tmp_path)])
    assert rc == 1


def test_ruff_diff_check_ignores_untouched_legacy_and_fails_new_violations(
    tmp_path: Path,
) -> None:
    _git(tmp_path, "init")
    _git(tmp_path, "config", "user.email", "test@arkhe.local")
    _git(tmp_path, "config", "user.name", "Arkhe Test")

    _write(
        tmp_path / "pyproject.toml",
        """[tool.ruff]
target-version = "py310"
line-length = 100

[tool.ruff.lint]
select = ["E", "F", "I", "W"]
ignore = ["E501"]
""",
    )
    # Legacy file with pre-existing unused import on line 1
    _write(
        tmp_path / "legacy.py",
        "import os\n\n\ndef keep_one() -> int:\n    return 1\n",
    )
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "initial legacy commit")

    # Clean edit on new lines does not fail due to untouched legacy line 1
    _write(
        tmp_path / "legacy.py",
        "import os\n\n\ndef keep_one() -> int:\n    return 1\n\n\ndef keep_two() -> int:\n    return 2\n",
    )
    _git(tmp_path, "add", "legacy.py")
    _git(tmp_path, "commit", "-m", "clean addition")

    assert (
        ruff_diff_check.main(["--repo-root", str(tmp_path), "--base", "HEAD~1", "--head", "HEAD"])
        == 0
    )

    # New lint violation (unused local variable F841) on changed line MUST fail
    _write(
        tmp_path / "legacy.py",
        "import os\n\n\ndef keep_one() -> int:\n    return 1\n\n\ndef keep_two() -> int:\n    unused_var = 42\n    return 2\n",
    )
    _git(tmp_path, "add", "legacy.py")
    _git(tmp_path, "commit", "-m", "introduce lint violation")

    assert (
        ruff_diff_check.main(["--repo-root", str(tmp_path), "--base", "HEAD~1", "--head", "HEAD"])
        == 1
    )

    # New format violation on changed line MUST fail
    _write(
        tmp_path / "legacy.py",
        "import os\n\n\ndef keep_one() -> int:\n    return 1\n\n\ndef keep_two() -> int:\n    return   2\n",
    )
    _git(tmp_path, "add", "legacy.py")
    _git(tmp_path, "commit", "-m", "introduce format violation")

    assert (
        ruff_diff_check.main(["--repo-root", str(tmp_path), "--base", "HEAD~1", "--head", "HEAD"])
        == 1
    )
