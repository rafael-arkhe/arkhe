#!/usr/bin/env python3
"""Unit tests for tools/scripts/check_guardrail_hub_drift.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_guardrail_hub_drift as drift  # noqa: E402


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _git(repo_dir: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_hub_repo(hub_dir: Path) -> tuple[str, str]:
    """Create a minimal git repo with two commits and return (older_sha, head_sha)."""
    hub_dir.mkdir(parents=True, exist_ok=True)
    _git(hub_dir, "init")
    _git(hub_dir, "config", "user.name", "Test")
    _git(hub_dir, "config", "user.email", "test@example.com")

    _write(hub_dir / "README.md", "v1\n")
    _git(hub_dir, "add", "README.md")
    _git(hub_dir, "commit", "-m", "initial")
    older_sha = _git(hub_dir, "rev-parse", "HEAD")

    _write(hub_dir / "README.md", "v2\n")
    _git(hub_dir, "add", "README.md")
    _git(hub_dir, "commit", "-m", "second")
    head_sha = _git(hub_dir, "rev-parse", "HEAD")
    return older_sha, head_sha


def _workflow_text(
    uses_sha: str,
    hub_ref: str | None = None,
    validate_ci_parity: str | None = "true",
) -> str:
    lines = [
        "name: Guardrail Audit",
        "on: [pull_request]",
        "permissions:",
        "  contents: read",
        "jobs:",
        "  guardrail-audit:",
        f"    uses: rafael-arkhe/arkhe/.github/workflows/reusable-guardrail-audit.yml@{uses_sha} # main",
        "    with:",
    ]
    if hub_ref is not None:
        lines.append(f"      hub_ref: {hub_ref}")
    lines.extend(
        [
            "      validate_precommit: true",
            "      validate_toml: true",
            "      validate_cargo_metadata: true",
        ]
    )
    if validate_ci_parity is not None:
        lines.append(f"      validate_ci_parity: {validate_ci_parity}")
    return "\n".join(lines) + "\n"


class TestCheckGuardrailHubDrift(unittest.TestCase):
    def _write_manifest(self, path: Path, repos: list[str], max_lag: int = 0) -> None:
        payload = {
            "hub_repo": "rafael-arkhe/arkhe",
            "workflow_path": ".github/workflows/guardrail-audit.yml",
            "reusable_workflow": "rafael-arkhe/arkhe/.github/workflows/reusable-guardrail-audit.yml",
            "max_lag_commits": max_lag,
            "repositories": [{"repo": r, "branch": "main"} for r in repos],
        }
        _write(path, json.dumps(payload, indent=2) + "\n")

    def test_passes_when_all_pins_match_head_and_parity_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            _, head_sha = _init_hub_repo(hub)
            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            self._write_manifest(manifest, ["rafael-arkhe/repo-a", "rafael-arkhe/repo-b"])

            _write(
                ws / "repo-a" / ".github" / "workflows" / "guardrail-audit.yml",
                _workflow_text(head_sha, hub_ref=head_sha, validate_ci_parity="true"),
            )
            _write(
                ws / "repo-b" / ".github" / "workflows" / "guardrail-audit.yml",
                _workflow_text(head_sha, hub_ref=None, validate_ci_parity=None),
            )

            report_out = ws / "report.json"
            rc = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                    "--report-out",
                    str(report_out),
                ]
            )
            self.assertEqual(rc, 0)
            report = json.loads(report_out.read_text(encoding="utf-8"))
            self.assertEqual(report["violation_count"], 0)
            self.assertEqual(report["hub_sha"], head_sha)

    def test_fails_when_fixture_pins_stale_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            older_sha, _ = _init_hub_repo(hub)
            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            self._write_manifest(manifest, ["rafael-arkhe/repo-stale"])

            _write(
                ws / "repo-stale" / ".github" / "workflows" / "guardrail-audit.yml",
                _workflow_text(older_sha, hub_ref=older_sha, validate_ci_parity="true"),
            )

            rc = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                ]
            )
            self.assertEqual(rc, 1)

            # Allowed lag window of 1 commit should pass
            rc_allowed = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                    "--max-lag-commits",
                    "1",
                ]
            )
            self.assertEqual(rc_allowed, 0)

    def test_fails_when_validate_ci_parity_is_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            _, head_sha = _init_hub_repo(hub)
            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            self._write_manifest(manifest, ["rafael-arkhe/repo-disabled"])

            _write(
                ws / "repo-disabled" / ".github" / "workflows" / "guardrail-audit.yml",
                _workflow_text(head_sha, hub_ref=head_sha, validate_ci_parity="false"),
            )

            report_out = ws / "report.json"
            rc = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                    "--report-out",
                    str(report_out),
                ]
            )
            self.assertEqual(rc, 1)
            report = json.loads(report_out.read_text(encoding="utf-8"))
            self.assertEqual(report["violation_count"], 1)
            self.assertEqual(report["findings"][0]["category"], "parity-disabled")

    def test_fails_when_hub_ref_mismatches_uses_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            older_sha, head_sha = _init_hub_repo(hub)
            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            self._write_manifest(manifest, ["rafael-arkhe/repo-mismatch"])

            _write(
                ws / "repo-mismatch" / ".github" / "workflows" / "guardrail-audit.yml",
                _workflow_text(head_sha, hub_ref=older_sha, validate_ci_parity="true"),
            )

            rc = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                ]
            )
            self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
