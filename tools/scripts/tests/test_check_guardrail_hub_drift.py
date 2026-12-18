#!/usr/bin/env python3
"""Unit tests for tools/scripts/check_guardrail_hub_drift.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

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


def _init_hub_repo_with_guardrail_paths(hub_dir: Path) -> tuple[str, str, str]:
    """Create a git repo with two guardrail hub-path commits and one unrelated HEAD commit.

    Returns `(older_hub_sha, latest_hub_sha, head_sha)`.
    """
    hub_dir.mkdir(parents=True, exist_ok=True)
    _git(hub_dir, "init")
    _git(hub_dir, "config", "user.name", "Test")
    _git(hub_dir, "config", "user.email", "test@example.com")

    _write(hub_dir / "tools" / "scripts" / "audit_guardrails.py", "# v1\n")
    _write(hub_dir / ".github" / "workflows" / "reusable-guardrail-audit.yml", "name: v1\n")
    _git(hub_dir, "add", ".")
    _git(hub_dir, "commit", "-m", "initial guardrail hub")
    older_hub_sha = _git(hub_dir, "rev-parse", "HEAD")

    _write(hub_dir / "tools" / "scripts" / "audit_guardrails.py", "# v2\n")
    _git(hub_dir, "add", "tools/scripts/audit_guardrails.py")
    _git(hub_dir, "commit", "-m", "update guardrail audit script")
    latest_hub_sha = _git(hub_dir, "rev-parse", "HEAD")

    _write(hub_dir / "README.md", "unrelated change\n")
    _git(hub_dir, "add", "README.md")
    _git(hub_dir, "commit", "-m", "unrelated docs change")
    head_sha = _git(hub_dir, "rev-parse", "HEAD")
    return older_hub_sha, latest_hub_sha, head_sha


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
    def _write_manifest(
        self,
        path: Path,
        repos: list[str],
        max_lag: int = 0,
        hub_paths: list[str] | None = None,
    ) -> None:
        payload: dict[str, object] = {
            "hub_repo": "rafael-arkhe/arkhe",
            "workflow_path": ".github/workflows/guardrail-audit.yml",
            "reusable_workflow": "rafael-arkhe/arkhe/.github/workflows/reusable-guardrail-audit.yml",
            "max_lag_commits": max_lag,
            "repositories": [{"repo": r, "branch": "main"} for r in repos],
        }
        if hub_paths is not None:
            payload["hub_paths"] = hub_paths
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

    def test_passes_when_spoke_matches_last_hub_path_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            _, latest_hub_sha, head_sha = _init_hub_repo_with_guardrail_paths(hub)
            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            self._write_manifest(
                manifest,
                ["rafael-arkhe/repo-hub-aligned"],
                hub_paths=[
                    ".github/workflows/reusable-guardrail-audit.yml",
                    "tools/scripts/audit_guardrails.py",
                ],
            )

            _write(
                ws / "repo-hub-aligned" / ".github" / "workflows" / "guardrail-audit.yml",
                _workflow_text(latest_hub_sha, hub_ref=latest_hub_sha, validate_ci_parity="true"),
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
            self.assertEqual(report["required_hub_sha"], latest_hub_sha)

    def test_fails_when_spoke_lags_behind_hub_path_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            older_hub_sha, latest_hub_sha, _ = _init_hub_repo_with_guardrail_paths(hub)
            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            self._write_manifest(
                manifest,
                ["rafael-arkhe/repo-hub-stale"],
                hub_paths=[
                    ".github/workflows/reusable-guardrail-audit.yml",
                    "tools/scripts/audit_guardrails.py",
                ],
            )

            _write(
                ws / "repo-hub-stale" / ".github" / "workflows" / "guardrail-audit.yml",
                _workflow_text(older_hub_sha, hub_ref=older_hub_sha, validate_ci_parity="true"),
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
            self.assertEqual(report["findings"][0]["category"], "hub-sha-drift")
            self.assertIn("1 hub-path commit(s)", report["findings"][0]["message"])
            self.assertIn(latest_hub_sha, report["findings"][0]["message"])

            # Lag is 1 hub-path commit (even though total HEAD lag is 2 commits)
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

    def test_fails_closed_on_http_404_for_private_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            _, head_sha = _init_hub_repo(hub)
            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            self._write_manifest(manifest, ["rafael-arkhe/arkhe-os"])

            report_out = ws / "report.json"
            err_404 = urllib.error.HTTPError(
                url="https://api.github.com/repos/rafael-arkhe/arkhe-os/contents/.github/workflows/guardrail-audit.yml",
                code=404,
                msg="Not Found",
                hdrs=None,  # type: ignore[arg-type]
                fp=None,
            )
            with mock.patch.object(drift, "_fetch_workflow_github", side_effect=err_404):
                rc = drift.main(
                    [
                        "--repo-root",
                        str(hub),
                        "--workspace-root",
                        str(ws),
                        "--manifest",
                        str(manifest),
                        "--source",
                        "github",
                        "--hub-sha",
                        head_sha,
                        "--report-out",
                        str(report_out),
                    ]
                )
            self.assertEqual(rc, 1)
            report = json.loads(report_out.read_text(encoding="utf-8"))
            self.assertEqual(report["violation_count"], 1)
            self.assertEqual(report["findings"][0]["category"], "fetch-error")
            self.assertIn("HTTP 404", report["findings"][0]["message"])
            self.assertIn("GUARDRAIL_HUB_READ_TOKEN", report["findings"][0]["message"])


if __name__ == "__main__":
    unittest.main()
