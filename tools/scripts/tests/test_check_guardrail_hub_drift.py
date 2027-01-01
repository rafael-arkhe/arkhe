#!/usr/bin/env python3
"""Unit tests for tools/scripts/check_guardrail_hub_drift.py."""

from __future__ import annotations

import contextlib
import io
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


def _ptbr_workflow_text(
    uses_sha: str,
    glossary_ref: str | None = None,
) -> str:
    lines = [
        "name: pt-BR Governance",
        "on: [pull_request]",
        "permissions:",
        "  contents: read",
        "jobs:",
        "  ptbr-guard:",
        f"    uses: rafael-arkhe/arkhe/.github/workflows/reusable-ptbr-guard.yml@{uses_sha} # main",
        "    with:",
        "      baseline_path: .github/ptbr-baseline.json",
        "      config_path: .github/ptbr-guard.json",
    ]
    if glossary_ref is not None:
        lines.append(f"      glossary_ref: {glossary_ref}")
    lines.append("      artifact_name: ptbr-governance-report-demo")
    return "\n".join(lines) + "\n"


def _workflow_lint_text(
    uses_sha: str,
    tools_ref: str | None = None,
) -> str:
    lines = [
        "name: Workflow Lint",
        "on: [pull_request]",
        "permissions:",
        "  contents: read",
        "jobs:",
        "  workflow-lint:",
        f"    uses: rafael-arkhe/arkhe/.github/workflows/reusable-workflow-guard.yml@{uses_sha}",
        "    with:",
    ]
    if tools_ref is not None:
        lines.append(f"      tools_ref: {tools_ref}")
    lines.append("      baseline_path: .github/workflow-lint-baseline.json")
    lines.append("      artifact_name: workflow-lint-report-demo")
    return "\n".join(lines) + "\n"


def _init_hub_repo_with_multi_workflow_paths(hub_dir: Path) -> tuple[str, str, str, str]:
    """Create a git repo with guardrail + ptbr hub-path commits and an unrelated HEAD commit.

    Returns `(older_sha, latest_guardrail_sha, latest_ptbr_sha, head_sha)`.
    """
    hub_dir.mkdir(parents=True, exist_ok=True)
    _git(hub_dir, "init")
    _git(hub_dir, "config", "user.name", "Test")
    _git(hub_dir, "config", "user.email", "test@example.com")

    _write(hub_dir / "tools" / "scripts" / "audit_guardrails.py", "# v1\n")
    _write(hub_dir / ".github" / "workflows" / "reusable-guardrail-audit.yml", "name: v1\n")
    _write(hub_dir / "tools" / "scripts" / "ptbr_guard.py", "# v1\n")
    _write(hub_dir / ".github" / "workflows" / "reusable-ptbr-guard.yml", "name: v1\n")
    _git(hub_dir, "add", ".")
    _git(hub_dir, "commit", "-m", "initial hub workflows")
    older_sha = _git(hub_dir, "rev-parse", "HEAD")

    _write(hub_dir / "tools" / "scripts" / "audit_guardrails.py", "# v2\n")
    _git(hub_dir, "add", "tools/scripts/audit_guardrails.py")
    _git(hub_dir, "commit", "-m", "update guardrail audit script")
    latest_guardrail_sha = _git(hub_dir, "rev-parse", "HEAD")

    _write(hub_dir / "tools" / "scripts" / "ptbr_guard.py", "# v2\n")
    _git(hub_dir, "add", "tools/scripts/ptbr_guard.py")
    _git(hub_dir, "commit", "-m", "update ptbr guard script")
    latest_ptbr_sha = _git(hub_dir, "rev-parse", "HEAD")

    _write(hub_dir / "README.md", "unrelated change\n")
    _git(hub_dir, "add", "README.md")
    _git(hub_dir, "commit", "-m", "unrelated docs change")
    head_sha = _git(hub_dir, "rev-parse", "HEAD")
    return older_sha, latest_guardrail_sha, latest_ptbr_sha, head_sha


class TestCheckGuardrailHubDrift(unittest.TestCase):
    def _write_manifest(
        self,
        path: Path,
        repos: list[str],
        max_lag: int = 0,
        hub_paths: list[str] | None = None,
        workflows: list[dict[str, object]] | None = None,
    ) -> None:
        payload: dict[str, object] = {
            "hub_repo": "rafael-arkhe/arkhe",
            "max_lag_commits": max_lag,
            "repositories": [{"repo": r, "branch": "main"} for r in repos],
        }
        if workflows is not None:
            payload["workflows"] = workflows
        else:
            payload["workflow_path"] = ".github/workflows/guardrail-audit.yml"
            payload["reusable_workflow"] = (
                "rafael-arkhe/arkhe/.github/workflows/reusable-guardrail-audit.yml"
            )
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

        # Multi-workflow manifest: spoke aligned on guardrail-audit.yml but lagging on
        # reusable-ptbr-guard.yml must also fail closed.
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            older_sha, latest_guardrail_sha, latest_ptbr_sha, head_sha = (
                _init_hub_repo_with_multi_workflow_paths(hub)
            )
            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            self._write_manifest(
                manifest,
                ["rafael-arkhe/repo-multi"],
                workflows=[
                    {
                        "workflow_path": ".github/workflows/guardrail-audit.yml",
                        "reusable_workflow": (
                            "rafael-arkhe/arkhe/.github/workflows/reusable-guardrail-audit.yml"
                        ),
                        "ref_input": "hub_ref",
                        "check_ci_parity": True,
                        "hub_paths": [
                            ".github/workflows/reusable-guardrail-audit.yml",
                            "tools/scripts/audit_guardrails.py",
                        ],
                    },
                    {
                        "workflow_path": ".github/workflows/ptbr-governance.yml",
                        "reusable_workflow": (
                            "rafael-arkhe/arkhe/.github/workflows/reusable-ptbr-guard.yml"
                        ),
                        "ref_input": "glossary_ref",
                        "check_ci_parity": False,
                        "hub_paths": [
                            ".github/workflows/reusable-ptbr-guard.yml",
                            "tools/scripts/ptbr_guard.py",
                        ],
                    },
                ],
            )

            _write(
                ws / "repo-multi" / ".github" / "workflows" / "guardrail-audit.yml",
                _workflow_text(
                    latest_guardrail_sha,
                    hub_ref=latest_guardrail_sha,
                    validate_ci_parity="true",
                ),
            )
            _write(
                ws / "repo-multi" / ".github" / "workflows" / "ptbr-governance.yml",
                _ptbr_workflow_text(older_sha, glossary_ref=older_sha),
            )

            report_out = ws / "report-multi.json"
            rc_ptbr_stale = drift.main(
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
            self.assertEqual(rc_ptbr_stale, 1)
            report = json.loads(report_out.read_text(encoding="utf-8"))
            self.assertEqual(report["hub_sha"], head_sha)
            self.assertEqual(report["violation_count"], 1)
            self.assertEqual(report["findings"][0]["category"], "hub-sha-drift")
            self.assertEqual(report["findings"][0]["file"], ".github/workflows/ptbr-governance.yml")
            self.assertIn("1 hub-path commit(s)", report["findings"][0]["message"])
            self.assertIn(latest_ptbr_sha, report["findings"][0]["message"])

            # Aligning ptbr-governance.yml to latest_ptbr_sha passes both workflows.
            _write(
                ws / "repo-multi" / ".github" / "workflows" / "ptbr-governance.yml",
                _ptbr_workflow_text(latest_ptbr_sha, glossary_ref=latest_ptbr_sha),
            )
            rc_all_aligned = drift.main(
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
            self.assertEqual(rc_all_aligned, 0)
            report_ok = json.loads(report_out.read_text(encoding="utf-8"))
            self.assertEqual(report_ok["violation_count"], 0)
            self.assertEqual(len(report_ok["workflows"]), 2)

    def test_multi_workflow_manifest_detects_ptbr_glossary_ref_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            older_sha, latest_guardrail_sha, latest_ptbr_sha, _ = (
                _init_hub_repo_with_multi_workflow_paths(hub)
            )
            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            self._write_manifest(
                manifest,
                ["rafael-arkhe/repo-ptbr-mismatch"],
                workflows=[
                    {
                        "workflow_path": ".github/workflows/guardrail-audit.yml",
                        "reusable_workflow": (
                            "rafael-arkhe/arkhe/.github/workflows/reusable-guardrail-audit.yml"
                        ),
                        "ref_input": "hub_ref",
                        "check_ci_parity": True,
                        "hub_paths": [
                            ".github/workflows/reusable-guardrail-audit.yml",
                            "tools/scripts/audit_guardrails.py",
                        ],
                    },
                    {
                        "workflow_path": ".github/workflows/ptbr-governance.yml",
                        "reusable_workflow": (
                            "rafael-arkhe/arkhe/.github/workflows/reusable-ptbr-guard.yml"
                        ),
                        "ref_input": "glossary_ref",
                        "check_ci_parity": False,
                        "hub_paths": [
                            ".github/workflows/reusable-ptbr-guard.yml",
                            "tools/scripts/ptbr_guard.py",
                        ],
                    },
                ],
            )
            _write(
                ws / "repo-ptbr-mismatch" / ".github" / "workflows" / "guardrail-audit.yml",
                _workflow_text(
                    latest_guardrail_sha,
                    hub_ref=latest_guardrail_sha,
                    validate_ci_parity="true",
                ),
            )
            _write(
                ws / "repo-ptbr-mismatch" / ".github" / "workflows" / "ptbr-governance.yml",
                _ptbr_workflow_text(latest_ptbr_sha, glossary_ref=older_sha),
            )

            report_out = ws / "report-mismatch.json"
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
            self.assertEqual(report["findings"][0]["category"], "hub-ref-mismatch")
            self.assertEqual(report["findings"][0]["file"], ".github/workflows/ptbr-governance.yml")
            self.assertIn("glossary_ref", report["findings"][0]["message"])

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

    def test_canonical_manifest_tracks_active_satellites(self) -> None:
        manifest = json.loads(drift.DEFAULT_MANIFEST.read_text(encoding="utf-8"))
        repos = {entry["repo"]: entry["branch"] for entry in manifest["repositories"]}
        self.assertEqual(
            repos,
            {
                "rafael-arkhe/arkhe-chain": "main",
                "rafael-arkhe/arkhe-os": "main",
                "rafael-arkhe/arkhe-solana": "init-arkhe-repo-structure-12616459070799208584",
                "rafael-arkhe/DataTablesSrc": "master",
                "rafael-arkhe/LMCache": "dev",
                "rafael-arkhe/quadratic-agi": "create-quadratic-agi-repo-10910192364603196741",
                "rafael-arkhe/rbb-arkhe": "master",
            },
        )

    def test_canonical_manifest_datatablessrc_passes_drift_validation(self) -> None:
        manifest = json.loads(drift.DEFAULT_MANIFEST.read_text(encoding="utf-8"))
        repo_entries = manifest["repositories"]
        repo_names = [entry["repo"] for entry in repo_entries]
        self.assertEqual(len(repo_names), len(set(repo_names)))

        matches = [
            entry for entry in repo_entries if entry.get("repo") == "rafael-arkhe/DataTablesSrc"
        ]
        self.assertEqual(
            matches,
            [{"repo": "rafael-arkhe/DataTablesSrc", "branch": "master"}],
        )
        for min_key in (
            "min_supported_dora_hub_sha",
            "min_supported_ptbr_hub_sha",
            "min_supported_workflow_lint_hub_sha",
        ):
            self.assertRegex(manifest[min_key], drift.SHA40_RE)

        with tempfile.TemporaryDirectory() as tmp:
            hub_dir = Path(tmp) / "hub"
            older_sha, head_sha = _init_hub_repo(hub_dir)
            hermetic_manifest = dict(manifest)
            hermetic_manifest["min_supported_dora_hub_sha"] = older_sha
            hermetic_manifest["min_supported_ptbr_hub_sha"] = older_sha
            hermetic_manifest["min_supported_workflow_lint_hub_sha"] = older_sha
            manifest_path = Path(tmp) / "guardrail-hub-manifest.json"
            _write(manifest_path, json.dumps(hermetic_manifest, indent=2) + "\n")

            ws = Path(tmp) / "workspace"
            sat_dir = ws / "DataTablesSrc"
            for wf in manifest["workflows"]:
                ref_input = str(wf.get("ref_input", "")).strip()
                lines = [
                    "name: Guardrail Caller",
                    "on: [pull_request]",
                    "permissions:",
                    "  contents: read",
                    "jobs:",
                    "  check:",
                    f"    uses: {wf['reusable_workflow']}@{head_sha}",
                ]
                if ref_input or wf.get("check_ci_parity"):
                    lines.append("    with:")
                    if ref_input:
                        lines.append(f'      {ref_input}: "{head_sha}"')
                    if wf.get("check_ci_parity"):
                        lines.append("      validate_ci_parity: true")
                _write(sat_dir / wf["workflow_path"], "\n".join(lines) + "\n")

            _write(
                sat_dir / ".github" / "workflows" / "security.yml",
                "\n".join(
                    [
                        "name: Security Scan",
                        "on: [pull_request]",
                        "permissions:",
                        "  contents: read",
                        "jobs:",
                        "  trivy:",
                        f"    uses: rafael-arkhe/arkhe/.github/workflows/reusable-trivy-scan.yml@{head_sha}",
                    ]
                )
                + "\n",
            )

            report_out = Path(tmp) / "datatablessrc-report.json"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = drift.main(
                    [
                        "--repo-root",
                        str(hub_dir),
                        "--workspace-root",
                        str(ws),
                        "--manifest",
                        str(manifest_path),
                        "--source",
                        "local",
                        "--repos",
                        "rafael-arkhe/DataTablesSrc",
                        "--report-out",
                        str(report_out),
                    ]
                )
            self.assertEqual(rc, 0)
            report = json.loads(report_out.read_text(encoding="utf-8"))
            self.assertEqual(report["checked_repositories"], ["rafael-arkhe/DataTablesSrc"])
            self.assertEqual(report["violation_count"], 0)
            self.assertEqual(report["findings"], [])

    def test_canonical_manifest_lmcache_passes_drift_validation(self) -> None:
        manifest = json.loads(drift.DEFAULT_MANIFEST.read_text(encoding="utf-8"))
        repo_entries = manifest["repositories"]
        repo_names = [entry["repo"] for entry in repo_entries]
        self.assertEqual(len(repo_names), len(set(repo_names)))

        matches = [entry for entry in repo_entries if entry.get("repo") == "rafael-arkhe/LMCache"]
        self.assertEqual(
            matches,
            [{"repo": "rafael-arkhe/LMCache", "branch": "dev"}],
        )
        for min_key in (
            "min_supported_dora_hub_sha",
            "min_supported_ptbr_hub_sha",
            "min_supported_workflow_lint_hub_sha",
        ):
            self.assertRegex(manifest[min_key], drift.SHA40_RE)

        with tempfile.TemporaryDirectory() as tmp:
            hub_dir = Path(tmp) / "hub"
            older_sha, head_sha = _init_hub_repo(hub_dir)
            hermetic_manifest = dict(manifest)
            hermetic_manifest["min_supported_dora_hub_sha"] = older_sha
            hermetic_manifest["min_supported_ptbr_hub_sha"] = older_sha
            hermetic_manifest["min_supported_workflow_lint_hub_sha"] = older_sha
            manifest_path = Path(tmp) / "guardrail-hub-manifest.json"
            _write(manifest_path, json.dumps(hermetic_manifest, indent=2) + "\n")

            ws = Path(tmp) / "workspace"
            sat_dir = ws / "LMCache"
            for wf in manifest["workflows"]:
                ref_input = str(wf.get("ref_input", "")).strip()
                lines = [
                    "name: Guardrail Caller",
                    "on: [pull_request]",
                    "permissions:",
                    "  contents: read",
                    "jobs:",
                    "  check:",
                    f"    uses: {wf['reusable_workflow']}@{head_sha}",
                ]
                if ref_input or wf.get("check_ci_parity"):
                    lines.append("    with:")
                    if ref_input:
                        lines.append(f'      {ref_input}: "{head_sha}"')
                    if wf.get("check_ci_parity"):
                        lines.append("      validate_ci_parity: true")
                _write(sat_dir / wf["workflow_path"], "\n".join(lines) + "\n")

            _write(
                sat_dir / ".github" / "workflows" / "security.yml",
                "\n".join(
                    [
                        "name: Security Scan",
                        "on: [pull_request]",
                        "permissions:",
                        "  contents: read",
                        "jobs:",
                        "  trivy:",
                        f"    uses: rafael-arkhe/arkhe/.github/workflows/reusable-trivy-scan.yml@{head_sha}",
                    ]
                )
                + "\n",
            )

            report_out = Path(tmp) / "lmcache-report.json"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = drift.main(
                    [
                        "--repo-root",
                        str(hub_dir),
                        "--workspace-root",
                        str(ws),
                        "--manifest",
                        str(manifest_path),
                        "--source",
                        "local",
                        "--repos",
                        "rafael-arkhe/LMCache",
                        "--report-out",
                        str(report_out),
                    ]
                )
            self.assertEqual(rc, 0)
            report = json.loads(report_out.read_text(encoding="utf-8"))
            self.assertEqual(report["checked_repositories"], ["rafael-arkhe/LMCache"])
            self.assertEqual(report["violation_count"], 0)
            self.assertEqual(report["findings"], [])

    def test_canonical_manifest_tracks_all_guardrail_reusable_workflows(self) -> None:
        manifest = json.loads(drift.DEFAULT_MANIFEST.read_text(encoding="utf-8"))
        workflows = {entry["workflow_path"]: entry for entry in manifest["workflows"]}
        self.assertEqual(
            set(workflows.keys()),
            {
                ".github/workflows/guardrail-audit.yml",
                ".github/workflows/ptbr-governance.yml",
                ".github/workflows/ci-supply-chain-guard.yml",
                ".github/workflows/workflow-permissions-guard.yml",
                ".github/workflows/workflow-lint.yml",
                ".github/workflows/dora-metrics.yml",
            },
        )
        self.assertEqual(
            workflows[".github/workflows/ci-supply-chain-guard.yml"],
            {
                "workflow_path": ".github/workflows/ci-supply-chain-guard.yml",
                "reusable_workflow": (
                    "rafael-arkhe/arkhe/.github/workflows/reusable-ci-supply-chain-guard.yml"
                ),
                "ref_input": "guard_ref",
                "check_ci_parity": False,
                "hub_paths": [
                    ".github/workflows/reusable-ci-supply-chain-guard.yml",
                    "tools/scripts/ci_supply_chain_guard.py",
                ],
            },
        )
        self.assertEqual(
            workflows[".github/workflows/workflow-permissions-guard.yml"],
            {
                "workflow_path": ".github/workflows/workflow-permissions-guard.yml",
                "reusable_workflow": (
                    "rafael-arkhe/arkhe/.github/workflows/reusable-workflow-permissions-guard.yml"
                ),
                "ref_input": "tools_ref",
                "check_ci_parity": False,
                "hub_paths": [
                    ".github/workflows/reusable-workflow-permissions-guard.yml",
                    "tools/scripts/workflow_permissions_guard.py",
                ],
            },
        )
        self.assertEqual(
            workflows[".github/workflows/workflow-lint.yml"],
            {
                "workflow_path": ".github/workflows/workflow-lint.yml",
                "reusable_workflow": (
                    "rafael-arkhe/arkhe/.github/workflows/reusable-workflow-guard.yml"
                ),
                "ref_input": "tools_ref",
                "check_ci_parity": False,
                "hub_paths": [
                    ".github/workflows/reusable-workflow-guard.yml",
                    "tools/scripts/validate_workflows.py",
                    "tools/scripts/check_workflow_hygiene.py",
                ],
            },
        )
        self.assertEqual(
            workflows[".github/workflows/dora-metrics.yml"],
            {
                "workflow_path": ".github/workflows/dora-metrics.yml",
                "reusable_workflow": (
                    "rafael-arkhe/arkhe/.github/workflows/reusable-dora-metrics.yml"
                ),
                "ref_input": "hub_ref",
                "check_ci_parity": False,
                "hub_paths": [
                    ".github/workflows/reusable-dora-metrics.yml",
                    "scripts/dora_metrics.py",
                ],
            },
        )

    def test_detects_drift_and_ref_mismatch_for_dora_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            older_sha, head_sha = _init_hub_repo(hub)
            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            self._write_manifest(
                manifest,
                ["rafael-arkhe/repo-dora-stale", "rafael-arkhe/repo-dora-mismatch"],
                workflows=[
                    {
                        "workflow_path": ".github/workflows/dora-metrics.yml",
                        "reusable_workflow": (
                            "rafael-arkhe/arkhe/.github/workflows/reusable-dora-metrics.yml"
                        ),
                        "ref_input": "hub_ref",
                        "check_ci_parity": False,
                        "hub_paths": [],
                    }
                ],
            )
            _write(
                ws / "repo-dora-stale" / ".github" / "workflows" / "dora-metrics.yml",
                (
                    "jobs:\n"
                    "  dora-metrics:\n"
                    "    uses: rafael-arkhe/arkhe/.github/workflows/"
                    f"reusable-dora-metrics.yml@{older_sha}\n"
                    "    with:\n"
                    f"      hub_ref: {older_sha}\n"
                ),
            )
            _write(
                ws / "repo-dora-mismatch" / ".github" / "workflows" / "dora-metrics.yml",
                (
                    "jobs:\n"
                    "  dora-metrics:\n"
                    "    uses: rafael-arkhe/arkhe/.github/workflows/"
                    f"reusable-dora-metrics.yml@{head_sha}\n"
                    "    with:\n"
                    f"      hub_ref: {older_sha}\n"
                ),
            )

            report_out = ws / "report-dora.json"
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
            self.assertEqual(report["violation_count"], 2)
            by_repo = {f["repo"]: f["category"] for f in report["findings"]}
            self.assertEqual(
                by_repo,
                {
                    "rafael-arkhe/repo-dora-stale": "hub-sha-drift",
                    "rafael-arkhe/repo-dora-mismatch": "hub-ref-mismatch",
                },
            )

    def test_dora_metrics_caller_drift_detected(self) -> None:
        canonical_manifest = json.loads(drift.DEFAULT_MANIFEST.read_text(encoding="utf-8"))
        dora_entries = [
            entry
            for entry in canonical_manifest.get("workflows", [])
            if entry.get("workflow_path") == ".github/workflows/dora-metrics.yml"
        ]
        self.assertEqual(
            len(dora_entries),
            1,
            "guardrail-hub-manifest.json must register .github/workflows/dora-metrics.yml",
        )
        dora_spec = dora_entries[0]

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            hub.mkdir(parents=True, exist_ok=True)
            _git(hub, "init")
            _git(hub, "config", "user.name", "Test")
            _git(hub, "config", "user.email", "test@example.com")

            _write(hub / ".github" / "workflows" / "reusable-dora-metrics.yml", "name: DORA v1\n")
            _write(hub / "scripts" / "dora_metrics.py", "# v1\n")
            _git(hub, "add", ".")
            _git(hub, "commit", "-m", "initial dora workflow")
            older_dora_sha = _git(hub, "rev-parse", "HEAD")

            _write(hub / "scripts" / "dora_metrics.py", "# v2 GH_TOKEN fallback\n")
            _git(hub, "add", "scripts/dora_metrics.py")
            _git(hub, "commit", "-m", "update dora metrics script")
            latest_dora_sha = _git(hub, "rev-parse", "HEAD")

            _write(hub / "README.md", "unrelated docs change\n")
            _git(hub, "add", "README.md")
            _git(hub, "commit", "-m", "unrelated change")
            head_sha = _git(hub, "rev-parse", "HEAD")

            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            self._write_manifest(
                manifest,
                [
                    "rafael-arkhe/repo-dora-stale",
                    "rafael-arkhe/repo-dora-non-sha",
                    "rafael-arkhe/repo-dora-ref-mismatch",
                ],
                workflows=[dora_spec],
            )

            def _dora_caller(repo_name: str, uses_ref: str, hub_ref: str) -> str:
                return (
                    "name: DORA Metrics\n"
                    "on:\n"
                    "  workflow_dispatch:\n"
                    "permissions:\n"
                    "  contents: read\n"
                    "jobs:\n"
                    "  dora-metrics:\n"
                    f"    name: Collect DORA Metrics ({repo_name})\n"
                    f"    uses: {dora_spec['reusable_workflow']}@{uses_ref} # main\n"
                    "    with:\n"
                    f"      repositories: rafael-arkhe/{repo_name}\n"
                    f"      hub_ref: {hub_ref}\n"
                )

            _write(
                ws / "repo-dora-stale" / ".github" / "workflows" / "dora-metrics.yml",
                _dora_caller("repo-dora-stale", older_dora_sha, older_dora_sha),
            )
            _write(
                ws / "repo-dora-non-sha" / ".github" / "workflows" / "dora-metrics.yml",
                _dora_caller("repo-dora-non-sha", "main", "main"),
            )
            _write(
                ws / "repo-dora-ref-mismatch" / ".github" / "workflows" / "dora-metrics.yml",
                _dora_caller("repo-dora-ref-mismatch", latest_dora_sha, older_dora_sha),
            )

            report_out = ws / "report-dora-contract.json"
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
            self.assertEqual(report["hub_sha"], head_sha)
            self.assertEqual(report["workflows"][0]["required_hub_sha"], latest_dora_sha)
            by_repo: dict[str, set[str]] = {}
            for finding in report["findings"]:
                by_repo.setdefault(finding["repo"], set()).add(finding["category"])
            self.assertEqual(
                by_repo,
                {
                    "rafael-arkhe/repo-dora-stale": {"hub-sha-drift"},
                    "rafael-arkhe/repo-dora-non-sha": {"non-sha-pin"},
                    "rafael-arkhe/repo-dora-ref-mismatch": {"hub-ref-mismatch"},
                },
            )
            stale_finding = next(
                f for f in report["findings"] if f["repo"] == "rafael-arkhe/repo-dora-stale"
            )
            self.assertIn("1 hub-path commit(s)", stale_finding["message"])
            self.assertIn(latest_dora_sha, stale_finding["message"])

            # Aligning all satellites to latest_dora_sha (uses + hub_ref) passes even when
            # hub HEAD has an unrelated commit ahead of latest_dora_sha.
            for repo_name in ("repo-dora-stale", "repo-dora-non-sha", "repo-dora-ref-mismatch"):
                _write(
                    ws / repo_name / ".github" / "workflows" / "dora-metrics.yml",
                    _dora_caller(repo_name, latest_dora_sha, latest_dora_sha),
                )

            rc_ok = drift.main(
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
            self.assertEqual(rc_ok, 0)
            report_ok = json.loads(report_out.read_text(encoding="utf-8"))
            self.assertEqual(report_ok["violation_count"], 0)
            self.assertEqual(report_ok["workflows"][0]["required_hub_sha"], latest_dora_sha)

    def test_detects_drift_and_ref_mismatch_for_supply_chain_permissions_and_lint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            older_sha, head_sha = _init_hub_repo(hub)
            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            self._write_manifest(
                manifest,
                ["rafael-arkhe/repo-guardrails"],
                workflows=[
                    {
                        "workflow_path": ".github/workflows/ci-supply-chain-guard.yml",
                        "reusable_workflow": (
                            "rafael-arkhe/arkhe/.github/workflows/reusable-ci-supply-chain-guard.yml"
                        ),
                        "ref_input": "guard_ref",
                        "check_ci_parity": False,
                        "hub_paths": [],
                    },
                    {
                        "workflow_path": ".github/workflows/workflow-permissions-guard.yml",
                        "reusable_workflow": (
                            "rafael-arkhe/arkhe/.github/workflows/"
                            "reusable-workflow-permissions-guard.yml"
                        ),
                        "ref_input": "tools_ref",
                        "check_ci_parity": False,
                        "hub_paths": [],
                    },
                    {
                        "workflow_path": ".github/workflows/workflow-lint.yml",
                        "reusable_workflow": (
                            "rafael-arkhe/arkhe/.github/workflows/reusable-workflow-guard.yml"
                        ),
                        "ref_input": "tools_ref",
                        "check_ci_parity": False,
                        "hub_paths": [],
                    },
                ],
            )
            _write(
                ws / "repo-guardrails" / ".github" / "workflows" / "ci-supply-chain-guard.yml",
                (
                    "jobs:\n"
                    "  supply-chain-guard:\n"
                    "    uses: rafael-arkhe/arkhe/.github/workflows/"
                    f"reusable-ci-supply-chain-guard.yml@{older_sha}\n"
                    "    with:\n"
                    f"      guard_ref: {older_sha}\n"
                ),
            )
            _write(
                ws / "repo-guardrails" / ".github" / "workflows" / "workflow-permissions-guard.yml",
                (
                    "jobs:\n"
                    "  workflow-permissions-guard:\n"
                    "    uses: rafael-arkhe/arkhe/.github/workflows/"
                    f"reusable-workflow-permissions-guard.yml@{head_sha}\n"
                    "    with:\n"
                    f"      tools_ref: {older_sha}\n"
                ),
            )
            _write(
                ws / "repo-guardrails" / ".github" / "workflows" / "workflow-lint.yml",
                (
                    "jobs:\n"
                    "  workflow-lint:\n"
                    "    uses: rafael-arkhe/arkhe/.github/workflows/"
                    f"reusable-workflow-guard.yml@{older_sha}\n"
                    "    with:\n"
                    f"      tools_ref: {older_sha}\n"
                ),
            )

            report_out = ws / "report-guardrails.json"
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
            self.assertEqual(report["violation_count"], 3)
            by_file = {f["file"]: f["category"] for f in report["findings"]}
            self.assertEqual(
                by_file,
                {
                    ".github/workflows/ci-supply-chain-guard.yml": "hub-sha-drift",
                    ".github/workflows/workflow-permissions-guard.yml": "hub-ref-mismatch",
                    ".github/workflows/workflow-lint.yml": "hub-sha-drift",
                },
            )

    def test_fails_closed_when_spoke_pins_orphan_non_ancestor_sha(self) -> None:
        canonical_manifest = json.loads(drift.DEFAULT_MANIFEST.read_text(encoding="utf-8"))
        ptbr_entries = [
            entry
            for entry in canonical_manifest.get("workflows", [])
            if entry.get("workflow_path") == ".github/workflows/ptbr-governance.yml"
        ]
        self.assertEqual(
            len(ptbr_entries),
            1,
            "guardrail-hub-manifest.json must register .github/workflows/ptbr-governance.yml",
        )
        ptbr_spec = ptbr_entries[0]

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            _, _, latest_ptbr_sha, head_sha = _init_hub_repo_with_multi_workflow_paths(hub)
            default_branch = _git(hub, "rev-parse", "--abbrev-ref", "HEAD")

            # Create a real orphan commit outside the main branch ancestry.
            _git(hub, "checkout", "--orphan", "orphan-branch")
            _git(hub, "rm", "-rf", ".")
            _write(hub / "tools" / "scripts" / "ptbr_guard.py", "# orphan commit\n")
            _git(hub, "add", "tools/scripts/ptbr_guard.py")
            _git(hub, "commit", "-m", "orphan ptbr commit outside main")
            orphan_branch_sha = _git(hub, "rev-parse", "HEAD")
            _git(hub, "checkout", default_branch)

            # Also verify a 40-char hex SHA absent from local hub history (e.g., force-pushed PR).
            unknown_orphan_sha = "062a894b27850476c2ba2bf99c519c9328148a00"

            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            self._write_manifest(
                manifest,
                ["rafael-arkhe/repo-orphan-branch", "rafael-arkhe/repo-orphan-unknown"],
                workflows=[ptbr_spec],
            )
            _write(
                ws / "repo-orphan-branch" / ".github" / "workflows" / "ptbr-governance.yml",
                _ptbr_workflow_text(orphan_branch_sha, glossary_ref=orphan_branch_sha),
            )
            _write(
                ws / "repo-orphan-unknown" / ".github" / "workflows" / "ptbr-governance.yml",
                _ptbr_workflow_text(unknown_orphan_sha, glossary_ref=unknown_orphan_sha),
            )

            # Must fail closed for both default max_lag=0 and relaxed max_lag=10.
            for max_lag in ("0", "10"):
                report_out = ws / f"report-orphan-lag-{max_lag}.json"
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
                        "--max-lag-commits",
                        max_lag,
                        "--report-out",
                        str(report_out),
                    ]
                )
                self.assertEqual(rc, 1)
                report = json.loads(report_out.read_text(encoding="utf-8"))
                self.assertEqual(report["hub_sha"], head_sha)
                self.assertEqual(report["violation_count"], 2)
                by_repo = {f["repo"]: f for f in report["findings"]}
                self.assertEqual(
                    set(by_repo.keys()),
                    {"rafael-arkhe/repo-orphan-branch", "rafael-arkhe/repo-orphan-unknown"},
                )
                for finding in by_repo.values():
                    self.assertEqual(finding["category"], "hub-sha-drift")
                    self.assertEqual(finding["file"], ".github/workflows/ptbr-governance.yml")
                    self.assertIn("not an ancestor of hub HEAD", finding["message"])
                    self.assertIn(latest_ptbr_sha, finding["message"])

            # Aligning both satellites to latest_ptbr_sha on main restores rc=0.
            for repo_name in ("repo-orphan-branch", "repo-orphan-unknown"):
                _write(
                    ws / repo_name / ".github" / "workflows" / "ptbr-governance.yml",
                    _ptbr_workflow_text(latest_ptbr_sha, glossary_ref=latest_ptbr_sha),
                )
            report_ok_out = ws / "report-orphan-fixed.json"
            rc_ok = drift.main(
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
                    str(report_ok_out),
                ]
            )
            self.assertEqual(rc_ok, 0)
            report_ok = json.loads(report_ok_out.read_text(encoding="utf-8"))
            self.assertEqual(report_ok["violation_count"], 0)

    def test_fails_when_action_or_release_publish_pins_diverge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            older_sha, head_sha = _init_hub_repo(hub)
            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            self._write_manifest(manifest, ["rafael-arkhe/repo-divergent"])

            repo_wf = ws / "repo-divergent" / ".github" / "workflows"
            _write(
                repo_wf / "guardrail-audit.yml",
                _workflow_text(head_sha, hub_ref=head_sha, validate_ci_parity="true"),
            )
            _write(
                repo_wf / "ci.yml",
                (
                    "jobs:\n"
                    "  rust:\n"
                    "    steps:\n"
                    "      - uses: rafael-arkhe/arkhe/.github/actions/"
                    f"setup-rust-ci@{head_sha} # main\n"
                    "      - uses: rafael-arkhe/arkhe/.github/actions/"
                    f"cargo-affected-changes@{head_sha}\n"
                ),
            )
            _write(
                repo_wf / "monorepo-ci.yml",
                (
                    "jobs:\n"
                    "  rust:\n"
                    "    steps:\n"
                    "      - uses: rafael-arkhe/arkhe/.github/actions/"
                    f"setup-rust-ci@{older_sha}\n"
                    "      - uses: rafael-arkhe/arkhe/.github/actions/"
                    f"cargo-affected-changes@{older_sha}\n"
                ),
            )
            _write(
                repo_wf / "windows-release.yml",
                (
                    "jobs:\n"
                    "  publish:\n"
                    "    uses: rafael-arkhe/arkhe/.github/workflows/"
                    f"reusable-release-publish.yml@{head_sha}\n"
                ),
            )
            _write(
                repo_wf / "verify-release.yml",
                (
                    "jobs:\n"
                    "  publish:\n"
                    "    uses: rafael-arkhe/arkhe/.github/workflows/"
                    f"reusable-release-publish.yml@{older_sha}\n"
                ),
            )

            report_out = ws / "report-divergent.json"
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
            self.assertEqual(report["violation_count"], 3)
            self.assertEqual(
                {f["category"] for f in report["findings"]},
                {"hub-pin-divergence"},
            )
            messages = "\n".join(f["message"] for f in report["findings"])
            self.assertIn("setup-rust-ci", messages)
            self.assertIn("cargo-affected-changes", messages)
            self.assertIn("reusable-release-publish.yml", messages)

            # Non-40-char pin on a hub action must also fail closed.
            _write(
                repo_wf / "monorepo-ci.yml",
                (
                    "jobs:\n"
                    "  rust:\n"
                    "    steps:\n"
                    "      - uses: rafael-arkhe/arkhe/.github/actions/setup-rust-ci@main\n"
                    "      - uses: rafael-arkhe/arkhe/.github/actions/"
                    f"cargo-affected-changes@{head_sha}\n"
                ),
            )
            _write(
                repo_wf / "verify-release.yml",
                (
                    "jobs:\n"
                    "  publish:\n"
                    "    uses: rafael-arkhe/arkhe/.github/workflows/"
                    f"reusable-release-publish.yml@{head_sha}\n"
                ),
            )
            report_non_sha = ws / "report-non-sha.json"
            rc_non_sha = drift.main(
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
                    str(report_non_sha),
                ]
            )
            self.assertEqual(rc_non_sha, 1)
            non_sha_report = json.loads(report_non_sha.read_text(encoding="utf-8"))
            self.assertEqual(non_sha_report["violation_count"], 1)
            self.assertEqual(non_sha_report["findings"][0]["category"], "non-sha-pin")

            # Converging all pins to a single SHA-40 restores rc=0.
            _write(
                repo_wf / "monorepo-ci.yml",
                (
                    "jobs:\n"
                    "  rust:\n"
                    "    steps:\n"
                    "      - uses: rafael-arkhe/arkhe/.github/actions/"
                    f"setup-rust-ci@{head_sha} # main\n"
                    "      - uses: rafael-arkhe/arkhe/.github/actions/"
                    f"cargo-affected-changes@{head_sha}\n"
                ),
            )
            report_ok = ws / "report-converged.json"
            rc_ok = drift.main(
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
                    str(report_ok),
                ]
            )
            self.assertEqual(rc_ok, 0)
            self.assertEqual(
                json.loads(report_ok.read_text(encoding="utf-8"))["violation_count"], 0
            )

    def test_repos_flag_filters_declared_manifest_repos_and_fails_closed_on_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            older_sha, head_sha = _init_hub_repo(hub)
            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            self._write_manifest(
                manifest,
                [
                    "rafael-arkhe/repo-a",
                    "rafael-arkhe/repo-b",
                    "rafael-arkhe/repo-unconnected",
                ],
            )

            _write(
                ws / "repo-a" / ".github" / "workflows" / "guardrail-audit.yml",
                _workflow_text(head_sha, hub_ref=head_sha, validate_ci_parity="true"),
            )
            _write(
                ws / "repo-b" / ".github" / "workflows" / "guardrail-audit.yml",
                _workflow_text(older_sha, hub_ref=older_sha, validate_ci_parity="true"),
            )

            # Default behavior (without --repos) remains fail-closed across all manifest repos.
            report_default = ws / "report-default.json"
            rc_default = drift.main(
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
                    str(report_default),
                ]
            )
            self.assertEqual(rc_default, 1)
            default_data = json.loads(report_default.read_text(encoding="utf-8"))
            self.assertEqual(
                default_data["checked_repositories"],
                [
                    "rafael-arkhe/repo-a",
                    "rafael-arkhe/repo-b",
                    "rafael-arkhe/repo-unconnected",
                ],
            )
            self.assertEqual(
                {f["category"] for f in default_data["findings"]},
                {"hub-sha-drift", "fetch-error"},
            )

            # Explicit --repos with full owner/repo name filters only declared aligned repos.
            report_filtered = ws / "report-filtered.json"
            rc_filtered = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                    "--repos",
                    "rafael-arkhe/repo-a",
                    "--report-out",
                    str(report_filtered),
                ]
            )
            self.assertEqual(rc_filtered, 0)
            filtered_data = json.loads(report_filtered.read_text(encoding="utf-8"))
            self.assertEqual(filtered_data["checked_repositories"], ["rafael-arkhe/repo-a"])
            self.assertEqual(filtered_data["violation_count"], 0)

            # Explicit --repos with short repo names still catches drift in selected repos
            # and ignores unconnected optional repos not requested.
            report_short = ws / "report-short.json"
            rc_short = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                    "--repos",
                    "repo-a,repo-b",
                    "--report-out",
                    str(report_short),
                ]
            )
            self.assertEqual(rc_short, 1)
            short_data = json.loads(report_short.read_text(encoding="utf-8"))
            self.assertEqual(
                short_data["checked_repositories"],
                ["rafael-arkhe/repo-a", "rafael-arkhe/repo-b"],
            )
            self.assertEqual(short_data["violation_count"], 1)
            self.assertEqual(short_data["findings"][0]["repo"], "rafael-arkhe/repo-b")
            self.assertEqual(short_data["findings"][0]["category"], "hub-sha-drift")

            # Unknown repository in --repos must fail closed.
            for invalid_repos in (
                "rafael-arkhe/repo-a,rafael-arkhe/unknown-repo",
                "unknown-repo",
                "",
                "repo-a,,repo-b",
            ):
                rc_invalid = drift.main(
                    [
                        "--repo-root",
                        str(hub),
                        "--workspace-root",
                        str(ws),
                        "--manifest",
                        str(manifest),
                        "--source",
                        "local",
                        "--repos",
                        invalid_repos,
                    ]
                )
                self.assertEqual(
                    rc_invalid,
                    1,
                    f"--repos={invalid_repos!r} must fail closed",
                )

    def test_sync_local_updates_uses_and_ref_input_deterministically_and_passes_audit(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            hub.mkdir(parents=True, exist_ok=True)
            _git(hub, "init")
            _git(hub, "config", "user.name", "Test")
            _git(hub, "config", "user.email", "test@example.com")

            _write(hub / ".github" / "workflows" / "reusable-dora-metrics.yml", "name: DORA v1\n")
            _write(hub / "scripts" / "dora_metrics.py", "# v1\n")
            _write(hub / ".github" / "workflows" / "reusable-ptbr-guard.yml", "name: ptbr v1\n")
            _write(hub / "tools" / "scripts" / "ptbr_guard.py", "# v1\n")
            _git(hub, "add", ".")
            _git(hub, "commit", "-m", "initial hub")
            older_sha = _git(hub, "rev-parse", "HEAD")

            _write(hub / "scripts" / "dora_metrics.py", "# v2\n")
            _git(hub, "add", "scripts/dora_metrics.py")
            _git(hub, "commit", "-m", "update dora script")
            latest_dora_sha = _git(hub, "rev-parse", "HEAD")

            _write(hub / "tools" / "scripts" / "ptbr_guard.py", "# v2\n")
            _git(hub, "add", "tools/scripts/ptbr_guard.py")
            _git(hub, "commit", "-m", "update ptbr script")
            latest_ptbr_sha = _git(hub, "rev-parse", "HEAD")

            _write(hub / "README.md", "unrelated\n")
            _git(hub, "add", "README.md")
            _git(hub, "commit", "-m", "unrelated head commit")
            head_sha = _git(hub, "rev-parse", "HEAD")

            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            self._write_manifest(
                manifest,
                ["rafael-arkhe/repo-sat-a", "rafael-arkhe/repo-sat-b"],
                workflows=[
                    {
                        "workflow_path": ".github/workflows/dora-metrics.yml",
                        "reusable_workflow": (
                            "rafael-arkhe/arkhe/.github/workflows/reusable-dora-metrics.yml"
                        ),
                        "ref_input": "hub_ref",
                        "check_ci_parity": False,
                        "hub_paths": [
                            ".github/workflows/reusable-dora-metrics.yml",
                            "scripts/dora_metrics.py",
                        ],
                    },
                    {
                        "workflow_path": ".github/workflows/ptbr-governance.yml",
                        "reusable_workflow": (
                            "rafael-arkhe/arkhe/.github/workflows/reusable-ptbr-guard.yml"
                        ),
                        "ref_input": "glossary_ref",
                        "check_ci_parity": False,
                        "hub_paths": [
                            ".github/workflows/reusable-ptbr-guard.yml",
                            "tools/scripts/ptbr_guard.py",
                        ],
                    },
                ],
            )

            dora_original = (
                "name: DORA Metrics\n"
                "jobs:\n"
                "  dora-metrics:\n"
                "    uses: rafael-arkhe/arkhe/.github/workflows/"
                f"reusable-dora-metrics.yml@{older_sha} # main\n"
                "    with:\n"
                "      repositories: rafael-arkhe/repo-sat-a\n"
                f"      hub_ref: {older_sha}\n"
            )
            ptbr_original = (
                "name: pt-BR Governance\n"
                "jobs:\n"
                "  ptbr-guard:\n"
                "    uses: 'rafael-arkhe/arkhe/.github/workflows/"
                f"reusable-ptbr-guard.yml@{older_sha}' # pinned\n"
                "    with:\n"
                f'      glossary_ref: "{older_sha}" # ref\n'
            )

            sat_a_dora = ws / "repo-sat-a" / ".github" / "workflows" / "dora-metrics.yml"
            sat_a_ptbr = ws / "repo-sat-a" / ".github" / "workflows" / "ptbr-governance.yml"
            sat_b_dora = ws / "repo-sat-b" / ".github" / "workflows" / "dora-metrics.yml"
            sat_b_ptbr = ws / "repo-sat-b" / ".github" / "workflows" / "ptbr-governance.yml"
            _write(sat_a_dora, dora_original)
            _write(sat_a_ptbr, ptbr_original)
            _write(sat_b_dora, dora_original)
            _write(sat_b_ptbr, _ptbr_workflow_text(head_sha, glossary_ref=head_sha))

            # Default run without --sync-local must fail closed and never mutate local files.
            rc_before = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                    "--repos",
                    "rafael-arkhe/repo-sat-a",
                ]
            )
            self.assertEqual(rc_before, 1)
            self.assertEqual(sat_a_dora.read_text(encoding="utf-8"), dora_original)
            self.assertEqual(sat_a_ptbr.read_text(encoding="utf-8"), ptbr_original)

            # Opt-in --sync-local updates only selected repo and passes audit with RC=0.
            report_sync = ws / "report-sync.json"
            rc_sync = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                    "--repos",
                    "rafael-arkhe/repo-sat-a",
                    "--sync-local",
                    "--report-out",
                    str(report_sync),
                ]
            )
            self.assertEqual(rc_sync, 0)
            sync_data = json.loads(report_sync.read_text(encoding="utf-8"))
            self.assertEqual(sync_data["violation_count"], 0)
            self.assertEqual(len(sync_data["synced_files"]), 2)

            dora_synced = sat_a_dora.read_text(encoding="utf-8")
            self.assertIn(f"reusable-dora-metrics.yml@{latest_dora_sha} # main", dora_synced)
            self.assertIn(f"hub_ref: {latest_dora_sha}", dora_synced)
            self.assertNotIn(older_sha, dora_synced)

            ptbr_synced = sat_a_ptbr.read_text(encoding="utf-8")
            self.assertIn(f"reusable-ptbr-guard.yml@{latest_ptbr_sha}' # pinned", ptbr_synced)
            self.assertIn(f'glossary_ref: "{latest_ptbr_sha}" # ref', ptbr_synced)
            self.assertNotIn(older_sha, ptbr_synced)

            # Unselected repo-sat-b must remain untouched.
            self.assertEqual(sat_b_dora.read_text(encoding="utf-8"), dora_original)

            # Subsequent read-only audit on repo-sat-a must pass with RC=0.
            rc_after = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                    "--repos",
                    "rafael-arkhe/repo-sat-a",
                ]
            )
            self.assertEqual(rc_after, 0)

            # Second --sync-local run must be idempotent (no files rewritten).
            report_idem = ws / "report-idem.json"
            rc_idem = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                    "--repos",
                    "rafael-arkhe/repo-sat-a",
                    "--sync-local",
                    "--report-out",
                    str(report_idem),
                ]
            )
            self.assertEqual(rc_idem, 0)
            idem_data = json.loads(report_idem.read_text(encoding="utf-8"))
            self.assertEqual(idem_data["synced_files"], [])
            self.assertEqual(sat_a_dora.read_text(encoding="utf-8"), dora_synced)
            self.assertEqual(sat_a_ptbr.read_text(encoding="utf-8"), ptbr_synced)

            # Syncing repo-sat-b must update stale dora-metrics.yml without downgrading
            # ptbr-governance.yml (already aligned at newer head_sha with 0 hub-path lag).
            report_sat_b = ws / "report-sat-b.json"
            rc_sat_b = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                    "--repos",
                    "rafael-arkhe/repo-sat-b",
                    "--sync-local",
                    "--report-out",
                    str(report_sat_b),
                ]
            )
            self.assertEqual(rc_sat_b, 0)
            sat_b_data = json.loads(report_sat_b.read_text(encoding="utf-8"))
            self.assertEqual(
                sat_b_data["synced_files"],
                [
                    {
                        "repo": "rafael-arkhe/repo-sat-b",
                        "file": ".github/workflows/dora-metrics.yml",
                        "target_sha": latest_dora_sha,
                    }
                ],
            )
            self.assertIn(head_sha, sat_b_ptbr.read_text(encoding="utf-8"))

    def test_sync_local_fails_closed_on_github_source_and_preserves_parity_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            older_sha, head_sha = _init_hub_repo(hub)
            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            self._write_manifest(manifest, ["rafael-arkhe/repo-parity"])

            # --sync-local with --source github must fail closed immediately without network calls.
            with mock.patch.object(
                drift,
                "_fetch_workflow_github",
                side_effect=AssertionError("must not call GitHub API when --sync-local is set"),
            ):
                rc_github = drift.main(
                    [
                        "--repo-root",
                        str(hub),
                        "--workspace-root",
                        str(ws),
                        "--manifest",
                        str(manifest),
                        "--source",
                        "github",
                        "--sync-local",
                    ]
                )
            self.assertEqual(rc_github, 1)

            # --sync-local updates SHA pins but still fails closed on validate_ci_parity: false.
            wf_path = ws / "repo-parity" / ".github" / "workflows" / "guardrail-audit.yml"
            _write(
                wf_path,
                _workflow_text(older_sha, hub_ref=older_sha, validate_ci_parity="false"),
            )
            report_out = ws / "report-parity.json"
            rc_parity = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                    "--sync-local",
                    "--report-out",
                    str(report_out),
                ]
            )
            self.assertEqual(rc_parity, 1)
            report = json.loads(report_out.read_text(encoding="utf-8"))
            self.assertEqual(report["violation_count"], 1)
            self.assertEqual(report["findings"][0]["category"], "parity-disabled")
            self.assertIn(head_sha, wf_path.read_text(encoding="utf-8"))

            # sync_workflow_text rejects non-40-char SHA and leaves unrelated workflows untouched.
            with self.assertRaises(ValueError):
                drift.sync_workflow_text(
                    _workflow_text(older_sha, hub_ref=older_sha),
                    "rafael-arkhe/arkhe/.github/workflows/reusable-guardrail-audit.yml",
                    "main",
                )
            unrelated = (
                "jobs:\n  other:\n    uses: actions/checkout@v4\n    with:\n      hub_ref: old\n"
            )
            updated, changed = drift.sync_workflow_text(
                unrelated,
                "rafael-arkhe/arkhe/.github/workflows/reusable-guardrail-audit.yml",
                head_sha,
            )
            self.assertFalse(changed)
            self.assertEqual(updated, unrelated)

    def test_min_supported_dora_hub_sha_fails_closed_regardless_of_max_lag(self) -> None:
        canonical = json.loads(drift.DEFAULT_MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(
            canonical.get("min_supported_dora_hub_sha"),
            "5a44df3ee6f841f9f64b13aaa7e39ec54220a652",
        )

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            hub.mkdir(parents=True, exist_ok=True)
            _git(hub, "init")
            _git(hub, "config", "user.name", "Test")
            _git(hub, "config", "user.email", "test@example.com")

            _write(hub / ".github" / "workflows" / "reusable-dora-metrics.yml", "name: DORA v1\n")
            _write(hub / "scripts" / "dora_metrics.py", "# v1\n")
            _git(hub, "add", ".")
            _git(hub, "commit", "-m", "dora v1")
            older_sha = _git(hub, "rev-parse", "HEAD")

            _write(hub / "scripts" / "dora_metrics.py", "# v2\n")
            _git(hub, "add", "scripts/dora_metrics.py")
            _git(hub, "commit", "-m", "dora v2")
            min_sha = _git(hub, "rev-parse", "HEAD")

            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest.write_text(
                json.dumps(
                    {
                        "hub_repo": "rafael-arkhe/arkhe",
                        "max_lag_commits": 50,
                        "min_supported_dora_hub_sha": min_sha,
                        "workflows": [
                            {
                                "workflow_path": ".github/workflows/dora-metrics.yml",
                                "reusable_workflow": (
                                    "rafael-arkhe/arkhe/.github/workflows/reusable-dora-metrics.yml"
                                ),
                                "ref_input": "hub_ref",
                                "check_ci_parity": False,
                                "hub_paths": [
                                    ".github/workflows/reusable-dora-metrics.yml",
                                    "scripts/dora_metrics.py",
                                ],
                            }
                        ],
                        "repositories": [{"repo": "rafael-arkhe/repo-sat", "branch": "main"}],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            _write(
                ws / "repo-sat" / ".github" / "workflows" / "dora-metrics.yml",
                (
                    "name: DORA Metrics\n"
                    "jobs:\n"
                    "  dora-metrics:\n"
                    "    uses: rafael-arkhe/arkhe/.github/workflows/"
                    f"reusable-dora-metrics.yml@{older_sha} # main\n"
                    "    with:\n"
                    f"      hub_ref: {older_sha}\n"
                ),
            )

            report_out = ws / "report-min-sha.json"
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
                    "--max-lag-commits",
                    "50",
                    "--report-out",
                    str(report_out),
                ]
            )
            self.assertEqual(rc, 1)
            report = json.loads(report_out.read_text(encoding="utf-8"))
            self.assertEqual(report["min_supported_dora_hub_sha"], min_sha)
            self.assertEqual(report["dora_pins_by_repo"], {"rafael-arkhe/repo-sat": older_sha})
            self.assertEqual(
                [f["category"] for f in report["findings"]],
                ["dora-below-min-sha"],
            )

    def test_sync_local_workflow_filter_multi_satellite_and_min_dora_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            hub.mkdir(parents=True, exist_ok=True)
            _git(hub, "init")
            _git(hub, "config", "user.name", "Test")
            _git(hub, "config", "user.email", "test@example.com")

            _write(hub / ".github" / "workflows" / "reusable-dora-metrics.yml", "name: DORA v1\n")
            _write(hub / "scripts" / "dora_metrics.py", "# v1\n")
            _write(hub / ".github" / "workflows" / "reusable-ptbr-guard.yml", "name: ptbr v1\n")
            _write(hub / "tools" / "scripts" / "ptbr_guard.py", "# v1\n")
            _git(hub, "add", ".")
            _git(hub, "commit", "-m", "initial hub")
            older_sha = _git(hub, "rev-parse", "HEAD")

            _write(hub / "scripts" / "dora_metrics.py", "# v2 min supported\n")
            _git(hub, "add", "scripts/dora_metrics.py")
            _git(hub, "commit", "-m", "dora min supported")
            min_dora_sha = _git(hub, "rev-parse", "HEAD")

            _write(hub / "tools" / "scripts" / "ptbr_guard.py", "# v2\n")
            _git(hub, "add", "tools/scripts/ptbr_guard.py")
            _git(hub, "commit", "-m", "update ptbr")

            satellites = [
                "rafael-arkhe/sat-chain",
                "rafael-arkhe/sat-os",
                "rafael-arkhe/sat-quadratic",
                "rafael-arkhe/sat-rbb",
            ]
            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest.write_text(
                json.dumps(
                    {
                        "hub_repo": "rafael-arkhe/arkhe",
                        "max_lag_commits": 0,
                        "min_supported_dora_hub_sha": min_dora_sha,
                        "workflows": [
                            {
                                "workflow_path": ".github/workflows/dora-metrics.yml",
                                "reusable_workflow": (
                                    "rafael-arkhe/arkhe/.github/workflows/reusable-dora-metrics.yml"
                                ),
                                "ref_input": "hub_ref",
                                "check_ci_parity": False,
                                "hub_paths": [
                                    ".github/workflows/reusable-dora-metrics.yml",
                                    "scripts/dora_metrics.py",
                                ],
                            },
                            {
                                "workflow_path": ".github/workflows/ptbr-governance.yml",
                                "reusable_workflow": (
                                    "rafael-arkhe/arkhe/.github/workflows/reusable-ptbr-guard.yml"
                                ),
                                "ref_input": "glossary_ref",
                                "check_ci_parity": False,
                                "hub_paths": [
                                    ".github/workflows/reusable-ptbr-guard.yml",
                                    "tools/scripts/ptbr_guard.py",
                                ],
                            },
                        ],
                        "repositories": [{"repo": r, "branch": "main"} for r in satellites],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            ptbr_originals: dict[str, str] = {}
            for repo_full in satellites:
                short = repo_full.split("/")[-1]
                dora_file = ws / short / ".github" / "workflows" / "dora-metrics.yml"
                ptbr_file = ws / short / ".github" / "workflows" / "ptbr-governance.yml"
                _write(
                    dora_file,
                    (
                        "name: DORA Metrics\n"
                        "jobs:\n"
                        "  dora-metrics:\n"
                        "    uses: rafael-arkhe/arkhe/.github/workflows/"
                        f"reusable-dora-metrics.yml@{older_sha} # main\n"
                        "    with:\n"
                        f"      repositories: {repo_full}\n"
                        f"      hub_ref: {older_sha}\n"
                    ),
                )
                ptbr_text = _ptbr_workflow_text(older_sha, glossary_ref=older_sha)
                ptbr_originals[repo_full] = ptbr_text
                _write(ptbr_file, ptbr_text)

            # 1) Selective --sync-local --workflow updates only dora-metrics.yml across all
            #    4 satellites (even with --max-lag-commits 50, because older_sha < min_dora_sha),
            #    leaving stale ptbr-governance.yml untouched.
            report_sync = ws / "report-sync-dora.json"
            rc_sync = drift.main(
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
                    "50",
                    "--sync-local",
                    "--workflow",
                    ".github/workflows/dora-metrics.yml",
                    "--report-out",
                    str(report_sync),
                ]
            )
            self.assertEqual(rc_sync, 0)
            sync_report = json.loads(report_sync.read_text(encoding="utf-8"))
            self.assertEqual(sync_report["violation_count"], 0)
            self.assertEqual(
                [wf["workflow_path"] for wf in sync_report["workflows"]],
                [".github/workflows/dora-metrics.yml"],
            )
            self.assertEqual(len(sync_report["synced_files"]), 4)
            self.assertEqual(
                {entry["file"] for entry in sync_report["synced_files"]},
                {".github/workflows/dora-metrics.yml"},
            )
            self.assertEqual(
                sync_report["dora_pins_by_repo"],
                {repo: min_dora_sha for repo in satellites},
            )

            for repo_full in satellites:
                short = repo_full.split("/")[-1]
                dora_after = (ws / short / ".github" / "workflows" / "dora-metrics.yml").read_text(
                    encoding="utf-8"
                )
                self.assertIn(f"reusable-dora-metrics.yml@{min_dora_sha} # main", dora_after)
                self.assertIn(f"hub_ref: {min_dora_sha}", dora_after)
                ptbr_after = (
                    ws / short / ".github" / "workflows" / "ptbr-governance.yml"
                ).read_text(encoding="utf-8")
                self.assertEqual(ptbr_after, ptbr_originals[repo_full])

            # 2) Immediate read-only re-audit for --workflow .github/workflows/dora-metrics.yml
            #    must exit 0.
            report_reaudit = ws / "report-reaudit-dora.json"
            rc_reaudit = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                    "--workflow",
                    ".github/workflows/dora-metrics.yml",
                    "--report-out",
                    str(report_reaudit),
                ]
            )
            self.assertEqual(rc_reaudit, 0)
            reaudit_data = json.loads(report_reaudit.read_text(encoding="utf-8"))
            self.assertEqual(reaudit_data["violation_count"], 0)
            self.assertEqual(
                reaudit_data["dora_pins_by_repo"],
                {repo: min_dora_sha for repo in satellites},
            )

            # 3) --sync-local refuses to downgrade DORA below min_supported_dora_hub_sha
            #    and fails closed when --hub-sha is older than min_supported_dora_hub_sha.
            report_downgrade = ws / "report-downgrade.json"
            rc_downgrade = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                    "--hub-sha",
                    older_sha,
                    "--sync-local",
                    "--workflow",
                    ".github/workflows/dora-metrics.yml",
                    "--report-out",
                    str(report_downgrade),
                ]
            )
            self.assertEqual(rc_downgrade, 1)
            downgrade_data = json.loads(report_downgrade.read_text(encoding="utf-8"))
            self.assertEqual(downgrade_data["synced_files"], [])
            for repo_full in satellites:
                short = repo_full.split("/")[-1]
                dora_text = (ws / short / ".github" / "workflows" / "dora-metrics.yml").read_text(
                    encoding="utf-8"
                )
                self.assertIn(min_dora_sha, dora_text)
                self.assertNotIn(older_sha, dora_text)

            # 4) Unknown or empty --workflow values must fail closed.
            for bad_wf in (
                "",
                ".github/workflows/unknown.yml",
                ".github/workflows/dora-metrics.yml,",
            ):
                rc_bad = drift.main(
                    [
                        "--repo-root",
                        str(hub),
                        "--workspace-root",
                        str(ws),
                        "--manifest",
                        str(manifest),
                        "--source",
                        "local",
                        "--workflow",
                        bad_wf,
                    ]
                )
                self.assertEqual(rc_bad, 1, f"--workflow={bad_wf!r} must fail closed")

    def test_min_supported_ptbr_hub_sha_fails_closed_regardless_of_max_lag(self) -> None:
        old_pre_f01_sha = "8608b97a3af861b3eca06b2a4e2f19549a4379b4"
        prior_min_ptbr_sha = "b9f17f335f12925a1f396d54a32eeeddec3f2778"
        expected_min_ptbr_sha = "22bfa3beff14b2d90758a2a0d7569213fb117c12"

        canonical = json.loads(drift.DEFAULT_MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(
            canonical.get("min_supported_ptbr_hub_sha"),
            expected_min_ptbr_sha,
        )

        # Direct audit rejects pre-F0.1 pin 8608b97a and prior floor b9f17f33 when
        # min_supported_ptbr_hub_sha is 22bfa3be.
        direct_findings = drift.audit_ptbr_min_supported_sha(
            {"rafael-arkhe/arkhe-chain": old_pre_f01_sha},
            expected_min_ptbr_sha,
        )
        self.assertEqual([f.category for f in direct_findings], ["ptbr-below-min-sha"])
        self.assertIn(old_pre_f01_sha, direct_findings[0].message)
        self.assertIn(expected_min_ptbr_sha, direct_findings[0].message)
        prior_floor_findings = drift.audit_ptbr_min_supported_sha(
            {"rafael-arkhe/arkhe-chain": prior_min_ptbr_sha},
            expected_min_ptbr_sha,
        )
        self.assertEqual([f.category for f in prior_floor_findings], ["ptbr-below-min-sha"])
        self.assertIn(prior_min_ptbr_sha, prior_floor_findings[0].message)
        self.assertIn(expected_min_ptbr_sha, prior_floor_findings[0].message)
        self.assertEqual(
            drift.audit_ptbr_min_supported_sha(
                {"rafael-arkhe/arkhe-chain": expected_min_ptbr_sha},
                expected_min_ptbr_sha,
            ),
            [],
        )

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            hub.mkdir(parents=True, exist_ok=True)
            _git(hub, "init")
            _git(hub, "config", "user.name", "Test")
            _git(hub, "config", "user.email", "test@example.com")

            _write(hub / ".github" / "workflows" / "reusable-ptbr-guard.yml", "name: ptbr v1\n")
            _write(hub / "tools" / "scripts" / "ptbr_guard.py", "# v1\n")
            _git(hub, "add", ".")
            _git(hub, "commit", "-m", "ptbr v1")
            older_sha = _git(hub, "rev-parse", "HEAD")

            _write(hub / "tools" / "scripts" / "ptbr_guard.py", "# v2 F0.1\n")
            _git(hub, "add", "tools/scripts/ptbr_guard.py")
            _git(hub, "commit", "-m", "ptbr v2 F0.1")
            min_sha = _git(hub, "rev-parse", "HEAD")

            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest.write_text(
                json.dumps(
                    {
                        "hub_repo": "rafael-arkhe/arkhe",
                        "max_lag_commits": 50,
                        "min_supported_ptbr_hub_sha": min_sha,
                        "workflows": [
                            {
                                "workflow_path": ".github/workflows/ptbr-governance.yml",
                                "reusable_workflow": (
                                    "rafael-arkhe/arkhe/.github/workflows/reusable-ptbr-guard.yml"
                                ),
                                "ref_input": "glossary_ref",
                                "check_ci_parity": False,
                                "hub_paths": [
                                    ".github/workflows/reusable-ptbr-guard.yml",
                                    "tools/scripts/ptbr_guard.py",
                                ],
                            }
                        ],
                        "repositories": [{"repo": "rafael-arkhe/repo-sat", "branch": "main"}],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            sat_ptbr = ws / "repo-sat" / ".github" / "workflows" / "ptbr-governance.yml"
            _write(sat_ptbr, _ptbr_workflow_text(older_sha, glossary_ref=older_sha))

            # 1) Read-only audit fails closed with ptbr-below-min-sha even with --max-lag-commits 50.
            report_out = ws / "report-min-ptbr-sha.json"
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
                    "--max-lag-commits",
                    "50",
                    "--report-out",
                    str(report_out),
                ]
            )
            self.assertEqual(rc, 1)
            report = json.loads(report_out.read_text(encoding="utf-8"))
            self.assertEqual(report["min_supported_ptbr_hub_sha"], min_sha)
            self.assertEqual(report["ptbr_pins_by_repo"], {"rafael-arkhe/repo-sat": older_sha})
            self.assertEqual(
                [f["category"] for f in report["findings"]],
                ["ptbr-below-min-sha"],
            )

            # 2) --sync-local promotes below-min pin even when --max-lag-commits 50.
            report_sync = ws / "report-sync-ptbr.json"
            rc_sync = drift.main(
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
                    "50",
                    "--sync-local",
                    "--workflow",
                    ".github/workflows/ptbr-governance.yml",
                    "--report-out",
                    str(report_sync),
                ]
            )
            self.assertEqual(rc_sync, 0)
            sync_data = json.loads(report_sync.read_text(encoding="utf-8"))
            self.assertEqual(sync_data["violation_count"], 0)
            self.assertEqual(sync_data["ptbr_pins_by_repo"], {"rafael-arkhe/repo-sat": min_sha})
            self.assertIn(min_sha, sat_ptbr.read_text(encoding="utf-8"))

            # 3) --sync-local refuses to downgrade ptbr-governance.yml below min_supported_ptbr_hub_sha.
            report_downgrade = ws / "report-downgrade-ptbr.json"
            rc_downgrade = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                    "--hub-sha",
                    older_sha,
                    "--sync-local",
                    "--workflow",
                    ".github/workflows/ptbr-governance.yml",
                    "--report-out",
                    str(report_downgrade),
                ]
            )
            self.assertEqual(rc_downgrade, 1)
            downgrade_data = json.loads(report_downgrade.read_text(encoding="utf-8"))
            self.assertEqual(downgrade_data["synced_files"], [])
            self.assertIn(min_sha, sat_ptbr.read_text(encoding="utf-8"))
            self.assertNotIn(older_sha, sat_ptbr.read_text(encoding="utf-8"))

            # 4) Invalid min_supported_ptbr_hub_sha in manifest fails closed.
            bad_manifest = hub / "tools" / "scripts" / "bad-ptbr-manifest.json"
            bad_manifest.write_text(
                json.dumps(
                    {
                        "hub_repo": "rafael-arkhe/arkhe",
                        "min_supported_ptbr_hub_sha": "main",
                        "workflows": [],
                        "repositories": [{"repo": "rafael-arkhe/repo-sat", "branch": "main"}],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            rc_bad_min = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(bad_manifest),
                    "--source",
                    "local",
                ]
            )
            self.assertEqual(rc_bad_min, 1)

            # 5) Real pre-F0.1 pin 8608b97a is rejected against 22bfa3be via CLI even with max_lag=50.
            no_git_hub = ws / "arkhe-nogit"
            no_git_hub.mkdir(parents=True, exist_ok=True)
            real_manifest = no_git_hub / "guardrail-hub-manifest.json"
            real_manifest.write_text(
                json.dumps(
                    {
                        "hub_repo": "rafael-arkhe/arkhe",
                        "max_lag_commits": 50,
                        "min_supported_ptbr_hub_sha": expected_min_ptbr_sha,
                        "workflows": [
                            {
                                "workflow_path": ".github/workflows/ptbr-governance.yml",
                                "reusable_workflow": (
                                    "rafael-arkhe/arkhe/.github/workflows/reusable-ptbr-guard.yml"
                                ),
                                "ref_input": "glossary_ref",
                                "check_ci_parity": False,
                                "hub_paths": [
                                    ".github/workflows/reusable-ptbr-guard.yml",
                                    "tools/scripts/ptbr_guard.py",
                                ],
                            }
                        ],
                        "repositories": [{"repo": "rafael-arkhe/repo-sat", "branch": "main"}],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            _write(sat_ptbr, _ptbr_workflow_text(old_pre_f01_sha, glossary_ref=old_pre_f01_sha))
            report_real = ws / "report-real-ptbr-min.json"
            rc_real = drift.main(
                [
                    "--repo-root",
                    str(no_git_hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(real_manifest),
                    "--source",
                    "local",
                    "--hub-sha",
                    expected_min_ptbr_sha,
                    "--max-lag-commits",
                    "50",
                    "--report-out",
                    str(report_real),
                ]
            )
            self.assertEqual(rc_real, 1)
            real_data = json.loads(report_real.read_text(encoding="utf-8"))
            self.assertEqual(real_data["min_supported_ptbr_hub_sha"], expected_min_ptbr_sha)
            self.assertEqual(
                real_data["ptbr_pins_by_repo"],
                {"rafael-arkhe/repo-sat": old_pre_f01_sha},
            )
            self.assertIn("ptbr-below-min-sha", [f["category"] for f in real_data["findings"]])

    def test_min_supported_workflow_lint_hub_sha_fails_closed_regardless_of_max_lag(self) -> None:
        old_pre_dependabot_sha = "fa9a4625acbdab4d3a316d9449ae471c0b2885f3"
        expected_min_workflow_lint_sha = "987e5d87f26a86ded2e1044fed08aacf66b81d25"

        canonical = json.loads(drift.DEFAULT_MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(
            canonical.get("min_supported_workflow_lint_hub_sha"),
            expected_min_workflow_lint_sha,
        )

        # Direct audit rejects pin fa9a4625 when min_supported_workflow_lint_hub_sha is 987e5d87.
        direct_findings = drift.audit_workflow_lint_min_supported_sha(
            {"rafael-arkhe/arkhe-chain": old_pre_dependabot_sha},
            expected_min_workflow_lint_sha,
        )
        self.assertEqual([f.category for f in direct_findings], ["workflow-lint-below-min-sha"])
        self.assertIn(old_pre_dependabot_sha, direct_findings[0].message)
        self.assertIn(expected_min_workflow_lint_sha, direct_findings[0].message)
        self.assertEqual(
            drift.audit_workflow_lint_min_supported_sha(
                {"rafael-arkhe/arkhe-chain": expected_min_workflow_lint_sha},
                expected_min_workflow_lint_sha,
            ),
            [],
        )

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            hub.mkdir(parents=True, exist_ok=True)
            _git(hub, "init")
            _git(hub, "config", "user.name", "Test")
            _git(hub, "config", "user.email", "test@example.com")

            _write(
                hub / ".github" / "workflows" / "reusable-workflow-guard.yml",
                "name: workflow-guard v1\n",
            )
            _write(hub / "tools" / "scripts" / "validate_workflows.py", "# v1\n")
            _write(hub / "tools" / "scripts" / "check_workflow_hygiene.py", "# v1\n")
            _git(hub, "add", ".")
            _git(hub, "commit", "-m", "workflow-lint v1")
            older_sha = _git(hub, "rev-parse", "HEAD")

            _write(hub / "tools" / "scripts" / "check_workflow_hygiene.py", "# v2 dependabot\n")
            _git(hub, "add", "tools/scripts/check_workflow_hygiene.py")
            _git(hub, "commit", "-m", "workflow-lint v2 dependabot")
            min_sha = _git(hub, "rev-parse", "HEAD")

            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest.write_text(
                json.dumps(
                    {
                        "hub_repo": "rafael-arkhe/arkhe",
                        "max_lag_commits": 50,
                        "min_supported_workflow_lint_hub_sha": min_sha,
                        "workflows": [
                            {
                                "workflow_path": ".github/workflows/workflow-lint.yml",
                                "reusable_workflow": (
                                    "rafael-arkhe/arkhe/.github/workflows/"
                                    "reusable-workflow-guard.yml"
                                ),
                                "ref_input": "tools_ref",
                                "check_ci_parity": False,
                                "hub_paths": [
                                    ".github/workflows/reusable-workflow-guard.yml",
                                    "tools/scripts/validate_workflows.py",
                                    "tools/scripts/check_workflow_hygiene.py",
                                ],
                            }
                        ],
                        "repositories": [{"repo": "rafael-arkhe/repo-sat", "branch": "main"}],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            sat_wf_lint = ws / "repo-sat" / ".github" / "workflows" / "workflow-lint.yml"
            _write(sat_wf_lint, _workflow_lint_text(older_sha, tools_ref=older_sha))

            # 1) Read-only audit fails closed with workflow-lint-below-min-sha even with
            #    --max-lag-commits 50.
            report_out = ws / "report-min-workflow-lint-sha.json"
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
                    "--max-lag-commits",
                    "50",
                    "--report-out",
                    str(report_out),
                ]
            )
            self.assertEqual(rc, 1)
            report = json.loads(report_out.read_text(encoding="utf-8"))
            self.assertEqual(report["min_supported_workflow_lint_hub_sha"], min_sha)
            self.assertEqual(
                report["workflow_lint_pins_by_repo"], {"rafael-arkhe/repo-sat": older_sha}
            )
            self.assertEqual(
                [f["category"] for f in report["findings"]],
                ["workflow-lint-below-min-sha"],
            )

            # 2) --sync-local promotes below-min pin even when --max-lag-commits 50.
            report_sync = ws / "report-sync-workflow-lint.json"
            rc_sync = drift.main(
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
                    "50",
                    "--sync-local",
                    "--workflow",
                    ".github/workflows/workflow-lint.yml",
                    "--report-out",
                    str(report_sync),
                ]
            )
            self.assertEqual(rc_sync, 0)
            sync_data = json.loads(report_sync.read_text(encoding="utf-8"))
            self.assertEqual(sync_data["violation_count"], 0)
            self.assertEqual(
                sync_data["workflow_lint_pins_by_repo"], {"rafael-arkhe/repo-sat": min_sha}
            )
            self.assertIn(min_sha, sat_wf_lint.read_text(encoding="utf-8"))

            # 3) --sync-local refuses to downgrade workflow-lint.yml below
            #    min_supported_workflow_lint_hub_sha.
            report_downgrade = ws / "report-downgrade-workflow-lint.json"
            rc_downgrade = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                    "--hub-sha",
                    older_sha,
                    "--sync-local",
                    "--workflow",
                    ".github/workflows/workflow-lint.yml",
                    "--report-out",
                    str(report_downgrade),
                ]
            )
            self.assertEqual(rc_downgrade, 1)
            downgrade_data = json.loads(report_downgrade.read_text(encoding="utf-8"))
            self.assertEqual(downgrade_data["synced_files"], [])
            self.assertIn(min_sha, sat_wf_lint.read_text(encoding="utf-8"))
            self.assertNotIn(older_sha, sat_wf_lint.read_text(encoding="utf-8"))

            # 4) Invalid min_supported_workflow_lint_hub_sha in manifest fails closed.
            bad_manifest = hub / "tools" / "scripts" / "bad-workflow-lint-manifest.json"
            bad_manifest.write_text(
                json.dumps(
                    {
                        "hub_repo": "rafael-arkhe/arkhe",
                        "min_supported_workflow_lint_hub_sha": "main",
                        "workflows": [],
                        "repositories": [{"repo": "rafael-arkhe/repo-sat", "branch": "main"}],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            rc_bad_min = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(bad_manifest),
                    "--source",
                    "local",
                ]
            )
            self.assertEqual(rc_bad_min, 1)

            # 5) Real pin fa9a4625 is rejected against 987e5d87 via CLI even with max_lag=50.
            no_git_hub = ws / "arkhe-nogit"
            no_git_hub.mkdir(parents=True, exist_ok=True)
            real_manifest = no_git_hub / "guardrail-hub-manifest.json"
            real_manifest.write_text(
                json.dumps(
                    {
                        "hub_repo": "rafael-arkhe/arkhe",
                        "max_lag_commits": 50,
                        "min_supported_workflow_lint_hub_sha": expected_min_workflow_lint_sha,
                        "workflows": [
                            {
                                "workflow_path": ".github/workflows/workflow-lint.yml",
                                "reusable_workflow": (
                                    "rafael-arkhe/arkhe/.github/workflows/"
                                    "reusable-workflow-guard.yml"
                                ),
                                "ref_input": "tools_ref",
                                "check_ci_parity": False,
                                "hub_paths": [
                                    ".github/workflows/reusable-workflow-guard.yml",
                                    "tools/scripts/validate_workflows.py",
                                    "tools/scripts/check_workflow_hygiene.py",
                                ],
                            }
                        ],
                        "repositories": [{"repo": "rafael-arkhe/repo-sat", "branch": "main"}],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            _write(
                sat_wf_lint,
                _workflow_lint_text(old_pre_dependabot_sha, tools_ref=old_pre_dependabot_sha),
            )
            report_real = ws / "report-real-workflow-lint-min.json"
            rc_real = drift.main(
                [
                    "--repo-root",
                    str(no_git_hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(real_manifest),
                    "--source",
                    "local",
                    "--hub-sha",
                    expected_min_workflow_lint_sha,
                    "--max-lag-commits",
                    "50",
                    "--report-out",
                    str(report_real),
                ]
            )
            self.assertEqual(rc_real, 1)
            real_data = json.loads(report_real.read_text(encoding="utf-8"))
            self.assertEqual(
                real_data["min_supported_workflow_lint_hub_sha"],
                expected_min_workflow_lint_sha,
            )
            self.assertEqual(
                real_data["workflow_lint_pins_by_repo"],
                {"rafael-arkhe/repo-sat": old_pre_dependabot_sha},
            )
            self.assertIn(
                "workflow-lint-below-min-sha",
                [f["category"] for f in real_data["findings"]],
            )

    def test_optional_reusable_trivy_scan_audit_and_sync_local(self) -> None:
        canonical = json.loads(drift.DEFAULT_MANIFEST.read_text(encoding="utf-8"))
        optional_entries = canonical.get("optional_reusable_workflows")
        self.assertIsInstance(optional_entries, list)
        trivy_reusable = "rafael-arkhe/arkhe/.github/workflows/reusable-trivy-scan.yml"
        trivy_entries = [
            entry
            for entry in optional_entries
            if isinstance(entry, dict) and entry.get("reusable_workflow") == trivy_reusable
        ]
        self.assertEqual(
            trivy_entries,
            [
                {
                    "reusable_workflow": trivy_reusable,
                    "ref_input": "",
                    "hub_paths": [".github/workflows/reusable-trivy-scan.yml"],
                }
            ],
        )

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            hub.mkdir(parents=True, exist_ok=True)
            _git(hub, "init")
            _git(hub, "config", "user.name", "Test")
            _git(hub, "config", "user.email", "test@example.com")

            _write(
                hub / ".github" / "workflows" / "reusable-ci-supply-chain-guard.yml",
                "name: supply-chain v1\n",
            )
            _write(hub / "tools" / "scripts" / "ci_supply_chain_guard.py", "# v1\n")
            _write(
                hub / ".github" / "workflows" / "reusable-trivy-scan.yml",
                "name: trivy v1\n",
            )
            _git(hub, "add", ".")
            _git(hub, "commit", "-m", "initial supply-chain + trivy")
            older_trivy_sha = _git(hub, "rev-parse", "HEAD")

            _write(
                hub / ".github" / "workflows" / "reusable-trivy-scan.yml",
                "name: trivy v2\n",
            )
            _git(hub, "add", ".github/workflows/reusable-trivy-scan.yml")
            _git(hub, "commit", "-m", "update reusable-trivy-scan")
            latest_trivy_sha = _git(hub, "rev-parse", "HEAD")

            _write(hub / "README.md", "unrelated hub commit\n")
            _git(hub, "add", "README.md")
            _git(hub, "commit", "-m", "unrelated change")
            head_sha = _git(hub, "rev-parse", "HEAD")

            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest.write_text(
                json.dumps(
                    {
                        "hub_repo": "rafael-arkhe/arkhe",
                        "max_lag_commits": 0,
                        "workflows": [
                            {
                                "workflow_path": ".github/workflows/ci-supply-chain-guard.yml",
                                "reusable_workflow": (
                                    "rafael-arkhe/arkhe/.github/workflows/"
                                    "reusable-ci-supply-chain-guard.yml"
                                ),
                                "ref_input": "guard_ref",
                                "check_ci_parity": False,
                                "hub_paths": [
                                    ".github/workflows/reusable-ci-supply-chain-guard.yml",
                                    "tools/scripts/ci_supply_chain_guard.py",
                                ],
                            }
                        ],
                        "optional_reusable_workflows": [
                            {
                                "reusable_workflow": trivy_reusable,
                                "ref_input": "",
                                "hub_paths": [".github/workflows/reusable-trivy-scan.yml"],
                            }
                        ],
                        "repositories": [
                            {"repo": "rafael-arkhe/sat-no-trivy", "branch": "main"},
                            {"repo": "rafael-arkhe/sat-aligned", "branch": "main"},
                            {"repo": "rafael-arkhe/sat-orphan", "branch": "main"},
                            {"repo": "rafael-arkhe/sat-stale", "branch": "main"},
                            {"repo": "rafael-arkhe/sat-non-sha", "branch": "main"},
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            supply_chain_job = (
                "jobs:\n"
                "  supply-chain-guard:\n"
                "    uses: rafael-arkhe/arkhe/.github/workflows/"
                f"reusable-ci-supply-chain-guard.yml@{older_trivy_sha} # main\n"
                "    with:\n"
                f"      guard_ref: {older_trivy_sha}\n"
            )

            # 1) Satellite without reusable-trivy-scan.yml must pass cleanly.
            _write(
                ws / "sat-no-trivy" / ".github" / "workflows" / "ci-supply-chain-guard.yml",
                supply_chain_job,
            )

            # 2) Satellite aligned with latest_trivy_sha (despite unrelated HEAD) passes cleanly.
            _write(
                ws / "sat-aligned" / ".github" / "workflows" / "ci-supply-chain-guard.yml",
                supply_chain_job
                + "\n  trivy-scan:\n"
                + f"    uses: {trivy_reusable}@{latest_trivy_sha} # reusable-trivy-scan\n",
            )

            # 3) Satellite pinning an orphan SHA (like 880116d8...) must fail closed.
            orphan_sha = "880116d8df7e703d51344938c693cc4c87525b80"
            sat_orphan_wf = (
                ws / "sat-orphan" / ".github" / "workflows" / "ci-supply-chain-guard.yml"
            )
            _write(
                sat_orphan_wf,
                supply_chain_job
                + "\n  trivy-scan:\n"
                + f"    uses: {trivy_reusable}@{orphan_sha} # reusable-trivy-scan\n",
            )

            # 4) Satellite pinning a stale hub-path SHA in another workflow file must fail closed.
            sat_stale_wf = ws / "sat-stale" / ".github" / "workflows" / "security-trivy.yml"
            _write(
                ws / "sat-stale" / ".github" / "workflows" / "ci-supply-chain-guard.yml",
                supply_chain_job,
            )
            _write(
                sat_stale_wf,
                "jobs:\n"
                "  trivy-scan:\n"
                f"    uses: {trivy_reusable}@{older_trivy_sha} # reusable-trivy-scan\n",
            )

            # 5) Satellite pinning a non-40-char ref ('main') must fail closed with non-sha-pin.
            _write(
                ws / "sat-non-sha" / ".github" / "workflows" / "ci-supply-chain-guard.yml",
                supply_chain_job
                + "\n  trivy-scan:\n"
                + f"    uses: {trivy_reusable}@main # reusable-trivy-scan\n",
            )

            # Satellites without trivy or aligned with latest_trivy_sha pass.
            report_ok = ws / "report-ok.json"
            rc_ok = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                    "--repos",
                    "sat-no-trivy,sat-aligned",
                    "--report-out",
                    str(report_ok),
                ]
            )
            self.assertEqual(rc_ok, 0)
            ok_data = json.loads(report_ok.read_text(encoding="utf-8"))
            self.assertEqual(ok_data["hub_sha"], head_sha)
            self.assertEqual(ok_data["violation_count"], 0)
            self.assertEqual(
                ok_data["optional_reusable_workflows"],
                [
                    {
                        "reusable_workflow": trivy_reusable,
                        "ref_input": "",
                        "hub_paths": [".github/workflows/reusable-trivy-scan.yml"],
                        "required_hub_sha": latest_trivy_sha,
                    }
                ],
            )

            # Satellites with orphan, stale, or non-SHA pins fail closed.
            report_fail = ws / "report-fail.json"
            rc_fail = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                    "--repos",
                    "sat-orphan,sat-stale,sat-non-sha",
                    "--report-out",
                    str(report_fail),
                ]
            )
            self.assertEqual(rc_fail, 1)
            fail_data = json.loads(report_fail.read_text(encoding="utf-8"))
            self.assertEqual(fail_data["violation_count"], 3)
            by_repo = {f["repo"]: f for f in fail_data["findings"]}
            self.assertEqual(by_repo["rafael-arkhe/sat-orphan"]["category"], "hub-sha-drift")
            self.assertIn(orphan_sha, by_repo["rafael-arkhe/sat-orphan"]["message"])
            self.assertEqual(by_repo["rafael-arkhe/sat-stale"]["category"], "hub-sha-drift")
            self.assertEqual(
                by_repo["rafael-arkhe/sat-stale"]["file"],
                ".github/workflows/security-trivy.yml",
            )
            self.assertIn("1 hub-path commit(s)", by_repo["rafael-arkhe/sat-stale"]["message"])
            self.assertEqual(by_repo["rafael-arkhe/sat-non-sha"]["category"], "non-sha-pin")

            # --sync-local deterministically updates sat-orphan's trivy pin without clobbering
            # supply-chain-guard's pin.
            report_sync = ws / "report-sync.json"
            rc_sync = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                    "--repos",
                    "sat-orphan,sat-stale",
                    "--sync-local",
                    "--report-out",
                    str(report_sync),
                ]
            )
            self.assertEqual(rc_sync, 0)
            sync_data = json.loads(report_sync.read_text(encoding="utf-8"))
            self.assertEqual(sync_data["violation_count"], 0)
            orphan_updated = sat_orphan_wf.read_text(encoding="utf-8")
            self.assertIn(
                f"{trivy_reusable}@{latest_trivy_sha} # reusable-trivy-scan", orphan_updated
            )
            self.assertIn(
                f"reusable-ci-supply-chain-guard.yml@{older_trivy_sha} # main",
                orphan_updated,
            )
            self.assertIn(f"guard_ref: {older_trivy_sha}", orphan_updated)
            self.assertIn(
                f"{trivy_reusable}@{latest_trivy_sha} # reusable-trivy-scan",
                sat_stale_wf.read_text(encoding="utf-8"),
            )

    def test_optional_reusable_release_publish_audit_and_sync_local(self) -> None:
        canonical = json.loads(drift.DEFAULT_MANIFEST.read_text(encoding="utf-8"))
        optional_entries = canonical.get("optional_reusable_workflows")
        self.assertIsInstance(optional_entries, list)
        release_reusable = "rafael-arkhe/arkhe/.github/workflows/reusable-release-publish.yml"
        release_entries = [
            entry
            for entry in optional_entries
            if isinstance(entry, dict) and entry.get("reusable_workflow") == release_reusable
        ]
        self.assertEqual(
            release_entries,
            [
                {
                    "reusable_workflow": release_reusable,
                    "ref_input": "",
                    "hub_paths": [".github/workflows/reusable-release-publish.yml"],
                }
            ],
        )

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            hub.mkdir(parents=True, exist_ok=True)
            _git(hub, "init")
            _git(hub, "config", "user.name", "Test")
            _git(hub, "config", "user.email", "test@example.com")

            _write(
                hub / ".github" / "workflows" / "reusable-guardrail-audit.yml",
                "name: guardrail v1\n",
            )
            _write(hub / "tools" / "scripts" / "audit_guardrails.py", "# v1\n")
            _write(
                hub / ".github" / "workflows" / "reusable-release-publish.yml",
                "name: release-publish v1\n",
            )
            _git(hub, "add", ".")
            _git(hub, "commit", "-m", "initial release-publish")
            older_release_sha = _git(hub, "rev-parse", "HEAD")

            _write(
                hub / ".github" / "workflows" / "reusable-release-publish.yml",
                "name: release-publish v2\n",
            )
            _git(hub, "add", ".github/workflows/reusable-release-publish.yml")
            _git(hub, "commit", "-m", "update reusable-release-publish")
            latest_release_sha = _git(hub, "rev-parse", "HEAD")

            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest.write_text(
                json.dumps(
                    {
                        "hub_repo": "rafael-arkhe/arkhe",
                        "max_lag_commits": 0,
                        "workflows": [
                            {
                                "workflow_path": ".github/workflows/guardrail-audit.yml",
                                "reusable_workflow": (
                                    "rafael-arkhe/arkhe/.github/workflows/"
                                    "reusable-guardrail-audit.yml"
                                ),
                                "ref_input": "hub_ref",
                                "check_ci_parity": True,
                                "hub_paths": [
                                    ".github/workflows/reusable-guardrail-audit.yml",
                                    "tools/scripts/audit_guardrails.py",
                                ],
                            }
                        ],
                        "optional_reusable_workflows": [
                            {
                                "reusable_workflow": release_reusable,
                                "ref_input": "",
                                "hub_paths": [".github/workflows/reusable-release-publish.yml"],
                            }
                        ],
                        "repositories": [
                            {"repo": "rafael-arkhe/sat-no-release", "branch": "main"},
                            {"repo": "rafael-arkhe/sat-aligned", "branch": "main"},
                            {"repo": "rafael-arkhe/sat-stale", "branch": "main"},
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            guardrail_wf = _workflow_text(
                older_release_sha, hub_ref=older_release_sha, validate_ci_parity="true"
            )
            for repo_name in ("sat-no-release", "sat-aligned", "sat-stale"):
                _write(
                    ws / repo_name / ".github" / "workflows" / "guardrail-audit.yml",
                    guardrail_wf,
                )

            _write(
                ws / "sat-aligned" / ".github" / "workflows" / "release.yml",
                f"jobs:\n  publish:\n    uses: {release_reusable}@{latest_release_sha}\n",
            )
            stale_wf = ws / "sat-stale" / ".github" / "workflows" / "release.yml"
            _write(
                stale_wf,
                f"jobs:\n  publish:\n    uses: {release_reusable}@{older_release_sha}\n",
            )

            rc_ok = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                    "--repos",
                    "sat-no-release,sat-aligned",
                    "--max-lag-commits",
                    "0",
                ]
            )
            self.assertEqual(rc_ok, 0)

            report_fail = ws / "report-release-fail.json"
            rc_fail = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                    "--repos",
                    "sat-stale",
                    "--max-lag-commits",
                    "0",
                    "--report-out",
                    str(report_fail),
                ]
            )
            self.assertEqual(rc_fail, 1)
            fail_data = json.loads(report_fail.read_text(encoding="utf-8"))
            self.assertEqual(fail_data["violation_count"], 1)
            self.assertEqual(fail_data["findings"][0]["category"], "hub-sha-drift")
            self.assertEqual(fail_data["findings"][0]["file"], ".github/workflows/release.yml")

            rc_sync = drift.main(
                [
                    "--repo-root",
                    str(hub),
                    "--workspace-root",
                    str(ws),
                    "--manifest",
                    str(manifest),
                    "--source",
                    "local",
                    "--repos",
                    "sat-stale",
                    "--max-lag-commits",
                    "0",
                    "--sync-local",
                ]
            )
            self.assertEqual(rc_sync, 0)
            self.assertIn(f"{release_reusable}@{latest_release_sha}", stale_wf.read_text("utf-8"))

    def test_orphan_post_squash_diagnostic_and_origin_main_ancestry_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            _, _, latest_ptbr_sha, head_sha = _init_hub_repo_with_multi_workflow_paths(hub)
            # Materialize canonical refs/remotes/origin/main pointing at main HEAD.
            _git(hub, "update-ref", "refs/remotes/origin/main", head_sha)
            default_branch = _git(hub, "rev-parse", "--abbrev-ref", "HEAD")

            # Create a pre-squash feature branch commit NOT ancestral of origin/main.
            _git(hub, "checkout", "-b", "feature-pre-squash")
            _write(hub / "tools" / "scripts" / "ptbr_guard.py", "# pre-squash branch commit\n")
            _git(hub, "add", "tools/scripts/ptbr_guard.py")
            _git(hub, "commit", "-m", "pre-squash commit outside origin/main")
            pre_squash_sha = _git(hub, "rev-parse", "HEAD")
            _git(hub, "checkout", default_branch)

            # Also test an unknown 40-char pre-squash SHA absent from local git history.
            unknown_pre_squash_sha = "5e9d2a19aad9431538063826d5559981913efbb7"

            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            self._write_manifest(
                manifest,
                ["rafael-arkhe/repo-consumer"],
                workflows=[
                    {
                        "workflow_path": ".github/workflows/ptbr-governance.yml",
                        "reusable_workflow": (
                            "rafael-arkhe/arkhe/.github/workflows/reusable-ptbr-guard.yml"
                        ),
                        "ref_input": "glossary_ref",
                        "check_ci_parity": False,
                        "hub_paths": [
                            ".github/workflows/reusable-ptbr-guard.yml",
                            "tools/scripts/ptbr_guard.py",
                        ],
                    }
                ],
            )
            consumer_wf = ws / "repo-consumer" / ".github" / "workflows" / "ptbr-governance.yml"
            initial_consumer_content = _ptbr_workflow_text(
                unknown_pre_squash_sha, glossary_ref=unknown_pre_squash_sha
            )
            _write(consumer_wf, initial_consumer_content)

            # 1) Auditing a consumer pinned to a post-squash orphan SHA emits explicit diagnostic
            #    pointing to the origin/main recovery command.
            report_audit = ws / "report-orphan-audit.json"
            audit_buf = io.StringIO()
            with contextlib.redirect_stdout(audit_buf):
                rc_audit = drift.main(
                    [
                        "--repo-root",
                        str(hub),
                        "--workspace-root",
                        str(ws),
                        "--manifest",
                        str(manifest),
                        "--source",
                        "local",
                        "--workflow",
                        ".github/workflows/ptbr-governance.yml",
                        "--report-out",
                        str(report_audit),
                    ]
                )
            self.assertEqual(rc_audit, 1)
            audit_data = json.loads(report_audit.read_text(encoding="utf-8"))
            self.assertEqual(audit_data["violation_count"], 1)
            finding_msg = audit_data["findings"][0]["message"]
            self.assertIn("SHA órfão pós-squash", finding_msg)
            self.assertIn("origin/main", finding_msg)
            self.assertIn("--hub-ref origin/main", finding_msg)

            # 2) --sync-local with --target-sha, --hub-sha, or --hub-ref outside origin/main
            #    must fail closed BEFORE mutating any consumer file.
            for extra_args in (
                ["--target-sha", pre_squash_sha, "--sync-local"],
                ["--hub-sha", unknown_pre_squash_sha, "--sync-local"],
                ["--hub-ref", "feature-pre-squash", "--sync-local"],
                ["--target-sha", pre_squash_sha],
                ["--hub-ref", "feature-pre-squash"],
            ):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc_reject = drift.main(
                        [
                            "--repo-root",
                            str(hub),
                            "--workspace-root",
                            str(ws),
                            "--manifest",
                            str(manifest),
                            "--source",
                            "local",
                            "--workflow",
                            ".github/workflows/ptbr-governance.yml",
                            *extra_args,
                        ]
                    )
                output = buf.getvalue()
                self.assertEqual(rc_reject, 1, f"expected fail-closed for {extra_args}")
                self.assertIn("SHA órfão pós-squash", output)
                self.assertIn("--hub-ref origin/main", output)
                self.assertEqual(
                    consumer_wf.read_text(encoding="utf-8"),
                    initial_consumer_content,
                    f"consumer file must remain untouched for {extra_args}",
                )

            # 3) --sync-local when HEAD itself is on a branch ahead of origin/main must also
            #    fail closed without touching consumer files.
            _git(hub, "checkout", "feature-pre-squash")
            try:
                head_buf = io.StringIO()
                with contextlib.redirect_stdout(head_buf):
                    rc_head = drift.main(
                        [
                            "--repo-root",
                            str(hub),
                            "--workspace-root",
                            str(ws),
                            "--manifest",
                            str(manifest),
                            "--source",
                            "local",
                            "--workflow",
                            ".github/workflows/ptbr-governance.yml",
                            "--sync-local",
                        ]
                    )
                self.assertEqual(rc_head, 1)
                self.assertIn("SHA órfão pós-squash", head_buf.getvalue())
                self.assertIn("--hub-ref origin/main", head_buf.getvalue())
                self.assertEqual(consumer_wf.read_text(encoding="utf-8"), initial_consumer_content)

                # 4) Recovering explicitly via --hub-ref origin/main --sync-local succeeds
                #    even while HEAD is checked out on the feature branch.
                rc_recover = drift.main(
                    [
                        "--repo-root",
                        str(hub),
                        "--workspace-root",
                        str(ws),
                        "--manifest",
                        str(manifest),
                        "--source",
                        "local",
                        "--workflow",
                        ".github/workflows/ptbr-governance.yml",
                        "--hub-ref",
                        "origin/main",
                        "--sync-local",
                    ]
                )
                self.assertEqual(rc_recover, 0)
                recovered_text = consumer_wf.read_text(encoding="utf-8")
                self.assertIn(f"reusable-ptbr-guard.yml@{latest_ptbr_sha}", recovered_text)
                self.assertIn(f"glossary_ref: {latest_ptbr_sha}", recovered_text)
            finally:
                _git(hub, "checkout", default_branch)

    def test_verify_guard_preflight_blocks_sync_local_on_violation_and_allows_clean_repo(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            hub = ws / "arkhe"
            hub.mkdir(parents=True, exist_ok=True)
            _git(hub, "init")
            _git(hub, "config", "user.name", "Test")
            _git(hub, "config", "user.email", "test@example.com")

            _write(
                hub / ".github" / "workflows" / "reusable-ci-supply-chain-guard.yml",
                "name: supply-chain v1\n",
            )
            _write(hub / "tools" / "scripts" / "ci_supply_chain_guard.py", "# v1\n")
            _git(hub, "add", ".")
            _git(hub, "commit", "-m", "initial supply-chain guard")
            older_sha = _git(hub, "rev-parse", "HEAD")

            # Copy the real ci_supply_chain_guard.py into the temp hub so pre-flight executes it.
            real_guard = Path(__file__).resolve().parents[1] / "ci_supply_chain_guard.py"
            _write(
                hub / "tools" / "scripts" / "ci_supply_chain_guard.py",
                real_guard.read_text(encoding="utf-8"),
            )
            _git(hub, "add", "tools/scripts/ci_supply_chain_guard.py")
            _git(hub, "commit", "-m", "update ci_supply_chain_guard.py")
            latest_sha = _git(hub, "rev-parse", "HEAD")
            _git(hub, "update-ref", "refs/remotes/origin/main", latest_sha)

            manifest = hub / "tools" / "scripts" / "guardrail-hub-manifest.json"
            self._write_manifest(
                manifest,
                ["rafael-arkhe/sat-guard"],
                workflows=[
                    {
                        "workflow_path": ".github/workflows/ci-supply-chain-guard.yml",
                        "reusable_workflow": (
                            "rafael-arkhe/arkhe/.github/workflows/"
                            "reusable-ci-supply-chain-guard.yml"
                        ),
                        "ref_input": "guard_ref",
                        "check_ci_parity": False,
                        "hub_paths": [
                            ".github/workflows/reusable-ci-supply-chain-guard.yml",
                            "tools/scripts/ci_supply_chain_guard.py",
                        ],
                    }
                ],
            )

            sat_dir = ws / "sat-guard"
            guard_caller = sat_dir / ".github" / "workflows" / "ci-supply-chain-guard.yml"
            stale_caller_text = (
                "name: CI Supply Chain Guard\n"
                "on: [pull_request]\n"
                "permissions:\n"
                "  contents: read\n"
                "jobs:\n"
                "  supply-chain-guard:\n"
                f"    uses: rafael-arkhe/arkhe/.github/workflows/reusable-ci-supply-chain-guard.yml@{older_sha}\n"
                "    with:\n"
                f"      guard_ref: {older_sha}\n"
            )
            _write(guard_caller, stale_caller_text)

            # Introduce a real ci_supply_chain_guard.py violation (unpinned action tag @v4).
            bad_workflow = sat_dir / ".github" / "workflows" / "ci.yml"
            _write(
                bad_workflow,
                "name: CI\n"
                "on: [pull_request]\n"
                "permissions:\n"
                "  contents: read\n"
                "jobs:\n"
                "  test:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - uses: actions/checkout@v4\n",
            )

            # 1) --sync-local --verify-guard must fail closed (EXIT=1) BEFORE mutating the caller.
            report_fail = ws / "report-verify-guard-fail.json"
            fail_buf = io.StringIO()
            with contextlib.redirect_stdout(fail_buf):
                rc_fail = drift.main(
                    [
                        "--repo-root",
                        str(hub),
                        "--workspace-root",
                        str(ws),
                        "--manifest",
                        str(manifest),
                        "--source",
                        "local",
                        "--sync-local",
                        "--verify-guard",
                        "--report-out",
                        str(report_fail),
                    ]
                )
            self.assertEqual(rc_fail, 1)
            self.assertEqual(
                guard_caller.read_text(encoding="utf-8"),
                stale_caller_text,
                "satellite workflow must NOT be mutated when --verify-guard pre-flight fails",
            )
            fail_report = json.loads(report_fail.read_text(encoding="utf-8"))
            self.assertEqual(fail_report["synced_files"], [])
            self.assertEqual(fail_report["violation_count"], 1)
            self.assertEqual(fail_report["findings"][0]["category"], "verify-guard-failed")
            self.assertEqual(fail_report["findings"][0]["repo"], "rafael-arkhe/sat-guard")

            # 2) --verify-guard with --source github must fail closed.
            gh_buf = io.StringIO()
            with contextlib.redirect_stdout(gh_buf):
                rc_gh = drift.main(
                    [
                        "--repo-root",
                        str(hub),
                        "--workspace-root",
                        str(ws),
                        "--manifest",
                        str(manifest),
                        "--source",
                        "github",
                        "--verify-guard",
                    ]
                )
            self.assertEqual(rc_gh, 1)

            # 3) Fixing the violation allows --sync-local --verify-guard to promote the pin.
            bad_workflow.unlink()
            report_ok = ws / "report-verify-guard-ok.json"
            ok_buf = io.StringIO()
            with contextlib.redirect_stdout(ok_buf):
                rc_ok = drift.main(
                    [
                        "--repo-root",
                        str(hub),
                        "--workspace-root",
                        str(ws),
                        "--manifest",
                        str(manifest),
                        "--source",
                        "local",
                        "--sync-local",
                        "--verify-guard",
                        "--report-out",
                        str(report_ok),
                    ]
                )
            self.assertEqual(rc_ok, 0)
            updated_caller = guard_caller.read_text(encoding="utf-8")
            self.assertIn(f"reusable-ci-supply-chain-guard.yml@{latest_sha}", updated_caller)
            self.assertIn(f"guard_ref: {latest_sha}", updated_caller)
            ok_report = json.loads(report_ok.read_text(encoding="utf-8"))
            self.assertEqual(ok_report["violation_count"], 0)
            self.assertEqual(len(ok_report["synced_files"]), 1)


if __name__ == "__main__":
    unittest.main()
