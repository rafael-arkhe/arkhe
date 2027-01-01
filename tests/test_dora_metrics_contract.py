"""Testes de contrato do coletor DORA determinístico (`scripts/dora_metrics.py`)."""

from __future__ import annotations

import ast
import copy
import dataclasses
import json
import os
import re
import stat
import subprocess
import sys
import textwrap
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "scripts" / "dora_metrics.py"
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import dora_metrics  # noqa: E402


def _build_realistic_fixture() -> dict[str, Any]:
    """Constrói fixture realista baseada em evidências de `arkhe-chain` e `arkhe-os`.

    Inclui:
    - `rafael-arkhe/arkhe-chain`:
      - run `50708661799` e mais 2 runs falhando em 7–40s com `steps: []` (infra_failure)
      - 1 regressão real de código (`code_regression`) com passo `Run pytest` falhando,
        recuperada 30 min depois no próximo run verde na `main`
      - 4 runs verdes na `main` cobrindo merges de PRs
      - 5 PRs mesclados (lead times: 4.0, 5.0, 6.0, 20.0, 140.0 min -> p50=6.0, p95=116.0)
      - 1 release publicada dentro da janela de 30d (`arkhe-verify-v0.1.0-alpha.1`)
    - `rafael-arkhe/arkhe-os`:
      - 3 runs falhando em 9–38s com `steps: []` (infra_failure)
      - 2 runs verdes na `main`, 0 regressões de código -> CFR == 0.0 (não distorcido!)
      - 2 PRs mesclados (lead times: 10.0 e 30.0 min -> p50=20.0, p95=29.0)
    """
    return {
        "repositories": [
            {
                "repository": "rafael-arkhe/arkhe-chain",
                "default_branch": "main",
                "releases": [
                    {
                        "tag_name": "arkhe-verify-v0.1.0-alpha.1",
                        "published_at": "2026-12-05T12:00:00Z",
                        "is_prerelease": True,
                        "is_draft": False,
                    }
                ],
                "pull_requests": [
                    {
                        "number": 101,
                        "created_at": "2026-12-20T10:00:00Z",
                        "merged_at": "2026-12-20T10:04:00Z",
                        "merge_commit_sha": "sha-chain-101",
                        "base_ref": "main",
                    },
                    {
                        "number": 102,
                        "created_at": "2026-12-20T10:10:00Z",
                        "merged_at": "2026-12-20T10:15:00Z",
                        "merge_commit_sha": "sha-chain-102",
                        "base_ref": "main",
                    },
                    {
                        "number": 103,
                        "created_at": "2026-12-20T10:20:00Z",
                        "merged_at": "2026-12-20T10:26:00Z",
                        "merge_commit_sha": "sha-chain-103",
                        "base_ref": "main",
                    },
                    {
                        "number": 104,
                        "created_at": "2026-12-20T11:00:00Z",
                        "merged_at": "2026-12-20T11:20:00Z",
                        "merge_commit_sha": "sha-chain-104",
                        "base_ref": "main",
                    },
                    {
                        "number": 105,
                        "created_at": "2026-12-20T12:00:00Z",
                        "merged_at": "2026-12-20T14:20:00Z",
                        "merge_commit_sha": "sha-chain-105",
                        "base_ref": "main",
                    },
                ],
                "workflow_runs": [
                    {
                        "id": 50708661790,
                        "name": "CI",
                        "head_branch": "main",
                        "head_sha": "sha-chain-101",
                        "conclusion": "success",
                        "created_at": "2026-12-20T10:04:05Z",
                        "run_started_at": "2026-12-20T10:04:10Z",
                        "updated_at": "2026-12-20T10:08:10Z",
                        "jobs": [],
                    },
                    {
                        "id": 50708661791,
                        "name": "CI",
                        "head_branch": "main",
                        "head_sha": "sha-chain-102",
                        "conclusion": "success",
                        "created_at": "2026-12-20T10:15:05Z",
                        "run_started_at": "2026-12-20T10:15:10Z",
                        "updated_at": "2026-12-20T10:19:10Z",
                        "jobs": [],
                    },
                    {
                        "id": 50708661792,
                        "name": "CI",
                        "head_branch": "main",
                        "head_sha": "sha-chain-103",
                        "conclusion": "failure",
                        "created_at": "2026-12-20T10:26:05Z",
                        "run_started_at": "2026-12-20T10:26:10Z",
                        "updated_at": "2026-12-20T10:30:00Z",
                        "jobs": [
                            {
                                "id": 9001,
                                "name": "cargo-test",
                                "conclusion": "failure",
                                "started_at": "2026-12-20T10:26:15Z",
                                "completed_at": "2026-12-20T10:29:55Z",
                                "steps": [
                                    {
                                        "name": "Checkout",
                                        "status": "completed",
                                        "conclusion": "success",
                                        "started_at": "2026-12-20T10:26:15Z",
                                    },
                                    {
                                        "name": "Run cargo test",
                                        "status": "completed",
                                        "conclusion": "failure",
                                        "started_at": "2026-12-20T10:26:30Z",
                                    },
                                ],
                            }
                        ],
                    },
                    {
                        "id": 50708661795,
                        "name": "CI",
                        "head_branch": "main",
                        "head_sha": "sha-chain-104",
                        "conclusion": "success",
                        "created_at": "2026-12-20T10:55:00Z",
                        "run_started_at": "2026-12-20T10:55:10Z",
                        "updated_at": "2026-12-20T11:00:00Z",
                        "jobs": [],
                    },
                    {
                        "id": 50708661797,
                        "name": "CI",
                        "head_branch": "main",
                        "head_sha": "sha-chain-105",
                        "conclusion": "success",
                        "created_at": "2026-12-20T14:21:00Z",
                        "run_started_at": "2026-12-20T14:21:05Z",
                        "updated_at": "2026-12-20T14:25:05Z",
                        "jobs": [],
                    },
                    {
                        "id": 50708661798,
                        "name": "CI",
                        "head_branch": "main",
                        "head_sha": "sha-chain-105",
                        "conclusion": "failure",
                        "created_at": "2026-12-21T01:20:00Z",
                        "run_started_at": "2026-12-21T01:20:00Z",
                        "updated_at": "2026-12-21T01:20:14Z",
                        "jobs": [
                            {
                                "id": 9002,
                                "name": "ci-runner",
                                "conclusion": "failure",
                                "steps": [],
                            }
                        ],
                    },
                    {
                        "id": 50708661799,
                        "name": "CI",
                        "head_branch": "main",
                        "head_sha": "sha-chain-105",
                        "conclusion": "failure",
                        "created_at": "2026-12-21T01:41:00Z",
                        "run_started_at": "2026-12-21T01:41:00Z",
                        "updated_at": "2026-12-21T01:41:22Z",
                        "jobs": [
                            {
                                "id": 9003,
                                "name": "ci-runner",
                                "conclusion": "failure",
                                "steps": [],
                            }
                        ],
                    },
                    {
                        "id": 50708661800,
                        "name": "CI",
                        "head_branch": "main",
                        "head_sha": "sha-chain-105",
                        "conclusion": "failure",
                        "created_at": "2026-12-21T01:42:00Z",
                        "run_started_at": "2026-12-21T01:42:00Z",
                        "updated_at": "2026-12-21T01:42:37Z",
                        "steps": [],
                    },
                ],
            },
            {
                "repository": "rafael-arkhe/arkhe-os",
                "default_branch": "main",
                "releases": [],
                "pull_requests": [
                    {
                        "number": 201,
                        "created_at": "2026-12-19T08:00:00Z",
                        "merged_at": "2026-12-19T08:10:00Z",
                        "merge_commit_sha": "sha-os-201",
                        "base_ref": "main",
                    },
                    {
                        "number": 202,
                        "created_at": "2026-12-20T08:00:00Z",
                        "merged_at": "2026-12-20T08:30:00Z",
                        "merge_commit_sha": "sha-os-202",
                        "base_ref": "main",
                    },
                ],
                "workflow_runs": [
                    {
                        "id": 6000001,
                        "name": "OS CI",
                        "head_branch": "main",
                        "head_sha": "sha-os-201",
                        "conclusion": "success",
                        "created_at": "2026-12-19T08:11:00Z",
                        "run_started_at": "2026-12-19T08:11:05Z",
                        "updated_at": "2026-12-19T08:15:05Z",
                        "jobs": [],
                    },
                    {
                        "id": 6000002,
                        "name": "OS CI",
                        "head_branch": "main",
                        "head_sha": "sha-os-202",
                        "conclusion": "success",
                        "created_at": "2026-12-20T08:31:00Z",
                        "run_started_at": "2026-12-20T08:31:05Z",
                        "updated_at": "2026-12-20T08:36:05Z",
                        "jobs": [],
                    },
                    {
                        "id": 6000003,
                        "name": "OS CI",
                        "head_branch": "main",
                        "head_sha": "sha-os-202",
                        "conclusion": "failure",
                        "created_at": "2026-12-21T01:10:00Z",
                        "run_started_at": "2026-12-21T01:10:00Z",
                        "updated_at": "2026-12-21T01:10:09Z",
                        "jobs": [
                            {"id": 9101, "name": "build", "conclusion": "failure", "steps": []}
                        ],
                    },
                    {
                        "id": 6000004,
                        "name": "OS CI",
                        "head_branch": "main",
                        "head_sha": "sha-os-202",
                        "conclusion": "failure",
                        "created_at": "2026-12-21T01:25:00Z",
                        "run_started_at": "2026-12-21T01:25:00Z",
                        "updated_at": "2026-12-21T01:25:25Z",
                        "jobs": [
                            {"id": 9102, "name": "build", "conclusion": "failure", "steps": []}
                        ],
                    },
                    {
                        "id": 6000005,
                        "name": "OS CI",
                        "head_branch": "main",
                        "head_sha": "sha-os-202",
                        "conclusion": "failure",
                        "created_at": "2026-12-21T01:40:00Z",
                        "run_started_at": "2026-12-21T01:40:00Z",
                        "updated_at": "2026-12-21T01:40:38Z",
                        "jobs": [
                            {"id": 9103, "name": "build", "conclusion": "failure", "steps": []}
                        ],
                    },
                ],
            },
        ]
    }


def test_cli_classifies_steps_empty_as_infra_and_computes_dora_percentiles(
    tmp_path: Path,
) -> None:
    """Consumidor CLI sobre fixtures reais de `arkhe-chain` e `arkhe-os` validando `dora-report.v1.json`."""
    fixture_file = tmp_path / "dora_fixture.json"
    output_json = tmp_path / "dora-report.v1.json"
    summary_md = tmp_path / "step-summary.md"

    fixture_file.write_text(json.dumps(_build_realistic_fixture()), encoding="utf-8")

    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--fixture",
            str(fixture_file),
            "--as-of",
            "2026-12-21T02:00:00Z",
            "--windows",
            "7",
            "30",
            "--output-json",
            str(output_json),
            "--summary-out",
            str(summary_md),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"CLI falhou: stdout={proc.stdout}\nstderr={proc.stderr}"
    assert output_json.is_file()
    assert summary_md.is_file()

    payload = json.loads(output_json.read_text(encoding="utf-8"))
    schema_errors = dora_metrics.validate_dora_report_schema(payload)
    assert schema_errors == [], f"Erros de schema dora-report.v1: {schema_errors}"
    assert payload["schema_version"] == "dora-report.v1"
    assert payload["windows_days"] == [7, 30]

    repos_by_name = {entry["repository"]: entry for entry in payload["repositories"]}
    assert set(repos_by_name.keys()) == {"rafael-arkhe/arkhe-chain", "rafael-arkhe/arkhe-os"}

    # --- Validação arkhe-chain ---
    chain = repos_by_name["rafael-arkhe/arkhe-chain"]
    chain_runs_by_id = {r["run_id"]: r for r in chain["classified_runs"]}
    assert chain_runs_by_id[50708661799]["classification"] == "infra_failure"
    assert chain_runs_by_id[50708661798]["classification"] == "infra_failure"
    assert chain_runs_by_id[50708661800]["classification"] == "infra_failure"
    assert chain_runs_by_id[50708661792]["classification"] == "code_regression"

    chain_7d = chain["windows"]["7d"]
    chain_30d = chain["windows"]["30d"]

    # Deployment Frequency: 4 merges verdes na 7d (0 releases); 4 merges + 1 release na 30d
    assert chain_7d["deployment_frequency"]["releases_count"] == 0
    assert chain_7d["deployment_frequency"]["green_main_merges_count"] == 4
    assert chain_7d["deployment_frequency"]["deployments_count"] == 4
    assert chain_30d["deployment_frequency"]["releases_count"] == 1
    assert chain_30d["deployment_frequency"]["green_main_merges_count"] == 4
    assert chain_30d["deployment_frequency"]["deployments_count"] == 5

    # Lead Time: [4.0, 5.0, 6.0, 20.0, 140.0] -> mediana = 6.0, p95 = 116.0, max = 140.0
    assert chain_7d["lead_time"]["sample_size"] == 5
    assert chain_7d["lead_time"]["median_minutes"] == pytest.approx(6.0)
    assert chain_7d["lead_time"]["p95_minutes"] == pytest.approx(116.0)
    assert chain_7d["lead_time"]["max_minutes"] == pytest.approx(140.0)

    # CFR: 4 success + 1 code_regression (effective=5) => 0.2; 3 infra_failure excluídas!
    cfr_chain = chain_7d["change_failure_rate"]
    assert cfr_chain["success_runs"] == 4
    assert cfr_chain["code_regression_runs"] == 1
    assert cfr_chain["infra_failure_runs"] == 3
    assert cfr_chain["effective_runs"] == 5
    assert cfr_chain["rate"] == pytest.approx(0.2)
    assert cfr_chain["raw_failure_rate"] == pytest.approx(0.5)

    # MTTR: 1 incidente real (10:30:00Z -> 11:00:00Z = 30.0 min); infra_failure não abre incidente
    mttr_chain = chain_7d["mttr"]
    assert mttr_chain["incidents_count"] == 1
    assert mttr_chain["recovered_incidents_count"] == 1
    assert mttr_chain["unrecovered_incidents_count"] == 0
    assert mttr_chain["median_minutes"] == pytest.approx(30.0)
    assert mttr_chain["p95_minutes"] == pytest.approx(30.0)

    # --- Validação arkhe-os ---
    arkhe_os = repos_by_name["rafael-arkhe/arkhe-os"]
    os_7d = arkhe_os["windows"]["7d"]
    assert os_7d["change_failure_rate"]["success_runs"] == 2
    assert os_7d["change_failure_rate"]["code_regression_runs"] == 0
    assert os_7d["change_failure_rate"]["infra_failure_runs"] == 3
    assert os_7d["change_failure_rate"]["rate"] == pytest.approx(0.0)
    assert os_7d["mttr"]["incidents_count"] == 0
    assert os_7d["mttr"]["median_minutes"] is None
    assert os_7d["lead_time"]["median_minutes"] == pytest.approx(20.0)
    assert os_7d["lead_time"]["p95_minutes"] == pytest.approx(29.0)

    # --- Validação do resumo Markdown ---
    md_text = summary_md.read_text(encoding="utf-8")
    assert "dora-report.v1" in md_text
    assert "rafael-arkhe/arkhe-chain" in md_text
    assert "rafael-arkhe/arkhe-os" in md_text
    assert "infra_failure" in md_text


def test_classify_workflow_run_edge_cases() -> None:
    """Valida casos de borda da separação entre `infra_failure` e `code_regression`."""
    # Duração < 45s com passo enfileirado mas nunca executado -> infra_failure
    queued_short = dora_metrics.WorkflowRunRecord(
        id=1,
        name="CI",
        head_branch="main",
        head_sha="abc",
        conclusion="failure",
        created_at="2026-12-21T01:00:00Z",
        run_started_at="2026-12-21T01:00:00Z",
        updated_at="2026-12-21T01:00:30Z",
        jobs=(
            dora_metrics.WorkflowJobRecord(
                id=10,
                name="test",
                conclusion="failure",
                steps=({"name": "Set up job", "status": "queued", "conclusion": None},),
            ),
        ),
    )
    assert (
        dora_metrics.classify_workflow_run(queued_short)
        == dora_metrics.RunFailureClass.INFRA_FAILURE
    )

    # Duração < 45s MAS com passo real de teste que falhou -> code_regression
    fast_real_failure = dora_metrics.WorkflowRunRecord(
        id=2,
        name="CI",
        head_branch="main",
        head_sha="def",
        conclusion="failure",
        created_at="2026-12-21T01:00:00Z",
        run_started_at="2026-12-21T01:00:00Z",
        updated_at="2026-12-21T01:00:18Z",
        jobs=(
            dora_metrics.WorkflowJobRecord(
                id=11,
                name="lint",
                conclusion="failure",
                steps=(
                    {
                        "name": "ruff check",
                        "status": "completed",
                        "conclusion": "failure",
                        "started_at": "2026-12-21T01:00:05Z",
                    },
                ),
            ),
        ),
    )
    assert (
        dora_metrics.classify_workflow_run(fast_real_failure)
        == dora_metrics.RunFailureClass.CODE_REGRESSION
    )

    # startup_failure -> infra_failure
    startup_fail = dora_metrics.WorkflowRunRecord(
        id=3,
        name="CI",
        head_branch="main",
        head_sha="ghi",
        conclusion="startup_failure",
        created_at="2026-12-21T01:00:00Z",
        updated_at="2026-12-21T01:00:02Z",
    )
    assert (
        dora_metrics.classify_workflow_run(startup_fail)
        == dora_metrics.RunFailureClass.INFRA_FAILURE
    )

    # cancelled -> cancelled
    cancelled = dora_metrics.WorkflowRunRecord(
        id=4,
        name="CI",
        head_branch="main",
        head_sha="jkl",
        conclusion="cancelled",
        created_at="2026-12-21T01:00:00Z",
        updated_at="2026-12-21T01:02:00Z",
    )
    assert dora_metrics.classify_workflow_run(cancelled) == dora_metrics.RunFailureClass.CANCELLED


def test_unrecovered_incident_and_schema_validation_rejection() -> None:
    """Valida contagem de incidente sem recuperação e rejeição de schema malformado."""
    snap = dora_metrics.RepositorySnapshot(
        repository="rafael-arkhe/rbb-arkhe",
        default_branch="main",
        workflow_runs=(
            dora_metrics.WorkflowRunRecord(
                id=77,
                name="CI",
                head_branch="main",
                head_sha="badsha",
                conclusion="failure",
                created_at="2026-12-21T00:00:00Z",
                run_started_at="2026-12-21T00:00:00Z",
                updated_at="2026-12-21T00:05:00Z",
                jobs=(
                    dora_metrics.WorkflowJobRecord(
                        id=770,
                        name="pytest",
                        conclusion="failure",
                        steps=(
                            {
                                "name": "Run pytest",
                                "status": "completed",
                                "conclusion": "failure",
                                "started_at": "2026-12-21T00:01:00Z",
                            },
                        ),
                    ),
                ),
            ),
        ),
    )
    report = dora_metrics.build_dora_report(
        [snap],
        as_of=datetime(2026, 12, 21, 2, 0, 0, tzinfo=timezone.utc),
        windows_days=(7, 30),
    )
    mttr = report.repositories[0].windows["7d"].mttr
    assert mttr.incidents_count == 1
    assert mttr.recovered_incidents_count == 0
    assert mttr.unrecovered_incidents_count == 1
    assert mttr.unrecovered_workflows == ("CI",)
    assert mttr.median_minutes is None

    valid_payload = report.to_dict()
    assert dora_metrics.validate_dora_report_schema(valid_payload) == []

    bad_payload = report.to_dict()
    bad_payload["schema_version"] = "dora-report.v0"
    errors = dora_metrics.validate_dora_report_schema(bad_payload)
    assert any("schema_version" in err for err in errors)

    # Rejeição fail-closed quando unrecovered_workflows diverge de unrecovered_incidents_count
    mismatch_payload = report.to_dict()
    mismatch_payload["repositories"][0]["windows"]["7d"]["mttr"]["unrecovered_workflows"] = []
    mismatch_errors = dora_metrics.validate_dora_report_schema(mismatch_payload)
    assert any("unrecovered_workflows" in err for err in mismatch_errors)

    # Rejeição fail-closed para chave desconhecida em mttr
    extra_key_payload = report.to_dict()
    extra_key_payload["repositories"][0]["windows"]["7d"]["mttr"]["unexpected_mttr_key"] = True
    extra_key_errors = dora_metrics.validate_dora_report_schema(extra_key_payload)
    assert any("unexpected_mttr_key" in err for err in extra_key_errors)


def test_cli_resolves_gh_token_fallback_when_github_token_absent(tmp_path: Path) -> None:
    """Consumidor CLI garante que GH_TOKEN é aceito quando GITHUB_TOKEN não está definido."""
    received_auth_headers: list[str | None] = []
    expected_token_holder = {"token": "ghp_fallback_local_token"}

    class _MockGitHubHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            auth = self.headers.get("Authorization")
            received_auth_headers.append(auth)
            expected_header = f"Bearer {expected_token_holder['token']}"
            if auth != expected_header:
                body = json.dumps({"message": "Requires authentication"}).encode("utf-8")
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            path = self.path.split("?", 1)[0]
            if path == "/repos/rafael-arkhe/arkhe":
                payload: Any = {"default_branch": "main"}
            elif path == "/repos/rafael-arkhe/arkhe/releases":
                payload = []
            elif path == "/repos/rafael-arkhe/arkhe/pulls":
                payload = []
            elif path == "/repos/rafael-arkhe/arkhe/actions/runs":
                payload = {"workflow_runs": []}
            else:
                self.send_response(404)
                self.end_headers()
                return

            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockGitHubHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        # 1) GITHUB_TOKEN ausente -> CLI deve resolver fallback GH_TOKEN
        output_fallback = tmp_path / "dora-fallback.v1.json"
        env_fallback = {
            k: v for k, v in os.environ.items() if k not in {"GITHUB_TOKEN", "GH_TOKEN"}
        }
        env_fallback["GH_TOKEN"] = "ghp_fallback_local_token"

        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT_PATH),
                "--repos",
                "rafael-arkhe/arkhe",
                "--windows",
                "7",
                "--as-of",
                "2026-12-21T02:00:00Z",
                "--github-api-url",
                f"http://127.0.0.1:{port}",
                "--output-json",
                str(output_fallback),
            ],
            env=env_fallback,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"CLI falhou com GH_TOKEN: stderr={proc.stderr}"
        assert len(received_auth_headers) >= 4
        assert all(h == "Bearer ghp_fallback_local_token" for h in received_auth_headers)
        payload = json.loads(output_fallback.read_text(encoding="utf-8"))
        assert dora_metrics.validate_dora_report_schema(payload) == []

        # 2) Ambos definidos -> GITHUB_TOKEN mantém precedência sobre GH_TOKEN
        received_auth_headers.clear()
        expected_token_holder["token"] = "ghp_primary_github_token"
        output_primary = tmp_path / "dora-primary.v1.json"
        env_both = dict(env_fallback)
        env_both["GITHUB_TOKEN"] = "ghp_primary_github_token"

        proc_primary = subprocess.run(
            [
                sys.executable,
                str(SCRIPT_PATH),
                "--repos",
                "rafael-arkhe/arkhe",
                "--windows",
                "7",
                "--as-of",
                "2026-12-21T02:00:00Z",
                "--github-api-url",
                f"http://127.0.0.1:{port}",
                "--output-json",
                str(output_primary),
            ],
            env=env_both,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_primary.returncode == 0, (
            f"CLI falhou com precedência GITHUB_TOKEN: stderr={proc_primary.stderr}"
        )
        assert len(received_auth_headers) >= 4
        assert all(h == "Bearer ghp_primary_github_token" for h in received_auth_headers)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_default_repositories_and_reusable_workflow_include_arkhe_solana() -> None:
    """Garante que DEFAULT_REPOSITORIES e reusable-dora-metrics.yml incluem arkhe-solana."""
    target_repo = "rafael-arkhe/arkhe-solana"

    assert target_repo in dora_metrics.DEFAULT_REPOSITORIES
    assert len(dora_metrics.DEFAULT_REPOSITORIES) == len(set(dora_metrics.DEFAULT_REPOSITORIES))

    parsed_defaults = dora_metrics._build_arg_parser().parse_args([]).repos
    assert parsed_defaults == list(dora_metrics.DEFAULT_REPOSITORIES)

    workflow_path = REPO_ROOT / ".github" / "workflows" / "reusable-dora-metrics.yml"
    workflow_text = workflow_path.read_text(encoding="utf-8")

    # 1) inputs.repositories.default em workflow_call e workflow_dispatch
    input_defaults = re.findall(
        r"repositories:\n(?:\s+(?:description|type):.*\n)+\s+default:\s*\"([^\"]+)\"",
        workflow_text,
    )
    assert len(input_defaults) == 2, (
        f"Esperados 2 defaults de inputs.repositories em {workflow_path.name}, "
        f"encontrados {len(input_defaults)}"
    )
    expected_repos = list(dora_metrics.DEFAULT_REPOSITORIES)
    for raw_default in input_defaults:
        repos = raw_default.split()
        assert target_repo in repos, (
            f"{target_repo} ausente em inputs.repositories.default: {raw_default}"
        )
        assert repos == expected_repos

    # 2) Fallback multi-repo explícito (`DEFAULT_REPOSITORIES`) no step de coleta
    env_match = re.search(
        r"DEFAULT_REPOSITORIES:\s*[\"']([^\"']+)[\"']",
        workflow_text,
    )
    assert env_match is not None, "DEFAULT_REPOSITORIES não encontrado em reusable-dora-metrics.yml"
    env_repos = env_match.group(1).split()
    assert target_repo in env_repos, (
        f"{target_repo} ausente em DEFAULT_REPOSITORIES: {env_match.group(1)}"
    )
    assert env_repos == expected_repos


def test_default_repositories_and_reusable_workflow_include_qvac() -> None:
    """Garante que DEFAULT_REPOSITORIES e reusable-dora-metrics.yml incluem qvac."""
    target_repo = "rafael-arkhe/qvac"

    assert target_repo in dora_metrics.DEFAULT_REPOSITORIES
    assert len(dora_metrics.DEFAULT_REPOSITORIES) == len(set(dora_metrics.DEFAULT_REPOSITORIES))

    parsed_defaults = dora_metrics._build_arg_parser().parse_args([]).repos
    assert parsed_defaults == list(dora_metrics.DEFAULT_REPOSITORIES)

    workflow_path = REPO_ROOT / ".github" / "workflows" / "reusable-dora-metrics.yml"
    workflow_text = workflow_path.read_text(encoding="utf-8")

    # 1) inputs.repositories.default em workflow_call e workflow_dispatch
    input_defaults = re.findall(
        r"repositories:\n(?:\s+(?:description|type):.*\n)+\s+default:\s*\"([^\"]+)\"",
        workflow_text,
    )
    assert len(input_defaults) == 2, (
        f"Esperados 2 defaults de inputs.repositories em {workflow_path.name}, "
        f"encontrados {len(input_defaults)}"
    )
    expected_repos = list(dora_metrics.DEFAULT_REPOSITORIES)
    for raw_default in input_defaults:
        repos = raw_default.split()
        assert target_repo in repos, (
            f"{target_repo} ausente em inputs.repositories.default: {raw_default}"
        )
        assert repos == expected_repos

    # 2) Fallback multi-repo explícito (`DEFAULT_REPOSITORIES`) no step de coleta
    env_match = re.search(
        r"DEFAULT_REPOSITORIES:\s*[\"']([^\"']+)[\"']",
        workflow_text,
    )
    assert env_match is not None, "DEFAULT_REPOSITORIES não encontrado em reusable-dora-metrics.yml"
    env_repos = env_match.group(1).split()
    assert target_repo in env_repos, (
        f"{target_repo} ausente em DEFAULT_REPOSITORIES: {env_match.group(1)}"
    )
    assert env_repos == expected_repos


def _extract_collect_step_block(workflow_text: str) -> str:
    """Extrai o bloco YAML do passo `Collect DORA metrics and publish step summary`."""
    match = re.search(
        r"(?ms)^(\s*-\s+name:\s*Collect DORA metrics and publish step summary\n.*?)(?=^\s*-\s+name:|\Z)",
        workflow_text,
    )
    assert match is not None, (
        "Passo 'Collect DORA metrics and publish step summary' não encontrado "
        "em reusable-dora-metrics.yml"
    )
    return match.group(1)


def _extract_collect_step_run_script(step_block: str) -> str:
    """Extrai o script bash do campo `run: |` do passo de coleta."""
    match = re.search(r"(?ms)^\s*run:\s*\|\n(.*)\Z", step_block)
    assert match is not None, "Bloco `run: |` não encontrado no passo de coleta"
    return textwrap.dedent(match.group(1))


def test_reusable_workflow_schedule_scopes_to_current_repo_without_cross_repo_token(
    tmp_path: Path,
) -> None:
    """Garante resolução explícita de escopo no schedule com/sem credencial cross-repo.

    Contrato fechado (AACA/F0.1):
    - Caso A (`inputs.repositories` informado em `workflow_call`/`workflow_dispatch`):
      respeita integralmente `inputs.repositories` (fail-closed).
    - Caso B (`schedule` sem `inputs.repositories` e `HAS_CROSS_REPO_TOKEN == 'true'`):
      coleta a lista completa de 7 repositórios (`DEFAULT_REPOSITORIES`).
    - Caso C (`schedule` sem `inputs.repositories` e `HAS_CROSS_REPO_TOKEN == 'false'`):
      restringe o escopo a `${CURRENT_REPO}`, publica `dora-report.v1.json` e registra
      aviso explícito (`::warning::...`) no topo do `$GITHUB_STEP_SUMMARY`.
    """
    workflow_path = REPO_ROOT / ".github" / "workflows" / "reusable-dora-metrics.yml"
    workflow_text = workflow_path.read_text(encoding="utf-8")
    step_block = _extract_collect_step_block(workflow_text)

    # 1) Variáveis de ambiente obrigatórias no passo de coleta
    expected_token_expr = (
        "HAS_CROSS_REPO_TOKEN: ${{ "
        "(secrets.DORA_METRICS_READ_TOKEN != '' || secrets.GUARDRAIL_HUB_READ_TOKEN != '') "
        "&& 'true' || 'false' }}"
    )
    assert expected_token_expr in step_block, (
        "HAS_CROSS_REPO_TOKEN ausente ou divergente no passo de coleta"
    )
    assert "EVENT_NAME: ${{ github.event_name }}" in step_block
    assert "CURRENT_REPO: ${{ github.repository }}" in step_block
    assert "INPUT_REPOSITORIES: ${{ inputs.repositories }}" in step_block

    default_match = re.search(r"DEFAULT_REPOSITORIES:\s*[\"']([^\"']+)[\"']", step_block)
    assert default_match is not None, "DEFAULT_REPOSITORIES ausente no passo de coleta"
    default_repos_str = default_match.group(1)
    assert default_repos_str.split() == list(dora_metrics.DEFAULT_REPOSITORIES)

    # 2) Execução real do bloco `run:` em bash para os 3 casos do contrato
    run_script = _extract_collect_step_run_script(step_block)
    stub_bin = tmp_path / "stub_bin"
    stub_bin.mkdir()
    stub_python = stub_bin / "python3"
    stub_python.write_text(
        f"#!{sys.executable}\n"
        + textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            Path(os.environ["STUB_ARGS_FILE"]).write_text(
                json.dumps(args), encoding="utf-8"
            )
            out_idx = args.index("--output-json")
            Path(args[out_idx + 1]).write_text(
                json.dumps({"schema_version": "dora-report.v1"}), encoding="utf-8"
            )
            sum_idx = args.index("--summary-out")
            with Path(args[sum_idx + 1]).open("a", encoding="utf-8") as fh:
                fh.write("# DORA Summary\\n")
            """
        ),
        encoding="utf-8",
    )
    stub_python.chmod(stub_python.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def _run_case(
        case_name: str,
        *,
        event_name: str,
        has_cross_repo_token: str,
        input_repositories: str,
        current_repo: str = "rafael-arkhe/arkhe",
    ) -> tuple[subprocess.CompletedProcess[str], list[str], str, Path]:
        case_dir = tmp_path / case_name
        case_dir.mkdir()
        summary_file = case_dir / "step_summary.md"
        summary_file.write_text("", encoding="utf-8")
        args_file = case_dir / "recorded_args.json"
        env = {
            "PATH": f"{stub_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "USE_LOCAL": "true",
            "EVENT_NAME": event_name,
            "HAS_CROSS_REPO_TOKEN": has_cross_repo_token,
            "CURRENT_REPO": current_repo,
            "INPUT_REPOSITORIES": input_repositories,
            "DEFAULT_REPOSITORIES": default_repos_str,
            "DORA_WINDOWS": "7 30",
            "DORA_MAX_PAGES": "5",
            "GITHUB_STEP_SUMMARY": str(summary_file),
            "STUB_ARGS_FILE": str(args_file),
        }
        proc = subprocess.run(
            ["bash", "-c", run_script],
            cwd=case_dir,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, (
            f"Caso {case_name} falhou (rc={proc.returncode}): stderr={proc.stderr}"
        )
        recorded_args = json.loads(args_file.read_text(encoding="utf-8"))
        repos_start = recorded_args.index("--repos") + 1
        windows_idx = recorded_args.index("--windows")
        return (
            proc,
            recorded_args[repos_start:windows_idx],
            summary_file.read_text(encoding="utf-8"),
            case_dir / "dora-report.v1.json",
        )

    # Caso A: inputs.repositories informado em workflow_call -> respeitado integralmente
    proc_a, repos_a, summary_a, report_a = _run_case(
        "case_a_workflow_call",
        event_name="workflow_call",
        has_cross_repo_token="false",
        input_repositories="rafael-arkhe/arkhe-solana rafael-arkhe/quadratic-agi",
    )
    assert repos_a == ["rafael-arkhe/arkhe-solana", "rafael-arkhe/quadratic-agi"]
    assert "::warning::" not in proc_a.stdout
    assert summary_a.startswith("# DORA Summary")
    assert report_a.is_file()

    # Caso B: schedule sem inputs.repositories COM credencial cross-repo -> 7 repositórios
    proc_b, repos_b, summary_b, report_b = _run_case(
        "case_b_schedule_with_token",
        event_name="schedule",
        has_cross_repo_token="true",
        input_repositories="",
    )
    assert repos_b == list(dora_metrics.DEFAULT_REPOSITORIES)
    assert "::warning::" not in proc_b.stdout
    assert summary_b.startswith("# DORA Summary")
    assert report_b.is_file()

    # Caso C: schedule sem inputs.repositories SEM credencial cross-repo -> escopo single-repo
    proc_c, repos_c, summary_c, report_c = _run_case(
        "case_c_schedule_without_token",
        event_name="schedule",
        has_cross_repo_token="false",
        input_repositories="",
        current_repo="rafael-arkhe/arkhe",
    )
    expected_warning = (
        "Coleta multi-repo desabilitada no schedule: configure "
        "DORA_METRICS_READ_TOKEN ou GUARDRAIL_HUB_READ_TOKEN; "
        "executando escopo single-repo em rafael-arkhe/arkhe"
    )
    assert repos_c == ["rafael-arkhe/arkhe"]
    assert f"::warning::{expected_warning}" in proc_c.stdout
    assert expected_warning in summary_c
    assert summary_c.index(expected_warning) < summary_c.index("# DORA Summary"), (
        "Aviso deve aparecer no topo do $GITHUB_STEP_SUMMARY antes da tabela DORA"
    )
    assert report_c.is_file()


def test_cli_rejects_duplicate_nfc_nan_and_unknown_keys_in_fixture(tmp_path: Path) -> None:
    """Consumidor CLI garante rejeição fail-closed AACA/F0.1 para payloads inválidos."""
    assert dora_metrics.ALLOWED_FIXTURE_ROOT_KEYS == frozenset({"repositories"})
    assert dora_metrics.ALLOWED_SNAPSHOT_KEYS == frozenset(
        {
            "repository",
            "default_branch",
            "pull_requests",
            "releases",
            "workflow_runs",
        }
    )
    assert dora_metrics.FIXTURE_ROOT_ALLOWED_KEYS == dora_metrics.ALLOWED_FIXTURE_ROOT_KEYS
    assert dora_metrics.FIXTURE_SNAPSHOT_ALLOWED_KEYS == dora_metrics.ALLOWED_SNAPSHOT_KEYS
    assert "schema_version" in dora_metrics.DORA_REPORT_ROOT_ALLOWED_KEYS

    invalid_cases: list[tuple[str, str]] = [
        (
            "duplicate_key",
            '{"repositories": [], "repositories": []}',
        ),
        (
            "nfc_collision",
            '{"repositories": [{"repository": "rafael-arkhe/arkhe", "workflow_runs": ['
            '{"id": 1, "created_at": "2026-12-20T00:00:00Z", '
            '"steps": [{"caf\\u00e9": 1, "cafe\\u0301": 2}]}]}]}',
        ),
        (
            "nan_constant",
            '{"repositories": [{"repository": "rafael-arkhe/arkhe", "workflow_runs": ['
            '{"id": 1, "created_at": "2026-12-20T00:00:00Z", '
            '"steps": [{"name": "step", "metric": NaN}]}]}]}',
        ),
        (
            "infinity_constant",
            '{"repositories": [{"repository": "rafael-arkhe/arkhe", "workflow_runs": ['
            '{"id": 1, "created_at": "2026-12-20T00:00:00Z", '
            '"steps": [{"name": "step", "metric": Infinity}]}]}]}',
        ),
        (
            "unknown_root_key",
            '{"repositories": [], "unexpected_root": true}',
        ),
        (
            "unknown_snapshot_key",
            '{"repositories": [{"repository": "rafael-arkhe/arkhe", "unexpected_snapshot": 1}]}',
        ),
        (
            "unknown_step_key",
            '{"repositories": [{"repository": "rafael-arkhe/arkhe", "workflow_runs": ['
            '{"id": 1, "created_at": "2026-12-20T00:00:00Z", '
            '"steps": [{"name": "step", "unexpected_step_key": 1}]}]}]}',
        ),
    ]

    for case_name, raw_json in invalid_cases:
        fixture_file = tmp_path / f"{case_name}.json"
        output_json = tmp_path / f"{case_name}_out.json"
        fixture_file.write_text(raw_json, encoding="utf-8")

        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT_PATH),
                "--fixture",
                str(fixture_file),
                "--as-of",
                "2026-12-21T02:00:00Z",
                "--windows",
                "7",
                "--output-json",
                str(output_json),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0, (
            f"Caso inválido '{case_name}' deveria falhar em modo fail-closed "
            f"(stdout={proc.stdout!r}, stderr={proc.stderr!r})"
        )
        assert not output_json.exists(), (
            f"Artefato de saída não deve ser gravado para caso inválido '{case_name}'"
        )
        assert proc.stderr.strip(), f"CLI deve registrar erro em stderr para caso '{case_name}'"

    # allow_nan=False na serialização do relatório
    bad_report = dora_metrics.DoraReport(
        generated_at="2026-12-21T02:00:00Z",
        summary={"invalid": float("nan")},
    )
    with pytest.raises(ValueError):
        bad_report.to_dict()
    with pytest.raises(ValueError):
        bad_report.to_json()

    # validate_dora_report_schema também rejeita chave desconhecida na raiz
    valid_report = dora_metrics.build_dora_report(
        [],
        as_of=datetime(2026, 12, 21, 2, 0, 0, tzinfo=timezone.utc),
        windows_days=(7, 30),
    ).to_dict()
    valid_report["extra_root_key"] = "forbidden"
    schema_errors = dora_metrics.validate_dora_report_schema(valid_report)
    assert any("extra_root_key" in err for err in schema_errors)


def test_multi_workflow_green_merge_and_mttr_isolation(tmp_path: Path) -> None:
    """Garante isolamento multi-workflow em `green_shas` e no cálculo de `MTTR`.

    Exercita `compute_repository_metrics()` e a CLI (`--fixture`):
    - `sha-broken` com `CI Rust` (`code_regression`) + `Docs Lint` (`success`) deve
      produzir `green_main_merges_count == 0`.
    - `Docs Lint` (`success` 1 min depois) não deve fechar o incidente aberto de
      `CI Rust`; apenas o `success` posterior de `CI Rust` (120 min depois) fecha o
      incidente (`median_minutes == 120.0`).
    - Dois workflows distintos quebrados concorrentemente (`CI Rust` + `CI Python`)
      sem recuperação devem produzir `incidents_count == 2`,
      `recovered_incidents_count == 0`, `unrecovered_incidents_count == 2` e
      `median_minutes is None`.
    """
    as_of_str = "2026-12-21T02:00:00Z"
    as_of_dt = datetime(2026, 12, 21, 2, 0, 0, tzinfo=timezone.utc)

    def _code_regression_job(
        job_id: int, name: str, started_at: str, completed_at: str
    ) -> dict[str, Any]:
        return {
            "id": job_id,
            "name": name,
            "conclusion": "failure",
            "started_at": started_at,
            "completed_at": completed_at,
            "steps": [
                {
                    "name": f"Run {name}",
                    "status": "completed",
                    "conclusion": "failure",
                    "started_at": started_at,
                }
            ],
        }

    recovered_repo_raw: dict[str, Any] = {
        "repository": "rafael-arkhe/multi-wf-recovered",
        "default_branch": "main",
        "releases": [],
        "pull_requests": [
            {
                "number": 1,
                "created_at": "2026-12-20T09:50:00Z",
                "merged_at": "2026-12-20T09:59:00Z",
                "merge_commit_sha": "sha-broken",
                "base_ref": "main",
            }
        ],
        "workflow_runs": [
            {
                "id": 8001,
                "name": "CI Rust",
                "head_branch": "main",
                "head_sha": "sha-broken",
                "conclusion": "failure",
                "created_at": "2026-12-20T10:00:00Z",
                "run_started_at": "2026-12-20T10:00:10Z",
                "updated_at": "2026-12-20T10:05:00Z",
                "jobs": [
                    _code_regression_job(
                        8101,
                        "cargo-test",
                        "2026-12-20T10:00:15Z",
                        "2026-12-20T10:04:55Z",
                    )
                ],
            },
            {
                "id": 8002,
                "name": "Docs Lint",
                "head_branch": "main",
                "head_sha": "sha-broken",
                "conclusion": "success",
                "created_at": "2026-12-20T10:05:30Z",
                "run_started_at": "2026-12-20T10:05:35Z",
                "updated_at": "2026-12-20T10:06:00Z",
                "jobs": [],
            },
            {
                "id": 8003,
                "name": "CI Rust",
                "head_branch": "main",
                "head_sha": "sha-fixed",
                "conclusion": "success",
                "created_at": "2026-12-20T12:00:00Z",
                "run_started_at": "2026-12-20T12:00:10Z",
                "updated_at": "2026-12-20T12:05:00Z",
                "jobs": [],
            },
        ],
    }

    unrecovered_repo_raw: dict[str, Any] = {
        "repository": "rafael-arkhe/multi-wf-unrecovered",
        "default_branch": "main",
        "releases": [],
        "pull_requests": [],
        "workflow_runs": [
            {
                "id": 9001,
                "name": "CI Rust",
                "head_branch": "main",
                "head_sha": "sha-concurrent-1",
                "conclusion": "failure",
                "created_at": "2026-12-20T14:00:00Z",
                "run_started_at": "2026-12-20T14:00:10Z",
                "updated_at": "2026-12-20T14:05:00Z",
                "jobs": [
                    _code_regression_job(
                        9101,
                        "cargo-test",
                        "2026-12-20T14:00:15Z",
                        "2026-12-20T14:04:55Z",
                    )
                ],
            },
            {
                "id": 9002,
                "name": "CI Python",
                "head_branch": "main",
                "head_sha": "sha-concurrent-2",
                "conclusion": "failure",
                "created_at": "2026-12-20T14:10:00Z",
                "run_started_at": "2026-12-20T14:10:10Z",
                "updated_at": "2026-12-20T14:15:00Z",
                "jobs": [
                    _code_regression_job(
                        9102,
                        "pytest",
                        "2026-12-20T14:10:15Z",
                        "2026-12-20T14:14:55Z",
                    )
                ],
            },
        ],
    }

    # 1) Verificação direta via API `compute_repository_metrics()`
    recovered_snap = dora_metrics._snapshot_from_dict(recovered_repo_raw)
    recovered_metrics = dora_metrics.compute_repository_metrics(
        recovered_snap,
        as_of=as_of_dt,
        windows_days=(7,),
    )
    rec_7d = recovered_metrics.windows["7d"]
    assert rec_7d.deployment_frequency.green_main_merges_count == 0
    assert rec_7d.mttr.incidents_count == 1
    assert rec_7d.mttr.recovered_incidents_count == 1
    assert rec_7d.mttr.unrecovered_incidents_count == 0
    assert rec_7d.mttr.median_minutes == pytest.approx(120.0)

    unrecovered_snap = dora_metrics._snapshot_from_dict(unrecovered_repo_raw)
    unrecovered_metrics = dora_metrics.compute_repository_metrics(
        unrecovered_snap,
        as_of=as_of_dt,
        windows_days=(7,),
    )
    unrec_7d = unrecovered_metrics.windows["7d"]
    assert unrec_7d.mttr.incidents_count == 2
    assert unrec_7d.mttr.recovered_incidents_count == 0
    assert unrec_7d.mttr.unrecovered_incidents_count == 2
    assert unrec_7d.mttr.median_minutes is None

    # 2) Verificação ponta a ponta via consumidor CLI `--fixture`
    fixture_file = tmp_path / "multi_workflow_fixture.json"
    output_json = tmp_path / "multi_workflow_report.v1.json"
    fixture_file.write_text(
        json.dumps({"repositories": [recovered_repo_raw, unrecovered_repo_raw]}),
        encoding="utf-8",
    )

    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--fixture",
            str(fixture_file),
            "--as-of",
            as_of_str,
            "--windows",
            "7",
            "--output-json",
            str(output_json),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"CLI falhou: stdout={proc.stdout}\nstderr={proc.stderr}"
    payload = json.loads(output_json.read_text(encoding="utf-8"))
    assert dora_metrics.validate_dora_report_schema(payload) == []

    repos_by_name = {entry["repository"]: entry for entry in payload["repositories"]}
    cli_rec_7d = repos_by_name["rafael-arkhe/multi-wf-recovered"]["windows"]["7d"]
    assert cli_rec_7d["deployment_frequency"]["green_main_merges_count"] == 0
    assert cli_rec_7d["mttr"]["incidents_count"] == 1
    assert cli_rec_7d["mttr"]["recovered_incidents_count"] == 1
    assert cli_rec_7d["mttr"]["unrecovered_incidents_count"] == 0
    assert cli_rec_7d["mttr"]["median_minutes"] == pytest.approx(120.0)

    cli_unrec_7d = repos_by_name["rafael-arkhe/multi-wf-unrecovered"]["windows"]["7d"]
    assert cli_unrec_7d["mttr"]["incidents_count"] == 2
    assert cli_unrec_7d["mttr"]["recovered_incidents_count"] == 0
    assert cli_unrec_7d["mttr"]["unrecovered_incidents_count"] == 2
    assert cli_unrec_7d["mttr"]["median_minutes"] is None


def test_cli_multi_workflow_green_sha_and_partitioned_mttr(tmp_path: Path) -> None:
    """Consumidor CLI garante isolamento multi-workflow em green_shas, MTTR e resumo Markdown."""
    fixture = {
        "repositories": [
            {
                "repository": "rafael-arkhe/arkhe",
                "default_branch": "main",
                "releases": [],
                "pull_requests": [
                    {
                        "number": 501,
                        "created_at": "2026-12-20T09:50:00Z",
                        "merged_at": "2026-12-20T10:00:00Z",
                        "merge_commit_sha": "sha-mixed-501",
                        "base_ref": "main",
                    }
                ],
                "workflow_runs": [
                    # Mesmo SHA: Lint passa, mas CI falha por code_regression -> NÃO é merge verde
                    {
                        "id": 90001,
                        "name": "Lint",
                        "head_branch": "main",
                        "head_sha": "sha-mixed-501",
                        "conclusion": "success",
                        "created_at": "2026-12-20T10:01:00Z",
                        "run_started_at": "2026-12-20T10:01:05Z",
                        "updated_at": "2026-12-20T10:02:00Z",
                        "jobs": [],
                    },
                    {
                        "id": 90002,
                        "name": "CI",
                        "head_branch": "main",
                        "head_sha": "sha-mixed-501",
                        "conclusion": "failure",
                        "created_at": "2026-12-20T10:01:10Z",
                        "run_started_at": "2026-12-20T10:01:15Z",
                        "updated_at": "2026-12-20T10:05:00Z",
                        "jobs": [
                            {
                                "id": 99002,
                                "name": "pytest",
                                "conclusion": "failure",
                                "steps": [
                                    {
                                        "name": "Run pytest",
                                        "status": "completed",
                                        "conclusion": "failure",
                                        "started_at": "2026-12-20T10:02:00Z",
                                    }
                                ],
                            }
                        ],
                    },
                    # Sucesso de Lint posterior NÃO pode fechar incidente aberto do workflow CI
                    {
                        "id": 90003,
                        "name": "Lint",
                        "head_branch": "main",
                        "head_sha": "sha-followup-502",
                        "conclusion": "success",
                        "created_at": "2026-12-20T10:10:00Z",
                        "run_started_at": "2026-12-20T10:10:05Z",
                        "updated_at": "2026-12-20T10:11:00Z",
                        "jobs": [],
                    },
                    # Workflow Security abre incidente às 10:20 e recupera às 10:40 (MTTR = 20.0 min)
                    {
                        "id": 90004,
                        "name": "Security",
                        "head_branch": "main",
                        "head_sha": "sha-followup-502",
                        "conclusion": "failure",
                        "created_at": "2026-12-20T10:15:00Z",
                        "run_started_at": "2026-12-20T10:15:05Z",
                        "updated_at": "2026-12-20T10:20:00Z",
                        "jobs": [
                            {
                                "id": 99004,
                                "name": "audit",
                                "conclusion": "failure",
                                "steps": [
                                    {
                                        "name": "cargo audit",
                                        "status": "completed",
                                        "conclusion": "failure",
                                        "started_at": "2026-12-20T10:16:00Z",
                                    }
                                ],
                            }
                        ],
                    },
                    # Workflow Docs também abre incidente e permanece degradado (testa ordenação determinística)
                    {
                        "id": 90005,
                        "name": "Docs",
                        "head_branch": "main",
                        "head_sha": "sha-followup-502",
                        "conclusion": "failure",
                        "created_at": "2026-12-20T10:25:00Z",
                        "run_started_at": "2026-12-20T10:25:05Z",
                        "updated_at": "2026-12-20T10:30:00Z",
                        "jobs": [
                            {
                                "id": 99005,
                                "name": "docs-hygiene",
                                "conclusion": "failure",
                                "steps": [
                                    {
                                        "name": "check_docs_hygiene",
                                        "status": "completed",
                                        "conclusion": "failure",
                                        "started_at": "2026-12-20T10:26:00Z",
                                    }
                                ],
                            }
                        ],
                    },
                    {
                        "id": 90006,
                        "name": "Security",
                        "head_branch": "main",
                        "head_sha": "sha-followup-503",
                        "conclusion": "success",
                        "created_at": "2026-12-20T10:35:00Z",
                        "run_started_at": "2026-12-20T10:35:05Z",
                        "updated_at": "2026-12-20T10:40:00Z",
                        "jobs": [],
                    },
                ],
            }
        ]
    }

    fixture_file = tmp_path / "multi_workflow_fixture.json"
    output_json = tmp_path / "dora-report.v1.json"
    summary_md = tmp_path / "step-summary.md"
    fixture_file.write_text(json.dumps(fixture), encoding="utf-8")

    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--fixture",
            str(fixture_file),
            "--as-of",
            "2026-12-21T02:00:00Z",
            "--windows",
            "7",
            "--output-json",
            str(output_json),
            "--summary-out",
            str(summary_md),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"CLI falhou: stdout={proc.stdout}\nstderr={proc.stderr}"

    payload = json.loads(output_json.read_text(encoding="utf-8"))
    assert dora_metrics.validate_dora_report_schema(payload) == []

    win_7d = payload["repositories"][0]["windows"]["7d"]
    assert win_7d["deployment_frequency"]["green_main_merges_count"] == 0
    assert win_7d["deployment_frequency"]["deployments_count"] == 0

    mttr = win_7d["mttr"]
    assert mttr["incidents_count"] == 3
    assert mttr["recovered_incidents_count"] == 1
    assert mttr["unrecovered_incidents_count"] == 2
    assert mttr["unrecovered_workflows"] == ["CI", "Docs"]
    assert mttr["median_minutes"] == pytest.approx(20.0)
    assert mttr["mean_minutes"] == pytest.approx(20.0)
    assert mttr["p95_minutes"] == pytest.approx(20.0)

    md_text = summary_md.read_text(encoding="utf-8")
    assert "Workflows degradados" in md_text
    assert "`CI`" in md_text
    assert "`Docs`" in md_text
    assert "`Security`" not in md_text.split("Workflows degradados na branch principal")[1]


def test_cli_as_of_cutoff_prevents_future_runs_in_green_shas_and_mttr(tmp_path: Path) -> None:
    """Consumidor CLI garante que workflow runs pós-`--as-of` não vazam em `green_shas` nem `MTTR`."""
    as_of_str = "2026-12-21T02:00:00Z"
    as_of_dt = datetime(2026, 12, 21, 2, 0, 0, tzinfo=timezone.utc)

    repo_raw: dict[str, Any] = {
        "repository": "rafael-arkhe/as-of-cutoff-check",
        "default_branch": "main",
        "releases": [],
        "pull_requests": [
            {
                "number": 301,
                "created_at": "2026-12-20T09:00:00Z",
                "merged_at": "2026-12-20T09:30:00Z",
                "merge_commit_sha": "sha-future-green",
                "base_ref": "main",
            },
            {
                "number": 302,
                "created_at": "2026-12-20T10:00:00Z",
                "merged_at": "2026-12-20T10:30:00Z",
                "merge_commit_sha": "sha-valid-green-until-as-of",
                "base_ref": "main",
            },
            {
                "number": 303,
                "created_at": "2026-12-20T11:00:00Z",
                "merged_at": "2026-12-20T11:30:00Z",
                "merge_commit_sha": "sha-future-green-2",
                "base_ref": "main",
            },
            {
                "number": 304,
                "created_at": "2026-12-20T12:00:00Z",
                "merged_at": "2026-12-20T12:30:00Z",
                "merge_commit_sha": "sha-in-progress-at-as-of",
                "base_ref": "main",
            },
        ],
        "workflow_runs": [
            # Run verde ANTES de as_of para PR #302 -> deve contar como merge verde em as_of
            {
                "id": 9501,
                "name": "CI",
                "head_branch": "main",
                "head_sha": "sha-valid-green-until-as-of",
                "conclusion": "success",
                "created_at": "2026-12-20T10:31:00Z",
                "run_started_at": "2026-12-20T10:31:05Z",
                "updated_at": "2026-12-20T10:35:00Z",
                "jobs": [],
            },
            # Incidente real ANTES de as_of no workflow CI -> sem recuperação até as_of
            {
                "id": 9502,
                "name": "CI",
                "head_branch": "main",
                "head_sha": "sha-broken-before-as-of",
                "conclusion": "failure",
                "created_at": "2026-12-21T01:00:00Z",
                "run_started_at": "2026-12-21T01:00:05Z",
                "updated_at": "2026-12-21T01:05:00Z",
                "jobs": [
                    {
                        "id": 9601,
                        "name": "pytest",
                        "conclusion": "failure",
                        "started_at": "2026-12-21T01:00:10Z",
                        "completed_at": "2026-12-21T01:04:55Z",
                        "steps": [
                            {
                                "name": "Run pytest",
                                "status": "completed",
                                "conclusion": "failure",
                                "started_at": "2026-12-21T01:00:15Z",
                            }
                        ],
                    }
                ],
            },
            # Run iniciado ANTES do corte mas concluído (updated_at) APÓS as_of -> NÃO pode vazar
            {
                "id": 9506,
                "name": "CI",
                "head_branch": "main",
                "head_sha": "sha-in-progress-at-as-of",
                "conclusion": "success",
                "created_at": "2026-12-21T01:58:00Z",
                "run_started_at": "2026-12-21T01:58:05Z",
                "updated_at": "2026-12-21T02:02:00Z",
                "jobs": [],
            },
            # Run verde FUTURO (após as_of) para PR #301 -> NÃO pode entrar em green_shas nem fechar MTTR
            {
                "id": 9503,
                "name": "CI",
                "head_branch": "main",
                "head_sha": "sha-future-green",
                "conclusion": "success",
                "created_at": "2026-12-21T03:00:00Z",
                "run_started_at": "2026-12-21T03:00:05Z",
                "updated_at": "2026-12-21T03:05:00Z",
                "jobs": [],
            },
            # Segundo run verde FUTURO (após as_of) para PR #303 -> evita cancelamento aritmético em green_shas
            {
                "id": 9505,
                "name": "CI",
                "head_branch": "main",
                "head_sha": "sha-future-green-2",
                "conclusion": "success",
                "created_at": "2026-12-21T03:30:00Z",
                "run_started_at": "2026-12-21T03:30:05Z",
                "updated_at": "2026-12-21T03:35:00Z",
                "jobs": [],
            },
            # Regressão FUTURA (após as_of) no SHA do PR #302 -> NÃO pode invalidar green_shas em as_of
            {
                "id": 9504,
                "name": "CI",
                "head_branch": "main",
                "head_sha": "sha-valid-green-until-as-of",
                "conclusion": "failure",
                "created_at": "2026-12-21T04:00:00Z",
                "run_started_at": "2026-12-21T04:00:05Z",
                "updated_at": "2026-12-21T04:05:00Z",
                "jobs": [
                    {
                        "id": 9602,
                        "name": "pytest",
                        "conclusion": "failure",
                        "started_at": "2026-12-21T04:00:10Z",
                        "completed_at": "2026-12-21T04:04:55Z",
                        "steps": [
                            {
                                "name": "Run pytest",
                                "status": "completed",
                                "conclusion": "failure",
                                "started_at": "2026-12-21T04:00:15Z",
                            }
                        ],
                    }
                ],
            },
        ],
    }

    # 1) API direta
    snap = dora_metrics._snapshot_from_dict(repo_raw)
    metrics = dora_metrics.compute_repository_metrics(snap, as_of=as_of_dt, windows_days=(7,))
    win_7d = metrics.windows["7d"]
    assert win_7d.deployment_frequency.green_main_merges_count == 1
    assert win_7d.mttr.incidents_count == 1
    assert win_7d.mttr.recovered_incidents_count == 0
    assert win_7d.mttr.unrecovered_incidents_count == 1
    assert win_7d.mttr.median_minutes is None

    # 2) Consumidor CLI ponta a ponta
    fixture_file = tmp_path / "as_of_cutoff_fixture.json"
    output_json = tmp_path / "as_of_cutoff_report.v1.json"
    fixture_file.write_text(json.dumps({"repositories": [repo_raw]}), encoding="utf-8")

    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--fixture",
            str(fixture_file),
            "--as-of",
            as_of_str,
            "--windows",
            "7",
            "--output-json",
            str(output_json),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"CLI falhou: stdout={proc.stdout}\nstderr={proc.stderr}"
    payload = json.loads(output_json.read_text(encoding="utf-8"))
    assert dora_metrics.validate_dora_report_schema(payload) == []

    cli_win_7d = payload["repositories"][0]["windows"]["7d"]
    assert cli_win_7d["deployment_frequency"]["green_main_merges_count"] == 1
    assert cli_win_7d["mttr"]["incidents_count"] == 1
    assert cli_win_7d["mttr"]["recovered_incidents_count"] == 0
    assert cli_win_7d["mttr"]["unrecovered_incidents_count"] == 1
    assert cli_win_7d["mttr"]["median_minutes"] is None


def test_validate_dora_report_schema_rejects_bool_nan_and_nested_unknown_keys() -> None:
    """Garante rejeição AACA/F0.1 de bools, NaN/Inf e chaves extras em objetos aninhados."""
    assert dora_metrics._is_strict_int(1) is True
    assert dora_metrics._is_strict_int(True) is False
    assert dora_metrics._is_finite_number(1.5) is True
    assert dora_metrics._is_finite_number(False) is False
    assert dora_metrics._is_finite_number(float("nan")) is False
    assert dora_metrics._is_finite_number(float("inf")) is False

    base_snap = dora_metrics._snapshot_from_dict(_build_realistic_fixture()["repositories"][0])
    base_payload = dora_metrics.build_dora_report(
        [base_snap],
        as_of=datetime(2026, 12, 21, 2, 0, 0, tzinfo=timezone.utc),
        windows_days=(7,),
    ).to_dict()
    assert dora_metrics.validate_dora_report_schema(base_payload) == []

    # Compatibilidade aditiva com `unrecovered_workflows` em `mttr` (PR #1044)
    compat_payload = copy.deepcopy(base_payload)
    compat_payload["repositories"][0]["windows"]["7d"]["mttr"]["unrecovered_incidents_count"] = 1
    compat_payload["repositories"][0]["windows"]["7d"]["mttr"]["unrecovered_workflows"] = ["CI"]
    assert dora_metrics.validate_dora_report_schema(compat_payload) == []

    # 1) bool em windows_days
    bool_windows = copy.deepcopy(base_payload)
    bool_windows["windows_days"] = [True]
    errs = dora_metrics.validate_dora_report_schema(bool_windows)
    assert any("windows_days" in err for err in errs), f"Esperado erro em windows_days: {errs}"

    # 2) bool em cfr.total_runs
    bool_cfr = copy.deepcopy(base_payload)
    bool_cfr["repositories"][0]["windows"]["7d"]["change_failure_rate"]["total_runs"] = False
    errs = dora_metrics.validate_dora_report_schema(bool_cfr)
    assert any("total_runs" in err for err in errs), f"Esperado erro em total_runs: {errs}"

    # 3) NaN em deployment_frequency.deployments_per_day
    nan_df = copy.deepcopy(base_payload)
    nan_df["repositories"][0]["windows"]["7d"]["deployment_frequency"]["deployments_per_day"] = (
        float("nan")
    )
    errs = dora_metrics.validate_dora_report_schema(nan_df)
    assert any("deployments_per_day" in err for err in errs), (
        f"Esperado erro em deployments_per_day: {errs}"
    )

    # 4) Inf em mttr.median_minutes
    inf_mttr = copy.deepcopy(base_payload)
    inf_mttr["repositories"][0]["windows"]["7d"]["mttr"]["median_minutes"] = float("inf")
    errs = dora_metrics.validate_dora_report_schema(inf_mttr)
    assert any("median_minutes" in err for err in errs), f"Esperado erro em median_minutes: {errs}"

    # 5) Chave extra em repositories[0]
    extra_repo = copy.deepcopy(base_payload)
    extra_repo["repositories"][0]["unexpected_repo_key"] = "forbidden"
    errs = dora_metrics.validate_dora_report_schema(extra_repo)
    assert any("unexpected_repo_key" in err for err in errs), (
        f"Esperado erro para unexpected_repo_key: {errs}"
    )

    # 6) Chave extra em windows["7d"]
    extra_win = copy.deepcopy(base_payload)
    extra_win["repositories"][0]["windows"]["7d"]["unexpected_window_key"] = 123
    errs = dora_metrics.validate_dora_report_schema(extra_win)
    assert any("unexpected_window_key" in err for err in errs), (
        f"Esperado erro para unexpected_window_key: {errs}"
    )

    # 7) Chave extra em seções aninhadas (df, lead_time, cfr, mttr, classified_runs[0])
    for section_key, extra_key in (
        ("deployment_frequency", "unexpected_df_key"),
        ("lead_time", "unexpected_lt_key"),
        ("change_failure_rate", "unexpected_cfr_key"),
        ("mttr", "unexpected_mttr_key"),
    ):
        extra_sec = copy.deepcopy(base_payload)
        extra_sec["repositories"][0]["windows"]["7d"][section_key][extra_key] = True
        errs = dora_metrics.validate_dora_report_schema(extra_sec)
        assert any(extra_key in err for err in errs), f"Esperado erro para {extra_key}: {errs}"

    extra_classified = copy.deepcopy(base_payload)
    extra_classified["repositories"][0]["classified_runs"][0]["unexpected_run_key"] = "x"
    errs = dora_metrics.validate_dora_report_schema(extra_classified)
    assert any("unexpected_run_key" in err for err in errs), (
        f"Esperado erro para unexpected_run_key: {errs}"
    )

    # 8) Chave extra em summary
    extra_summary = copy.deepcopy(base_payload)
    extra_summary["summary"]["unexpected_summary_key"] = "forbidden"
    errs = dora_metrics.validate_dora_report_schema(extra_summary)
    assert any("unexpected_summary_key" in err for err in errs), (
        f"Esperado erro para unexpected_summary_key: {errs}"
    )


def test_cli_validate_report_flag_fails_closed_on_bool_nan_and_extra_keys(tmp_path: Path) -> None:
    """Consumidor CLI `--validate-report` valida schema derivado de dataclasses e falha fechado em `bool`, `NaN` e chaves extras."""
    # 1) Paridade declarativa: chaves permitidas derivadas automaticamente de dataclasses.fields(...)
    expected_dataclass_sets = {
        "DORA_REPORT_ROOT_ALLOWED_KEYS": dora_metrics.DoraReport,
        "REPOSITORY_METRICS_ALLOWED_KEYS": dora_metrics.RepositoryDoraMetrics,
        "WINDOW_METRICS_ALLOWED_KEYS": dora_metrics.WindowMetrics,
        "DEPLOYMENT_FREQUENCY_ALLOWED_KEYS": dora_metrics.DeploymentFrequencyMetric,
        "LEAD_TIME_ALLOWED_KEYS": dora_metrics.LeadTimeMetric,
        "CHANGE_FAILURE_RATE_ALLOWED_KEYS": dora_metrics.ChangeFailureRateMetric,
        "MTTR_ALLOWED_KEYS": dora_metrics.MttrMetric,
        "CLASSIFIED_RUN_ALLOWED_KEYS": dora_metrics.ClassifiedRunRecord,
    }
    for attr_name, cls in expected_dataclass_sets.items():
        expected_keys = frozenset(f.name for f in dataclasses.fields(cls))
        assert getattr(dora_metrics, attr_name) == expected_keys, (
            f"{attr_name} deve corresponder exatamente aos campos de {cls.__name__}"
        )

    # 2) Gera relatório válido via CLI e confirma sucesso de `--validate-report`
    fixture_file = tmp_path / "valid_fixture.json"
    valid_report_file = tmp_path / "valid-report.v1.json"
    fixture_file.write_text(json.dumps(_build_realistic_fixture()), encoding="utf-8")

    gen_proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--fixture",
            str(fixture_file),
            "--as-of",
            "2026-12-21T02:00:00Z",
            "--windows",
            "7",
            "30",
            "--output-json",
            str(valid_report_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert gen_proc.returncode == 0, f"Geração falhou: stderr={gen_proc.stderr}"

    ok_proc = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--validate-report", str(valid_report_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok_proc.returncode == 0, (
        f"--validate-report falhou para relatório válido: stdout={ok_proc.stdout}\nstderr={ok_proc.stderr}"
    )

    base_payload = json.loads(valid_report_file.read_text(encoding="utf-8"))

    # 3) Mutações JSON que devem falhar fechado na CLI (`returncode != 0`)
    def _mutate_copy() -> dict[str, Any]:
        return json.loads(json.dumps(base_payload))

    bool_windows = _mutate_copy()
    bool_windows["windows_days"] = [True, 30]

    bool_cfr = _mutate_copy()
    bool_cfr["repositories"][0]["windows"]["7d"]["change_failure_rate"]["total_runs"] = True

    bool_mttr = _mutate_copy()
    bool_mttr["repositories"][0]["windows"]["7d"]["mttr"]["incidents_count"] = False

    bool_float = _mutate_copy()
    bool_float["repositories"][0]["windows"]["7d"]["deployment_frequency"][
        "deployments_per_day"
    ] = True

    extra_mttr_key = _mutate_copy()
    extra_mttr_key["repositories"][0]["windows"]["7d"]["mttr"]["unexpected_mttr_field"] = 123

    extra_window_key = _mutate_copy()
    extra_window_key["repositories"][0]["windows"]["7d"]["unexpected_window_field"] = "nope"

    extra_classified_key = _mutate_copy()
    extra_classified_key["repositories"][0]["classified_runs"][0]["extra_run_field"] = "nope"

    nan_raw = valid_report_file.read_text(encoding="utf-8").replace(
        '"deployments_per_day": 0.5714',
        '"deployments_per_day": NaN',
        1,
    )
    assert "NaN" in nan_raw

    inf_raw = valid_report_file.read_text(encoding="utf-8").replace(
        '"median_minutes": 30.0',
        '"median_minutes": Infinity',
        1,
    )
    assert "Infinity" in inf_raw

    dup_key_raw = valid_report_file.read_text(encoding="utf-8").replace(
        '"schema_version": "dora-report.v1"',
        '"schema_version": "dora-report.v1", "schema_version": "dora-report.v1"',
        1,
    )

    mutated_files: list[tuple[str, str]] = [
        ("bool_windows_days", json.dumps(bool_windows)),
        ("bool_cfr_total_runs", json.dumps(bool_cfr)),
        ("bool_mttr_incidents_count", json.dumps(bool_mttr)),
        ("bool_deployments_per_day", json.dumps(bool_float)),
        ("extra_mttr_key", json.dumps(extra_mttr_key)),
        ("extra_window_key", json.dumps(extra_window_key)),
        ("extra_classified_key", json.dumps(extra_classified_key)),
        ("nan_deployments_per_day", nan_raw),
        ("infinity_mttr_median", inf_raw),
        ("duplicate_root_key", dup_key_raw),
    ]

    for case_name, raw_content in mutated_files:
        mutated_path = tmp_path / f"mutated_{case_name}.json"
        mutated_path.write_text(raw_content, encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--validate-report", str(mutated_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0, (
            f"--validate-report deveria rejeitar '{case_name}' (rc=0, stdout={proc.stdout!r})"
        )
        assert proc.stderr.strip(), (
            f"--validate-report deve emitir erro em stderr para '{case_name}'"
        )

    # 4) Validação direta em memória para NaN/Infinity em validate_dora_report_schema()
    in_mem_nan = _mutate_copy()
    in_mem_nan["repositories"][0]["windows"]["7d"]["lead_time"]["median_minutes"] = float("nan")
    assert dora_metrics.validate_dora_report_schema(in_mem_nan), (
        "validate_dora_report_schema deve rejeitar float('nan') em memória"
    )

    in_mem_inf = _mutate_copy()
    in_mem_inf["repositories"][0]["windows"]["7d"]["change_failure_rate"]["rate"] = float("inf")
    assert dora_metrics.validate_dora_report_schema(in_mem_inf), (
        "validate_dora_report_schema deve rejeitar float('inf') em memória"
    )


def test_satellite_pin_audit_fails_on_stale_or_mismatched_hub_ref(tmp_path: Path) -> None:
    """Consumidor CLI garante auditoria fail-closed de paridade de pins DORA nos 4 satélites.

    Contrato:
    - O manifesto canônico `tools/scripts/guardrail-hub-manifest.json` declara
      `min_supported_dora_hub_sha == "5a44df3ee6f841f9f64b13aaa7e39ec54220a652"`.
    - Os 4 satélites alinhados ao corte mínimo passam (`returncode == 0`) e expõem
      `dora_pins_by_repo` (`dict[str, str]`, O(R)) no relatório JSON.
    - Falha fechada (`returncode != 0`) se qualquer satélite:
      1) apontar para SHA anterior ao corte (`aa95bcbe907f760b990cd5e2db96addb2f72449b`),
         mesmo com `--max-lag-commits 100` (categoria `dora-below-min-sha`);
      2) usar tag mutável (`@main`, categoria `non-sha-pin`);
      3) divergir entre `uses@SHA` e `hub_ref` (categoria `hub-ref-mismatch`);
      4) estiver ausente (workflow `.github/workflows/dora-metrics.yml` faltando).
    """
    drift_script = REPO_ROOT / "tools" / "scripts" / "check_guardrail_hub_drift.py"
    canonical_manifest_path = REPO_ROOT / "tools" / "scripts" / "guardrail-hub-manifest.json"
    canonical_manifest = json.loads(canonical_manifest_path.read_text(encoding="utf-8"))

    expected_min_sha = "5a44df3ee6f841f9f64b13aaa7e39ec54220a652"
    stale_dora_sha = "aa95bcbe907f760b990cd5e2db96addb2f72449b"

    assert canonical_manifest.get("min_supported_dora_hub_sha") == expected_min_sha, (
        f"Manifesto canônico deve declarar min_supported_dora_hub_sha igual a {expected_min_sha!r}."
    )

    dora_specs = [
        wf
        for wf in canonical_manifest.get("workflows", [])
        if wf.get("workflow_path") == ".github/workflows/dora-metrics.yml"
    ]
    assert len(dora_specs) == 1, "Manifesto canônico deve registrar dora-metrics.yml."

    dora_hub_paths = [str(p) for p in dora_specs[0].get("hub_paths", []) if str(p).strip()]
    aligned_dora_sha = (
        subprocess.run(
            ["git", "log", "-n", "1", "--format=%H", "HEAD", "--", *dora_hub_paths],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        or expected_min_sha
    )

    satellites = (
        "rafael-arkhe/arkhe-chain",
        "rafael-arkhe/arkhe-os",
        "rafael-arkhe/quadratic-agi",
        "rafael-arkhe/rbb-arkhe",
    )

    test_manifest_path = tmp_path / "dora-only-manifest.json"
    test_manifest_path.write_text(
        json.dumps(
            {
                "hub_repo": "rafael-arkhe/arkhe",
                "max_lag_commits": 0,
                "min_supported_dora_hub_sha": canonical_manifest["min_supported_dora_hub_sha"],
                "workflows": dora_specs,
                "repositories": [{"repo": repo, "branch": "main"} for repo in satellites],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    def _render_dora_workflow(repo_full: str, uses_ref: str, hub_ref: str) -> str:
        short = repo_full.split("/")[-1]
        return (
            "name: DORA Metrics\n"
            "on:\n"
            "  workflow_dispatch:\n"
            "permissions:\n"
            "  contents: read\n"
            "jobs:\n"
            "  dora-metrics:\n"
            f"    name: Collect DORA Metrics ({short})\n"
            f"    uses: rafael-arkhe/arkhe/.github/workflows/reusable-dora-metrics.yml@{uses_ref} # main\n"
            "    with:\n"
            f"      repositories: {repo_full}\n"
            f"      hub_ref: {hub_ref}\n"
        )

    def _run_audit(
        ws_dir: Path,
        report_path: Path,
        *,
        max_lag_commits: int = 0,
        manifest_path: Path = test_manifest_path,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, Any]]:
        proc = subprocess.run(
            [
                sys.executable,
                str(drift_script),
                "--repo-root",
                str(REPO_ROOT),
                "--workspace-root",
                str(ws_dir),
                "--manifest",
                str(manifest_path),
                "--source",
                "local",
                "--max-lag-commits",
                str(max_lag_commits),
                "--report-out",
                str(report_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        report = (
            json.loads(report_path.read_text(encoding="utf-8")) if report_path.is_file() else {}
        )
        return proc, report

    def _write_all_aligned(ws_dir: Path) -> None:
        for repo_full in satellites:
            short = repo_full.split("/")[-1]
            wf_file = ws_dir / short / ".github" / "workflows" / "dora-metrics.yml"
            wf_file.parent.mkdir(parents=True, exist_ok=True)
            wf_file.write_text(
                _render_dora_workflow(repo_full, aligned_dora_sha, aligned_dora_sha),
                encoding="utf-8",
            )

    # 1) Todos os 4 satélites alinhados ao SHA atual do hub (>= corte mínimo) -> sucesso determinístico
    ws_ok = tmp_path / "ws_ok"
    _write_all_aligned(ws_ok)
    proc_ok, report_ok = _run_audit(ws_ok, tmp_path / "report_ok.json")
    assert proc_ok.returncode == 0, f"Auditoria deveria passar: {proc_ok.stdout}\n{proc_ok.stderr}"
    assert report_ok.get("min_supported_dora_hub_sha") == expected_min_sha
    assert report_ok.get("dora_pins_by_repo") == {repo: aligned_dora_sha for repo in satellites}

    # 2) Satélite com SHA obsoleto (da5bb1e3...) falha mesmo com --max-lag-commits 100
    ws_stale = tmp_path / "ws_stale"
    _write_all_aligned(ws_stale)
    (ws_stale / "arkhe-chain" / ".github" / "workflows" / "dora-metrics.yml").write_text(
        _render_dora_workflow("rafael-arkhe/arkhe-chain", stale_dora_sha, stale_dora_sha),
        encoding="utf-8",
    )
    proc_stale, report_stale = _run_audit(
        ws_stale,
        tmp_path / "report_stale.json",
        max_lag_commits=100,
    )
    assert proc_stale.returncode != 0, (
        "Satélite com SHA anterior a min_supported_dora_hub_sha deve falhar fechado "
        "mesmo com --max-lag-commits 100."
    )
    assert any(
        f["repo"] == "rafael-arkhe/arkhe-chain" and f["category"] == "dora-below-min-sha"
        for f in report_stale.get("findings", [])
    ), f"Esperado finding dora-below-min-sha, obtido: {report_stale.get('findings')}"

    # 3) Satélite com tag mutável (@main) -> falha fechada (non-sha-pin)
    ws_mutable = tmp_path / "ws_mutable"
    _write_all_aligned(ws_mutable)
    (ws_mutable / "arkhe-os" / ".github" / "workflows" / "dora-metrics.yml").write_text(
        _render_dora_workflow("rafael-arkhe/arkhe-os", "main", "main"),
        encoding="utf-8",
    )
    proc_mut, report_mut = _run_audit(ws_mutable, tmp_path / "report_mutable.json")
    assert proc_mut.returncode != 0
    assert any(
        f["repo"] == "rafael-arkhe/arkhe-os" and f["category"] == "non-sha-pin"
        for f in report_mut.get("findings", [])
    )

    # 4) Satélite com divergência entre uses@SHA e hub_ref -> falha fechada (hub-ref-mismatch)
    ws_mismatch = tmp_path / "ws_mismatch"
    _write_all_aligned(ws_mismatch)
    (ws_mismatch / "quadratic-agi" / ".github" / "workflows" / "dora-metrics.yml").write_text(
        _render_dora_workflow("rafael-arkhe/quadratic-agi", aligned_dora_sha, stale_dora_sha),
        encoding="utf-8",
    )
    proc_mis, report_mis = _run_audit(ws_mismatch, tmp_path / "report_mismatch.json")
    assert proc_mis.returncode != 0
    assert any(
        f["repo"] == "rafael-arkhe/quadratic-agi" and f["category"] == "hub-ref-mismatch"
        for f in report_mis.get("findings", [])
    )

    # 5) Satélite ausente (workflow removido) -> falha fechada (fetch-error)
    ws_missing = tmp_path / "ws_missing"
    _write_all_aligned(ws_missing)
    (ws_missing / "rbb-arkhe" / ".github" / "workflows" / "dora-metrics.yml").unlink()
    proc_miss, report_miss = _run_audit(ws_missing, tmp_path / "report_missing.json")
    assert proc_miss.returncode != 0
    assert any(
        f["repo"] == "rafael-arkhe/rbb-arkhe" and f["category"] == "fetch-error"
        for f in report_miss.get("findings", [])
    )

    # 6) Manifesto com min_supported_dora_hub_sha inválido -> falha fechada (exit != 0)
    bad_manifest_path = tmp_path / "bad-manifest.json"
    bad_manifest_path.write_text(
        json.dumps(
            {
                "hub_repo": "rafael-arkhe/arkhe",
                "max_lag_commits": 0,
                "min_supported_dora_hub_sha": "main",
                "workflows": dora_specs,
                "repositories": [{"repo": repo, "branch": "main"} for repo in satellites],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    proc_bad, _ = _run_audit(
        ws_ok,
        tmp_path / "report_bad_manifest.json",
        manifest_path=bad_manifest_path,
    )
    assert proc_bad.returncode != 0


def test_dora_report_maps_to_presto_phases_without_production_uptime_overclaim(
    tmp_path: Path,
) -> None:
    """Consumidor garante mapeamento PRESTO (8 fases, 164 métricas, 4 proxies) e trava anti-overclaim."""
    import presto_sdlc_schema

    fixture_file = tmp_path / "presto_fixture.json"
    output_with_presto = tmp_path / "dora-presto.v1.json"
    output_legacy = tmp_path / "dora-legacy.v1.json"
    summary_md = tmp_path / "presto-summary.md"
    fixture_file.write_text(json.dumps(_build_realistic_fixture()), encoding="utf-8")

    # 1) Retrocompatibilidade: sem --include-presto-mapping o bloco opcional é omitido
    proc_legacy = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--fixture",
            str(fixture_file),
            "--as-of",
            "2026-12-21T02:00:00Z",
            "--windows",
            "7",
            "30",
            "--output-json",
            str(output_legacy),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_legacy.returncode == 0, f"CLI legado falhou: stderr={proc_legacy.stderr}"
    legacy_payload = json.loads(output_legacy.read_text(encoding="utf-8"))
    assert "sdlc_presto_phase_mapping" not in legacy_payload
    assert dora_metrics.validate_dora_report_schema(legacy_payload) == []

    # 2) Exportação CLI com --include-presto-mapping
    proc_presto = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--fixture",
            str(fixture_file),
            "--as-of",
            "2026-12-21T02:00:00Z",
            "--windows",
            "7",
            "30",
            "--include-presto-mapping",
            "--output-json",
            str(output_with_presto),
            "--summary-out",
            str(summary_md),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_presto.returncode == 0, (
        f"CLI com --include-presto-mapping falhou: stdout={proc_presto.stdout}\n"
        f"stderr={proc_presto.stderr}"
    )

    payload = json.loads(output_with_presto.read_text(encoding="utf-8"))
    assert dora_metrics.validate_dora_report_schema(payload) == []
    mapping = payload["sdlc_presto_phase_mapping"]

    assert mapping["schema_version"] == presto_sdlc_schema.PRESTO_MAPPING_SCHEMA_VERSION
    assert mapping["taxonomy_total_metrics"] == 164
    assert mapping["taxonomy_phases_count"] == 8
    assert mapping["registered_proxy_adapters"] == [
        "GHALogs",
        "Perfherder",
        "SQuaD",
        "TravisTorrent",
    ]
    assert mapping["active_proxy_adapters"] == ["GHALogs"]
    assert mapping["evidence_origin"] == "fixture"

    # Valida exatamente 8 fases SDLC e soma de 164 métricas no catálogo PRESTO
    phases = mapping["phases"]
    assert len(phases) == 8
    assert sum(entry["catalog_metric_count"] for entry in phases) == 164
    assert [entry["phase"] for entry in phases] == [
        "planning",
        "design",
        "implementation",
        "code_review",
        "build_ci",
        "testing_qa",
        "release_deployment",
        "operations_maintenance",
    ]
    assert [entry["catalog_metric_count"] for entry in phases] == [
        18,
        18,
        24,
        20,
        22,
        22,
        20,
        20,
    ]
    assert all(entry["production_uptime_claim_allowed"] is False for entry in phases)

    # Valida vínculos das 4 métricas DORA com fases PRESTO e trava anti-overclaim
    bindings_by_metric = {b["dora_metric"]: b for b in mapping["dora_metric_bindings"]}
    assert set(bindings_by_metric.keys()) == {
        "lead_time",
        "change_failure_rate",
        "deployment_frequency",
        "mttr",
    }
    assert bindings_by_metric["lead_time"]["presto_phase"] == "code_review"
    assert bindings_by_metric["change_failure_rate"]["presto_phase"] == "build_ci"
    assert bindings_by_metric["deployment_frequency"]["presto_phase"] == "release_deployment"
    assert bindings_by_metric["mttr"]["presto_phase"] == "operations_maintenance"
    for binding in bindings_by_metric.values():
        assert binding["proxy_adapter"] == "GHALogs"
        assert binding["is_proxy"] is True
        assert binding["allows_production_uptime_claim"] is False
        assert binding["repositories_observed"] == 2
        assert binding["windows_observed"] == ["7d", "30d"]

    guard = mapping["epistemic_guard"]
    assert guard["anti_overclaim_enforced"] is True
    assert guard["production_uptime_supported"] is False
    assert guard["production_uptime_claim_status"] == "forbidden_proxy_only"
    assert guard["scope_boundary"] == "ci_delivery_proxy_only"
    assert guard["reality_compiler_invariants"] == ["RC-I01", "RC-I15"]

    # Valida --validate-report aceitando relatório com mapeamento PRESTO válido
    val_ok = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--validate-report", str(output_with_presto)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert val_ok.returncode == 0, f"--validate-report rejeitou payload válido: {val_ok.stderr}"

    # 3) Testes negativos fail-closed anti-overclaim (API)
    for forbidden_origin in ("github_proxy", "external_proxy", "fixture", "synthetic"):
        with pytest.raises(presto_sdlc_schema.PrestoEpistemicOverclaimError):
            presto_sdlc_schema.build_presto_sdlc_phase_mapping(
                repositories_count=2,
                windows_days=(7, 30),
                evidence_origin=forbidden_origin,
                production_uptime_supported=True,
            )
        with pytest.raises(presto_sdlc_schema.PrestoEpistemicOverclaimError):
            presto_sdlc_schema.build_presto_sdlc_phase_mapping(
                repositories_count=2,
                windows_days=(7, 30),
                evidence_origin=forbidden_origin,
                production_uptime_claim_status="production_uptime_claimed",
            )

    # Tentativa de lavagem epistêmica: declarar production_telemetry sobre adaptador proxy GHALogs
    with pytest.raises(presto_sdlc_schema.PrestoEpistemicOverclaimError):
        presto_sdlc_schema.build_presto_sdlc_phase_mapping(
            repositories_count=2,
            windows_days=(7, 30),
            evidence_origin="production_telemetry",
            active_proxy_adapters=("GHALogs",),
            production_uptime_supported=True,
        )

    # 4) Testes negativos fail-closed em --validate-report (mutações de overclaim e taxonomia)
    mutations: list[tuple[str, dict[str, Any]]] = []

    m_uptime_true = copy.deepcopy(payload)
    m_uptime_true["sdlc_presto_phase_mapping"]["epistemic_guard"]["production_uptime_supported"] = (
        True
    )
    mutations.append(("uptime_supported_true", m_uptime_true))

    m_claimed = copy.deepcopy(payload)
    m_claimed["sdlc_presto_phase_mapping"]["epistemic_guard"]["production_uptime_claim_status"] = (
        "production_uptime_claimed"
    )
    mutations.append(("uptime_claimed_status", m_claimed))

    m_phase_allow = copy.deepcopy(payload)
    m_phase_allow["sdlc_presto_phase_mapping"]["phases"][-1]["production_uptime_claim_allowed"] = (
        True
    )
    mutations.append(("phase_uptime_allowed", m_phase_allow))

    m_binding_allow = copy.deepcopy(payload)
    m_binding_allow["sdlc_presto_phase_mapping"]["dora_metric_bindings"][0][
        "allows_production_uptime_claim"
    ] = True
    mutations.append(("binding_uptime_allowed", m_binding_allow))

    m_launder_origin = copy.deepcopy(payload)
    m_launder_origin["sdlc_presto_phase_mapping"]["evidence_origin"] = "production_telemetry"
    m_launder_origin["sdlc_presto_phase_mapping"]["epistemic_guard"][
        "production_uptime_supported"
    ] = True
    mutations.append(("launder_origin_with_proxy_adapter", m_launder_origin))

    m_bad_total = copy.deepcopy(payload)
    m_bad_total["sdlc_presto_phase_mapping"]["taxonomy_total_metrics"] = 160
    mutations.append(("bad_total_metrics", m_bad_total))

    m_missing_phase = copy.deepcopy(payload)
    m_missing_phase["sdlc_presto_phase_mapping"]["phases"].pop()
    mutations.append(("missing_phase", m_missing_phase))

    m_unknown_adapter = copy.deepcopy(payload)
    m_unknown_adapter["sdlc_presto_phase_mapping"]["registered_proxy_adapters"].append("FakeProxy")
    mutations.append(("unknown_adapter", m_unknown_adapter))

    m_extra_key = copy.deepcopy(payload)
    m_extra_key["sdlc_presto_phase_mapping"]["unexpected_presto_key"] = "forbidden"
    mutations.append(("extra_presto_key", m_extra_key))

    for case_name, mutated in mutations:
        mutated_path = tmp_path / f"presto_mutated_{case_name}.json"
        mutated_path.write_text(json.dumps(mutated), encoding="utf-8")
        proc_mut = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--validate-report", str(mutated_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_mut.returncode != 0, (
            f"--validate-report deveria rejeitar '{case_name}' (rc=0, stdout={proc_mut.stdout!r})"
        )

    # 5) Resumo Markdown inclui seção PRESTO com aviso anti-overclaim
    md_text = summary_md.read_text(encoding="utf-8")
    assert "PRESTO" in md_text
    assert "164" in md_text
    assert "forbidden_proxy_only" in md_text


def test_presto_mapping_rejects_trailing_newline_in_window_key() -> None:
    """Rejeita bypass de trailing newline (`"7d\\n"`) em `windows_observed` no validador PRESTO."""
    import presto_sdlc_schema

    mapping = presto_sdlc_schema.build_presto_sdlc_phase_mapping(
        repositories_count=2,
        windows_days=(7, 30),
        evidence_origin="fixture",
    )
    assert presto_sdlc_schema.validate_presto_sdlc_phase_mapping(mapping) == []

    mutated = copy.deepcopy(mapping)
    mutated["dora_metric_bindings"][0]["windows_observed"] = ["7d\n", "30d"]
    errors = presto_sdlc_schema.validate_presto_sdlc_phase_mapping(mutated)
    assert errors, (
        "validate_presto_sdlc_phase_mapping() deveria rejeitar '7d\\n' em windows_observed"
    )
    assert any("windows_observed" in err for err in errors), (
        f"Erro de validação esperado para windows_observed, obtido: {errors}"
    )


def _has_unescaped_dollar_anchor(pattern: str) -> bool:
    """Retorna True se o padrão regex contém âncora `$` não escapada fora de classe `[...]`."""
    escaped = False
    in_char_class = False
    for ch in pattern:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == "[" and not in_char_class:
            in_char_class = True
            continue
        if ch == "]" and in_char_class:
            in_char_class = False
            continue
        if ch == "$" and not in_char_class:
            return True
    return False


def _flags_include_multiline(flags_node: ast.AST | None) -> bool:
    """Retorna True se a expressão de flags da chamada `re.compile` inclui `re.MULTILINE`/`re.M`."""
    if flags_node is None:
        return False
    for subnode in ast.walk(flags_node):
        if (
            isinstance(subnode, ast.Attribute)
            and isinstance(subnode.value, ast.Name)
            and subnode.value.id == "re"
            and subnode.attr in {"MULTILINE", "M"}
        ):
            return True
        if isinstance(subnode, ast.Name) and subnode.id in {"MULTILINE", "M"}:
            return True
    return False


def test_dora_bridge_rejects_trailing_newline_in_window_key() -> None:
    """Bloqueia bypass de trailing newline (`'7d\\n'`) em `windows_observed` no validador PRESTO."""
    import presto_sdlc_schema

    base_mapping = presto_sdlc_schema.build_presto_sdlc_phase_mapping(
        repositories_count=2,
        windows_days=(7, 30),
        evidence_origin="fixture",
    )
    assert presto_sdlc_schema.validate_presto_sdlc_phase_mapping(base_mapping) == []

    for bad_window in ("7d\n", "30d\n", "7d\r\n", "\n7d"):
        mutated = copy.deepcopy(base_mapping)
        mutated["dora_metric_bindings"][0]["windows_observed"] = [bad_window, "30d"]
        errors = presto_sdlc_schema.validate_presto_sdlc_phase_mapping(mutated)
        assert any("windows_observed" in err for err in errors), (
            f"validate_presto_sdlc_phase_mapping deveria rejeitar janela {bad_window!r}, "
            f"mas retornou errors={errors!r}."
        )


def test_presto_modules_forbid_dollar_anchor_regex_bypass() -> None:
    """Invariante AST: módulos PRESTO não podem usar `re.compile(...$)` sem `re.MULTILINE`."""
    scripts_dir = REPO_ROOT / "scripts"
    presto_modules = sorted(scripts_dir.glob("presto*.py"))
    assert any(path.name == "presto_sdlc_schema.py" for path in presto_modules), (
        "Módulo canônico presto_sdlc_schema.py não encontrado para auditoria AST."
    )

    violations: list[str] = []
    for module_path in presto_modules:
        tree = ast.parse(module_path.read_text(encoding="utf-8"), filename=str(module_path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if not (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "re"
                and node.func.attr == "compile"
            ):
                continue

            pattern_node: ast.AST | None = node.args[0] if node.args else None
            flags_node: ast.AST | None = node.args[1] if len(node.args) >= 2 else None
            for kw in node.keywords:
                if kw.arg == "pattern":
                    pattern_node = kw.value
                elif kw.arg == "flags":
                    flags_node = kw.value

            if not isinstance(pattern_node, ast.Constant):
                continue
            if isinstance(pattern_node.value, str):
                pattern_str = pattern_node.value
            elif isinstance(pattern_node.value, bytes):
                pattern_str = pattern_node.value.decode("latin-1")
            else:
                continue

            if _has_unescaped_dollar_anchor(pattern_str) and not _flags_include_multiline(
                flags_node
            ):
                violations.append(
                    f"{module_path.name}:{node.lineno}: re.compile({pattern_str!r}) usa '$' sem "
                    "re.MULTILINE (use '\\A...\\Z' com fullmatch para evitar bypass de '\\n')."
                )

    assert violations == [], "Violações de âncora '$' detectadas em módulos PRESTO:\n" + "\n".join(
        violations
    )
