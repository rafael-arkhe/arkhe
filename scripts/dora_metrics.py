#!/usr/bin/env python3
"""Coletor determinístico de métricas DORA para o ecossistema Arkhe.

Centraliza no hub `rafael-arkhe/arkhe` o cálculo das 4 métricas DORA
(Deployment Frequency, Lead Time for Changes, Change Failure Rate e MTTR)
em janelas móveis de 7 e 30 dias para os 5 repositórios canônicos, via API
somente leitura do GitHub ou fixtures JSON offline.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "dora-report.v1"

DEFAULT_REPOSITORIES: tuple[str, ...] = (
    "rafael-arkhe/arkhe",
    "rafael-arkhe/arkhe-chain",
    "rafael-arkhe/arkhe-os",
    "rafael-arkhe/quadratic-agi",
    "rafael-arkhe/rbb-arkhe",
)

DEFAULT_WINDOWS_DAYS: tuple[int, ...] = (7, 30)
INFRA_FAILURE_MAX_DURATION_SECONDS = 45.0


class RunFailureClass(str, Enum):
    """Classificação determinística de um workflow run do GitHub Actions."""

    SUCCESS = "success"
    INFRA_FAILURE = "infra_failure"
    CODE_REGRESSION = "code_regression"
    CANCELLED = "cancelled"
    OTHER = "other"


@dataclass(frozen=True)
class PullRequestRecord:
    """Registro normalizado de PR mesclado na branch principal."""

    number: int
    created_at: str
    merged_at: str
    first_commit_at: str | None = None
    merge_commit_sha: str | None = None
    base_ref: str = "main"


@dataclass(frozen=True)
class ReleaseRecord:
    """Registro normalizado de release/tag publicada."""

    tag_name: str
    published_at: str
    is_prerelease: bool = False
    is_draft: bool = False


@dataclass(frozen=True)
class WorkflowJobRecord:
    """Registro normalizado de job dentro de um workflow run."""

    id: int
    name: str
    conclusion: str | None
    started_at: str | None = None
    completed_at: str | None = None
    steps: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True)
class WorkflowRunRecord:
    """Registro normalizado de execução do GitHub Actions."""

    id: int
    name: str
    head_branch: str
    head_sha: str
    conclusion: str | None
    created_at: str
    updated_at: str
    run_started_at: str | None = None
    jobs: tuple[WorkflowJobRecord, ...] = ()
    steps: tuple[dict[str, Any], ...] | None = None


@dataclass(frozen=True)
class RepositorySnapshot:
    """Snapshot somente leitura de eventos de um repositório."""

    repository: str
    default_branch: str = "main"
    pull_requests: tuple[PullRequestRecord, ...] = ()
    releases: tuple[ReleaseRecord, ...] = ()
    workflow_runs: tuple[WorkflowRunRecord, ...] = ()


@dataclass(frozen=True)
class DeploymentFrequencyMetric:
    """Métrica DORA 1: frequência de entregas (releases e merges verdes)."""

    releases_count: int
    green_main_merges_count: int
    deployments_count: int
    deployments_per_day: float


@dataclass(frozen=True)
class LeadTimeMetric:
    """Métrica DORA 2: lead time entre primeiro commit/abertura do PR e merge."""

    sample_size: int
    median_minutes: float | None
    p95_minutes: float | None
    max_minutes: float | None


@dataclass(frozen=True)
class ChangeFailureRateMetric:
    """Métrica DORA 3: taxa de falhas de mudança sem distorção por infra."""

    total_runs: int
    success_runs: int
    code_regression_runs: int
    infra_failure_runs: int
    cancelled_runs: int
    other_runs: int
    effective_runs: int
    rate: float | None
    raw_failure_rate: float | None


@dataclass(frozen=True)
class MttrMetric:
    """Métrica DORA 4: tempo médio/percentil de recuperação após code_regression."""

    incidents_count: int
    recovered_incidents_count: int
    unrecovered_incidents_count: int
    median_minutes: float | None
    p95_minutes: float | None
    mean_minutes: float | None


@dataclass(frozen=True)
class WindowMetrics:
    """Métricas DORA consolidadas para uma janela móvel específica."""

    window_days: int
    window_start: str
    window_end: str
    deployment_frequency: DeploymentFrequencyMetric
    lead_time: LeadTimeMetric
    change_failure_rate: ChangeFailureRateMetric
    mttr: MttrMetric


@dataclass(frozen=True)
class ClassifiedRunRecord:
    """Resumo auditável da classificação de cada workflow run analisado."""

    run_id: int
    name: str
    head_branch: str
    head_sha: str
    conclusion: str | None
    classification: str
    duration_seconds: float
    executed_steps_count: int
    total_steps_count: int


@dataclass(frozen=True)
class RepositoryDoraMetrics:
    """Resultado DORA por repositório em todas as janelas configuradas."""

    repository: str
    default_branch: str
    windows: dict[str, WindowMetrics]
    classified_runs: tuple[ClassifiedRunRecord, ...] = ()


@dataclass(frozen=True)
class DoraReport:
    """Contrato raiz do artefato `dora-report.v1.json`."""

    generated_at: str
    windows_days: tuple[int, ...] = DEFAULT_WINDOWS_DAYS
    repositories: tuple[RepositoryDoraMetrics, ...] = ()
    summary: dict[str, Any] = field(default_factory=dict)
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório para dicionário compatível com JSON."""
        return asdict(self)

    def to_json(self) -> str:
        """Serializa o relatório em JSON determinístico."""
        return json.dumps(self.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def validate_dora_report_schema(payload: dict[str, Any]) -> list[str]:
    """Valida se um dicionário cumpre o contrato estrutural `dora-report.v1`."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["Relatório raiz deve ser um objeto JSON."]

    if payload.get("schema_version") != SCHEMA_VERSION:
        errors.append(
            f"schema_version inválido: esperado '{SCHEMA_VERSION}', obtido {payload.get('schema_version')!r}."
        )
    if not isinstance(payload.get("generated_at"), str) or not payload["generated_at"]:
        errors.append("Campo 'generated_at' deve ser string ISO-8601 não vazia.")

    windows_days = payload.get("windows_days")
    if (
        not isinstance(windows_days, list)
        or not windows_days
        or not all(isinstance(w, int) and w > 0 for w in windows_days)
    ):
        errors.append("Campo 'windows_days' deve ser lista não vazia de inteiros positivos.")

    repositories = payload.get("repositories")
    if not isinstance(repositories, list):
        errors.append("Campo 'repositories' deve ser uma lista.")
        return errors

    valid_classes = {item.value for item in RunFailureClass}
    expected_window_keys = (
        {f"{w}d" for w in windows_days} if isinstance(windows_days, list) else set()
    )

    for idx, repo_entry in enumerate(repositories):
        prefix = f"repositories[{idx}]"
        if not isinstance(repo_entry, dict):
            errors.append(f"{prefix} deve ser um objeto.")
            continue
        if not isinstance(repo_entry.get("repository"), str) or not repo_entry["repository"]:
            errors.append(f"{prefix}.repository deve ser string não vazia.")
        if (
            not isinstance(repo_entry.get("default_branch"), str)
            or not repo_entry["default_branch"]
        ):
            errors.append(f"{prefix}.default_branch deve ser string não vazia.")

        windows = repo_entry.get("windows")
        if not isinstance(windows, dict):
            errors.append(f"{prefix}.windows deve ser um objeto.")
        else:
            missing_windows = sorted(expected_window_keys - set(windows.keys()))
            if missing_windows:
                errors.append(f"{prefix}.windows ausente(s): {missing_windows}.")
            for win_key, win_data in windows.items():
                w_prefix = f"{prefix}.windows['{win_key}']"
                if not isinstance(win_data, dict):
                    errors.append(f"{w_prefix} deve ser um objeto.")
                    continue
                for required_section in (
                    "deployment_frequency",
                    "lead_time",
                    "change_failure_rate",
                    "mttr",
                ):
                    if not isinstance(win_data.get(required_section), dict):
                        errors.append(f"{w_prefix}.{required_section} deve ser um objeto.")
                cfr = win_data.get("change_failure_rate")
                if isinstance(cfr, dict):
                    for key in (
                        "total_runs",
                        "success_runs",
                        "code_regression_runs",
                        "infra_failure_runs",
                        "cancelled_runs",
                        "other_runs",
                        "effective_runs",
                    ):
                        if not isinstance(cfr.get(key), int):
                            errors.append(f"{w_prefix}.change_failure_rate.{key} deve ser inteiro.")

        classified_runs = repo_entry.get("classified_runs")
        if not isinstance(classified_runs, list):
            errors.append(f"{prefix}.classified_runs deve ser uma lista.")
        else:
            for r_idx, run_entry in enumerate(classified_runs):
                if not isinstance(run_entry, dict):
                    errors.append(f"{prefix}.classified_runs[{r_idx}] deve ser um objeto.")
                    continue
                cls_val = run_entry.get("classification")
                if cls_val not in valid_classes:
                    errors.append(
                        f"{prefix}.classified_runs[{r_idx}].classification inválido: {cls_val!r}."
                    )

    if not isinstance(payload.get("summary"), dict):
        errors.append("Campo 'summary' deve ser um objeto.")

    return errors


def classify_workflow_run(run: WorkflowRunRecord) -> RunFailureClass:
    """Classifica um workflow run separando `infra_failure` de `code_regression`."""
    raise NotImplementedError("Implementação será adicionada no commit 2.")


def compute_repository_metrics(
    snapshot: RepositorySnapshot,
    *,
    as_of: datetime,
    windows_days: Sequence[int] = DEFAULT_WINDOWS_DAYS,
) -> RepositoryDoraMetrics:
    """Calcula as 4 métricas DORA de um repositório para as janelas configuradas."""
    raise NotImplementedError("Implementação será adicionada no commit 2.")


def build_dora_report(
    snapshots: Sequence[RepositorySnapshot],
    *,
    as_of: datetime,
    windows_days: Sequence[int] = DEFAULT_WINDOWS_DAYS,
) -> DoraReport:
    """Constrói o relatório `DoraReport` consolidado a partir dos snapshots."""
    raise NotImplementedError("Implementação será adicionada no commit 2.")


def render_markdown_summary(report: DoraReport) -> str:
    """Renderiza o resumo Markdown em pt-BR para `$GITHUB_STEP_SUMMARY`."""
    raise NotImplementedError("Implementação será adicionada no commit 2.")


def load_snapshots_from_fixture(fixture_path: Path) -> list[RepositorySnapshot]:
    """Carrega snapshots de repositórios a partir de um arquivo JSON de fixture."""
    raise NotImplementedError("Implementação será adicionada no commit 2.")


def collect_snapshots_from_github(
    repositories: Sequence[str],
    *,
    as_of: datetime,
    max_window_days: int,
    token: str | None = None,
    api_url: str = "https://api.github.com",
    max_pages: int = 5,
    max_job_fetches: int = 100,
) -> list[RepositorySnapshot]:
    """Coleta snapshots via API REST somente leitura do GitHub."""
    raise NotImplementedError("Implementação será adicionada no commit 2.")


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI do coletor DORA."""
    raise NotImplementedError("Implementação será adicionada no commit 2.")


if __name__ == "__main__":
    raise SystemExit(main())
