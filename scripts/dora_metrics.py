#!/usr/bin/env python3
"""Coletor determinístico de métricas DORA para o ecossistema Arkhe.

Centraliza no hub `rafael-arkhe/arkhe` o cálculo das 4 métricas DORA
(Deployment Frequency, Lead Time for Changes, Change Failure Rate e MTTR)
em janelas móveis de 7 e 30 dias para os 7 repositórios canônicos, via API
somente leitura do GitHub ou fixtures JSON offline.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field, fields
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

_TOOLS_SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "tools" / "scripts")
if _TOOLS_SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_SCRIPTS_DIR)

from presto_sdlc_schema import (  # noqa: E402
    TelemetryEvidenceOrigin,
    build_presto_sdlc_phase_mapping,
    validate_presto_sdlc_phase_mapping,
)
from strict_json_f01 import parse_strict_json  # noqa: E402

SCHEMA_VERSION = "dora-report.v1"

DEFAULT_REPOSITORIES: tuple[str, ...] = (
    "rafael-arkhe/arkhe",
    "rafael-arkhe/arkhe-chain",
    "rafael-arkhe/arkhe-os",
    "rafael-arkhe/arkhe-solana",
    "rafael-arkhe/quadratic-agi",
    "rafael-arkhe/qvac",
    "rafael-arkhe/rbb-arkhe",
)

DEFAULT_WINDOWS_DAYS: tuple[int, ...] = (7, 30)
INFRA_FAILURE_MAX_DURATION_SECONDS = 45.0

# Contratos de chaves fechadas para parsing estrito F0.1 de fixtures e relatório
ALLOWED_FIXTURE_ROOT_KEYS: frozenset[str] = frozenset({"repositories"})
FIXTURE_ROOT_ALLOWED_KEYS: frozenset[str] = ALLOWED_FIXTURE_ROOT_KEYS
FIXTURE_STEP_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"name", "status", "conclusion", "started_at", "completed_at", "number"}
)


def _dataclass_field_names(cls: type[Any]) -> frozenset[str]:
    """Deriva o conjunto imutável de nomes de campos de um dataclass (zero drift)."""
    return frozenset(f.name for f in fields(cls))


def _is_strict_int(value: Any) -> bool:
    """Retorna True somente para `int` estrito (rejeitando `bool`)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    """Retorna True somente para `int`/`float` finito (rejeitando `bool`, `NaN` e `±Inf`)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(value)


def _is_optional_finite_number(value: Any) -> bool:
    """Retorna True para `None` ou número finito (`int`/`float` não booleano)."""
    return value is None or _is_finite_number(value)


def _validate_closed_keys(
    mapping: dict[str, Any],
    allowed: frozenset[str],
    *,
    context: str,
) -> None:
    """Rejeita chaves fora do contrato fechado para um objeto de fixture."""
    unknown = sorted(set(mapping.keys()) - allowed)
    if unknown:
        raise ValueError(f"Chave(s) desconhecida(s) proibida(s) em {context}: {unknown}.")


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


# Chaves permitidas de fixture derivadas em tempo de import via dataclasses.fields(...)
ALLOWED_SNAPSHOT_KEYS: frozenset[str] = _dataclass_field_names(RepositorySnapshot)
FIXTURE_SNAPSHOT_ALLOWED_KEYS: frozenset[str] = ALLOWED_SNAPSHOT_KEYS
FIXTURE_PR_ALLOWED_KEYS: frozenset[str] = _dataclass_field_names(PullRequestRecord)
FIXTURE_RELEASE_ALLOWED_KEYS: frozenset[str] = _dataclass_field_names(ReleaseRecord) | frozenset(
    {"created_at", "prerelease", "draft"}
)
FIXTURE_RUN_ALLOWED_KEYS: frozenset[str] = _dataclass_field_names(WorkflowRunRecord)
FIXTURE_JOB_ALLOWED_KEYS: frozenset[str] = _dataclass_field_names(WorkflowJobRecord)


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
    unrecovered_workflows: tuple[str, ...] = ()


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
    sdlc_presto_phase_mapping: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório para dicionário JSON-normalizado (listas em vez de tuplas)."""
        raw = asdict(self)
        if raw.get("sdlc_presto_phase_mapping") is None:
            raw.pop("sdlc_presto_phase_mapping", None)
        return parse_strict_json(
            json.dumps(raw, sort_keys=True, ensure_ascii=False, allow_nan=False)
        )

    def to_json(self) -> str:
        """Serializa o relatório em JSON determinístico."""
        return (
            json.dumps(
                self.to_dict(), indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False
            )
            + "\n"
        )


# Conjuntos de chaves fechadas do relatório derivados uma única vez em tempo de import (zero drift)
DORA_REPORT_ROOT_ALLOWED_KEYS: frozenset[str] = _dataclass_field_names(DoraReport)
DORA_REPORT_ROOT_OPTIONAL_KEYS: frozenset[str] = frozenset({"sdlc_presto_phase_mapping"})
DORA_REPORT_ROOT_REQUIRED_KEYS: frozenset[str] = (
    DORA_REPORT_ROOT_ALLOWED_KEYS - DORA_REPORT_ROOT_OPTIONAL_KEYS
)
REPOSITORY_METRICS_ALLOWED_KEYS: frozenset[str] = _dataclass_field_names(RepositoryDoraMetrics)
WINDOW_METRICS_ALLOWED_KEYS: frozenset[str] = _dataclass_field_names(WindowMetrics)
DEPLOYMENT_FREQUENCY_ALLOWED_KEYS: frozenset[str] = _dataclass_field_names(
    DeploymentFrequencyMetric
)
LEAD_TIME_ALLOWED_KEYS: frozenset[str] = _dataclass_field_names(LeadTimeMetric)
CHANGE_FAILURE_RATE_ALLOWED_KEYS: frozenset[str] = _dataclass_field_names(ChangeFailureRateMetric)
MTTR_ALLOWED_KEYS: frozenset[str] = _dataclass_field_names(MttrMetric)
CLASSIFIED_RUN_ALLOWED_KEYS: frozenset[str] = _dataclass_field_names(ClassifiedRunRecord)
SUMMARY_ALLOWED_KEYS: frozenset[str] = frozenset({"repositories_count", "windows"})
SUMMARY_WINDOW_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "deployments_count",
        "releases_count",
        "green_main_merges_count",
        "code_regression_runs",
        "infra_failure_runs",
        "effective_runs",
        "aggregate_cfr_rate",
    }
)


def _check_dataclass_keys(
    mapping: dict[str, Any],
    allowed: frozenset[str],
    *,
    optional: frozenset[str] = frozenset(),
    context: str,
    errors: list[str],
) -> None:
    """Verifica chaves desconhecidas e ausentes contra o conjunto derivado de um dataclass."""
    keys = set(mapping.keys())
    unknown = sorted(keys - (allowed | optional))
    if unknown:
        errors.append(f"Chave(s) desconhecida(s) em {context}: {unknown}.")
    missing = sorted(allowed - keys)
    if missing:
        errors.append(f"Chave(s) obrigatória(s) ausente(s) em {context}: {missing}.")


def validate_dora_report_schema(payload: dict[str, Any]) -> list[str]:
    """Valida se um dicionário cumpre o contrato estrutural `dora-report.v1`."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["Relatório raiz deve ser um objeto JSON."]

    _check_dataclass_keys(
        payload,
        DORA_REPORT_ROOT_REQUIRED_KEYS,
        optional=DORA_REPORT_ROOT_OPTIONAL_KEYS,
        context="raiz do relatório",
        errors=errors,
    )

    if payload.get("schema_version") != SCHEMA_VERSION:
        errors.append(
            f"schema_version inválido: esperado '{SCHEMA_VERSION}', obtido {payload.get('schema_version')!r}."
        )
    generated_at = payload.get("generated_at")
    if not isinstance(generated_at, str) or not generated_at.strip():
        errors.append("Campo 'generated_at' deve ser string ISO-8601 não vazia.")
    else:
        try:
            _parse_iso_utc(generated_at)
        except ValueError:
            errors.append(
                f"Campo 'generated_at' não é timestamp ISO-8601 válido: {generated_at!r}."
            )

    windows_days = payload.get("windows_days")
    if (
        not isinstance(windows_days, list)
        or not windows_days
        or not all(_is_strict_int(w) and w > 0 for w in windows_days)
    ):
        errors.append(
            "Campo 'windows_days' deve ser lista não vazia de inteiros positivos (não booleanos)."
        )

    repositories = payload.get("repositories")
    if not isinstance(repositories, list):
        errors.append("Campo 'repositories' deve ser uma lista.")
        return errors

    valid_classes = {item.value for item in RunFailureClass}
    expected_window_keys = (
        {f"{w}d" for w in windows_days if _is_strict_int(w) and w > 0}
        if isinstance(windows_days, list)
        else set()
    )

    for idx, repo_entry in enumerate(repositories):
        prefix = f"repositories[{idx}]"
        if not isinstance(repo_entry, dict):
            errors.append(f"{prefix} deve ser um objeto.")
            continue
        _check_dataclass_keys(
            repo_entry,
            REPOSITORY_METRICS_ALLOWED_KEYS,
            context=prefix,
            errors=errors,
        )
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
            extra_windows = sorted(set(windows.keys()) - expected_window_keys)
            if extra_windows:
                errors.append(f"{prefix}.windows desconhecida(s): {extra_windows}.")
            for win_key, win_data in windows.items():
                w_prefix = f"{prefix}.windows['{win_key}']"
                if not isinstance(win_data, dict):
                    errors.append(f"{w_prefix} deve ser um objeto.")
                    continue
                _check_dataclass_keys(
                    win_data,
                    WINDOW_METRICS_ALLOWED_KEYS,
                    context=w_prefix,
                    errors=errors,
                )
                w_days = win_data.get("window_days")
                if not (_is_strict_int(w_days) and w_days > 0):
                    errors.append(f"{w_prefix}.window_days deve ser inteiro positivo não booleano.")
                for ts_key in ("window_start", "window_end"):
                    ts_val = win_data.get(ts_key)
                    if not isinstance(ts_val, str) or not ts_val.strip():
                        errors.append(f"{w_prefix}.{ts_key} deve ser string ISO-8601 não vazia.")

                # 1. deployment_frequency
                df = win_data.get("deployment_frequency")
                if not isinstance(df, dict):
                    errors.append(f"{w_prefix}.deployment_frequency deve ser um objeto.")
                else:
                    _check_dataclass_keys(
                        df,
                        DEPLOYMENT_FREQUENCY_ALLOWED_KEYS,
                        context=f"{w_prefix}.deployment_frequency",
                        errors=errors,
                    )
                    for key in (
                        "releases_count",
                        "green_main_merges_count",
                        "deployments_count",
                    ):
                        val = df.get(key)
                        if not (_is_strict_int(val) and val >= 0):
                            errors.append(
                                f"{w_prefix}.deployment_frequency.{key} deve ser inteiro >= 0 não booleano."
                            )
                    dpd = df.get("deployments_per_day")
                    if not (_is_finite_number(dpd) and dpd >= 0.0):
                        errors.append(
                            f"{w_prefix}.deployment_frequency.deployments_per_day deve ser número finito >= 0."
                        )

                # 2. lead_time
                lt = win_data.get("lead_time")
                if not isinstance(lt, dict):
                    errors.append(f"{w_prefix}.lead_time deve ser um objeto.")
                else:
                    _check_dataclass_keys(
                        lt,
                        LEAD_TIME_ALLOWED_KEYS,
                        context=f"{w_prefix}.lead_time",
                        errors=errors,
                    )
                    sample_size = lt.get("sample_size")
                    if not (_is_strict_int(sample_size) and sample_size >= 0):
                        errors.append(
                            f"{w_prefix}.lead_time.sample_size deve ser inteiro >= 0 não booleano."
                        )
                    for key in ("median_minutes", "p95_minutes", "max_minutes"):
                        val = lt.get(key)
                        if not _is_optional_finite_number(val) or (val is not None and val < 0.0):
                            errors.append(
                                f"{w_prefix}.lead_time.{key} deve ser None ou número finito >= 0."
                            )

                # 3. change_failure_rate
                cfr = win_data.get("change_failure_rate")
                if not isinstance(cfr, dict):
                    errors.append(f"{w_prefix}.change_failure_rate deve ser um objeto.")
                else:
                    _check_dataclass_keys(
                        cfr,
                        CHANGE_FAILURE_RATE_ALLOWED_KEYS,
                        context=f"{w_prefix}.change_failure_rate",
                        errors=errors,
                    )
                    for key in (
                        "total_runs",
                        "success_runs",
                        "code_regression_runs",
                        "infra_failure_runs",
                        "cancelled_runs",
                        "other_runs",
                        "effective_runs",
                    ):
                        val = cfr.get(key)
                        if not (_is_strict_int(val) and val >= 0):
                            errors.append(
                                f"{w_prefix}.change_failure_rate.{key} deve ser inteiro >= 0 não booleano."
                            )
                    for key in ("rate", "raw_failure_rate"):
                        val = cfr.get(key)
                        if not _is_optional_finite_number(val) or (
                            val is not None and not (0.0 <= val <= 1.0)
                        ):
                            errors.append(
                                f"{w_prefix}.change_failure_rate.{key} deve ser None ou número finito em [0, 1]."
                            )

                # 4. mttr
                mttr = win_data.get("mttr")
                if not isinstance(mttr, dict):
                    errors.append(f"{w_prefix}.mttr deve ser um objeto.")
                else:
                    _check_dataclass_keys(
                        mttr,
                        MTTR_ALLOWED_KEYS,
                        context=f"{w_prefix}.mttr",
                        errors=errors,
                    )
                    for key in (
                        "incidents_count",
                        "recovered_incidents_count",
                        "unrecovered_incidents_count",
                    ):
                        val = mttr.get(key)
                        if not (_is_strict_int(val) and val >= 0):
                            errors.append(
                                f"{w_prefix}.mttr.{key} deve ser inteiro >= 0 não booleano."
                            )
                    for key in ("median_minutes", "p95_minutes", "mean_minutes"):
                        val = mttr.get(key)
                        if not _is_optional_finite_number(val) or (val is not None and val < 0.0):
                            errors.append(
                                f"{w_prefix}.mttr.{key} deve ser None ou número finito >= 0."
                            )
                    unrecovered_wfs = mttr.get("unrecovered_workflows")
                    if not isinstance(unrecovered_wfs, list) or not all(
                        isinstance(wf, str) and bool(wf.strip()) for wf in unrecovered_wfs
                    ):
                        errors.append(
                            f"{w_prefix}.mttr.unrecovered_workflows deve ser lista de strings não vazias."
                        )
                    else:
                        if unrecovered_wfs != sorted(set(unrecovered_wfs)):
                            errors.append(
                                f"{w_prefix}.mttr.unrecovered_workflows deve estar ordenado sem duplicatas."
                            )
                        unrec_count = mttr.get("unrecovered_incidents_count")
                        if _is_strict_int(unrec_count) and len(unrecovered_wfs) != unrec_count:
                            errors.append(
                                f"{w_prefix}.mttr.unrecovered_workflows deve ter o mesmo tamanho "
                                "que unrecovered_incidents_count."
                            )

        classified_runs = repo_entry.get("classified_runs")
        if not isinstance(classified_runs, list):
            errors.append(f"{prefix}.classified_runs deve ser uma lista.")
        else:
            for r_idx, run_entry in enumerate(classified_runs):
                r_prefix = f"{prefix}.classified_runs[{r_idx}]"
                if not isinstance(run_entry, dict):
                    errors.append(f"{r_prefix} deve ser um objeto.")
                    continue
                _check_dataclass_keys(
                    run_entry,
                    CLASSIFIED_RUN_ALLOWED_KEYS,
                    context=r_prefix,
                    errors=errors,
                )
                run_id = run_entry.get("run_id")
                if not (_is_strict_int(run_id) and run_id >= 0):
                    errors.append(f"{r_prefix}.run_id deve ser inteiro >= 0 não booleano.")
                for str_key in ("name", "head_branch", "head_sha"):
                    if not isinstance(run_entry.get(str_key), str):
                        errors.append(f"{r_prefix}.{str_key} deve ser string.")
                conclusion = run_entry.get("conclusion")
                if conclusion is not None and not isinstance(conclusion, str):
                    errors.append(f"{r_prefix}.conclusion deve ser string ou None.")
                cls_val = run_entry.get("classification")
                if cls_val not in valid_classes:
                    errors.append(f"{r_prefix}.classification inválido: {cls_val!r}.")
                dur = run_entry.get("duration_seconds")
                if not (_is_finite_number(dur) and dur >= 0.0):
                    errors.append(f"{r_prefix}.duration_seconds deve ser número finito >= 0.")
                for step_key in ("executed_steps_count", "total_steps_count"):
                    s_val = run_entry.get(step_key)
                    if not (_is_strict_int(s_val) and s_val >= 0):
                        errors.append(f"{r_prefix}.{step_key} deve ser inteiro >= 0 não booleano.")

    summary = payload.get("summary")
    if not isinstance(summary, dict):
        errors.append("Campo 'summary' deve ser um objeto.")
    else:
        unknown_summary = sorted(set(summary.keys()) - SUMMARY_ALLOWED_KEYS)
        if unknown_summary:
            errors.append(f"Chave(s) desconhecida(s) em summary: {unknown_summary}.")
        if "repositories_count" in summary:
            rc = summary["repositories_count"]
            if not (_is_strict_int(rc) and rc >= 0):
                errors.append("summary.repositories_count deve ser inteiro >= 0 não booleano.")
        if "windows" in summary:
            sum_windows = summary["windows"]
            if not isinstance(sum_windows, dict):
                errors.append("summary.windows deve ser um objeto.")
            else:
                for win_key, sw in sum_windows.items():
                    sw_prefix = f"summary.windows['{win_key}']"
                    if not isinstance(sw, dict):
                        errors.append(f"{sw_prefix} deve ser um objeto.")
                        continue
                    _check_dataclass_keys(
                        sw,
                        SUMMARY_WINDOW_ALLOWED_KEYS,
                        context=sw_prefix,
                        errors=errors,
                    )
                    for key in (
                        "deployments_count",
                        "releases_count",
                        "green_main_merges_count",
                        "code_regression_runs",
                        "infra_failure_runs",
                        "effective_runs",
                    ):
                        val = sw.get(key)
                        if not (_is_strict_int(val) and val >= 0):
                            errors.append(f"{sw_prefix}.{key} deve ser inteiro >= 0 não booleano.")
                    agg_cfr = sw.get("aggregate_cfr_rate")
                    if not _is_optional_finite_number(agg_cfr) or (
                        agg_cfr is not None and not (0.0 <= agg_cfr <= 1.0)
                    ):
                        errors.append(
                            f"{sw_prefix}.aggregate_cfr_rate deve ser None ou número finito em [0, 1]."
                        )

    if "sdlc_presto_phase_mapping" in payload:
        presto_errors = validate_presto_sdlc_phase_mapping(payload["sdlc_presto_phase_mapping"])
        errors.extend(presto_errors)

    return errors


def validate_report_file(report_path: Path) -> list[str]:
    """Lê e valida um arquivo `dora-report.v1.json` em modo fail-closed (F0.1)."""
    payload = parse_strict_json(report_path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        return ["Relatório raiz deve ser um objeto JSON."]
    return validate_dora_report_schema(payload)


def _parse_iso_utc(raw: str) -> datetime:
    """Converte timestamp ISO-8601 (incluindo sufixo 'Z') para `datetime` UTC."""
    normalized = raw.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _format_iso_utc(dt: datetime) -> str:
    """Formata um `datetime` em ISO-8601 UTC determinístico com sufixo 'Z'."""
    utc_dt = dt.astimezone(timezone.utc).replace(microsecond=0)
    return utc_dt.isoformat().replace("+00:00", "Z")


def _percentile(values: Sequence[float], pct: float) -> float | None:
    """Calcula percentil com interpolação linear (método R-7 / NumPy padrão)."""
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 2)
    rank = (len(ordered) - 1) * (pct / 100.0)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return round(ordered[lo], 2)
    interpolated = ordered[lo] + (ordered[hi] - ordered[lo]) * (rank - lo)
    return round(interpolated, 2)


def _run_duration_seconds(run: WorkflowRunRecord) -> float:
    """Retorna a duração do workflow run em segundos (clamped >= 0.0)."""
    start_raw = run.run_started_at or run.created_at
    start_dt = _parse_iso_utc(start_raw)
    end_dt = _parse_iso_utc(run.updated_at)
    return round(max(0.0, (end_dt - start_dt).total_seconds()), 2)


def _is_step_executed(step: dict[str, Any]) -> bool:
    """Determina se um passo de job efetivamente iniciou/executou no runner."""
    if not isinstance(step, dict):
        return False
    status = str(step.get("status") or "").lower()
    conclusion = step.get("conclusion")
    started_at = step.get("started_at")
    if conclusion is not None and str(conclusion).lower() != "skipped":
        return True
    if started_at:
        return True
    return status in {"completed", "in_progress"} and str(conclusion or "").lower() != "skipped"


def _inspect_run_steps(run: WorkflowRunRecord) -> tuple[int, int, bool]:
    """Retorna `(total_steps, executed_steps, has_explicit_steps_metadata)`."""
    if run.jobs:
        all_steps = [step for job in run.jobs for step in job.steps]
        executed = sum(1 for step in all_steps if _is_step_executed(step))
        return len(all_steps), executed, True
    if run.steps is not None:
        all_steps = list(run.steps)
        executed = sum(1 for step in all_steps if _is_step_executed(step))
        return len(all_steps), executed, True
    return 0, 0, False


def classify_workflow_run(run: WorkflowRunRecord) -> RunFailureClass:
    """Classifica um workflow run separando `infra_failure` de `code_regression`.

    Regras determinísticas:
    - `success` -> `RunFailureClass.SUCCESS`
    - `cancelled` / `skipped` / `neutral` -> `RunFailureClass.CANCELLED`
    - `startup_failure` -> `RunFailureClass.INFRA_FAILURE`
    - `failure` / `timed_out` / `action_required`:
      - Se `steps == []` (metadados presentes sem nenhum passo), ou se nenhum passo
        foi executado com duração `< 45s`, classifica como `RunFailureClass.INFRA_FAILURE`.
      - Caso contrário (passo real executado ou falha de teste/job), classifica como
        `RunFailureClass.CODE_REGRESSION`.
    - Qualquer outro estado -> `RunFailureClass.OTHER`.
    """
    conclusion = (run.conclusion or "").strip().lower()
    if conclusion == "success":
        return RunFailureClass.SUCCESS
    if conclusion in {"cancelled", "skipped", "neutral"}:
        return RunFailureClass.CANCELLED
    if conclusion == "startup_failure":
        return RunFailureClass.INFRA_FAILURE
    if conclusion in {"failure", "timed_out", "action_required"}:
        total_steps, executed_steps, has_steps_meta = _inspect_run_steps(run)
        duration = _run_duration_seconds(run)
        if has_steps_meta and total_steps == 0:
            return RunFailureClass.INFRA_FAILURE
        if executed_steps == 0 and duration < INFRA_FAILURE_MAX_DURATION_SECONDS:
            return RunFailureClass.INFRA_FAILURE
        return RunFailureClass.CODE_REGRESSION
    return RunFailureClass.OTHER


def _compute_window_metrics(
    snapshot: RepositorySnapshot,
    *,
    classified_default_runs: Sequence[tuple[WorkflowRunRecord, RunFailureClass]],
    as_of: datetime,
    window_days: int,
) -> WindowMetrics:
    """Calcula as 4 métricas DORA de um repositório para uma janela móvel."""
    window_end = as_of.astimezone(timezone.utc)
    window_start = window_end - timedelta(days=window_days)

    # Corte temporal determinístico O(R): evita vazamento pós-window_end e re-parsing ISO-8601
    runs_up_to_end: list[tuple[WorkflowRunRecord, RunFailureClass, datetime, datetime]] = []
    for run, cls in classified_default_runs:
        created_dt = _parse_iso_utc(run.created_at)
        updated_dt = _parse_iso_utc(run.updated_at)
        if created_dt <= window_end and updated_dt <= window_end:
            runs_up_to_end.append((run, cls, created_dt, updated_dt))

    # 1. Deployment Frequency: releases publicadas + merges na branch principal com build verde
    releases_in_window = [
        rel
        for rel in snapshot.releases
        if not rel.is_draft and window_start <= _parse_iso_utc(rel.published_at) <= window_end
    ]
    success_shas: set[str] = {
        run.head_sha
        for run, cls, _, _ in runs_up_to_end
        if cls == RunFailureClass.SUCCESS and run.head_sha
    }
    failed_shas: set[str] = {
        run.head_sha
        for run, cls, _, _ in runs_up_to_end
        if cls == RunFailureClass.CODE_REGRESSION and run.head_sha
    }
    green_shas = success_shas - failed_shas
    prs_in_window = [
        pr
        for pr in snapshot.pull_requests
        if pr.base_ref == snapshot.default_branch
        and window_start <= _parse_iso_utc(pr.merged_at) <= window_end
    ]
    green_main_merges = [
        pr for pr in prs_in_window if pr.merge_commit_sha and pr.merge_commit_sha in green_shas
    ]
    deployments_count = len(releases_in_window) + len(green_main_merges)
    deployment_frequency = DeploymentFrequencyMetric(
        releases_count=len(releases_in_window),
        green_main_merges_count=len(green_main_merges),
        deployments_count=deployments_count,
        deployments_per_day=round(deployments_count / float(window_days), 4),
    )

    # 2. Lead Time for Changes: primeiro commit (ou abertura do PR) -> merge
    lead_times_minutes: list[float] = []
    for pr in prs_in_window:
        merged_dt = _parse_iso_utc(pr.merged_at)
        created_dt = _parse_iso_utc(pr.created_at)
        start_dt = (
            min(_parse_iso_utc(pr.first_commit_at), created_dt)
            if pr.first_commit_at
            else created_dt
        )
        lead_times_minutes.append(max(0.0, (merged_dt - start_dt).total_seconds() / 60.0))

    lead_time = LeadTimeMetric(
        sample_size=len(lead_times_minutes),
        median_minutes=_percentile(lead_times_minutes, 50.0),
        p95_minutes=_percentile(lead_times_minutes, 95.0),
        max_minutes=round(max(lead_times_minutes), 2) if lead_times_minutes else None,
    )

    # 3. Change Failure Rate (CFR): exclui `infra_failure` e `cancelled` do denominador efetivo
    runs_in_window = [
        (run, cls) for run, cls, created_dt, _ in runs_up_to_end if created_dt >= window_start
    ]
    success_runs = sum(1 for _, cls in runs_in_window if cls == RunFailureClass.SUCCESS)
    code_regression_runs = sum(
        1 for _, cls in runs_in_window if cls == RunFailureClass.CODE_REGRESSION
    )
    infra_failure_runs = sum(1 for _, cls in runs_in_window if cls == RunFailureClass.INFRA_FAILURE)
    cancelled_runs = sum(1 for _, cls in runs_in_window if cls == RunFailureClass.CANCELLED)
    other_runs = sum(1 for _, cls in runs_in_window if cls == RunFailureClass.OTHER)

    effective_runs = success_runs + code_regression_runs
    cfr_rate = (
        round(code_regression_runs / float(effective_runs), 4) if effective_runs > 0 else None
    )
    raw_denom = success_runs + code_regression_runs + infra_failure_runs
    raw_failure_rate = (
        round((code_regression_runs + infra_failure_runs) / float(raw_denom), 4)
        if raw_denom > 0
        else None
    )
    change_failure_rate = ChangeFailureRateMetric(
        total_runs=len(runs_in_window),
        success_runs=success_runs,
        code_regression_runs=code_regression_runs,
        infra_failure_runs=infra_failure_runs,
        cancelled_runs=cancelled_runs,
        other_runs=other_runs,
        effective_runs=effective_runs,
        rate=cfr_rate,
        raw_failure_rate=raw_failure_rate,
    )

    # 4. MTTR: particionado por workflow na branch principal; apenas `code_regression`
    # abre incidente e apenas `success` do mesmo workflow fecha o incidente.
    chronological_runs = sorted(
        runs_up_to_end,
        key=lambda item: (item[2], item[0].id),
    )
    recovery_minutes: list[float] = []
    open_incidents_by_workflow: dict[str, datetime] = {}

    for run, cls, created_dt, updated_dt in chronological_runs:
        workflow_key = run.name.strip() or "<unnamed>"
        if cls == RunFailureClass.CODE_REGRESSION:
            if window_start <= created_dt <= window_end:
                open_incidents_by_workflow.setdefault(workflow_key, updated_dt)
        elif cls == RunFailureClass.SUCCESS and updated_dt <= window_end:
            start_dt = open_incidents_by_workflow.pop(workflow_key, None)
            if start_dt is not None:
                recovery = max(0.0, (updated_dt - start_dt).total_seconds() / 60.0)
                recovery_minutes.append(recovery)
        # `infra_failure`, `cancelled` e `other` nunca abrem nem fecham incidentes de MTTR.

    unrecovered_workflows = tuple(sorted(open_incidents_by_workflow.keys()))
    unrecovered_incidents = len(unrecovered_workflows)

    incidents_count = len(recovery_minutes) + unrecovered_incidents
    mttr = MttrMetric(
        incidents_count=incidents_count,
        recovered_incidents_count=len(recovery_minutes),
        unrecovered_incidents_count=unrecovered_incidents,
        median_minutes=_percentile(recovery_minutes, 50.0),
        p95_minutes=_percentile(recovery_minutes, 95.0),
        mean_minutes=(
            round(sum(recovery_minutes) / float(len(recovery_minutes)), 2)
            if recovery_minutes
            else None
        ),
        unrecovered_workflows=unrecovered_workflows,
    )

    return WindowMetrics(
        window_days=window_days,
        window_start=_format_iso_utc(window_start),
        window_end=_format_iso_utc(window_end),
        deployment_frequency=deployment_frequency,
        lead_time=lead_time,
        change_failure_rate=change_failure_rate,
        mttr=mttr,
    )


def compute_repository_metrics(
    snapshot: RepositorySnapshot,
    *,
    as_of: datetime,
    windows_days: Sequence[int] = DEFAULT_WINDOWS_DAYS,
) -> RepositoryDoraMetrics:
    """Calcula as 4 métricas DORA de um repositório para as janelas configuradas."""
    default_runs = [
        run for run in snapshot.workflow_runs if run.head_branch == snapshot.default_branch
    ]
    classified_pairs: list[tuple[WorkflowRunRecord, RunFailureClass]] = [
        (run, classify_workflow_run(run)) for run in default_runs
    ]

    classified_records: list[ClassifiedRunRecord] = []
    for run, cls in sorted(
        classified_pairs, key=lambda item: (_parse_iso_utc(item[0].created_at), item[0].id)
    ):
        total_steps, executed_steps, _ = _inspect_run_steps(run)
        classified_records.append(
            ClassifiedRunRecord(
                run_id=run.id,
                name=run.name,
                head_branch=run.head_branch,
                head_sha=run.head_sha,
                conclusion=run.conclusion,
                classification=cls.value,
                duration_seconds=_run_duration_seconds(run),
                executed_steps_count=executed_steps,
                total_steps_count=total_steps,
            )
        )

    windows: dict[str, WindowMetrics] = {}
    for w_days in windows_days:
        windows[f"{w_days}d"] = _compute_window_metrics(
            snapshot,
            classified_default_runs=classified_pairs,
            as_of=as_of,
            window_days=w_days,
        )

    return RepositoryDoraMetrics(
        repository=snapshot.repository,
        default_branch=snapshot.default_branch,
        windows=windows,
        classified_runs=tuple(classified_records),
    )


def build_dora_report(
    snapshots: Sequence[RepositorySnapshot],
    *,
    as_of: datetime,
    windows_days: Sequence[int] = DEFAULT_WINDOWS_DAYS,
    include_presto_phase_mapping: bool = False,
    evidence_origin: str | TelemetryEvidenceOrigin = TelemetryEvidenceOrigin.GITHUB_PROXY,
) -> DoraReport:
    """Constrói o relatório `DoraReport` consolidado a partir dos snapshots."""
    normalized_windows = tuple(sorted({int(w) for w in windows_days if int(w) > 0}))
    if not normalized_windows:
        raise ValueError("Pelo menos uma janela positiva em dias deve ser informada.")

    repo_metrics = tuple(
        compute_repository_metrics(snap, as_of=as_of, windows_days=normalized_windows)
        for snap in sorted(snapshots, key=lambda s: s.repository)
    )

    summary_windows: dict[str, Any] = {}
    for w_days in normalized_windows:
        key = f"{w_days}d"
        total_deployments = sum(
            r.windows[key].deployment_frequency.deployments_count for r in repo_metrics
        )
        total_releases = sum(
            r.windows[key].deployment_frequency.releases_count for r in repo_metrics
        )
        total_green_merges = sum(
            r.windows[key].deployment_frequency.green_main_merges_count for r in repo_metrics
        )
        total_code_reg = sum(
            r.windows[key].change_failure_rate.code_regression_runs for r in repo_metrics
        )
        total_infra_fail = sum(
            r.windows[key].change_failure_rate.infra_failure_runs for r in repo_metrics
        )
        total_effective = sum(
            r.windows[key].change_failure_rate.effective_runs for r in repo_metrics
        )
        summary_windows[key] = {
            "deployments_count": total_deployments,
            "releases_count": total_releases,
            "green_main_merges_count": total_green_merges,
            "code_regression_runs": total_code_reg,
            "infra_failure_runs": total_infra_fail,
            "effective_runs": total_effective,
            "aggregate_cfr_rate": (
                round(total_code_reg / float(total_effective), 4) if total_effective > 0 else None
            ),
        }

    presto_mapping: dict[str, Any] | None = None
    if include_presto_phase_mapping:
        presto_mapping = build_presto_sdlc_phase_mapping(
            repositories_count=len(repo_metrics),
            windows_days=normalized_windows,
            evidence_origin=evidence_origin,
        )

    return DoraReport(
        generated_at=_format_iso_utc(as_of),
        windows_days=normalized_windows,
        repositories=repo_metrics,
        summary={
            "repositories_count": len(repo_metrics),
            "windows": summary_windows,
        },
        schema_version=SCHEMA_VERSION,
        sdlc_presto_phase_mapping=presto_mapping,
    )


def _fmt_opt_minutes(val: float | None) -> str:
    return "n/d" if val is None else f"{val:.1f} min"


def _fmt_opt_pct(val: float | None) -> str:
    return "n/d" if val is None else f"{val * 100.0:.1f}%"


def render_markdown_summary(report: DoraReport) -> str:
    """Renderiza o resumo Markdown em pt-BR para `$GITHUB_STEP_SUMMARY`."""
    lines: list[str] = [
        f"## Relatório de Métricas DORA (`{report.schema_version}`)",
        "",
        f"- **Gerado em (UTC):** `{report.generated_at}`",
        f"- **Repositórios analisados:** `{len(report.repositories)}`",
        f"- **Janelas móveis:** `{', '.join(f'{w}d' for w in report.windows_days)}`",
        "- **Regra de separação CFR/MTTR:** falhas de runner/infra (`steps == []` ou duração `< 45s` sem passo executado) são classificadas como `infra_failure` e excluídas do cálculo de CFR e MTTR.",
        "",
    ]

    for w_days in report.windows_days:
        key = f"{w_days}d"
        lines.extend(
            [
                f"### Janela de {w_days} dias (`{key}`)",
                "",
                "| Repositório | Releases | Merges verdes | Entregas/dia | Lead Time p50 | Lead Time p95 | CFR (real) | Regressões | Falhas Infra | MTTR p50 | Workflows degradados |",
                "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |",
            ]
        )
        degraded_entries: list[str] = []
        for repo in report.repositories:
            win = repo.windows[key]
            df = win.deployment_frequency
            lt = win.lead_time
            cfr = win.change_failure_rate
            mttr = win.mttr
            degraded_cell = (
                ", ".join(f"`{wf}`" for wf in mttr.unrecovered_workflows)
                if mttr.unrecovered_workflows
                else "nenhum"
            )
            if mttr.unrecovered_workflows:
                degraded_entries.append(
                    f"- `{repo.repository}` (`{repo.default_branch}`): {degraded_cell}"
                )
            lines.append(
                f"| `{repo.repository}` | {df.releases_count} | {df.green_main_merges_count} | "
                f"{df.deployments_per_day:.2f} | {_fmt_opt_minutes(lt.median_minutes)} | "
                f"{_fmt_opt_minutes(lt.p95_minutes)} | {_fmt_opt_pct(cfr.rate)} | "
                f"{cfr.code_regression_runs} | {cfr.infra_failure_runs} | "
                f"{_fmt_opt_minutes(mttr.median_minutes)} | {degraded_cell} |"
            )
        lines.append("")
        if degraded_entries:
            lines.append(f"**Workflows degradados na branch principal (`{key}`):**")
            lines.extend(degraded_entries)
            lines.append("")

    if report.sdlc_presto_phase_mapping is not None:
        presto = report.sdlc_presto_phase_mapping
        guard = presto.get("epistemic_guard", {})
        adapters = ", ".join(f"`{a}`" for a in presto.get("active_proxy_adapters", ()))
        lines.extend(
            [
                f"### Mapeamento SDLC PRESTO (`{presto.get('schema_version')}`)",
                "",
                f"- **Catálogo PRESTO:** `{presto.get('taxonomy_total_metrics')}` métricas em `{presto.get('taxonomy_phases_count')}` fases SDLC.",
                f"- **Origem epistêmica / Adaptador ativo:** `{presto.get('evidence_origin')}` ({adapters}).",
                f"- **Trava anti-overclaim (uptime em produção):** `{guard.get('production_uptime_claim_status')}` (`production_uptime_supported={guard.get('production_uptime_supported')}`).",
                "",
            ]
        )

    return "\n".join(lines).rstrip() + "\n"


def _snapshot_from_dict(raw: dict[str, Any]) -> RepositorySnapshot:
    """Converte um dicionário de fixture em `RepositorySnapshot`."""
    if not isinstance(raw, dict):
        raise ValueError("Snapshot de repositório inválido: esperado objeto JSON.")
    _validate_closed_keys(raw, FIXTURE_SNAPSHOT_ALLOWED_KEYS, context="snapshot de repositório")
    default_branch = str(raw.get("default_branch") or "main")
    raw_prs = raw.get("pull_requests", [])
    if not isinstance(raw_prs, list):
        raise ValueError("Campo 'pull_requests' na fixture deve ser uma lista.")
    for idx, pr in enumerate(raw_prs):
        if not isinstance(pr, dict):
            raise ValueError(f"pull_requests[{idx}] deve ser um objeto JSON.")
        _validate_closed_keys(pr, FIXTURE_PR_ALLOWED_KEYS, context=f"pull_requests[{idx}]")
    prs = tuple(
        PullRequestRecord(
            number=int(pr["number"]),
            created_at=str(pr["created_at"]),
            merged_at=str(pr["merged_at"]),
            first_commit_at=str(pr["first_commit_at"]) if pr.get("first_commit_at") else None,
            merge_commit_sha=str(pr["merge_commit_sha"]) if pr.get("merge_commit_sha") else None,
            base_ref=str(pr.get("base_ref") or default_branch),
        )
        for pr in raw_prs
        if pr.get("merged_at")
    )
    raw_releases = raw.get("releases", [])
    if not isinstance(raw_releases, list):
        raise ValueError("Campo 'releases' na fixture deve ser uma lista.")
    for idx, rel in enumerate(raw_releases):
        if not isinstance(rel, dict):
            raise ValueError(f"releases[{idx}] deve ser um objeto JSON.")
        _validate_closed_keys(rel, FIXTURE_RELEASE_ALLOWED_KEYS, context=f"releases[{idx}]")
    releases = tuple(
        ReleaseRecord(
            tag_name=str(rel["tag_name"]),
            published_at=str(rel.get("published_at") or rel.get("created_at")),
            is_prerelease=bool(rel.get("is_prerelease", rel.get("prerelease", False))),
            is_draft=bool(rel.get("is_draft", rel.get("draft", False))),
        )
        for rel in raw_releases
        if rel.get("published_at") or rel.get("created_at")
    )
    raw_runs = raw.get("workflow_runs", [])
    if not isinstance(raw_runs, list):
        raise ValueError("Campo 'workflow_runs' na fixture deve ser uma lista.")
    runs: list[WorkflowRunRecord] = []
    for r_idx, run in enumerate(raw_runs):
        if not isinstance(run, dict):
            raise ValueError(f"workflow_runs[{r_idx}] deve ser um objeto JSON.")
        _validate_closed_keys(run, FIXTURE_RUN_ALLOWED_KEYS, context=f"workflow_runs[{r_idx}]")
        raw_jobs = run.get("jobs", [])
        if not isinstance(raw_jobs, list):
            raise ValueError(f"workflow_runs[{r_idx}].jobs deve ser uma lista.")
        for j_idx, job in enumerate(raw_jobs):
            if not isinstance(job, dict):
                raise ValueError(f"workflow_runs[{r_idx}].jobs[{j_idx}] deve ser um objeto JSON.")
            _validate_closed_keys(
                job,
                FIXTURE_JOB_ALLOWED_KEYS,
                context=f"workflow_runs[{r_idx}].jobs[{j_idx}]",
            )
            for s_idx, step in enumerate(job.get("steps") or ()):
                if isinstance(step, dict):
                    _validate_closed_keys(
                        step,
                        FIXTURE_STEP_ALLOWED_KEYS,
                        context=f"workflow_runs[{r_idx}].jobs[{j_idx}].steps[{s_idx}]",
                    )
        jobs = tuple(
            WorkflowJobRecord(
                id=int(job["id"]),
                name=str(job.get("name") or ""),
                conclusion=str(job["conclusion"]) if job.get("conclusion") is not None else None,
                started_at=str(job["started_at"]) if job.get("started_at") else None,
                completed_at=str(job["completed_at"]) if job.get("completed_at") else None,
                steps=tuple(job.get("steps") or ()),
            )
            for job in raw_jobs
        )
        raw_steps = run.get("steps")
        if isinstance(raw_steps, list):
            for s_idx, step in enumerate(raw_steps):
                if isinstance(step, dict):
                    _validate_closed_keys(
                        step,
                        FIXTURE_STEP_ALLOWED_KEYS,
                        context=f"workflow_runs[{r_idx}].steps[{s_idx}]",
                    )
        steps_tuple = tuple(raw_steps) if isinstance(raw_steps, list) else None
        runs.append(
            WorkflowRunRecord(
                id=int(run["id"]),
                name=str(run.get("name") or ""),
                head_branch=str(run.get("head_branch") or default_branch),
                head_sha=str(run.get("head_sha") or ""),
                conclusion=str(run["conclusion"]) if run.get("conclusion") is not None else None,
                created_at=str(run["created_at"]),
                updated_at=str(run.get("updated_at") or run["created_at"]),
                run_started_at=str(run["run_started_at"]) if run.get("run_started_at") else None,
                jobs=jobs,
                steps=steps_tuple,
            )
        )
    return RepositorySnapshot(
        repository=str(raw["repository"]),
        default_branch=default_branch,
        pull_requests=prs,
        releases=releases,
        workflow_runs=tuple(runs),
    )


def load_snapshots_from_fixture(fixture_path: Path) -> list[RepositorySnapshot]:
    """Carrega snapshots de repositórios a partir de um arquivo JSON de fixture."""
    payload = parse_strict_json(fixture_path.read_text(encoding="utf-8"))
    if isinstance(payload, dict):
        _validate_closed_keys(payload, FIXTURE_ROOT_ALLOWED_KEYS, context="fixture raiz")
        if not isinstance(payload.get("repositories"), list):
            raise ValueError(
                "Fixture JSON inválida: esperado objeto com chave 'repositories' ou lista de snapshots."
            )
        items = payload["repositories"]
    elif isinstance(payload, list):
        items = payload
    else:
        raise ValueError(
            "Fixture JSON inválida: esperado objeto com chave 'repositories' ou lista de snapshots."
        )
    return [_snapshot_from_dict(item) for item in items]


def _github_get_json(
    url: str,
    *,
    token: str | None = None,
    timeout_seconds: float = 20.0,
    max_retries: int = 3,
) -> Any:
    """Executa requisição HTTP GET somente leitura na API REST do GitHub com retry."""
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "arkhe-dora-metrics-collector/1.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    last_error: Exception | None = None
    for attempt in range(1, max_retries + 1):
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
                return parse_strict_json(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            last_error = exc
            if exc.code in {429, 500, 502, 503, 504} and attempt < max_retries:
                time.sleep(min(2.0 * attempt, 5.0))
                continue
            raise RuntimeError(f"Erro HTTP {exc.code} ao consultar {url}: {exc.reason}") from exc
        except urllib.error.URLError as exc:
            last_error = exc
            if attempt < max_retries:
                time.sleep(min(2.0 * attempt, 5.0))
                continue
            raise RuntimeError(f"Erro de rede ao consultar {url}: {exc.reason}") from exc
    raise RuntimeError(f"Falha ao consultar {url}: {last_error}")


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
    base_api = api_url.rstrip("/")
    cutoff = as_of.astimezone(timezone.utc) - timedelta(days=max_window_days)
    snapshots: list[RepositorySnapshot] = []

    for repo in repositories:
        repo_meta = _github_get_json(f"{base_api}/repos/{repo}", token=token)
        default_branch = str(repo_meta.get("default_branch") or "main")

        # Releases
        releases: list[ReleaseRecord] = []
        for page in range(1, max_pages + 1):
            rel_items = _github_get_json(
                f"{base_api}/repos/{repo}/releases?per_page=100&page={page}",
                token=token,
            )
            if not rel_items:
                break
            stop_paging = False
            for rel in rel_items:
                pub = rel.get("published_at") or rel.get("created_at")
                if not pub:
                    continue
                if _parse_iso_utc(pub) < cutoff:
                    stop_paging = True
                    continue
                releases.append(
                    ReleaseRecord(
                        tag_name=str(rel["tag_name"]),
                        published_at=str(pub),
                        is_prerelease=bool(rel.get("prerelease", False)),
                        is_draft=bool(rel.get("draft", False)),
                    )
                )
            if stop_paging or len(rel_items) < 100:
                break

        # Pull requests mesclados na branch principal
        pulls: list[PullRequestRecord] = []
        branch_q = urllib.parse.quote(default_branch, safe="")
        for page in range(1, max_pages + 1):
            pr_items = _github_get_json(
                f"{base_api}/repos/{repo}/pulls?state=closed&base={branch_q}"
                f"&sort=updated&direction=desc&per_page=100&page={page}",
                token=token,
            )
            if not pr_items:
                break
            stop_paging = False
            for pr in pr_items:
                merged_at = pr.get("merged_at")
                updated_at = pr.get("updated_at")
                if updated_at and _parse_iso_utc(updated_at) < cutoff:
                    stop_paging = True
                    continue
                if not merged_at or _parse_iso_utc(merged_at) < cutoff:
                    continue
                pulls.append(
                    PullRequestRecord(
                        number=int(pr["number"]),
                        created_at=str(pr["created_at"]),
                        merged_at=str(merged_at),
                        first_commit_at=None,
                        merge_commit_sha=(
                            str(pr["merge_commit_sha"]) if pr.get("merge_commit_sha") else None
                        ),
                        base_ref=str((pr.get("base") or {}).get("ref") or default_branch),
                    )
                )
            if stop_paging or len(pr_items) < 100:
                break

        # Workflow runs na branch principal + inspeção de jobs para runs com falha
        runs: list[WorkflowRunRecord] = []
        job_fetches = 0
        for page in range(1, max_pages + 1):
            runs_payload = _github_get_json(
                f"{base_api}/repos/{repo}/actions/runs?branch={branch_q}&per_page=100&page={page}",
                token=token,
            )
            run_items = (
                runs_payload.get("workflow_runs", []) if isinstance(runs_payload, dict) else []
            )
            if not run_items:
                break
            stop_paging = False
            for run in run_items:
                created_at = str(run["created_at"])
                if _parse_iso_utc(created_at) < cutoff:
                    stop_paging = True
                    continue
                conclusion = str(run["conclusion"]) if run.get("conclusion") is not None else None
                jobs_list: list[WorkflowJobRecord] = []
                if (
                    conclusion in {"failure", "timed_out", "action_required"}
                    and job_fetches < max_job_fetches
                ):
                    job_fetches += 1
                    jobs_payload = _github_get_json(
                        f"{base_api}/repos/{repo}/actions/runs/{int(run['id'])}/jobs?per_page=100",
                        token=token,
                    )
                    for job in jobs_payload.get("jobs", []):
                        jobs_list.append(
                            WorkflowJobRecord(
                                id=int(job["id"]),
                                name=str(job.get("name") or ""),
                                conclusion=(
                                    str(job["conclusion"])
                                    if job.get("conclusion") is not None
                                    else None
                                ),
                                started_at=str(job["started_at"])
                                if job.get("started_at")
                                else None,
                                completed_at=(
                                    str(job["completed_at"]) if job.get("completed_at") else None
                                ),
                                steps=tuple(job.get("steps") or ()),
                            )
                        )
                runs.append(
                    WorkflowRunRecord(
                        id=int(run["id"]),
                        name=str(run.get("name") or ""),
                        head_branch=str(run.get("head_branch") or default_branch),
                        head_sha=str(run.get("head_sha") or ""),
                        conclusion=conclusion,
                        created_at=created_at,
                        updated_at=str(run.get("updated_at") or created_at),
                        run_started_at=(
                            str(run["run_started_at"]) if run.get("run_started_at") else None
                        ),
                        jobs=tuple(jobs_list),
                    )
                )
            if stop_paging or len(run_items) < 100:
                break

        snapshots.append(
            RepositorySnapshot(
                repository=repo,
                default_branch=default_branch,
                pull_requests=tuple(pulls),
                releases=tuple(releases),
                workflow_runs=tuple(runs),
            )
        )

    return snapshots


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Coleta e calcula as 4 métricas DORA em janelas móveis (7d e 30d) para "
            "os 7 repositórios Arkhe com separação obrigatória entre infra_failure e code_regression."
        ),
        epilog="Autenticação GitHub API: utiliza GITHUB_TOKEN com fallback automático para GH_TOKEN.",
    )
    parser.add_argument(
        "--repos",
        nargs="+",
        default=list(DEFAULT_REPOSITORIES),
        help="Lista de repositórios owner/repo a medir (padrão: os 7 repositórios Arkhe).",
    )
    parser.add_argument(
        "--windows",
        nargs="+",
        type=int,
        default=list(DEFAULT_WINDOWS_DAYS),
        help="Janelas móveis em dias (padrão: 7 30).",
    )
    parser.add_argument(
        "--as-of",
        default=None,
        help="Timestamp ISO-8601 UTC de referência para execução determinística (padrão: agora UTC).",
    )
    parser.add_argument(
        "--fixture",
        type=Path,
        default=None,
        help="Arquivo JSON de fixture para execução offline/determinística sem chamadas HTTP.",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=Path("dora-report.v1.json"),
        help="Caminho de saída do relatório JSON (padrão: dora-report.v1.json).",
    )
    parser.add_argument(
        "--summary-out",
        type=Path,
        default=None,
        help="Caminho opcional para gravar resumo Markdown (ex.: $GITHUB_STEP_SUMMARY).",
    )
    parser.add_argument(
        "--github-api-url",
        default="https://api.github.com",
        help="URL base da API REST do GitHub (autenticação via GITHUB_TOKEN ou GH_TOKEN).",
    )
    parser.add_argument(
        "--max-pages",
        type=int,
        default=5,
        help="Máximo de páginas por endpoint na API do GitHub (padrão: 5).",
    )
    parser.add_argument(
        "--max-job-fetches",
        type=int,
        default=100,
        help="Máximo de consultas de jobs por repositório para classificação de falhas (padrão: 100).",
    )
    parser.add_argument(
        "--validate-report",
        type=Path,
        default=None,
        help=(
            "Valida um arquivo JSON dora-report.v1 existente em modo fail-closed "
            "(sem coletar métricas) e encerra com código != 0 em qualquer erro."
        ),
    )
    parser.add_argument(
        "--include-presto-mapping",
        action="store_true",
        default=False,
        help=(
            "Inclui o bloco opcional `sdlc_presto_phase_mapping` (taxonomia PRESTO de 8 fases / "
            "164 métricas + trava epistêmica anti-overclaim) no artefato `dora-report.v1`."
        ),
    )
    parser.add_argument(
        "--evidence-origin",
        default=None,
        choices=[origin.value for origin in TelemetryEvidenceOrigin],
        help=(
            "Origem epistêmica declarada para o bloco PRESTO (padrão automático: `fixture` com "
            "`--fixture` ou `github_proxy` na coleta via API do GitHub)."
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI do coletor DORA."""
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    if args.validate_report is not None:
        try:
            schema_errors = validate_report_file(args.validate_report)
        except (OSError, ValueError) as exc:
            print(f"::error::Falha ao validar {args.validate_report}: {exc}", file=sys.stderr)
            return 1
        if schema_errors:
            print(
                f"::error::Falha de contrato dora-report.v1 em {args.validate_report}:",
                file=sys.stderr,
            )
            for err in schema_errors:
                print(f"  - {err}", file=sys.stderr)
            return 1
        print(f"OK: relatório dora-report.v1 válido em {args.validate_report}.")
        return 0

    as_of = _parse_iso_utc(args.as_of) if args.as_of else datetime.now(timezone.utc)
    windows = tuple(sorted({int(w) for w in args.windows if int(w) > 0}))
    if not windows:
        print("::error::Informe ao menos uma janela positiva em --windows.", file=sys.stderr)
        return 2

    try:
        if args.fixture is not None:
            snapshots = load_snapshots_from_fixture(args.fixture)
        else:
            token = (
                (os.environ.get("GITHUB_TOKEN") or "").strip()
                or (os.environ.get("GH_TOKEN") or "").strip()
                or None
            )
            snapshots = collect_snapshots_from_github(
                args.repos,
                as_of=as_of,
                max_window_days=max(windows),
                token=token,
                api_url=args.github_api_url,
                max_pages=args.max_pages,
                max_job_fetches=args.max_job_fetches,
            )

        resolved_origin = args.evidence_origin or (
            TelemetryEvidenceOrigin.FIXTURE.value
            if args.fixture is not None
            else TelemetryEvidenceOrigin.GITHUB_PROXY.value
        )
        report = build_dora_report(
            snapshots,
            as_of=as_of,
            windows_days=windows,
            include_presto_phase_mapping=bool(args.include_presto_mapping),
            evidence_origin=resolved_origin,
        )
        schema_errors = validate_dora_report_schema(report.to_dict())
        if schema_errors:
            print("::error::Falha de contrato dora-report.v1:", file=sys.stderr)
            for err in schema_errors:
                print(f"  - {err}", file=sys.stderr)
            return 1

        report_json = report.to_json()
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(report_json, encoding="utf-8")

        markdown = render_markdown_summary(report)
        if args.summary_out is not None:
            args.summary_out.parent.mkdir(parents=True, exist_ok=True)
            with args.summary_out.open("a", encoding="utf-8") as fh:
                fh.write(markdown)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1
    print(
        f"OK: relatório {report.schema_version} gerado para {len(report.repositories)} "
        f"repositório(s) em {args.output_json}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
