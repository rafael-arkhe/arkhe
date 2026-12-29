"""Contrato canônico fail-closed para leitura de métricas em dashboards Streamlit.

Define `MetricStatus`, `KpiDefinition` e `MetricPayload` com rastreabilidade explícita
de fonte (`source_uri`, `definition_version`, `window_utc`, `fetched_at`) e helpers
que bloqueiam métricas fabricadas, fallbacks fictícios e emissão de relatórios demo.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any


class MetricStatus(str, Enum):
    """Estado explícito de disponibilidade de uma fonte de métricas."""

    AVAILABLE = "AVAILABLE"
    UNAVAILABLE = "UNAVAILABLE"


@dataclass(frozen=True)
class KpiDefinition:
    """Definição explícita e versionada de um KPI exibido em dashboard."""

    kpi_id: str
    label: str
    unit: str
    source_uri: str
    definition_version: str
    window_utc: str

    def __post_init__(self) -> None:
        for field_name, value in (
            ("kpi_id", self.kpi_id),
            ("label", self.label),
            ("source_uri", self.source_uri),
            ("definition_version", self.definition_version),
            ("window_utc", self.window_utc),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    f"Campo obrigatório '{field_name}' em KpiDefinition não pode ser vazio."
                )


@dataclass(frozen=True)
class MetricPayload:
    """Envelope fail-closed retornado por qualquer consulta de métricas de dashboard."""

    status: MetricStatus
    source_uri: str
    definition_version: str
    window_utc: str
    fetched_at: str
    data: Mapping[str, Any] | None = None
    kpis: tuple[KpiDefinition, ...] = field(default_factory=tuple)
    error: str | None = None
    http_status: int | None = None

    @property
    def is_available(self) -> bool:
        """Retorna True somente quando o payload foi obtido com sucesso."""
        return self.status is MetricStatus.AVAILABLE and self.data is not None

    def to_metadata_dict(self) -> dict[str, Any]:
        """Serializa metadados de procedência e disponibilidade para auditoria."""
        return {
            "status": self.status.value,
            "source_uri": self.source_uri,
            "definition_version": self.definition_version,
            "window_utc": self.window_utc,
            "fetched_at": self.fetched_at,
            "http_status": self.http_status,
            "error": self.error,
        }


def utc_now_iso() -> str:
    """Retorna o instante atual em formato ISO-8601 UTC."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_unavailable_payload(
    *,
    source_uri: str,
    definition_version: str,
    window_utc: str,
    error: str,
    kpis: Sequence[KpiDefinition] = (),
    http_status: int | None = None,
    fetched_at: str | None = None,
) -> MetricPayload:
    """Constrói um `MetricPayload` explicitamente indisponível (`UNAVAILABLE`)."""
    return MetricPayload(
        status=MetricStatus.UNAVAILABLE,
        source_uri=source_uri,
        definition_version=definition_version,
        window_utc=window_utc,
        fetched_at=fetched_at or utc_now_iso(),
        data=None,
        kpis=tuple(kpis),
        error=error,
        http_status=http_status,
    )


def fetch_metric_payload(
    source_uri: str,
    *,
    definition_version: str,
    window_utc: str,
    kpis: Sequence[KpiDefinition] = (),
    requester: Callable[..., Any] | None = None,
    timeout: float = 5.0,
    required_keys: Sequence[str] = (),
    now_fn: Callable[[], str] = utc_now_iso,
) -> MetricPayload:
    """Consulta uma fonte HTTP de métricas sob disciplina estritamente fail-closed.

    Retorna `MetricStatus.UNAVAILABLE` em resposta `None`, exceção de transporte,
    código HTTP >= 400 (como 503), JSON inválido, payload não-mapeamento ou ausência
    de chaves obrigatórias.
    """
    attempted_at = now_fn()
    if requester is None:
        return make_unavailable_payload(
            source_uri=source_uri,
            definition_version=definition_version,
            window_utc=window_utc,
            kpis=kpis,
            error="Cliente HTTP não configurado.",
            fetched_at=attempted_at,
        )

    try:
        response = requester(source_uri, timeout=timeout)
    except Exception as exc:
        return make_unavailable_payload(
            source_uri=source_uri,
            definition_version=definition_version,
            window_utc=window_utc,
            kpis=kpis,
            error=f"Falha ao consultar endpoint: {exc}",
            fetched_at=attempted_at,
        )

    if response is None:
        return make_unavailable_payload(
            source_uri=source_uri,
            definition_version=definition_version,
            window_utc=window_utc,
            kpis=kpis,
            error="Resposta vazia (None) da fonte de métricas.",
            fetched_at=attempted_at,
        )

    status_code = getattr(response, "status_code", None)
    if isinstance(status_code, int) and status_code >= 400:
        return make_unavailable_payload(
            source_uri=source_uri,
            definition_version=definition_version,
            window_utc=window_utc,
            kpis=kpis,
            error=f"Endpoint retornou HTTP {status_code}.",
            http_status=status_code,
            fetched_at=attempted_at,
        )

    try:
        raw_data = response.json() if hasattr(response, "json") else response
    except Exception as exc:
        return make_unavailable_payload(
            source_uri=source_uri,
            definition_version=definition_version,
            window_utc=window_utc,
            kpis=kpis,
            error=f"Resposta JSON inválida: {exc}",
            http_status=status_code if isinstance(status_code, int) else None,
            fetched_at=attempted_at,
        )

    if not isinstance(raw_data, Mapping):
        return make_unavailable_payload(
            source_uri=source_uri,
            definition_version=definition_version,
            window_utc=window_utc,
            kpis=kpis,
            error="Payload de métricas inválido: esperado objeto JSON.",
            http_status=status_code if isinstance(status_code, int) else None,
            fetched_at=attempted_at,
        )

    missing_keys = [key for key in required_keys if key not in raw_data or raw_data[key] is None]
    if missing_keys:
        return make_unavailable_payload(
            source_uri=source_uri,
            definition_version=definition_version,
            window_utc=window_utc,
            kpis=kpis,
            error=f"Campos obrigatórios ausentes no payload: {', '.join(missing_keys)}.",
            http_status=status_code if isinstance(status_code, int) else None,
            fetched_at=attempted_at,
        )

    return MetricPayload(
        status=MetricStatus.AVAILABLE,
        source_uri=source_uri,
        definition_version=definition_version,
        window_utc=window_utc,
        fetched_at=attempted_at,
        data=dict(raw_data),
        kpis=tuple(kpis),
        error=None,
        http_status=status_code if isinstance(status_code, int) else 200,
    )


def format_unavailable_message(payload: MetricPayload, context: str) -> str:
    """Formata mensagem padronizada `pt-BR` de indisponibilidade fail-closed."""
    detail = payload.error or "Fonte inacessível."
    return (
        f"FAIL_CLOSED: {context} | status = {payload.status.value} | "
        f"endpoint esperado: {payload.source_uri} | "
        f"última tentativa (UTC): {payload.fetched_at} | "
        f"versão: {payload.definition_version} | janela: {payload.window_utc} | "
        f"detalhe: {detail}"
    )


def build_guarded_report(
    payloads: Mapping[str, MetricPayload],
    *,
    report_version: str,
    generated_at: str | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Monta relatório exportável somente quando todas as fontes estão `AVAILABLE`.

    Falha fechado bloqueando emissão de JSON demo quando qualquer fonte estiver
    `UNAVAILABLE` ou quando o conjunto de fontes estiver vazio.
    """
    ts = generated_at or utc_now_iso()
    if not payloads:
        return None, (
            f"FAIL_CLOSED: exportação bloqueada | status = {MetricStatus.UNAVAILABLE.value} | "
            f"nenhuma fonte de métricas configurada | última tentativa (UTC): {ts}"
        )

    unavailable = [
        f"{name} ({payload.source_uri} @ {payload.fetched_at})"
        for name, payload in payloads.items()
        if not payload.is_available
    ]
    if unavailable:
        return None, (
            f"FAIL_CLOSED: exportação de relatório bloqueada (emissão de JSON demo proibida) | "
            f"status = {MetricStatus.UNAVAILABLE.value} | "
            f"fontes indisponíveis: {', '.join(unavailable)}"
        )

    report = {
        "status": MetricStatus.AVAILABLE.value,
        "report_version": report_version,
        "generated_at_utc": ts,
        "sources": {name: payload.to_metadata_dict() for name, payload in payloads.items()},
        "data": {name: dict(payload.data or {}) for name, payload in payloads.items()},
    }
    return report, None
