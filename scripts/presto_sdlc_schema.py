#!/usr/bin/env python3
"""Contrato e esquema de mapeamento SDLC PRESTO para relatórios `dora-report.v1`.

Define a taxonomia canônica PRESTO (164 métricas distribuídas em 8 fases do SDLC),
os 4 adaptadores de proxy reais (`TravisTorrent`, `Perfherder`, `GHALogs`, `SQuaD`)
e a trava epistêmica fail-closed anti-overclaim que impede a promoção de telemetria
proxy, de fixture ou sintética em afirmações de uptime/SLA em produção.

Alinhamento normativo com `rafael-arkhe/arkhe-chain/python/reality_compiler/ir_contracts.py`:
- `RC-I01` (Separação Epistêmica)
- `RC-I15` (Afirmações Delimitadas pelo Escopo)
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, fields
from enum import Enum
from typing import Any

PRESTO_MAPPING_SCHEMA_VERSION = "presto-sdlc-mapping.v1"
PRESTO_CATALOG_TOTAL_METRICS = 164
PRESTO_SDLC_PHASES_COUNT = 8
PRESTO_SCOPE_BOUNDARY_PROXY_ONLY = "ci_delivery_proxy_only"
REALITY_COMPILER_INVARIANTS: tuple[str, ...] = ("RC-I01", "RC-I15")


class PrestoEpistemicOverclaimError(ValueError):
    """Exceção fail-closed lançada ao tentar promover proxy/fixture/sintético a uptime em produção."""


class PrestoSdlcPhase(str, Enum):
    """As 8 fases canônicas do ciclo de vida de software (SDLC) na taxonomia PRESTO."""

    REQUIREMENTS = "requirements"
    DESIGN = "design"
    IMPLEMENTATION = "implementation"
    BUILD = "build"
    TESTING = "testing"
    RELEASE = "release"
    DEPLOYMENT = "deployment"
    OPERATIONS = "operations"


class PrestoProxyAdapter(str, Enum):
    """Os 4 adaptadores de proxy reais previstos na taxonomia PRESTO."""

    TRAVIS_TORRENT = "TravisTorrent"
    PERFHERDER = "Perfherder"
    GHA_LOGS = "GHALogs"
    SQUAD = "SQuaD"


class TelemetryEvidenceOrigin(str, Enum):
    """Origem epistêmica da telemetria usada para popular o mapeamento PRESTO."""

    GITHUB_PROXY = "github_proxy"
    EXTERNAL_PROXY = "external_proxy"
    FIXTURE = "fixture"
    SYNTHETIC = "synthetic"
    PRODUCTION_TELEMETRY = "production_telemetry"


class ProductionUptimeClaimStatus(str, Enum):
    """Estado explícito de autorização para afirmações de uptime/SLA em produção."""

    FORBIDDEN_PROXY_ONLY = "forbidden_proxy_only"
    UNVERIFIED_OUT_OF_SCOPE = "unverified_out_of_scope"
    PRODUCTION_UPTIME_CLAIMED = "production_uptime_claimed"


CANONICAL_SDLC_PHASES: tuple[PrestoSdlcPhase, ...] = (
    PrestoSdlcPhase.REQUIREMENTS,
    PrestoSdlcPhase.DESIGN,
    PrestoSdlcPhase.IMPLEMENTATION,
    PrestoSdlcPhase.BUILD,
    PrestoSdlcPhase.TESTING,
    PrestoSdlcPhase.RELEASE,
    PrestoSdlcPhase.DEPLOYMENT,
    PrestoSdlcPhase.OPERATIONS,
)

# Distribuição das 164 métricas do catálogo PRESTO pelas 8 fases do SDLC (soma exata = 164).
PRESTO_PHASE_METRIC_COUNTS: Mapping[PrestoSdlcPhase, int] = {
    PrestoSdlcPhase.REQUIREMENTS: 18,
    PrestoSdlcPhase.DESIGN: 16,
    PrestoSdlcPhase.IMPLEMENTATION: 24,
    PrestoSdlcPhase.BUILD: 22,
    PrestoSdlcPhase.TESTING: 26,
    PrestoSdlcPhase.RELEASE: 18,
    PrestoSdlcPhase.DEPLOYMENT: 18,
    PrestoSdlcPhase.OPERATIONS: 22,
}

CANONICAL_PROXY_ADAPTERS: tuple[str, ...] = tuple(
    sorted(adapter.value for adapter in PrestoProxyAdapter)
)

NON_PRODUCTION_ORIGINS: frozenset[TelemetryEvidenceOrigin] = frozenset(
    {
        TelemetryEvidenceOrigin.GITHUB_PROXY,
        TelemetryEvidenceOrigin.EXTERNAL_PROXY,
        TelemetryEvidenceOrigin.FIXTURE,
        TelemetryEvidenceOrigin.SYNTHETIC,
    }
)

FORBIDDEN_PRODUCTION_CLAIM_ORIGINS: tuple[str, ...] = tuple(
    sorted(origin.value for origin in NON_PRODUCTION_ORIGINS)
)

# Mapeamento determinístico das 4 métricas DORA para suas fases PRESTO primárias.
DORA_TO_PRESTO_PHASE_MAP: Mapping[str, PrestoSdlcPhase] = {
    "lead_time": PrestoSdlcPhase.IMPLEMENTATION,
    "change_failure_rate": PrestoSdlcPhase.TESTING,
    "deployment_frequency": PrestoSdlcPhase.DEPLOYMENT,
    "mttr": PrestoSdlcPhase.OPERATIONS,
}

CANONICAL_DORA_METRICS: tuple[str, ...] = tuple(DORA_TO_PRESTO_PHASE_MAP.keys())


@dataclass(frozen=True)
class PrestoEpistemicGuard:
    """Trava epistêmica anti-overclaim embarcada no bloco `sdlc_presto_phase_mapping`."""

    anti_overclaim_enforced: bool
    production_uptime_supported: bool
    production_uptime_claim_status: str
    scope_boundary: str
    reality_compiler_invariants: tuple[str, ...]
    forbids_origins_for_production_uptime: tuple[str, ...]


@dataclass(frozen=True)
class PrestoPhaseMappingEntry:
    """Entrada canônica de uma fase SDLC PRESTO no relatório DORA."""

    phase: str
    catalog_metric_count: int
    mapped_dora_metrics: tuple[str, ...]
    coverage_status: str
    proxy_adapter: str | None
    production_uptime_claim_allowed: bool


@dataclass(frozen=True)
class DoraPrestoMetricBinding:
    """Vínculo auditável entre uma métrica DORA e sua fase PRESTO correspondente."""

    dora_metric: str
    presto_phase: str
    proxy_adapter: str
    evidence_origin: str
    is_proxy: bool
    allows_production_uptime_claim: bool
    repositories_observed: int
    windows_observed: tuple[str, ...]


@dataclass(frozen=True)
class PrestoSdlcPhaseMapping:
    """Bloco opcional `sdlc_presto_phase_mapping` exportado em `dora-report.v1`."""

    schema_version: str
    taxonomy_total_metrics: int
    taxonomy_phases_count: int
    registered_proxy_adapters: tuple[str, ...]
    active_proxy_adapters: tuple[str, ...]
    evidence_origin: str
    epistemic_guard: PrestoEpistemicGuard
    phases: tuple[PrestoPhaseMappingEntry, ...]
    dora_metric_bindings: tuple[DoraPrestoMetricBinding, ...]


PRESTO_MAPPING_ROOT_ALLOWED_KEYS: frozenset[str] = frozenset(
    f.name for f in fields(PrestoSdlcPhaseMapping)
)
PRESTO_EPISTEMIC_GUARD_ALLOWED_KEYS: frozenset[str] = frozenset(
    f.name for f in fields(PrestoEpistemicGuard)
)
PRESTO_PHASE_ENTRY_ALLOWED_KEYS: frozenset[str] = frozenset(
    f.name for f in fields(PrestoPhaseMappingEntry)
)
PRESTO_METRIC_BINDING_ALLOWED_KEYS: frozenset[str] = frozenset(
    f.name for f in fields(DoraPrestoMetricBinding)
)


def enforce_no_production_uptime_overclaim(
    *,
    evidence_origin: str | TelemetryEvidenceOrigin,
    active_proxy_adapters: Sequence[str],
    production_uptime_supported: bool,
    production_uptime_claim_status: str | ProductionUptimeClaimStatus,
) -> None:
    """Valida a trava epistêmica anti-overclaim e bloqueia promoção para uptime em produção."""
    raise NotImplementedError("Trava epistêmica anti-overclaim ainda não implementada.")


def build_presto_sdlc_phase_mapping(
    *,
    repositories_count: int,
    windows_days: Sequence[int],
    evidence_origin: str | TelemetryEvidenceOrigin = TelemetryEvidenceOrigin.GITHUB_PROXY,
    active_proxy_adapters: Sequence[str | PrestoProxyAdapter] = (PrestoProxyAdapter.GHA_LOGS,),
    production_uptime_supported: bool = False,
    production_uptime_claim_status: str
    | ProductionUptimeClaimStatus = ProductionUptimeClaimStatus.FORBIDDEN_PROXY_ONLY,
) -> dict[str, Any]:
    """Constrói e serializa o bloco `sdlc_presto_phase_mapping` validado em modo fail-closed."""
    raise NotImplementedError("Exportador de mapeamento SDLC PRESTO ainda não implementado.")


def validate_presto_sdlc_phase_mapping(payload: Any) -> list[str]:
    """Valida um bloco `sdlc_presto_phase_mapping` contra o contrato fechado e trava anti-overclaim."""
    raise NotImplementedError("Validador de mapeamento SDLC PRESTO ainda não implementado.")
