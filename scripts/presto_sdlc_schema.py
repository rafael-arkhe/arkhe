#!/usr/bin/env python3
"""Contrato e esquema de mapeamento SDLC PRESTO para relatórios `dora-report.v1`.

Define a taxonomia canônica PRESTO (164 métricas distribuídas em 8 fases do SDLC),
os 4 adaptadores de proxy reais (`TravisTorrent`, `Perfherder`, `GHALogs`, `SQuaD`)
e a trava epistêmica fail-closed anti-overclaim que impede a promoção de telemetria
proxy, de fixture ou sintética em afirmações de uptime/SLA em produção.

Alinhamento normativo com `rafael-arkhe/arkhe-chain`:
- `python/reality_compiler/ir_contracts.py`: `RC-I01` (Separação Epistêmica) e `RC-I15` (Afirmações Delimitadas pelo Escopo)
- `python/reality_compiler/presto_telemetry_contract.py`: fonte canônica única das 8 fases SDLC (`SdlcPhase`), contagens (`PRESTO_PHASE_METRIC_COUNTS`, soma = 164) e mapa DORA (`DORA_TO_PRESTO_PHASE_MAP`)
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, fields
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

    PLANNING = "planning"
    DESIGN = "design"
    IMPLEMENTATION = "implementation"
    CODE_REVIEW = "code_review"
    BUILD_CI = "build_ci"
    TESTING_QA = "testing_qa"
    RELEASE_DEPLOYMENT = "release_deployment"
    OPERATIONS_MAINTENANCE = "operations_maintenance"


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
    PrestoSdlcPhase.PLANNING,
    PrestoSdlcPhase.DESIGN,
    PrestoSdlcPhase.IMPLEMENTATION,
    PrestoSdlcPhase.CODE_REVIEW,
    PrestoSdlcPhase.BUILD_CI,
    PrestoSdlcPhase.TESTING_QA,
    PrestoSdlcPhase.RELEASE_DEPLOYMENT,
    PrestoSdlcPhase.OPERATIONS_MAINTENANCE,
)

# Distribuição canônica das 164 métricas do catálogo PRESTO pelas 8 fases do SDLC
# (18 + 18 + 24 + 20 + 22 + 22 + 20 + 20 = 164; espelha `presto_telemetry_contract.py`).
PRESTO_PHASE_METRIC_COUNTS: Mapping[PrestoSdlcPhase, int] = {
    PrestoSdlcPhase.PLANNING: 18,
    PrestoSdlcPhase.DESIGN: 18,
    PrestoSdlcPhase.IMPLEMENTATION: 24,
    PrestoSdlcPhase.CODE_REVIEW: 20,
    PrestoSdlcPhase.BUILD_CI: 22,
    PrestoSdlcPhase.TESTING_QA: 22,
    PrestoSdlcPhase.RELEASE_DEPLOYMENT: 20,
    PrestoSdlcPhase.OPERATIONS_MAINTENANCE: 20,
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

# Mapeamento determinístico das 4 métricas DORA para suas fases PRESTO primárias
# (alinhado a `DORA_TO_PRESTO_PHASE_MAP` em `presto_telemetry_contract.py`).
DORA_TO_PRESTO_PHASE_MAP: Mapping[str, PrestoSdlcPhase] = {
    "lead_time": PrestoSdlcPhase.CODE_REVIEW,
    "change_failure_rate": PrestoSdlcPhase.BUILD_CI,
    "deployment_frequency": PrestoSdlcPhase.RELEASE_DEPLOYMENT,
    "mttr": PrestoSdlcPhase.OPERATIONS_MAINTENANCE,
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


# Invariante de contrato: chave de janela deve casar a string inteira sem quebra de linha (\A[1-9]\d*d\Z).
_WINDOW_KEY_PATTERN = re.compile(r"\A[1-9]\d*d\Z")


def _is_strict_int(value: Any) -> bool:
    """Retorna True somente para `int` estrito (rejeitando `bool`)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _check_closed_keys(
    mapping: dict[str, Any],
    allowed: frozenset[str],
    *,
    context: str,
    errors: list[str],
) -> None:
    """Verifica chaves desconhecidas e ausentes contra o contrato fechado do bloco PRESTO."""
    keys = set(mapping.keys())
    unknown = sorted(keys - allowed)
    if unknown:
        errors.append(f"Chave(s) desconhecida(s) em {context}: {unknown}.")
    missing = sorted(allowed - keys)
    if missing:
        errors.append(f"Chave(s) obrigatória(s) ausente(s) em {context}: {missing}.")


def _normalize_origin(evidence_origin: str | TelemetryEvidenceOrigin) -> TelemetryEvidenceOrigin:
    if isinstance(evidence_origin, TelemetryEvidenceOrigin):
        return evidence_origin
    if isinstance(evidence_origin, str):
        try:
            return TelemetryEvidenceOrigin(evidence_origin)
        except ValueError as exc:
            raise ValueError(
                f"Origem epistêmica inválida para mapeamento PRESTO: {evidence_origin!r}."
            ) from exc
    raise ValueError(
        f"Origem epistêmica deve ser string ou TelemetryEvidenceOrigin; obtido {type(evidence_origin).__name__}."
    )


def _normalize_claim_status(
    claim_status: str | ProductionUptimeClaimStatus,
) -> ProductionUptimeClaimStatus:
    if isinstance(claim_status, ProductionUptimeClaimStatus):
        return claim_status
    if isinstance(claim_status, str):
        try:
            return ProductionUptimeClaimStatus(claim_status)
        except ValueError as exc:
            raise ValueError(
                f"Status de afirmação de uptime em produção inválido: {claim_status!r}."
            ) from exc
    raise ValueError(
        "production_uptime_claim_status deve ser string ou ProductionUptimeClaimStatus."
    )


def _normalize_adapters(
    active_proxy_adapters: Sequence[str | PrestoProxyAdapter],
) -> tuple[str, ...]:
    if not isinstance(active_proxy_adapters, Sequence) or isinstance(
        active_proxy_adapters, (str, bytes)
    ):
        raise ValueError("active_proxy_adapters deve ser uma sequência de adaptadores PRESTO.")
    normalized: list[str] = []
    for raw in active_proxy_adapters:
        if isinstance(raw, PrestoProxyAdapter):
            normalized.append(raw.value)
        elif isinstance(raw, str):
            try:
                normalized.append(PrestoProxyAdapter(raw).value)
            except ValueError as exc:
                raise ValueError(f"Adaptador de proxy PRESTO desconhecido: {raw!r}.") from exc
        else:
            raise ValueError(f"Tipo inválido para adaptador de proxy PRESTO: {type(raw).__name__}.")
    return tuple(sorted(set(normalized)))


def enforce_no_production_uptime_overclaim(
    *,
    evidence_origin: str | TelemetryEvidenceOrigin,
    active_proxy_adapters: Sequence[str | PrestoProxyAdapter],
    production_uptime_supported: bool,
    production_uptime_claim_status: str | ProductionUptimeClaimStatus,
) -> None:
    """Valida a trava epistêmica anti-overclaim e bloqueia promoção para uptime em produção."""
    origin = _normalize_origin(evidence_origin)
    if not isinstance(production_uptime_supported, bool):
        raise ValueError("production_uptime_supported deve ser booleano estrito.")
    claim_status = _normalize_claim_status(production_uptime_claim_status)
    adapters = _normalize_adapters(active_proxy_adapters)

    has_proxy_adapter = len(adapters) > 0
    is_non_production_origin = origin in NON_PRODUCTION_ORIGINS

    if origin == TelemetryEvidenceOrigin.PRODUCTION_TELEMETRY and has_proxy_adapter:
        raise PrestoEpistemicOverclaimError(
            "Lavagem epistêmica bloqueada (RC-I01/RC-I15): origem 'production_telemetry' "
            f"não pode ser declarada sobre adaptador(es) de proxy {list(adapters)}."
        )

    if is_non_production_origin or has_proxy_adapter:
        if production_uptime_supported:
            raise PrestoEpistemicOverclaimError(
                "Overclaim bloqueado (RC-I01/RC-I15): telemetria de origem "
                f"'{origin.value}' com adaptadores proxy {list(adapters)} não sustenta "
                "production_uptime_supported=True."
            )
        if claim_status == ProductionUptimeClaimStatus.PRODUCTION_UPTIME_CLAIMED:
            raise PrestoEpistemicOverclaimError(
                "Overclaim bloqueado (RC-I01/RC-I15): telemetria de origem "
                f"'{origin.value}' com adaptadores proxy {list(adapters)} não pode "
                "emitir production_uptime_claim_status='production_uptime_claimed'."
            )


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
    if not (_is_strict_int(repositories_count) and repositories_count >= 0):
        raise ValueError("repositories_count deve ser inteiro >= 0 não booleano.")
    if (
        not isinstance(windows_days, Sequence)
        or isinstance(windows_days, (str, bytes))
        or not windows_days
        or not all(_is_strict_int(w) and w > 0 for w in windows_days)
    ):
        raise ValueError("windows_days deve ser sequência não vazia de inteiros positivos.")

    normalized_origin = _normalize_origin(evidence_origin)
    normalized_claim_status = _normalize_claim_status(production_uptime_claim_status)
    normalized_adapters = _normalize_adapters(active_proxy_adapters)
    if not normalized_adapters:
        raise ValueError("Pelo menos um adaptador de proxy PRESTO ativo deve ser informado.")

    enforce_no_production_uptime_overclaim(
        evidence_origin=normalized_origin,
        active_proxy_adapters=normalized_adapters,
        production_uptime_supported=production_uptime_supported,
        production_uptime_claim_status=normalized_claim_status,
    )

    if len(CANONICAL_SDLC_PHASES) != PRESTO_SDLC_PHASES_COUNT:
        raise ValueError("Catálogo interno PRESTO deve declarar exatamente 8 fases SDLC.")
    if sum(PRESTO_PHASE_METRIC_COUNTS.values()) != PRESTO_CATALOG_TOTAL_METRICS:
        raise ValueError("Soma de métricas das 8 fases PRESTO deve ser exatamente 164.")

    primary_adapter = (
        PrestoProxyAdapter.GHA_LOGS.value
        if PrestoProxyAdapter.GHA_LOGS.value in normalized_adapters
        else normalized_adapters[0]
    )
    normalized_window_keys = tuple(f"{w}d" for w in sorted(set(windows_days)))

    metrics_by_phase: dict[PrestoSdlcPhase, list[str]] = {
        phase: [] for phase in CANONICAL_SDLC_PHASES
    }
    for dora_metric, phase in DORA_TO_PRESTO_PHASE_MAP.items():
        metrics_by_phase[phase].append(dora_metric)

    phase_entries = tuple(
        PrestoPhaseMappingEntry(
            phase=phase.value,
            catalog_metric_count=PRESTO_PHASE_METRIC_COUNTS[phase],
            mapped_dora_metrics=tuple(metrics_by_phase[phase]),
            coverage_status="proxy_mapped" if metrics_by_phase[phase] else "unmapped_in_dora",
            proxy_adapter=primary_adapter if metrics_by_phase[phase] else None,
            production_uptime_claim_allowed=False,
        )
        for phase in CANONICAL_SDLC_PHASES
    )

    bindings = tuple(
        DoraPrestoMetricBinding(
            dora_metric=dora_metric,
            presto_phase=DORA_TO_PRESTO_PHASE_MAP[dora_metric].value,
            proxy_adapter=primary_adapter,
            evidence_origin=normalized_origin.value,
            is_proxy=True,
            allows_production_uptime_claim=False,
            repositories_observed=repositories_count,
            windows_observed=normalized_window_keys,
        )
        for dora_metric in CANONICAL_DORA_METRICS
    )

    guard = PrestoEpistemicGuard(
        anti_overclaim_enforced=True,
        production_uptime_supported=production_uptime_supported,
        production_uptime_claim_status=normalized_claim_status.value,
        scope_boundary=PRESTO_SCOPE_BOUNDARY_PROXY_ONLY,
        reality_compiler_invariants=REALITY_COMPILER_INVARIANTS,
        forbids_origins_for_production_uptime=FORBIDDEN_PRODUCTION_CLAIM_ORIGINS,
    )

    mapping_obj = PrestoSdlcPhaseMapping(
        schema_version=PRESTO_MAPPING_SCHEMA_VERSION,
        taxonomy_total_metrics=PRESTO_CATALOG_TOTAL_METRICS,
        taxonomy_phases_count=PRESTO_SDLC_PHASES_COUNT,
        registered_proxy_adapters=CANONICAL_PROXY_ADAPTERS,
        active_proxy_adapters=normalized_adapters,
        evidence_origin=normalized_origin.value,
        epistemic_guard=guard,
        phases=phase_entries,
        dora_metric_bindings=bindings,
    )

    serialized: dict[str, Any] = json.loads(
        json.dumps(asdict(mapping_obj), sort_keys=True, ensure_ascii=False, allow_nan=False)
    )
    errors = validate_presto_sdlc_phase_mapping(serialized)
    if errors:
        raise ValueError(f"Mapeamento SDLC PRESTO gerado falhou na autovalidação: {errors}")
    return serialized


def validate_presto_sdlc_phase_mapping(payload: Any) -> list[str]:
    """Valida um bloco `sdlc_presto_phase_mapping` contra o contrato fechado e trava anti-overclaim."""
    errors: list[str] = []
    prefix = "sdlc_presto_phase_mapping"
    if not isinstance(payload, dict):
        return [f"{prefix} deve ser um objeto JSON."]

    _check_closed_keys(
        payload,
        PRESTO_MAPPING_ROOT_ALLOWED_KEYS,
        context=prefix,
        errors=errors,
    )

    if payload.get("schema_version") != PRESTO_MAPPING_SCHEMA_VERSION:
        errors.append(
            f"{prefix}.schema_version inválido: esperado '{PRESTO_MAPPING_SCHEMA_VERSION}', "
            f"obtido {payload.get('schema_version')!r}."
        )

    total_metrics = payload.get("taxonomy_total_metrics")
    if not (_is_strict_int(total_metrics) and total_metrics == PRESTO_CATALOG_TOTAL_METRICS):
        errors.append(
            f"{prefix}.taxonomy_total_metrics deve ser inteiro exato {PRESTO_CATALOG_TOTAL_METRICS}."
        )

    phases_count = payload.get("taxonomy_phases_count")
    if not (_is_strict_int(phases_count) and phases_count == PRESTO_SDLC_PHASES_COUNT):
        errors.append(
            f"{prefix}.taxonomy_phases_count deve ser inteiro exato {PRESTO_SDLC_PHASES_COUNT}."
        )

    registered = payload.get("registered_proxy_adapters")
    if registered != list(CANONICAL_PROXY_ADAPTERS):
        errors.append(
            f"{prefix}.registered_proxy_adapters deve corresponder exatamente a "
            f"{list(CANONICAL_PROXY_ADAPTERS)}."
        )

    valid_adapter_names = set(CANONICAL_PROXY_ADAPTERS)
    active = payload.get("active_proxy_adapters")
    active_valid = (
        isinstance(active, list)
        and bool(active)
        and all(isinstance(a, str) and a in valid_adapter_names for a in active)
        and active == sorted(set(active))
    )
    if not active_valid:
        errors.append(
            f"{prefix}.active_proxy_adapters deve ser lista ordenada sem duplicatas de adaptadores "
            f"canônicos {list(CANONICAL_PROXY_ADAPTERS)}."
        )

    origin_raw = payload.get("evidence_origin")
    valid_origins = {o.value for o in TelemetryEvidenceOrigin}
    origin_valid = isinstance(origin_raw, str) and origin_raw in valid_origins
    if not origin_valid:
        errors.append(f"{prefix}.evidence_origin inválido: {origin_raw!r}.")

    guard = payload.get("epistemic_guard")
    guard_prefix = f"{prefix}.epistemic_guard"
    if not isinstance(guard, dict):
        errors.append(f"{guard_prefix} deve ser um objeto JSON.")
    else:
        _check_closed_keys(
            guard,
            PRESTO_EPISTEMIC_GUARD_ALLOWED_KEYS,
            context=guard_prefix,
            errors=errors,
        )
        if guard.get("anti_overclaim_enforced") is not True:
            errors.append(f"{guard_prefix}.anti_overclaim_enforced deve ser True.")
        if not isinstance(guard.get("production_uptime_supported"), bool):
            errors.append(f"{guard_prefix}.production_uptime_supported deve ser booleano estrito.")
        if guard.get("scope_boundary") != PRESTO_SCOPE_BOUNDARY_PROXY_ONLY:
            errors.append(
                f"{guard_prefix}.scope_boundary deve ser '{PRESTO_SCOPE_BOUNDARY_PROXY_ONLY}'."
            )
        if guard.get("reality_compiler_invariants") != list(REALITY_COMPILER_INVARIANTS):
            errors.append(
                f"{guard_prefix}.reality_compiler_invariants deve ser {list(REALITY_COMPILER_INVARIANTS)}."
            )
        if guard.get("forbids_origins_for_production_uptime") != list(
            FORBIDDEN_PRODUCTION_CLAIM_ORIGINS
        ):
            errors.append(
                f"{guard_prefix}.forbids_origins_for_production_uptime deve ser "
                f"{list(FORBIDDEN_PRODUCTION_CLAIM_ORIGINS)}."
            )
        if (
            origin_valid
            and active_valid
            and isinstance(guard.get("production_uptime_supported"), bool)
        ):
            try:
                enforce_no_production_uptime_overclaim(
                    evidence_origin=origin_raw,
                    active_proxy_adapters=active,
                    production_uptime_supported=guard["production_uptime_supported"],
                    production_uptime_claim_status=guard.get("production_uptime_claim_status"),
                )
            except (PrestoEpistemicOverclaimError, ValueError) as exc:
                errors.append(f"{guard_prefix}: {exc}")

    phases = payload.get("phases")
    if not isinstance(phases, list):
        errors.append(f"{prefix}.phases deve ser uma lista.")
    else:
        if len(phases) != PRESTO_SDLC_PHASES_COUNT:
            errors.append(
                f"{prefix}.phases deve conter exatamente {PRESTO_SDLC_PHASES_COUNT} fases SDLC."
            )
        observed_phase_names: list[str] = []
        observed_metric_sum = 0
        expected_metrics_by_phase: dict[str, list[str]] = {
            p.value: [] for p in CANONICAL_SDLC_PHASES
        }
        for dora_metric, phase in DORA_TO_PRESTO_PHASE_MAP.items():
            expected_metrics_by_phase[phase.value].append(dora_metric)

        for idx, entry in enumerate(phases):
            p_prefix = f"{prefix}.phases[{idx}]"
            if not isinstance(entry, dict):
                errors.append(f"{p_prefix} deve ser um objeto JSON.")
                continue
            _check_closed_keys(
                entry,
                PRESTO_PHASE_ENTRY_ALLOWED_KEYS,
                context=p_prefix,
                errors=errors,
            )
            phase_name = entry.get("phase")
            if isinstance(phase_name, str):
                observed_phase_names.append(phase_name)
            else:
                errors.append(f"{p_prefix}.phase deve ser string.")
                continue

            if phase_name not in expected_metrics_by_phase:
                errors.append(f"{p_prefix}.phase desconhecida na taxonomia PRESTO: {phase_name!r}.")
                continue

            phase_enum = PrestoSdlcPhase(phase_name)
            m_count = entry.get("catalog_metric_count")
            if not (_is_strict_int(m_count) and m_count == PRESTO_PHASE_METRIC_COUNTS[phase_enum]):
                errors.append(
                    f"{p_prefix}.catalog_metric_count inválido para '{phase_name}': "
                    f"esperado {PRESTO_PHASE_METRIC_COUNTS[phase_enum]}, obtido {m_count!r}."
                )
            else:
                observed_metric_sum += m_count

            mapped = entry.get("mapped_dora_metrics")
            expected_mapped = expected_metrics_by_phase[phase_name]
            if mapped != expected_mapped:
                errors.append(
                    f"{p_prefix}.mapped_dora_metrics inválido para '{phase_name}': "
                    f"esperado {expected_mapped}, obtido {mapped!r}."
                )

            expected_status = "proxy_mapped" if expected_mapped else "unmapped_in_dora"
            if entry.get("coverage_status") != expected_status:
                errors.append(
                    f"{p_prefix}.coverage_status inválido para '{phase_name}': "
                    f"esperado '{expected_status}', obtido {entry.get('coverage_status')!r}."
                )

            adapter = entry.get("proxy_adapter")
            if expected_mapped:
                if not (isinstance(adapter, str) and active_valid and adapter in active):
                    errors.append(
                        f"{p_prefix}.proxy_adapter deve pertencer a active_proxy_adapters."
                    )
            elif adapter is not None:
                errors.append(f"{p_prefix}.proxy_adapter deve ser None para fase não mapeada.")

            allow_uptime = entry.get("production_uptime_claim_allowed")
            if not isinstance(allow_uptime, bool):
                errors.append(
                    f"{p_prefix}.production_uptime_claim_allowed deve ser booleano estrito."
                )
            elif allow_uptime:
                errors.append(
                    f"{p_prefix}.production_uptime_claim_allowed não pode ser True "
                    "(trava anti-overclaim PRESTO)."
                )

        expected_order = [p.value for p in CANONICAL_SDLC_PHASES]
        if observed_phase_names != expected_order:
            errors.append(
                f"{prefix}.phases deve seguir exatamente a ordem canônica {expected_order}."
            )
        if (
            len(phases) == PRESTO_SDLC_PHASES_COUNT
            and observed_metric_sum != PRESTO_CATALOG_TOTAL_METRICS
        ):
            errors.append(
                f"{prefix}.phases soma {observed_metric_sum} métricas; esperado {PRESTO_CATALOG_TOTAL_METRICS}."
            )

    bindings = payload.get("dora_metric_bindings")
    if not isinstance(bindings, list):
        errors.append(f"{prefix}.dora_metric_bindings deve ser uma lista.")
    else:
        if len(bindings) != len(CANONICAL_DORA_METRICS):
            errors.append(
                f"{prefix}.dora_metric_bindings deve conter exatamente {len(CANONICAL_DORA_METRICS)} vínculos DORA."
            )
        seen_metrics: list[str] = []
        for idx, binding in enumerate(bindings):
            b_prefix = f"{prefix}.dora_metric_bindings[{idx}]"
            if not isinstance(binding, dict):
                errors.append(f"{b_prefix} deve ser um objeto JSON.")
                continue
            _check_closed_keys(
                binding,
                PRESTO_METRIC_BINDING_ALLOWED_KEYS,
                context=b_prefix,
                errors=errors,
            )
            metric_name = binding.get("dora_metric")
            if not isinstance(metric_name, str) or metric_name not in DORA_TO_PRESTO_PHASE_MAP:
                errors.append(f"{b_prefix}.dora_metric inválido: {metric_name!r}.")
                continue
            seen_metrics.append(metric_name)

            expected_phase = DORA_TO_PRESTO_PHASE_MAP[metric_name].value
            if binding.get("presto_phase") != expected_phase:
                errors.append(
                    f"{b_prefix}.presto_phase inválido para '{metric_name}': "
                    f"esperado '{expected_phase}', obtido {binding.get('presto_phase')!r}."
                )

            b_adapter = binding.get("proxy_adapter")
            if not (isinstance(b_adapter, str) and active_valid and b_adapter in active):
                errors.append(f"{b_prefix}.proxy_adapter deve pertencer a active_proxy_adapters.")

            if origin_valid and binding.get("evidence_origin") != origin_raw:
                errors.append(
                    f"{b_prefix}.evidence_origin deve coincidir com {prefix}.evidence_origin."
                )

            if binding.get("is_proxy") is not True:
                errors.append(f"{b_prefix}.is_proxy deve ser True para adaptadores proxy PRESTO.")

            allow_claim = binding.get("allows_production_uptime_claim")
            if not isinstance(allow_claim, bool):
                errors.append(
                    f"{b_prefix}.allows_production_uptime_claim deve ser booleano estrito."
                )
            elif allow_claim:
                errors.append(
                    f"{b_prefix}.allows_production_uptime_claim não pode ser True "
                    "(trava anti-overclaim PRESTO)."
                )

            repos_obs = binding.get("repositories_observed")
            if not (_is_strict_int(repos_obs) and repos_obs >= 0):
                errors.append(
                    f"{b_prefix}.repositories_observed deve ser inteiro >= 0 não booleano."
                )

            wins_obs = binding.get("windows_observed")
            if (
                not isinstance(wins_obs, list)
                or not wins_obs
                or not all(
                    isinstance(w, str) and _WINDOW_KEY_PATTERN.fullmatch(w) for w in wins_obs
                )
            ):
                errors.append(
                    f"{b_prefix}.windows_observed deve ser lista não vazia de janelas no formato '<N>d'."
                )

        if sorted(seen_metrics) != sorted(CANONICAL_DORA_METRICS):
            errors.append(
                f"{prefix}.dora_metric_bindings deve cobrir exatamente {list(CANONICAL_DORA_METRICS)} sem duplicatas."
            )

    return errors
