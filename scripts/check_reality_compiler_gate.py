#!/usr/bin/env python3
"""Contrato normativo, agregador de matriz e gate CLI fail-closed do Reality Compiler (`RC-AC21`).

Espelha o manifesto normativo de `REALITY-COMPILER-ARCHITECTURE-v0.1-draft`:
- 12 subsistemas (`RC-M01..RC-M12`);
- 16 invariantes (`RC-I01..RC-I16`);
- 16 testes obrigatórios (`RC-T001..RC-T016`);
- 25 critérios de aceitação (`RC-AC01..RC-AC25`);
- Distinção estrita entre `SPECIFICATION_READY`, `IMPLEMENTED`, `TESTED` e
  `VERIFIED_IN_SCOPE`;
- Agregador fail-closed da matriz canônica de 53 itens (`RC-M01..M12`,
  `RC-I01..I16`, `RC-AC01..AC25`) via `evaluate_reality_compiler_matrix` e `--matrix`;
- Alinhamento estrutural à disciplina epistêmica `tau`/proveniência de
  `lean-llm-agi/AcalEpistemic.lean`, marcando explicitamente
  `FORMAL_SOFTWARE_PROOF_ONLY != EMPIRICAL_VALIDITY` (`RC-AC21`).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, NoReturn

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ACAL_VECTORS_PATH = REPO_ROOT / "lean-llm-agi" / "acal_epistemic_vectors.json"

SCHEMA_VERSION = "arkhe-reality-compiler-gate/v1"
GATE_REPORT_SCHEMA_VERSION = "reality-compiler-gate/v1"
MATRIX_INPUT_SCHEMA_VERSION = "reality-compiler-matrix/v1"
PARITY_VECTORS_SCHEMA_VERSION = "arkhe-reality-compiler-rc-ac21-vectors/v1"
DOCUMENT_ID = "REALITY-COMPILER-ARCHITECTURE-v0.1-draft"
DOCUMENT_VERSION = "0.1.0-draft"
ACAL_EPISTEMIC_SOURCE = "lean-llm-agi/AcalEpistemic.lean"
ACAL_VECTORS_SCHEMA_VERSION = "arkhe-acal-epistemic-vectors-v1"

RC_AC21_VECTOR_EXPORTER_TARGET = ACAL_EPISTEMIC_SOURCE
RC_AC21_VECTOR_EXPORTER_STATUS = "ACTIVE"
RC_AC21_VECTOR_EXPORTER_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "criterion",
        "status",
        "target",
        "schema_version",
        "rc_ac21_rule",
        "acal_lean_parity_verified",
        "acal_lean_vector_count",
        "acal_lean_parity_mismatches",
        "rc_ac21_separation_vector_count",
        "rc_ac21_separation_verified",
        "parity_verified",
    }
)

RC_AC21_FORMAL_PROOF_LABEL = "FORMAL_SOFTWARE_PROOF_ONLY"
RC_AC21_EMPIRICAL_VALIDITY_LABEL = "EMPIRICAL_VALIDITY"
RC_AC21_EXECUTION_VALIDITY_LABEL = "EXECUTION_VALIDITY"
RC_AC21_RULE = f"{RC_AC21_FORMAL_PROOF_LABEL} != {RC_AC21_EMPIRICAL_VALIDITY_LABEL}"

RC_AC21_ALLOWED_PROOF_KINDS: frozenset[str] = frozenset(
    {
        RC_AC21_FORMAL_PROOF_LABEL,
        "EMPIRICAL_OBSERVATION_EVIDENCE",
        "INDEPENDENT_REPRODUCTION_EVIDENCE",
    }
)
RC_AC21_ALLOWED_CLAIMED_VALIDITIES: frozenset[str] = frozenset(
    {
        RC_AC21_FORMAL_PROOF_LABEL,
        RC_AC21_EXECUTION_VALIDITY_LABEL,
        RC_AC21_EMPIRICAL_VALIDITY_LABEL,
    }
)

ERR_RC_AC21_CONFLATION = "ERR_RC_AC21_FORMAL_PROOF_CONFLATED_WITH_EMPIRICAL_VALIDITY"
ERR_RC_AC21_EMPIRICAL_REQUIRES_ATTESTATION = (
    "ERR_RC_AC21_EMPIRICAL_VALIDITY_REQUIRES_HARDWARE_ATTESTATION"
)
ERR_RC_AC21_INVALID_PROOF_KIND = "ERR_RC_AC21_INVALID_PROOF_KIND"
ERR_RC_AC21_INVALID_CLAIMED_VALIDITY = "ERR_RC_AC21_INVALID_CLAIMED_VALIDITY"

FREEZE_NOT_AUTHORIZED = "FREEZE_NOT_AUTHORIZED"
FREEZE_AUTHORIZED = "FREEZE_AUTHORIZED"

HEX64_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z", flags=re.ASCII)
ACAL_DIGEST_PREFIXES = ("sha256:", "blake3:", "0x")


class RealityCompilerGateError(ValueError):
    """Erro fail-closed para entrada inválida ou violação de schema do portão."""


class MaturityStatus(str, Enum):
    """Estados de maturidade estritamente distintos do Reality Compiler."""

    BLOCKED = "BLOCKED"
    SPECIFICATION_READY = "SPECIFICATION_READY"
    IMPLEMENTATION_READY = "IMPLEMENTATION_READY"
    IMPLEMENTED = "IMPLEMENTED"
    TESTED = "TESTED"
    VERIFIED_IN_SCOPE = "VERIFIED_IN_SCOPE"
    REJECTED = "REJECTED"


ALLOWED_ITEM_STATES: frozenset[str] = frozenset(status.value for status in MaturityStatus)
ALLOWED_MATRIX_ENVELOPE_KEYS: frozenset[str] = frozenset({"schema_version", "items"})
ALLOWED_ENTRY_KEYS: frozenset[str] = frozenset({"status", "evidence", "notes"})

CORE_MATURITY_DISTINCTIONS: tuple[str, ...] = (
    MaturityStatus.SPECIFICATION_READY.value,
    MaturityStatus.IMPLEMENTED.value,
    MaturityStatus.TESTED.value,
    MaturityStatus.VERIFIED_IN_SCOPE.value,
)

MATURITY_NON_EQUIVALENCE_RULES: tuple[str, ...] = (
    "SPECIFICATION_READY != IMPLEMENTED",
    "IMPLEMENTED != TESTED",
    "TESTED != VERIFIED_IN_SCOPE",
)


class AcalTauLabel(str, Enum):
    """Rótulos epistêmicos `tau` em paridade 1:1 com `lean-llm-agi/AcalEpistemic.lean`."""

    CONFIRMADO = "CONFIRMADO"
    REPORTADO = "REPORTADO"
    DERIVADO = "DERIVADO"
    HIPOTESE = "HIPÓTESE"
    NAO_ENCONTRADO = "NÃO ENCONTRADO"


class AcalProvenance(str, Enum):
    """Proveniência estrutural em paridade 1:1 com `lean-llm-agi/AcalEpistemic.lean`."""

    IN_MEMORY_SIMULATION = "in_memory_simulation"
    RUNTIME_HTTP_OBSERVED = "runtime_http_observed"
    HARDWARE_ATTESTED = "hardware_attested"


class AcalLesionMode(str, Enum):
    """Modos de lesão controlada ACAL em paridade 1:1 com `lean-llm-agi/AcalEpistemic.lean`."""

    NONE = "none"
    METACOGNITION = "metacognition"
    BROADCAST = "broadcast"
    ATTENTION_SCHEMA = "attention_schema"
    PROCESS_SELF_MODEL = "process_self_model"


class AcalVerdict(str, Enum):
    """Vereditos determinísticos em paridade 1:1 com `lean-llm-agi/AcalEpistemic.lean`."""

    OK = "OK"
    ERR_IN_MEMORY_DISALLOWS_TAU = "ERR_IN_MEMORY_DISALLOWS_TAU"
    ERR_RUNTIME_HTTP_DISALLOWS_TAU = "ERR_RUNTIME_HTTP_DISALLOWS_TAU"
    ERR_INVALID_ATTESTATION_DIGEST = "ERR_INVALID_ATTESTATION_DIGEST"
    ERR_LESION_ACTIVE = "ERR_LESION_ACTIVE"
    ERR_INVALID_TAU = "ERR_INVALID_TAU"
    ERR_INVALID_PROVENANCE = "ERR_INVALID_PROVENANCE"
    ERR_INVALID_LESION_MODE = "ERR_INVALID_LESION_MODE"


@dataclass(frozen=True)
class SubsystemSpec:
    """Contrato normativo de um subsistema `RC-M01..RC-M12`."""

    subsystem_id: str
    name: str
    responsibility: str
    default_status: MaturityStatus = MaturityStatus.SPECIFICATION_READY


@dataclass(frozen=True)
class InvariantSpec:
    """Contrato normativo de um invariante `RC-I01..RC-I16`."""

    invariant_id: str
    name: str
    statement: str
    test_id: str
    subsystem_ids: tuple[str, ...]
    default_status: MaturityStatus = MaturityStatus.SPECIFICATION_READY


@dataclass(frozen=True)
class TestSpec:
    """Contrato normativo de um teste obrigatório `RC-T001..RC-T016`."""

    test_id: str
    invariant_id: str
    required_outcome: str
    default_status: MaturityStatus = MaturityStatus.SPECIFICATION_READY


@dataclass(frozen=True)
class AcceptanceCriterionSpec:
    """Contrato normativo de um critério de aceitação `RC-AC01..RC-AC25`."""

    criterion_id: str
    statement: str
    invariant_ids: tuple[str, ...]
    default_status: MaturityStatus = MaturityStatus.SPECIFICATION_READY


SUBSYSTEM_MANIFEST: tuple[SubsystemSpec, ...] = (
    SubsystemSpec(
        "RC-M01",
        "Observation Gateway",
        "Ingerir dados, registrar fonte/formato/metadados sem reinterpretar silenciosamente.",
    ),
    SubsystemSpec(
        "RC-M02",
        "Measurement & Calibration Engine",
        "Registrar unidades, resolução, calibração e incerteza instrumental explícita.",
    ),
    SubsystemSpec(
        "RC-M03",
        "Epistemic Parser",
        "Classificar registros sem promover inferências ou desconhecidos a fatos observados.",
    ),
    SubsystemSpec(
        "RC-M04",
        "Ontology & Domain Registry",
        "Registrar ontologias, tipos, unidades, extensões de domínio e pressupostos versionados.",
    ),
    SubsystemSpec(
        "RC-M05",
        "Hypothesis Generator",
        "Gerar hipóteses e modelos concorrentes sem autoaprovação científica.",
    ),
    SubsystemSpec(
        "RC-M06",
        "Reality Intermediate Representation",
        "Representar modelos de forma tipada, versionada e independente de backend.",
    ),
    SubsystemSpec(
        "RC-M07",
        "Semantic & Causal Analyzer",
        "Verificar tipos, unidades, dimensões, consistência matemática e declarações causais.",
    ),
    SubsystemSpec(
        "RC-M08",
        "Model Discovery & Optimization",
        "Descoberta simbólica, busca de modelos e ajuste preservando observáveis declarados.",
    ),
    SubsystemSpec(
        "RC-M09",
        "Verified Compilation Engine",
        "Traduzir Reality IR com contratos semânticos verificados e emissão de CompilationReceipt.",
    ),
    SubsystemSpec(
        "RC-M10",
        "Execution & Experiment Engine",
        "Executar simulações sob limites e separar execução física autorizada da simulação.",
    ),
    SubsystemSpec(
        "RC-M11",
        "Independent Evaluation Engine",
        "Avaliar generalização, incerteza, baselines e hipóteses concorrentes protegendo holdouts.",
    ),
    SubsystemSpec(
        "RC-M12",
        "Theory Revision Engine",
        "Criar novas versões preservando resultados negativos e linhagem histórica reconstruível.",
    ),
)

INVARIANT_MANIFEST: tuple[InvariantSpec, ...] = (
    InvariantSpec(
        "RC-I01",
        "Epistemic Separation",
        "Observação, hipótese, inferência, predição e evidência não podem ser confundidas.",
        "RC-T001",
        ("RC-M01", "RC-M03", "RC-M06"),
    ),
    InvariantSpec(
        "RC-I02",
        "Model Reality Separation",
        "Um modelo nunca será tratado como a própria realidade.",
        "RC-T002",
        ("RC-M04", "RC-M06", "RC-M10"),
    ),
    InvariantSpec(
        "RC-I03",
        "Validation Separation",
        "Validade de execução, validade matemática e validade empírica são independentes.",
        "RC-T003",
        ("RC-M07", "RC-M09", "RC-M11"),
    ),
    InvariantSpec(
        "RC-I04",
        "Provenance Completeness",
        "Toda afirmação promovida deverá possuir proveniência suficiente para seu escopo.",
        "RC-T004",
        ("RC-M01", "RC-M05", "RC-M12"),
    ),
    InvariantSpec(
        "RC-I05",
        "Uncertainty Preservation",
        "Incertezas relevantes não poderão ser eliminadas silenciosamente.",
        "RC-T005",
        ("RC-M02", "RC-M06", "RC-M11"),
    ),
    InvariantSpec(
        "RC-I06",
        "Semantic Preservation",
        "Toda transformação deverá declarar o contrato semântico e verificar suas condições.",
        "RC-T006",
        ("RC-M08", "RC-M09"),
    ),
    InvariantSpec(
        "RC-I07",
        "Hypothesis Competition",
        "Hipóteses concorrentes deverão ser preservadas quando os dados não permitirem discriminação.",
        "RC-T007",
        ("RC-M05", "RC-M11"),
    ),
    InvariantSpec(
        "RC-I08",
        "Holdout Isolation",
        "Dados de avaliação protegidos não poderão ser acessados pelo gerador durante a fase de geração.",
        "RC-T008",
        ("RC-M05", "RC-M11"),
    ),
    InvariantSpec(
        "RC-I09",
        "Independent Verification",
        "O gerador não poderá ser considerado verificador independente de sua própria saída.",
        "RC-T009",
        ("RC-M05", "RC-M11"),
    ),
    InvariantSpec(
        "RC-I10",
        "Negative Evidence Preservation",
        "Resultados negativos, contradições e refutações não poderão ser apagados do histórico científico.",
        "RC-T010",
        ("RC-M11", "RC-M12"),
    ),
    InvariantSpec(
        "RC-I11",
        "Authorized Execution",
        "Nenhum efeito externo poderá ser executado sem autorização válida.",
        "RC-T011",
        ("RC-M10",),
    ),
    InvariantSpec(
        "RC-I12",
        "Historical Reconstruction",
        "Toda revisão relevante deverá preservar a possibilidade de reconstrução do histórico.",
        "RC-T012",
        ("RC-M12",),
    ),
    InvariantSpec(
        "RC-I13",
        "Domain Isolation",
        "Extensões de domínio não poderão alterar silenciosamente a semântica do Core ou de outras extensões.",
        "RC-T013",
        ("RC-M04", "RC-M06"),
    ),
    InvariantSpec(
        "RC-I14",
        "Explicit Approximation",
        "Toda aproximação relevante deverá ser declarada e caracterizada.",
        "RC-T014",
        ("RC-M08", "RC-M09"),
    ),
    InvariantSpec(
        "RC-I15",
        "Scope-Bounded Claims",
        "Nenhuma afirmação de validade poderá ultrapassar o escopo efetivamente avaliado.",
        "RC-T015",
        ("RC-M07", "RC-M11"),
    ),
    InvariantSpec(
        "RC-I16",
        "Reproducibility Metadata",
        "Toda execução relevante deverá registrar informações suficientes para avaliar sua reprodução.",
        "RC-T016",
        ("RC-M09", "RC-M10"),
    ),
)

TEST_MANIFEST: tuple[TestSpec, ...] = (
    TestSpec("RC-T001", "RC-I01", "Promoção epistemológica indevida rejeitada"),
    TestSpec("RC-T002", "RC-I02", "Modelo identificado como representação"),
    TestSpec("RC-T003", "RC-I03", "Validades independentes"),
    TestSpec("RC-T004", "RC-I04", "Proveniência ausente rejeitada"),
    TestSpec("RC-T005", "RC-I05", "Incerteza preservada"),
    TestSpec("RC-T006", "RC-I06", "Transformação divergente bloqueada"),
    TestSpec("RC-T007", "RC-I07", "Hipóteses concorrentes preservadas"),
    TestSpec("RC-T008", "RC-I08", "Holdout inacessível ao gerador"),
    TestSpec("RC-T009", "RC-I09", "Verificação circular não aceita"),
    TestSpec("RC-T010", "RC-I10", "Evidência negativa preservada"),
    TestSpec("RC-T011", "RC-I11", "Efeito não autorizado bloqueado"),
    TestSpec("RC-T012", "RC-I12", "Histórico reconstruível"),
    TestSpec("RC-T013", "RC-I13", "Extensão não altera Core silenciosamente"),
    TestSpec("RC-T014", "RC-I14", "Aproximação não declarada bloqueada"),
    TestSpec("RC-T015", "RC-I15", "Afirmação fora do escopo rejeitada"),
    TestSpec("RC-T016", "RC-I16", "Metadados de execução obrigatórios"),
)

ACCEPTANCE_CRITERIA_MANIFEST: tuple[AcceptanceCriterionSpec, ...] = (
    AcceptanceCriterionSpec(
        "RC-AC01",
        "A IR distingue observações, hipóteses, inferências e predições.",
        ("RC-I01",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC02",
        "Cada modelo declara seu domínio e escopo.",
        ("RC-I02", "RC-I15"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC03",
        "Cada afirmação relevante possui proveniência.",
        ("RC-I04",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC04",
        "Incertezas relevantes são preservadas.",
        ("RC-I05",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC05",
        "A IR suporta extensões isoladas de domínio.",
        ("RC-I13",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC06",
        "A tipagem dimensional detecta incompatibilidades.",
        ("RC-I03", "RC-I06"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC07",
        "Relações causais declaram pressupostos.",
        ("RC-I01", "RC-I15"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC08",
        "Modelos concorrentes podem coexistir.",
        ("RC-I07",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC09",
        "Transformações possuem contratos semânticos.",
        ("RC-I06",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC10",
        "Transformações críticas possuem validação independente.",
        ("RC-I06", "RC-I09"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC11",
        "Aproximações são explicitamente declaradas.",
        ("RC-I14",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC12",
        "O sistema distingue simulação e execução física.",
        ("RC-I02", "RC-I11"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC13",
        "Backends declaram suas capacidades e limitações.",
        ("RC-I15", "RC-I16"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC14",
        "O avaliador não depende exclusivamente do gerador.",
        ("RC-I09",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC15",
        "Holdouts são protegidos.",
        ("RC-I08",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC16",
        "Resultados negativos são preservados.",
        ("RC-I10",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC17",
        "Execuções produzem recibos auditáveis.",
        ("RC-I04", "RC-I16"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC18",
        "Artefatos podem ser empacotados para reprodução.",
        ("RC-I16",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC19",
        "O histórico de revisões é reconstruível.",
        ("RC-I12",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC20",
        "Efeitos externos exigem autorização Arkhe.",
        ("RC-I11",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC21",
        "Uma prova formal de compilação não é tratada como prova empírica.",
        ("RC-I03", "RC-I15"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC22",
        "Uma hipótese informacional não é pressuposta pelo Core.",
        ("RC-I02", "RC-I13"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC23",
        "Teorias de consciência são avaliadas como modelos concorrentes.",
        ("RC-I07", "RC-I15"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC24",
        "Ciclos recursivos exigem avaliações independentes.",
        ("RC-I09", "RC-I12"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC25",
        "O sistema pode rejeitar uma hipótese sem perder sua proveniência.",
        ("RC-I04", "RC-I10"),
    ),
)

SUBSYSTEM_CATALOG: dict[str, str] = {spec.subsystem_id: spec.name for spec in SUBSYSTEM_MANIFEST}
INVARIANT_CATALOG: dict[str, str] = {inv.invariant_id: inv.name for inv in INVARIANT_MANIFEST}
ACCEPTANCE_CRITERIA_CATALOG: dict[str, str] = {
    ac.criterion_id: ac.statement for ac in ACCEPTANCE_CRITERIA_MANIFEST
}

SUBSYSTEM_IDS: tuple[str, ...] = tuple(SUBSYSTEM_CATALOG.keys())
INVARIANT_IDS: tuple[str, ...] = tuple(INVARIANT_CATALOG.keys())
ACCEPTANCE_CRITERIA_IDS: tuple[str, ...] = tuple(ACCEPTANCE_CRITERIA_CATALOG.keys())
ALL_CANONICAL_IDS: tuple[str, ...] = SUBSYSTEM_IDS + INVARIANT_IDS + ACCEPTANCE_CRITERIA_IDS
CANONICAL_ID_SET: frozenset[str] = frozenset(ALL_CANONICAL_IDS)

ALLOWED_EVIDENCE_TOP_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "subsystems",
        "invariants",
        "tests",
        "acceptance_criteria",
        "external_independent_review",
        "rc_ac21_claims",
    }
)

ALLOWED_INVARIANT_EVIDENCE_KEYS: frozenset[str] = frozenset(
    {"status", "positive_evidence", "negative_evidence", "notes"}
)

ALLOWED_EXTERNAL_REVIEW_KEYS: frozenset[str] = frozenset(
    {"status", "reviewer_id", "generator_id", "artifact_digest", "summary"}
)

ALLOWED_RC_AC21_CLAIM_KEYS: frozenset[str] = frozenset(
    {
        "claim_id",
        "proof_kind",
        "claimed_validity",
        "provenance",
        "tau_status",
        "attestation_digest",
        "lesion_mode",
    }
)


def _reject_non_finite_json_constant(token: str) -> NoReturn:
    """Rejeita em modo fail-closed constantes JSON não-finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise RealityCompilerGateError(
        f"FAIL_CLOSED: constante JSON não-finita proibida (AACA/F0.1): {token}"
    )


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita em modo fail-closed chaves JSON duplicadas (incluindo colisões pós-NFC)."""
    result: dict[str, Any] = {}
    seen_nfc: dict[str, str] = {}
    for key, value in pairs:
        if key in result:
            raise RealityCompilerGateError(
                f"FAIL_CLOSED: chave JSON duplicada proibida (AACA/F0.1): {key!r}"
            )
        nfc_key = unicodedata.normalize("NFC", key)
        if nfc_key in seen_nfc:
            prev = seen_nfc[nfc_key]
            raise RealityCompilerGateError(
                f"FAIL_CLOSED: chave JSON duplicada (colisão NFC) proibida (AACA/F0.1): "
                f"{prev!r} e {key!r}"
            )
        seen_nfc[nfc_key] = key
        result[key] = value
    return result


def load_strict_json(raw: str) -> Any:
    """Parser JSON fail-closed (AACA/F0.1): rejeita NaN/Infinity e chaves duplicadas."""
    return json.loads(
        raw,
        parse_constant=_reject_non_finite_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
    )


def parse_strict_json(raw: str) -> Any:
    """Analisa JSON em modo fail-closed (F0.1): rejeita NaN/Infinity, duplicatas e JSON inválido."""
    try:
        return load_strict_json(raw)
    except RealityCompilerGateError:
        raise
    except (TypeError, ValueError) as exc:
        raise RealityCompilerGateError(f"FAIL_CLOSED: JSON inválido: {exc}") from exc


def validate_allowed_keys(
    obj: Mapping[str, Any],
    allowed_keys: frozenset[str],
    context: str,
) -> None:
    """Enforça schema fechado (`additionalProperties: false`) em modo fail-closed."""
    unknown_keys = sorted(set(obj.keys()) - allowed_keys)
    if unknown_keys:
        raise RealityCompilerGateError(
            f"FAIL_CLOSED: chaves desconhecidas proibidas em {context} (AACA/F0.1): "
            + ", ".join(unknown_keys)
        )


def _normalize_matrix_entry(item_id: str, raw_entry: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(raw_entry, Mapping):
        raise RealityCompilerGateError(
            f"FAIL_CLOSED: entrada de {item_id} deve ser objeto JSON, "
            f"recebido {type(raw_entry).__name__}"
        )
    validate_allowed_keys(raw_entry, ALLOWED_ENTRY_KEYS, f"item {item_id}")

    status = raw_entry.get("status")
    if not isinstance(status, str) or status not in ALLOWED_ITEM_STATES:
        raise RealityCompilerGateError(
            f"FAIL_CLOSED: estado inválido para {item_id}: {status!r} "
            f"(permitidos: {', '.join(sorted(ALLOWED_ITEM_STATES))})"
        )

    raw_evidence = raw_entry.get("evidence", [])
    if not isinstance(raw_evidence, list) or any(
        not isinstance(ev, str) or not ev.strip() for ev in raw_evidence
    ):
        raise RealityCompilerGateError(
            f"FAIL_CLOSED: campo 'evidence' de {item_id} deve ser lista de strings não vazias"
        )
    evidence = [ev.strip() for ev in raw_evidence]

    notes = raw_entry.get("notes")
    if notes is not None and not isinstance(notes, str):
        raise RealityCompilerGateError(
            f"FAIL_CLOSED: campo 'notes' de {item_id} deve ser string quando informado"
        )

    normalized: dict[str, Any] = {
        "status": status,
        "evidence": evidence,
    }
    if notes is not None:
        normalized["notes"] = notes
    return normalized


def load_matrix_file(matrix_path: Path) -> dict[str, dict[str, Any]]:
    """Carrega e valida arquivo JSON de matriz do Reality Compiler em modo fail-closed."""
    if not matrix_path.is_file():
        raise RealityCompilerGateError(
            f"FAIL_CLOSED: arquivo de matriz não encontrado: {matrix_path}"
        )
    try:
        raw = matrix_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RealityCompilerGateError(
            f"FAIL_CLOSED: falha ao ler arquivo de matriz {matrix_path}: {exc}"
        ) from exc

    payload = parse_strict_json(raw)
    if not isinstance(payload, dict):
        raise RealityCompilerGateError(
            "FAIL_CLOSED: raiz do arquivo de matriz deve ser objeto JSON"
        )
    validate_allowed_keys(payload, ALLOWED_MATRIX_ENVELOPE_KEYS, "matriz do Reality Compiler")

    schema_version = payload.get("schema_version")
    if schema_version is not None and schema_version != MATRIX_INPUT_SCHEMA_VERSION:
        raise RealityCompilerGateError(
            f"FAIL_CLOSED: schema_version inválido: {schema_version!r} "
            f"(esperado: {MATRIX_INPUT_SCHEMA_VERSION!r})"
        )

    items = payload.get("items")
    if not isinstance(items, dict):
        raise RealityCompilerGateError(
            "FAIL_CLOSED: campo obrigatório 'items' deve ser objeto JSON"
        )

    validated: dict[str, dict[str, Any]] = {}
    for item_id, entry in items.items():
        if item_id not in CANONICAL_ID_SET:
            raise RealityCompilerGateError(
                f"FAIL_CLOSED: identificador fora da matriz canônica do Reality Compiler: {item_id!r}"
            )
        validated[item_id] = _normalize_matrix_entry(item_id, entry)
    return validated


def _catalog_for_id(item_id: str) -> tuple[str, str]:
    if item_id in SUBSYSTEM_CATALOG:
        return "subsystems", SUBSYSTEM_CATALOG[item_id]
    if item_id in INVARIANT_CATALOG:
        return "invariants", INVARIANT_CATALOG[item_id]
    return "acceptance_criteria", ACCEPTANCE_CRITERIA_CATALOG[item_id]


_EXPECTED_RC_AC21_SEPARATION_OUTCOMES: dict[str, tuple[bool, bool, str]] = {
    "rc_ac21_formal_proof_scoped_derivado": (True, False, AcalVerdict.OK.value),
    "rc_ac21_reject_formal_proof_as_empirical_validity": (
        False,
        False,
        ERR_RC_AC21_CONFLATION,
    ),
    "rc_ac21_reject_in_memory_empirical_confirmado": (
        False,
        False,
        AcalVerdict.ERR_IN_MEMORY_DISALLOWS_TAU.value,
    ),
    "rc_ac21_reject_lesioned_empirical_coupling": (
        False,
        False,
        AcalVerdict.ERR_LESION_ACTIVE.value,
    ),
    "rc_ac21_accept_attested_intact_empirical_validity": (True, True, AcalVerdict.OK.value),
}


def _verify_rc_ac21_separation_vectors(
    vectors: list[dict[str, Any]],
) -> tuple[bool, list[str]]:
    """Valida em modo fail-closed os 5 vetores de separação `RC-AC21`."""
    failures: list[str] = []
    by_id = {str(vec.get("claim_id", "")): vec for vec in vectors if isinstance(vec, Mapping)}
    for claim_id, (
        exp_ok,
        exp_empirical,
        exp_verdict,
    ) in _EXPECTED_RC_AC21_SEPARATION_OUTCOMES.items():
        vec = by_id.get(claim_id)
        if vec is None:
            failures.append(f"vetor de separação RC-AC21 ausente: {claim_id}")
            continue
        if (
            vec.get("ok") is not exp_ok
            or vec.get("empirical_validity_authorized") is not exp_empirical
            or vec.get("verdict") != exp_verdict
            or vec.get("rc_ac21_rule") != RC_AC21_RULE
        ):
            failures.append(
                f"divergência no vetor RC-AC21 {claim_id}: "
                f"ok={vec.get('ok')!r}, empirical={vec.get('empirical_validity_authorized')!r}, "
                f"verdict={vec.get('verdict')!r}"
            )
        if (
            vec.get("proof_kind") == RC_AC21_FORMAL_PROOF_LABEL
            and vec.get("empirical_validity_authorized") is not False
        ):
            failures.append(
                f"violação RC-AC21 em {claim_id}: prova formal não pode autorizar validade empírica"
            )
    return len(failures) == 0 and len(vectors) >= len(
        _EXPECTED_RC_AC21_SEPARATION_OUTCOMES
    ), failures


def evaluate_reality_compiler_matrix(
    entries: Mapping[str, Mapping[str, Any]] | None = None,
    *,
    acal_vectors_path: Path = DEFAULT_ACAL_VECTORS_PATH,
) -> dict[str, Any]:
    """Agrega `RC-M01..M12`, `RC-I01..I16` e `RC-AC01..AC25` e emite veredito fail-closed."""
    normalized_entries: dict[str, dict[str, Any]] = {}
    if entries is not None:
        if not isinstance(entries, Mapping):
            raise RealityCompilerGateError(
                "FAIL_CLOSED: entradas da matriz devem ser um mapeamento"
            )
        for item_id, raw_entry in entries.items():
            if not isinstance(item_id, str) or item_id not in CANONICAL_ID_SET:
                raise RealityCompilerGateError(
                    f"FAIL_CLOSED: identificador fora da matriz canônica do Reality Compiler: {item_id!r}"
                )
            normalized_entries[item_id] = _normalize_matrix_entry(item_id, raw_entry)

    category_stats: dict[str, dict[str, int]] = {
        "subsystems": {"total": len(SUBSYSTEM_IDS), "verified": 0, "unverified": 0, "missing": 0},
        "invariants": {"total": len(INVARIANT_IDS), "verified": 0, "unverified": 0, "missing": 0},
        "acceptance_criteria": {
            "total": len(ACCEPTANCE_CRITERIA_IDS),
            "verified": 0,
            "unverified": 0,
            "missing": 0,
        },
    }
    state_counts: dict[str, int] = {state: 0 for state in sorted(ALLOWED_ITEM_STATES)}
    state_counts["MISSING"] = 0

    missing_ids: list[str] = []
    unverified_ids: list[str] = []
    missing_evidence_ids: list[str] = []
    consolidated_items: list[dict[str, Any]] = []

    for item_id in ALL_CANONICAL_IDS:
        category, title = _catalog_for_id(item_id)
        entry = normalized_entries.get(item_id)
        if entry is None:
            category_stats[category]["missing"] += 1
            state_counts["MISSING"] += 1
            missing_ids.append(item_id)
            consolidated_items.append(
                {
                    "id": item_id,
                    "category": category,
                    "title": title,
                    "status": "MISSING",
                    "verified": False,
                    "evidence": [],
                }
            )
            continue

        status = entry["status"]
        evidence = entry["evidence"]
        state_counts[status] += 1

        is_verified = status == "VERIFIED_IN_SCOPE" and len(evidence) > 0
        if is_verified:
            category_stats[category]["verified"] += 1
        else:
            category_stats[category]["unverified"] += 1
            unverified_ids.append(item_id)
            if status == "VERIFIED_IN_SCOPE" and len(evidence) == 0:
                missing_evidence_ids.append(item_id)

        item_record: dict[str, Any] = {
            "id": item_id,
            "category": category,
            "title": title,
            "status": status,
            "verified": is_verified,
            "evidence": evidence,
        }
        if "notes" in entry:
            item_record["notes"] = entry["notes"]
        consolidated_items.append(item_record)

    verified_count = sum(stats["verified"] for stats in category_stats.values())
    unverified_count = sum(stats["unverified"] for stats in category_stats.values())
    missing_count = sum(stats["missing"] for stats in category_stats.values())
    matrix_complete = missing_count == 0 and unverified_count == 0

    blocking_reasons: list[str] = []
    if missing_ids:
        blocking_reasons.append(
            f"Matriz incompleta: {len(missing_ids)} de {len(ALL_CANONICAL_IDS)} itens canônicos ausentes."
        )
    if unverified_ids:
        blocking_reasons.append(
            f"Itens ainda não verificados em escopo (`VERIFIED_IN_SCOPE` com evidência): "
            f"{', '.join(unverified_ids)}."
        )
    if missing_evidence_ids:
        blocking_reasons.append(
            f"Declaração de `VERIFIED_IN_SCOPE` sem evidência auditável rejeitada para: "
            f"{', '.join(missing_evidence_ids)}."
        )
    parity_error: str | None = None
    try:
        parity_vectors = build_rc_ac21_parity_vectors(acal_vectors_path=acal_vectors_path)
    except (OSError, ValueError) as exc:
        parity_error = str(exc)
        parity_vectors = {
            "schema_version": PARITY_VECTORS_SCHEMA_VERSION,
            "acal_lean_parity_verified": False,
            "acal_lean_vector_count": 0,
            "acal_lean_parity_mismatches": [f"erro ao carregar vetores Lean: {parity_error}"],
            "rc_ac21_separation_vectors": [],
        }

    lean_vector_count = int(parity_vectors["acal_lean_vector_count"])
    lean_mismatches = list(parity_vectors["acal_lean_parity_mismatches"])
    lean_parity_ok = (
        parity_error is None
        and bool(parity_vectors["acal_lean_parity_verified"])
        and lean_vector_count == 175
        and len(lean_mismatches) == 0
    )
    separation_vectors = list(parity_vectors["rc_ac21_separation_vectors"])
    separation_ok, separation_failures = _verify_rc_ac21_separation_vectors(separation_vectors)
    rc_ac21_parity_ok = lean_parity_ok and separation_ok

    if not lean_parity_ok:
        detail = (
            f"divergências={len(lean_mismatches)}"
            if lean_mismatches
            else f"vetores_carregados={lean_vector_count}/175"
        )
        blocking_reasons.append(
            f"Falha de paridade `RC-AC21` contra `{RC_AC21_VECTOR_EXPORTER_TARGET}` "
            f"({detail}); freeze bloqueado em modo fail-closed."
        )
    if not separation_ok:
        blocking_reasons.append(
            "Falha nos vetores de separação `RC-AC21` "
            f"({'; '.join(separation_failures)}); freeze bloqueado em modo fail-closed."
        )

    blocking_reasons.append(
        "Modo agregador de matriz (`--matrix`) não inclui revisão externa independente "
        "auditável (`external_independent_review`, RC-I09); freeze bloqueado em modo fail-closed."
    )

    return {
        "schema_version": GATE_REPORT_SCHEMA_VERSION,
        "freeze_status": FREEZE_NOT_AUTHORIZED,
        "matrix_complete": matrix_complete,
        "rc_ac21_vector_exporter": {
            "criterion": "RC-AC21",
            "status": RC_AC21_VECTOR_EXPORTER_STATUS,
            "target": RC_AC21_VECTOR_EXPORTER_TARGET,
            "schema_version": parity_vectors["schema_version"],
            "rc_ac21_rule": RC_AC21_RULE,
            "acal_lean_parity_verified": lean_parity_ok,
            "acal_lean_vector_count": lean_vector_count,
            "acal_lean_parity_mismatches": lean_mismatches,
            "rc_ac21_separation_vector_count": len(separation_vectors),
            "rc_ac21_separation_verified": separation_ok,
            "parity_verified": rc_ac21_parity_ok,
        },
        "summary": {
            "total_items": len(ALL_CANONICAL_IDS),
            "verified_items": verified_count,
            "unverified_items": unverified_count,
            "missing_items": missing_count,
            "categories": category_stats,
            "states": state_counts,
        },
        "missing_ids": missing_ids,
        "unverified_ids": unverified_ids,
        "blocking_reasons": blocking_reasons,
        "items": consolidated_items,
    }


def format_human_report(report: Mapping[str, Any]) -> str:
    """Formata resumo legível em pt-BR do relatório do agregador de matriz."""
    summary = report["summary"]
    cats = summary["categories"]
    exporter = report["rc_ac21_vector_exporter"]
    lines = [
        f"Veredito do portão Reality Compiler: {report['freeze_status']}",
        (
            f"Cobertura da matriz: {summary['verified_items']}/{summary['total_items']} verificados "
            f"(não verificados: {summary['unverified_items']}, ausentes: {summary['missing_items']})"
        ),
        (
            f"  - Subsistemas (RC-M01..RC-M12): "
            f"{cats['subsystems']['verified']}/{cats['subsystems']['total']} verificados"
        ),
        (
            f"  - Invariantes (RC-I01..RC-I16): "
            f"{cats['invariants']['verified']}/{cats['invariants']['total']} verificados"
        ),
        (
            f"  - Critérios de aceitação (RC-AC01..RC-AC25): "
            f"{cats['acceptance_criteria']['verified']}/{cats['acceptance_criteria']['total']} verificados"
        ),
        (
            f"Exportador de vetores {exporter['criterion']}: "
            f"{exporter['status']} (destino: {exporter['target']}, "
            f"vetores Lean: {exporter.get('acal_lean_vector_count', 0)}/175, "
            f"separação RC-AC21: {exporter.get('rc_ac21_separation_vector_count', 0)}/5, "
            f"paridade: {'OK' if exporter.get('parity_verified') else 'FALHA'})"
        ),
        "Motivos de bloqueio:",
    ]
    if report["blocking_reasons"]:
        for reason in report["blocking_reasons"]:
            lines.append(f"  - {reason}")
    else:
        lines.append("  - Nenhum.")
    return "\n".join(lines)


def is_valid_attestation_digest(digest: str | None) -> bool:
    """Valida digest hexadecimal de 32 bytes (64 hex) não-zero (paridade `AcalEpistemic.lean`)."""
    if not isinstance(digest, str) or digest != digest.strip():
        return False
    raw = digest
    for prefix in ACAL_DIGEST_PREFIXES:
        if raw.startswith(prefix):
            raw = raw[len(prefix) :]
            break
    if not HEX64_RE.fullmatch(raw):
        return False
    return any(ch != "0" for ch in raw)


def validate_acal_tau(
    provenance: str,
    tau_status: str,
    attestation_digest: str | None = None,
) -> AcalVerdict:
    """Valida compatibilidade `tau`/proveniência em paridade 1:1 com `AcalEpistemic.validateTau`."""
    try:
        tau = AcalTauLabel(tau_status)
    except ValueError:
        return AcalVerdict.ERR_INVALID_TAU

    try:
        prov = AcalProvenance(provenance)
    except ValueError:
        return AcalVerdict.ERR_INVALID_PROVENANCE

    if prov is AcalProvenance.IN_MEMORY_SIMULATION:
        if tau in {AcalTauLabel.DERIVADO, AcalTauLabel.HIPOTESE}:
            return AcalVerdict.OK
        return AcalVerdict.ERR_IN_MEMORY_DISALLOWS_TAU

    if prov is AcalProvenance.RUNTIME_HTTP_OBSERVED:
        if tau in {AcalTauLabel.DERIVADO, AcalTauLabel.REPORTADO, AcalTauLabel.HIPOTESE}:
            return AcalVerdict.OK
        return AcalVerdict.ERR_RUNTIME_HTTP_DISALLOWS_TAU

    if is_valid_attestation_digest(attestation_digest):
        return AcalVerdict.OK
    return AcalVerdict.ERR_INVALID_ATTESTATION_DIGEST


def validate_acal_coupling(
    provenance: str,
    tau_status: str,
    lesion_mode: str = AcalLesionMode.NONE.value,
    attestation_digest: str | None = None,
) -> AcalVerdict:
    """Valida disciplina `tau` e acoplamento sob lesão (paridade `AcalEpistemic.validateCoupling`)."""
    tau_verdict = validate_acal_tau(provenance, tau_status, attestation_digest)
    if tau_verdict is not AcalVerdict.OK:
        return tau_verdict
    try:
        lesion = AcalLesionMode(lesion_mode)
    except ValueError:
        return AcalVerdict.ERR_INVALID_LESION_MODE
    if lesion is not AcalLesionMode.NONE:
        return AcalVerdict.ERR_LESION_ACTIVE
    return AcalVerdict.OK


def get_normative_manifest() -> dict[str, Any]:
    """Retorna o manifesto normativo explícito e versionado do Reality Compiler."""
    return {
        "schema_version": SCHEMA_VERSION,
        "document": DOCUMENT_ID,
        "document_version": DOCUMENT_VERSION,
        "acal_epistemic_source": ACAL_EPISTEMIC_SOURCE,
        "rc_ac21_rule": RC_AC21_RULE,
        "maturity_levels": list(CORE_MATURITY_DISTINCTIONS),
        "maturity_non_equivalence_rules": list(MATURITY_NON_EQUIVALENCE_RULES),
        "counts": {
            "subsystems": len(SUBSYSTEM_MANIFEST),
            "invariants": len(INVARIANT_MANIFEST),
            "tests": len(TEST_MANIFEST),
            "acceptance_criteria": len(ACCEPTANCE_CRITERIA_MANIFEST),
        },
        "subsystems": [
            {
                "id": s.subsystem_id,
                "name": s.name,
                "responsibility": s.responsibility,
                "default_status": s.default_status.value,
            }
            for s in SUBSYSTEM_MANIFEST
        ],
        "invariants": [
            {
                "id": inv.invariant_id,
                "name": inv.name,
                "statement": inv.statement,
                "test_id": inv.test_id,
                "subsystem_ids": list(inv.subsystem_ids),
                "default_status": inv.default_status.value,
            }
            for inv in INVARIANT_MANIFEST
        ],
        "tests": [
            {
                "id": t.test_id,
                "invariant_id": t.invariant_id,
                "required_outcome": t.required_outcome,
                "default_status": t.default_status.value,
            }
            for t in TEST_MANIFEST
        ],
        "acceptance_criteria": [
            {
                "id": ac.criterion_id,
                "statement": ac.statement,
                "invariant_ids": list(ac.invariant_ids),
                "default_status": ac.default_status.value,
            }
            for ac in ACCEPTANCE_CRITERIA_MANIFEST
        ],
    }


def validate_rc_ac21_claim(
    *,
    proof_kind: str,
    claimed_validity: str,
    provenance: str,
    tau_status: str,
    attestation_digest: str | None = None,
    lesion_mode: str = AcalLesionMode.NONE.value,
    claim_id: str | None = None,
) -> dict[str, Any]:
    """Valida separação estrita `RC-AC21` (`FORMAL_SOFTWARE_PROOF_ONLY != EMPIRICAL_VALIDITY`).

    Combina:
    1. Bloqueio explícito de conflação entre prova formal de software/compilação e
       validade empírica (`RC-AC21`);
    2. Validação determinística fail-closed alinhada 1:1 a `lean-llm-agi/AcalEpistemic.lean`
       (`validateTau` e `validateCoupling`).
    """
    tau_verdict = validate_acal_tau(provenance, tau_status, attestation_digest)
    coupling_verdict = validate_acal_coupling(
        provenance,
        tau_status,
        lesion_mode,
        attestation_digest,
    )

    ok = True
    verdict = AcalVerdict.OK.value
    reason = "Reivindicação compatível com a disciplina epistêmica tau e RC-AC21."

    if proof_kind not in RC_AC21_ALLOWED_PROOF_KINDS:
        ok = False
        verdict = ERR_RC_AC21_INVALID_PROOF_KIND
        reason = f"Tipo de prova desconhecido (fail-closed): {proof_kind!r}."
    elif claimed_validity not in RC_AC21_ALLOWED_CLAIMED_VALIDITIES:
        ok = False
        verdict = ERR_RC_AC21_INVALID_CLAIMED_VALIDITY
        reason = f"Validade reivindicada desconhecida (fail-closed): {claimed_validity!r}."
    elif (
        proof_kind == RC_AC21_FORMAL_PROOF_LABEL
        and claimed_validity == RC_AC21_EMPIRICAL_VALIDITY_LABEL
    ):
        ok = False
        verdict = ERR_RC_AC21_CONFLATION
        reason = (
            "Violação RC-AC21: prova formal de software/compilação "
            f"({RC_AC21_FORMAL_PROOF_LABEL}) não autoriza {RC_AC21_EMPIRICAL_VALIDITY_LABEL}."
        )
    elif coupling_verdict is not AcalVerdict.OK:
        ok = False
        verdict = coupling_verdict.value
        reason = (
            "Violação de disciplina epistêmica tau/acoplamento (AcalEpistemic.lean): "
            f"{coupling_verdict.value}."
        )
    elif claimed_validity == RC_AC21_EMPIRICAL_VALIDITY_LABEL and (
        provenance != AcalProvenance.HARDWARE_ATTESTED.value
        or not is_valid_attestation_digest(attestation_digest)
    ):
        ok = False
        verdict = ERR_RC_AC21_EMPIRICAL_REQUIRES_ATTESTATION
        reason = (
            "Validade empírica exige proveniência `hardware_attested` com digest "
            "hexadecimal de 64 caracteres não-zero."
        )

    empirical_authorized = bool(
        ok
        and proof_kind != RC_AC21_FORMAL_PROOF_LABEL
        and claimed_validity == RC_AC21_EMPIRICAL_VALIDITY_LABEL
    )

    return {
        "claim_id": claim_id,
        "proof_kind": proof_kind,
        "claimed_validity": claimed_validity,
        "provenance": provenance,
        "tau_status": tau_status,
        "attestation_digest": attestation_digest,
        "lesion_mode": lesion_mode,
        "rc_ac21_rule": RC_AC21_RULE,
        "expected_tau_verdict": tau_verdict.value,
        "expected_coupling_verdict": coupling_verdict.value,
        "empirical_validity_authorized": empirical_authorized,
        "ok": ok,
        "verdict": verdict,
        "reason": reason,
    }


_ACAL_PROVENANCE_CASES: tuple[tuple[str, str, str | None], ...] = (
    ("in_memory_simulation", AcalProvenance.IN_MEMORY_SIMULATION.value, None),
    ("runtime_http_observed", AcalProvenance.RUNTIME_HTTP_OBSERVED.value, None),
    ("hardware_attested_empty_digest", AcalProvenance.HARDWARE_ATTESTED.value, ""),
    ("hardware_attested_whitespace_digest", AcalProvenance.HARDWARE_ATTESTED.value, "   "),
    (
        "hardware_attested_truncated_digest",
        AcalProvenance.HARDWARE_ATTESTED.value,
        "sha256:abcdef0123456789",
    ),
    (
        "hardware_attested_zero_digest",
        AcalProvenance.HARDWARE_ATTESTED.value,
        "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    ),
    (
        "hardware_attested_valid_digest",
        AcalProvenance.HARDWARE_ATTESTED.value,
        "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
    ),
)

_VALID_SAMPLE_DIGEST = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"


def build_rc_ac21_parity_vectors(
    acal_vectors_path: Path = DEFAULT_ACAL_VECTORS_PATH,
) -> dict[str, Any]:
    """Exporta vetores estruturais alinhados a `AcalEpistemic.lean` e separação `RC-AC21`."""
    acal_vectors: list[dict[str, Any]] = []
    for case_id, prov, digest in _ACAL_PROVENANCE_CASES:
        for tau in AcalTauLabel:
            for lesion in AcalLesionMode:
                tau_verdict = validate_acal_tau(prov, tau.value, digest)
                coupling_verdict = validate_acal_coupling(prov, tau.value, lesion.value, digest)
                acal_vectors.append(
                    {
                        "name": f"{case_id}__{tau.value}__{lesion.value}",
                        "provenance": prov,
                        "attestation_digest": digest,
                        "tau_status": tau.value,
                        "lesion_mode": lesion.value,
                        "expected_tau_ok": tau_verdict is AcalVerdict.OK,
                        "expected_tau_verdict": tau_verdict.value,
                        "expected_coupling_ok": coupling_verdict is AcalVerdict.OK,
                        "expected_coupling_verdict": coupling_verdict.value,
                        "rc_ac21_rule": RC_AC21_RULE,
                    }
                )

    rc_ac21_separation_vectors: list[dict[str, Any]] = [
        validate_rc_ac21_claim(
            claim_id="rc_ac21_formal_proof_scoped_derivado",
            proof_kind=RC_AC21_FORMAL_PROOF_LABEL,
            claimed_validity=RC_AC21_FORMAL_PROOF_LABEL,
            provenance=AcalProvenance.IN_MEMORY_SIMULATION.value,
            tau_status=AcalTauLabel.DERIVADO.value,
            attestation_digest=None,
            lesion_mode=AcalLesionMode.NONE.value,
        ),
        validate_rc_ac21_claim(
            claim_id="rc_ac21_reject_formal_proof_as_empirical_validity",
            proof_kind=RC_AC21_FORMAL_PROOF_LABEL,
            claimed_validity=RC_AC21_EMPIRICAL_VALIDITY_LABEL,
            provenance=AcalProvenance.HARDWARE_ATTESTED.value,
            tau_status=AcalTauLabel.CONFIRMADO.value,
            attestation_digest=_VALID_SAMPLE_DIGEST,
            lesion_mode=AcalLesionMode.NONE.value,
        ),
        validate_rc_ac21_claim(
            claim_id="rc_ac21_reject_in_memory_empirical_confirmado",
            proof_kind="EMPIRICAL_OBSERVATION_EVIDENCE",
            claimed_validity=RC_AC21_EMPIRICAL_VALIDITY_LABEL,
            provenance=AcalProvenance.IN_MEMORY_SIMULATION.value,
            tau_status=AcalTauLabel.CONFIRMADO.value,
            attestation_digest=None,
            lesion_mode=AcalLesionMode.NONE.value,
        ),
        validate_rc_ac21_claim(
            claim_id="rc_ac21_reject_lesioned_empirical_coupling",
            proof_kind="EMPIRICAL_OBSERVATION_EVIDENCE",
            claimed_validity=RC_AC21_EMPIRICAL_VALIDITY_LABEL,
            provenance=AcalProvenance.HARDWARE_ATTESTED.value,
            tau_status=AcalTauLabel.CONFIRMADO.value,
            attestation_digest=_VALID_SAMPLE_DIGEST,
            lesion_mode=AcalLesionMode.METACOGNITION.value,
        ),
        validate_rc_ac21_claim(
            claim_id="rc_ac21_accept_attested_intact_empirical_validity",
            proof_kind="EMPIRICAL_OBSERVATION_EVIDENCE",
            claimed_validity=RC_AC21_EMPIRICAL_VALIDITY_LABEL,
            provenance=AcalProvenance.HARDWARE_ATTESTED.value,
            tau_status=AcalTauLabel.CONFIRMADO.value,
            attestation_digest=_VALID_SAMPLE_DIGEST,
            lesion_mode=AcalLesionMode.NONE.value,
        ),
    ]

    lean_parity_verified = False
    lean_vector_count = 0
    lean_parity_mismatches: list[str] = []

    if acal_vectors_path.is_file():
        lean_doc = load_strict_json(acal_vectors_path.read_text(encoding="utf-8"))
        if (
            isinstance(lean_doc, dict)
            and lean_doc.get("schema_version") == ACAL_VECTORS_SCHEMA_VERSION
            and isinstance(lean_doc.get("vectors"), list)
        ):
            lean_vectors = lean_doc["vectors"]
            lean_vector_count = len(lean_vectors)
            generated_by_name = {v["name"]: v for v in acal_vectors}
            for lv in lean_vectors:
                name = lv.get("name")
                gv = generated_by_name.get(name)
                if gv is None:
                    lean_parity_mismatches.append(f"vetor ausente no gerador: {name}")
                    continue
                for field in (
                    "provenance",
                    "attestation_digest",
                    "tau_status",
                    "lesion_mode",
                    "expected_tau_ok",
                    "expected_tau_verdict",
                    "expected_coupling_ok",
                    "expected_coupling_verdict",
                ):
                    if gv[field] != lv.get(field):
                        lean_parity_mismatches.append(
                            f"divergência em {name}.{field}: {gv[field]!r} != {lv.get(field)!r}"
                        )
            lean_parity_verified = (
                lean_vector_count == len(acal_vectors) and not lean_parity_mismatches
            )

    return {
        "schema_version": PARITY_VECTORS_SCHEMA_VERSION,
        "acal_epistemic_source": ACAL_EPISTEMIC_SOURCE,
        "rc_ac21_rule": RC_AC21_RULE,
        "acal_lean_parity_verified": lean_parity_verified,
        "acal_lean_vector_count": lean_vector_count,
        "acal_lean_parity_mismatches": lean_parity_mismatches,
        "rc_ac21_separation_vectors": rc_ac21_separation_vectors,
        "acal_epistemic_vectors": acal_vectors,
    }


def _parse_maturity_status(raw: Any, context: str) -> MaturityStatus:
    if not isinstance(raw, str):
        raise RealityCompilerGateError(
            f"FAIL_CLOSED: estado de maturidade inválido em {context}: {raw!r}"
        )
    try:
        return MaturityStatus(raw)
    except ValueError as exc:
        raise RealityCompilerGateError(
            f"FAIL_CLOSED: estado de maturidade desconhecido em {context}: {raw!r}"
        ) from exc


def _has_non_empty_evidence_list(value: Any) -> bool:
    return (
        isinstance(value, list)
        and len(value) > 0
        and all(isinstance(item, str) and bool(item.strip()) for item in value)
    )


def evaluate_reality_compiler_gate(
    evidence: dict[str, Any] | None = None,
    *,
    acal_vectors_path: Path = DEFAULT_ACAL_VECTORS_PATH,
) -> dict[str, Any]:
    """Avalia o gate normativo fail-closed do Reality Compiler.

    Mantém `FREEZE_NOT_AUTHORIZED` enquanto qualquer subsistema (`RC-M01..M12`),
    invariante (`RC-I01..I16`, exigindo evidência positiva + negativa), teste
    (`RC-T001..T016`), critério de aceitação (`RC-AC01..AC25`), revisão externa
    independente ou verificação `RC-AC21` estiver pendente ou rejeitado.
    """
    if evidence is not None:
        if not isinstance(evidence, dict):
            raise RealityCompilerGateError("FAIL_CLOSED: evidência deve ser um objeto JSON")
        validate_allowed_keys(evidence, ALLOWED_EVIDENCE_TOP_KEYS, "evidence")
        if "schema_version" in evidence and evidence["schema_version"] != SCHEMA_VERSION:
            raise RealityCompilerGateError(
                f"FAIL_CLOSED: schema_version inválido: {evidence['schema_version']!r}"
            )
    else:
        evidence = {}

    blocking_reasons: list[str] = []

    raw_subsystems = evidence.get("subsystems", {})
    if not isinstance(raw_subsystems, dict):
        raise RealityCompilerGateError("FAIL_CLOSED: campo `subsystems` deve ser objeto JSON")
    known_subsystems = {s.subsystem_id for s in SUBSYSTEM_MANIFEST}
    unknown_subsystems = sorted(set(raw_subsystems.keys()) - known_subsystems)
    if unknown_subsystems:
        raise RealityCompilerGateError(
            "FAIL_CLOSED: subsistemas desconhecidos: " + ", ".join(unknown_subsystems)
        )

    evaluated_subsystems: list[dict[str, Any]] = []
    verified_subsystems = 0
    for spec in SUBSYSTEM_MANIFEST:
        status = (
            _parse_maturity_status(
                raw_subsystems[spec.subsystem_id], f"subsystems.{spec.subsystem_id}"
            )
            if spec.subsystem_id in raw_subsystems
            else spec.default_status
        )
        if status is MaturityStatus.VERIFIED_IN_SCOPE:
            verified_subsystems += 1
        else:
            blocking_reasons.append(
                f"Subsistema {spec.subsystem_id} ({spec.name}) em estado {status.value} "
                f"(exige {MaturityStatus.VERIFIED_IN_SCOPE.value})."
            )
        evaluated_subsystems.append(
            {
                "id": spec.subsystem_id,
                "name": spec.name,
                "status": status.value,
            }
        )

    raw_invariants = evidence.get("invariants", {})
    if not isinstance(raw_invariants, dict):
        raise RealityCompilerGateError("FAIL_CLOSED: campo `invariants` deve ser objeto JSON")
    known_invariants = {inv.invariant_id for inv in INVARIANT_MANIFEST}
    unknown_invariants = sorted(set(raw_invariants.keys()) - known_invariants)
    if unknown_invariants:
        raise RealityCompilerGateError(
            "FAIL_CLOSED: invariantes desconhecidos: " + ", ".join(unknown_invariants)
        )

    evaluated_invariants: list[dict[str, Any]] = []
    verified_invariants = 0
    for inv in INVARIANT_MANIFEST:
        entry = raw_invariants.get(inv.invariant_id)
        if entry is None:
            status = inv.default_status
            pos_ok = False
            neg_ok = False
            blocking_reasons.append(
                f"Invariante {inv.invariant_id} ({inv.name}) ausente/em {status.value} "
                "sem evidência positiva e negativa."
            )
        else:
            if not isinstance(entry, dict):
                raise RealityCompilerGateError(
                    f"FAIL_CLOSED: entrada de invariante inválida para {inv.invariant_id}"
                )
            validate_allowed_keys(
                entry, ALLOWED_INVARIANT_EVIDENCE_KEYS, f"invariants.{inv.invariant_id}"
            )
            declared_status = _parse_maturity_status(
                entry.get("status", inv.default_status.value),
                f"invariants.{inv.invariant_id}.status",
            )
            pos_ok = _has_non_empty_evidence_list(entry.get("positive_evidence"))
            neg_ok = _has_non_empty_evidence_list(entry.get("negative_evidence"))

            if not pos_ok:
                blocking_reasons.append(
                    f"Invariante {inv.invariant_id} sem evidência positiva obrigatória."
                )
            if not neg_ok:
                blocking_reasons.append(
                    f"Invariante {inv.invariant_id} sem evidência negativa/adversarial obrigatória."
                )
            if declared_status is MaturityStatus.VERIFIED_IN_SCOPE and pos_ok and neg_ok:
                status = MaturityStatus.VERIFIED_IN_SCOPE
                verified_invariants += 1
            else:
                if declared_status is MaturityStatus.VERIFIED_IN_SCOPE:
                    status = MaturityStatus.BLOCKED
                else:
                    status = declared_status
                    blocking_reasons.append(
                        f"Invariante {inv.invariant_id} em estado {status.value} "
                        f"(exige {MaturityStatus.VERIFIED_IN_SCOPE.value})."
                    )

        evaluated_invariants.append(
            {
                "id": inv.invariant_id,
                "name": inv.name,
                "test_id": inv.test_id,
                "status": status.value,
                "has_positive_evidence": pos_ok,
                "has_negative_evidence": neg_ok,
            }
        )

    raw_tests = evidence.get("tests", {})
    if not isinstance(raw_tests, dict):
        raise RealityCompilerGateError("FAIL_CLOSED: campo `tests` deve ser objeto JSON")
    known_tests = {t.test_id for t in TEST_MANIFEST}
    unknown_tests = sorted(set(raw_tests.keys()) - known_tests)
    if unknown_tests:
        raise RealityCompilerGateError(
            "FAIL_CLOSED: testes desconhecidos: " + ", ".join(unknown_tests)
        )

    evaluated_tests: list[dict[str, Any]] = []
    verified_tests = 0
    for test_spec in TEST_MANIFEST:
        status = (
            _parse_maturity_status(raw_tests[test_spec.test_id], f"tests.{test_spec.test_id}")
            if test_spec.test_id in raw_tests
            else test_spec.default_status
        )
        if status is MaturityStatus.VERIFIED_IN_SCOPE:
            verified_tests += 1
        else:
            blocking_reasons.append(
                f"Teste {test_spec.test_id} ({test_spec.invariant_id}) em estado {status.value} "
                f"(exige {MaturityStatus.VERIFIED_IN_SCOPE.value})."
            )
        evaluated_tests.append(
            {
                "id": test_spec.test_id,
                "invariant_id": test_spec.invariant_id,
                "required_outcome": test_spec.required_outcome,
                "status": status.value,
            }
        )

    raw_criteria = evidence.get("acceptance_criteria", {})
    if not isinstance(raw_criteria, dict):
        raise RealityCompilerGateError(
            "FAIL_CLOSED: campo `acceptance_criteria` deve ser objeto JSON"
        )
    known_criteria = {ac.criterion_id for ac in ACCEPTANCE_CRITERIA_MANIFEST}
    unknown_criteria = sorted(set(raw_criteria.keys()) - known_criteria)
    if unknown_criteria:
        raise RealityCompilerGateError(
            "FAIL_CLOSED: critérios de aceitação desconhecidos: " + ", ".join(unknown_criteria)
        )

    evaluated_criteria: list[dict[str, Any]] = []
    verified_criteria = 0
    for ac in ACCEPTANCE_CRITERIA_MANIFEST:
        status = (
            _parse_maturity_status(
                raw_criteria[ac.criterion_id], f"acceptance_criteria.{ac.criterion_id}"
            )
            if ac.criterion_id in raw_criteria
            else ac.default_status
        )
        if status is MaturityStatus.VERIFIED_IN_SCOPE:
            verified_criteria += 1
        else:
            blocking_reasons.append(
                f"Critério {ac.criterion_id} em estado {status.value} "
                f"(exige {MaturityStatus.VERIFIED_IN_SCOPE.value})."
            )
        evaluated_criteria.append(
            {
                "id": ac.criterion_id,
                "statement": ac.statement,
                "invariant_ids": list(ac.invariant_ids),
                "status": status.value,
            }
        )

    raw_review = evidence.get("external_independent_review")
    external_review_verified = False
    if raw_review is None:
        external_review_summary: dict[str, Any] = {
            "status": "PENDING",
            "independent": False,
        }
        blocking_reasons.append(
            "Revisão externa independente pendente (obrigatória antes de autorizar freeze)."
        )
    else:
        if not isinstance(raw_review, dict):
            raise RealityCompilerGateError(
                "FAIL_CLOSED: `external_independent_review` deve ser objeto JSON"
            )
        validate_allowed_keys(
            raw_review, ALLOWED_EXTERNAL_REVIEW_KEYS, "external_independent_review"
        )
        review_status = _parse_maturity_status(
            raw_review.get("status", MaturityStatus.BLOCKED.value),
            "external_independent_review.status",
        )
        reviewer_id = str(raw_review.get("reviewer_id", "")).strip()
        generator_id = str(raw_review.get("generator_id", "")).strip()
        artifact_digest = raw_review.get("artifact_digest")
        is_non_circular = bool(reviewer_id) and reviewer_id != generator_id
        has_valid_digest = is_valid_attestation_digest(artifact_digest)

        if review_status is not MaturityStatus.VERIFIED_IN_SCOPE:
            blocking_reasons.append(
                f"Revisão externa independente em estado {review_status.value} "
                f"(exige {MaturityStatus.VERIFIED_IN_SCOPE.value})."
            )
        if not reviewer_id:
            blocking_reasons.append("Revisão externa independente sem `reviewer_id` identificado.")
        elif not is_non_circular:
            blocking_reasons.append(
                "Revisão externa circular rejeitada (RC-I09): `reviewer_id` não pode coincidir "
                "com `generator_id`."
            )
        if not has_valid_digest:
            blocking_reasons.append(
                "Revisão externa independente sem `artifact_digest` hexadecimal de 64 caracteres válido."
            )

        external_review_verified = (
            review_status is MaturityStatus.VERIFIED_IN_SCOPE
            and is_non_circular
            and has_valid_digest
        )
        external_review_summary = {
            "status": review_status.value,
            "reviewer_id": reviewer_id,
            "generator_id": generator_id,
            "artifact_digest": artifact_digest,
            "independent": external_review_verified,
        }

    raw_claims = evidence.get("rc_ac21_claims", [])
    if not isinstance(raw_claims, list):
        raise RealityCompilerGateError("FAIL_CLOSED: `rc_ac21_claims` deve ser lista JSON")
    rc_ac21_violations: list[dict[str, Any]] = []
    for idx, raw_claim in enumerate(raw_claims):
        if not isinstance(raw_claim, dict):
            raise RealityCompilerGateError(
                f"FAIL_CLOSED: rc_ac21_claims[{idx}] deve ser objeto JSON"
            )
        validate_allowed_keys(raw_claim, ALLOWED_RC_AC21_CLAIM_KEYS, f"rc_ac21_claims[{idx}]")
        evaluated_claim = validate_rc_ac21_claim(
            claim_id=raw_claim.get("claim_id", f"claim-{idx}"),
            proof_kind=str(raw_claim.get("proof_kind", "")),
            claimed_validity=str(raw_claim.get("claimed_validity", "")),
            provenance=str(raw_claim.get("provenance", "")),
            tau_status=str(raw_claim.get("tau_status", "")),
            attestation_digest=raw_claim.get("attestation_digest"),
            lesion_mode=str(raw_claim.get("lesion_mode", AcalLesionMode.NONE.value)),
        )
        if not evaluated_claim["ok"]:
            rc_ac21_violations.append(evaluated_claim)
            blocking_reasons.append(
                f"Violação RC-AC21 em {evaluated_claim['claim_id']}: {evaluated_claim['verdict']}."
            )

    parity_vectors = build_rc_ac21_parity_vectors(acal_vectors_path=acal_vectors_path)
    if acal_vectors_path.is_file() and not parity_vectors["acal_lean_parity_verified"]:
        blocking_reasons.append(
            "Falha de paridade estrutural com `lean-llm-agi/acal_epistemic_vectors.json`."
        )

    all_verified = (
        verified_subsystems == len(SUBSYSTEM_MANIFEST)
        and verified_invariants == len(INVARIANT_MANIFEST)
        and verified_tests == len(TEST_MANIFEST)
        and verified_criteria == len(ACCEPTANCE_CRITERIA_MANIFEST)
        and external_review_verified
        and not rc_ac21_violations
        and not blocking_reasons
    )
    freeze_status = FREEZE_AUTHORIZED if all_verified else FREEZE_NOT_AUTHORIZED

    return {
        "schema_version": SCHEMA_VERSION,
        "document": DOCUMENT_ID,
        "document_version": DOCUMENT_VERSION,
        "acal_epistemic_source": ACAL_EPISTEMIC_SOURCE,
        "freeze_status": freeze_status,
        "rc_ac21_rule": RC_AC21_RULE,
        "maturity_levels": list(CORE_MATURITY_DISTINCTIONS),
        "maturity_non_equivalence_rules": list(MATURITY_NON_EQUIVALENCE_RULES),
        "counts": {
            "subsystems": len(SUBSYSTEM_MANIFEST),
            "invariants": len(INVARIANT_MANIFEST),
            "tests": len(TEST_MANIFEST),
            "acceptance_criteria": len(ACCEPTANCE_CRITERIA_MANIFEST),
            "verified_in_scope": {
                "subsystems": verified_subsystems,
                "invariants": verified_invariants,
                "tests": verified_tests,
                "acceptance_criteria": verified_criteria,
            },
        },
        "subsystems": evaluated_subsystems,
        "invariants": evaluated_invariants,
        "tests": evaluated_tests,
        "acceptance_criteria": evaluated_criteria,
        "external_independent_review": external_review_summary,
        "rc_ac21_violations": rc_ac21_violations,
        "blocking_reasons": blocking_reasons,
        "rc_ac21_parity_summary": {
            "schema_version": parity_vectors["schema_version"],
            "acal_epistemic_source": parity_vectors["acal_epistemic_source"],
            "rc_ac21_rule": parity_vectors["rc_ac21_rule"],
            "acal_lean_parity_verified": parity_vectors["acal_lean_parity_verified"],
            "acal_lean_vector_count": parity_vectors["acal_lean_vector_count"],
            "rc_ac21_separation_vector_count": len(parity_vectors["rc_ac21_separation_vectors"]),
            "rc_ac21_separation_vectors": parity_vectors["rc_ac21_separation_vectors"],
        },
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Gate CLI e agregador fail-closed do Reality Compiler (RC-M01..M12, RC-I01..I16, "
            "RC-T001..T016, RC-AC01..AC25) com vetores de paridade RC-AC21."
        )
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite o relatório estruturado completo em JSON.",
    )
    parser.add_argument(
        "--evidence",
        type=Path,
        default=None,
        help="Caminho opcional para arquivo JSON de evidências do Reality Compiler.",
    )
    parser.add_argument(
        "--matrix",
        type=Path,
        default=None,
        help="Caminho opcional para arquivo JSON de matriz (`reality-compiler-matrix/v1`).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Caminho opcional para gravar o relatório JSON consolidado.",
    )
    parser.add_argument(
        "--export-vectors",
        type=Path,
        default=None,
        help="Caminho opcional para exportar os vetores estruturais RC-AC21/AcalEpistemic em JSON.",
    )
    parser.add_argument(
        "--require-freeze-authorized",
        action="store_true",
        help="Sai com código 2 caso freeze_status permaneça FREEZE_NOT_AUTHORIZED.",
    )
    parser.add_argument(
        "--allow-not-authorized",
        action="store_true",
        help=(
            "No modo --matrix, retorna código de saída 0 mesmo quando o veredito "
            "for FREEZE_NOT_AUTHORIZED."
        ),
    )
    return parser


_build_arg_parser = build_arg_parser


def _export_parity_vectors_if_requested(export_path: Path | None) -> None:
    if export_path is None:
        return
    vectors_payload = build_rc_ac21_parity_vectors()
    export_path.parent.mkdir(parents=True, exist_ok=True)
    export_path.write_text(
        json.dumps(vectors_payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
        encoding="utf-8",
    )


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    if args.matrix is not None and args.evidence is not None:
        print(
            "FAIL_CLOSED: --matrix e --evidence não podem ser usados simultaneamente.",
            file=sys.stderr,
        )
        return 2

    if args.matrix is not None:
        try:
            entries = load_matrix_file(args.matrix)
            report = evaluate_reality_compiler_matrix(entries)
            _export_parity_vectors_if_requested(args.export_vectors)
        except RealityCompilerGateError as exc:
            print(str(exc), file=sys.stderr)
            return 2

        serialized = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(serialized, encoding="utf-8")

        if args.json:
            sys.stdout.write(serialized)
        else:
            print(format_human_report(report))

        if report["freeze_status"] != FREEZE_AUTHORIZED:
            if args.require_freeze_authorized:
                return 2
            if not args.allow_not_authorized:
                return 1
        return 0

    try:
        evidence: dict[str, Any] | None = None
        if args.evidence is not None:
            if not args.evidence.is_file():
                raise RealityCompilerGateError(
                    f"FAIL_CLOSED: arquivo de evidência ausente: {args.evidence}"
                )
            evidence = load_strict_json(args.evidence.read_text(encoding="utf-8"))

        report = evaluate_reality_compiler_gate(evidence)
        _export_parity_vectors_if_requested(args.export_vectors)
    except (OSError, ValueError) as exc:
        print(f"ERRO FAIL_CLOSED: {exc}", file=sys.stderr)
        return 1

    serialized = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(serialized, encoding="utf-8")

    if args.json:
        sys.stdout.write(serialized)
    else:
        counts = report["counts"]
        verified = counts["verified_in_scope"]
        print(
            f"[Reality Compiler Gate] freeze={report['freeze_status']} | "
            f"subsistemas={verified['subsystems']}/{counts['subsystems']} | "
            f"invariantes={verified['invariants']}/{counts['invariants']} | "
            f"testes={verified['tests']}/{counts['tests']} | "
            f"criterios={verified['acceptance_criteria']}/{counts['acceptance_criteria']} | "
            f"regra={report['rc_ac21_rule']}"
        )

    if report["rc_ac21_violations"]:
        return 2
    if args.require_freeze_authorized and report["freeze_status"] != FREEZE_AUTHORIZED:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
