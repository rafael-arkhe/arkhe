#!/usr/bin/env python3
"""Contrato normativo e gate CLI fail-closed do Reality Compiler (`RC-AC21`).

Espelha o manifesto normativo de `REALITY-COMPILER-ARCHITECTURE-v0.1-draft`:
- 12 subsistemas (`RC-M01..RC-M12`);
- 16 invariantes (`RC-I01..RC-I16`);
- 16 testes obrigatórios (`RC-T001..RC-T016`);
- 25 critérios de aceitação (`RC-AC01..RC-AC25`);
- Distinção estrita entre `SPECIFICATION_READY`, `IMPLEMENTED`, `TESTED` e
  `VERIFIED_IN_SCOPE`;
- Alinhamento estrutural à disciplina epistêmica `tau`/proveniência de
  `lean-llm-agi/AcalEpistemic.lean`, marcando explicitamente
  `FORMAL_SOFTWARE_PROOF_ONLY != EMPIRICAL_VALIDITY` (`RC-AC21`).
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass
from enum import Enum
from typing import Any, NoReturn

SCHEMA_VERSION = "arkhe-reality-compiler-gate/v1"
DOCUMENT_ID = "REALITY-COMPILER-ARCHITECTURE-v0.1-draft"
DOCUMENT_VERSION = "0.1.0-draft"
ACAL_EPISTEMIC_SOURCE = "lean-llm-agi/AcalEpistemic.lean"
ACAL_VECTORS_SCHEMA_VERSION = "arkhe-acal-epistemic-vectors-v1"

RC_AC21_FORMAL_PROOF_LABEL = "FORMAL_SOFTWARE_PROOF_ONLY"
RC_AC21_EMPIRICAL_VALIDITY_LABEL = "EMPIRICAL_VALIDITY"
RC_AC21_RULE = f"{RC_AC21_FORMAL_PROOF_LABEL} != {RC_AC21_EMPIRICAL_VALIDITY_LABEL}"

FREEZE_NOT_AUTHORIZED = "FREEZE_NOT_AUTHORIZED"
FREEZE_AUTHORIZED = "FREEZE_AUTHORIZED"

HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
ACAL_DIGEST_PREFIXES = ("sha256:", "blake3:", "0x")


class MaturityStatus(str, Enum):
    """Estados de maturidade estritamente distintos do Reality Compiler."""

    BLOCKED = "BLOCKED"
    SPECIFICATION_READY = "SPECIFICATION_READY"
    IMPLEMENTATION_READY = "IMPLEMENTATION_READY"
    IMPLEMENTED = "IMPLEMENTED"
    TESTED = "TESTED"
    VERIFIED_IN_SCOPE = "VERIFIED_IN_SCOPE"
    REJECTED = "REJECTED"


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
    raise ValueError(f"FAIL_CLOSED: constante JSON não-finita proibida (AACA/F0.1): {token}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita em modo fail-closed chaves JSON duplicadas (incluindo colisões pós-NFC)."""
    result: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        nfc_key = unicodedata.normalize("NFC", key)
        if key in result or nfc_key in seen_nfc:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada proibida (AACA/F0.1): {key!r}")
        seen_nfc.add(nfc_key)
        result[key] = value
    return result


def load_strict_json(raw: str) -> Any:
    """Parser JSON fail-closed (AACA/F0.1): rejeita NaN/Infinity e chaves duplicadas."""
    return json.loads(
        raw,
        parse_constant=_reject_non_finite_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
    )


def validate_allowed_keys(
    obj: dict[str, Any],
    allowed_keys: frozenset[str],
    context: str,
) -> None:
    """Enforça schema fechado (`additionalProperties: false`) em modo fail-closed."""
    unknown_keys = sorted(set(obj.keys()) - allowed_keys)
    if unknown_keys:
        raise ValueError(
            f"FAIL_CLOSED: chaves desconhecidas proibidas em {context} (AACA/F0.1): "
            + ", ".join(unknown_keys)
        )


def is_valid_attestation_digest(digest: str | None) -> bool:
    """Valida digest hexadecimal de 32 bytes (64 hex) não-zero (paridade `AcalEpistemic.lean`)."""
    if not isinstance(digest, str):
        return False
    trimmed = digest.strip()
    for prefix in ACAL_DIGEST_PREFIXES:
        if trimmed.startswith(prefix):
            trimmed = trimmed[len(prefix) :]
            break
    if not HEX64_RE.match(trimmed):
        return False
    return any(ch != "0" for ch in trimmed)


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
