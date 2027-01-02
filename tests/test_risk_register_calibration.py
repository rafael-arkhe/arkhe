"""Validador de schema fechado, calibração probabilística, Brier Score e paridade do registro de riscos.

Garante que `governance/risk-register.v1.json`, `ARKHE-RISK-REGISTER-v1.1.md` e o validador
`tools/scripts/check_risk_register_calibration.py` operam em modo fail-closed: substituem
probabilidades verbais não calibradas por probabilidades numéricas em `[0.01, 0.99]`,
intervalos de confiança, critérios verificáveis de resolução (`resolution_criteria`),
prazos (`due_date`), desfechos/estados (`outcome`/`Estado`) e Brier Score determinístico,
mantendo paridade determinística entre o JSON canônico e o Markdown.
"""

from __future__ import annotations

import copy
import datetime
import json
import math
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "tools" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_risk_register_calibration as validator  # noqa: E402

RISK_REGISTER_JSON_PATH = REPO_ROOT / "governance" / "risk-register.v1.json"
RISK_REGISTER_MD_PATH = REPO_ROOT / "ARKHE-RISK-REGISTER-v1.1.md"
REAL_REGISTER_PATH = RISK_REGISTER_MD_PATH
VALIDATOR_SCRIPT = SCRIPTS_DIR / "check_risk_register_calibration.py"

PROBABILITY_MIN = 0.01
PROBABILITY_MAX = 0.99
BRIER_TOLERANCE = 1e-9

ALLOWED_IMPACTS = frozenset({"Baixo", "Médio", "Alto"})
FORBIDDEN_CRITERIA_PLACEHOLDERS = frozenset({"tbd", "n/a", "na", "todo", "pendente", "-"})
RISK_ID_RE = re.compile(r"^R[1-9][0-9]*$")
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
ISO_DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
VERBAL_TABLE_ROW_RE = validator.VERBAL_TABLE_ROW_RE
render_risk_register_markdown = validator.render_risk_register_markdown
validate_markdown_parity = validator.validate_markdown_parity

RISK_REGISTER_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "Arkhe Calibrated Risk Register v1",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version",
        "document_id",
        "title",
        "subtitle",
        "seal",
        "source_markdown",
        "calibration_policy",
        "risks",
        "revision_notes",
    ],
    "properties": {
        "schema_version": {"type": "string", "pattern": SEMVER_RE.pattern},
        "document_id": {"type": "string", "minLength": 1},
        "title": {"type": "string", "minLength": 1},
        "subtitle": {"type": "string", "minLength": 1},
        "seal": {"type": "string", "minLength": 1},
        "source_markdown": {"type": "string", "const": "ARKHE-RISK-REGISTER-v1.1.md"},
        "calibration_policy": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "probability_min",
                "probability_max",
                "brier_formula",
                "verbal_probabilities_allowed",
            ],
            "properties": {
                "probability_min": {"type": "number", "const": PROBABILITY_MIN},
                "probability_max": {"type": "number", "const": PROBABILITY_MAX},
                "brier_formula": {"type": "string", "const": "(probability - outcome)^2"},
                "verbal_probabilities_allowed": {"type": "boolean", "const": False},
            },
        },
        "risks": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "id",
                    "risk",
                    "probability",
                    "confidence_interval",
                    "impact",
                    "mitigation",
                    "owner",
                    "resolution_criteria",
                    "due_date",
                    "outcome",
                    "brier_score",
                ],
                "properties": {
                    "id": {"type": "string", "pattern": RISK_ID_RE.pattern},
                    "risk": {"type": "string", "minLength": 5},
                    "probability": {
                        "type": "number",
                        "minimum": PROBABILITY_MIN,
                        "maximum": PROBABILITY_MAX,
                    },
                    "confidence_interval": {
                        "type": "array",
                        "minItems": 2,
                        "maxItems": 2,
                        "items": {
                            "type": "number",
                            "minimum": PROBABILITY_MIN,
                            "maximum": PROBABILITY_MAX,
                        },
                    },
                    "impact": {"type": "string", "enum": sorted(ALLOWED_IMPACTS)},
                    "mitigation": {"type": "string", "minLength": 5},
                    "owner": {"type": "string", "minLength": 2},
                    "resolution_criteria": {"type": "string", "minLength": 10},
                    "due_date": {"type": "string", "pattern": ISO_DATE_RE.pattern},
                    "outcome": {"type": ["integer", "null"], "enum": [None, 0, 1]},
                    "brier_score": {
                        "type": ["number", "null"],
                        "minimum": 0.0,
                        "maximum": 1.0,
                    },
                },
            },
        },
        "revision_notes": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["id", "note"],
                "properties": {
                    "id": {"type": "string", "pattern": RISK_ID_RE.pattern},
                    "note": {"type": "string", "minLength": 5},
                },
            },
        },
    },
}


def _is_finite_number(value: Any) -> bool:
    """Retorna True somente para int/float finito e não booleano."""
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _check_closed_object_keys(
    obj: dict[str, Any],
    required_keys: set[str],
    context: str,
    errors: list[str],
) -> None:
    """Enforça chaves obrigatórias e `additionalProperties: false` em modo fail-closed."""
    actual_keys = set(obj.keys())
    missing = sorted(required_keys - actual_keys)
    extra = sorted(actual_keys - required_keys)
    if missing:
        errors.append(f"{context}: campos obrigatórios ausentes: {missing}")
    if extra:
        errors.append(
            f"{context}: propriedades extras proibidas (additionalProperties=false): {extra}"
        )


def compute_brier_score(probability: float, outcome: int) -> float:
    """Calcula o Brier Score `(probability - outcome)^2` validando domínio estrito."""
    if not _is_finite_number(probability) or not (
        PROBABILITY_MIN <= probability <= PROBABILITY_MAX
    ):
        raise ValueError(
            f"Probabilidade fora do intervalo calibrado [{PROBABILITY_MIN}, {PROBABILITY_MAX}]: {probability!r}"
        )
    if isinstance(outcome, bool) or outcome not in (0, 1):
        raise ValueError(f"Desfecho (outcome) deve ser 0 ou 1, recebido: {outcome!r}")
    return round((float(probability) - float(outcome)) ** 2, 12)


def compute_mean_brier_score(risks: list[dict[str, Any]]) -> float | None:
    """Retorna o Brier Score médio dos riscos já resolvidos, ou None se nenhum estiver resolvido."""
    scores = [
        compute_brier_score(entry["probability"], entry["outcome"])
        for entry in risks
        if entry.get("outcome") is not None
    ]
    if not scores:
        return None
    return round(sum(scores) / len(scores), 12)


def validate_risk_register(
    payload: Any,
    *,
    as_of: datetime.date | None = None,
) -> list[str]:
    """Valida o contrato JSON fechado, limites de calibração, prazos e consistência de Brier Score."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["raiz: documento deve ser um objeto JSON"]

    root_required = set(RISK_REGISTER_SCHEMA["required"])
    _check_closed_object_keys(payload, root_required, "raiz", errors)

    schema_version = payload.get("schema_version")
    if not isinstance(schema_version, str) or not SEMVER_RE.match(schema_version):
        errors.append(f"raiz.schema_version inválido: {schema_version!r}")

    for field in ("document_id", "title", "subtitle", "seal"):
        val = payload.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"raiz.{field} deve ser string não vazia")

    if payload.get("source_markdown") != "ARKHE-RISK-REGISTER-v1.1.md":
        errors.append(f"raiz.source_markdown inválido: {payload.get('source_markdown')!r}")

    # Validar calibration_policy (schema fechado)
    policy = payload.get("calibration_policy")
    if not isinstance(policy, dict):
        errors.append("raiz.calibration_policy deve ser objeto")
    else:
        policy_required = set(RISK_REGISTER_SCHEMA["properties"]["calibration_policy"]["required"])
        _check_closed_object_keys(policy, policy_required, "calibration_policy", errors)
        if policy.get("probability_min") != PROBABILITY_MIN or isinstance(
            policy.get("probability_min"), bool
        ):
            errors.append(f"calibration_policy.probability_min deve ser {PROBABILITY_MIN}")
        if policy.get("probability_max") != PROBABILITY_MAX or isinstance(
            policy.get("probability_max"), bool
        ):
            errors.append(f"calibration_policy.probability_max deve ser {PROBABILITY_MAX}")
        if policy.get("brier_formula") != "(probability - outcome)^2":
            errors.append("calibration_policy.brier_formula deve ser '(probability - outcome)^2'")
        if policy.get("verbal_probabilities_allowed") is not False:
            errors.append("calibration_policy.verbal_probabilities_allowed deve ser false")

    # Validar risks
    risks = payload.get("risks")
    risk_required = set(RISK_REGISTER_SCHEMA["properties"]["risks"]["items"]["required"])
    seen_ids: set[str] = set()
    if not isinstance(risks, list) or not risks:
        errors.append("raiz.risks deve ser lista não vazia")
    else:
        for idx, entry in enumerate(risks):
            ctx = f"risks[{idx}]"
            if not isinstance(entry, dict):
                errors.append(f"{ctx}: entrada deve ser objeto")
                continue

            _check_closed_object_keys(entry, risk_required, ctx, errors)

            risk_id = entry.get("id")
            if not isinstance(risk_id, str) or not RISK_ID_RE.match(risk_id):
                errors.append(f"{ctx}.id inválido: {risk_id!r}")
            elif risk_id in seen_ids:
                errors.append(f"{ctx}.id duplicado: {risk_id!r}")
            else:
                seen_ids.add(risk_id)

            for text_field, min_len in (("risk", 5), ("mitigation", 5), ("owner", 2)):
                val = entry.get(text_field)
                if not isinstance(val, str) or len(val.strip()) < min_len:
                    errors.append(f"{ctx}.{text_field} deve ser string com >= {min_len} caracteres")

            if entry.get("impact") not in ALLOWED_IMPACTS:
                errors.append(f"{ctx}.impact inválido: {entry.get('impact')!r}")

            # Probabilidade numérica estrita em [0.01, 0.99]
            prob = entry.get("probability")
            prob_valid = _is_finite_number(prob) and (PROBABILITY_MIN <= prob <= PROBABILITY_MAX)
            if not prob_valid:
                errors.append(
                    f"{ctx}.probability deve ser número finito em [{PROBABILITY_MIN}, {PROBABILITY_MAX}], "
                    f"recebido: {prob!r}"
                )

            # Intervalo de confiança calibrável [low, high]
            ci = entry.get("confidence_interval")
            if (
                not isinstance(ci, list)
                or len(ci) != 2
                or not _is_finite_number(ci[0])
                or not _is_finite_number(ci[1])
            ):
                errors.append(f"{ctx}.confidence_interval deve ser par numérico [low, high]")
            else:
                low, high = float(ci[0]), float(ci[1])
                if not (PROBABILITY_MIN <= low < high <= PROBABILITY_MAX):
                    errors.append(
                        f"{ctx}.confidence_interval fora dos limites ou degenerado: {ci!r}"
                    )
                elif prob_valid and not (low <= float(prob) <= high):
                    errors.append(
                        f"{ctx}.probability ({prob}) fora do confidence_interval ({ci!r})"
                    )

            # Critério verificável de resolução
            criteria = entry.get("resolution_criteria")
            if (
                not isinstance(criteria, str)
                or len(criteria.strip()) < 10
                or criteria.strip().lower() in FORBIDDEN_CRITERIA_PLACEHOLDERS
            ):
                errors.append(
                    f"{ctx}.resolution_criteria deve conter critério verificável (>= 10 caracteres)"
                )

            # Prazo ISO-8601
            due_date = entry.get("due_date")
            parsed_due_date: datetime.date | None = None
            if not isinstance(due_date, str) or not ISO_DATE_RE.match(due_date):
                errors.append(f"{ctx}.due_date deve estar no formato ISO YYYY-MM-DD: {due_date!r}")
            else:
                try:
                    parsed_due_date = datetime.date.fromisoformat(due_date)
                except ValueError:
                    errors.append(f"{ctx}.due_date não é uma data calendário válida: {due_date!r}")

            # Desfecho e Brier Score
            outcome = entry.get("outcome")
            brier = entry.get("brier_score")
            if outcome is None:
                if brier is not None:
                    errors.append(
                        f"{ctx}.brier_score deve ser null enquanto outcome for null (recebido {brier!r})"
                    )
                if as_of is not None and parsed_due_date is not None and parsed_due_date < as_of:
                    errors.append(
                        f"{ctx}: risco aberto vencido (due_date={due_date} < as_of={as_of.isoformat()}) "
                        "sem desfecho registrado (outcome=null)"
                    )
            elif isinstance(outcome, bool) or outcome not in (0, 1):
                errors.append(f"{ctx}.outcome deve ser null, 0 ou 1 (recebido {outcome!r})")
            else:
                if not _is_finite_number(brier) or not (0.0 <= float(brier) <= 1.0):
                    errors.append(
                        f"{ctx}.brier_score deve ser número em [0.0, 1.0] quando outcome={outcome}: {brier!r}"
                    )
                elif prob_valid:
                    expected_brier = compute_brier_score(float(prob), int(outcome))
                    if abs(float(brier) - expected_brier) > BRIER_TOLERANCE:
                        errors.append(
                            f"{ctx}.brier_score divergente: esperado {expected_brier}, recebido {brier}"
                        )

    # Validar revision_notes
    notes = payload.get("revision_notes")
    note_required = set(RISK_REGISTER_SCHEMA["properties"]["revision_notes"]["items"]["required"])
    if not isinstance(notes, list):
        errors.append("raiz.revision_notes deve ser lista")
    else:
        for idx, note_item in enumerate(notes):
            ctx = f"revision_notes[{idx}]"
            if not isinstance(note_item, dict):
                errors.append(f"{ctx}: item deve ser objeto")
                continue
            _check_closed_object_keys(note_item, note_required, ctx, errors)
            note_id = note_item.get("id")
            if not isinstance(note_id, str) or not RISK_ID_RE.match(note_id):
                errors.append(f"{ctx}.id inválido: {note_id!r}")
            elif seen_ids and note_id not in seen_ids:
                errors.append(f"{ctx}.id referencia risco inexistente: {note_id!r}")
            note_text = note_item.get("note")
            if not isinstance(note_text, str) or len(note_text.strip()) < 5:
                errors.append(f"{ctx}.note deve ser string com >= 5 caracteres")

    return errors


def _load_production_register() -> dict[str, Any]:
    return json.loads(RISK_REGISTER_JSON_PATH.read_text(encoding="utf-8"))


def test_risk_register_json_rejects_uncalibrated_entries() -> None:
    """Teste consumidor (Guardrail #1): rejeita probabilidades verbais, limites extremos,
    critérios ausentes, propriedades extras e Brier Score adulterado em modo fail-closed.
    """
    base = _load_production_register()
    assert validate_risk_register(base) == []

    # 1) Probabilidades verbais legadas ("Alta", "Média", "Baixa", "Alta (se não documentado)")
    for verbal in ("Alta", "Média", "Baixa", "Alta (se não documentado)"):
        bad = copy.deepcopy(base)
        bad["risks"][0]["probability"] = verbal
        errors = validate_risk_register(bad)
        assert any("probability" in err for err in errors), f"Esperava rejeição para {verbal!r}"

    # 2) Probabilidades numéricas fora de [0.01, 0.99], NaN, infinito ou booleano
    for invalid_prob in (0.0, 1.0, 0.009, 0.991, -0.1, 1.5, float("nan"), float("inf"), True):
        bad = copy.deepcopy(base)
        bad["risks"][0]["probability"] = invalid_prob
        errors = validate_risk_register(bad)
        assert any("probability" in err for err in errors), (
            f"Esperava rejeição para probabilidade inválida {invalid_prob!r}"
        )

    # 3) Intervalo de confiança que não contém a probabilidade ou extrapola [0.01, 0.99]
    bad_ci_unbracketed = copy.deepcopy(base)
    bad_ci_unbracketed["risks"][0]["confidence_interval"] = [0.7, 0.85]
    assert any("confidence_interval" in err for err in validate_risk_register(bad_ci_unbracketed))

    bad_ci_bounds = copy.deepcopy(base)
    bad_ci_bounds["risks"][0]["confidence_interval"] = [0.0, 0.8]
    assert any("confidence_interval" in err for err in validate_risk_register(bad_ci_bounds))

    # 4) Critério de resolução ausente ou placeholder não verificável
    for bad_criteria in ("", "   ", "TBD", "N/A", "curto"):
        bad = copy.deepcopy(base)
        bad["risks"][0]["resolution_criteria"] = bad_criteria
        assert any("resolution_criteria" in err for err in validate_risk_register(bad))

    # 5) Data de vencimento inválida
    for bad_date in ("", "Semana 18", "2026-02-30", "15/12/2026"):
        bad = copy.deepcopy(base)
        bad["risks"][0]["due_date"] = bad_date
        assert any("due_date" in err for err in validate_risk_register(bad))

    # 6) Schema fechado (additionalProperties: false) na raiz, política e risco
    bad_root_extra = copy.deepcopy(base)
    bad_root_extra["campo_nao_declarado"] = "proibido"
    assert any(
        "additionalProperties=false" in err for err in validate_risk_register(bad_root_extra)
    )

    bad_risk_extra = copy.deepcopy(base)
    bad_risk_extra["risks"][0]["verbal_probability"] = "Alta"
    assert any(
        "additionalProperties=false" in err for err in validate_risk_register(bad_risk_extra)
    )

    bad_policy_extra = copy.deepcopy(base)
    bad_policy_extra["calibration_policy"]["allow_override"] = True
    assert any(
        "additionalProperties=false" in err for err in validate_risk_register(bad_policy_extra)
    )

    # 7) Inconsistência entre outcome e brier_score
    bad_orphan_brier = copy.deepcopy(base)
    bad_orphan_brier["risks"][0]["outcome"] = None
    bad_orphan_brier["risks"][0]["brier_score"] = 0.25
    assert any("brier_score" in err for err in validate_risk_register(bad_orphan_brier))

    bad_tampered_brier = copy.deepcopy(base)
    bad_tampered_brier["risks"][0]["probability"] = 0.65
    bad_tampered_brier["risks"][0]["outcome"] = 1
    bad_tampered_brier["risks"][0]["brier_score"] = 0.01  # esperado: (0.65 - 1)^2 = 0.1225
    assert any(
        "brier_score divergente" in err for err in validate_risk_register(bad_tampered_brier)
    )

    bad_bool_outcome = copy.deepcopy(base)
    bad_bool_outcome["risks"][0]["outcome"] = True
    bad_bool_outcome["risks"][0]["brier_score"] = 0.1225
    assert any("outcome" in err for err in validate_risk_register(bad_bool_outcome))


def test_production_risk_register_json_is_valid_and_calibrated() -> None:
    """Valida que `governance/risk-register.v1.json` contém R1..R13 calibrados, válidos e sem vencidos em aberto."""
    assert RISK_REGISTER_JSON_PATH.is_file(), "governance/risk-register.v1.json não encontrado"
    payload = _load_production_register()
    assert validate_risk_register(payload, as_of=datetime.date(2026, 12, 28)) == []
    assert validate_risk_register(payload, as_of=datetime.date(2027, 1, 1)) == []

    risk_ids = [entry["id"] for entry in payload["risks"]]
    expected_ids = [f"R{i}" for i in range(1, 14)]
    assert risk_ids == expected_ids
    assert len(payload["risks"]) == 13
    assert payload["calibration_policy"]["verbal_probabilities_allowed"] is False

    resolved_risks = [entry for entry in payload["risks"] if entry["outcome"] is not None]
    assert len(resolved_risks) == 6
    assert compute_mean_brier_score(payload["risks"]) == pytest.approx(1.49 / 6, abs=1e-6)


def test_brier_score_computation_and_resolved_entries() -> None:
    """Valida cálculo exato de Brier Score `(p - o)^2` e agregação média em riscos resolvidos."""
    assert compute_brier_score(0.65, 1) == pytest.approx(0.1225)
    assert compute_brier_score(0.65, 0) == pytest.approx(0.4225)
    assert compute_brier_score(0.15, 0) == pytest.approx(0.0225)

    with pytest.raises(ValueError):
        compute_brier_score(0.0, 0)
    with pytest.raises(ValueError):
        compute_brier_score(1.0, 1)
    with pytest.raises(ValueError):
        compute_brier_score(0.5, True)  # type: ignore[arg-type]

    resolved = _load_production_register()
    for entry in resolved["risks"]:
        entry["outcome"] = None
        entry["brier_score"] = None
    resolved["risks"][0]["outcome"] = 1
    resolved["risks"][0]["brier_score"] = compute_brier_score(
        resolved["risks"][0]["probability"], 1
    )
    resolved["risks"][10]["outcome"] = 0
    resolved["risks"][10]["brier_score"] = compute_brier_score(
        resolved["risks"][10]["probability"], 0
    )

    assert validate_risk_register(resolved) == []
    mean_brier = compute_mean_brier_score(resolved["risks"])
    assert mean_brier == pytest.approx((0.1225 + 0.0225) / 2)


def test_markdown_parity_with_risk_register_json() -> None:
    """Garante paridade determinística entre JSON e `ARKHE-RISK-REGISTER-v1.1.md`."""
    payload = _load_production_register()
    markdown_text = RISK_REGISTER_MD_PATH.read_text(encoding="utf-8")
    assert validate_markdown_parity(payload, markdown_text) == []

    legacy_verbal_table = (
        "| ID | Risco | Probabilidade | Impacto | Mitigação | Owner |\n"
        "|---|---|---|---|---|---|\n"
        "| R1 | Sandbox não fica pronto na Semana 18 | Alta | Alto | Design paralelo | Domínio C |\n"
    )
    parity_errors = validate_markdown_parity(payload, legacy_verbal_table)
    assert any("probabilidade verbal proibida" in err for err in parity_errors)
    assert any("diverge da visualização gerada" in err for err in parity_errors)


def test_schema_contract_closes_additional_properties() -> None:
    """Confirma que todos os nós de objeto em `RISK_REGISTER_SCHEMA` declaram `additionalProperties: False`."""
    object_nodes: list[tuple[str, dict[str, Any]]] = []

    def _collect(node: Any, path: str) -> None:
        if isinstance(node, dict):
            if node.get("type") == "object":
                object_nodes.append((path, node))
            for key, value in node.items():
                _collect(value, f"{path}.{key}")
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _collect(item, f"{path}[{idx}]")

    _collect(RISK_REGISTER_SCHEMA, "root")
    assert len(object_nodes) == 4
    for path, obj_schema in object_nodes:
        assert obj_schema.get("additionalProperties") is False, (
            f"Nó de schema {path} precisa declarar additionalProperties=False"
        )


def test_real_risk_register_is_probabilistically_calibrated() -> None:
    """O registro real ARKHE-RISK-REGISTER-v1.1.md deve passar integralmente na validação em 2026-12-28 e 2027-01-01."""
    report = validator.validate_file(REAL_REGISTER_PATH, as_of=datetime.date(2027, 1, 1))

    assert report.ok, f"Erros inesperados no registro real: {report.errors}"
    assert report.errors == []
    assert report.expiring_soon == []
    assert report.total_risks == 13
    assert [risk.risk_id for risk in report.risks] == [f"R{i}" for i in range(1, 14)]
    for risk in report.risks:
        assert validator.MIN_PROBABILITY <= risk.probability <= validator.MAX_PROBABILITY
        assert len(risk.resolution_criterion) >= validator.MIN_CRITERION_LENGTH
        assert risk.state in {"Aberto", "Ocorreu", "Não ocorreu"}
        assert risk.due_date is not None
    assert report.open_count == 7
    assert report.resolved_count == 6
    assert report.brier_score == pytest.approx(1.49 / 6, abs=1e-6)


def test_rejects_overdue_open_risk_without_outcome(tmp_path: Path) -> None:
    """Teste negativo (Guardrail #1): rejeita em modo fail-closed risco aberto com due_date < as_of e outcome=null."""
    as_of = datetime.date(2026, 12, 27)

    # 1) Contrato JSON: risco aberto vencido falha; resolvido ou futuro passa
    base = _load_production_register()
    overdue_json = copy.deepcopy(base)
    overdue_json["risks"][0]["due_date"] = "2026-12-15"
    overdue_json["risks"][0]["outcome"] = None
    overdue_json["risks"][0]["brier_score"] = None
    json_errors = validate_risk_register(overdue_json, as_of=as_of)
    assert any("vencido" in err and "2026-12-15" in err for err in json_errors)

    # 2) Validador Markdown: rejeita risco aberto com Prazo < as_of e aceita resolvidos/futuros
    markdown = """# Registro com Risco Vencido em Aberto

| ID | Risco | Probabilidade | Prazo | Critério de Resolução | Estado |
|---|---|---|---|---|---|
| R1 | Risco vencido sem desfecho | 0.65 | 2026-12-15 | Suíte de isolamento do sandbox aprovada no CI até Semana 18 | Aberto |
| R2 | Risco vencido já resolvido | 0.45 | 2026-12-01 | Portão Verilator aprovado com paridade contra o golden model | Ocorreu |
| R3 | Risco aberto ainda no prazo | 0.40 | 2026-12-31 | Sem quebra de build ou teste no Domínio A até a data-limite | Aberto |
"""
    report = validator.validate_markdown(markdown, source="fixture-vencido.md", as_of=as_of)
    assert not report.ok
    assert any("(R1)" in err and "vencido" in err for err in report.errors)
    assert not any("(R2)" in err for err in report.errors)
    assert not any("(R3)" in err for err in report.errors)

    # 3) CLI --as-of YYYY-MM-DD: falha em fixture vencida, rejeita data inválida e passa no registro real
    overdue_file = tmp_path / "overdue_register.md"
    overdue_file.write_text(markdown, encoding="utf-8")
    fail_proc = subprocess.run(
        [
            sys.executable,
            str(VALIDATOR_SCRIPT),
            "--as-of",
            "2026-12-27",
            "--json",
            str(overdue_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert fail_proc.returncode == 1
    fail_payload = json.loads(fail_proc.stdout)
    assert fail_payload["ok"] is False
    assert any("(R1)" in err and "vencido" in err for err in fail_payload["errors"])

    bad_date_proc = subprocess.run(
        [
            sys.executable,
            str(VALIDATOR_SCRIPT),
            "--as-of",
            "2026-02-30",
            "--json",
            str(REAL_REGISTER_PATH),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_date_proc.returncode == 1
    bad_date_payload = json.loads(bad_date_proc.stdout)
    assert bad_date_payload["ok"] is False

    ok_proc = subprocess.run(
        [
            sys.executable,
            str(VALIDATOR_SCRIPT),
            "--as-of",
            "2026-12-27",
            "--json",
            str(REAL_REGISTER_PATH),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok_proc.returncode == 0, ok_proc.stdout + ok_proc.stderr
    ok_payload = json.loads(ok_proc.stdout)
    assert ok_payload["ok"] is True
    assert ok_payload["as_of"] == "2026-12-27"


def test_rejects_verbal_only_probability_and_missing_resolution_criterion() -> None:
    """Rejeita em modo fail-closed rótulo verbal nu ('Alta'), critério vazio e p fora de [0.01, 0.99]."""
    malformed_markdown = """# Registro de Riscos Inválido

| ID | Risco | Probabilidade | Impacto | Mitigação | Owner | Critério de Resolução | Estado |
|---|---|---|---|---|---|---|---|
| R1 | Risco com rótulo verbal nu | Alta | Alto | Mitigação A | DevOps | Falha de pipeline confirmada em CI na Semana 10 | Aberto |
| R2 | Risco sem critério de resolução | 0.45 (Média) | Alto | Mitigação B | Domínio B |  | Aberto |
| R3 | Risco com probabilidade fora de [0,1] | 1.25 (Alta) | Médio | Mitigação C | Domínio C | Score abaixo de 75/100 no benchmark da Fase 3 | Aberto |
| R4 | Risco com probabilidade negativa | -0.10 (Baixa) | Médio | Mitigação D | Domínio A | Taxa de erro acima de 2% na Fase 5 | Aberto |
"""
    report = validator.validate_markdown(malformed_markdown, source="fixture-invalida.md")

    assert not report.ok
    joined = "\n".join(report.errors)
    assert "(R1)" in joined and "âncora numérica" in joined
    assert "(R2)" in joined and "critério objetivo de resolução" in joined
    assert "(R3)" in joined and "fora do intervalo calibrável" in joined
    assert "(R4)" in joined and "fora do intervalo calibrável" in joined


@pytest.mark.parametrize(
    "raw_value",
    [
        "Alta",
        "Média",
        "Baixa",
        "Alta (se não documentado)",
        "0.00",
        "1.00",
        "0%",
        "100%",
        "-0.05",
        "1.50",
        "150%",
        "0.20–0.50 (Média)",
        "",
    ],
)
def test_parse_probability_rejects_invalid_and_extreme_values(raw_value: str) -> None:
    """Rejeita rótulos verbais puros, intervalos ambíguos e extremos 0/1 ou fora de [0.01, 0.99]."""
    prob, err = validator.parse_probability(raw_value)
    assert prob is None
    assert err is not None
    assert err.startswith("FAIL_CLOSED:")


@pytest.mark.parametrize(
    ("raw_value", "expected"),
    [
        ("0.65 (Alta)", 0.65),
        ("**0.35 (Média)**", 0.35),
        ("65% (Alta)", 0.65),
        ("1%", 0.01),
        ("99%", 0.99),
        ("p=0.42", 0.42),
        ("0,25 (Baixa)", 0.25),
    ],
)
def test_parse_probability_accepts_calibrated_numeric_and_percentage_formats(
    raw_value: str, expected: float
) -> None:
    """Aceita âncoras decimais e percentuais dentro de [0.01, 0.99]."""
    prob, err = validator.parse_probability(raw_value)
    assert err is None
    assert prob == pytest.approx(expected, abs=1e-6)


def test_computes_brier_score_for_resolved_risks_and_ignores_open_risks() -> None:
    """Calcula Brier Score exatamente sobre riscos resolvidos (`Ocorreu` e `Não ocorreu`)."""
    markdown = """# Registro com Riscos Resolvidos

| ID | Risco | Probabilidade | Impacto | Mitigação | Owner | Critério de Resolução | Estado |
|---|---|---|---|---|---|---|---|
| R1 | Atraso de integração | 0.80 (Alta) | Alto | Prototipagem precoce | DevOps | Integração concluída após a Semana 18 | Ocorreu |
| R2 | Quebra de API externa | 20% (Baixa) | Médio | Dependência pinada | Domínio A | Falha de build por mudança de API antes da Fase 3 | Não ocorreu |
| R3 | Estouro de latência p95 | 0.50 (Média) | Médio | Bypass gRPC direto | DevOps | Latência p95 >= 100 ms no Integration Spike | Aberto |
"""
    report = validator.validate_markdown(markdown, source="fixture-resolvidos.md")

    assert report.ok, report.errors
    assert report.total_risks == 3
    assert report.open_count == 1
    assert report.resolved_count == 2
    # BS = ((0.80 - 1.0)^2 + (0.20 - 0.0)^2) / 2 = (0.04 + 0.04) / 2 = 0.04
    assert report.brier_score == pytest.approx(0.04, abs=1e-6)


def test_rejects_invalid_state_placeholder_criterion_duplicate_ids_and_missing_columns() -> None:
    """Rejeita estado inválido, critério placeholder, IDs duplicados e colunas obrigatórias ausentes."""
    invalid_rows_md = """# Erros estruturais

| ID | Risco | Probabilidade | Critério de Resolução | Estado |
|---|---|---|---|---|
| R1 | Risco 1 | 0.50 (Média) | TBD | Fechado |
| R1 | Risco duplicado | 0.40 (Média) | Medição objetiva de latência p95 acima de 100 ms | Aberto |
"""
    report_rows = validator.validate_markdown(invalid_rows_md)
    assert not report_rows.ok
    joined_rows = "\n".join(report_rows.errors)
    assert "critério objetivo de resolução" in joined_rows
    assert "estado inválido" in joined_rows
    assert "identificador duplicado" in joined_rows

    missing_cols_md = """# Tabela legada sem Critério de Resolução nem Estado

| ID | Risco | Probabilidade | Impacto |
|---|---|---|---|
| R1 | Risco legado | 0.65 (Alta) | Alto |
"""
    report_cols = validator.validate_markdown(missing_cols_md)
    assert not report_cols.ok
    assert any("colunas obrigatórias ausentes" in err for err in report_cols.errors)


def test_cli_exit_codes_and_json_output(tmp_path: Path) -> None:
    """CLI retorna 0 com JSON válido no registro real e 1 em registro não calibrado."""
    ok_proc = subprocess.run(
        [
            sys.executable,
            str(VALIDATOR_SCRIPT),
            "--as-of",
            "2027-01-01",
            "--json",
            str(REAL_REGISTER_PATH),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok_proc.returncode == 0, ok_proc.stdout + ok_proc.stderr
    assert ok_proc.stderr == ""
    payload = json.loads(ok_proc.stdout)
    assert payload["ok"] is True
    assert payload["total_risks"] == 13
    assert payload["resolved_count"] == 6
    assert payload["expiring_soon"] == []
    assert payload["brier_score"] == pytest.approx(1.49 / 6, abs=1e-6)

    bad_file = tmp_path / "bad_register.md"
    bad_file.write_text(
        "| ID | Risco | Probabilidade | Critério de Resolução | Estado |\n"
        "|---|---|---|---|---|\n"
        "| R1 | Risco sem número | Alta | Critério verificável em CI na Semana 18 | Aberto |\n",
        encoding="utf-8",
    )
    fail_proc = subprocess.run(
        [sys.executable, str(VALIDATOR_SCRIPT), "--as-of", "2026-12-27", "--json", str(bad_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert fail_proc.returncode == 1
    fail_payload = json.loads(fail_proc.stdout)
    assert fail_payload["ok"] is False
    assert len(fail_payload["errors"]) == 1

    flag_proc = subprocess.run(
        [
            sys.executable,
            str(VALIDATOR_SCRIPT),
            "--as-of",
            "2026-12-27",
            "--file",
            str(REAL_REGISTER_PATH),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert flag_proc.returncode == 0, flag_proc.stdout + flag_proc.stderr
    flag_payload = json.loads(flag_proc.stdout)
    assert flag_payload["ok"] is True
    assert flag_payload["total_risks"] == 13


def test_accepts_resolucao_alias_and_rejects_todo_placeholder() -> None:
    """Aceita coluna alternativa 'Resolução' e rejeita placeholder 'TODO'."""
    markdown = """# Registro com Coluna Resolução

| ID | Risco | Probabilidade | Resolução | Estado |
|---|---|---|---|---|
| R1 | Risco resolvido | 0.75 (Alta) | Falha de integração confirmada na Semana 18 | Ocorreu |
| R2 | Risco sem critério real | 0.30 (Baixa) | TODO | Aberto |
"""
    report = validator.validate_markdown(markdown, source="fixture-resolucao.md")
    assert not report.ok
    assert any("(R2)" in err and "critério objetivo de resolução" in err for err in report.errors)
    assert report.resolved_count == 1
    assert report.brier_score == pytest.approx(0.0625, abs=1e-6)


def test_rejects_tampered_brier_score_in_markdown() -> None:
    """Teste negativo (Guardrail #1): rejeita Brier Score adulterado ou incompatível com o estado."""
    base_md = REAL_REGISTER_PATH.read_text(encoding="utf-8")

    # 1) Brier Score adulterado em risco resolvido (R1: p=0.65, Ocorreu => esperado 0.1225)
    tampered_resolved = base_md.replace("| Ocorreu | 0.1225 |", "| Ocorreu | 0.9999 |", 1)
    assert tampered_resolved != base_md
    report_resolved = validator.validate_markdown(
        tampered_resolved,
        source="fixture-brier-adulterado.md",
        as_of=datetime.date(2026, 12, 27),
    )
    assert not report_resolved.ok
    assert any("(R1)" in err and "Brier Score" in err for err in report_resolved.errors)

    # 2) Brier Score numérico preenchido em risco aberto (deve ser marcador '—')
    tampered_open = base_md.replace("| Aberto | — |", "| Aberto | 0.2500 |", 1)
    assert tampered_open != base_md
    report_open = validator.validate_markdown(
        tampered_open,
        source="fixture-brier-aberto.md",
        as_of=datetime.date(2026, 12, 27),
    )
    assert not report_open.ok
    assert any("(R3)" in err and "marcador '—'" in err for err in report_open.errors)

    # 3) Contrato direto de validate_brier_cell (tolerância 1e-4 e marcador '—')
    ok_val, ok_err = validator.validate_brier_cell("0.1225", 0.65, 1.0)
    assert ok_err is None
    assert ok_val == pytest.approx(0.1225, abs=1e-6)

    open_val, open_err = validator.validate_brier_cell("—", 0.70, None)
    assert open_val is None
    assert open_err is None

    bad_val, bad_err = validator.validate_brier_cell("0.1227", 0.65, 1.0)
    assert bad_val is None
    assert bad_err is not None and bad_err.startswith("FAIL_CLOSED:")

    missing_resolved_val, missing_resolved_err = validator.validate_brier_cell("—", 0.65, 1.0)
    assert missing_resolved_val is None
    assert missing_resolved_err is not None and missing_resolved_err.startswith("FAIL_CLOSED:")


def test_rejects_inverted_or_non_enclosing_confidence_interval() -> None:
    """Teste negativo (Guardrail #1): rejeita IC invertido, fora dos limites ou que não contenha p."""
    base_md = REAL_REGISTER_PATH.read_text(encoding="utf-8")

    # 1) IC invertido em R3 ([0.90, 0.10] com p=0.70)
    inverted_md = base_md.replace("| 0.70 | [0.55, 0.85] |", "| 0.70 | [0.90, 0.10] |", 1)
    assert inverted_md != base_md
    report_inverted = validator.validate_markdown(
        inverted_md,
        source="fixture-ic-invertido.md",
        as_of=datetime.date(2026, 12, 27),
    )
    assert not report_inverted.ok
    assert any("(R3)" in err and "invertido" in err for err in report_inverted.errors)

    # 2) IC válido em ordem mas que não contém p=0.70 ([0.10, 0.40])
    non_enclosing_md = base_md.replace("| 0.70 | [0.55, 0.85] |", "| 0.70 | [0.10, 0.40] |", 1)
    report_non_enclosing = validator.validate_markdown(
        non_enclosing_md,
        source="fixture-ic-nao-contem-p.md",
        as_of=datetime.date(2026, 12, 27),
    )
    assert not report_non_enclosing.ok
    assert any("(R3)" in err and "não contém" in err for err in report_non_enclosing.errors)

    # 3) Contrato direto de parse_confidence_interval (limites [0.01, 0.99] e inclusão de p)
    ci_ok, err_ok = validator.parse_confidence_interval("[0.55, 0.85]", 0.70)
    assert err_ok is None
    assert ci_ok == (0.55, 0.85)

    for raw_bad, prob in (
        ("[0.90, 0.10]", 0.70),
        ("[0.10, 0.40]", 0.70),
        ("[0.00, 0.80]", 0.50),
        ("[0.20, 1.00]", 0.50),
    ):
        ci_bad, err_bad = validator.parse_confidence_interval(raw_bad, prob)
        assert ci_bad is None
        assert err_bad is not None and err_bad.startswith("FAIL_CLOSED:")


def test_rejects_verbal_confidence_interval() -> None:
    """Teste negativo (Guardrail #1): rejeita IC verbal ('Alta', 'Média', 'N/A', vazio)."""
    base_md = REAL_REGISTER_PATH.read_text(encoding="utf-8")

    verbal_md = base_md.replace("| 0.70 | [0.55, 0.85] |", "| 0.70 | Alta |", 1)
    assert verbal_md != base_md
    report_verbal = validator.validate_markdown(
        verbal_md,
        source="fixture-ic-verbal.md",
        as_of=datetime.date(2026, 12, 27),
    )
    assert not report_verbal.ok
    assert any("(R3)" in err and "intervalo de confiança" in err for err in report_verbal.errors)

    for verbal_ci in ("Alta", "Média", "Baixa", "N/A", "0.55-0.85", ""):
        ci_val, ci_err = validator.parse_confidence_interval(verbal_ci, 0.70)
        assert ci_val is None
        assert ci_err is not None and ci_err.startswith("FAIL_CLOSED:")


def test_cli_rejects_json_markdown_drift(tmp_path: Path) -> None:
    """Teste negativo/integração (Guardrail #1): CLI falha fechado quando Markdown diverge do JSON."""
    json_copy = tmp_path / "risk-register.v1.json"
    md_copy = tmp_path / "ARKHE-RISK-REGISTER-v1.1.md"
    json_text = RISK_REGISTER_JSON_PATH.read_text(encoding="utf-8")
    md_text = REAL_REGISTER_PATH.read_text(encoding="utf-8")
    json_copy.write_text(json_text, encoding="utf-8")
    md_copy.write_text(md_text, encoding="utf-8")

    # 1) Cópia sincronizada passa com --json-source
    ok_proc = subprocess.run(
        [
            sys.executable,
            str(VALIDATOR_SCRIPT),
            "--as-of",
            "2026-12-27",
            "--json-source",
            str(json_copy),
            "--json",
            str(md_copy),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok_proc.returncode == 0, ok_proc.stdout + ok_proc.stderr
    assert json.loads(ok_proc.stdout)["ok"] is True

    # 2) Drift silencioso no Markdown (internamente calibrado, mas divergente do JSON) falha fechado
    drifted_md = md_text.replace("| 0.70 | [0.55, 0.85] |", "| 0.72 | [0.55, 0.85] |", 1)
    assert drifted_md != md_text
    md_copy.write_text(drifted_md, encoding="utf-8")

    drift_proc = subprocess.run(
        [
            sys.executable,
            str(VALIDATOR_SCRIPT),
            "--as-of",
            "2026-12-27",
            "--json-source",
            str(json_copy),
            "--json",
            str(md_copy),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert drift_proc.returncode == 1
    drift_payload = json.loads(drift_proc.stdout)
    assert drift_payload["ok"] is False
    assert any("diverge da visualização gerada" in err for err in drift_payload["errors"])

    # 3) --json-source inexistente falha fechado
    missing_json = tmp_path / "nao-existe.json"
    missing_proc = subprocess.run(
        [
            sys.executable,
            str(VALIDATOR_SCRIPT),
            "--as-of",
            "2026-12-27",
            "--json-source",
            str(missing_json),
            "--json",
            str(md_copy),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing_proc.returncode == 1
    missing_payload = json.loads(missing_proc.stdout)
    assert missing_payload["ok"] is False
    assert any("fonte JSON canônica não encontrada" in err for err in missing_payload["errors"])


def test_warn_within_days_alerts_expiring_open_risks_without_blocking(tmp_path: Path) -> None:
    """Teste consumidor (Guardrail #1): `expiring_soon` alerta vencimentos em <= 7 dias sem bloquear,
    enquanto riscos vencidos (`due_date < as_of` com `outcome=null`) continuam falhando fechado."""
    as_of = datetime.date(2026, 12, 28)
    markdown = """# Registro com Riscos Próximos do Vencimento

| ID | Risco | Probabilidade | Prazo | Critério de Resolução | Estado |
|---|---|---|---|---|---|
| R1 | Risco aberto vence hoje | 0.40 | 2026-12-28 | Verificação de build sem quebra no Domínio A até 2026-12-28 | Aberto |
| R2 | Risco aberto vence em 3 dias | 0.50 | 2026-12-31 | Auditoria de manifestos Docker/Compose concluída até 2026-12-31 | Aberto |
| R3 | Risco aberto vence em 7 dias (limite) | 0.35 | 2027-01-04 | Relatório de integração entregue sem erro até 2027-01-04 | Aberto |
| R4 | Risco aberto fora da janela (8 dias) | 0.45 | 2027-01-05 | Benchmark de fase concluído dentro do prazo de 2027-01-05 | Aberto |
| R5 | Risco já resolvido dentro da janela | 0.60 | 2026-12-31 | Verificação automatizada concluída com desfecho registrado | Não ocorreu |
"""
    # 1) Validação em memória: alerta R1, R2 e R3 (0, 3 e 7 dias) e ignora R4 (8 dias) e R5 (resolvido)
    report = validator.validate_markdown(markdown, source="fixture-expiring.md", as_of=as_of)
    assert report.ok, report.errors
    assert report.warn_within_days == 7
    assert [(w.risk_id, w.days_remaining) for w in report.expiring_soon] == [
        ("R1", 0),
        ("R2", 3),
        ("R3", 7),
    ]

    # 2) Janela customizada (--warn-within-days 3): apenas R1 e R2
    report_short = validator.validate_markdown(
        markdown,
        source="fixture-expiring.md",
        as_of=as_of,
        warn_within_days=3,
    )
    assert report_short.ok
    assert [(w.risk_id, w.days_remaining) for w in report_short.expiring_soon] == [
        ("R1", 0),
        ("R2", 3),
    ]

    # 3) CLI: retorno 0 (não-bloqueante), aviso em stderr e campo `expiring_soon` no JSON
    expiring_file = tmp_path / "expiring_register.md"
    expiring_file.write_text(markdown, encoding="utf-8")

    cli_proc = subprocess.run(
        [
            sys.executable,
            str(VALIDATOR_SCRIPT),
            "--as-of",
            "2026-12-28",
            "--json",
            str(expiring_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli_proc.returncode == 0, cli_proc.stdout + cli_proc.stderr
    assert "AVISO:" in cli_proc.stderr
    assert "(R1)" in cli_proc.stderr and "(R2)" in cli_proc.stderr and "(R3)" in cli_proc.stderr
    assert "(R4)" not in cli_proc.stderr and "(R5)" not in cli_proc.stderr

    cli_payload = json.loads(cli_proc.stdout)
    assert cli_payload["ok"] is True
    assert cli_payload["warn_within_days"] == 7
    assert [(item["risk_id"], item["days_remaining"]) for item in cli_payload["expiring_soon"]] == [
        ("R1", 0),
        ("R2", 3),
        ("R3", 7),
    ]

    # 4) Valor negativo em --warn-within-days falha fechado
    neg_proc = subprocess.run(
        [
            sys.executable,
            str(VALIDATOR_SCRIPT),
            "--as-of",
            "2026-12-28",
            "--warn-within-days",
            "-1",
            "--json",
            str(expiring_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert neg_proc.returncode == 1
    neg_payload = json.loads(neg_proc.stdout)
    assert neg_payload["ok"] is False
    assert any("--warn-within-days" in err for err in neg_payload["errors"])

    # 5) Risco vencido (due_date < as_of com outcome=null) continua falhando fechado e não é rebaixado para aviso
    overdue_proc = subprocess.run(
        [
            sys.executable,
            str(VALIDATOR_SCRIPT),
            "--as-of",
            "2027-01-01",
            "--json",
            str(expiring_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert overdue_proc.returncode == 1
    overdue_payload = json.loads(overdue_proc.stdout)
    assert overdue_payload["ok"] is False
    assert any("(R1)" in err and "vencido" in err for err in overdue_payload["errors"])
    assert any("(R2)" in err and "vencido" in err for err in overdue_payload["errors"])
    assert [item["risk_id"] for item in overdue_payload["expiring_soon"]] == ["R3", "R4"]


@pytest.mark.parametrize(
    "cosmetic_criterion",
    [
        "",
        "   ",
        "TBD",
        "N/A",
        "TODO",
        "----------",
        "——————————",
        "aaaaaaaaaaaa",
        "--- TBD ---",
        "TBD...........",
        "TBD - a definir depois",
        "TODO: preencher critério objetivo na Fase 3",
        "FIXME: definir métrica verificável de resolução",
        "A definir na próxima revisão de arquitetura",
        "Pendente de definição pelo owner do domínio",
        "N/A - não aplicável ao escopo atual",
        "Sem critério objetivo definido no momento",
        "Em aberto até nova revisão do comitê",
        "Critério [TODO] para validação futura",
    ],
)
def test_is_placeholder_resolution_criterion_rejects_cosmetic_placeholders(
    cosmetic_criterion: str,
) -> None:
    """Teste negativo (Guardrail #1): rejeita placeholders cosméticos, padding e marcadores >= 10 chars."""
    assert validator.is_placeholder_resolution_criterion(cosmetic_criterion) is True


@pytest.mark.parametrize(
    "valid_criterion",
    [
        "Execução bem-sucedida da suíte de isolamento do sandbox no CI até o fechamento da Semana 18 (outcome=0 se entregue no prazo; outcome=1 caso contrário).",
        "Latência p95 >= 100 ms no Integration Spike",
        "Validação em todo o pipeline de CI com latência p95 < 100 ms",
        "Nenhuma falha de build ou teste no Domínio A até 2027-03-31",
    ],
)
def test_is_placeholder_resolution_criterion_accepts_objective_criteria(
    valid_criterion: str,
) -> None:
    """Aceita critérios objetivos verificáveis sem falsos positivos em pt-BR (ex.: palavra 'todo')."""
    assert validator.is_placeholder_resolution_criterion(valid_criterion) is False


@pytest.mark.parametrize(
    "cosmetic_criterion",
    [
        "----------",
        "aaaaaaaaaaaa",
        "TBD - a definir depois",
        "TODO: preencher critério objetivo na Fase 3",
        "A definir na próxima revisão de arquitetura",
        "Pendente de definição pelo owner do domínio",
        "N/A - não aplicável ao escopo atual",
        "Sem critério objetivo definido no momento",
    ],
)
def test_symmetric_anti_placeholder_blocks_markdown_and_json_paths(
    tmp_path: Path,
    cosmetic_criterion: str,
) -> None:
    """Teste negativo simétrico (Guardrail #1): bloqueia critério cosmético >= 10 chars no JSON e no Markdown."""
    payload = _load_production_register()
    payload["risks"][0]["resolution_criteria"] = cosmetic_criterion

    # 1) Caminho de schema/contrato JSON (`validate_risk_register`)
    json_schema_errors = validate_risk_register(payload)
    assert any("resolution_criteria" in err for err in json_schema_errors), (
        f"Esperava rejeição em validate_risk_register para {cosmetic_criterion!r}"
    )

    # 2) Caminho de paridade JSON (`validate_markdown_parity`), mesmo com Markdown renderizado do próprio JSON
    rendered_md = validator.render_risk_register_markdown(payload)
    parity_errors = validator.validate_markdown_parity(payload, rendered_md)
    assert any("critério objetivo de resolução" in err for err in parity_errors), (
        f"Esperava rejeição em validate_markdown_parity para {cosmetic_criterion!r}"
    )

    # 3) Caminho Markdown (`validate_markdown`)
    md_report = validator.validate_markdown(
        rendered_md,
        source="fixture-cosmetico.md",
        as_of=datetime.date(2027, 1, 1),
    )
    assert not md_report.ok
    assert any("(R1)" in err and "critério objetivo de resolução" in err for err in md_report.errors)

    # 4) Caminho integrado `validate_file` com `json_source`
    json_path = tmp_path / "risk-register-cosmetic.json"
    md_path = tmp_path / "ARKHE-RISK-REGISTER-v1.1.md"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(rendered_md, encoding="utf-8")
    file_report = validator.validate_file(
        md_path,
        as_of=datetime.date(2027, 1, 1),
        json_source=json_path,
    )
    assert not file_report.ok
    assert any("critério objetivo de resolução" in err for err in file_report.errors)


def test_validate_file_enforces_strict_json_f01(tmp_path: Path) -> None:
    """Teste negativo F0.1 (Guardrail #1): rejeita chaves duplicadas, colisão NFC e NaN/Infinity em --json-source."""
    md_path = tmp_path / "ARKHE-RISK-REGISTER-v1.1.md"
    md_path.write_text(REAL_REGISTER_PATH.read_text(encoding="utf-8"), encoding="utf-8")
    base_json_text = RISK_REGISTER_JSON_PATH.read_text(encoding="utf-8")

    # 1) Chave JSON duplicada exata
    dup_json_path = tmp_path / "dup-keys.json"
    dup_json_text = base_json_text.replace(
        '"schema_version": "1.0.0",',
        '"schema_version": "1.0.0",\n  "schema_version": "1.0.0",',
        1,
    )
    assert dup_json_text != base_json_text
    dup_json_path.write_text(dup_json_text, encoding="utf-8")
    dup_report = validator.validate_file(
        md_path,
        as_of=datetime.date(2027, 1, 1),
        json_source=dup_json_path,
    )
    assert not dup_report.ok
    assert any("chave JSON duplicada" in err for err in dup_report.errors)

    # 2) Colisão Unicode NFC de chaves JSON
    nfc_json_path = tmp_path / "nfc-collision.json"
    nfc_json_path.write_text(
        '{"crit\u00e9rio": 1, "crite\u0301rio": 2}\n',
        encoding="utf-8",
    )
    nfc_report = validator.validate_file(
        md_path,
        as_of=datetime.date(2027, 1, 1),
        json_source=nfc_json_path,
    )
    assert not nfc_report.ok
    assert any("colisão NFC" in err for err in nfc_report.errors)

    # 3) Constante JSON não padronizada (NaN / Infinity)
    nan_json_path = tmp_path / "nan-constant.json"
    nan_json_text = base_json_text.replace('"probability": 0.65,', '"probability": NaN,', 1)
    assert nan_json_text != base_json_text
    nan_json_path.write_text(nan_json_text, encoding="utf-8")
    nan_report = validator.validate_file(
        md_path,
        as_of=datetime.date(2027, 1, 1),
        json_source=nan_json_path,
    )
    assert not nan_report.ok
    assert any("constante JSON não padronizada" in err for err in nan_report.errors)


def test_validator_has_no_assert_statements_and_runs_under_python_optimize() -> None:
    """Garante ausência de `assert` em produção e execução íntegra sob `python3 -O`."""
    import ast

    source = VALIDATOR_SCRIPT.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(VALIDATOR_SCRIPT))
    assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert assert_lines == [], f"Encontrados `assert` proibidos nas linhas: {assert_lines}"

    proc = subprocess.run(
        [
            sys.executable,
            "-O",
            str(VALIDATOR_SCRIPT),
            "--as-of",
            "2027-01-01",
            "--json",
            str(REAL_REGISTER_PATH),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert json.loads(proc.stdout)["ok"] is True
