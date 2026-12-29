#!/usr/bin/env python3
"""Agregador fail-closed da matriz do Reality Compiler (`RC-M01..M12`, `RC-I01..I16`, `RC-AC01..AC25`).

Escopo (Rank 2 — Apenas Agregador de Matriz sem Vetores `RC-AC21`):
- Agrega o estado de conformidade dos 12 subsistemas (`RC-M01..RC-M12`),
  dos 16 invariantes normativos (`RC-I01..RC-I16`) e dos 25 critérios de aceitação
  (`RC-AC01..RC-AC25`), totalizando 53 itens canônicos.
- Impõe semântica fail-closed: matriz incompleta, itens fora de `VERIFIED_IN_SCOPE`,
  alegações sem evidência auditável ou exportador de vetores `RC-AC21` adiado
  emitem obrigatoriamente `FREEZE_NOT_AUTHORIZED`.
- O exportador de vetores estruturais para `lean-llm-agi/AcalEpistemic.lean` (`RC-AC21`)
  permanece explicitamente adiado neste estágio (`DEFERRED`).
"""

from __future__ import annotations

import argparse
import json
import sys
import unicodedata
from collections.abc import Mapping
from pathlib import Path
from typing import Any, NoReturn

GATE_REPORT_SCHEMA_VERSION = "reality-compiler-gate/v1"
MATRIX_INPUT_SCHEMA_VERSION = "reality-compiler-matrix/v1"

FREEZE_NOT_AUTHORIZED = "FREEZE_NOT_AUTHORIZED"
FREEZE_AUTHORIZED = "FREEZE_AUTHORIZED"

RC_AC21_VECTOR_EXPORTER_TARGET = "lean-llm-agi/AcalEpistemic.lean"
RC_AC21_VECTOR_EXPORTER_STATUS = "DEFERRED"

ALLOWED_ITEM_STATES: frozenset[str] = frozenset(
    {
        "BLOCKED",
        "SPECIFICATION_READY",
        "IMPLEMENTATION_READY",
        "IMPLEMENTED",
        "TESTED",
        "VERIFIED_IN_SCOPE",
        "REJECTED",
    }
)

ALLOWED_MATRIX_ENVELOPE_KEYS: frozenset[str] = frozenset({"schema_version", "items"})
ALLOWED_ENTRY_KEYS: frozenset[str] = frozenset({"status", "evidence", "notes"})

SUBSYSTEM_CATALOG: dict[str, str] = {
    "RC-M01": "Observation Gateway",
    "RC-M02": "Measurement & Calibration Engine",
    "RC-M03": "Epistemic Parser",
    "RC-M04": "Ontology & Domain Registry",
    "RC-M05": "Hypothesis Generator",
    "RC-M06": "Reality Intermediate Representation",
    "RC-M07": "Semantic & Causal Analyzer",
    "RC-M08": "Model Discovery & Optimization",
    "RC-M09": "Verified Compilation Engine",
    "RC-M10": "Execution & Experiment Engine",
    "RC-M11": "Independent Evaluation Engine",
    "RC-M12": "Theory Revision Engine",
}

INVARIANT_CATALOG: dict[str, str] = {
    "RC-I01": "Epistemic Separation",
    "RC-I02": "Model Reality Separation",
    "RC-I03": "Validation Separation",
    "RC-I04": "Provenance Completeness",
    "RC-I05": "Uncertainty Preservation",
    "RC-I06": "Semantic Preservation",
    "RC-I07": "Hypothesis Competition",
    "RC-I08": "Holdout Isolation",
    "RC-I09": "Independent Verification",
    "RC-I10": "Negative Evidence Preservation",
    "RC-I11": "Authorized Execution",
    "RC-I12": "Historical Reconstruction",
    "RC-I13": "Domain Isolation",
    "RC-I14": "Explicit Approximation",
    "RC-I15": "Scope-Bounded Claims",
    "RC-I16": "Reproducibility Metadata",
}

ACCEPTANCE_CRITERIA_CATALOG: dict[str, str] = {
    "RC-AC01": "A IR distingue observações, hipóteses, inferências e predições.",
    "RC-AC02": "Cada modelo declara seu domínio e escopo.",
    "RC-AC03": "Cada afirmação relevante possui proveniência.",
    "RC-AC04": "Incertezas relevantes são preservadas.",
    "RC-AC05": "A IR suporta extensões isoladas de domínio.",
    "RC-AC06": "A tipagem dimensional detecta incompatibilidades.",
    "RC-AC07": "Relações causais declaram pressupostos.",
    "RC-AC08": "Modelos concorrentes podem coexistir.",
    "RC-AC09": "Transformações possuem contratos semânticos.",
    "RC-AC10": "Transformações críticas possuem validação independente.",
    "RC-AC11": "Aproximações são explicitamente declaradas.",
    "RC-AC12": "O sistema distingue simulação e execução física.",
    "RC-AC13": "Backends declaram suas capacidades e limitações.",
    "RC-AC14": "O avaliador não depende exclusivamente do gerador.",
    "RC-AC15": "Holdouts são protegidos.",
    "RC-AC16": "Resultados negativos são preservados.",
    "RC-AC17": "Execuções produzem recibos auditáveis.",
    "RC-AC18": "Artefatos podem ser empacotados para reprodução.",
    "RC-AC19": "O histórico de revisões é reconstruível.",
    "RC-AC20": "Efeitos externos exigem autorização Arkhe.",
    "RC-AC21": "Uma prova formal de compilação não é tratada como prova empírica.",
    "RC-AC22": "Uma hipótese informacional não é pressuposta pelo Core.",
    "RC-AC23": "Teorias de consciência são avaliadas como modelos concorrentes.",
    "RC-AC24": "Ciclos recursivos exigem avaliações independentes.",
    "RC-AC25": "O sistema pode rejeitar uma hipótese sem perder sua proveniência.",
}

SUBSYSTEM_IDS: tuple[str, ...] = tuple(SUBSYSTEM_CATALOG.keys())
INVARIANT_IDS: tuple[str, ...] = tuple(INVARIANT_CATALOG.keys())
ACCEPTANCE_CRITERIA_IDS: tuple[str, ...] = tuple(ACCEPTANCE_CRITERIA_CATALOG.keys())
ALL_CANONICAL_IDS: tuple[str, ...] = SUBSYSTEM_IDS + INVARIANT_IDS + ACCEPTANCE_CRITERIA_IDS
CANONICAL_ID_SET: frozenset[str] = frozenset(ALL_CANONICAL_IDS)


class RealityCompilerGateError(ValueError):
    """Erro fail-closed para entrada inválida ou violação de schema do portão."""


def _reject_non_finite_json_constant(token: str) -> NoReturn:
    raise RealityCompilerGateError(
        f"FAIL_CLOSED: constante JSON não-finita proibida (F0.1): {token}"
    )


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    seen_nfc: dict[str, str] = {}
    for key, value in pairs:
        if key in result:
            raise RealityCompilerGateError(
                f"FAIL_CLOSED: chave JSON duplicada proibida (F0.1): {key!r}"
            )
        normalized = unicodedata.normalize("NFC", key)
        if normalized in seen_nfc:
            prev = seen_nfc[normalized]
            raise RealityCompilerGateError(
                f"FAIL_CLOSED: colisão NFC de chaves JSON proibida (F0.1): {prev!r} e {key!r}"
            )
        seen_nfc[normalized] = key
        result[key] = value
    return result


def parse_strict_json(raw: str) -> Any:
    """Analisa JSON em modo fail-closed (F0.1): rejeita NaN/Infinity e chaves duplicadas."""
    try:
        return json.loads(
            raw,
            parse_constant=_reject_non_finite_json_constant,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except RealityCompilerGateError:
        raise
    except (TypeError, ValueError) as exc:
        raise RealityCompilerGateError(f"FAIL_CLOSED: JSON inválido: {exc}") from exc


def _validate_allowed_keys(
    obj: Mapping[str, Any],
    allowed_keys: frozenset[str],
    context: str,
) -> None:
    unknown = sorted(set(obj.keys()) - allowed_keys)
    if unknown:
        raise RealityCompilerGateError(
            f"FAIL_CLOSED: chaves desconhecidas proibidas em {context}: {', '.join(unknown)}"
        )


def _normalize_entry(item_id: str, raw_entry: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(raw_entry, Mapping):
        raise RealityCompilerGateError(
            f"FAIL_CLOSED: entrada de {item_id} deve ser objeto JSON, "
            f"recebido {type(raw_entry).__name__}"
        )
    _validate_allowed_keys(raw_entry, ALLOWED_ENTRY_KEYS, f"item {item_id}")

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
    _validate_allowed_keys(payload, ALLOWED_MATRIX_ENVELOPE_KEYS, "matriz do Reality Compiler")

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
        validated[item_id] = _normalize_entry(item_id, entry)
    return validated


def _catalog_for_id(item_id: str) -> tuple[str, str]:
    if item_id in SUBSYSTEM_CATALOG:
        return "subsystems", SUBSYSTEM_CATALOG[item_id]
    if item_id in INVARIANT_CATALOG:
        return "invariants", INVARIANT_CATALOG[item_id]
    return "acceptance_criteria", ACCEPTANCE_CRITERIA_CATALOG[item_id]


def evaluate_reality_compiler_matrix(
    entries: Mapping[str, Mapping[str, Any]] | None = None,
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
            normalized_entries[item_id] = _normalize_entry(item_id, raw_entry)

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
    blocking_reasons.append(
        f"Exportador de vetores estruturais `RC-AC21` para `{RC_AC21_VECTOR_EXPORTER_TARGET}` "
        f"permanece adiado (`{RC_AC21_VECTOR_EXPORTER_STATUS}`); freeze bloqueado em modo fail-closed."
    )

    return {
        "schema_version": GATE_REPORT_SCHEMA_VERSION,
        "freeze_status": FREEZE_NOT_AUTHORIZED,
        "matrix_complete": matrix_complete,
        "rc_ac21_vector_exporter": {
            "criterion": "RC-AC21",
            "status": RC_AC21_VECTOR_EXPORTER_STATUS,
            "target": RC_AC21_VECTOR_EXPORTER_TARGET,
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
    """Formata resumo legível em pt-BR do relatório do portão."""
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
            f"{exporter['status']} (destino: {exporter['target']})"
        ),
        "Motivos de bloqueio:",
    ]
    for reason in report["blocking_reasons"]:
        lines.append(f"  - {reason}")
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Agrega a matriz do Reality Compiler (RC-M01..M12, RC-I01..I16, RC-AC01..AC25) "
            "e emite FREEZE_NOT_AUTHORIZED em modo fail-closed."
        )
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
        "--json",
        action="store_true",
        dest="emit_json",
        help="Imprime o relatório completo em formato JSON na saída padrão.",
    )
    parser.add_argument(
        "--allow-not-authorized",
        action="store_true",
        help="Retorna código de saída 0 mesmo quando o veredito for FREEZE_NOT_AUTHORIZED.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        entries = load_matrix_file(args.matrix) if args.matrix is not None else None
        report = evaluate_reality_compiler_matrix(entries)
    except RealityCompilerGateError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    serialized = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(serialized, encoding="utf-8")

    if args.emit_json:
        sys.stdout.write(serialized)
    else:
        print(format_human_report(report))

    if report["freeze_status"] != FREEZE_AUTHORIZED and not args.allow_not_authorized:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
