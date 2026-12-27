#!/usr/bin/env python3
"""Validador determinístico fail-closed de calibração probabilística do Risk Register.

Valida tabelas Markdown de riscos (`R*`) exigindo:
- probabilidade numérica calibrável em `[0.01, 0.99]` (decimal ou percentual `1%`–`99%`);
- critério objetivo e verificável de resolução (`Critério de Resolução` ou `Resolução`);
- estado válido (`Aberto`, `Ocorreu` ou `Não ocorreu`).

Quando houver riscos resolvidos (`Ocorreu` ou `Não ocorreu`), calcula o Brier Score:
    BS = (1 / N) * sum((p_i - y_i) ** 2)
onde `y_i = 1.0` para `Ocorreu` e `y_i = 0.0` para `Não ocorreu`.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PROBABILITY_MIN = 0.01
PROBABILITY_MAX = 0.99
MIN_RESOLUTION_LENGTH = 10
DEFAULT_RISK_REGISTER_PATH = Path(__file__).resolve().parents[2] / "ARKHE-RISK-REGISTER-v1.1.md"

VALID_STATES: dict[str, str] = {
    "aberto": "Aberto",
    "ocorreu": "Ocorreu",
    "não ocorreu": "Não ocorreu",
}

PLACEHOLDER_RESOLUTIONS: frozenset[str] = frozenset(
    {
        "",
        "-",
        "—",
        "--",
        "n/a",
        "na",
        "tbd",
        "todo",
        "a definir",
        "nenhum",
        "nenhuma",
        "pendente",
    }
)

RISK_ID_RE = re.compile(r"^R\d+$")
PROBABILITY_RE = re.compile(
    r"^\s*(?:p\s*=\s*)?([+-]?\d+(?:\.\d+)?)\s*(%)?(?:\s*\([^)]*\))?\s*$",
    re.IGNORECASE,
)
SEPARATOR_CELL_RE = re.compile(r"^:?-{3,}:?$")


@dataclass(frozen=True)
class RiskEntry:
    """Representa uma linha de risco calibrada extraída da tabela Markdown."""

    line_number: int
    risk_id: str
    risk_description: str
    probability_raw: str
    probability: float
    resolution_criterion: str
    state: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "line_number": self.line_number,
            "risk_id": self.risk_id,
            "risk_description": self.risk_description,
            "probability_raw": self.probability_raw,
            "probability": self.probability,
            "resolution_criterion": self.resolution_criterion,
            "state": self.state,
        }


@dataclass(frozen=True)
class ValidationResult:
    """Resultado consolidado da validação fail-closed do registro de riscos."""

    entries: tuple[RiskEntry, ...]
    errors: tuple[str, ...]
    resolved_count: int
    brier_score: float | None

    @property
    def is_valid(self) -> bool:
        return len(self.errors) == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_valid": self.is_valid,
            "total_risks": len(self.entries),
            "resolved_count": self.resolved_count,
            "brier_score": self.brier_score,
            "errors": list(self.errors),
            "entries": [entry.to_dict() for entry in self.entries],
        }


def _strip_markdown(text: str) -> str:
    """Remove marcações inline de ênfase e código preservando o conteúdo textual."""
    return re.sub(r"\*\*|__", "", text).replace("`", "").strip()


def _normalize_header(text: str) -> str:
    """Normaliza nome de coluna para comparação determinística sem acentos."""
    cleaned = _strip_markdown(text).lower()
    collapsed = " ".join(cleaned.split())
    decomposed = unicodedata.normalize("NFKD", collapsed)
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


def _split_markdown_row(line: str) -> list[str]:
    """Divide uma linha de tabela Markdown delimitada por `|` em células."""
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|"):
        stripped = stripped[:-1]
    return [cell.strip() for cell in stripped.split("|")]


def _is_separator_row(cells: Sequence[str]) -> bool:
    """Retorna True se todas as células representam a linha separadora de tabela Markdown."""
    return bool(cells) and all(SEPARATOR_CELL_RE.match(cell.strip()) for cell in cells)


def parse_probability(raw: str) -> tuple[float | None, str | None]:
    """Extrai e valida probabilidade numérica calibrável em `[0.01, 0.99]`.

    Rejeita rótulos exclusivamente verbais (ex.: `"Alta"`, `"Média"`, `"Baixa"`),
    formatos ambíguos e valores fora de `[0.01, 0.99]`.
    """
    cleaned = _strip_markdown(raw)
    if not cleaned:
        return None, "FAIL_CLOSED: probabilidade ausente."

    match = PROBABILITY_RE.match(cleaned)
    if match is None:
        return (
            None,
            "FAIL_CLOSED: probabilidade sem âncora numérica calibrável "
            f"({cleaned!r}); rótulos exclusivamente verbais são rejeitados.",
        )

    value = float(match.group(1))
    if match.group(2) == "%":
        value /= 100.0

    if not math.isfinite(value) or not (PROBABILITY_MIN <= value <= PROBABILITY_MAX):
        return (
            None,
            f"FAIL_CLOSED: probabilidade {value:.4f} (origem: {cleaned!r}) fora do "
            f"intervalo calibrável [{PROBABILITY_MIN:.2f}, {PROBABILITY_MAX:.2f}].",
        )

    return round(value, 6), None


def validate_resolution_criterion(raw: str) -> tuple[str | None, str | None]:
    """Valida a presença de critério objetivo e verificável de resolução."""
    cleaned = _strip_markdown(raw)
    if cleaned.lower() in PLACEHOLDER_RESOLUTIONS or len(cleaned) < MIN_RESOLUTION_LENGTH:
        return (
            None,
            f"FAIL_CLOSED: critério de resolução ausente ou não objetivo ({cleaned!r}).",
        )
    return cleaned, None


def parse_state(raw: str) -> tuple[str | None, str | None]:
    """Valida o estado do risco no domínio fechado `{Aberto, Ocorreu, Não ocorreu}`."""
    cleaned = _strip_markdown(raw)
    canonical = VALID_STATES.get(cleaned.lower())
    if canonical is None:
        allowed = ", ".join(sorted(VALID_STATES.values()))
        return (
            None,
            f"FAIL_CLOSED: estado inválido ({cleaned!r}); valores permitidos: {allowed}.",
        )
    return canonical, None


def compute_brier_score(entries: Sequence[RiskEntry]) -> float | None:
    """Calcula o Brier Score para riscos resolvidos (`Ocorreu` / `Não ocorreu`)."""
    resolved = [entry for entry in entries if entry.state in {"Ocorreu", "Não ocorreu"}]
    if not resolved:
        return None
    squared_errors = [
        (entry.probability - (1.0 if entry.state == "Ocorreu" else 0.0)) ** 2 for entry in resolved
    ]
    return sum(squared_errors) / len(resolved)


def validate_risk_register_markdown(markdown_text: str) -> ValidationResult:
    """Valida um documento Markdown de Risk Register em modo fail-closed."""
    lines = markdown_text.splitlines()
    header_idx: int | None = None
    header_map: dict[str, int] = {}

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not (stripped.startswith("|") and stripped.endswith("|")):
            continue
        cells = _split_markdown_row(stripped)
        normalized = [_normalize_header(cell) for cell in cells]
        if "id" in normalized and "probabilidade" in normalized:
            header_idx = idx
            header_map = {name: pos for pos, name in enumerate(normalized)}
            break

    if header_idx is None:
        return ValidationResult(
            entries=(),
            errors=(
                "FAIL_CLOSED: tabela de riscos com colunas 'ID' e 'Probabilidade' não encontrada.",
            ),
            resolved_count=0,
            brier_score=None,
        )

    errors: list[str] = []
    id_col = header_map["id"]
    prob_col = header_map["probabilidade"]
    risk_col = header_map.get("risco")

    resolution_col = header_map.get("criterio de resolucao")
    if resolution_col is None:
        resolution_col = header_map.get("resolucao")
    if resolution_col is None:
        errors.append(
            "FAIL_CLOSED: coluna obrigatória 'Critério de Resolução' (ou 'Resolução') ausente na tabela."
        )

    state_col = header_map.get("estado")
    if state_col is None:
        errors.append("FAIL_CLOSED: coluna obrigatória 'Estado' ausente na tabela.")

    if errors:
        return ValidationResult(
            entries=(),
            errors=tuple(errors),
            resolved_count=0,
            brier_score=None,
        )

    assert resolution_col is not None
    assert state_col is not None
    max_required_col = max(id_col, prob_col, resolution_col, state_col)

    entries: list[RiskEntry] = []
    seen_ids: set[str] = set()
    rows_inspected = 0

    for idx in range(header_idx + 1, len(lines)):
        line_number = idx + 1
        stripped = lines[idx].strip()
        if not (stripped.startswith("|") and stripped.endswith("|")):
            if rows_inspected > 0 or idx > header_idx + 1:
                break
            continue

        cells = _split_markdown_row(stripped)
        if _is_separator_row(cells):
            continue

        rows_inspected += 1
        if len(cells) <= max_required_col:
            errors.append(
                f"FAIL_CLOSED: linha {line_number} possui apenas {len(cells)} colunas "
                f"(esperado mínimo de {max_required_col + 1})."
            )
            continue

        risk_id = _strip_markdown(cells[id_col])
        if not RISK_ID_RE.match(risk_id):
            errors.append(
                f"FAIL_CLOSED: linha {line_number} contém identificador de risco inválido "
                f"({risk_id!r}); esperado padrão 'R<número>'."
            )
            continue

        if risk_id in seen_ids:
            errors.append(f"FAIL_CLOSED: linha {line_number} repete o identificador {risk_id!r}.")
            continue
        seen_ids.add(risk_id)

        row_errors: list[str] = []
        prob_raw = cells[prob_col]
        probability, prob_err = parse_probability(prob_raw)
        if prob_err is not None:
            row_errors.append(f"{risk_id} (linha {line_number}): {prob_err}")

        resolution, res_err = validate_resolution_criterion(cells[resolution_col])
        if res_err is not None:
            row_errors.append(f"{risk_id} (linha {line_number}): {res_err}")

        state, state_err = parse_state(cells[state_col])
        if state_err is not None:
            row_errors.append(f"{risk_id} (linha {line_number}): {state_err}")

        if row_errors:
            errors.extend(row_errors)
            continue

        assert probability is not None
        assert resolution is not None
        assert state is not None
        risk_desc = (
            _strip_markdown(cells[risk_col])
            if risk_col is not None and risk_col < len(cells)
            else ""
        )
        entries.append(
            RiskEntry(
                line_number=line_number,
                risk_id=risk_id,
                risk_description=risk_desc,
                probability_raw=_strip_markdown(prob_raw),
                probability=probability,
                resolution_criterion=resolution,
                state=state,
            )
        )

    if rows_inspected == 0:
        errors.append("FAIL_CLOSED: nenhuma linha de risco (R*) encontrada na tabela.")

    resolved_count = sum(1 for entry in entries if entry.state in {"Ocorreu", "Não ocorreu"})
    brier_score = compute_brier_score(entries)
    return ValidationResult(
        entries=tuple(entries),
        errors=tuple(errors),
        resolved_count=resolved_count,
        brier_score=brier_score,
    )


def validate_risk_register_file(path: Path) -> ValidationResult:
    """Lê e valida um arquivo Markdown de Risk Register em modo fail-closed."""
    if not path.is_file():
        return ValidationResult(
            entries=(),
            errors=(f"FAIL_CLOSED: arquivo de registro de riscos não encontrado: {path}",),
            resolved_count=0,
            brier_score=None,
        )
    content = path.read_text(encoding="utf-8")
    return validate_risk_register_markdown(content)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Valida calibração probabilística (p em [0.01, 0.99]), critério objetivo de "
            "resolução e Brier Score em registro de riscos Markdown."
        )
    )
    parser.add_argument(
        "--file",
        type=Path,
        default=DEFAULT_RISK_REGISTER_PATH,
        help="Caminho para o arquivo Markdown de registro de riscos.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Imprime o relatório de validação em formato JSON estruturado.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    result = validate_risk_register_file(args.file)

    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    elif result.is_valid:
        brier_text = f"{result.brier_score:.6f}" if result.brier_score is not None else "N/A"
        print(
            f"OK: {len(result.entries)} riscos calibrados em {args.file} "
            f"(resolvidos: {result.resolved_count}, Brier Score: {brier_text})."
        )
    else:
        for err in result.errors:
            print(err, file=sys.stderr)

    return 0 if result.is_valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
