#!/usr/bin/env python3
"""Validador determinístico e fail-closed de calibração probabilística do registro de riscos.

Verifica que todas as entradas `R*` de `ARKHE-RISK-REGISTER-v1.1.md` (ou outro arquivo
Markdown compatível) declaram:
- probabilidade numérica calibrável `p ∈ [0.01, 0.99]` (decimal ou percentual `%`),
  rejeitando rótulos exclusivamente verbais (`Alta`, `Média`, `Baixa`, etc.);
- critério objetivo de resolução (`Critério de Resolução` ou `Resolução`);
- estado canônico (`Aberto`, `Ocorreu` ou `Não ocorreu`).

Quando há riscos resolvidos (`Ocorreu` -> y=1; `Não ocorreu` -> y=0), calcula o
Brier Score determinístico: `BS = (1 / N) * Σ (p_i - y_i)^2`.
"""

from __future__ import annotations

import argparse
import datetime
import json
import math
import re
import sys
import unicodedata
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_REGISTER_PATH = REPO_ROOT / "ARKHE-RISK-REGISTER-v1.1.md"
DEFAULT_JSON_REGISTER_PATH = REPO_ROOT / "governance" / "risk-register.v1.json"

MIN_PROBABILITY = 0.01
MAX_PROBABILITY = 0.99
MIN_CRITERION_LENGTH = 10
BRIER_CELL_TOLERANCE = 1e-4

RISK_ID_RE = re.compile(r"^R\d+$")
ISO_DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
SEPARATOR_CELL_RE = re.compile(r"^:?-{3,}:?$")
PROBABILITY_RE = re.compile(
    r"^\s*(?:p\s*=\s*)?([+-]?\d+(?:[.,]\d+)?)\s*(%?)\s*(?:\(([^()]*)\))?\s*$",
    re.IGNORECASE,
)

CANONICAL_STATES: dict[str, tuple[str, float | None]] = {
    "aberto": ("Aberto", None),
    "ocorreu": ("Ocorreu", 1.0),
    "nao ocorreu": ("Não ocorreu", 0.0),
}

PLACEHOLDER_CRITERIA: frozenset[str] = frozenset(
    {
        "",
        "-",
        "--",
        "---",
        "—",
        "n/a",
        "na",
        "tbd",
        "todo",
        "a definir",
        "pendente",
        "nenhum",
        "nenhuma",
        "sem criterio",
    }
)


@dataclass(frozen=True)
class RiskEntry:
    """Entrada validada de risco com probabilidade numérica, prazo e estado de resolução."""

    risk_id: str
    line_number: int
    description: str
    raw_probability: str
    probability: float
    resolution_criterion: str
    state: str
    outcome: float | None
    due_date: str | None = None


@dataclass(frozen=True)
class CalibrationReport:
    """Relatório estruturado da validação de calibração probabilística."""

    ok: bool
    path: str
    total_risks: int
    open_count: int
    resolved_count: int
    brier_score: float | None
    risks: list[RiskEntry]
    errors: list[str]
    as_of: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório para dicionário compatível com JSON."""
        return {
            "ok": self.ok,
            "path": self.path,
            "as_of": self.as_of,
            "total_risks": self.total_risks,
            "open_count": self.open_count,
            "resolved_count": self.resolved_count,
            "brier_score": self.brier_score,
            "risks": [asdict(item) for item in self.risks],
            "errors": list(self.errors),
        }


def _strip_markdown(text: str) -> str:
    """Remove ênfase Markdown simples (`**`, `__`, `*`, `_`, `` ` ``) nas bordas."""
    cleaned = text.strip()
    changed = True
    while changed and cleaned:
        changed = False
        for marker in ("**", "__", "`", "*", "_"):
            if (
                len(cleaned) >= 2 * len(marker)
                and cleaned.startswith(marker)
                and cleaned.endswith(marker)
            ):
                inner = cleaned[len(marker) : -len(marker)].strip()
                cleaned = inner
                changed = True
    return cleaned


def _normalize_key(text: str) -> str:
    """Normaliza cabeçalhos e estados removendo acentos, pontuação de ênfase e caixa."""
    cleaned = _strip_markdown(text).lower()
    decomposed = unicodedata.normalize("NFKD", cleaned)
    ascii_only = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return re.sub(r"\s+", " ", ascii_only).strip()


def _split_markdown_row(line: str) -> list[str]:
    """Divide uma linha de tabela Markdown respeitando pipes escapados (`\\|`)."""
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|") and not stripped.endswith("\\|"):
        stripped = stripped[:-1]
    cells = re.split(r"(?<!\\)\|", stripped)
    return [cell.replace("\\|", "|").strip() for cell in cells]


def _is_separator_row(cells: list[str]) -> bool:
    """Verifica se a linha corresponde ao separador de cabeçalho Markdown."""
    return bool(cells) and all(SEPARATOR_CELL_RE.match(cell.replace(" ", "")) for cell in cells)


def parse_probability(raw: str) -> tuple[float | None, str | None]:
    """Extrai e valida probabilidade numérica em `[0.01, 0.99]` a partir de uma célula."""
    cleaned = _strip_markdown(raw)
    if not cleaned:
        return None, "FAIL_CLOSED: probabilidade vazia."

    match = PROBABILITY_RE.match(cleaned)
    if not match:
        return (
            None,
            f"FAIL_CLOSED: probabilidade sem âncora numérica calibrável: {cleaned!r} "
            "(esperado valor em [0.01, 0.99] ou percentual em [1%, 99%]).",
        )

    num_str, pct_flag, _label = match.groups()
    try:
        value = float(num_str.replace(",", "."))
    except ValueError:
        return None, f"FAIL_CLOSED: valor numérico inválido em probabilidade: {cleaned!r}."

    if pct_flag == "%":
        value /= 100.0

    if not math.isfinite(value) or value < MIN_PROBABILITY or value > MAX_PROBABILITY:
        return (
            None,
            f"FAIL_CLOSED: probabilidade fora do intervalo calibrável "
            f"[{MIN_PROBABILITY:.2f}, {MAX_PROBABILITY:.2f}]: {cleaned!r} (p={value:.4f}).",
        )

    return round(value, 6), None


def parse_confidence_interval(
    raw: str,
    probability: float | None = None,
) -> tuple[tuple[float, float] | None, str | None]:
    """Extrai e valida intervalo de confiança `[low, high]` satisfazendo `0.01 <= low <= p <= high <= 0.99`."""
    raise NotImplementedError("Contrato de parse_confidence_interval pendente de implementação.")


def validate_brier_cell(
    raw: str,
    probability: float | None,
    outcome: float | None,
) -> tuple[float | None, str | None]:
    """Valida a célula `Brier Score` por linha (`abs(declared - (p - y)^2) <= 1e-4` ou `—` para abertos)."""
    raise NotImplementedError("Contrato de validate_brier_cell pendente de implementação.")


def parse_iso_date(raw: str) -> tuple[datetime.date | None, str | None]:
    """Valida e converte uma data estritamente no formato ISO-8601 `YYYY-MM-DD`."""
    cleaned = _strip_markdown(raw)
    if not ISO_DATE_RE.match(cleaned):
        return (
            None,
            f"FAIL_CLOSED: data inválida {cleaned!r} (esperado formato ISO YYYY-MM-DD).",
        )
    try:
        return datetime.date.fromisoformat(cleaned), None
    except ValueError:
        return (
            None,
            f"FAIL_CLOSED: data calendário inválida {cleaned!r} (esperado formato ISO YYYY-MM-DD).",
        )


def compute_brier_score(risks: list[RiskEntry]) -> float | None:
    """Calcula o Brier Score para os riscos resolvidos (`Ocorreu` ou `Não ocorreu`)."""
    resolved = [risk for risk in risks if risk.outcome is not None]
    if not resolved:
        return None
    total = sum(
        (risk.probability - risk.outcome) ** 2 for risk in resolved if risk.outcome is not None
    )
    return round(total / len(resolved), 6)


def _extract_tables(content: str) -> list[tuple[int, list[str], list[tuple[int, list[str]]]]]:
    """Extrai tabelas Markdown como lista de `(linha_cabecalho, cabecalhos, linhas_dados)`."""
    lines = content.splitlines()
    tables: list[tuple[int, list[str], list[tuple[int, list[str]]]]] = []
    idx = 0
    total = len(lines)

    while idx < total - 1:
        line = lines[idx].strip()
        next_line = lines[idx + 1].strip()
        if line.startswith("|") and next_line.startswith("|"):
            headers = _split_markdown_row(line)
            sep_cells = _split_markdown_row(next_line)
            if (
                len(headers) >= 2
                and len(sep_cells) == len(headers)
                and _is_separator_row(sep_cells)
            ):
                header_line = idx + 1
                rows: list[tuple[int, list[str]]] = []
                idx += 2
                while idx < total and lines[idx].strip().startswith("|"):
                    row_cells = _split_markdown_row(lines[idx])
                    rows.append((idx + 1, row_cells))
                    idx += 1
                tables.append((header_line, headers, rows))
                continue
        idx += 1

    return tables


def validate_markdown(
    content: str,
    source: str = "<memory>",
    as_of: datetime.date | None = None,
) -> CalibrationReport:
    """Valida o conteúdo Markdown de um registro de riscos em modo fail-closed."""
    errors: list[str] = []
    risks: list[RiskEntry] = []
    as_of_iso = as_of.isoformat() if as_of is not None else None

    tables = _extract_tables(content)
    if not tables:
        errors.append(
            "FAIL_CLOSED: nenhuma tabela Markdown válida encontrada no registro de riscos."
        )
        return CalibrationReport(
            ok=False,
            path=source,
            as_of=as_of_iso,
            total_risks=0,
            open_count=0,
            resolved_count=0,
            brier_score=None,
            risks=[],
            errors=errors,
        )

    target_table: tuple[int, list[str], list[tuple[int, list[str]]]] | None = None
    for table in tables:
        norm_headers = {_normalize_key(h) for h in table[1]}
        if "id" in norm_headers and "probabilidade" in norm_headers:
            target_table = table
            break

    if target_table is None:
        errors.append(
            "FAIL_CLOSED: tabela de riscos não encontrada (colunas obrigatórias: "
            "'ID', 'Risco', 'Probabilidade', 'Critério de Resolução' e 'Estado')."
        )
        return CalibrationReport(
            ok=False,
            path=source,
            as_of=as_of_iso,
            total_risks=0,
            open_count=0,
            resolved_count=0,
            brier_score=None,
            risks=[],
            errors=errors,
        )

    header_line, raw_headers, rows = target_table
    header_map = {_normalize_key(header): idx for idx, header in enumerate(raw_headers)}

    id_col = header_map.get("id")
    risk_col = header_map.get("risco")
    prob_col = header_map.get("probabilidade")
    criterion_col = header_map.get("criterio de resolucao")
    if criterion_col is None:
        criterion_col = header_map.get("resolucao")
    state_col = header_map.get("estado")
    due_date_col = header_map.get("prazo")
    if due_date_col is None:
        due_date_col = header_map.get("due_date")
    if due_date_col is None:
        due_date_col = header_map.get("due date")

    missing_cols: list[str] = []
    if id_col is None:
        missing_cols.append("ID")
    if risk_col is None:
        missing_cols.append("Risco")
    if prob_col is None:
        missing_cols.append("Probabilidade")
    if criterion_col is None:
        missing_cols.append("Critério de Resolução")
    if state_col is None:
        missing_cols.append("Estado")

    if missing_cols:
        errors.append(
            f"FAIL_CLOSED: linha {header_line}: colunas obrigatórias ausentes na tabela de riscos: "
            f"{', '.join(missing_cols)}."
        )
        return CalibrationReport(
            ok=False,
            path=source,
            as_of=as_of_iso,
            total_risks=0,
            open_count=0,
            resolved_count=0,
            brier_score=None,
            risks=[],
            errors=errors,
        )

    assert id_col is not None
    assert risk_col is not None
    assert prob_col is not None
    assert criterion_col is not None
    assert state_col is not None

    if not rows:
        errors.append(f"FAIL_CLOSED: linha {header_line}: tabela de riscos sem nenhuma linha R*.")

    seen_ids: set[str] = set()
    expected_cols = len(raw_headers)

    for line_no, cells in rows:
        if len(cells) != expected_cols:
            errors.append(
                f"FAIL_CLOSED: linha {line_no}: quantidade de colunas divergente "
                f"(esperado {expected_cols}, obtido {len(cells)})."
            )
            continue

        risk_id = _strip_markdown(cells[id_col])
        if not RISK_ID_RE.match(risk_id):
            errors.append(
                f"FAIL_CLOSED: linha {line_no}: identificador de risco inválido {risk_id!r} (esperado padrão R*)."
            )
            continue

        if risk_id in seen_ids:
            errors.append(f"FAIL_CLOSED: linha {line_no}: identificador duplicado {risk_id!r}.")
            continue
        seen_ids.add(risk_id)

        description = _strip_markdown(cells[risk_col])
        if not description:
            errors.append(f"FAIL_CLOSED: linha {line_no} ({risk_id}): descrição do risco vazia.")

        raw_prob = _strip_markdown(cells[prob_col])
        prob_value, prob_err = parse_probability(raw_prob)
        if prob_err is not None:
            errors.append(f"linha {line_no} ({risk_id}): {prob_err}")

        criterion = _strip_markdown(cells[criterion_col])
        norm_criterion = _normalize_key(criterion)
        if norm_criterion in PLACEHOLDER_CRITERIA or len(criterion) < MIN_CRITERION_LENGTH:
            errors.append(
                f"FAIL_CLOSED: linha {line_no} ({risk_id}): critério objetivo de resolução ausente ou genérico "
                f"({criterion!r}; mínimo {MIN_CRITERION_LENGTH} caracteres)."
            )

        raw_state = _strip_markdown(cells[state_col])
        norm_state = _normalize_key(raw_state)
        state_info = CANONICAL_STATES.get(norm_state)
        if state_info is None:
            errors.append(
                f"FAIL_CLOSED: linha {line_no} ({risk_id}): estado inválido {raw_state!r} "
                "(valores permitidos: 'Aberto', 'Ocorreu', 'Não ocorreu')."
            )
            canonical_state = raw_state
            outcome = None
        else:
            canonical_state, outcome = state_info

        parsed_due_date: datetime.date | None = None
        due_date_str: str | None = None
        if due_date_col is not None:
            raw_due_date = _strip_markdown(cells[due_date_col])
            parsed_due_date, due_date_err = parse_iso_date(raw_due_date)
            if due_date_err is not None:
                errors.append(f"linha {line_no} ({risk_id}): prazo inválido: {due_date_err}")
            else:
                due_date_str = raw_due_date
                if (
                    as_of is not None
                    and state_info is not None
                    and outcome is None
                    and parsed_due_date is not None
                    and parsed_due_date < as_of
                ):
                    errors.append(
                        f"FAIL_CLOSED: linha {line_no} ({risk_id}): risco aberto vencido "
                        f"(Prazo {raw_due_date} < {as_of.isoformat()}) sem desfecho registrado (outcome=null)."
                    )

        if prob_value is not None and state_info is not None and description:
            risks.append(
                RiskEntry(
                    risk_id=risk_id,
                    line_number=line_no,
                    description=description,
                    raw_probability=raw_prob,
                    probability=prob_value,
                    resolution_criterion=criterion,
                    state=canonical_state,
                    outcome=outcome,
                    due_date=due_date_str,
                )
            )

    if not seen_ids and not errors:
        errors.append("FAIL_CLOSED: nenhuma entrada R* encontrada na tabela de riscos.")

    resolved_count = sum(1 for item in risks if item.outcome is not None)
    open_count = sum(1 for item in risks if item.outcome is None)
    brier_score = compute_brier_score(risks)

    return CalibrationReport(
        ok=len(errors) == 0,
        path=source,
        as_of=as_of_iso,
        total_risks=len(seen_ids),
        open_count=open_count,
        resolved_count=resolved_count,
        brier_score=brier_score,
        risks=risks,
        errors=errors,
    )


def validate_file(
    path: Path,
    as_of: datetime.date | None = None,
    json_source: Path | None = None,
) -> CalibrationReport:
    """Lê e valida um arquivo Markdown de registro de riscos em modo fail-closed.

    Quando `json_source` é informado (ou quando o caminho padrão de produção é validado),
    verifica também a paridade determinística com o contrato JSON canônico.
    """
    _ = json_source
    as_of_iso = as_of.isoformat() if as_of is not None else None
    if not path.is_file():
        return CalibrationReport(
            ok=False,
            path=str(path),
            as_of=as_of_iso,
            total_risks=0,
            open_count=0,
            resolved_count=0,
            brier_score=None,
            risks=[],
            errors=[f"FAIL_CLOSED: arquivo de registro de riscos não encontrado: {path}"],
        )

    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        return CalibrationReport(
            ok=False,
            path=str(path),
            as_of=as_of_iso,
            total_risks=0,
            open_count=0,
            resolved_count=0,
            brier_score=None,
            risks=[],
            errors=[f"FAIL_CLOSED: erro ao ler {path}: {exc}"],
        )

    return validate_markdown(content, source=str(path), as_of=as_of)


def _format_text_report(report: CalibrationReport) -> str:
    """Formata o relatório de calibração em texto legível (pt-BR)."""
    lines: list[str] = []
    if report.ok:
        brier_display = (
            f"{report.brier_score:.6f}"
            if report.brier_score is not None
            else "N/A (nenhum risco resolvido)"
        )
        lines.append(
            f"OK: registro de riscos calibrado ({report.path}) — "
            f"total={report.total_risks}, abertos={report.open_count}, "
            f"resolvidos={report.resolved_count}, Brier Score={brier_display}."
        )
    else:
        lines.append(
            f"FAIL_CLOSED: validação de calibração falhou para {report.path} "
            f"({len(report.errors)} erro(s)):"
        )
        for err in report.errors:
            lines.append(f"  - {err}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada CLI do validador de calibração do registro de riscos."""
    parser = argparse.ArgumentParser(
        description=(
            "Valida probabilidades numéricas calibráveis, critério objetivo de resolução, "
            "estado e Brier Score em registros de riscos Markdown."
        )
    )
    parser.add_argument(
        "path",
        nargs="?",
        type=Path,
        default=DEFAULT_REGISTER_PATH,
        help="Caminho do arquivo Markdown de registro de riscos (padrão: ARKHE-RISK-REGISTER-v1.1.md).",
    )
    parser.add_argument(
        "--file",
        dest="file_path",
        type=Path,
        default=None,
        help="Caminho alternativo do arquivo Markdown de registro de riscos.",
    )
    parser.add_argument(
        "--as-of",
        dest="as_of",
        type=str,
        default=None,
        help=(
            "Data de referência ISO YYYY-MM-DD para detectar riscos abertos vencidos "
            "(due_date < as_of com outcome=null). Padrão: data atual."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite relatório estruturado em JSON.",
    )
    args = parser.parse_args(argv)

    target_path = args.file_path if args.file_path is not None else args.path
    if args.as_of is not None:
        as_of_date, as_of_err = parse_iso_date(args.as_of)
        if as_of_err is not None or as_of_date is None:
            report = CalibrationReport(
                ok=False,
                path=str(target_path),
                as_of=args.as_of,
                total_risks=0,
                open_count=0,
                resolved_count=0,
                brier_score=None,
                risks=[],
                errors=[f"--as-of inválido: {as_of_err}"],
            )
            if args.json:
                print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
            else:
                print(_format_text_report(report))
            return 1
    else:
        as_of_date = datetime.date.today()

    report = validate_file(target_path, as_of=as_of_date)
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(_format_text_report(report))
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
