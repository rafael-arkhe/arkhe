#!/usr/bin/env python3
"""Validador determinístico e fail-closed de calibração probabilística do registro de riscos.

Verifica que todas as entradas `R*` de `ARKHE-RISK-REGISTER-v1.1.md` (ou outro arquivo
Markdown compatível) declaram:
- probabilidade numérica calibrável `p ∈ [0.01, 0.99]` (decimal ou percentual `%`),
  rejeitando rótulos exclusivamente verbais (`Alta`, `Média`, `Baixa`, etc.);
- intervalo de confiança numérico `[low, high]` com `0.01 <= low <= p <= high <= 0.99`
  (quando a coluna estiver presente);
- critério objetivo de resolução (`Critério de Resolução` ou `Resolução`);
- estado canônico (`Aberto`, `Ocorreu` ou `Não ocorreu`);
- `Brier Score` declarado por linha compatível com `(p - y)^2` (tolerância `1e-4`) para
  riscos resolvidos e marcador `—` para riscos abertos (quando a coluna estiver presente);
- paridade determinística com `governance/risk-register.v1.json` via `--json-source`
  (habilitada por padrão para `ARKHE-RISK-REGISTER-v1.1.md`).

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
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from strict_json_f01 import StrictJsonError, parse_strict_json  # noqa: E402

DEFAULT_REGISTER_PATH = REPO_ROOT / "ARKHE-RISK-REGISTER-v1.1.md"
DEFAULT_JSON_REGISTER_PATH = REPO_ROOT / "governance" / "risk-register.v1.json"

MIN_PROBABILITY = 0.01
MAX_PROBABILITY = 0.99
MIN_CRITERION_LENGTH = 10
BRIER_CELL_TOLERANCE = 1e-4
DEFAULT_WARN_WITHIN_DAYS = 7

RISK_ID_RE = re.compile(r"\AR\d+\Z", re.ASCII)
ISO_DATE_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}\Z", re.ASCII)
SEPARATOR_CELL_RE = re.compile(r"^:?-{3,}:?$")
PROBABILITY_RE = re.compile(
    r"^\s*(?:p\s*=\s*)?([+-]?\d+(?:[.,]\d+)?)\s*(%?)\s*(?:\(([^()]*)\))?\s*$",
    re.IGNORECASE,
)
CONFIDENCE_INTERVAL_RE = re.compile(
    r"^\[\s*([+-]?\d+(?:[.,]\d+)?)\s*(%?)\s*[,;]\s*([+-]?\d+(?:[.,]\d+)?)\s*(%?)\s*\]$"
)
BRIER_VALUE_RE = re.compile(r"^[+-]?\d+(?:[.,]\d+)?$")
VERBAL_TABLE_ROW_RE = re.compile(
    r"^\|\s*\*{0,2}R[1-9][0-9]*\*{0,2}\s*\|[^|]+\|\s*\*{0,2}(Alta|Média|Baixa)\b",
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
PLACEHOLDER_CRITERION_RE = re.compile(
    r"(?:"
    r"\b(?:tbd|tba|fixme|xxx|wip|placeholder|nao aplicavel|not applicable)\b"
    r"|\bn\s*/\s*a\b"
    r"|\b(?:a definir|a ser definid[oa]|por definir|em definicao|"
    r"pendente de definicao|aguardando definicao|sem criterio|sem definicao|"
    r"to be determined|to be defined|coming soon|em breve)\b"
    r"|^(?:pendente|em aberto)\b"
    r"|^nenhum(?:a)?(?:\s+(?:criterio|definid[oa]|definicao|aplicavel))?\s*$"
    r"|^todo(?:\s*[:\-–—]|\s+(?:definir|preencher)\b|$)"
    r")"
)
UPPERCASE_TODO_RE = re.compile(r"(?:^|[\s(\[\-–—])TODO(?=$|[\s:)\]\-–—])")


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
    confidence_interval: tuple[float, float] | None = None
    declared_brier_score: float | None = None


@dataclass(frozen=True)
class ExpiringRiskWarning:
    """Aviso preventivo não-bloqueante para risco aberto próximo do vencimento."""

    risk_id: str
    line_number: int
    due_date: str
    days_remaining: int
    message: str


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
    warn_within_days: int = DEFAULT_WARN_WITHIN_DAYS
    expiring_soon: list[ExpiringRiskWarning] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório para dicionário compatível com JSON."""
        return {
            "ok": self.ok,
            "path": self.path,
            "as_of": self.as_of,
            "warn_within_days": self.warn_within_days,
            "total_risks": self.total_risks,
            "open_count": self.open_count,
            "resolved_count": self.resolved_count,
            "brier_score": self.brier_score,
            "risks": [asdict(item) for item in self.risks],
            "expiring_soon": [asdict(item) for item in self.expiring_soon],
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


def is_placeholder_resolution_criterion(text: str) -> bool:
    """Retorna True se o critério de resolução for vazio, curto demais ou placeholder cosmético."""
    if not isinstance(text, str):
        return True
    cleaned = _strip_markdown(text)
    norm = _normalize_key(cleaned)
    if not norm or len(cleaned) < MIN_CRITERION_LENGTH or norm in PLACEHOLDER_CRITERIA:
        return True
    words_only = re.sub(r"[^a-z0-9]+", " ", norm).strip()
    alnum_only = words_only.replace(" ", "")
    if (
        len(words_only) < MIN_CRITERION_LENGTH
        or words_only in PLACEHOLDER_CRITERIA
        or len(set(alnum_only)) < 3
    ):
        return True
    if PLACEHOLDER_CRITERION_RE.search(norm) or UPPERCASE_TODO_RE.search(cleaned):
        return True
    return False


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
    cleaned = _strip_markdown(raw)
    if not cleaned:
        return None, "FAIL_CLOSED: intervalo de confiança vazio."

    match = CONFIDENCE_INTERVAL_RE.match(cleaned)
    if not match:
        return (
            None,
            f"FAIL_CLOSED: intervalo de confiança sem formato numérico válido: {cleaned!r} "
            f"(esperado [low, high] com {MIN_PROBABILITY:.2f} <= low <= p <= high <= {MAX_PROBABILITY:.2f}).",
        )

    low_str, low_pct, high_str, high_pct = match.groups()
    try:
        low = float(low_str.replace(",", "."))
        high = float(high_str.replace(",", "."))
    except ValueError:
        return None, f"FAIL_CLOSED: valor numérico inválido no intervalo de confiança: {cleaned!r}."

    if low_pct == "%":
        low /= 100.0
    if high_pct == "%":
        high /= 100.0

    if (
        not math.isfinite(low)
        or not math.isfinite(high)
        or low < MIN_PROBABILITY
        or low > MAX_PROBABILITY
        or high < MIN_PROBABILITY
        or high > MAX_PROBABILITY
    ):
        return (
            None,
            f"FAIL_CLOSED: intervalo de confiança fora dos limites calibráveis "
            f"[{MIN_PROBABILITY:.2f}, {MAX_PROBABILITY:.2f}]: {cleaned!r} "
            f"(low={low:.4f}, high={high:.4f}).",
        )

    if low > high:
        return (
            None,
            f"FAIL_CLOSED: intervalo de confiança invertido (low > high): {cleaned!r} "
            f"(low={low:.4f}, high={high:.4f}).",
        )

    low_r = round(low, 6)
    high_r = round(high, 6)
    if probability is not None:
        prob_r = round(probability, 6)
        if not (low_r <= prob_r <= high_r):
            return (
                None,
                f"FAIL_CLOSED: intervalo de confiança {cleaned!r} não contém a probabilidade "
                f"p={prob_r:.4f} (esperado {MIN_PROBABILITY:.2f} <= low <= p <= high <= {MAX_PROBABILITY:.2f}).",
            )

    return (low_r, high_r), None


def validate_brier_cell(
    raw: str,
    probability: float | None,
    outcome: float | None,
) -> tuple[float | None, str | None]:
    """Valida a célula `Brier Score` por linha (`abs(declared - (p - y)^2) <= 1e-4` ou `—` para abertos)."""
    cleaned = _strip_markdown(raw)
    if outcome is None:
        if cleaned != "—":
            return (
                None,
                f"FAIL_CLOSED: Brier Score de risco aberto deve usar o marcador '—' "
                f"(recebido {cleaned!r}).",
            )
        return None, None

    if not cleaned or not BRIER_VALUE_RE.match(cleaned):
        return (
            None,
            f"FAIL_CLOSED: Brier Score inválido para risco resolvido: {cleaned!r} "
            "(esperado valor numérico em [0.0, 1.0]).",
        )

    try:
        declared = float(cleaned.replace(",", "."))
    except ValueError:
        return None, f"FAIL_CLOSED: valor numérico inválido em Brier Score: {cleaned!r}."

    if not math.isfinite(declared) or declared < 0.0 or declared > 1.0:
        return (
            None,
            f"FAIL_CLOSED: Brier Score fora do domínio [0.0, 1.0]: {cleaned!r}.",
        )

    if probability is not None:
        expected = (probability - outcome) ** 2
        if abs(declared - expected) > BRIER_CELL_TOLERANCE:
            return (
                None,
                f"FAIL_CLOSED: Brier Score declarado divergente "
                f"(declarado={declared:.4f}, esperado={expected:.4f}, "
                f"tolerância={BRIER_CELL_TOLERANCE:g}).",
            )

    return round(declared, 6), None


def parse_iso_date(raw: str) -> tuple[datetime.date | None, str | None]:
    """Valida e converte uma data estritamente no formato ISO-8601 `YYYY-MM-DD`."""
    cleaned = _strip_markdown(raw)
    if not ISO_DATE_RE.fullmatch(cleaned):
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


def render_risk_register_markdown(payload: dict[str, Any]) -> str:
    """Renderiza deterministicamente `ARKHE-RISK-REGISTER-v1.1.md` a partir do contrato JSON."""
    policy = payload["calibration_policy"]
    lines = [
        "<!-- GERADO A PARTIR DE governance/risk-register.v1.json — NÃO EDITAR MANUALMENTE -->",
        f"# {payload['title']}",
        "",
        payload["subtitle"],
        f"Selo: {payload['seal']}",
        (
            f"Fonte canônica: `governance/risk-register.v1.json` "
            f"(schema v{payload['schema_version']}; probabilidades calibradas em "
            f"`[{policy['probability_min']:.2f}, {policy['probability_max']:.2f}]`; "
            f"Brier Score `{policy['brier_formula']}`)."
        ),
        "",
        (
            "| ID | Risco | Probabilidade | Intervalo de Confiança | Impacto | Mitigação | "
            "Owner | Prazo | Critério de Resolução | Estado | Brier Score |"
        ),
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for entry in payload["risks"]:
        ci_low, ci_high = entry["confidence_interval"]
        prob_cell = f"{entry['probability']:.2f}"
        ci_cell = f"[{ci_low:.2f}, {ci_high:.2f}]"
        if entry["outcome"] is None:
            state_cell = "Aberto"
        elif entry["outcome"] == 1:
            state_cell = "Ocorreu"
        else:
            state_cell = "Não ocorreu"
        brier_cell = "—" if entry["brier_score"] is None else f"{entry['brier_score']:.4f}"
        lines.append(
            f"| {entry['id']} | {entry['risk']} | {prob_cell} | {ci_cell} | {entry['impact']} | "
            f"{entry['mitigation']} | {entry['owner']} | {entry['due_date']} | "
            f"{entry['resolution_criteria']} | {state_cell} | {brier_cell} |"
        )

    lines.extend(
        [
            "",
            "## Calibração Probabilística e Métrica de Resolução",
            "",
            (
                "- **Fonte canônica e probabilidade numérica obrigatória:** cada risco `R*` em "
                "`governance/risk-register.v1.json` declara probabilidade calibrável "
                "`p ∈ [0.01, 0.99]` e intervalo de confiança explícito. Rótulos exclusivamente "
                "verbais sem âncora numérica são rejeitados pelo contrato JSON e pelo validador "
                "`tools/scripts/check_risk_register_calibration.py`."
            ),
            (
                "- **Critério de Resolução e Estado:** cada risco possui critério objetivo de "
                "verificação (`resolution_criteria`), prazo (`due_date`) e estado canônico em "
                "`{Aberto, Ocorreu, Não ocorreu}`."
            ),
            (
                "- **Brier Score:** para os `N` riscos resolvidos (`Ocorreu` ⇒ `y_i = 1`; "
                "`Não ocorreu` ⇒ `y_i = 0`), a calibração é medida por "
                "`BS = (1 / N) * Σ (p_i - y_i)^2` (menor é melhor; `0.00` indica calibração perfeita)."
            ),
            "",
            "## Notas de Revisão v1.0 → v1.1",
            "",
        ]
    )
    for note in payload["revision_notes"]:
        lines.append(f"- **{note['id']}:** {note['note']}")
    lines.append("")
    return "\n".join(lines)


def validate_markdown_parity(payload: dict[str, Any], markdown_text: str) -> list[str]:
    """Valida critérios anti-placeholder no JSON, ausência de probabilidades verbais e paridade com o JSON."""
    errors: list[str] = []
    risks_entries = payload.get("risks")
    if isinstance(risks_entries, list):
        for idx, entry in enumerate(risks_entries):
            if not isinstance(entry, dict):
                continue
            risk_id = entry.get("id", f"risks[{idx}]")
            criterion = entry.get("resolution_criteria")
            if not isinstance(criterion, str) or is_placeholder_resolution_criterion(criterion):
                errors.append(
                    f"FAIL_CLOSED: risks[{idx}] ({risk_id}): critério objetivo de resolução "
                    f"ausente ou genérico no JSON ({criterion!r}; mínimo {MIN_CRITERION_LENGTH} caracteres)."
                )

    for line_no, line in enumerate(markdown_text.splitlines(), start=1):
        if VERBAL_TABLE_ROW_RE.match(line):
            errors.append(f"linha {line_no}: probabilidade verbal proibida detectada: {line}")

    expected_markdown = render_risk_register_markdown(payload)
    if markdown_text != expected_markdown:
        source_md = payload.get("source_markdown", "ARKHE-RISK-REGISTER-v1.1.md")
        errors.append(
            f"{source_md} diverge da visualização gerada a partir de "
            "governance/risk-register.v1.json"
        )
    return errors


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
    warn_within_days: int = DEFAULT_WARN_WITHIN_DAYS,
) -> CalibrationReport:
    """Valida o conteúdo Markdown de um registro de riscos em modo fail-closed."""
    errors: list[str] = []
    risks: list[RiskEntry] = []
    expiring_soon: list[ExpiringRiskWarning] = []
    as_of_iso = as_of.isoformat() if as_of is not None else None

    if isinstance(warn_within_days, bool) or warn_within_days < 0:
        return CalibrationReport(
            ok=False,
            path=source,
            as_of=as_of_iso,
            warn_within_days=warn_within_days,
            total_risks=0,
            open_count=0,
            resolved_count=0,
            brier_score=None,
            risks=[],
            expiring_soon=[],
            errors=[
                f"FAIL_CLOSED: --warn-within-days deve ser inteiro >= 0 (recebido {warn_within_days!r})."
            ],
        )

    tables = _extract_tables(content)
    if not tables:
        errors.append(
            "FAIL_CLOSED: nenhuma tabela Markdown válida encontrada no registro de riscos."
        )
        return CalibrationReport(
            ok=False,
            path=source,
            as_of=as_of_iso,
            warn_within_days=warn_within_days,
            total_risks=0,
            open_count=0,
            resolved_count=0,
            brier_score=None,
            risks=[],
            expiring_soon=[],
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
            warn_within_days=warn_within_days,
            total_risks=0,
            open_count=0,
            resolved_count=0,
            brier_score=None,
            risks=[],
            expiring_soon=[],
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
    ic_col = header_map.get("intervalo de confianca")
    if ic_col is None:
        ic_col = header_map.get("ic")
    if ic_col is None:
        ic_col = header_map.get("confidence_interval")
    if ic_col is None:
        ic_col = header_map.get("confidence interval")
    brier_col = header_map.get("brier score")
    if brier_col is None:
        brier_col = header_map.get("brier_score")
    if brier_col is None:
        brier_col = header_map.get("brier")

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

    if (
        id_col is None
        or risk_col is None
        or prob_col is None
        or criterion_col is None
        or state_col is None
    ):
        errors.append(
            f"FAIL_CLOSED: linha {header_line}: colunas obrigatórias ausentes na tabela de riscos: "
            f"{', '.join(missing_cols)}."
        )
        return CalibrationReport(
            ok=False,
            path=source,
            as_of=as_of_iso,
            warn_within_days=warn_within_days,
            total_risks=0,
            open_count=0,
            resolved_count=0,
            brier_score=None,
            risks=[],
            expiring_soon=[],
            errors=errors,
        )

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
        if not RISK_ID_RE.fullmatch(risk_id):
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
        if is_placeholder_resolution_criterion(criterion):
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
                ):
                    days_remaining = (parsed_due_date - as_of).days
                    if days_remaining < 0:
                        errors.append(
                            f"FAIL_CLOSED: linha {line_no} ({risk_id}): risco aberto vencido "
                            f"(Prazo {raw_due_date} < {as_of.isoformat()}) sem desfecho registrado (outcome=null)."
                        )
                    elif days_remaining <= warn_within_days:
                        expiring_soon.append(
                            ExpiringRiskWarning(
                                risk_id=risk_id,
                                line_number=line_no,
                                due_date=raw_due_date,
                                days_remaining=days_remaining,
                                message=(
                                    f"AVISO: linha {line_no} ({risk_id}): risco aberto vence em "
                                    f"{days_remaining} dia(s) (Prazo {raw_due_date}, referência {as_of.isoformat()})."
                                ),
                            )
                        )

        ci_value: tuple[float, float] | None = None
        if ic_col is not None:
            raw_ci = _strip_markdown(cells[ic_col])
            ci_value, ci_err = parse_confidence_interval(raw_ci, prob_value)
            if ci_err is not None:
                errors.append(f"linha {line_no} ({risk_id}): {ci_err}")

        declared_brier: float | None = None
        if brier_col is not None and state_info is not None:
            raw_brier = _strip_markdown(cells[brier_col])
            declared_brier, brier_err = validate_brier_cell(raw_brier, prob_value, outcome)
            if brier_err is not None:
                errors.append(f"linha {line_no} ({risk_id}): {brier_err}")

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
                    confidence_interval=ci_value,
                    declared_brier_score=declared_brier,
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
        warn_within_days=warn_within_days,
        total_risks=len(seen_ids),
        open_count=open_count,
        resolved_count=resolved_count,
        brier_score=brier_score,
        risks=risks,
        expiring_soon=expiring_soon,
        errors=errors,
    )


def validate_file(
    path: Path,
    as_of: datetime.date | None = None,
    json_source: Path | None = None,
    warn_within_days: int = DEFAULT_WARN_WITHIN_DAYS,
) -> CalibrationReport:
    """Lê e valida um arquivo Markdown de registro de riscos em modo fail-closed.

    Quando `json_source` é informado (ou quando o caminho padrão de produção é validado),
    verifica também a paridade determinística com o contrato JSON canônico.
    """
    as_of_iso = as_of.isoformat() if as_of is not None else None
    if not path.is_file():
        return CalibrationReport(
            ok=False,
            path=str(path),
            as_of=as_of_iso,
            warn_within_days=warn_within_days,
            total_risks=0,
            open_count=0,
            resolved_count=0,
            brier_score=None,
            risks=[],
            expiring_soon=[],
            errors=[f"FAIL_CLOSED: arquivo de registro de riscos não encontrado: {path}"],
        )

    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        return CalibrationReport(
            ok=False,
            path=str(path),
            as_of=as_of_iso,
            warn_within_days=warn_within_days,
            total_risks=0,
            open_count=0,
            resolved_count=0,
            brier_score=None,
            risks=[],
            expiring_soon=[],
            errors=[f"FAIL_CLOSED: erro ao ler {path}: {exc}"],
        )

    report = validate_markdown(
        content,
        source=str(path),
        as_of=as_of,
        warn_within_days=warn_within_days,
    )

    effective_json_source = json_source
    if effective_json_source is None and path.resolve() == DEFAULT_REGISTER_PATH.resolve():
        effective_json_source = DEFAULT_JSON_REGISTER_PATH

    if effective_json_source is None:
        return report

    parity_errors: list[str] = []
    if not effective_json_source.is_file():
        parity_errors.append(
            f"FAIL_CLOSED: fonte JSON canônica não encontrada: {effective_json_source}"
        )
    else:
        try:
            payload = parse_strict_json(effective_json_source.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, StrictJsonError) as exc:
            parity_errors.append(
                f"FAIL_CLOSED: erro ao carregar fonte JSON {effective_json_source}: {exc}"
            )
        else:
            if not isinstance(payload, dict):
                parity_errors.append(
                    f"FAIL_CLOSED: fonte JSON {effective_json_source} deve conter um objeto raiz."
                )
            else:
                try:
                    raw_parity_errors = validate_markdown_parity(payload, content)
                except (KeyError, TypeError, ValueError) as exc:
                    parity_errors.append(
                        f"FAIL_CLOSED: estrutura JSON incompatível em {effective_json_source}: {exc}"
                    )
                else:
                    for err in raw_parity_errors:
                        if err.startswith("FAIL_CLOSED:"):
                            parity_errors.append(err)
                        else:
                            parity_errors.append(f"FAIL_CLOSED: {err}")

    if not parity_errors:
        return report

    combined_errors = [*report.errors, *parity_errors]
    return CalibrationReport(
        ok=False,
        path=report.path,
        as_of=report.as_of,
        warn_within_days=report.warn_within_days,
        total_risks=report.total_risks,
        open_count=report.open_count,
        resolved_count=report.resolved_count,
        brier_score=report.brier_score,
        risks=report.risks,
        expiring_soon=report.expiring_soon,
        errors=combined_errors,
    )


def _format_expiring_warnings(report: CalibrationReport) -> str:
    """Formata avisos preventivos não-bloqueantes para riscos próximos do vencimento."""
    if not report.expiring_soon:
        return ""
    ref_suffix = f" a partir de {report.as_of}" if report.as_of else ""
    lines = [
        f"AVISO: {len(report.expiring_soon)} risco(s) aberto(s) vencem em até "
        f"{report.warn_within_days} dia(s){ref_suffix}:"
    ]
    for warning in report.expiring_soon:
        lines.append(f"  - {warning.message}")
    return "\n".join(lines)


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
        "--warn-within-days",
        dest="warn_within_days",
        type=int,
        default=DEFAULT_WARN_WITHIN_DAYS,
        help=(
            "Janela preventiva em dias (>= 0) para emitir aviso não-bloqueante em stderr "
            "e no campo expiring_soon para riscos abertos com 0 <= (due_date - as_of) <= N "
            f"(padrão: {DEFAULT_WARN_WITHIN_DAYS})."
        ),
    )
    parser.add_argument(
        "--json-source",
        dest="json_source",
        type=Path,
        default=None,
        help=(
            "Caminho opcional do contrato JSON canônico para validar paridade JSON↔Markdown "
            "(habilitado por padrão para ARKHE-RISK-REGISTER-v1.1.md com governance/risk-register.v1.json)."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite relatório estruturado em JSON.",
    )
    args = parser.parse_args(argv)

    target_path = args.file_path if args.file_path is not None else args.path
    if args.warn_within_days < 0:
        report = CalibrationReport(
            ok=False,
            path=str(target_path),
            as_of=args.as_of,
            warn_within_days=args.warn_within_days,
            total_risks=0,
            open_count=0,
            resolved_count=0,
            brier_score=None,
            risks=[],
            expiring_soon=[],
            errors=[
                f"FAIL_CLOSED: --warn-within-days deve ser inteiro >= 0 (recebido {args.warn_within_days!r})."
            ],
        )
        if args.json:
            print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        else:
            print(_format_text_report(report))
        return 1

    if args.as_of is not None:
        as_of_date, as_of_err = parse_iso_date(args.as_of)
        if as_of_err is not None or as_of_date is None:
            report = CalibrationReport(
                ok=False,
                path=str(target_path),
                as_of=args.as_of,
                warn_within_days=args.warn_within_days,
                total_risks=0,
                open_count=0,
                resolved_count=0,
                brier_score=None,
                risks=[],
                expiring_soon=[],
                errors=[f"--as-of inválido: {as_of_err}"],
            )
            if args.json:
                print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
            else:
                print(_format_text_report(report))
            return 1
    else:
        as_of_date = datetime.date.today()

    report = validate_file(
        target_path,
        as_of=as_of_date,
        json_source=args.json_source,
        warn_within_days=args.warn_within_days,
    )
    warning_text = _format_expiring_warnings(report)
    if warning_text:
        print(warning_text, file=sys.stderr)
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(_format_text_report(report))
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
