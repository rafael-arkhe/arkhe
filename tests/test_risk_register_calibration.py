"""Testes consumidores da calibração probabilística do registro de riscos.

Garante que `ARKHE-RISK-REGISTER-v1.1.md` e o validador
`tools/scripts/check_risk_register_calibration.py` operam em modo fail-closed:
rejeitam probabilidades exclusivamente verbais, valores fora de `[0.01, 0.99]`,
critérios de resolução ausentes/vazios e estados inválidos, além de calcular o
Brier Score determinístico para riscos resolvidos.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "tools" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_risk_register_calibration as validator  # noqa: E402

REAL_REGISTER_PATH = REPO_ROOT / "ARKHE-RISK-REGISTER-v1.1.md"
VALIDATOR_SCRIPT = SCRIPTS_DIR / "check_risk_register_calibration.py"


def test_real_risk_register_is_probabilistically_calibrated() -> None:
    """O registro real ARKHE-RISK-REGISTER-v1.1.md deve passar integralmente na validação."""
    report = validator.validate_file(REAL_REGISTER_PATH)

    assert report.ok, f"Erros inesperados no registro real: {report.errors}"
    assert report.errors == []
    assert report.total_risks == 13
    assert [risk.risk_id for risk in report.risks] == [f"R{i}" for i in range(1, 14)]
    for risk in report.risks:
        assert validator.MIN_PROBABILITY <= risk.probability <= validator.MAX_PROBABILITY
        assert len(risk.resolution_criterion) >= validator.MIN_CRITERION_LENGTH
        assert risk.state in {"Aberto", "Ocorreu", "Não ocorreu"}
    assert report.open_count == 13
    assert report.resolved_count == 0
    assert report.brier_score is None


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
        [sys.executable, str(VALIDATOR_SCRIPT), "--json", str(REAL_REGISTER_PATH)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok_proc.returncode == 0, ok_proc.stdout + ok_proc.stderr
    payload = json.loads(ok_proc.stdout)
    assert payload["ok"] is True
    assert payload["total_risks"] == 13
    assert payload["brier_score"] is None

    bad_file = tmp_path / "bad_register.md"
    bad_file.write_text(
        "| ID | Risco | Probabilidade | Critério de Resolução | Estado |\n"
        "|---|---|---|---|---|\n"
        "| R1 | Risco sem número | Alta | Critério verificável em CI na Semana 18 | Aberto |\n",
        encoding="utf-8",
    )
    fail_proc = subprocess.run(
        [sys.executable, str(VALIDATOR_SCRIPT), "--json", str(bad_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert fail_proc.returncode == 1
    fail_payload = json.loads(fail_proc.stdout)
    assert fail_payload["ok"] is False
    assert len(fail_payload["errors"]) == 1

    flag_proc = subprocess.run(
        [sys.executable, str(VALIDATOR_SCRIPT), "--file", str(REAL_REGISTER_PATH), "--json"],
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
