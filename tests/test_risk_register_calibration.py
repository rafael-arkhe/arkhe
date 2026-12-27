"""Testes consumidores de calibração probabilística do ARKHE Risk Register."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "tools" / "scripts" / "check_risk_register_calibration.py"
RISK_REGISTER_PATH = REPO_ROOT / "ARKHE-RISK-REGISTER-v1.1.md"

sys.path.insert(0, str(REPO_ROOT / "tools" / "scripts"))

import check_risk_register_calibration as calibration  # noqa: E402


def test_real_risk_register_is_probabilistically_calibrated() -> None:
    """Garante que o registro real ARKHE-RISK-REGISTER-v1.1.md está calibrado."""
    result = calibration.validate_risk_register_file(RISK_REGISTER_PATH)
    assert result.is_valid, f"Erros de calibração no registro real: {result.errors}"
    assert result.errors == ()
    assert len(result.entries) == 13
    assert [entry.risk_id for entry in result.entries] == [f"R{i}" for i in range(1, 14)]

    for entry in result.entries:
        assert calibration.PROBABILITY_MIN <= entry.probability <= calibration.PROBABILITY_MAX
        assert len(entry.resolution_criterion) >= calibration.MIN_RESOLUTION_LENGTH
        assert entry.state in {"Aberto", "Ocorreu", "Não ocorreu"}

    assert result.resolved_count == 0
    assert result.brier_score is None

    proc = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--file", str(RISK_REGISTER_PATH), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"CLI falhou no registro real: stderr={proc.stderr}"
    payload = json.loads(proc.stdout)
    assert payload["is_valid"] is True
    assert payload["total_risks"] == 13
    assert payload["resolved_count"] == 0
    assert payload["brier_score"] is None


def test_rejects_verbal_only_probability_and_missing_resolution_criterion(
    tmp_path: Path,
) -> None:
    """Rejeita em modo fail-closed rótulo verbal nu e critério de resolução ausente."""
    # 1) Rótulo verbal nu ("Alta") + critério vazio
    verbal_and_empty_md = """\
# Registro Inválido

| ID | Risco | Probabilidade | Impacto | Mitigação | Owner | Critério de Resolução | Estado |
|---|---|---|---|---|---|---|---|
| R1 | Sandbox atrasa | Alta | Alto | Prototipagem precoce | Domínio C | Ocorreu se falhar na Semana 18 | Aberto |
| R2 | Gate Verilator falha | 0.45 (Média) | Alto | Buffer 2 semanas | Domínio B |  | Aberto |
| R3 | Readout error alto | 0.20 (Baixa) | Médio | Hipótese conservadora | Domínio A | TBD | Aberto |
"""
    invalid_file = tmp_path / "invalid_register.md"
    invalid_file.write_text(verbal_and_empty_md, encoding="utf-8")

    result = calibration.validate_risk_register_file(invalid_file)
    assert not result.is_valid
    assert any("R1" in err and "âncora numérica" in err for err in result.errors)
    assert any("R2" in err and "critério de resolução" in err for err in result.errors)
    assert any("R3" in err and "critério de resolução" in err for err in result.errors)

    proc = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--file", str(invalid_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "FAIL_CLOSED:" in proc.stderr

    # 2) Tabela legada sem colunas Critério de Resolução e Estado
    legacy_md = """\
# Registro Legado

| ID | Risco | Probabilidade | Impacto | Mitigação | Owner |
|---|---|---|---|---|---|
| R1 | Sandbox atrasa | 0.65 (Alta) | Alto | Prototipagem precoce | Domínio C |
"""
    legacy_result = calibration.validate_risk_register_markdown(legacy_md)
    assert not legacy_result.is_valid
    assert any("Critério de Resolução" in err for err in legacy_result.errors)
    assert any("Estado" in err for err in legacy_result.errors)


def test_rejects_out_of_bounds_probabilities_and_invalid_state() -> None:
    """Rejeita probabilidades fora de [0.01, 0.99] e estados fora do domínio fechado."""
    md = """\
# Registro Fora de Faixa

| ID | Risco | Probabilidade | Impacto | Mitigação | Owner | Critério de Resolução | Estado |
|---|---|---|---|---|---|---|---|
| R1 | Probabilidade zero | 0.00 | Alto | Plano A | Equipe | Ocorreu se o teste de integração falhar | Aberto |
| R2 | Probabilidade um | 1.00 | Alto | Plano B | Equipe | Ocorreu se o teste de integração falhar | Aberto |
| R3 | Probabilidade negativa | -0.15 | Alto | Plano C | Equipe | Ocorreu se o teste de integração falhar | Aberto |
| R4 | Probabilidade acima de 1 | 1.25 | Alto | Plano D | Equipe | Ocorreu se o teste de integração falhar | Aberto |
| R5 | Percentual 100% | 100% | Alto | Plano E | Equipe | Ocorreu se o teste de integração falhar | Aberto |
| R6 | Estado inválido | 0.50 (Média) | Alto | Plano F | Equipe | Ocorreu se o teste de integração falhar | Em andamento |
| R7 | Percentual válido | 65% (Alta) | Médio | Plano G | Equipe | Ocorreu se o benchmark p95 exceder 100 ms | Aberto |
"""
    result = calibration.validate_risk_register_markdown(md)
    assert not result.is_valid
    for risk_id in ("R1", "R2", "R3", "R4", "R5"):
        assert any(risk_id in err and "fora do intervalo" in err for err in result.errors)
    assert any("R6" in err and "estado inválido" in err for err in result.errors)
    # R7 deve ser aceito e convertido de 65% para 0.65
    assert len(result.entries) == 1
    assert result.entries[0].risk_id == "R7"
    assert result.entries[0].probability == pytest.approx(0.65)


def test_computes_brier_score_for_resolved_risks(tmp_path: Path) -> None:
    """Calcula Brier Score exato para riscos resolvidos e ignora riscos abertos."""
    md = """\
# Registro com Riscos Resolvidos

| ID | Risco | Probabilidade | Impacto | Mitigação | Owner | Resolução | Estado |
|---|---|---|---|---|---|---|---|
| R1 | Risco materializado | 0.80 (Alta) | Alto | Mitigação 1 | Domínio C | Ocorreu se milestone S18 atrasar mais de 1 semana | Ocorreu |
| R2 | Risco evitado | 20% (Baixa) | Médio | Mitigação 2 | Domínio A | Ocorreu se readout error QPU superar 2.0% na Fase 5 | Não ocorreu |
| R3 | Risco ainda aberto | 0.50 (Média) | Alto | Mitigação 3 | Domínio B | Ocorreu se WNS < 0 ns no fechamento de timing | Aberto |
"""
    resolved_file = tmp_path / "resolved_register.md"
    resolved_file.write_text(md, encoding="utf-8")

    result = calibration.validate_risk_register_file(resolved_file)
    assert result.is_valid, f"Erros inesperados: {result.errors}"
    assert len(result.entries) == 3
    assert result.resolved_count == 2
    # BS = ((0.80 - 1.0)^2 + (0.20 - 0.0)^2) / 2 = (0.04 + 0.04) / 2 = 0.04
    assert result.brier_score == pytest.approx(0.04)

    proc = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--file", str(resolved_file), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"CLI falhou: stderr={proc.stderr}"
    payload = json.loads(proc.stdout)
    assert payload["is_valid"] is True
    assert payload["resolved_count"] == 2
    assert payload["brier_score"] == pytest.approx(0.04)
