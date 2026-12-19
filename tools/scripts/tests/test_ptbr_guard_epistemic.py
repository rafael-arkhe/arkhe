"""Testes de integração da regra epistemic-clarity para relatórios OOD e avaliação."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PTBR_GUARD_SCRIPT = REPO_ROOT / "tools" / "scripts" / "ptbr_guard.py"
GLOSSARY_PATH = REPO_ROOT / "governance" / "ptbr-glossary.v1.json"


def _run_ptbr_guard(
    repo_root: Path, report_out: Path, *extra_args: str
) -> subprocess.CompletedProcess[str]:
    cmd = [
        sys.executable,
        str(PTBR_GUARD_SCRIPT),
        "--repo-root",
        str(repo_root),
        "--glossary",
        str(GLOSSARY_PATH),
        "--report-out",
        str(report_out),
        *extra_args,
    ]
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def test_glossary_contains_ood_anthropomorphic_terms() -> None:
    glossary = json.loads(GLOSSARY_PATH.read_text(encoding="utf-8"))
    forbidden = set(glossary["epistemicClarity"]["forbiddenAnthropomorphicUiTerms"])
    expected = {
        "entendimento consciente",
        "compreensão consciente",
        "recuperação consciente",
        "consciência emergente",
    }
    assert expected.issubset(forbidden)


def test_rejects_anthropomorphic_claims_in_ood_reports(tmp_path: Path) -> None:
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(parents=True)
    md_report = reports_dir / "ood_recovery_report.md"
    md_report.write_text(
        "# Relatório de Recuperação OOD\n\n"
        "Durante o teste fora de distribuição, o agente demonstrou entendimento consciente "
        "e consciência emergente sem validação empírica.\n",
        encoding="utf-8",
    )

    eval_dir = tmp_path / "eval"
    eval_dir.mkdir(parents=True)
    json_report = eval_dir / "ood_evaluation_report.json"
    json_report.write_text(
        json.dumps(
            {
                "tau": "HIPÓTESE",
                "episodes": [
                    {
                        "id": "ood-001",
                        "summary": "Sinal de recuperação consciente e compreensão consciente no episódio.",
                    }
                ],
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    report_out = tmp_path / "audit-out.json"
    proc = _run_ptbr_guard(tmp_path, report_out)

    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "::error file=reports/ood_recovery_report.md,line=3::[epistemic-clarity]" in proc.stdout
    assert "entendimento consciente" in proc.stdout
    assert "consciência emergente" in proc.stdout
    assert "::error file=eval/ood_evaluation_report.json," in proc.stdout
    assert "recuperação consciente" in proc.stdout
    assert "compreensão consciente" in proc.stdout

    audit = json.loads(report_out.read_text(encoding="utf-8"))
    assert audit["metrics"]["epistemicClarity"]["totalViolations"] == 4


def test_allows_operational_ood_reports_and_disclaimers(tmp_path: Path) -> None:
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(parents=True)
    (reports_dir / "ood_recovery_report.md").write_text(
        "# Relatório de Recuperação OOD\n\n"
        "Indicador funcional de recuperação fora de distribuição (τ: DERIVADO). "
        "A convergência observada mede estabilidade operacional e não implica "
        "consciência fenomenal ou senciência.\n",
        encoding="utf-8",
    )
    (reports_dir / "ood_eval_summary.json").write_text(
        json.dumps(
            {
                "tau": "DERIVADO",
                "episodes": [
                    {
                        "id": "ood-002",
                        "summary": "Recuperação funcional concluída dentro do envelope operacional.",
                    }
                ],
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    report_out = tmp_path / "audit-clean.json"
    proc = _run_ptbr_guard(tmp_path, report_out)

    assert proc.returncode == 0, proc.stdout + proc.stderr
    audit = json.loads(report_out.read_text(encoding="utf-8"))
    assert audit["metrics"]["epistemicClarity"]["scannedFiles"] == 2
    assert audit["metrics"]["epistemicClarity"]["totalViolations"] == 0
