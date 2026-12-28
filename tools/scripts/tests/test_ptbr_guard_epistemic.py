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


def test_ptbr_verbal_locution_passa_a_auditar_not_flagged_while_ptpt_gerund_is_blocked(
    tmp_path: Path,
) -> None:
    docs_dir = tmp_path / "docs"
    docs_dir.mkdir(parents=True)

    # Locuções verbais de transição legítimas em pt-BR não devem disparar pt-pt-term.
    (docs_dir / "adr_locucoes_ptbr.md").write_text(
        "# ADR de Transição de Auditoria\n\n"
        "- O validador passa a auditar todas as partições filhas.\n"
        "- O serviço passou a consultar o índice particionado.\n"
        "- Os nós passam a carregar a configuração validada.\n"
        "- O agente vai passar a aguardar o recibo assinado.\n"
        "- O pipeline começa a carregar o catálogo canônico.\n"
        "- O cliente começou a auditar os manifestos.\n"
        "- Podemos começar a consultar a trilha de auditoria.\n"
        "- O botão Tentar novamente volta a consultar o servidor.\n"
        "- O daemon voltou a aguardar novos blocos.\n"
        "- O processo deve voltar a carregar o snapshot.\n"
        "- O sistema continua a aguardar confirmação criptográfica.\n"
        "- O coletor precisa continuar a auditar as políticas.\n"
        "- A fila tende a consultar o cache local.\n"
        "- O módulo pode tender a aguardar o quorum.\n",
        encoding="utf-8",
    )

    clean_out = tmp_path / "audit-ptbr-locutions.json"
    clean_proc = _run_ptbr_guard(tmp_path, clean_out)
    assert clean_proc.returncode == 0, clean_proc.stdout + clean_proc.stderr
    clean_audit = json.loads(clean_out.read_text(encoding="utf-8"))
    assert clean_audit["metrics"]["lexicon"]["totalViolations"] == 0

    # Construções lusitanas (estar/andar/ficar a + infinitivo) e rótulos de UI devem continuar bloqueados.
    (docs_dir / "guia_ptpt.md").write_text(
        "# Guia de Operação\n\n"
        "O serviço passa a auditar corretamente, mas o painel está a auditar os registros.\n"
        "O verificador estava a carregar o estado anterior.\n"
        "Estamos a aguardar resposta do servidor.\n"
        "O processo anda a consultar a API sem permissão.\n",
        encoding="utf-8",
    )
    (docs_dir / "guia_fica_ptpt.md").write_text(
        "# Guia de Espera\n\n"
        "O cliente fica a aguardar confirmação.\n"
        "O limite ultrapassa a auditar registros fora do escopo.\n",
        encoding="utf-8",
    )
    (docs_dir / "ui_label_ptpt.html").write_text(
        '<!doctype html><html lang="pt-BR"><body><p>A carregar o verificador...</p></body></html>\n',
        encoding="utf-8",
    )

    blocked_out = tmp_path / "audit-ptpt-blocked.json"
    blocked_proc = _run_ptbr_guard(tmp_path, blocked_out)
    assert blocked_proc.returncode == 1, blocked_proc.stdout + blocked_proc.stderr
    assert "::error file=docs/guia_ptpt.md,line=3::[pt-pt-term]" in blocked_proc.stdout
    assert "::error file=docs/guia_ptpt.md,line=4::[pt-pt-term]" in blocked_proc.stdout
    assert "::error file=docs/guia_ptpt.md,line=5::[pt-pt-term]" in blocked_proc.stdout
    assert "::error file=docs/guia_ptpt.md,line=6::[pt-pt-term]" in blocked_proc.stdout
    assert "::error file=docs/guia_fica_ptpt.md,line=3::[pt-pt-term]" in blocked_proc.stdout
    assert "::error file=docs/guia_fica_ptpt.md,line=4::[pt-pt-term]" in blocked_proc.stdout
    assert "::error file=docs/ui_label_ptpt.html,line=1::[pt-pt-term]" in blocked_proc.stdout

    blocked_audit = json.loads(blocked_out.read_text(encoding="utf-8"))
    assert blocked_audit["metrics"]["lexicon"]["totalViolations"] == 7


def test_epistemic_clarity_rejects_non_canonical_tau_label_in_ui_and_report(
    tmp_path: Path,
) -> None:
    ui_dir = tmp_path / "arkhe-ui" / "src" / "cockpit"
    ui_dir.mkdir(parents=True)
    epistemic_ts = ui_dir / "epistemic-tau.ts"
    epistemic_ts.write_text(
        "export const EPISTEMIC_TAU_LABELS_PT_BR = Object.freeze({\n"
        "  VERIFICADO: 'CONFIRMADO',\n"
        "  HOLD: 'HOLD',\n"
        "  INDETERMINATE: 'INDETERMINATE',\n"
        "  NAO_DEMONSTRADO: 'NÃO ENCONTRADO',\n"
        "});\n",
        encoding="utf-8",
    )

    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(parents=True)
    md_report = reports_dir / "ood_tau_report.md"
    md_report.write_text(
        "# Relatório OOD\n\n"
        "Estado observado fora de distribuição (τ: HOLD) e verificação pendente (τ: UNVERIFIED).\n",
        encoding="utf-8",
    )

    eval_dir = tmp_path / "eval"
    eval_dir.mkdir(parents=True)
    json_report = eval_dir / "ood_tau_eval.json"
    json_report.write_text(
        json.dumps(
            {
                "tau": "INDETERMINATE",
                "summary": "Indicador funcional retido (τ: HOLD).",
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    blocked_out = tmp_path / "audit-non-canonical-tau.json"
    blocked_proc = _run_ptbr_guard(tmp_path, blocked_out)
    assert blocked_proc.returncode == 1, blocked_proc.stdout + blocked_proc.stderr
    assert (
        "::error file=arkhe-ui/src/cockpit/epistemic-tau.ts,line=3::[epistemic-tau-taxonomy]"
        in (blocked_proc.stdout)
    )
    assert (
        "::error file=arkhe-ui/src/cockpit/epistemic-tau.ts,line=4::[epistemic-tau-taxonomy]"
        in (blocked_proc.stdout)
    )
    assert "::error file=reports/ood_tau_report.md,line=3::[epistemic-clarity]" in (
        blocked_proc.stdout
    )
    assert "::error file=eval/ood_tau_eval.json," in blocked_proc.stdout
    assert "canonicalTauLabels" in blocked_proc.stdout

    blocked_audit = json.loads(blocked_out.read_text(encoding="utf-8"))
    assert blocked_audit["metrics"]["epistemicClarity"]["totalViolations"] == 6

    # Substituir por rótulos exclusivamente canônicos deve passar com 0 violações.
    epistemic_ts.write_text(
        "export const EPISTEMIC_TAU_LABELS_PT_BR = Object.freeze({\n"
        "  VERIFICADO: 'CONFIRMADO',\n"
        "  HOLD: 'HIPÓTESE',\n"
        "  INDETERMINATE: 'HIPÓTESE',\n"
        "  NAO_DEMONSTRADO: 'NÃO ENCONTRADO',\n"
        "});\n",
        encoding="utf-8",
    )
    md_report.write_text(
        "# Relatório OOD\n\n"
        "Estado observado fora de distribuição (τ: HIPÓTESE) e evidência ausente (τ: NÃO ENCONTRADO).\n",
        encoding="utf-8",
    )
    json_report.write_text(
        json.dumps(
            {
                "tau": "DERIVADO",
                "summary": "Indicador funcional reportado (τ: REPORTADO) e confirmado (τ: CONFIRMADO).",
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    clean_out = tmp_path / "audit-canonical-tau-clean.json"
    clean_proc = _run_ptbr_guard(tmp_path, clean_out)
    assert clean_proc.returncode == 0, clean_proc.stdout + clean_proc.stderr
    clean_audit = json.loads(clean_out.read_text(encoding="utf-8"))
    assert clean_audit["metrics"]["epistemicClarity"]["scannedFiles"] == 3
    assert clean_audit["metrics"]["epistemicClarity"]["totalViolations"] == 0


def test_epistemic_tau_taxonomy_finding_schema() -> None:
    scripts_dir = str(PTBR_GUARD_SCRIPT.parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import ptbr_guard  # noqa: PLC0415

    glossary = json.loads(GLOSSARY_PATH.read_text(encoding="utf-8"))
    canonical = list(glossary["epistemicClarity"]["canonicalTauLabels"])

    finding = ptbr_guard.build_epistemic_tau_taxonomy_finding(
        rel="arkhe-ui/src/cockpit/epistemic-tau.ts",
        line=22,
        symbol="EPISTEMIC_TAU_LABELS_PT_BR",
        label="HOLD",
        canonical_labels=canonical,
    )
    assert finding.rule == "epistemic-tau-taxonomy"
    assert finding.file == "arkhe-ui/src/cockpit/epistemic-tau.ts"
    assert finding.line == 22
    assert (
        finding.fingerprint
        == "epistemic-tau-taxonomy:arkhe-ui/src/cockpit/epistemic-tau.ts:EPISTEMIC_TAU_LABELS_PT_BR:hold"
    )
    assert '"HOLD"' in finding.message
    assert "CONFIRMADO" in finding.message


def test_epistemic_clarity_enforces_canonical_tau_labels(tmp_path: Path) -> None:
    cockpit_dir = tmp_path / "arkhe-ui" / "src" / "cockpit"
    cockpit_dir.mkdir(parents=True)
    i18n_dir = tmp_path / "arkhe-ui" / "src" / "i18n"
    i18n_dir.mkdir(parents=True)
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(parents=True)

    # 1. Arquivos com taxonomia τ canônica devem passar sem violações.
    (cockpit_dir / "rules.ts").write_text(
        "export const TAU = Object.freeze([\n"
        "  'CONFIRMADO',\n"
        "  'DERIVADO',\n"
        "  'HIPÓTESE',\n"
        "  'REPORTADO',\n"
        "  'NÃO ENCONTRADO',\n"
        "] as const);\n",
        encoding="utf-8",
    )
    (i18n_dir / "pt-BR.ts").write_text(
        "export const PT_BR = {\n"
        "  cockpit: {\n"
        "    tau: {\n"
        "      CONFIRMADO: 'CONFIRMADO',\n"
        "      DERIVADO: 'DERIVADO',\n"
        "      HIPÓTESE: 'HIPÓTESE',\n"
        "      REPORTADO: 'REPORTADO',\n"
        "      'NÃO ENCONTRADO': 'NÃO ENCONTRADO',\n"
        "    },\n"
        "    acalTau: {\n"
        "      CONFIRMADO: 'CONFIRMADO',\n"
        "      REPORTADO: 'REPORTADO',\n"
        "      DERIVADO: 'DERIVADO',\n"
        "      HIPOTESE: 'HIPÓTESE',\n"
        "      NAO_ENCONTRADO: 'NÃO ENCONTRADO',\n"
        "    },\n"
        "  },\n"
        "};\n",
        encoding="utf-8",
    )
    (reports_dir / "ood_eval_ok.json").write_text(
        json.dumps(
            {"tau": "DERIVADO", "summary": "Indicador funcional validado."}, ensure_ascii=False
        )
        + "\n",
        encoding="utf-8",
    )

    clean_out = tmp_path / "audit-tau-clean.json"
    clean_proc = _run_ptbr_guard(tmp_path, clean_out)
    assert clean_proc.returncode == 0, clean_proc.stdout + clean_proc.stderr
    clean_audit = json.loads(clean_out.read_text(encoding="utf-8"))
    assert clean_audit["metrics"]["epistemicClarity"]["totalViolations"] == 0

    # 2. Taxonomia divergente em epistemic-tau.ts e relatório JSON deve falhar com [epistemic-tau-taxonomy].
    (cockpit_dir / "epistemic-tau.ts").write_text(
        "export const EPISTEMIC_TAU_STATES = Object.freeze([\n"
        "  'VERIFICADO',\n"
        "  'HOLD',\n"
        "  'INDETERMINATE',\n"
        "  'NAO_DEMONSTRADO',\n"
        "] as const);\n\n"
        "export const EPISTEMIC_TAU_LABELS_PT_BR = Object.freeze({\n"
        "  VERIFICADO: 'VERIFICADO',\n"
        "  HOLD: 'HOLD',\n"
        "  INDETERMINATE: 'INDETERMINATE',\n"
        "  NAO_DEMONSTRADO: 'NÃO DEMONSTRADO',\n"
        "});\n",
        encoding="utf-8",
    )
    (reports_dir / "ood_eval_bad.json").write_text(
        json.dumps(
            {"tau": "HOLD", "summary": "Estado divergente fora do glossário."}, ensure_ascii=False
        )
        + "\n",
        encoding="utf-8",
    )

    fail_out = tmp_path / "audit-tau-fail.json"
    fail_proc = _run_ptbr_guard(tmp_path, fail_out)
    assert fail_proc.returncode == 1, fail_proc.stdout + fail_proc.stderr
    assert (
        "::error file=arkhe-ui/src/cockpit/epistemic-tau.ts,line=3::[epistemic-tau-taxonomy]"
        in fail_proc.stdout
    )
    assert (
        "::error file=arkhe-ui/src/cockpit/epistemic-tau.ts,line=10::[epistemic-tau-taxonomy]"
        in fail_proc.stdout
    )
    assert (
        "::error file=reports/ood_eval_bad.json,line=1::[epistemic-tau-taxonomy]"
        in fail_proc.stdout
    )
    fail_audit = json.loads(fail_out.read_text(encoding="utf-8"))
    assert fail_audit["metrics"]["epistemicClarity"]["totalViolations"] == 9
    assert fail_audit["metrics"]["epistemicClarity"]["tauTaxonomyViolations"] == 9

    # 3. Baseline explícito para epistemic-tau.ts permite passar enquanto bloqueia novas regressões.
    (reports_dir / "ood_eval_bad.json").unlink()
    baseline_path = tmp_path / ".github" / "ptbr-baseline.json"
    update_proc = _run_ptbr_guard(
        tmp_path,
        tmp_path / "audit-tau-update.json",
        "--baseline",
        str(baseline_path),
        "--update-baseline",
    )
    assert update_proc.returncode == 0, update_proc.stdout + update_proc.stderr

    baselined_out = tmp_path / "audit-tau-baselined.json"
    baselined_proc = _run_ptbr_guard(
        tmp_path,
        baselined_out,
        "--baseline",
        str(baseline_path),
        "--fail-on-stale-baseline",
        "true",
    )
    assert baselined_proc.returncode == 0, baselined_proc.stdout + baselined_proc.stderr
    baselined_audit = json.loads(baselined_out.read_text(encoding="utf-8"))
    assert baselined_audit["summary"]["baselinedFindings"] == 8
    assert baselined_audit["summary"]["newRegressions"] == 0
