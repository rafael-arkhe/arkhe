"""Testes unitários para governance/ptbr-glossary.v1.json, gerador e ptbr_guard.py."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "tools" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import generate_ptbr_glossary_doc as gen  # noqa: E402
import ptbr_guard  # noqa: E402

GLOSSARY_PATH = ROOT / "governance" / "ptbr-glossary.v1.json"
SCHEMA_PATH = ROOT / "governance" / "ptbr-glossary.schema.json"
GLOSSARY_DOC_PATH = ROOT / "docs" / "GLOSSARIO-PT-BR.md"


class TestGlossarySchemaAndGenerator(unittest.TestCase):
    def test_canonical_glossary_passes_schema_validation(self) -> None:
        glossary = json.loads(GLOSSARY_PATH.read_text(encoding="utf-8"))
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        errors = gen.validate_glossary(glossary, schema)
        self.assertEqual(errors, [])

    def test_invalid_glossary_fails_schema_validation(self) -> None:
        bad = {"schemaVersion": "bad", "locale": "pt-PT"}
        errors = gen.validate_glossary(bad)
        self.assertGreater(len(errors), 0)

    def test_deterministic_markdown_generation_matches_committed_doc(self) -> None:
        rc = gen.main(
            [
                "--glossary",
                str(GLOSSARY_PATH),
                "--schema",
                str(SCHEMA_PATH),
                "--output",
                str(GLOSSARY_DOC_PATH),
                "--check",
            ]
        )
        self.assertEqual(rc, 0)


class TestPtBrGuard(unittest.TestCase):
    def _run_guard(self, args: list[str]) -> tuple[int, str]:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = ptbr_guard.main(args)
        return rc, buf.getvalue()

    def test_html_lang_en_fails_with_line_annotation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "index.html").write_text(
                '<!doctype html>\n<html lang="en">\n<body><p>Olá</p></body>\n</html>\n',
                encoding="utf-8",
            )
            report_path = repo / "report.json"
            rc, out = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--report-out",
                    str(report_path),
                ]
            )
            self.assertEqual(rc, 1)
            self.assertIn("::error file=index.html,line=2::[html-lang]", out)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["metrics"]["html"]["compliancePct"], 0.0)
            self.assertEqual(report["summary"]["newRegressions"], 1)

    def test_pt_pt_term_fails_and_preserved_terms_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "README.md").write_text(
                "# Guia Arkhe\n\n"
                "Verifique a prova SHA-256 no módulo WASM com estrutura MMR.\n"
                "Carregue o ficheiro de configuração.\n",
                encoding="utf-8",
            )
            rc, out = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                ]
            )
            self.assertEqual(rc, 1)
            self.assertIn("::error file=README.md,line=4::[pt-pt-term]", out)
            self.assertNotIn("SHA-256", out)
            self.assertNotIn("WASM", out)
            self.assertNotIn("MMR", out)

    def test_i18n_missing_key_and_pt_pt_filename_fail_with_annotations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            locales = repo / "src" / "locales"
            locales.mkdir(parents=True)
            (locales / "en.json").write_text(
                json.dumps({"hello": "Hello", "newKey": "New feature"}, indent=2) + "\n",
                encoding="utf-8",
            )
            (locales / "pt-br.json").write_text(
                json.dumps({"hello": "Olá"}, indent=2) + "\n",
                encoding="utf-8",
            )
            i18n_dir = repo / "src" / "i18n"
            i18n_dir.mkdir(parents=True)
            (i18n_dir / "pt-PT.ts").write_text("export const PT_PT = {};\n", encoding="utf-8")

            report_path = repo / "report.json"
            rc, out = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--report-out",
                    str(report_path),
                ]
            )
            self.assertEqual(rc, 1)
            self.assertIn("::error file=src/locales/en.json,line=3::[i18n-missing-key]", out)
            self.assertIn("::error file=src/i18n/pt-PT.ts,line=1::[i18n-locale-name]", out)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["metrics"]["i18n"]["coveragePct"], 50.0)
            self.assertEqual(report["metrics"]["i18n"]["nonPtBrLocaleFiles"], 1)

    def test_baseline_suppresses_legacy_and_blocks_new_regression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "legacy.html").write_text(
                '<html lang="en"><body><p>Legado</p></body></html>\n',
                encoding="utf-8",
            )
            baseline = repo / ".github" / "ptbr-baseline.json"
            rc_update, _ = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--baseline",
                    str(baseline),
                    "--update-baseline",
                ]
            )
            self.assertEqual(rc_update, 0)

            # With baseline only: must pass
            rc_pass, _ = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--baseline",
                    str(baseline),
                ]
            )
            self.assertEqual(rc_pass, 0)

            # Add new regression outside baseline: must fail
            (repo / "new.html").write_text(
                '<html lang="en"><body><p>Novo</p></body></html>\n',
                encoding="utf-8",
            )
            rc_fail, out_fail = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--baseline",
                    str(baseline),
                ]
            )
            self.assertEqual(rc_fail, 1)
            self.assertIn("::error file=new.html,line=1::[html-lang]", out_fail)
            self.assertNotIn("file=legacy.html", out_fail)

    def test_local_i18n_glossary_self_file_is_ignored_by_lexicon_rule(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            glossary_dir = repo / "i18n" / "glossary"
            glossary_dir.mkdir(parents=True)
            (glossary_dir / "ptbr-glossary.json").write_text(
                json.dumps(
                    {
                        "forbiddenPtPtTerms": {
                            "ficheiro": "arquivo",
                            "registo": "registro",
                            "utilizador": "usuário",
                        }
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            rc, out = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertNotIn("ptbr-glossary.json", out)

    def test_template_fragments_and_locale_placeholders_html_lang_and_lexicon(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            tpl_dir = repo / "i18n" / "templates" / "cockpit"
            tpl_dir.mkdir(parents=True)
            # Partial fragment without <html> under i18n/templates/ must pass html-lang
            (tpl_dir / "panel.tpl.html").write_text(
                "<body><main><p>Painel de verificação em português do Brasil.</p></main></body>\n",
                encoding="utf-8",
            )
            # Parameterized shell with lang="{{locale}}" must pass html-lang
            (tpl_dir / "shell.tpl.html").write_text(
                '<!doctype html>\n<html lang="{{locale}}">\n<body><p>Olá</p></body>\n</html>\n',
                encoding="utf-8",
            )
            rc_ok, _ = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                ]
            )
            self.assertEqual(rc_ok, 0)

            # Introducing a pt-PT term inside a .tpl.html fragment must still fail pt-pt-term
            (tpl_dir / "panel.tpl.html").write_text(
                "<body><main><p>Carregue o ficheiro de auditoria.</p></main></body>\n",
                encoding="utf-8",
            )
            rc_ptpt, out_ptpt = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                ]
            )
            self.assertEqual(rc_ptpt, 1)
            self.assertIn(
                "::error file=i18n/templates/cockpit/panel.tpl.html,line=1::[pt-pt-term]",
                out_ptpt,
            )

            # Complete .html outside i18n/templates/ without <html> or without lang must fail
            (tpl_dir / "panel.tpl.html").write_text(
                "<body><main><p>Carregue o arquivo de auditoria.</p></main></body>\n",
                encoding="utf-8",
            )
            (repo / "fragment_outside.html").write_text(
                "<div><p>Sem tag raiz html</p></div>\n",
                encoding="utf-8",
            )
            (repo / "missing_lang.html").write_text(
                "<!doctype html>\n<html>\n<body><p>Sem lang</p></body>\n</html>\n",
                encoding="utf-8",
            )
            rc_html, out_html = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                ]
            )
            self.assertEqual(rc_html, 1)
            self.assertIn("::error file=fragment_outside.html,line=1::[html-lang]", out_html)
            self.assertIn("::error file=missing_lang.html,line=2::[html-lang]", out_html)

    def test_docs_en_excluded_while_english_outside_docs_en_fails(self) -> None:
        english_body = (
            "# Disposable PostgreSQL Gate Evidence\n\n"
            "This report documents the execution of all integration tests and SQL audits "
            "against a disposable database container. The results confirm that all checks "
            "passed with zero failures and that the runtime roles are restricted.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            en_dir = repo / "docs" / "en" / "protocol"
            en_dir.mkdir(parents=True)
            (en_dir / "overview.md").write_text(english_body, encoding="utf-8")

            rc_en_ok, _ = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                ]
            )
            self.assertEqual(rc_en_ok, 0)

            evidence_dir = repo / "docs" / "evidence" / "2026-12-11-postgres-disposable-gate"
            evidence_dir.mkdir(parents=True)
            (evidence_dir / "RESULTS.md").write_text(english_body, encoding="utf-8")

            rc_fail, out_fail = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                ]
            )
            self.assertEqual(rc_fail, 1)
            self.assertIn(
                "::error file=docs/evidence/2026-12-11-postgres-disposable-gate/RESULTS.md,line=1::[docs-language]",
                out_fail,
            )
            self.assertNotIn("docs/en/protocol/overview.md", out_fail)


if __name__ == "__main__":
    unittest.main()
