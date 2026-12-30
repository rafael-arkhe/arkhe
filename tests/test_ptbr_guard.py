"""Testes unitários para governance/ptbr-glossary.v1.json, gerador e ptbr_guard.py."""

from __future__ import annotations

import ast
import hashlib
import io
import json
import re
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "tools" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import generate_ptbr_glossary_doc as gen  # noqa: E402
import ptbr_guard  # noqa: E402
from strict_json_f01 import StrictJsonError  # noqa: E402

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

    def test_valid_manifest_applies_per_rule_exemptions_and_preserves_rule_isolation(self) -> None:
        english_body = (
            "# English Documentation\n\n"
            "This document describes the architecture and tests for the repository "
            "using standard workflow conventions and build checks for all files.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            cfg_path = repo / ".github" / "ptbr-guard.json"
            cfg_path.parent.mkdir(parents=True)
            cfg_path.write_text(
                json.dumps(
                    {
                        "schemaVersion": "1.0.0",
                        "glossaryFiles": ["i18n/glossary/ptbr-glossary.json"],
                        "htmlLangIgnoreGlobs": ["i18n/templates/**/*.tpl.html"],
                        "htmlLangAllowedPlaceholders": ["{{locale}}"],
                        "docsLanguageIgnoreGlobs": ["docs/en/**", "docs/legacy-en/**"],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            # 1. Local glossary file is exempt from pt-pt-term
            glossary_dir = repo / "i18n" / "glossary"
            glossary_dir.mkdir(parents=True)
            (glossary_dir / "ptbr-glossary.json").write_text(
                json.dumps({"forbiddenPtPtTerms": {"ficheiro": "arquivo"}}) + "\n",
                encoding="utf-8",
            )

            # 2. Fragment under htmlLangIgnoreGlobs passes html-lang
            tpl_dir = repo / "i18n" / "templates" / "cockpit"
            tpl_dir.mkdir(parents=True)
            (tpl_dir / "panel.tpl.html").write_text(
                "<div><p>Painel de verificação em português do Brasil.</p></div>\n",
                encoding="utf-8",
            )

            # 3. Shell with declared placeholder passes html-lang
            base_dir = repo / "i18n" / "templates" / "base"
            base_dir.mkdir(parents=True)
            (base_dir / "stitch-shell.html").write_text(
                '<!doctype html>\n<html{{htmlAttrs}} lang="{{locale}}">\n<body><p>Olá</p></body>\n</html>\n',
                encoding="utf-8",
            )

            # 4. English mirror under docsLanguageIgnoreGlobs passes docs-language
            en_dir = repo / "docs" / "en" / "guide"
            en_dir.mkdir(parents=True)
            (en_dir / "intro.md").write_text(english_body, encoding="utf-8")

            rc_ok, out_ok = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--config",
                    str(cfg_path),
                ]
            )
            self.assertEqual(rc_ok, 0, msg=out_ok)

            # Isolation 1: pt-pt-term MUST still run on htmlLangIgnoreGlobs files
            (tpl_dir / "panel.tpl.html").write_text(
                "<div><p>Carregue o ficheiro de auditoria.</p></div>\n",
                encoding="utf-8",
            )
            rc_tpl_ptpt, out_tpl_ptpt = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--config",
                    str(cfg_path),
                ]
            )
            self.assertEqual(rc_tpl_ptpt, 1)
            self.assertIn(
                "::error file=i18n/templates/cockpit/panel.tpl.html,line=1::[pt-pt-term]",
                out_tpl_ptpt,
            )
            (tpl_dir / "panel.tpl.html").write_text(
                "<div><p>Carregue o arquivo de auditoria.</p></div>\n",
                encoding="utf-8",
            )

            # Isolation 2: pt-pt-term MUST still run on custom docsLanguageIgnoreGlobs outside docs/en/
            legacy_en = repo / "docs" / "legacy-en"
            legacy_en.mkdir(parents=True)
            (legacy_en / "note.md").write_text(
                english_body + "\nVerifique o ficheiro principal.\n",
                encoding="utf-8",
            )
            rc_doc_ptpt, out_doc_ptpt = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--config",
                    str(cfg_path),
                ]
            )
            self.assertEqual(rc_doc_ptpt, 1)
            self.assertIn("::error file=docs/legacy-en/note.md", out_doc_ptpt)
            self.assertIn("[pt-pt-term]", out_doc_ptpt)
            self.assertNotIn("[docs-language]", out_doc_ptpt)
            (legacy_en / "note.md").unlink()

            # Isolation 3: Undeclared placeholder is rejected when manifest specifies allowed list
            (base_dir / "bad-shell.html").write_text(
                '<!doctype html>\n<html lang="{{other}}">\n<body><p>Olá</p></body>\n</html>\n',
                encoding="utf-8",
            )
            rc_ph, out_ph = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--config",
                    str(cfg_path),
                ]
            )
            self.assertEqual(rc_ph, 1)
            self.assertIn(
                "::error file=i18n/templates/base/bad-shell.html,line=2::[html-lang]",
                out_ph,
            )
            (base_dir / "bad-shell.html").unlink()

            # Isolation 4: Genuine regression outside docsLanguageIgnoreGlobs is still blocked
            evidence_dir = repo / "docs" / "evidence" / "2026-12-11-postgres-disposable-gate"
            evidence_dir.mkdir(parents=True)
            (evidence_dir / "RESULTS.md").write_text(english_body, encoding="utf-8")
            rc_reg, out_reg = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--config",
                    str(cfg_path),
                ]
            )
            self.assertEqual(rc_reg, 1)
            self.assertIn(
                "::error file=docs/evidence/2026-12-11-postgres-disposable-gate/RESULTS.md,line=1::[docs-language]",
                out_reg,
            )

    def test_invalid_manifest_schema_and_overly_broad_wildcards_fail_fast(self) -> None:
        config_schema = json.loads(
            (ROOT / "governance" / "ptbr-guard-config.schema.json").read_text(encoding="utf-8")
        )

        # Unknown key rejected
        err_unknown = ptbr_guard.validate_guard_config(
            {"schemaVersion": "1.0.0", "unknownKey": []},
            config_schema,
        )
        self.assertTrue(any("unknownKey" in e for e in err_unknown), msg=err_unknown)

        # Missing required schemaVersion rejected
        err_missing = ptbr_guard.validate_guard_config(
            {"docsLanguageIgnoreGlobs": ["docs/en/**"]},
            config_schema,
        )
        self.assertTrue(any("schemaVersion" in e for e in err_missing), msg=err_missing)

        # Overly broad root wildcards rejected
        for broad_glob in ("*", "**", "**/*", "*.html", "**/*.html", "*.md", "**/*.md"):
            errs = ptbr_guard.validate_guard_config(
                {"schemaVersion": "1.0.0", "htmlLangIgnoreGlobs": [broad_glob]},
                config_schema,
            )
            self.assertGreater(len(errs), 0, msg=f"Expected rejection for {broad_glob}")

        # CLI fails fast with exit code 1 on invalid manifest
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            cfg_path = repo / ".github" / "ptbr-guard.json"
            cfg_path.parent.mkdir(parents=True)
            cfg_path.write_text(
                json.dumps({"schemaVersion": "1.0.0", "bogus": True}) + "\n",
                encoding="utf-8",
            )
            rc, out = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--config",
                    str(cfg_path),
                ]
            )
            self.assertEqual(rc, 1)
            self.assertIn("::error file=", out)
            self.assertIn("bogus", out)

    def test_missing_optional_manifest_and_fail_on_stale_baseline_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            baseline = repo / ".github" / "ptbr-baseline.json"
            baseline.parent.mkdir(parents=True)
            baseline.write_text(
                json.dumps(
                    {
                        "schemaVersion": "1.0.0",
                        "glossaryVersion": "1.0.0",
                        "entries": ["html-lang:obsolete.html"],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            missing_cfg = repo / ".github" / "ptbr-guard.json"

            # Default fail-on-stale-baseline=false: emits notice and exits 0 even with missing optional config
            report_notice = repo / "report-notice.json"
            rc_notice, out_notice = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--config",
                    str(missing_cfg),
                    "--baseline",
                    str(baseline),
                    "--report-out",
                    str(report_notice),
                ]
            )
            self.assertEqual(rc_notice, 0)
            self.assertIn("::notice::1 entrada(s) da linha de base foram resolvidas!", out_notice)
            self.assertTrue(
                json.loads(report_notice.read_text(encoding="utf-8"))["summary"]["passed"]
            )

            # With fail-on-stale-baseline=true: emits error, passed=false, exits 1
            report_fail = repo / "report-fail.json"
            rc_fail, out_fail = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--config",
                    str(missing_cfg),
                    "--baseline",
                    str(baseline),
                    "--fail-on-stale-baseline",
                    "true",
                    "--report-out",
                    str(report_fail),
                ]
            )
            self.assertEqual(rc_fail, 1)
            self.assertIn("::error::1 entrada(s) da linha de base foram resolvidas!", out_fail)
            self.assertFalse(
                json.loads(report_fail.read_text(encoding="utf-8"))["summary"]["passed"]
            )

    def test_subpackage_readme_and_spec_docs_language_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            pkg_dir = repo / "packages" / "exemplo"
            pkg_dir.mkdir(parents=True)
            (pkg_dir / "README.md").write_text(
                "# Example Package\n\n"
                "This package provides a deterministic verification engine for the workflow.\n"
                "You can build and run all tests directly from the repository root with cargo.\n"
                "These files should be validated before any release is published.\n",
                encoding="utf-8",
            )
            spec_dir = repo / "spec"
            spec_dir.mkdir(parents=True)
            (spec_dir / "exemplo.md").write_text(
                "# Example Specification\n\n"
                "This document defines the normative contract that all implementations must follow.\n"
                "The verification rules are deterministic and must not depend on external state.\n"
                "When tests are executed, the output files should match the canonical vectors.\n",
                encoding="utf-8",
            )
            # Short technical pt-BR README with commands and table should pass without false positives
            ok_dir = repo / "crates" / "tecnico"
            ok_dir.mkdir(parents=True)
            (ok_dir / "README.md").write_text(
                "# Crate Técnico\n\n"
                "Pacote responsável pela verificação determinística de provas SHA-256 e MMR.\n\n"
                "## Comandos\n\n"
                "```bash\n"
                "cargo build --release\n"
                "cargo test --all-targets\n"
                "```\n\n"
                "| Comando | Descrição |\n"
                "| --- | --- |\n"
                "| `build` | Compila o binário local |\n"
                "| `test` | Executa a suíte de validação |\n",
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
            self.assertIn("::error file=packages/exemplo/README.md,line=1::[docs-language]", out)
            self.assertIn("::error file=spec/exemplo.md,line=1::[docs-language]", out)
            self.assertNotIn("crates/tecnico/README.md", out)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["metrics"]["docs"]["totalDocs"], 3)
            self.assertEqual(report["metrics"]["docs"]["portugueseDocs"], 1)

    def test_lexicon_source_extensions_ignore_globs_include_tests_and_pt_pt_file(self) -> None:
        config_schema = json.loads(
            (ROOT / "governance" / "ptbr-guard-config.schema.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            cfg_path = repo / ".github" / "ptbr-guard.json"
            cfg_path.parent.mkdir(parents=True)
            cfg_path.write_text(
                json.dumps(
                    {
                        "schemaVersion": "1.0.0",
                        "lexiconSourceExtensions": [".ts", ".tsx", ".js", ".vue"],
                        "lexiconIgnoreGlobs": ["legacy/ignored/**"],
                        "includeTestsInLexicon": False,
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            # Source file with pt-PT term must be detected
            src_dir = repo / "src" / "app"
            src_dir.mkdir(parents=True)
            (src_dir / "export.ts").write_text(
                'export const label = "Baixar ficheiro canónico";\n',
                encoding="utf-8",
            )
            # Test file with pt-PT term is skipped when includeTestsInLexicon=false
            (src_dir / "export.test.ts").write_text(
                'export const testLabel = "Integridade de ficheiros";\n',
                encoding="utf-8",
            )
            # Ignored glob file with pt-PT term and pt-PT filename is skipped
            ignored_dir = repo / "legacy" / "ignored"
            ignored_dir.mkdir(parents=True)
            (ignored_dir / "pt-PT.ts").write_text(
                'export const ignored = "utilizador";\n',
                encoding="utf-8",
            )
            # pt-PT filename outside i18n/ must trigger pt-pt-file
            (src_dir / "manual-pt-PT.md").write_text("# Guia\n", encoding="utf-8")
            # Minified JS must be ignored
            (src_dir / "vendor.min.js").write_text('var x="ficheiro";\n', encoding="utf-8")

            rc, out = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--config",
                    str(cfg_path),
                ]
            )
            self.assertEqual(rc, 1)
            self.assertIn("::error file=src/app/export.ts,line=1::[pt-pt-term]", out)
            self.assertIn("::error file=src/app/manual-pt-PT.md,line=1::[pt-pt-file]", out)
            self.assertNotIn("src/app/export.test.ts", out)
            self.assertNotIn("legacy/ignored/pt-PT.ts", out)
            self.assertNotIn("vendor.min.js", out)

            # Enabling includeTestsInLexicon=true must also scan export.test.ts
            cfg_path.write_text(
                json.dumps(
                    {
                        "schemaVersion": "1.0.0",
                        "lexiconSourceExtensions": [".ts", ".tsx", ".js", ".vue"],
                        "lexiconIgnoreGlobs": ["legacy/ignored/**"],
                        "includeTestsInLexicon": True,
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            rc_tests, out_tests = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--config",
                    str(cfg_path),
                ]
            )
            self.assertEqual(rc_tests, 1)
            self.assertIn("::error file=src/app/export.test.ts,line=1::[pt-pt-term]", out_tests)

        # Validation rejects invalid extensions, overly broad lexiconIgnoreGlobs, and non-bool includeTestsInLexicon
        self.assertGreater(
            len(
                ptbr_guard.validate_guard_config(
                    {"schemaVersion": "1.0.0", "lexiconSourceExtensions": ["ts"]},
                    config_schema,
                )
            ),
            0,
        )
        self.assertGreater(
            len(
                ptbr_guard.validate_guard_config(
                    {"schemaVersion": "1.0.0", "lexiconIgnoreGlobs": ["**/*.ts"]},
                    config_schema,
                )
            ),
            0,
        )
        self.assertGreater(
            len(
                ptbr_guard.validate_guard_config(
                    {"schemaVersion": "1.0.0", "includeTestsInLexicon": "true"},
                    config_schema,
                )
            ),
            0,
        )

    def test_reusable_workflow_defaults_fail_on_stale_baseline_to_true(self) -> None:
        workflow_text = (ROOT / ".github" / "workflows" / "reusable-ptbr-guard.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("fail_on_stale_baseline:", workflow_text)
        idx = workflow_text.index("fail_on_stale_baseline:")
        snippet = workflow_text[idx : idx + 220]
        self.assertIn("default: true", snippet)
        self.assertIn('"--fail-on-stale-baseline" "${FAIL_ON_STALE_BASELINE:-true}"', workflow_text)

    def test_global_markdown_governance_catches_arbitrary_subdirs_and_respects_exclusions(
        self,
    ) -> None:
        english_body = (
            "# Architecture Specification\n\n"
            "This document defines the deployment architecture and runtime verification "
            "rules that all services must follow when tests and builds are executed.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            # Arbitrary new subdirectory outside docs/, spec/, root, or README.md
            custom_dir = repo / "crates" / "novo-modulo" / "design"
            custom_dir.mkdir(parents=True)
            (custom_dir / "architecture.md").write_text(english_body, encoding="utf-8")

            # Excluded doc names and ignored directories must remain exempt
            (custom_dir / "CHANGELOG.md").write_text(english_body, encoding="utf-8")
            vendor_dir = repo / "vendor" / "external"
            vendor_dir.mkdir(parents=True)
            (vendor_dir / "guide.md").write_text(english_body, encoding="utf-8")

            rc, out = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                ]
            )
            self.assertEqual(rc, 1)
            self.assertIn(
                "::error file=crates/novo-modulo/design/architecture.md,line=1::[docs-language]",
                out,
            )
            self.assertNotIn("CHANGELOG.md", out)
            self.assertNotIn("vendor/external/guide.md", out)

    def test_governed_doc_globs_rejects_overly_broad_patterns_and_accepts_scoped_globs(
        self,
    ) -> None:
        config_schema = json.loads(
            (ROOT / "governance" / "ptbr-guard-config.schema.json").read_text(encoding="utf-8")
        )
        self.assertGreater(
            len(
                ptbr_guard.validate_guard_config(
                    {"schemaVersion": "1.0.0", "governedDocGlobs": ["**/*.md"]},
                    config_schema,
                )
            ),
            0,
        )
        self.assertGreater(
            len(
                ptbr_guard.validate_guard_config(
                    {"schemaVersion": "1.0.0", "sealedManifestPaths": ["specs/*/MANIFEST.sha256"]},
                    config_schema,
                )
            ),
            0,
        )

        english_body = (
            "# External Evaluation Specification\n\n"
            "This specification defines the deterministic review contract for all files "
            "in the repository and describes how the workflow tests must be executed.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            spec_dir = repo / "specs" / "evaluation"
            spec_dir.mkdir(parents=True)
            (spec_dir / "REVIEW.md").write_text(english_body, encoding="utf-8")

            # With global Markdown governance, specs/evaluation/REVIEW.md is already governed
            rc_default, out_default = self._run_guard(
                ["--repo-root", str(repo), "--glossary", str(GLOSSARY_PATH)]
            )
            self.assertEqual(rc_default, 1)
            self.assertIn(
                "::error file=specs/evaluation/REVIEW.md,line=1::[docs-language]",
                out_default,
            )

            # Explicit governedDocGlobs continues to work as well
            cfg_path = repo / ".github" / "ptbr-guard.json"
            cfg_path.parent.mkdir(parents=True)
            cfg_path.write_text(
                json.dumps(
                    {
                        "schemaVersion": "1.0.0",
                        "governedDocGlobs": ["specs/evaluation/**"],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            rc_gov, out_gov = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--config",
                    str(cfg_path),
                ]
            )
            self.assertEqual(rc_gov, 1)
            self.assertIn(
                "::error file=specs/evaluation/REVIEW.md,line=1::[docs-language]",
                out_gov,
            )

    def test_sealed_manifest_sha256_and_t0_json_auto_exempt_only_matching_bytes(self) -> None:
        english_body = (
            "# Normative Sealed Specification\n\n"
            "This normative specification defines deterministic verification vectors "
            "and canonical serialization rules that all implementations must follow. "
            "The files in this package are frozen and should not be modified after sealing.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            akg_dir = repo / "specs" / "akg" / "docs"
            akg_dir.mkdir(parents=True)
            akg_doc = akg_dir / "01-Normative.md"
            akg_doc.write_text(english_body, encoding="utf-8")
            akg_hash = hashlib.sha256(akg_doc.read_bytes()).hexdigest()
            (repo / "specs" / "akg" / "MANIFEST.sha256").write_text(
                f"{akg_hash}  docs/01-Normative.md\n",
                encoding="utf-8",
            )

            spec_dir = repo / "spec"
            spec_dir.mkdir(parents=True)
            t0_doc = spec_dir / "mmr-profile-v1.md"
            t0_doc.write_text(english_body, encoding="utf-8")
            t0_hash = hashlib.sha256(t0_doc.read_bytes()).hexdigest()
            t0_dir = repo / "arkhe-t0"
            t0_dir.mkdir(parents=True)
            (t0_dir / "T0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "arkhe-t0-v1",
                        "artifacts": [
                            {"path": "../spec/mmr-profile-v1.md", "sha256": t0_hash},
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            # Both sealed files must be automatically exempt from docs-language
            rc_ok, out_ok = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                ]
            )
            self.assertEqual(rc_ok, 0, msg=out_ok)

            # Modifying a sealed file breaks its SHA-256 match, so exemption is revoked
            akg_doc.write_text(english_body + "\nTampered content.\n", encoding="utf-8")
            rc_tampered, out_tampered = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                ]
            )
            self.assertEqual(rc_tampered, 1)
            self.assertIn(
                "::error file=specs/akg/docs/01-Normative.md,line=1::[docs-language]",
                out_tampered,
            )
            self.assertNotIn("spec/mmr-profile-v1.md", out_tampered)

    def test_sealed_manifest_paths_exempts_verified_and_rejects_corrupted_seals(self) -> None:
        english_spec = (
            "# Normative MMR Profile\n\n"
            "This normative document specifies the hash tree structure and verification "
            "rules that all implementations must enforce when validating proofs and files.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            mmr_dir = repo / "specs" / "mmr"
            (mmr_dir / "spec").mkdir(parents=True)
            mmr_doc = mmr_dir / "spec" / "mmr-profile-v1.md"
            mmr_doc.write_text(english_spec, encoding="utf-8")
            mmr_hash = hashlib.sha256(mmr_doc.read_bytes()).hexdigest()
            (mmr_dir / "MANIFEST.sha256").write_text(
                f"{mmr_hash}  spec/mmr-profile-v1.md\n",
                encoding="utf-8",
            )

            t0_dir = repo / "arkhe-t0"
            t0_dir.mkdir(parents=True)
            root_spec_dir = repo / "spec"
            root_spec_dir.mkdir(parents=True)
            t0_doc = root_spec_dir / "mmr-profile-v1.md"
            t0_doc.write_text(english_spec, encoding="utf-8")
            t0_hash = hashlib.sha256(t0_doc.read_bytes()).hexdigest()
            (t0_dir / "T0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "arkhe-t0-v1",
                        "artifacts": [
                            {"path": "../spec/mmr-profile-v1.md", "sha256": t0_hash},
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            cfg_path = repo / ".github" / "ptbr-guard.json"
            cfg_path.parent.mkdir(parents=True)
            cfg_path.write_text(
                json.dumps(
                    {
                        "schemaVersion": "1.0.0",
                        "governedDocGlobs": ["specs/mmr/**"],
                        "sealedManifestPaths": [
                            "specs/mmr/MANIFEST.sha256",
                            "arkhe-t0/T0.json",
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            report_path = repo / "report.json"
            rc_ok, out_ok = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--config",
                    str(cfg_path),
                    "--report-out",
                    str(report_path),
                ]
            )
            self.assertEqual(rc_ok, 0, msg=out_ok)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["metrics"]["docs"]["sealedDocs"], 2)

            # Corrupting a sealed file must fail with [sealed-manifest]
            mmr_doc.write_text(english_spec + "\nTampered byte.\n", encoding="utf-8")
            rc_bad, out_bad = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--config",
                    str(cfg_path),
                ]
            )
            self.assertEqual(rc_bad, 1)
            self.assertIn(
                "::error file=specs/mmr/spec/mmr-profile-v1.md,line=1::[sealed-manifest]",
                out_bad,
            )

            # Missing manifest path must fail with [sealed-manifest]
            cfg_path.write_text(
                json.dumps(
                    {
                        "schemaVersion": "1.0.0",
                        "sealedManifestPaths": ["specs/missing/MANIFEST.sha256"],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            rc_missing, out_missing = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--config",
                    str(cfg_path),
                ]
            )
            self.assertEqual(rc_missing, 1)
            self.assertIn(
                "::error file=specs/missing/MANIFEST.sha256,line=1::[sealed-manifest]",
                out_missing,
            )

    def test_i18n_manifest_exempts_mirror_only_when_canonical_ptbr_exists(self) -> None:
        english_body = (
            "# Protocol Admission Rules\n\n"
            "This mirror document describes the admission rules and verification checks "
            "that all nodes must enforce when processing incoming transactions and proofs.\n"
        )
        ptbr_body = (
            "# Regras de Admissão do Protocolo\n\n"
            "Este documento canônico descreve as regras de admissão e verificação "
            "que todos os nós devem aplicar ao processar transações e provas.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            cfg_path = repo / ".github" / "ptbr-guard.json"
            cfg_path.parent.mkdir(parents=True)
            cfg_path.write_text(
                json.dumps({"schemaVersion": "1.0.0", "docsLanguageIgnoreGlobs": []}, indent=2)
                + "\n",
                encoding="utf-8",
            )

            docs_dir = repo / "docs"
            en_dir = docs_dir / "en" / "protocol"
            en_dir.mkdir(parents=True)
            (docs_dir / "admissao.md").write_text(ptbr_body, encoding="utf-8")
            (en_dir / "admissao.md").write_text(english_body, encoding="utf-8")
            (en_dir / "orphan.md").write_text(english_body, encoding="utf-8")

            (docs_dir / "i18n-manifest.json").write_text(
                json.dumps(
                    {
                        "version": 1,
                        "canonical_locale": "pt-BR",
                        "mirror_locale": "en",
                        "mode": "strict",
                        "pairs": [
                            {
                                "canonical": "docs/admissao.md",
                                "mirror": "docs/en/protocol/admissao.md",
                            },
                            {
                                "canonical": "docs/missing.md",
                                "mirror": "docs/en/protocol/orphan.md",
                            },
                        ],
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
                    "--config",
                    str(cfg_path),
                ]
            )
            self.assertEqual(rc, 1)
            self.assertNotIn("docs/en/protocol/admissao.md", out)
            self.assertIn(
                "::error file=docs/en/protocol/orphan.md,line=1::[docs-language]",
                out,
            )

    def test_mixed_english_body_with_portuguese_metadata_fails_docs_language(self) -> None:
        mixed_doc = (
            "# ARKHE PYTORCH v4.0 — MASTER SPECIFICATION\n\n"
            "**Kill-Switch:** Ativo — todas as alegações com critérios de falha e verificação.\n"
            "**Registro:** Validação contínua da arquitetura, compilação e governança.\n\n"
            "## I. Executive Summary\n\n"
            "This specification describes the neural inference and evidence processing layer "
            "for the repository. It integrates dynamic shapes, optimized kernel generation, "
            "and custom operators for all security critical validation paths. When tests are "
            "executed, the workflow must verify that these files match the expected build "
            "contracts and that all checks pass without any failures or regressions.\n\n"
            "## II. Architecture Overview\n\n"
            "The compiler pipeline transforms each graph into deterministic execution units "
            "that can be audited across all environments. Developers should run the test "
            "suite from the repository root and confirm that the output files are valid "
            "before publishing any release artifacts to the production cluster.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "arkhe_pytorch_v4.0_master_clean.md").write_text(mixed_doc, encoding="utf-8")
            rc, out = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                ]
            )
            self.assertEqual(rc, 1)
            self.assertIn(
                "::error file=arkhe_pytorch_v4.0_master_clean.md,line=1::[docs-language]",
                out,
            )

    def test_mixed_language_document_with_english_sections_is_detected(self) -> None:
        mixed_doc = (
            "# Especificação Integrada Arkhe\n\n"
            "## 1. Resumo Executivo\n\n"
            "Este documento descreve a verificação de coerência e a governança do sistema "
            "para validação determinística de arquivos e execução segura no repositório.\n\n"
            "## 2. Consistência Matemática\n\n"
            "A verificação matemática garante que todos os módulos mantenham invariantes "
            "determinísticos para cada arquivo processado durante a validação contínua.\n\n"
            "## 3. Dynamic Compilation Architecture\n\n"
            "This section describes the compilation pipeline and how the runtime builds "
            "and tests the execution graph for all files in the repository workflow.\n\n"
            "## 4. Gap Analysis and Action Items\n\n"
            "The following gaps should be resolved before release so that all tests and "
            "verification checks can run with deterministic results across the workflow.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "arkhe_pytorch_v4.0_master_clean.md").write_text(mixed_doc, encoding="utf-8")
            rc, out = self._run_guard(["--repo-root", str(repo), "--glossary", str(GLOSSARY_PATH)])
            self.assertEqual(rc, 1)
            self.assertIn(
                "::error file=arkhe_pytorch_v4.0_master_clean.md,line=1::[docs-language]",
                out,
            )

    def test_locale_format_detects_missing_locale_and_en_us_while_allowing_pt_br(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            src = repo / "src"
            src.mkdir(parents=True)

            # Production files with violations
            (src / "view.tsx").write_text(
                "export const a = (n: number) => n.toLocaleString();\n"
                "export const b = (n: number) => n.toLocaleString('en-US');\n"
                'export const c = (d: Date) => d.toLocaleDateString("en-US", { year: "numeric" });\n'
                "export const ok = (n: number) => n.toLocaleString('pt-BR');\n",
                encoding="utf-8",
            )
            (src / "dashboard.html").write_text(
                '<!doctype html>\n<html lang="pt-BR">\n<body><script>\n'
                "const t = new Date().toLocaleTimeString();\n"
                'const ok = new Date().toLocaleTimeString("pt-BR");\n'
                "</script></body>\n</html>\n",
                encoding="utf-8",
            )

            # Ignored files: test files, tests/ directory, minified JS, and DEFAULT_IGNORED_DIRS
            (src / "view.test.tsx").write_text(
                "export const x = (1000).toLocaleString();\n",
                encoding="utf-8",
            )
            (src / "view.spec.ts").write_text(
                "export const x = (1000).toLocaleString('en-US');\n",
                encoding="utf-8",
            )
            tests_dir = repo / "tests"
            tests_dir.mkdir(parents=True)
            (tests_dir / "helper.mjs").write_text(
                "export const x = new Date().toLocaleTimeString();\n",
                encoding="utf-8",
            )
            (src / "bundle.min.js").write_text(
                "var x=(1000).toLocaleString();\n",
                encoding="utf-8",
            )
            dist_dir = repo / "dist"
            dist_dir.mkdir(parents=True)
            (dist_dir / "app.js").write_text(
                "var x=(1000).toLocaleString('en-US');\n",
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
            self.assertIn("::error file=src/view.tsx,line=1::[locale-format]", out)
            self.assertIn("::error file=src/view.tsx,line=2::[locale-format]", out)
            self.assertIn("::error file=src/view.tsx,line=3::[locale-format]", out)
            self.assertIn("::error file=src/dashboard.html,line=4::[locale-format]", out)
            self.assertNotIn("line=4::[locale-format] Chamada \"toLocaleString('pt-BR')\"", out)
            self.assertNotIn("view.test.tsx", out)
            self.assertNotIn("view.spec.ts", out)
            self.assertNotIn("tests/helper.mjs", out)
            self.assertNotIn("bundle.min.js", out)
            self.assertNotIn("dist/app.js", out)

            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["metrics"]["localeFormat"]["scannedFiles"], 2)
            self.assertEqual(report["metrics"]["localeFormat"]["filesWithViolations"], 2)
            self.assertEqual(report["metrics"]["localeFormat"]["totalViolations"], 4)

            # Disabling --check-locale-format skips the rule
            rc_disabled, out_disabled = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--check-locale-format",
                    "false",
                ]
            )
            self.assertEqual(rc_disabled, 0, msg=out_disabled)

            # Baseline integration suppresses existing locale-format findings and blocks new ones
            baseline = repo / ".github" / "ptbr-baseline.json"
            rc_upd, _ = self._run_guard(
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
            self.assertEqual(rc_upd, 0)
            rc_base, out_base = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--baseline",
                    str(baseline),
                ]
            )
            self.assertEqual(rc_base, 0, msg=out_base)

            (src / "new_file.mjs").write_text(
                "export const ts = new Date().toLocaleTimeString('en-US');\n",
                encoding="utf-8",
            )
            rc_new, out_new = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--baseline",
                    str(baseline),
                ]
            )
            self.assertEqual(rc_new, 1)
            self.assertIn("::error file=src/new_file.mjs,line=1::[locale-format]", out_new)

    def test_parallel_pt_pt_catalog_exempt_only_with_pt_br_sibling(self) -> None:
        config_schema = json.loads(
            (ROOT / "governance" / "ptbr-guard-config.schema.json").read_text(encoding="utf-8")
        )
        # Schema validation rejects wildcards and absolute paths in parallelPtPtCatalogs
        self.assertGreater(
            len(
                ptbr_guard.validate_guard_config(
                    {"schemaVersion": "1.0.0", "parallelPtPtCatalogs": ["**/pt-PT.json"]},
                    config_schema,
                )
            ),
            0,
        )
        self.assertGreater(
            len(
                ptbr_guard.validate_guard_config(
                    {"schemaVersion": "1.0.0", "parallelPtPtCatalogs": ["/locales/pt-PT.json"]},
                    config_schema,
                )
            ),
            0,
        )

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            locales_dir = repo / "kernel" / "arkhe-l10n" / "locales"
            locales_dir.mkdir(parents=True)
            (locales_dir / "en-US.json").write_text(
                json.dumps({"file": "File", "record": "Record"}, indent=2) + "\n",
                encoding="utf-8",
            )
            pt_br_json = locales_dir / "pt-BR.json"
            pt_br_json.write_text(
                json.dumps({"file": "Arquivo", "record": "Registro"}, indent=2) + "\n",
                encoding="utf-8",
            )
            (locales_dir / "pt-PT.json").write_text(
                json.dumps({"file": "Ficheiro", "record": "Registo canónico"}, indent=2) + "\n",
                encoding="utf-8",
            )

            ui_i18n_dir = repo / "arkhe-ui" / "src" / "i18n"
            ui_i18n_dir.mkdir(parents=True)
            pt_br_ts = ui_i18n_dir / "pt-BR.ts"
            pt_br_ts.write_text('export const PT_BR = { file: "Arquivo" };\n', encoding="utf-8")
            (ui_i18n_dir / "pt-PT.ts").write_text(
                'export const PT_PT = { file: "Ficheiro", record: "Registo" };\n',
                encoding="utf-8",
            )

            cfg_path = repo / ".github" / "ptbr-guard.json"
            cfg_path.parent.mkdir(parents=True)
            cfg_path.write_text(
                json.dumps(
                    {
                        "schemaVersion": "1.0.0",
                        "parallelPtPtCatalogs": [
                            "kernel/arkhe-l10n/locales/pt-PT.json",
                            "arkhe-ui/src/i18n/pt-PT.ts",
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            # With valid pt-BR siblings: exempt from i18n-locale-name, pt-pt-file, and pt-pt-term
            report_path = repo / "report.json"
            rc_ok, out_ok = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--config",
                    str(cfg_path),
                    "--report-out",
                    str(report_path),
                ]
            )
            self.assertEqual(rc_ok, 0, msg=out_ok)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["metrics"]["i18n"]["nonPtBrLocaleFiles"], 0)
            self.assertEqual(report["summary"]["newRegressions"], 0)

            # Removing pt-BR.ts sibling must fail closed for pt-PT.ts
            pt_br_ts.unlink()
            rc_missing_ts, out_missing_ts = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--config",
                    str(cfg_path),
                ]
            )
            self.assertEqual(rc_missing_ts, 1)
            self.assertIn(
                "::error file=arkhe-ui/src/i18n/pt-PT.ts,line=1::[i18n-locale-name]",
                out_missing_ts,
            )
            self.assertIn(
                "::error file=arkhe-ui/src/i18n/pt-PT.ts,line=1::[pt-pt-file]",
                out_missing_ts,
            )
            self.assertIn(
                "::error file=arkhe-ui/src/i18n/pt-PT.ts,line=1::[pt-pt-term]",
                out_missing_ts,
            )
            pt_br_ts.write_text('export const PT_BR = { file: "Arquivo" };\n', encoding="utf-8")

            # Corrupting pt-BR.json sibling must fail closed for pt-PT.json
            pt_br_json.write_text("{invalid json", encoding="utf-8")
            rc_bad_json, out_bad_json = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--config",
                    str(cfg_path),
                ]
            )
            self.assertEqual(rc_bad_json, 1)
            self.assertIn(
                "::error file=kernel/arkhe-l10n/locales/pt-PT.json,line=1::[i18n-locale-name]",
                out_bad_json,
            )
            self.assertIn(
                "::error file=kernel/arkhe-l10n/locales/pt-PT.json,line=1::[pt-pt-file]",
                out_bad_json,
            )
            self.assertIn(
                "::error file=kernel/arkhe-l10n/locales/pt-PT.json",
                out_bad_json,
            )
            self.assertIn("[pt-pt-term]", out_bad_json)

    def test_sealed_t0_markdown_exempt_from_pt_pt_term_when_sha256_matches(self) -> None:
        t0_doc_body = (
            "# O que o T0 NÃO afirma\n\n"
            "Este documento é a declaração pública dos limites do registo T0 do Arkhe.\n"
            "É o artefacto mais importante do pacote congelado.\n"
        )
        manifest_doc_body = (
            "# Pacote Selado Histórico\n\n"
            "Este documento preserva o registo canónico e o ficheiro selado sem alterações.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            t0_dir = repo / "arkhe-t0"
            t0_dir.mkdir(parents=True)
            t0_doc = t0_dir / "non-claims.md"
            t0_doc.write_text(t0_doc_body, encoding="utf-8")
            t0_hash = hashlib.sha256(t0_doc.read_bytes()).hexdigest()
            (t0_dir / "T0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "arkhe-t0-v1",
                        "artifacts": [
                            {"path": "non-claims.md", "sha256": t0_hash},
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            sealed_dir = repo / "specs" / "frozen"
            sealed_dir.mkdir(parents=True)
            manifest_doc = sealed_dir / "record.md"
            manifest_doc.write_text(manifest_doc_body, encoding="utf-8")
            manifest_hash = hashlib.sha256(manifest_doc.read_bytes()).hexdigest()
            (sealed_dir / "MANIFEST.sha256").write_text(
                f"{manifest_hash}  record.md\n",
                encoding="utf-8",
            )

            # Auto-discovered T0.json and MANIFEST.sha256 exempt intact files from pt-pt-term
            rc_auto_ok, out_auto_ok = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                ]
            )
            self.assertEqual(rc_auto_ok, 0, msg=out_auto_ok)

            # Tampering auto-discovered T0 file revokes exemption and fails closed on pt-pt-term
            t0_doc.write_text(t0_doc_body + "\nAlteração indevida.\n", encoding="utf-8")
            rc_tampered_auto, out_tampered_auto = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                ]
            )
            self.assertEqual(rc_tampered_auto, 1)
            self.assertIn("::error file=arkhe-t0/non-claims.md", out_tampered_auto)
            self.assertIn("[pt-pt-term]", out_tampered_auto)

            # Restore T0 file and declare manifest via sealedManifestPaths
            t0_doc.write_text(t0_doc_body, encoding="utf-8")
            cfg_path = repo / ".github" / "ptbr-guard.json"
            cfg_path.parent.mkdir(parents=True)
            cfg_path.write_text(
                json.dumps(
                    {
                        "schemaVersion": "1.0.0",
                        "sealedManifestPaths": ["arkhe-t0/T0.json"],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            rc_declared_ok, out_declared_ok = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--config",
                    str(cfg_path),
                ]
            )
            self.assertEqual(rc_declared_ok, 0, msg=out_declared_ok)

            # Tampering file in declared sealedManifestPaths fails closed with [sealed-manifest]
            t0_doc.write_text(t0_doc_body + "\nAdulterado.\n", encoding="utf-8")
            rc_declared_bad, out_declared_bad = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--config",
                    str(cfg_path),
                ]
            )
            self.assertEqual(rc_declared_bad, 1)
            self.assertIn(
                "::error file=arkhe-t0/non-claims.md,line=1::[sealed-manifest]",
                out_declared_bad,
            )

    def test_epistemic_clarity_blocks_anthropomorphic_ui_and_allows_spec_docs_and_disclaimers(
        self,
    ) -> None:
        glossary = json.loads(GLOSSARY_PATH.read_text(encoding="utf-8"))
        epistemic = glossary.get("epistemicClarity", {})
        self.assertEqual(
            set(epistemic.get("canonicalTauLabels", [])),
            {"CONFIRMADO", "REPORTADO", "DERIVADO", "HIPÓTESE", "NÃO ENCONTRADO"},
        )

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            # 1. Spec doc and negative test citing forbidden terms must NOT trigger false positives
            docs_dir = repo / "docs"
            docs_dir.mkdir(parents=True)
            (docs_dir / "acal-spec.md").write_text(
                "# Especificação ACAL\n\n"
                "Interfaces em português do Brasil não podem exibir CONSCIÊNCIA: nem alegar "
                "senciência comprovada ou consciência fenomenal ativa sem evidência falsificável.\n",
                encoding="utf-8",
            )
            tests_dir = repo / "arkhe-ui" / "src" / "i18n"
            tests_dir.mkdir(parents=True)
            (tests_dir / "epistemic.test.ts").write_text(
                'export const forbidden = ["CONSCIÊNCIA: Fail-Closed Estrito", "senciência comprovada"];\n',
                encoding="utf-8",
            )
            # 2. Honest disclaimer in pt-BR catalog must pass
            catalogs_dir = repo / "i18n" / "catalogs"
            catalogs_dir.mkdir(parents=True)
            (catalogs_dir / "catedral.pt-BR.json").write_text(
                json.dumps(
                    {
                        "messages": {
                            "catedral.v280.epistemic_notice": (
                                "Indicador matemático funcional (τ: DERIVADO) — "
                                "não implica consciência fenomenal ou senciência."
                            )
                        }
                    },
                    indent=2,
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )

            report_clean = repo / "report-clean.json"
            rc_clean, out_clean = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--report-out",
                    str(report_clean),
                ]
            )
            self.assertEqual(rc_clean, 0, msg=out_clean)
            clean_data = json.loads(report_clean.read_text(encoding="utf-8"))
            self.assertEqual(clean_data["metrics"]["epistemicClarity"]["totalViolations"], 0)

            # 3. Forbidden anthropomorphic label in pt-BR JSON catalog must fail by default
            (catalogs_dir / "stitch-cockpit.pt-BR.json").write_text(
                json.dumps(
                    {
                        "messages": {
                            "stitch_cockpit.awareness_strict_fail_closed": (
                                "CONSCIÊNCIA: Fail-Closed Estrito"
                            ),
                        }
                    },
                    indent=2,
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )
            # 4. Sentience claim in arkhe-ui/src/i18n/pt-BR.ts must also fail
            (tests_dir / "pt-BR.ts").write_text(
                'export const PT_BR = { status: "senciência comprovada" };\n',
                encoding="utf-8",
            )

            report_fail = repo / "report-fail.json"
            rc_fail, out_fail = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--report-out",
                    str(report_fail),
                ]
            )
            self.assertEqual(rc_fail, 1)
            self.assertIn(
                "::error file=i18n/catalogs/stitch-cockpit.pt-BR.json,line=3::[epistemic-clarity]",
                out_fail,
            )
            self.assertIn("stitch_cockpit.awareness_strict_fail_closed", out_fail)
            self.assertIn(
                "::error file=arkhe-ui/src/i18n/pt-BR.ts,line=1::[epistemic-clarity]",
                out_fail,
            )
            self.assertNotIn("docs/acal-spec.md", out_fail)
            self.assertNotIn("epistemic.test.ts", out_fail)
            fail_data = json.loads(report_fail.read_text(encoding="utf-8"))
            self.assertEqual(fail_data["metrics"]["epistemicClarity"]["totalViolations"], 2)

            # 5. Disabling --check-epistemic-clarity skips the rule
            rc_disabled, out_disabled = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--check-epistemic-clarity",
                    "false",
                ]
            )
            self.assertEqual(rc_disabled, 0, msg=out_disabled)

    def test_default_ignored_dirs_skips_local_tool_caches_like_pytest_cache(self) -> None:
        english_cache_readme = (
            "# pytest cache directory #\n\n"
            "This directory contains data from the pytest cache plugin, "
            "which provides the --lf and --ff options for running tests "
            "and caching build and workflow results across runs.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            for cache_dir_name in (
                ".pytest_cache",
                ".mypy_cache",
                ".ruff_cache",
                ".tox",
                ".lake",
            ):
                cache_dir = repo / cache_dir_name
                cache_dir.mkdir(parents=True)
                (cache_dir / "README.md").write_text(english_cache_readme, encoding="utf-8")

            report_path = repo / "report.json"
            rc_ok, out_ok = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--report-out",
                    str(report_path),
                ]
            )
            self.assertEqual(rc_ok, 0, msg=out_ok)
            self.assertNotIn(".pytest_cache/README.md", out_ok)
            self.assertNotIn("[docs-language]", out_ok)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            docs_findings = [
                reg for reg in report["regressions"] if reg.get("rule") == "docs-language"
            ]
            self.assertEqual(docs_findings, [])
            self.assertEqual(report["metrics"]["docs"]["totalDocs"], 0)

            # Anti-vacuidade: o mesmo documento em inglês fora de diretórios ignorados deve falhar
            docs_dir = repo / "docs"
            docs_dir.mkdir(parents=True)
            (docs_dir / "en_leak.md").write_text(english_cache_readme, encoding="utf-8")
            rc_fail, out_fail = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                ]
            )
            self.assertEqual(rc_fail, 1, msg=out_fail)
            self.assertIn("::error file=docs/en_leak.md,line=1::[docs-language]", out_fail)

    def test_load_guard_config_and_cli_reject_strict_json_f01_violations(self) -> None:
        config_schema = json.loads(
            (ROOT / "governance" / "ptbr-guard-config.schema.json").read_text(encoding="utf-8")
        )
        malicious_payloads = (
            (
                "duplicate_key",
                '{"schemaVersion": "1.0.0", "docsLanguageIgnoreGlobs": [], '
                '"docsLanguageIgnoreGlobs": ["docs/**"]}\n',
                "duplicada",
            ),
            (
                "nfc_collision",
                '{"schemaVersion": "1.0.0", "caf\\u00e9": [], "cafe\\u0301": []}\n',
                "NFC",
            ),
            (
                "nan_constant",
                '{"schemaVersion": "1.0.0", "includeTestsInLexicon": NaN}\n',
                "constante JSON",
            ),
            (
                "infinity_constant",
                '{"schemaVersion": "1.0.0", "includeTestsInLexicon": Infinity}\n',
                "constante JSON",
            ),
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            cfg_path = repo / ".github" / "ptbr-guard.json"
            cfg_path.parent.mkdir(parents=True)

            for case_name, raw_json, expected_token in malicious_payloads:
                with self.subTest(case=case_name):
                    cfg_path.write_text(raw_json, encoding="utf-8")
                    cfg, errors = ptbr_guard.load_guard_config(cfg_path, config_schema)
                    self.assertIsNone(cfg)
                    self.assertTrue(
                        any(expected_token in err for err in errors),
                        msg=f"Esperado '{expected_token}' em {errors}",
                    )
                    rc, out = self._run_guard(
                        [
                            "--repo-root",
                            str(repo),
                            "--glossary",
                            str(GLOSSARY_PATH),
                            "--config",
                            str(cfg_path),
                        ]
                    )
                    self.assertEqual(rc, 1, msg=out)
                    self.assertIn("::error file=", out)
                    self.assertIn(expected_token, out)

    def test_baseline_and_glossary_reject_strict_json_f01_violations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            baseline = repo / ".github" / "ptbr-baseline.json"
            baseline.parent.mkdir(parents=True)
            baseline.write_text(
                '{"schemaVersion": "1.0.0", "glossaryVersion": "1.0.0", '
                '"entries": [], "entries": ["html-lang:fake.html"]}\n',
                encoding="utf-8",
            )
            rc_base, out_base = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                    "--baseline",
                    str(baseline),
                ]
            )
            self.assertEqual(rc_base, 1, msg=out_base)
            self.assertIn("::error file=", out_base)
            self.assertIn("duplicada", out_base)

            bad_glossary = repo / "bad-glossary.json"
            bad_glossary.write_text(
                '{"schemaVersion": "1.0.0", "version": "1.0.0", "locale": "pt-BR", "probe": NaN}\n',
                encoding="utf-8",
            )
            rc_glos, out_glos = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(bad_glossary),
                ]
            )
            self.assertEqual(rc_glos, 1, msg=out_glos)
            self.assertIn("::error file=", out_glos)
            self.assertIn("constante JSON", out_glos)

    def test_strict_json_f01_rejects_duplicate_keys_in_config_baseline_and_i18n(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)

            # 1. load_guard_config: duplicate key and NFC collision must fail closed
            cfg_dup = repo / "ptbr-guard-dup.json"
            cfg_dup.write_text(
                '{"schemaVersion": "1.0.0", "schemaVersion": "1.0.0"}\n',
                encoding="utf-8",
            )
            cfg_obj, cfg_errors = ptbr_guard.load_guard_config(cfg_dup)
            self.assertIsNone(cfg_obj)
            self.assertTrue(
                any("duplicada" in err for err in cfg_errors),
                msg=f"Esperado erro de chave duplicada em load_guard_config: {cfg_errors}",
            )

            cfg_nfc = repo / "ptbr-guard-nfc.json"
            cfg_nfc.write_text(
                '{"schemaVersion": "1.0.0", "caf\\u00e9": 1, "cafe\\u0301": 2}\n',
                encoding="utf-8",
            )
            cfg_nfc_obj, cfg_nfc_errors = ptbr_guard.load_guard_config(cfg_nfc)
            self.assertIsNone(cfg_nfc_obj)
            self.assertTrue(
                any("NFC" in err for err in cfg_nfc_errors),
                msg=f"Esperado erro de colisão NFC em load_guard_config: {cfg_nfc_errors}",
            )

            # 2. load_baseline: duplicate key and NFC collision must raise StrictJsonError
            base_dup = repo / "baseline-dup.json"
            base_dup.write_text(
                '{"schemaVersion": "1.0.0", "entries": [], "entries": ["a"]}\n',
                encoding="utf-8",
            )
            with self.assertRaises(StrictJsonError):
                ptbr_guard.load_baseline(base_dup)

            base_nfc = repo / "baseline-nfc.json"
            base_nfc.write_text(
                '{"schemaVersion": "1.0.0", "entries": [], "caf\\u00e9": 1, "cafe\\u0301": 2}\n',
                encoding="utf-8",
            )
            with self.assertRaises(StrictJsonError):
                ptbr_guard.load_baseline(base_nfc)

            # 3. check_i18n_catalogs: duplicate key and NFC collision must emit error findings
            dup_locales = repo / "pkg_dup" / "locales"
            dup_locales.mkdir(parents=True)
            en_dup = dup_locales / "en.json"
            pt_dup = dup_locales / "pt-br.json"
            en_dup.write_text('{"hello": "Hello"}\n', encoding="utf-8")
            pt_dup.write_text('{"hello": "Olá", "hello": "Oi"}\n', encoding="utf-8")

            nfc_locales = repo / "pkg_nfc" / "locales"
            nfc_locales.mkdir(parents=True)
            en_nfc = nfc_locales / "en.json"
            pt_nfc = nfc_locales / "pt-br.json"
            en_nfc.write_text('{"hello": "Hello"}\n', encoding="utf-8")
            pt_nfc.write_text(
                '{"hello": "Olá", "caf\\u00e9": "a", "cafe\\u0301": "b"}\n',
                encoding="utf-8",
            )

            en_bad_locales = repo / "pkg_en_dup" / "locales"
            en_bad_locales.mkdir(parents=True)
            en_bad = en_bad_locales / "en.json"
            pt_ok = en_bad_locales / "pt-br.json"
            en_bad.write_text('{"hello": "Hello", "hello": "Hi"}\n', encoding="utf-8")
            pt_ok.write_text('{"hello": "Olá"}\n', encoding="utf-8")

            findings, _ = ptbr_guard.check_i18n_catalogs(
                [en_dup, pt_dup, en_nfc, pt_nfc, en_bad, pt_ok],
                repo,
            )
            invalid_files = {f.file for f in findings if f.rule == "i18n-invalid-json"}
            self.assertIn("pkg_dup/locales/pt-br.json", invalid_files)
            self.assertIn("pkg_nfc/locales/pt-br.json", invalid_files)
            self.assertIn("pkg_en_dup/locales/en.json", invalid_files)

    def test_ptbr_guard_ast_enforces_strict_json_f01_without_direct_json_loads_or_dumps(
        self,
    ) -> None:
        source = (SCRIPTS_DIR / "ptbr_guard.py").read_text(encoding="utf-8")
        tree = ast.parse(source, filename="tools/scripts/ptbr_guard.py")
        violations: list[str] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id == "json"
                and func.attr in {"load", "loads", "dump", "dumps"}
            ):
                violations.append(f"ptbr_guard.py:{node.lineno}: json.{func.attr}()")
        self.assertEqual(
            violations,
            [],
            msg="ptbr_guard.py deve usar strict_json_f01 em vez de json.load(s)/dump(s):\n"
            + "\n".join(violations),
        )

    def test_verbal_periphrases_exact_equivalence_across_all_39_prefixes_and_rejections(
        self,
    ) -> None:
        glossary = json.loads(GLOSSARY_PATH.read_text(encoding="utf-8"))
        periphrases = ("a aguardar", "a auditar", "a carregar", "a consultar")
        self.assertEqual(len(ptbr_guard.PT_BR_VERBAL_LOCUTION_PREFIXES), 39)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            docs_dir = repo / "docs"
            docs_dir.mkdir(parents=True)

            # 1. Todos os 39 prefixos em todas as 4 perífrases (incluindo variações de caixa,
            # pontuação imediatamente antes do prefixo e quebra de linha) devem ser aceitos.
            accepted_lines = ["# Locuções Verbais pt-BR Legítimas\n"]
            for idx, prefix in enumerate(ptbr_guard.PT_BR_VERBAL_LOCUTION_PREFIXES):
                for term in periphrases:
                    styled_prefix = prefix.upper() if idx % 3 == 0 else prefix.capitalize()
                    styled_term = term.upper() if idx % 5 == 0 else term
                    accepted_lines.append(f"- O serviço {styled_prefix} {styled_term} o estado.")
                    accepted_lines.append(f"- ({prefix}\n{term}) em quebra de linha.")
            accepted_doc = docs_dir / "locucoes_validas.md"
            accepted_doc.write_text("\n".join(accepted_lines) + "\n", encoding="utf-8")

            findings_ok, _ = ptbr_guard.check_pt_pt_lexicon([accepted_doc], repo, glossary)
            self.assertEqual(findings_ok, [])

            # 2. Sem prefixo válido (início de linha, estar/estava/fica/anda, palavra composta
            # terminando em prefixo "ultrapassa", dois espaços "passa  a auditar", ou segunda
            # ocorrência inválida após ocorrência válida na mesma linha) devem ser rejeitados.
            rejected_cases = [
                ("inicio_aguardar.md", "A aguardar resposta do servidor.\n", "a aguardar", 1),
                ("esta_auditar.md", "O painel está a auditar os registros.\n", "a auditar", 1),
                ("estava_carregar.md", "O módulo estava a carregar o índice.\n", "a carregar", 1),
                ("anda_consultar.md", "O cliente anda a consultar a API.\n", "a consultar", 1),
                ("fica_aguardar.md", "O cliente fica a aguardar confirmação.\n", "a aguardar", 1),
                (
                    "ultrapassa_auditar.md",
                    "O limite ultrapassa a auditar registros fora do escopo.\n",
                    "a auditar",
                    1,
                ),
                (
                    "dois_espacos.md",
                    "O validador passa  a auditar com espaço duplicado.\n",
                    "a auditar",
                    1,
                ),
                (
                    "valida_depois_invalida.md",
                    "Linha 1 limpa.\n"
                    "O serviço passa a carregar corretamente, mas o painel está a carregar.\n",
                    "a carregar",
                    2,
                ),
            ]
            for filename, content, expected_term, expected_line in rejected_cases:
                with self.subTest(case=filename):
                    fpath = docs_dir / filename
                    fpath.write_text(content, encoding="utf-8")
                    findings, _ = ptbr_guard.check_pt_pt_lexicon([fpath], repo, glossary)
                    pt_terms = [f for f in findings if f.rule == "pt-pt-term"]
                    self.assertEqual(len(pt_terms), 1, msg=f"Esperado 1 finding em {filename}")
                    self.assertEqual(pt_terms[0].line, expected_line)
                    self.assertEqual(
                        pt_terms[0].fingerprint,
                        f"pt-pt-term:docs/{filename}:{expected_term}",
                    )

            # 3. Equivalência exata de mascaramento (masked_equal=True) preservando caixa original.
            sample_text = (
                "Verifique SHA-256, wasm, Arkhe Protocol Engine e Fail-Closed no ficheiro.\n"
                "Mantém sha-256x intacto e mascara MMR e zero-copy.\n"
            )
            preserved = glossary["preservedTechnicalTerms"]
            ordered = sorted(preserved, key=len, reverse=True)
            ref_pattern = re.compile(
                "|".join(rf"(?<!\w){re.escape(term)}(?!\w)" for term in ordered),
                re.IGNORECASE,
            )
            expected_masked = ref_pattern.sub(" ", sample_text)
            actual_masked = ptbr_guard._mask_preserved_terms(sample_text, preserved)
            self.assertEqual(actual_masked, expected_masked)

    def test_mask_preserved_terms_does_not_recompile_regex_per_file(self) -> None:
        glossary = json.loads(GLOSSARY_PATH.read_text(encoding="utf-8"))
        preserved = glossary["preservedTechnicalTerms"]
        sample_docs = [
            f"Documento {i} usando SHA-256, WASM, MMR e Arkhe Protocol Engine." for i in range(12)
        ]

        # Aquecimento inicial do cache (se houver) + contagem de re.compile nas chamadas seguintes.
        _ = ptbr_guard._mask_preserved_terms(sample_docs[0], preserved)
        with mock.patch.object(ptbr_guard.re, "compile", wraps=re.compile) as compile_spy:
            for doc in sample_docs[1:]:
                masked = ptbr_guard._mask_preserved_terms(doc, preserved)
                self.assertNotIn("SHA-256", masked)
                self.assertNotIn("WASM", masked)
            self.assertEqual(
                compile_spy.call_count,
                0,
                msg=(
                    "_mask_preserved_terms não deve recompilar regex por arquivo; "
                    f"re.compile foi chamado {compile_spy.call_count} vez(es)."
                ),
            )

    def test_lexicon_scan_500kb_synthetic_document_within_time_budget(self) -> None:
        glossary = json.loads(GLOSSARY_PATH.read_text(encoding="utf-8"))
        paragraph = (
            "O motor de verificação determinística Arkhe Protocol Engine valida provas "
            "SHA-256, Ed25519 e MMR em módulos WASM com garantia Fail-Closed. "
            "O serviço passa a auditar partições, começa a carregar snapshots, "
            "continua a aguardar confirmações e volta a consultar o índice canônico.\n"
        )
        repetitions = (500 * 1024) // len(paragraph.encode("utf-8")) + 1
        synthetic_body = (
            "# Relatório Sintético de Desempenho\n\n"
            + (paragraph * repetitions)
            + "\nTermo inválido ao final: ficheiro.\n"
        )
        self.assertGreaterEqual(len(synthetic_body.encode("utf-8")), 500 * 1024)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            docs_dir = repo / "docs"
            docs_dir.mkdir(parents=True)
            doc_path = docs_dir / "synthetic_500kb.md"
            doc_path.write_text(synthetic_body, encoding="utf-8")

            # Aquecimento único para não medir inicialização fria de cache no orçamento por documento.
            ptbr_guard.check_pt_pt_lexicon([doc_path], repo, glossary)

            start = time.perf_counter()
            findings, metrics = ptbr_guard.check_pt_pt_lexicon([doc_path], repo, glossary)
            elapsed = time.perf_counter() - start

            self.assertEqual(metrics["scannedFiles"], 1)
            self.assertEqual(len(findings), 1)
            self.assertEqual(
                findings[0].fingerprint,
                "pt-pt-term:docs/synthetic_500kb.md:ficheiro",
            )
            self.assertLess(
                elapsed,
                0.5,
                msg=(f"Varredura léxica de ~500 KB levou {elapsed:.3f}s; orçamento máximo é 0.5s."),
            )

    def test_verbal_periphrasis_equivalence_with_locution_prefixes(self) -> None:
        glossary = json.loads(GLOSSARY_PATH.read_text(encoding="utf-8"))
        periphrases = [
            term
            for term in glossary["forbiddenPtPtTerms"]
            if ptbr_guard.PT_PT_VERBAL_PERIPHRASIS_TERM_RE.match(term)
        ]
        self.assertGreaterEqual(len(periphrases), 4)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            docs = repo / "docs"
            docs.mkdir(parents=True)

            # 1. Todas as locuções pt-BR legítimas (todos os prefixos + maiúsculas + pontuação + quebra de linha)
            legit_lines = [
                f"O serviço {prefix} {term} os dados."
                for idx, prefix in enumerate(ptbr_guard.PT_BR_VERBAL_LOCUTION_PREFIXES)
                for term in (periphrases[idx % len(periphrases)],)
            ]
            legit_lines.extend(
                [
                    "PASSA a carregar o índice canônico.",
                    "(Começou a auditar) sem erros.",
                    "O fluxo continua\na consultar o registro.",
                ]
            )
            legit_doc = docs / "locucoes_legitimas.md"
            legit_doc.write_text(
                "# Locuções Legítimas\n\n" + "\n".join(legit_lines) + "\n", encoding="utf-8"
            )

            legit_findings, _ = ptbr_guard.check_pt_pt_lexicon([legit_doc], repo, glossary)
            self.assertEqual(
                legit_findings, [], msg=f"Falso positivo em locução pt-BR: {legit_findings}"
            )

            # 2. Perífrases pt-PT genuínas e fronteiras negativas devem continuar sendo detectadas
            cases = [
                ("inicio.md", "a carregar o sistema.\n", "a carregar", 1),
                ("genuina.md", "O painel está a aguardar resposta.\n", "a aguardar", 1),
                ("prefixo_parcial.md", "O serviço repassa a auditar o lote.\n", "a auditar", 1),
                ("underscore.md", "O fluxo _passa a consultar o cache.\n", "a consultar", 1),
                ("espaco_duplo.md", "O fluxo passa  a carregar o cache.\n", "a carregar", 1),
                (
                    "misto_legitimo_e_proibido.md",
                    "O motor passa a carregar o índice.\nDepois está a carregar o arquivo.\n",
                    "a carregar",
                    2,
                ),
            ]
            for filename, content, expected_term, expected_line in cases:
                with self.subTest(case=filename):
                    fpath = docs / filename
                    fpath.write_text(content, encoding="utf-8")
                    findings, _ = ptbr_guard.check_pt_pt_lexicon([fpath], repo, glossary)
                    term_findings = [f for f in findings if f.rule == "pt-pt-term"]
                    self.assertEqual(
                        len(term_findings), 1, msg=f"Findings inesperados: {term_findings}"
                    )
                    self.assertEqual(term_findings[0].line, expected_line)
                    self.assertEqual(
                        term_findings[0].fingerprint,
                        f"pt-pt-term:docs/{filename}:{expected_term.casefold()}",
                    )

    def test_500kb_document_completes_within_time_budget(self) -> None:
        glossary = json.loads(GLOSSARY_PATH.read_text(encoding="utf-8"))
        paragraph = (
            "Este documento técnico em português do Brasil descreve a verificação determinística "
            "do sistema, incluindo prova SHA-256, MMR, WASM e execução de governança. "
            "O serviço passa a consultar o índice e continua a auditar eventos sem falhas.\n"
        )
        repeat_count = (500 * 1024) // len(paragraph.encode("utf-8")) + 1
        body = "# Documento de Desempenho\n\n" + (paragraph * repeat_count)
        self.assertGreaterEqual(len(body.encode("utf-8")), 500 * 1024)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            docs = repo / "docs"
            docs.mkdir(parents=True)
            large_doc = docs / "relatorio_desempenho.md"
            large_doc.write_text(body, encoding="utf-8")

            t0 = time.perf_counter()
            rc, out = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                ]
            )
            elapsed = time.perf_counter() - t0
            self.assertEqual(rc, 0, msg=out)
            self.assertLess(
                elapsed,
                0.5,
                msg=f"ptbr_guard excedeu o orçamento de 0,5s para documento de 500 KB: {elapsed:.4f}s",
            )

            # Anti-vacuidade: termo pt-PT no final do documento de 500 KB ainda deve ser detectado
            large_doc.write_text(body + "\nCarregue o ficheiro final.\n", encoding="utf-8")
            t1 = time.perf_counter()
            findings, _ = ptbr_guard.check_pt_pt_lexicon([large_doc], repo, glossary)
            lex_elapsed = time.perf_counter() - t1
            self.assertLess(
                lex_elapsed,
                0.5,
                msg=f"check_pt_pt_lexicon excedeu 0,5s em 500 KB: {lex_elapsed:.4f}s",
            )
            self.assertTrue(
                any(
                    f.fingerprint == "pt-pt-term:docs/relatorio_desempenho.md:ficheiro"
                    for f in findings
                ),
                msg=f"Esperado finding para 'ficheiro' ao final do documento: {findings}",
            )

    def test_single_pass_file_read_rel_posix_and_no_redundant_regex_compile(self) -> None:
        ptbr_text = (
            "# Relatório de Avaliação OOD\n\n"
            "Este relatório em português do Brasil documenta a verificação determinística "
            "de provas SHA-256, MMR e WASM para todos os arquivos do projeto. "
            "O serviço passa a consultar os registros com rótulo τ: DERIVADO.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            docs = repo / "docs" / "reports"
            docs.mkdir(parents=True)
            # Múltiplos relatórios OOD auditados simultaneamente por lexicon, docs_language e epistemic_clarity
            report_files: list[Path] = []
            for idx in range(6):
                p = docs / f"ood_report_{idx}.md"
                p.write_text(ptbr_text, encoding="utf-8")
                report_files.append(p)

            i18n_dir = repo / "i18n" / "catalogs"
            i18n_dir.mkdir(parents=True)
            pt_catalog = i18n_dir / "pt-BR.json"
            pt_catalog.write_text(
                json.dumps({"status": "Operação verificada (τ: CONFIRMADO)"}, ensure_ascii=False)
                + "\n",
                encoding="utf-8",
            )
            html_file = repo / "index.html"
            html_file.write_text(
                '<!doctype html>\n<html lang="pt-BR"><body><p>Painel em português do Brasil.</p></body></html>\n',
                encoding="utf-8",
            )
            cfg_path = repo / ".github" / "ptbr-guard.json"
            cfg_path.parent.mkdir(parents=True)
            cfg_path.write_text(
                json.dumps(
                    {
                        "schemaVersion": "1.0.0",
                        "docsLanguageIgnoreGlobs": ["docs/en/**"],
                        "lexiconIgnoreGlobs": ["legacy/ignored/**"],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            orig_read = ptbr_guard._read_text_safe
            orig_rel = ptbr_guard._rel_posix

            read_counts: dict[Path, int] = {}
            rel_counts: dict[Path, int] = {}

            def counting_read(path: Path) -> str | None:
                resolved = path.resolve()
                read_counts[resolved] = read_counts.get(resolved, 0) + 1
                return orig_read(path)

            def counting_rel(path: Path, repo_root: Path) -> str:
                resolved = path.resolve()
                rel_counts[resolved] = rel_counts.get(resolved, 0) + 1
                return orig_rel(path, repo_root)

            class _CountingRe:
                def __init__(self) -> None:
                    self.compile_calls = 0

                def compile(self, *args: object, **kwargs: object) -> re.Pattern[str]:
                    self.compile_calls += 1
                    return re.compile(*args, **kwargs)

                def __getattr__(self, name: str) -> object:
                    return getattr(re, name)

            counting_re_first = _CountingRe()
            with (
                mock.patch.object(ptbr_guard, "_read_text_safe", side_effect=counting_read),
                mock.patch.object(ptbr_guard, "_rel_posix", side_effect=counting_rel),
                mock.patch.object(ptbr_guard, "re", counting_re_first),
            ):
                rc, out = self._run_guard(
                    [
                        "--repo-root",
                        str(repo),
                        "--glossary",
                        str(GLOSSARY_PATH),
                        "--config",
                        str(cfg_path),
                    ]
                )

            self.assertEqual(rc, 0, msg=out)
            # Cada arquivo inspecionado por múltiplos verificadores deve ser lido no máximo 1 vez
            for target in [*report_files, pt_catalog, html_file]:
                resolved = target.resolve()
                self.assertEqual(
                    read_counts.get(resolved, 0),
                    1,
                    msg=f"Arquivo lido {read_counts.get(resolved, 0)}x em vez de 1x: {target.name}",
                )
                self.assertEqual(
                    rel_counts.get(resolved, 0),
                    1,
                    msg=f"_rel_posix chamado {rel_counts.get(resolved, 0)}x em vez de 1x: {target.name}",
                )

            # Segunda execução com o mesmo glossário/config não deve recompilar regexes cacheadas em ptbr_guard
            counting_re_second = _CountingRe()
            with mock.patch.object(ptbr_guard, "re", counting_re_second):
                rc2, out2 = self._run_guard(
                    [
                        "--repo-root",
                        str(repo),
                        "--glossary",
                        str(GLOSSARY_PATH),
                        "--config",
                        str(cfg_path),
                    ]
                )
            self.assertEqual(rc2, 0, msg=out2)
            self.assertEqual(
                counting_re_second.compile_calls,
                0,
                msg=(
                    "Esperado 0 recompilações de regex em ptbr_guard na segunda execução, "
                    f"obtido {counting_re_second.compile_calls}"
                ),
            )

    def test_a_consultar_requires_progressive_context_and_allows_pt_br_regency(self) -> None:
        glossary = json.loads(GLOSSARY_PATH.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            docs = repo / "docs"
            docs.mkdir(parents=True)

            # 1. Regência verbal padrão em pt-BR (sem auxiliar progressivo pt-PT) deve passar sem falso positivo
            regency_doc = docs / "regencia_ptbr.md"
            regency_doc.write_text(
                "# Regência Verbal pt-BR\n\n"
                "Falha de cache levando clientes a consultar diretamente a origem.\n"
                "Queda do Unbound levando `systemd-resolved` ou clientes DHCP a consultar "
                "resolvers externos silenciosamente.\n"
                "A política obriga o cliente a consultar a raiz de confiança.\n"
                "O serviço continua a consultar o índice canônico e passa a consultar a réplica.\n"
                "Fronteira negativa _está a consultar não é auxiliar progressivo.\n",
                encoding="utf-8",
            )
            rc_ok, out_ok = self._run_guard(
                [
                    "--repo-root",
                    str(repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                ]
            )
            self.assertEqual(rc_ok, 0, msg=out_ok)

            # Também no caminho fallback (Unicode cujo casefold altera tamanho, ex.: ß -> ss)
            regency_unicode_doc = docs / "regencia_unicode.md"
            regency_unicode_doc.write_text(
                "# Nota Técnica (Maßstab)\n\n"
                "Falha levando clientes a consultar resolvers externos.\n",
                encoding="utf-8",
            )
            unicode_ok_findings, _ = ptbr_guard.check_pt_pt_lexicon(
                [regency_unicode_doc], repo, glossary
            )
            self.assertEqual(unicode_ok_findings, [])

            # 2. Contexto progressivo pt-PT (estar/ficar/andar + a consultar) deve falhar com [pt-pt-term]
            progressive_cases = [
                ("esta_consultar.md", "O painel está a consultar a API.\n", 1),
                ("estava_consultar.md", "O serviço estava a consultar o registro.\n", 1),
                ("fica_consultar.md", "O cliente fica a consultar o servidor.\n", 1),
                ("anda_consultar_ctx.md", "O agente anda a consultar a fila.\n", 1),
                ("caixa_alta_consultar.md", "O PAINEL ESTÁ A CONSULTAR O ÍNDICE.\n", 1),
                ("quebra_linha_consultar.md", "O painel está\na consultar o índice.\n", 2),
                (
                    "regencia_depois_progressivo.md",
                    "Queda levando clientes a consultar o cache.\n"
                    "Agora o painel está a consultar a réplica.\n",
                    2,
                ),
                (
                    "unicode_progressivo.md",
                    "Referência Maßstab: o painel está a consultar o servidor.\n",
                    1,
                ),
            ]
            for filename, content, expected_line in progressive_cases:
                with self.subTest(case=filename):
                    fpath = docs / filename
                    fpath.write_text(content, encoding="utf-8")
                    findings, _ = ptbr_guard.check_pt_pt_lexicon([fpath], repo, glossary)
                    pt_terms = [f for f in findings if f.rule == "pt-pt-term"]
                    self.assertEqual(
                        len(pt_terms), 1, msg=f"Esperado 1 finding em {filename}, obtido {pt_terms}"
                    )
                    self.assertEqual(pt_terms[0].line, expected_line)
                    self.assertEqual(
                        pt_terms[0].fingerprint,
                        f"pt-pt-term:docs/{filename}:a consultar",
                    )

            # 3. Verificação via CLI confirmando anotação ::error ... [pt-pt-term] para "está a consultar"
            cli_repo = Path(tmp) / "cli_check"
            cli_repo.mkdir(parents=True)
            (cli_repo / "README.md").write_text(
                "# Diagnóstico\n\nO serviço está a consultar o endpoint.\n",
                encoding="utf-8",
            )
            rc_fail, out_fail = self._run_guard(
                [
                    "--repo-root",
                    str(cli_repo),
                    "--glossary",
                    str(GLOSSARY_PATH),
                ]
            )
            self.assertEqual(rc_fail, 1)
            self.assertIn("::error file=README.md,line=3::[pt-pt-term]", out_fail)


if __name__ == "__main__":
    unittest.main()
