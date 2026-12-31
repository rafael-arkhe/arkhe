"""Unit tests for tools/scripts/check_docs_hygiene.py."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_docs_hygiene as cdh  # noqa: E402


class TestCheckDocsHygiene(unittest.TestCase):
    def test_discovers_arkhe_binaries_and_packages_from_repo(self) -> None:
        packages, binaries = cdh.discover_cargo_manifests(cdh.ROOT)
        self.assertIn("arkhe", binaries)
        self.assertIn("arkhe-verify", binaries)
        self.assertNotIn("arkhe-verify-core", binaries)
        self.assertNotIn("evidence-cli", binaries)
        self.assertIn("arkhe-safe-cli", packages)
        self.assertIn("arkhe-verify", packages)
        self.assertIn("arkhe-safe-verify-wasm", packages)

    def test_rejects_nonexistent_cli_binary_in_fenced_prompt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            doc = root / "README.md"
            doc.write_text(
                "# Demo\n\n```text\n$ evidence-cli emit --amount 100\n```\n",
                encoding="utf-8",
            )
            errors = cdh.check_document(
                "README.md",
                root,
                {"README.md"},
                cargo_binaries={"arkhe"},
                cargo_packages={"arkhe-cli"},
            )
            self.assertEqual(errors, [(4, "missing-cli-binary", "evidence-cli")])

    def test_rejects_nonexistent_inline_cli_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            doc = root / "README.md"
            doc.write_text(
                "# Demo\n\nExecute `fake-demo-cli` para testar.\n",
                encoding="utf-8",
            )
            errors = cdh.check_document(
                "README.md",
                root,
                {"README.md"},
                cargo_binaries={"arkhe"},
                cargo_packages={"arkhe-cli"},
            )
            self.assertEqual(errors, [(3, "missing-cli-binary", "fake-demo-cli")])

    def test_rejects_nonexistent_cargo_package_and_bin_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            doc = root / "README.md"
            doc.write_text(
                "# Demo\n\n```bash\n"
                "cargo run -p nonexistent-pkg --bin fake-bin -- info\n"
                "cargo run -p arkhe-verify-core --bin arkhe-verify-core\n"
                "```\n",
                encoding="utf-8",
            )
            errors = cdh.check_document(
                "README.md",
                root,
                {"README.md"},
                cargo_binaries={"arkhe", "arkhe-verify"},
                cargo_packages={"arkhe-cli", "arkhe-verify", "arkhe-verify-core"},
            )
            self.assertEqual(
                errors,
                [
                    (4, "missing-cargo-package", "nonexistent-pkg"),
                    (4, "missing-cargo-bin", "fake-bin"),
                    (5, "missing-cargo-bin", "arkhe-verify-core"),
                ],
            )

    def test_allows_real_cargo_and_allowed_external_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            doc = root / "README.md"
            doc.write_text(
                "# Demo\n\nUse `arkhe-cli` ou `wasm-bindgen-cli`.\n\n"
                "```bash\n"
                "$ cargo run -p arkhe-cli --bin arkhe -- info\n"
                "cargo test -p arkhe-verify-core\n"
                "cargo run -p arkhe-verify -- --help\n"
                "$ stone-cli verify\n"
                "```\n",
                encoding="utf-8",
            )
            errors = cdh.check_document(
                "README.md",
                root,
                {"README.md"},
                cargo_binaries={"arkhe", "arkhe-verify"},
                cargo_packages={"arkhe-cli", "arkhe-verify", "arkhe-verify-core"},
            )
            self.assertEqual(errors, [])

    def test_ignores_backtick_path_inside_external_markdown_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            doc = root / "README.md"
            doc.write_text(
                "# Demo\n\n"
                "Ver [`formal/lean-llm-agi/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/formal/lean-llm-agi) "
                "e [`evidence/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/evidence).\n"
                "Mas `missing/local/path/` ainda deve falhar.\n",
                encoding="utf-8",
            )
            errors = cdh.check_document(
                "README.md",
                root,
                {"README.md"},
                cargo_binaries={"arkhe"},
                cargo_packages={"arkhe-cli"},
            )
            self.assertEqual(errors, [(4, "backtick-path", "missing/local/path/")])

    def _seed_pqc_fixture(self, root: Path, adr1_text: str, adr2_text: str) -> None:
        cargo_toml = root / cdh.PQC_CORE_CARGO_TOML
        cargo_toml.parent.mkdir(parents=True, exist_ok=True)
        cargo_toml.write_text(
            '[package]\nname = "arkhe-pqc-core"\nversion = "0.2.0"\n\n'
            "[features]\n"
            'default = ["std", "verify-only", "ml-dsa-65"]\n'
            "std = []\n"
            "verify-only = []\n"
            "slh-dsa = []\n"
            "legacy-fips204-context-audit = []\n",
            encoding="utf-8",
        )
        envelope_rs = root / cdh.VERIFY_PRIMITIVES_ENVELOPE_RS
        envelope_rs.parent.mkdir(parents=True, exist_ok=True)
        envelope_rs.write_text(
            "impl SuiteId {\n"
            "    pub const fn as_str(self) -> &'static str {\n"
            "        match self {\n"
            '            Self::MlDsa65 => "ml-dsa-65",\n'
            '            Self::SlhDsaSha2_128s => "slh-dsa-sha2-128s",\n'
            "        }\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        for doc_rel, content in zip(cdh.PQC_ADR_DOCS, (adr1_text, adr2_text), strict=True):
            adr_path = root / doc_rel
            adr_path.parent.mkdir(parents=True, exist_ok=True)
            adr_path.write_text(content, encoding="utf-8")

    def test_pqc_adr_sync_passes_on_repo_head(self) -> None:
        for doc_rel in cdh.PQC_ADR_DOCS:
            self.assertIn(doc_rel, cdh.DEFAULT_DOCS)
        self.assertEqual(cdh.check_pqc_adr_sync(cdh.ROOT), [])

    def test_pqc_adr_sync_detects_version_feature_and_suite_drift(self) -> None:
        complete = (
            "arkhe-pqc-core 0.2.0 features: `std`, `verify-only`, `slh-dsa`, "
            "`legacy-fips204-context-audit`. SuiteId: `ml-dsa-65`, `slh-dsa-sha2-128s`.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._seed_pqc_fixture(root, complete, complete)
            self.assertEqual(cdh.check_pqc_adr_sync(root), [])

        # Missing version in ADR-0001
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._seed_pqc_fixture(root, complete.replace("0.2.0", "0.1.0"), complete)
            errors = cdh.check_pqc_adr_sync(root)
            self.assertEqual(
                [(e[0], e[2]) for e in errors], [(cdh.PQC_ADR_DOCS[0], "pqc-adr-version-drift")]
            )

        # Missing `slh-dsa` feature even when `slh-dsa-sha2-128s` is present
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._seed_pqc_fixture(root, complete, complete.replace("`slh-dsa`, ", ""))
            errors = cdh.check_pqc_adr_sync(root)
            self.assertEqual(
                [(e[0], e[2]) for e in errors], [(cdh.PQC_ADR_DOCS[1], "pqc-adr-feature-drift")]
            )

        # Missing `slh-dsa-sha2-128s` SuiteId label
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._seed_pqc_fixture(root, complete.replace("`slh-dsa-sha2-128s`", ""), complete)
            errors = cdh.check_pqc_adr_sync(root)
            self.assertEqual(
                [(e[0], e[2]) for e in errors], [(cdh.PQC_ADR_DOCS[0], "pqc-adr-suite-drift")]
            )

    def test_default_docs_includes_orbe_markdown_files(self) -> None:
        self.assertIn("docs/orbe/01-conceituacao/PRD.md", cdh.DEFAULT_DOCS)
        self.assertIn("docs/orbe/02-design/Mechanical_Drawings.md", cdh.DEFAULT_DOCS)
        self.assertIn("docs/orbe/README.md", cdh.DEFAULT_DOCS)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            orbe_doc = root / "docs" / "orbe" / "99-extra" / "Guia.md"
            orbe_doc.parent.mkdir(parents=True, exist_ok=True)
            orbe_doc.write_text("# Guia\n", encoding="utf-8")
            discovered = cdh.discover_default_docs(root)
            self.assertIn("docs/orbe/99-extra/Guia.md", discovered)

    def test_rejects_nonexistent_tools_script_in_readme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            existing_script = root / "tools" / "scripts" / "ptbr_guard.py"
            existing_script.parent.mkdir(parents=True, exist_ok=True)
            existing_script.write_text("#!/usr/bin/env python3\n", encoding="utf-8")

            doc = root / "README.md"
            doc.write_text(
                "# Demo\n\n"
                "```bash\n"
                "python3 tools/scripts/ptbr_guard.py\n"
                "python3 tools/scripts/check_ptbr_hygiene.py\n"
                "```\n\n"
                "Execute tools/scripts/missing_guard.py ou veja "
                "https://github.com/rafael-arkhe/arkhe/blob/main/tools/scripts/remote_only.py.\n"
                "Padrão genérico: tools/scripts/<arquivo>.py e tools/scripts/*.py.\n",
                encoding="utf-8",
            )
            errors = cdh.check_document(
                "README.md",
                root,
                {"README.md", "tools/scripts/ptbr_guard.py"},
                cargo_binaries={"arkhe"},
                cargo_packages={"arkhe-cli"},
            )
            self.assertEqual(
                errors,
                [
                    (5, "missing-tools-script", "tools/scripts/check_ptbr_hygiene.py"),
                    (8, "missing-tools-script", "tools/scripts/missing_guard.py"),
                ],
            )


class TestArkhePolyglotCborCorpusMirrorV01(unittest.TestCase):
    """Teste consumidor de integridade e governança do espelho CBOR poliglota v0.1."""

    CORPUS_DIR = cdh.ROOT / "docs" / "contracts" / "vectors" / "arkhe-polyglot-cbor-corpus-v0.1"
    SSOT_REPO = "rafael-arkhe/arkhe-os"
    SSOT_REF = "rafael-arkhe/arkhe-os#654@075fb299bf93a41eaa43e971ebcebeb29b73f0a0"
    AOS_VECTORS_PATH = "rafael-arkhe/arkhe-os:docs/contracts/vectors/aos-cp-vectors-v0.1.json"
    AOS_VECTORS_SHA256 = "187753cde13f297885bfa87de151adeb5d6142018fbe849489811f43030200d5"
    AOS_CDDL_PATH = "rafael-arkhe/arkhe-os:docs/contracts/aos-core-v0.1.cddl"
    AOS_CDDL_SHA256 = "256f2b8b2afe6ff326b3b443f5cdafdbcd544a81273b2213b8dd09fd1b924a5a"

    def _read_json(self, filename: str) -> dict:
        path = self.CORPUS_DIR / filename
        self.assertTrue(path.is_file(), f"Artefato obrigatório ausente no espelho: {path}")
        return json.loads(path.read_text(encoding="utf-8"))

    def test_arkhe_polyglot_cbor_corpus_v0_1_mirror_integrity_and_governance(self) -> None:
        manifest = self._read_json("manifest.json")
        error_registry = self._read_json("error-registry.json")
        traceability = self._read_json("traceability.json")
        generation_report = self._read_json("generation-report.json")

        # 1. Metadados SSOT e travas obrigatórias de não-autorização.
        for name, doc in (
            ("manifest.json", manifest),
            ("error-registry.json", error_registry),
            ("traceability.json", traceability),
            ("generation-report.json", generation_report),
        ):
            self.assertEqual(
                doc.get("package_id"),
                "ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1",
                f"package_id inválido em {name}",
            )
            self.assertEqual(
                doc.get("status"),
                "FIXTURE_PACKAGE_DRAFT",
                f"status inválido em {name}",
            )
            self.assertEqual(
                doc.get("ssot_repository"),
                self.SSOT_REPO,
                f"ssot_repository divergente em {name}",
            )
            self.assertEqual(
                doc.get("ssot_reference"),
                self.SSOT_REF,
                f"ssot_reference divergente em {name}",
            )

        required_locks = (
            "PARSERS_NOT_AUTHORIZED",
            "IMPLEMENTATION_NOT_AUTHORIZED",
            "TESTS_NOT_RUN",
            "HOMOLOGATION_NOT_ESTABLISHED",
            "FREEZE_NOT_AUTHORIZED",
        )
        for lock in required_locks:
            self.assertIs(
                manifest.get("governance_locks", {}).get(lock),
                True,
                f"Trava obrigatória `{lock}` deve permanecer ativa em manifest.json",
            )

        # 2. Reconciliação explícita com AOS-CBOR-C14N-1 no SSOT arkhe-os sem padrão concorrente.
        reconciliation = manifest.get("reconciliation", {})
        self.assertEqual(reconciliation.get("canonical_aos_cbor_profile"), "AOS-CBOR-C14N-1")
        self.assertEqual(reconciliation.get("aos_cp_vectors_path"), self.AOS_VECTORS_PATH)
        self.assertEqual(reconciliation.get("aos_cp_vectors_sha256"), self.AOS_VECTORS_SHA256)
        self.assertEqual(reconciliation.get("aos_core_cddl_path"), self.AOS_CDDL_PATH)
        self.assertEqual(reconciliation.get("aos_core_cddl_sha256"), self.AOS_CDDL_SHA256)
        self.assertIs(reconciliation.get("competing_standard_created"), False)
        self.assertIs(reconciliation.get("existing_vectors_modified"), False)

        trace_recon = traceability.get("aos_cbor_c14n_1_reconciliation", {})
        self.assertEqual(trace_recon.get("aos_cp_vectors_path"), self.AOS_VECTORS_PATH)
        self.assertEqual(trace_recon.get("aos_cp_vectors_sha256"), self.AOS_VECTORS_SHA256)
        self.assertEqual(trace_recon.get("aos_core_cddl_path"), self.AOS_CDDL_PATH)
        self.assertEqual(trace_recon.get("aos_core_cddl_sha256"), self.AOS_CDDL_SHA256)

        # 3. Contagem 15 + 19 = 34 e integridade byte-a-byte (hex, byte_length, sha256) de todos os .cbor.
        self.assertEqual(manifest.get("counts"), {"positive": 15, "negative": 19, "total": 34})
        fixtures = manifest.get("fixtures", [])
        self.assertEqual(len(fixtures), 34)

        positive_ids: set[str] = set()
        negative_ids: set[str] = set()
        manifest_rel_paths: set[str] = set()
        manifest_neg_layers: dict[str, tuple[str, str]] = {}

        for fx in fixtures:
            fx_id = fx["id"]
            rel_path = fx["path"]
            cbor_path = self.CORPUS_DIR / rel_path
            self.assertTrue(cbor_path.is_file(), f"Fixture binária ausente: {cbor_path}")

            raw = cbor_path.read_bytes()
            self.assertEqual(
                raw.hex(),
                fx["hex"],
                f"Divergência de hex em {fx_id} ({rel_path})",
            )
            self.assertEqual(
                len(raw),
                fx["byte_length"],
                f"Divergência de byte_length em {fx_id} ({rel_path})",
            )
            self.assertEqual(
                hashlib.sha256(raw).hexdigest(),
                fx["sha256"],
                f"Divergência de sha256 em {fx_id} ({rel_path})",
            )
            manifest_rel_paths.add(rel_path)

            if fx["classification"] == "positive":
                positive_ids.add(fx_id)
                self.assertEqual(fx["expected_result"], "ACCEPT")
                self.assertIsNone(fx["expected_error_code"])
                self.assertIsNone(fx["error_layer"])
            elif fx["classification"] == "negative":
                negative_ids.add(fx_id)
                self.assertEqual(fx["expected_result"], "REJECT")
                self.assertIsInstance(fx["expected_error_code"], str)
                self.assertIn(
                    fx["error_layer"],
                    {"cbor_parser_syntax", "schema_profile_validation"},
                )
                manifest_neg_layers[fx_id] = (fx["expected_error_code"], fx["error_layer"])
            else:
                self.fail(f"Classificação inválida para {fx_id}: {fx['classification']!r}")

        self.assertEqual(positive_ids, {f"CBOR-V{i:03d}" for i in range(1, 16)})
        self.assertEqual(negative_ids, {f"CBOR-N{i:03d}" for i in range(1, 20)})

        disk_rel_paths: set[str] = set()
        for subdir in ("fixtures/positive", "fixtures/negative"):
            dir_path = self.CORPUS_DIR / subdir
            self.assertTrue(dir_path.is_dir(), f"Diretório ausente: {dir_path}")
            for entry in dir_path.iterdir():
                disk_rel_paths.add(f"{subdir}/{entry.name}")
        self.assertEqual(
            disk_rel_paths,
            manifest_rel_paths,
            "Arquivos .cbor em disco devem coincidir exatamente com manifest.json",
        )

        # 4. Emendas normativas obrigatórias CBOR-N002 (subperfil AOS-CBOR-C14N-1) e CBOR-N018 (schema_profile_validation).
        n002_amend = manifest.get("normative_amendments", {}).get("CBOR-N002", {})
        self.assertEqual(n002_amend.get("subprofile"), "AOS-CBOR-C14N-1")
        self.assertEqual(n002_amend.get("map_key_policy"), "int_only")
        self.assertEqual(n002_amend.get("superset_profile"), "ARKHE-CBOR-C14N-1")
        self.assertEqual(n002_amend.get("superset_map_key_policy"), "int_or_tstr")
        self.assertEqual(n002_amend.get("expected_error_code"), "ERR_CBOR_NON_INTEGER_MAP_KEY")
        self.assertEqual(n002_amend.get("error_layer"), "cbor_parser_syntax")

        n002_entries = [fx for fx in fixtures if fx.get("id") == "CBOR-N002"]
        self.assertEqual(len(n002_entries), 1)
        self.assertEqual(n002_entries[0].get("subprofile"), "AOS-CBOR-C14N-1")
        self.assertEqual(n002_entries[0].get("map_key_policy"), "int_only")

        n002_rules = [
            rule
            for rule in error_registry.get("normative_rules", [])
            if rule.get("rule_id") == "CBOR-N002-AOS-SUBPROFILE-BOUNDARY"
        ]
        self.assertEqual(len(n002_rules), 1)
        self.assertEqual(n002_rules[0].get("required_subprofile"), "AOS-CBOR-C14N-1")
        self.assertEqual(n002_rules[0].get("map_key_policy"), "int_only")

        self.assertEqual(
            manifest_neg_layers.get("CBOR-N018"),
            ("ERR_SCHEMA_INT_OUT_OF_RANGE", "schema_profile_validation"),
        )
        n018_amend = manifest.get("normative_amendments", {}).get("CBOR-N018", {})
        self.assertEqual(n018_amend.get("expected_error_code"), "ERR_SCHEMA_INT_OUT_OF_RANGE")
        self.assertEqual(n018_amend.get("error_layer"), "schema_profile_validation")
        self.assertEqual(n018_amend.get("forbidden_error_layer"), "cbor_parser_syntax")

        syntax_ids = set(error_registry["layers"]["cbor_parser_syntax"]["fixture_ids"])
        schema_ids = set(error_registry["layers"]["schema_profile_validation"]["fixture_ids"])
        self.assertNotIn("CBOR-N018", syntax_ids)
        self.assertIn("CBOR-N018", schema_ids)
        self.assertEqual(len(syntax_ids & schema_ids), 0)
        self.assertEqual(len(syntax_ids) + len(schema_ids), 19)

        registry_code_layers = {
            entry["code"]: entry["error_layer"] for entry in error_registry["error_codes"]
        }
        for fx_id, (code, layer) in manifest_neg_layers.items():
            self.assertEqual(
                registry_code_layers.get(code),
                layer,
                f"error_layer inconsistente para {fx_id} ({code})",
            )

        # 5. Rastreabilidade completa das 34 fixtures e invariantes obrigatórios.
        trace_rows = traceability.get("fixture_traceability", [])
        self.assertEqual(len(trace_rows), 34)
        n002_rows = [row for row in trace_rows if row.get("fixture_id") == "CBOR-N002"]
        self.assertEqual(len(n002_rows), 1)
        self.assertEqual(n002_rows[0].get("subprofile"), "AOS-CBOR-C14N-1")
        self.assertEqual(n002_rows[0].get("map_key_policy"), "int_only")

        n018_rows = [row for row in trace_rows if row.get("fixture_id") == "CBOR-N018"]
        self.assertEqual(len(n018_rows), 1)
        self.assertEqual(n018_rows[0].get("error_layer"), "schema_profile_validation")
        self.assertEqual(n018_rows[0].get("forbidden_layer_classification"), "cbor_parser_syntax")

        cov = traceability.get("coverage_summary", {})
        self.assertEqual(
            set(cov.get("corpus_invariants", [])),
            {f"CORPUS-I{i:02d}" for i in range(1, 8)},
        )
        self.assertEqual(
            set(cov.get("cbor_invariants", [])),
            {f"CBOR-I{i:02d}" for i in range(1, 13)},
        )
        self.assertEqual(
            set(cov.get("cbor_blockers", [])),
            {f"CBOR-B{i:02d}" for i in range(1, 13)},
        )
        self.assertEqual(set(cov.get("language_invariants", [])), {"LANG-I02"})

        # 6. Estado epistêmico honesto / vazio / NOT_RUN em generation-report.json.
        self.assertEqual(generation_report.get("execution_status"), "NOT_RUN")
        self.assertIs(generation_report.get("parsers_authorized"), False)
        self.assertIs(generation_report.get("implementation_authorized"), False)
        self.assertIs(generation_report.get("freeze_authorized"), False)
        self.assertEqual(generation_report.get("homologation_status"), "NOT_ESTABLISHED")
        self.assertEqual(set(generation_report.get("governance_locks", [])), set(required_locks))
        self.assertEqual(generation_report.get("parser_runs"), [])
        self.assertEqual(generation_report.get("interop_results"), [])


if __name__ == "__main__":
    unittest.main()
