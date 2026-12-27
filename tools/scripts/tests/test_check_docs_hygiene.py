"""Unit tests for tools/scripts/check_docs_hygiene.py."""

from __future__ import annotations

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


if __name__ == "__main__":
    unittest.main()
