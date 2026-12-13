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
        self.assertIn("arkhe-cli", packages)
        self.assertIn("arkhe-verify", packages)
        self.assertIn("arkhe-policy-verify-wasm", packages)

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


if __name__ == "__main__":
    unittest.main()
