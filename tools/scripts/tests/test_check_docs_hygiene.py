"""Unit tests for tools/scripts/check_docs_hygiene.py."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_docs_hygiene as cdh  # noqa: E402


class TestCheckDocsHygiene(unittest.TestCase):
    def test_discovers_arkhe_binary_from_repo(self) -> None:
        binaries = cdh.discover_cargo_binaries(cdh.ROOT)
        self.assertIn("arkhe", binaries)
        self.assertNotIn("evidence-cli", binaries)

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
            )
            self.assertEqual(errors, [(4, "missing-cli-binary", "evidence-cli")])

    def test_allows_real_cargo_and_allowed_external_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            doc = root / "README.md"
            doc.write_text(
                "# Demo\n\n```bash\n$ cargo run -p arkhe-cli --bin arkhe -- info\n$ stone-cli verify\n```\n",
                encoding="utf-8",
            )
            errors = cdh.check_document(
                "README.md",
                root,
                {"README.md"},
                cargo_binaries={"arkhe"},
            )
            self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
