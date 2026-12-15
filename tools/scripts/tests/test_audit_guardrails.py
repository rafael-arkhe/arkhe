#!/usr/bin/env python3
"""Unit tests for tools/scripts/audit_guardrails.py."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_guardrails as audit  # noqa: E402


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class TestAuditGuardrailsCargoAndConflicts(unittest.TestCase):
    def test_valid_workspace_and_optional_feature_deps_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "Cargo.toml",
                '[workspace]\nmembers = ["crates/*"]\nexclude = ["crates/excluded"]\n',
            )
            _write(
                root / "crates" / "alpha" / "Cargo.toml",
                "\n".join(
                    [
                        "[package]",
                        'name = "alpha"',
                        'version = "0.1.0"',
                        "",
                        "[dependencies]",
                        'serde = { version = "1.0", optional = true }',
                        "",
                        "[build-dependencies]",
                        'cc = { version = "1.0", optional = true }',
                        "",
                        "[target.'cfg(not(target_arch = \"wasm32\"))'.dependencies]",
                        'risc0-binfmt = { version = "3.0.6", optional = true }',
                        "",
                        "[features]",
                        'full = ["dep:serde", "dep:cc", "dep:risc0-binfmt"]',
                        "",
                    ]
                ),
            )
            _write(
                root / "crates" / "excluded" / "Cargo.toml",
                '[package]\nname = "alpha"\nversion = "0.1.0"\n',
            )

            findings = audit.validate_cargo_toml_files(root)
            self.assertEqual(findings, [])
            self.assertEqual(audit.validate_conflict_markers(root), [])

    def test_rejects_duplicate_toml_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "Cargo.toml",
                "\n".join(
                    [
                        "[package]",
                        'name = "dup-key-crate"',
                        'version = "0.1.0"',
                        "",
                        "[features]",
                        'zk-prover = ["dep:foo"]',
                        'zk-prover = ["dep:bar"]',
                        "",
                    ]
                ),
            )

            findings = audit.validate_cargo_toml_files(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].category, "toml-preflight")
            self.assertEqual(findings[0].file, "Cargo.toml")
            self.assertEqual(findings[0].line, 7)

    def test_rejects_missing_workspace_member_and_unmatched_glob(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "Cargo.toml",
                "\n".join(
                    [
                        "[workspace]",
                        "members = [",
                        '    "crates/existing",',
                        '    "crates/deleted-crate",',
                        '    "nonexistent/*",',
                        "]",
                        "",
                    ]
                ),
            )
            _write(
                root / "crates" / "existing" / "Cargo.toml",
                '[package]\nname = "existing"\nversion = "0.1.0"\n',
            )

            findings = audit.validate_cargo_toml_files(root)
            self.assertEqual(len(findings), 2)
            self.assertEqual(findings[0].file, "Cargo.toml")
            self.assertEqual(findings[0].line, 4)
            self.assertIn("crates/deleted-crate", findings[0].message)
            self.assertEqual(findings[1].file, "Cargo.toml")
            self.assertEqual(findings[1].line, 5)
            self.assertIn("nonexistent/*", findings[1].message)

    def test_rejects_duplicate_workspace_package_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "Cargo.toml",
                '[workspace]\nmembers = ["crates/one", "crates/two"]\n',
            )
            _write(
                root / "crates" / "one" / "Cargo.toml",
                '[package]\nname = "shared-name"\nversion = "0.1.0"\n',
            )
            _write(
                root / "crates" / "two" / "Cargo.toml",
                '[package]\nname = "shared-name"\nversion = "0.1.0"\n',
            )

            findings = audit.validate_cargo_toml_files(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].category, "toml-preflight")
            self.assertEqual(findings[0].file, "crates/two/Cargo.toml")
            self.assertIn("shared-name", findings[0].message)

    def test_rejects_dangling_and_non_optional_dep_feature_references(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "Cargo.toml",
                "\n".join(
                    [
                        "[package]",
                        'name = "bad-features"',
                        'version = "0.1.0"',
                        "",
                        "[dependencies]",
                        'required-dep = "1.0"',
                        'optional-dep = { version = "1.0", optional = true }',
                        "",
                        "[features]",
                        'good = ["dep:optional-dep"]',
                        'bad-missing = ["dep:risc0-binfmt"]',
                        'bad-non-optional = ["dep:required-dep"]',
                        "",
                    ]
                ),
            )

            findings = audit.validate_cargo_toml_files(root)
            self.assertEqual(len(findings), 2)
            self.assertEqual(findings[0].file, "Cargo.toml")
            self.assertEqual(findings[0].line, 11)
            self.assertIn("dep:risc0-binfmt", findings[0].message)
            self.assertEqual(findings[1].file, "Cargo.toml")
            self.assertEqual(findings[1].line, 12)
            self.assertIn("dep:required-dep", findings[1].message)

    def test_rejects_unresolved_git_conflict_markers(self) -> None:
        left = "<" * 7
        base = "|" * 7
        mid = "=" * 7
        right = ">" * 7
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "src" / "lib.rs",
                "\n".join(
                    [
                        "fn main() {",
                        f"{left} HEAD",
                        "    let a = 1;",
                        f"{base} base",
                        "    let a = 0;",
                        f"{mid}",
                        "    let a = 2;",
                        f"{right} feature",
                        "}",
                        "",
                    ]
                ),
            )
            # Binary file containing NUL byte should be skipped.
            (root / "blob.bin").write_bytes(b"\x00" + (left + " HEAD\n").encode("utf-8"))

            findings = audit.validate_conflict_markers(root)
            self.assertEqual(len(findings), 4)
            self.assertEqual([f.line for f in findings], [2, 4, 6, 8])
            self.assertTrue(all(f.category == "conflict-markers" for f in findings))
            self.assertTrue(all(f.file == "src/lib.rs" for f in findings))

    def test_main_emits_report_json_with_conflict_marker_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "Cargo.toml",
                '[package]\nname = "clean"\nversion = "0.1.0"\n',
            )
            report_path = root / "out" / "report.json"

            rc = audit.main(
                [
                    "--repo-root",
                    str(root),
                    "--validate-precommit",
                    "false",
                    "--enforce-sha-pins",
                    "false",
                    "--validate-agents-jobs",
                    "false",
                    "--validate-ci-parity",
                    "false",
                    "--report-out",
                    str(report_path),
                ]
            )
            self.assertEqual(rc, 0)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "pass")
            self.assertTrue(report["checks"]["validate_toml"])
            self.assertTrue(report["checks"]["validate_conflict_markers"])


if __name__ == "__main__":
    unittest.main()
