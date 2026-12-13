"""Testes unitários do gerador de conformidade formal ProofReleaseVerifier (PRV-1..PRV-3)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generate_proof_release_conformance_audit as prv_gen  # noqa: E402


class ProofReleaseConformanceAuditTests(unittest.TestCase):
    def test_discovers_all_active_workspace_members(self) -> None:
        members = prv_gen.discover_workspace_members(REPO_ROOT)
        for expected in prv_gen.EXPECTED_WORKSPACE_MEMBERS:
            self.assertIn(expected, members)

    def test_generates_pass_predicate_bound_to_head_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            with mock.patch.object(prv_gen, "_run_cmd", return_value=(True, "test result: ok.")):
                rc = prv_gen.main(["--output-dir", str(out_dir)])
            self.assertEqual(rc, 0)

            report_path = out_dir / "proof_release_conformance_report.json"
            self.assertTrue(report_path.is_file())
            report = json.loads(report_path.read_text(encoding="utf-8"))

            self.assertEqual(report["schema_version"], "humanoid-conformance-report/v1")
            self.assertEqual(report["target"]["component"], "ProofReleaseVerifier")
            self.assertEqual(report["target"]["repository"], "rafael-arkhe/arkhe")
            self.assertEqual(
                report["target"]["commit_sha"], prv_gen.resolve_git_head_sha(REPO_ROOT)
            )
            self.assertEqual(report["overall_status"], "PASS")
            self.assertEqual(report["passed_invariants"], 3)
            self.assertEqual(
                [inv["id"] for inv in report["invariants"]], ["PRV-1", "PRV-2", "PRV-3"]
            )
            self.assertTrue(
                all(inv["verification_mode"] == "REAL_PIPELINE" for inv in report["invariants"])
            )
            self.assertIn("runner_environment", report)

    def test_fails_closed_when_cargo_test_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            with mock.patch.object(prv_gen, "_run_cmd", return_value=(False, "test FAILED")):
                rc = prv_gen.main(["--output-dir", str(out_dir)])
            self.assertEqual(rc, 1)
            report = json.loads(
                (out_dir / "proof_release_conformance_report.json").read_text(encoding="utf-8")
            )
            self.assertEqual(report["overall_status"], "FAIL")
            self.assertEqual(report["passed_invariants"], 0)


if __name__ == "__main__":
    unittest.main()
