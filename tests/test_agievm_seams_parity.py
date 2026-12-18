"""Testes unitários de regressão para o portão de paridade `check_agievm_seams_parity.py`."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "tools" / "scripts" / "check_agievm_seams_parity.py"
MANIFEST_PATH = ROOT / "lean-ethereum" / "agievm_manifest.json"
SEAMS_DIR = ROOT / "lean-ethereum" / "AgievmSeams"
ROOT_MODULE = ROOT / "lean-ethereum" / "AgievmSeams.lean"


def _run_parity(
    manifest: Path,
    seams_dir: Path,
    root_module: Path,
    expected_sha256: str | None = None,
) -> subprocess.CompletedProcess[str]:
    cmd = [
        sys.executable,
        str(SCRIPT_PATH),
        "--manifest",
        str(manifest),
        "--seams-dir",
        str(seams_dir),
        "--root-module",
        str(root_module),
    ]
    if expected_sha256 is not None:
        cmd.extend(["--expected-manifest-sha256", expected_sha256])
    return subprocess.run(
        cmd,
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


class TestAgievmSeamsParity(unittest.TestCase):
    """Garante que o portão de paridade passa no estado canônico e falha em qualquer regressão."""

    def _copy_fixture(self, tmp_dir: Path) -> tuple[Path, Path, Path]:
        manifest = tmp_dir / "agievm_manifest.json"
        seams_dir = tmp_dir / "AgievmSeams"
        root_module = tmp_dir / "AgievmSeams.lean"
        shutil.copy2(MANIFEST_PATH, manifest)
        shutil.copytree(SEAMS_DIR, seams_dir)
        shutil.copy2(ROOT_MODULE, root_module)
        return manifest, seams_dir, root_module

    def test_repository_state_passes_parity(self) -> None:
        proc = _run_parity(MANIFEST_PATH, SEAMS_DIR, ROOT_MODULE)
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("61/61 códigos Solidity", proc.stdout)
        self.assertIn("3/3 campos de `IChatModel.Answer`", proc.stdout)

    def test_fails_when_safety_veto_is_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            rc_path = seams_dir / "ReasonCodes.lean"
            content = rc_path.read_text(encoding="utf-8").replace("  | SAFETY_VETO\n", "")
            rc_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("SAFETY_VETO", proc.stderr)

    def test_fails_when_rejected_indeterminate_is_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            rc_path = seams_dir / "ReasonCodes.lean"
            content = rc_path.read_text(encoding="utf-8").replace(
                "  | REJECTED_INDETERMINATE\n", ""
            )
            rc_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("REJECTED_INDETERMINATE", proc.stderr)

    def test_fails_when_g_fail_or_seam_s7_code_is_removed(self) -> None:
        for code in ("G_FAIL", "REJECTED_SEAM_S7_MISSING", "REJECTED_SEAM_S7_FAILED"):
            with tempfile.TemporaryDirectory() as tmp:
                manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
                rc_path = seams_dir / "ReasonCodes.lean"
                content = rc_path.read_text(encoding="utf-8").replace(f"  | {code}\n", "")
                rc_path.write_text(content, encoding="utf-8")

                proc = _run_parity(manifest, seams_dir, root_module)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(code, proc.stderr)

    def test_fails_when_answer_read_is_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            cm_path = seams_dir / "ChatModel.lean"
            content = cm_path.read_text(encoding="utf-8").replace("  read : Prompt\n", "")
            cm_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Answer", proc.stderr)
            self.assertIn("read", proc.stderr)

    def test_fails_when_model_id_is_added_to_answer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            cm_path = seams_dir / "ChatModel.lean"
            content = cm_path.read_text(encoding="utf-8").replace(
                "  seed : Seed\n", "  seed : Seed\n  model_id : ModelId\n"
            )
            cm_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("model_id", proc.stderr)

    def test_fails_when_replay_couples_to_safety_plane(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            replay_path = seams_dir / "Replay.lean"
            content = replay_path.read_text(encoding="utf-8").replace(
                "    (registry : ModelRegistry)\n",
                "    (registry : ModelRegistry)\n    (safetyPlane : SafetyPlane)\n",
            )
            replay_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("SafetyPlane", proc.stderr)

    def test_fails_when_replay_is_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            replay_path = seams_dir / "Replay.lean"
            content = replay_path.read_text(encoding="utf-8").replace(
                "def replay", "def replayRemoved"
            )
            replay_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("def replay", proc.stderr)

    def test_fails_when_legacy_gate_status_is_reintroduced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            content = (
                root_module.read_text(encoding="utf-8")
                + "\ninductive GateStatus where | ACCEPTED\n"
            )
            root_module.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("GateStatus", proc.stderr)

    def test_fails_when_high_s_returns_rejected_high_s_signature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            ag_path = seams_dir / "ActionGate.lean"
            content = ag_path.read_text(encoding="utf-8").replace(
                "  else if !sig.lowS then\n    (false, .REJECTED_INVALID_SIGNATURE)",
                "  else if !sig.lowS then\n    (false, .REJECTED_HIGH_S_SIGNATURE)",
            )
            ag_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("REJECTED_HIGH_S_SIGNATURE", proc.stderr)

    def test_fails_when_evaluate_action_loses_window_budget_increment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            sp_path = seams_dir / "SafetyPlane.lean"
            content = sp_path.read_text(encoding="utf-8").replace(
                "window_action_count + 1",
                "window_action_count",
            )
            sp_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("window_action_count + 1", proc.stderr)

    def test_fails_when_obsolete_action_gate_symbol_is_reintroduced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            ag_path = seams_dir / "ActionGate.lean"
            content = ag_path.read_text(encoding="utf-8") + "\n-- _preflightAndResolve\n"
            ag_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("_preflightAndResolve", proc.stderr)

    def test_fails_when_any_g0_or_claim_reason_code_is_removed(self) -> None:
        required_codes = (
            "REJECTED_UNREGISTERED_CLAIM",
            "REJECTED_MISSING_IDENTITY_PROOF",
            "REJECTED_INVALID_IDENTITY_PROOF",
            "REJECTED_IDENTITY_NULLIFIER_REPLAY",
            "REJECTED_IDENTITY_EXPIRED",
            "REJECTED_IDENTITY_REVOKED",
            "REJECTED_UNAUTHORIZED_ISSUER",
            "REJECTED_IDENTITY_POLICY_MISMATCH",
        )
        for code in required_codes:
            with self.subTest(code=code), tempfile.TemporaryDirectory() as tmp:
                manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
                rc_path = seams_dir / "ReasonCodes.lean"
                content = rc_path.read_text(encoding="utf-8").replace(f"  | {code}\n", "")
                rc_path.write_text(content, encoding="utf-8")

                proc = _run_parity(manifest, seams_dir, root_module)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(code, proc.stderr)

    def test_fails_when_verify_identity_g0_step_is_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            ag_path = seams_dir / "ActionGate.lean"
            content = ag_path.read_text(encoding="utf-8").replace(
                "let (g0Ok, g0Reason) := verifyIdentityG0 req.openAC",
                "let (g0Ok, g0Reason) := (true, .APPROVED)",
            )
            ag_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("verifyIdentityG0", proc.stderr)

    def test_fails_when_consume_identity_g0_step_is_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            ag_path = seams_dir / "ActionGate.lean"
            content = ag_path.read_text(encoding="utf-8").replace(
                "let (g0Consumed, g0ConsumeReason) := consumeIdentityG0 req.openAC",
                "let (g0Consumed, g0ConsumeReason) := (true, .APPROVED)",
            )
            ag_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("consumeIdentityG0", proc.stderr)

    def test_fails_when_require_registered_claim_is_removed_from_safety_plane(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            sp_path = seams_dir / "SafetyPlane.lean"
            content = sp_path.read_text(encoding="utf-8").replace(
                "sp.require_registered_claim", "false"
            )
            sp_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("require_registered_claim", proc.stderr)

    def test_fails_when_manifest_sha256_mismatches_pinned_digest(self) -> None:
        proc = _run_parity(
            MANIFEST_PATH,
            SEAMS_DIR,
            ROOT_MODULE,
            expected_sha256="0" * 64,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("SHA-256", proc.stderr)


if __name__ == "__main__":
    unittest.main()
