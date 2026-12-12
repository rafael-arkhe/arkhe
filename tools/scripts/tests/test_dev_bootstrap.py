"""Testes unitários para tools/scripts/dev_bootstrap.py."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import dev_bootstrap as db  # noqa: E402


def _completed(
    cmd: list[str], returncode: int = 0, stdout: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=cmd, returncode=returncode, stdout=stdout, stderr="")


class TestDevBootstrap(unittest.TestCase):
    def test_load_toolchain_expectations_reads_repo_manifests(self) -> None:
        expected = db.load_toolchain_expectations(db.ROOT)
        self.assertEqual(expected["wasm_target"], "wasm32-unknown-unknown")
        self.assertEqual(expected["wasm_bindgen_version"], "0.2.126")
        self.assertEqual(expected["min_node_version"], "22.22.2")
        self.assertEqual(expected["recommended_node_version"], "24.21.0")

    def test_detects_missing_cargo_with_install_command(self) -> None:
        result = db.check_cargo(run_cmd=lambda _cmd: None)
        self.assertFalse(result.ok)
        self.assertIsNotNone(result.install_command)
        self.assertIn("rustup.rs", result.install_command or "")

    def test_detects_missing_wasm_target_with_exact_install_command(self) -> None:
        def fake_run(cmd: list[str]) -> subprocess.CompletedProcess[str] | None:
            if cmd[:3] == ["rustup", "target", "list"]:
                return _completed(cmd, 0, "x86_64-unknown-linux-gnu\n")
            return None

        result = db.check_wasm_target(run_cmd=fake_run)
        self.assertFalse(result.ok)
        self.assertEqual(result.install_command, "rustup target add wasm32-unknown-unknown")

    def test_detects_missing_and_mismatched_wasm_bindgen_cli(self) -> None:
        missing = db.check_wasm_bindgen(expected_version="0.2.126", run_cmd=lambda _cmd: None)
        self.assertFalse(missing.ok)
        self.assertEqual(
            missing.install_command,
            "cargo install wasm-bindgen-cli --version 0.2.126 --locked",
        )

        mismatch = db.check_wasm_bindgen(
            expected_version="0.2.126",
            run_cmd=lambda cmd: _completed(cmd, 0, "wasm-bindgen 0.2.100\n"),
        )
        self.assertFalse(mismatch.ok)
        self.assertEqual(mismatch.found, "0.2.100")
        self.assertEqual(
            mismatch.install_command,
            "cargo install wasm-bindgen-cli --version 0.2.126 --locked",
        )

    def test_detects_missing_and_outdated_node(self) -> None:
        missing = db.check_node(
            min_version="22.22.2",
            recommended_version="24.21.0",
            run_cmd=lambda _cmd: None,
        )
        self.assertFalse(missing.ok)
        self.assertIn("24.21.0", missing.install_command or "")

        outdated = db.check_node(
            min_version="22.22.2",
            recommended_version="24.21.0",
            run_cmd=lambda cmd: _completed(cmd, 0, "v20.11.0\n"),
        )
        self.assertFalse(outdated.ok)
        self.assertEqual(outdated.found, "20.11.0")
        self.assertIn("24.21.0", outdated.install_command or "")

    def test_preflight_passes_when_all_tools_match(self) -> None:
        def fake_run(cmd: list[str]) -> subprocess.CompletedProcess[str] | None:
            if cmd[0] == "cargo":
                return _completed(cmd, 0, "cargo 1.100.1 (3acc79c0c 2026-11-05)\n")
            if cmd[:3] == ["rustup", "target", "list"]:
                return _completed(cmd, 0, "x86_64-unknown-linux-gnu\nwasm32-unknown-unknown\n")
            if cmd[0] == "wasm-bindgen":
                return _completed(cmd, 0, "wasm-bindgen 0.2.126\n")
            if cmd[0] == "node":
                return _completed(cmd, 0, "v22.23.5\n")
            return None

        results = db.run_preflight(db.ROOT, run_cmd=fake_run, python_version=(3, 12, 0))
        self.assertTrue(all(item.ok for item in results))

    def test_main_invokes_ensure_wasm_when_preflight_passes(self) -> None:
        passing = [
            db.CheckResult(name="cargo", ok=True, found="1.100.1", expected="ok", message="ok"),
        ]
        with (
            mock.patch.object(db, "run_preflight", return_value=passing),
            mock.patch.object(db, "invoke_ensure_wasm", return_value=0) as mock_wasm,
        ):
            rc = db.main(["--local"])
            self.assertEqual(rc, 0)
            mock_wasm.assert_called_once_with(db.ROOT, local=True, prebuilt=False, force=False)

    def test_main_skips_ensure_wasm_in_check_only_mode(self) -> None:
        passing = [
            db.CheckResult(name="cargo", ok=True, found="1.100.1", expected="ok", message="ok"),
        ]
        with (
            mock.patch.object(db, "run_preflight", return_value=passing),
            mock.patch.object(db, "invoke_ensure_wasm", return_value=0) as mock_wasm,
        ):
            rc = db.main(["--check-only"])
            self.assertEqual(rc, 0)
            mock_wasm.assert_not_called()


if __name__ == "__main__":
    unittest.main()
