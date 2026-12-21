"""Testes consumidores de paridade entre `AGIKernel.lean`, ponte Rust e `arkhe-verify-wasm`."""

from __future__ import annotations

import importlib.util
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "tools" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import sync_agi_params  # noqa: E402

PARITY_SCRIPT = SCRIPTS_DIR / "check_lean_bridge_verdict_parity.py"
LEAN_KERNEL_PATH = ROOT / "lean-llm-agi" / "AGIKernel.lean"
BRIDGE_RS_PATH = ROOT / "safe-core-monorepo" / "crates" / "arkhe-agi-lean-bridge" / "src" / "lib.rs"
WASM_INVARIANTS_PATH = (
    ROOT / "safe-core-monorepo" / "crates" / "arkhe-verify-wasm" / "src" / "agi_invariants.rs"
)


def _load_parity_module():
    spec = importlib.util.spec_from_file_location(
        "check_lean_bridge_verdict_parity_test_mod",
        PARITY_SCRIPT,
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


parity = _load_parity_module()


class TestLeanBridgeVerdictParity(unittest.TestCase):
    """Valida paridade completa (0..=26) e detecção fail-closed de drift em `agi_invariants.rs`."""

    def test_wasm_agi_invariants_verdict_parity_and_drift_detection(self) -> None:
        lean_codes = parity.parse_lean_verdict_codes(LEAN_KERNEL_PATH)
        self.assertEqual(sorted(lean_codes.keys()), list(range(27)))

        errors = parity.check_parity(
            LEAN_KERNEL_PATH,
            [BRIDGE_RS_PATH],
            [WASM_INVARIANTS_PATH],
        )
        self.assertEqual(errors, [])

        original = WASM_INVARIANTS_PATH.read_text(encoding="utf-8")

        # Remover qualquer constante CODE_* (0..=26) deve falhar a checagem de paridade
        for code, label in sorted(lean_codes.items()):
            const_line = f"pub const CODE_{label}: u8 = {code};"
            self.assertIn(const_line, original)
            with self.subTest(removed_const=const_line):
                mutated = original.replace(const_line, "")
                with tempfile.TemporaryDirectory() as tmpdir:
                    tmp_wasm = Path(tmpdir) / "agi_invariants.rs"
                    tmp_wasm.write_text(mutated, encoding="utf-8")
                    drift_errors = parity.check_parity(
                        LEAN_KERNEL_PATH,
                        [BRIDGE_RS_PATH],
                        [tmp_wasm],
                    )
                    self.assertTrue(
                        drift_errors,
                        f"esperava falha ao remover constante {const_line}",
                    )

        # Remover ou alterar qualquer rótulo em verdict_label() (0..=26) deve falhar
        for code, label in sorted(lean_codes.items()):
            arm_line = f'CODE_{label} => "{label}",'
            self.assertIn(arm_line, original)
            with self.subTest(drifted_label=f"{code}:{label}"):
                mutated = original.replace(arm_line, f'CODE_{label} => "{label}_DRIFT",')
                with tempfile.TemporaryDirectory() as tmpdir:
                    tmp_wasm = Path(tmpdir) / "agi_invariants.rs"
                    tmp_wasm.write_text(mutated, encoding="utf-8")
                    drift_errors = parity.check_parity(
                        LEAN_KERNEL_PATH,
                        [BRIDGE_RS_PATH],
                        [tmp_wasm],
                    )
                    self.assertTrue(
                        drift_errors,
                        f"esperava falha ao alterar rótulo de CODE_{label}",
                    )

    def test_cli_flag_wasm_invariants_rs(self) -> None:
        rc = parity.main(
            [
                "--lean-kernel",
                str(LEAN_KERNEL_PATH),
                "--bridge-rs",
                str(BRIDGE_RS_PATH),
                "--wasm-invariants-rs",
                str(WASM_INVARIANTS_PATH),
            ]
        )
        self.assertEqual(rc, 0)

        original = WASM_INVARIANTS_PATH.read_text(encoding="utf-8")
        mutated = original.replace('CODE_ERR_CAUSAL_TRAJECTORY => "ERR_CAUSAL_TRAJECTORY",', "")
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_wasm = Path(tmpdir) / "agi_invariants.rs"
            tmp_wasm.write_text(mutated, encoding="utf-8")
            rc_fail = parity.main(
                [
                    "--lean-kernel",
                    str(LEAN_KERNEL_PATH),
                    "--bridge-rs",
                    str(BRIDGE_RS_PATH),
                    "--wasm-invariants-rs",
                    str(tmp_wasm),
                ]
            )
            self.assertEqual(rc_fail, 1)

    def test_sync_agi_params_detects_wasm_u64_constant_drift(self) -> None:
        params = sync_agi_params.load_manifest(ROOT / sync_agi_params.MANIFEST_REL)
        self.assertEqual(sync_agi_params.check_wasm_agi_invariants_params(ROOT, params), [])

        original = WASM_INVARIANTS_PATH.read_text(encoding="utf-8")
        checked_consts = (
            "FIXED_POINT_SCALE",
            "MAX_SAFE_FIXED_U64",
            "SAFETY_THRESHOLD_U64",
            "HUMAN_UTILITY_THRESHOLD_U64",
            "CAPABILITY_CEILING_U64",
            "MAX_CAPABILITY_STEP_U64",
            "CONTRACTION_FACTOR_U64",
            "MAX_PERTURBATION_RADIUS_U64",
            "MAX_SAFETY_DROP_U64",
            "MAX_UTILITY_DROP_U64",
            "MAX_WEIGHT_NORM_U64",
        )
        self.assertEqual(len(checked_consts), 11)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            dst = tmp_root / sync_agi_params.RUST_WASM_AGI_INVARIANTS_REL
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(WASM_INVARIANTS_PATH, dst)
            self.assertEqual(sync_agi_params.check_wasm_agi_invariants_params(tmp_root, params), [])

            for const_name in checked_consts:
                with self.subTest(mutated_const=const_name):
                    mutated = original.replace(
                        f"pub const {const_name}: u64 = ",
                        f"pub const {const_name}: u64 = 999_999_999; // ",
                    )
                    dst.write_text(mutated, encoding="utf-8")
                    errors = sync_agi_params.check_wasm_agi_invariants_params(tmp_root, params)
                    self.assertTrue(
                        errors,
                        f"esperava falha de sync_agi_params ao alterar {const_name}",
                    )


if __name__ == "__main__":
    unittest.main()
