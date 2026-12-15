"""Testes unitários para `tools/scripts/check_lean_bridge_verdict_parity.py`."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT_PATH = REPO_ROOT / "tools/scripts/check_lean_bridge_verdict_parity.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("check_lean_bridge_verdict_parity", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


parity = _load_module()


class CheckLeanBridgeVerdictParityTests(unittest.TestCase):
    def test_repo_bridge_matches_agikernel_lean(self) -> None:
        lean_path = REPO_ROOT / "lean-llm-agi/AGIKernel.lean"
        bridge_path = REPO_ROOT / "safe-core-monorepo/crates/arkhe-agi-lean-bridge/src/lib.rs"

        lean_codes = parity.parse_lean_verdict_codes(lean_path)
        self.assertEqual(sorted(lean_codes.keys()), list(range(27)))

        errors = parity.check_parity(lean_path, [bridge_path])
        self.assertEqual(errors, [])

    def test_missing_verdict_code_fails_parity_check(self) -> None:
        lean_path = REPO_ROOT / "lean-llm-agi/AGIKernel.lean"
        bridge_path = (
            REPO_ROOT / "safe-core-monorepo/crates/arkhe-agi-lean-bridge/src/abi_generated.rs"
        )
        original = bridge_path.read_text(encoding="utf-8")

        for missing_arm in [
            "0 => Self::Ok,",
            "14 => Self::GoalDriftExceeded,",
            "15 => Self::PreferenceInconsistent,",
            "16 => Self::MetaGeneralizationGapExceeded,",
            "17 => Self::CausalInterventionMarginExceeded,",
            "22 => Self::CertificateEnvelopeInvalid,",
            "26 => Self::CausalTrajectoryDiverged,",
        ]:
            with self.subTest(missing_arm=missing_arm):
                mutated = original.replace(missing_arm, "")
                with tempfile.TemporaryDirectory() as tmpdir:
                    tmp_rs = Path(tmpdir) / "lib.rs"
                    tmp_rs.write_text(mutated, encoding="utf-8")
                    errors = parity.check_parity(lean_path, [tmp_rs])
                    self.assertTrue(
                        errors,
                        f"esperava falha de paridade ao remover {missing_arm}",
                    )


if __name__ == "__main__":
    unittest.main()
