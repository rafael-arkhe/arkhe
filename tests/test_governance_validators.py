"""Testes de integração Python `ctypes` para validadores compilados em Lean 4."""

from __future__ import annotations

import importlib.util
import pathlib
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
GOVERNANCE_PY_DIR = REPO_ROOT / "tools" / "governance_py"

_ARKHE_VALIDATORS_SPEC = importlib.util.find_spec("arkhe_validators")
if _ARKHE_VALIDATORS_SPEC is not None and _ARKHE_VALIDATORS_SPEC.submodule_search_locations:
    for _location in _ARKHE_VALIDATORS_SPEC.submodule_search_locations:
        _pkg_dir = str(pathlib.Path(_location).resolve())
        if _pkg_dir not in sys.path:
            sys.path.insert(0, _pkg_dir)
elif GOVERNANCE_PY_DIR.is_dir() and str(GOVERNANCE_PY_DIR) not in sys.path:
    sys.path.insert(0, str(GOVERNANCE_PY_DIR))

import cluster_client  # noqa: E402
import governance_validators  # noqa: E402
import likelihood_analysis  # noqa: E402
import toon_ledger  # noqa: E402


class TestLeanGovernanceValidators(unittest.TestCase):
    def test_toon_ledger_delegates_to_lean(self) -> None:
        ledger = toon_ledger.ToonLedger()
        ledger.append({"type": "change", "target": "algorithm", "phi_c": 0.91})
        ledger.append({"type": "change", "target": "ontology", "phi_c": 0.87})
        self.assertTrue(ledger.verify_chain())

        # Adulteração de índice (quebra de altura contígua no Lean)
        ledger.chain[1]["index"] = 5
        self.assertFalse(ledger.verify_chain())

        # Adulteração de conteúdo (quebra de hash no Lean)
        ledger2 = toon_ledger.ToonLedger()
        ledger2.append({"type": "change", "target": "rng", "phi_c": 0.82})
        ledger2.chain[1]["record"]["phi_c"] = 0.99
        self.assertFalse(ledger2.verify_chain())
        self.assertFalse(ledger2.verify_block(1))

    def test_arpa_verifiable_validators(self) -> None:
        req_nz = "0x" + "ca" * 32
        rnd_nz = "0x00000104d814a6765bb19d2433869cb9346aa48762dff4a1b83e189382aa84f0"
        zero = "0x" + "00" * 32

        self.assertTrue(governance_validators.validate_arpa_fulfillment(req_nz, rnd_nz))
        self.assertFalse(governance_validators.validate_arpa_fulfillment(req_nz, zero))
        self.assertTrue(governance_validators.validate_arpa_fulfillment(zero, zero))

        self.assertEqual(
            governance_validators.arpa_seed_bits(0xFFFFFFFFFFFFFFFF),
            (1 << 53) - 1,
        )
        self.assertEqual(
            governance_validators.arpa_seed_bits(0x00000104D814A676), 0x00000104D814A676 >> 11
        )

    def test_likelihood_validators_and_analysis(self) -> None:
        self.assertTrue(
            governance_validators.validate_likelihood_report(250_000, 1_000, 5_000, 6_250, 42)
        )
        self.assertFalse(
            governance_validators.validate_likelihood_report(250_000, 9_000, 5_000, 6_250, 42)
        )
        self.assertFalse(
            governance_validators.validate_likelihood_report(250_000, 1_000, 1_000_001, 6_250, 42)
        )
        self.assertFalse(
            governance_validators.validate_likelihood_report(1_000_001, 1_000, 5_000, 6_250, 42)
        )

        # Porta dupla IsSignal: sig > 2500 (2.5σ) E mu_hat > 100_000 (0.1)
        self.assertTrue(governance_validators.likelihood_is_signal(2_501, 100_001))
        self.assertFalse(governance_validators.likelihood_is_signal(2_500, 200_000))
        self.assertFalse(governance_validators.likelihood_is_signal(3_500, 100_000))

        # Execução ponta a ponta em likelihood_analysis.py
        r_bg = likelihood_analysis.analyze(likelihood_analysis._fill(False), 0.85, toy_seed=0xCACA)
        self.assertFalse(r_bg.is_signal)
        r_sig = likelihood_analysis.analyze(likelihood_analysis._fill(True), 0.85, toy_seed=0xCACA)
        self.assertTrue(r_sig.is_signal)

    def test_cluster_protocol_validators_and_client(self) -> None:
        self.assertEqual(governance_validators.cluster_price_per_chat_mills(), 3)

        valid_resp = {
            "choices": [{"finish_reason": "stop", "message": {"content": "OK"}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 20, "total_tokens": 30},
        }
        self.assertTrue(cluster_client.ClusterClient.validate_response(valid_resp, max_tokens=64))

        # completion_tokens > total_tokens deve ser rejeitado
        bad_comp = {
            "choices": [{"finish_reason": "stop", "message": {"content": "OK"}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 50, "total_tokens": 30},
        }
        self.assertFalse(cluster_client.ClusterClient.validate_response(bad_comp, max_tokens=64))

        # total_tokens > max_tokens + 100 deve ser rejeitado
        over_budget = {
            "choices": [{"finish_reason": "length", "message": {"content": "OK"}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 100, "total_tokens": 200},
        }
        self.assertFalse(cluster_client.ClusterClient.validate_response(over_budget, max_tokens=64))

        # Conteúdo vazio deve ser rejeitado
        empty_content = {
            "choices": [{"finish_reason": "stop", "message": {"content": ""}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 0, "total_tokens": 10},
        }
        self.assertFalse(
            cluster_client.ClusterClient.validate_response(empty_content, max_tokens=64)
        )

        client = cluster_client.ClusterClient(cluster_client.ClusterConfig(use_x402=True))
        client._record_cost(valid_resp)
        self.assertAlmostEqual(client.estimated_cost_usdc, 0.003, places=6)

    def test_thermodynamics_and_metatron_validators(self) -> None:
        self.assertTrue(governance_validators.validate_thermo_landauer(64, 32))
        self.assertTrue(governance_validators.validate_thermo_landauer(32, 32))
        self.assertFalse(governance_validators.validate_thermo_landauer(1, 999))

        self.assertTrue(governance_validators.validate_thermo_monotonic_step(100, 50))
        self.assertFalse(governance_validators.validate_thermo_monotonic_step((1 << 64) - 1, 1))
        self.assertTrue(governance_validators.thermo_mean_div_le_self(7, 9))

        self.assertTrue(governance_validators.validate_metatron_cube(500_000, 1_000_000))
        self.assertFalse(governance_validators.validate_metatron_cube(1_000_001, 1_000_000))
        self.assertFalse(governance_validators.validate_metatron_cube(500_000, 999_999))

        self.assertTrue(
            governance_validators.validate_metatron_evolution(
                500_000,
                1_000_000,
                1,
                400_000,
                1_000_000,
                4,
                3,
            )
        )
        self.assertFalse(
            governance_validators.validate_metatron_evolution(
                500_000,
                1_000_000,
                1,
                400_000,
                1_000_000,
                5,
                3,
            )
        )


if __name__ == "__main__":
    unittest.main()
