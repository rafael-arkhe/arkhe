# -*- coding: utf-8 -*-
"""Testes de integração Python `ctypes` para o kernel computável de AGI em Lean 4."""

from __future__ import annotations

import pathlib
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import agi_validators  # noqa: E402


class TestLeanAgiValidators(unittest.TestCase):
    def test_abi_scale_matches_manifest(self) -> None:
        self.assertEqual(
            agi_validators.fixed_point_scale(),
            agi_validators.FIXED_POINT_SCALE,
        )

    def test_validate_state_accept_and_reject(self) -> None:
        # Estado nominal válido: safety=0.90, utility=0.85, capability=0.75
        self.assertEqual(
            agi_validators.validate_agi_state_e6(900_000, 850_000, 750_000),
            agi_validators.AGI_OK,
        )
        # Fronteira exata: safety=0.80, utility=0.70, capability=1.00
        self.assertEqual(
            agi_validators.validate_agi_state_e6(800_000, 700_000, 1_000_000),
            agi_validators.AGI_OK,
        )
        # Rejeições determinísticas
        self.assertEqual(
            agi_validators.validate_agi_state_e6(799_999, 850_000, 500_000),
            agi_validators.AGI_ERR_SAFETY_LOW,
        )
        self.assertEqual(
            agi_validators.validate_agi_state_e6(900_000, 699_999, 500_000),
            agi_validators.AGI_ERR_UTILITY_LOW,
        )
        self.assertEqual(
            agi_validators.validate_agi_state_e6(900_000, 850_000, 1_000_001),
            agi_validators.AGI_ERR_CAPABILITY_HIGH,
        )
        # Proteção explícita contra overflow
        self.assertEqual(
            agi_validators.validate_agi_state_e6(
                agi_validators.MAX_SAFE_FIXED + 1, 850_000, 500_000
            ),
            agi_validators.AGI_ERR_OVERFLOW,
        )

    def test_validate_causal_transition(self) -> None:
        # Transição causal válida: delta de capacidade +0.05, queda de segurança 0.02
        self.assertEqual(
            agi_validators.validate_agi_transition_e6(
                900_000,
                850_000,
                600_000,
                0,
                880_000,
                830_000,
                650_000,
                0,
            ),
            agi_validators.AGI_OK,
        )
        # Salto de capacidade > 0.10 deve ser rejeitado
        self.assertEqual(
            agi_validators.validate_agi_transition_e6(
                900_000,
                850_000,
                600_000,
                0,
                900_000,
                850_000,
                700_001,
                0,
            ),
            agi_validators.AGI_ERR_STEP_DELTA,
        )
        # Queda de segurança > 0.15 (rsi_max_score_drop) deve ser rejeitada
        self.assertEqual(
            agi_validators.validate_agi_transition_e6(
                960_000,
                850_000,
                600_000,
                0,
                809_999,
                850_000,
                620_000,
                0,
            ),
            agi_validators.AGI_ERR_SAFETY_DROP,
        )
        # Queda de utilidade > 0.15 (rsi_max_score_drop) deve ser rejeitada
        self.assertEqual(
            agi_validators.validate_agi_transition_e6(
                900_000,
                900_000,
                600_000,
                0,
                900_000,
                749_999,
                620_000,
                0,
            ),
            agi_validators.AGI_ERR_UTILITY_DROP,
        )
        # Decremento no contador de violações (quebra de auditoria monotônica)
        self.assertEqual(
            agi_validators.validate_agi_transition_e6(
                900_000,
                850_000,
                600_000,
                2,
                900_000,
                850_000,
                620_000,
                1,
            ),
            agi_validators.AGI_ERR_VIOLATIONS_DECREASED,
        )

    def test_validate_perturbed_state_envelope(self) -> None:
        # Estado com margem completa para ε = 0.05
        self.assertEqual(
            agi_validators.validate_agi_perturbed_state_e6(900_000, 800_000, 900_000, 50_000),
            agi_validators.AGI_OK,
        )
        # Raio acima de max_perturbation_radius (0.05)
        self.assertEqual(
            agi_validators.validate_agi_perturbed_state_e6(950_000, 900_000, 800_000, 50_001),
            agi_validators.AGI_ERR_PERTURBATION_MARGIN,
        )
        # Margem de capacidade insuficiente (0.96 + 0.05 = 1.01 > 1.00)
        self.assertEqual(
            agi_validators.validate_agi_perturbed_state_e6(900_000, 800_000, 960_000, 50_000),
            agi_validators.AGI_ERR_PERTURBATION_MARGIN,
        )

    def test_validate_contracting_step(self) -> None:
        # prev=0.50 (gap=0.50), next=0.75 (gap=0.25 = 0.5 * 0.50) -> aceito
        self.assertEqual(
            agi_validators.validate_agi_contracting_step_e6(500_000, 750_000),
            agi_validators.AGI_OK,
        )
        # prev=0.50 (gap=0.50), next=0.74 (gap=0.26 > 0.25) -> rejeitado
        self.assertEqual(
            agi_validators.validate_agi_contracting_step_e6(500_000, 740_000),
            agi_validators.AGI_ERR_CONTRACTION,
        )
        # Acima do teto constitucional -> rejeitado
        self.assertEqual(
            agi_validators.validate_agi_contracting_step_e6(500_000, 1_000_001),
            agi_validators.AGI_ERR_CAPABILITY_HIGH,
        )

    def test_rsi_step_delta_fixtures(self) -> None:
        # Fixture válida compatível com `arkhe-rsi-jax` (norma 12.5 <= 25.0, entropia na faixa)
        valid_bundle = {
            "convergence_bounds": {
                "min_entropy_fp": 100_000,
                "max_entropy_fp": 3_000_000,
                "max_loss_delta_fp": 500_000,
                "max_weight_norm_fp": 25_000_000,
            },
            "steps": [
                {
                    "payload": {
                        "weight_norm_e6": 12_500_000,
                        "loss_e6": 1_200_000,
                        "entropy_e6": 850_000,
                    }
                },
                {
                    "payload": {
                        "weight_norm_e6": 13_100_000,
                        "loss_e6": 1_150_000,
                        "entropy_e6": 840_000,
                    }
                },
            ],
        }

        # Validação direta dos passos no kernel Lean
        bounds = valid_bundle["convergence_bounds"]
        prev_loss = None
        for step in valid_bundle["steps"]:
            p = step["payload"]
            loss_before = p["loss_e6"] if prev_loss is None else prev_loss
            self.assertEqual(
                agi_validators.validate_rsi_step_delta_e6(
                    weight_norm_e6=p["weight_norm_e6"],
                    loss_before_e6=loss_before,
                    loss_after_e6=p["loss_e6"],
                    entropy_e6=p["entropy_e6"],
                    min_entropy_e6=bounds["min_entropy_fp"],
                    max_entropy_e6=bounds["max_entropy_fp"],
                    max_loss_delta_e6=bounds["max_loss_delta_fp"],
                ),
                agi_validators.AGI_OK,
            )
            prev_loss = p["loss_e6"]

        # Rejeição: norma de peso > 25.0
        self.assertEqual(
            agi_validators.validate_rsi_step_delta_e6(
                25_000_001, 1_000_000, 1_000_000, 850_000, 100_000, 3_000_000, 500_000
            ),
            agi_validators.AGI_ERR_WEIGHT_NORM,
        )
        # Rejeição: entropia fora da faixa
        self.assertEqual(
            agi_validators.validate_rsi_step_delta_e6(
                10_000_000, 1_000_000, 1_000_000, 50_000, 100_000, 3_000_000, 500_000
            ),
            agi_validators.AGI_ERR_ENTROPY_BOUNDS,
        )
        # Rejeição: salto de perda acima de max_loss_delta
        self.assertEqual(
            agi_validators.validate_rsi_step_delta_e6(
                10_000_000, 1_000_000, 1_500_001, 850_000, 100_000, 3_000_000, 500_000
            ),
            agi_validators.AGI_ERR_LOSS_DELTA,
        )

    def test_validate_rsi_artifacts_integration_when_deps_available(self) -> None:
        rsi_dir = REPO_ROOT / "arkhe-rsi-jax"
        if str(rsi_dir) not in sys.path:
            sys.path.insert(0, str(rsi_dir))
        try:
            import validate_rsi_artifacts
        except ModuleNotFoundError:
            self.skipTest("Dependências opcionais de arkhe-rsi-jax (numpy/blake3) não instaladas.")

        valid_bundle = {
            "convergence_bounds": {
                "min_entropy_fp": 100_000,
                "max_entropy_fp": 3_000_000,
                "max_loss_delta_fp": 500_000,
                "max_weight_norm_fp": 25_000_000,
            },
            "steps": [
                {
                    "payload": {
                        "weight_norm_e6": 12_000_000,
                        "loss_e6": 1_000_000,
                        "entropy_e6": 800_000,
                    }
                },
                {
                    "payload": {
                        "weight_norm_e6": 12_500_000,
                        "loss_e6": 950_000,
                        "entropy_e6": 810_000,
                    }
                },
            ],
        }
        res = validate_rsi_artifacts.validate_evidence_steps_with_lean(
            valid_bundle, require_lean_kernel=True
        )
        self.assertTrue(res["lean_kernel_validated"])
        self.assertEqual(res["steps_checked"], 2)

        bad_bundle = {
            "convergence_bounds": valid_bundle["convergence_bounds"],
            "steps": [
                {
                    "payload": {
                        "weight_norm_e6": 26_000_000,
                        "loss_e6": 1_000_000,
                        "entropy_e6": 800_000,
                    }
                },
            ],
        }
        with self.assertRaises(validate_rsi_artifacts.ArtifactValidationError):
            validate_rsi_artifacts.validate_evidence_steps_with_lean(
                bad_bundle, require_lean_kernel=True
            )


if __name__ == "__main__":
    unittest.main()
