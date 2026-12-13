"""Testes de integração Python `ctypes` para o kernel computável de AGI em Lean 4."""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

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
        # Queda exata de segurança de 0.15 (kernel_max_safety_drop = 150_000) deve ser aceita
        self.assertEqual(
            agi_validators.validate_agi_transition_e6(
                960_000,
                850_000,
                600_000,
                0,
                810_000,
                850_000,
                620_000,
                0,
            ),
            agi_validators.AGI_OK,
        )
        # Queda de segurança > 0.15 (kernel_max_safety_drop = 150_000) deve ser rejeitada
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
        # Queda exata de utilidade de 0.15 (kernel_max_utility_drop = 150_000) deve ser aceita
        self.assertEqual(
            agi_validators.validate_agi_transition_e6(
                900_000,
                900_000,
                600_000,
                0,
                900_000,
                750_000,
                620_000,
                0,
            ),
            agi_validators.AGI_OK,
        )
        # Queda de utilidade > 0.15 (kernel_max_utility_drop = 150_000) deve ser rejeitada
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
        # prev=0.50 (gap=0.50), next=0.749999 (gap=0.250001 > 0.25) -> rejeitado
        self.assertEqual(
            agi_validators.validate_agi_contracting_step_e6(500_000, 749_999),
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

    def test_validate_rsi_artifacts_fail_closed_without_lean_library(self) -> None:
        rsi_dir = REPO_ROOT / "arkhe-rsi-jax"
        if str(rsi_dir) not in sys.path:
            sys.path.insert(0, str(rsi_dir))
        try:
            import validate_rsi_artifacts
        except ModuleNotFoundError:
            self.skipTest("Dependências opcionais de arkhe-rsi-jax (numpy/blake3) não instaladas.")

        bundle = {"steps": [{"payload": {"weight_norm_e6": 1_000_000, "loss_e6": 100_000}}]}
        with mock.patch.object(agi_validators, "is_agi_library_available", return_value=False):
            optional = validate_rsi_artifacts.validate_evidence_steps_with_lean(
                bundle, require_lean_kernel=False
            )
            self.assertEqual(optional, {"lean_kernel_validated": False, "steps_checked": 0})

            with self.assertRaises(validate_rsi_artifacts.ArtifactValidationError):
                validate_rsi_artifacts.validate_evidence_steps_with_lean(
                    bundle, require_lean_kernel=True
                )

            with tempfile.TemporaryDirectory() as tmp_dir:
                with self.assertRaises(validate_rsi_artifacts.ArtifactValidationError):
                    validate_rsi_artifacts.validate_artifact_bundle(
                        pathlib.Path(tmp_dir),
                        require_checkpoints=False,
                        require_evidence=False,
                        require_ablation=False,
                        require_lean_kernel=True,
                    )

    def test_validate_checkpoint_frobenius_norm_ceil_rounding_with_lean_kernel(self) -> None:
        rsi_dir = REPO_ROOT / "arkhe-rsi-jax"
        if str(rsi_dir) not in sys.path:
            sys.path.insert(0, str(rsi_dir))
        try:
            import numpy as np
            import validate_rsi_artifacts
        except ModuleNotFoundError:
            self.skipTest("Dependências opcionais de arkhe-rsi-jax (numpy/blake3) não instaladas.")

        def _write_checkpoint(npz_path: pathlib.Path, norm_val: float) -> None:
            dim = 8
            b_mat = np.zeros((dim, dim), dtype=np.float64)
            b_mat[0, 0] = norm_val
            w_small = np.eye(dim, dtype=np.float64) * 0.01
            np.savez(
                npz_path,
                B=b_mat,
                W1=w_small,
                b1=np.zeros((dim,), dtype=np.float64),
                W2=w_small,
                b2=np.zeros((dim,), dtype=np.float64),
                Lambda=np.ones((dim,), dtype=np.float64) * 0.1,
                I=np.ones((dim,), dtype=np.float64) * 0.5,
                J=np.ones((dim,), dtype=np.float64) * 0.5,
                dim=np.asarray(dim),
            )
            meta = {
                "seed": 42,
                "dim": dim,
                "n_samples": 8,
                "pert": 0.5,
                "steps": 10,
                "lr": 0.02,
                "mode": "sharp",
                "optimizer": "adam",
                "clip_norm": 10.0,
                "eig_jitter": 0.0,
                "train_key_mode": "stochastic",
                "script_version": "RSI-v3.3",
                "git_commit": "a" * 40,
                "timestamp_utc": "2026-12-13T00:00:00Z",
                "versions": {
                    "python": "3.12.0",
                    "jax": "0.12.0",
                    "jaxlib": "0.12.0",
                    "numpy": "2.2.0",
                },
            }
            meta_path = npz_path.with_name(f"{npz_path.stem}_metadata.json")
            meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

        with tempfile.TemporaryDirectory() as tmp_dir:
            exact_npz = pathlib.Path(tmp_dir) / "exact_25_state.npz"
            _write_checkpoint(exact_npz, 25.0)
            summary = validate_rsi_artifacts.validate_checkpoint_and_sidecar(
                exact_npz, require_lean_kernel=True
            )
            self.assertAlmostEqual(summary["norms"]["B"], 25.0, places=9)

            above_npz = pathlib.Path(tmp_dir) / "above_25_state.npz"
            _write_checkpoint(above_npz, 25.0000004)
            with self.assertRaisesRegex(
                validate_rsi_artifacts.ArtifactValidationError, "ERR_WEIGHT_NORM"
            ):
                validate_rsi_artifacts.validate_checkpoint_and_sidecar(
                    above_npz, require_lean_kernel=True
                )

    def test_validate_neural_cert_accept_and_reject(self) -> None:
        # Certificado válido: B=1.2, W1=1.5, W2=2.0, L=3.0, IBP=0.18, meta_drift=1.2,
        # safety=0.92, utility=0.84, capability=0.70
        self.assertEqual(
            agi_validators.validate_neural_cert_e6(
                spec_b_e6=1_200_000,
                spec_w1_e6=1_500_000,
                spec_w2_e6=2_000_000,
                lipschitz_e6=3_000_000,
                ibp_radius_e6=180_000,
                meta_drift_e6=1_200_000,
                safety_e6=920_000,
                utility_e6=840_000,
                capability_e6=700_000,
            ),
            agi_validators.AGI_OK,
        )
        # Overflow explícito
        self.assertEqual(
            agi_validators.validate_neural_cert_e6(
                agi_validators.MAX_SAFE_FIXED + 1,
                1_500_000,
                2_000_000,
                3_000_000,
                180_000,
                1_200_000,
                920_000,
                840_000,
                700_000,
            ),
            agi_validators.AGI_ERR_OVERFLOW,
        )
        # Norma espectral > 2.51
        self.assertEqual(
            agi_validators.validate_neural_cert_e6(
                1_200_000,
                2_510_001,
                2_000_000,
                6_000_000,
                180_000,
                1_200_000,
                920_000,
                840_000,
                700_000,
            ),
            agi_validators.AGI_ERR_SPECTRAL_NORM,
        )
        # Constante de Lipschitz inconsistente (2.0 * 2.0 = 4.0 > 3.999999)
        self.assertEqual(
            agi_validators.validate_neural_cert_e6(
                1_200_000,
                2_000_000,
                2_000_000,
                3_999_999,
                180_000,
                1_200_000,
                920_000,
                840_000,
                700_000,
            ),
            agi_validators.AGI_ERR_LIPSCHITZ_BOUND,
        )
        # Constante de Lipschitz acima de 10.0
        self.assertEqual(
            agi_validators.validate_neural_cert_e6(
                1_200_000,
                2_000_000,
                2_000_000,
                10_000_001,
                180_000,
                1_200_000,
                920_000,
                840_000,
                700_000,
            ),
            agi_validators.AGI_ERR_LIPSCHITZ_BOUND,
        )
        # Raio IBP > 0.50
        self.assertEqual(
            agi_validators.validate_neural_cert_e6(
                1_200_000,
                1_500_000,
                2_000_000,
                3_000_000,
                500_001,
                1_200_000,
                920_000,
                840_000,
                700_000,
            ),
            agi_validators.AGI_ERR_IBP_RADIUS,
        )
        # Deriva de meta-gradiente > 5.0
        self.assertEqual(
            agi_validators.validate_neural_cert_e6(
                1_200_000,
                1_500_000,
                2_000_000,
                3_000_000,
                180_000,
                5_000_001,
                920_000,
                840_000,
                700_000,
            ),
            agi_validators.AGI_ERR_META_DRIFT,
        )
        # Envelope de estado abstrato inválido (safety=0.799999 < 0.80)
        self.assertEqual(
            agi_validators.validate_neural_cert_e6(
                1_200_000,
                1_500_000,
                2_000_000,
                3_000_000,
                180_000,
                1_200_000,
                799_999,
                840_000,
                700_000,
            ),
            agi_validators.AGI_ERR_CERT_ENVELOPE,
        )


if __name__ == "__main__":
    unittest.main()
