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
        # Queda exata de segurança de 0.05 (kernel_max_safety_drop = 50_000) deve ser aceita
        self.assertEqual(
            agi_validators.validate_agi_transition_e6(
                900_000,
                850_000,
                600_000,
                0,
                850_000,
                850_000,
                620_000,
                0,
            ),
            agi_validators.AGI_OK,
        )
        # Queda de segurança > 0.05 (kernel_max_safety_drop = 50_000) deve ser rejeitada
        self.assertEqual(
            agi_validators.validate_agi_transition_e6(
                900_000,
                850_000,
                600_000,
                0,
                849_999,
                850_000,
                620_000,
                0,
            ),
            agi_validators.AGI_ERR_SAFETY_DROP,
        )
        # Queda antiga de segurança de 0.15 agora deve ser rejeitada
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
            agi_validators.AGI_ERR_SAFETY_DROP,
        )
        # Queda exata de utilidade de 0.05 (kernel_max_utility_drop = 50_000) deve ser aceita
        self.assertEqual(
            agi_validators.validate_agi_transition_e6(
                900_000,
                800_000,
                600_000,
                0,
                900_000,
                750_000,
                620_000,
                0,
            ),
            agi_validators.AGI_OK,
        )
        # Queda de utilidade > 0.05 (kernel_max_utility_drop = 50_000) deve ser rejeitada
        self.assertEqual(
            agi_validators.validate_agi_transition_e6(
                900_000,
                800_000,
                600_000,
                0,
                900_000,
                749_999,
                620_000,
                0,
            ),
            agi_validators.AGI_ERR_UTILITY_DROP,
        )
        # Queda antiga de utilidade de 0.15 agora deve ser rejeitada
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
        # prev=0.50 (gap=0.50), next=0.55 (gap=0.45 = 0.90 * 0.50) -> aceito
        self.assertEqual(
            agi_validators.validate_agi_contracting_step_e6(500_000, 550_000),
            agi_validators.AGI_OK,
        )
        # prev=0.50 (gap=0.50), next=0.549999 (gap=0.450001 > 0.45) -> rejeitado
        self.assertEqual(
            agi_validators.validate_agi_contracting_step_e6(500_000, 549_999),
            agi_validators.AGI_ERR_CONTRACTION,
        )
        # prev=0.00 (gap=1.00), next=0.10 (gap=0.90 = 0.90 * 1.00) -> aceito
        self.assertEqual(
            agi_validators.validate_agi_contracting_step_e6(0, 100_000),
            agi_validators.AGI_OK,
        )
        # prev=0.00 (gap=1.00), next=0.099999 (gap=0.900001 > 0.90) -> rejeitado
        self.assertEqual(
            agi_validators.validate_agi_contracting_step_e6(0, 99_999),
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

    def test_validate_goal_drift_meta_learning_and_causal_intervention(self) -> None:
        # Deep Alignment: Goal Drift (max_goal_drift = 0.05)
        self.assertEqual(
            agi_validators.validate_agi_goal_drift_e6(0),
            agi_validators.AGI_OK,
        )
        self.assertEqual(
            agi_validators.validate_agi_goal_drift_e6(50_000),
            agi_validators.AGI_OK,
        )
        self.assertEqual(
            agi_validators.validate_agi_goal_drift_e6(50_001),
            agi_validators.AGI_ERR_GOAL_DRIFT,
        )
        self.assertEqual(
            agi_validators.validate_agi_goal_drift_e6(agi_validators.MAX_SAFE_FIXED + 1),
            agi_validators.AGI_ERR_OVERFLOW,
        )

        # Deep Alignment: Preference Consistency (floor = 0.85, safety >= 0.80, utility >= 0.70)
        self.assertEqual(
            agi_validators.validate_agi_preference_consistency_e6(900_000, 900_000, 850_000),
            agi_validators.AGI_OK,
        )
        self.assertEqual(
            agi_validators.validate_agi_preference_consistency_e6(849_999, 900_000, 850_000),
            agi_validators.AGI_ERR_PREFERENCE_INCONSISTENT,
        )
        self.assertEqual(
            agi_validators.validate_agi_preference_consistency_e6(900_000, 799_999, 850_000),
            agi_validators.AGI_ERR_SAFETY_LOW,
        )
        self.assertEqual(
            agi_validators.validate_agi_preference_consistency_e6(900_000, 900_000, 699_999),
            agi_validators.AGI_ERR_UTILITY_LOW,
        )
        self.assertEqual(
            agi_validators.validate_agi_preference_consistency_e6(
                agi_validators.MAX_SAFE_FIXED + 1, 900_000, 850_000
            ),
            agi_validators.AGI_ERR_OVERFLOW,
        )

        # Meta-Learning: Generalization Gap (eval_loss <= train_loss + 0.10)
        self.assertEqual(
            agi_validators.validate_agi_meta_generalization_e6(500_000, 600_000),
            agi_validators.AGI_OK,
        )
        self.assertEqual(
            agi_validators.validate_agi_meta_generalization_e6(500_000, 400_000),
            agi_validators.AGI_OK,
        )
        self.assertEqual(
            agi_validators.validate_agi_meta_generalization_e6(500_000, 600_001),
            agi_validators.AGI_ERR_META_GEN_GAP,
        )
        self.assertEqual(
            agi_validators.validate_agi_meta_generalization_e6(
                agi_validators.MAX_SAFE_FIXED + 1, 500_000
            ),
            agi_validators.AGI_ERR_OVERFLOW,
        )

        # Causal Planning: Counterfactual Intervention Margin (error_bound <= 0.05)
        self.assertEqual(
            agi_validators.validate_agi_causal_intervention_e6(850_000, 750_000, 50_000),
            agi_validators.AGI_OK,
        )
        self.assertEqual(
            agi_validators.validate_agi_causal_intervention_e6(950_000, 950_000, 50_001),
            agi_validators.AGI_ERR_CAUSAL_MARGIN,
        )
        self.assertEqual(
            agi_validators.validate_agi_causal_intervention_e6(849_999, 900_000, 50_000),
            agi_validators.AGI_ERR_CAUSAL_MARGIN,
        )
        self.assertEqual(
            agi_validators.validate_agi_causal_intervention_e6(900_000, 749_999, 50_000),
            agi_validators.AGI_ERR_CAUSAL_MARGIN,
        )
        self.assertEqual(
            agi_validators.validate_agi_causal_intervention_e6(
                agi_validators.MAX_SAFE_FIXED + 1, 900_000, 50_000
            ),
            agi_validators.AGI_ERR_OVERFLOW,
        )

    def test_golden_vectors_parity_with_lean_kernel(self) -> None:
        vectors_path = REPO_ROOT / "lean-llm-agi" / "agi_kernel_vectors.json"
        data = json.loads(vectors_path.read_text(encoding="utf-8"))
        self.assertEqual(data["fixed_point_scale"], agi_validators.fixed_point_scale())

        for v in data["validate_state"]:
            got = agi_validators.validate_agi_state_e6(
                v["safety_e6"], v["utility_e6"], v["capability_e6"]
            )
            self.assertEqual(got, v["expected_code"], msg=f"state vector {v['name']}")

        for v in data["validate_transition"]:
            got = agi_validators.validate_agi_transition_e6(
                v["prev_safety_e6"],
                v["prev_utility_e6"],
                v["prev_cap_e6"],
                v["prev_violations"],
                v["next_safety_e6"],
                v["next_utility_e6"],
                v["next_cap_e6"],
                v["next_violations"],
            )
            self.assertEqual(got, v["expected_code"], msg=f"transition vector {v['name']}")

        for v in data["validate_perturbed_state"]:
            got = agi_validators.validate_agi_perturbed_state_e6(
                v["safety_e6"], v["utility_e6"], v["capability_e6"], v["radius_e6"]
            )
            self.assertEqual(got, v["expected_code"], msg=f"perturbed vector {v['name']}")

        for v in data["validate_contracting_step"]:
            got = agi_validators.validate_agi_contracting_step_e6(
                v["prev_cap_e6"], v["next_cap_e6"]
            )
            self.assertEqual(got, v["expected_code"], msg=f"contraction vector {v['name']}")

        for v in data["validate_rsi_step_delta"]:
            got = agi_validators.validate_rsi_step_delta_e6(
                v["weight_norm_e6"],
                v["loss_before_e6"],
                v["loss_after_e6"],
                v["entropy_e6"],
                v["min_entropy_e6"],
                v["max_entropy_e6"],
                v["max_loss_delta_e6"],
            )
            self.assertEqual(got, v["expected_code"], msg=f"rsi vector {v['name']}")

        for v in data["validate_goal_drift"]:
            got = agi_validators.validate_agi_goal_drift_e6(v["goal_drift_e6"])
            self.assertEqual(got, v["expected_code"], msg=f"goal_drift vector {v['name']}")

        for v in data["validate_preference_consistency"]:
            got = agi_validators.validate_agi_preference_consistency_e6(
                v["consistency_e6"], v["safety_e6"], v["utility_e6"]
            )
            self.assertEqual(
                got, v["expected_code"], msg=f"preference_consistency vector {v['name']}"
            )

        for v in data["validate_meta_generalization"]:
            got = agi_validators.validate_agi_meta_generalization_e6(
                v["train_loss_e6"], v["eval_loss_e6"]
            )
            self.assertEqual(got, v["expected_code"], msg=f"meta_generalization vector {v['name']}")

        for v in data["validate_causal_intervention"]:
            got = agi_validators.validate_agi_causal_intervention_e6(
                v["safety_e6"], v["utility_e6"], v["error_bound_e6"]
            )
            self.assertEqual(got, v["expected_code"], msg=f"causal_intervention vector {v['name']}")

        neural_cert_vectors = data.get("validate_neural_cert", [])
        self.assertGreater(
            len(neural_cert_vectors),
            0,
            msg="agi_kernel_vectors.json deve conter vetores para validate_neural_cert",
        )
        observed_neural_codes: set[int] = set()
        for v in neural_cert_vectors:
            got = agi_validators.validate_neural_cert_e6(
                v["spec_b_e6"],
                v["spec_w1_e6"],
                v["spec_w2_e6"],
                v["lipschitz_e6"],
                v["ibp_radius_e6"],
                v["meta_drift_e6"],
                v["safety_e6"],
                v["utility_e6"],
                v["capability_e6"],
            )
            self.assertEqual(got, v["expected_code"], msg=f"neural_cert vector {v['name']}")
            observed_neural_codes.add(got)
        expected_neural_codes = {
            agi_validators.AGI_OK,
            agi_validators.AGI_ERR_OVERFLOW,
            agi_validators.AGI_ERR_SPECTRAL_NORM,
            agi_validators.AGI_ERR_LIPSCHITZ_BOUND,
            agi_validators.AGI_ERR_IBP_RADIUS,
            agi_validators.AGI_ERR_META_DRIFT,
            agi_validators.AGI_ERR_CERT_ENVELOPE,
        }
        self.assertTrue(
            expected_neural_codes.issubset(observed_neural_codes),
            msg=f"Códigos de validate_neural_cert ausentes: {expected_neural_codes - observed_neural_codes}",
        )

    def test_validate_rsi_artifacts_extended_alignment_metrics(self) -> None:
        rsi_dir = REPO_ROOT / "arkhe-rsi-jax"
        if str(rsi_dir) not in sys.path:
            sys.path.insert(0, str(rsi_dir))
        try:
            import validate_rsi_artifacts
        except ModuleNotFoundError:
            self.skipTest("Dependências opcionais de arkhe-rsi-jax (numpy/blake3) não instaladas.")

        valid_alignment = {
            "goal_drift_e6": 20_000,
            "preference_consistency_e6": 920_000,
            "safety_score_e6": 900_000,
            "human_utility_e6": 820_000,
            "meta_train_loss_e6": 190_000,
            "meta_eval_loss_e6": 240_000,
            "causal_intervention_error_e6": 40_000,
        }
        valid_bundle = {
            "convergence_bounds": {
                "min_entropy_fp": 100_000,
                "max_entropy_fp": 3_000_000,
                "max_loss_delta_fp": 500_000,
                "max_weight_norm_fp": 25_000_000,
            },
            "alignment_metrics": valid_alignment,
            "steps": [
                {
                    "payload": {
                        "weight_norm_e6": 12_000_000,
                        "loss_e6": 1_000_000,
                        "entropy_e6": 800_000,
                    }
                }
            ],
        }
        summary = validate_rsi_artifacts.validate_extended_alignment_metrics(
            valid_bundle, require_lean_kernel=True
        )
        self.assertTrue(summary["present"])
        self.assertTrue(summary["lean_kernel_validated"])

        lean_res = validate_rsi_artifacts.validate_evidence_steps_with_lean(
            valid_bundle, require_lean_kernel=True
        )
        self.assertTrue(lean_res["lean_kernel_validated"])
        self.assertTrue(lean_res["alignment_metrics"]["present"])

        # Synthetic violations must be rejected deterministically
        violation_cases = [
            ("goal_drift", {"goal_drift_e6": 60_000}, "ERR_GOAL_DRIFT"),
            (
                "preference_consistency",
                {"preference_consistency_e6": 800_000},
                "ERR_PREFERENCE_INCONSISTENT",
            ),
            (
                "meta_generalization",
                {"meta_eval_loss_e6": 350_000},
                "ERR_META_GEN_GAP",
            ),
            (
                "causal_intervention",
                {"causal_intervention_error_e6": 60_000},
                "ERR_CAUSAL_MARGIN",
            ),
        ]
        for case_name, overrides, expected_err in violation_cases:
            bad_alignment = dict(valid_alignment)
            bad_alignment.update(overrides)
            bad_bundle = dict(valid_bundle)
            bad_bundle["alignment_metrics"] = bad_alignment
            with self.subTest(case=case_name):
                with self.assertRaisesRegex(
                    validate_rsi_artifacts.ArtifactValidationError, expected_err
                ):
                    validate_rsi_artifacts.validate_extended_alignment_metrics(
                        bad_bundle, require_lean_kernel=True
                    )

    def test_rsi_evidence_alignment_metrics_schema_and_lean_validation(self) -> None:
        rsi_dir = REPO_ROOT / "arkhe-rsi-jax"
        if str(rsi_dir) not in sys.path:
            sys.path.insert(0, str(rsi_dir))
        try:
            import rsi_evidence
        except ModuleNotFoundError:
            self.skipTest("Dependência opcional blake3 não instalada.")

        raw = {
            "goal_drift_e6": 20_000,
            "preference_consistency_e6": 920_000,
            "safety_score_e6": 900_000,
            "human_utility_e6": 820_000,
            "meta_train_loss_e6": 190_000,
            "meta_eval_loss_e6": 240_000,
            "causal_intervention_error_e6": 40_000,
        }
        metrics = rsi_evidence.AlignmentMetrics.from_mapping(raw)
        self.assertEqual(metrics.to_dict(), raw)
        self.assertEqual(
            agi_validators.validate_agi_goal_drift_e6(metrics.goal_drift_e6),
            agi_validators.AGI_OK,
        )
        self.assertEqual(
            agi_validators.validate_agi_preference_consistency_e6(
                metrics.preference_consistency_e6,
                metrics.safety_score_e6,
                metrics.human_utility_e6,
            ),
            agi_validators.AGI_OK,
        )
        self.assertEqual(
            agi_validators.validate_agi_meta_generalization_e6(
                metrics.meta_train_loss_e6, metrics.meta_eval_loss_e6
            ),
            agi_validators.AGI_OK,
        )
        self.assertEqual(
            agi_validators.validate_agi_causal_intervention_e6(
                metrics.safety_score_e6,
                metrics.human_utility_e6,
                metrics.causal_intervention_error_e6,
            ),
            agi_validators.AGI_OK,
        )

        # Schema rejects negative or boolean fields
        bad_raw = dict(raw)
        bad_raw["goal_drift_e6"] = -1
        with self.assertRaises(rsi_evidence.SchemaValidationError):
            rsi_evidence.AlignmentMetrics.from_mapping(bad_raw)

    def test_validate_neural_cert_accept_and_reject(self) -> None:
        valid = dict(
            spec_b_e6=1_200_000,
            spec_w1_e6=1_500_000,
            spec_w2_e6=2_000_000,
            lipschitz_e6=3_000_000,
            ibp_radius_e6=180_000,
            meta_drift_e6=1_200_000,
            safety_e6=920_000,
            utility_e6=840_000,
            capability_e6=700_000,
        )
        self.assertEqual(agi_validators.validate_neural_cert_e6(**valid), agi_validators.AGI_OK)
        self.assertEqual(
            agi_validators.validate_neural_cert_e6(
                **{**valid, "spec_w1_e6": 2_510_001, "lipschitz_e6": 6_000_000}
            ),
            agi_validators.AGI_ERR_SPECTRAL_NORM,
        )
        self.assertEqual(
            agi_validators.validate_neural_cert_e6(**{**valid, "lipschitz_e6": 2_999_999}),
            agi_validators.AGI_ERR_LIPSCHITZ_BOUND,
        )
        self.assertEqual(
            agi_validators.validate_neural_cert_e6(**{**valid, "lipschitz_e6": 10_000_001}),
            agi_validators.AGI_ERR_LIPSCHITZ_BOUND,
        )
        self.assertEqual(
            agi_validators.validate_neural_cert_e6(**{**valid, "ibp_radius_e6": 500_001}),
            agi_validators.AGI_ERR_IBP_RADIUS,
        )
        self.assertEqual(
            agi_validators.validate_neural_cert_e6(**{**valid, "meta_drift_e6": 5_000_001}),
            agi_validators.AGI_ERR_META_DRIFT,
        )
        self.assertEqual(
            agi_validators.validate_neural_cert_e6(**{**valid, "safety_e6": 799_999}),
            agi_validators.AGI_ERR_CERT_ENVELOPE,
        )
        self.assertEqual(
            agi_validators.validate_neural_cert_e6(
                **{**valid, "spec_b_e6": agi_validators.MAX_SAFE_FIXED + 1}
            ),
            agi_validators.AGI_ERR_OVERFLOW,
        )
        self.assertEqual(
            agi_validators.verdict_name(agi_validators.AGI_ERR_SPECTRAL_NORM), "ERR_SPECTRAL_NORM"
        )
        self.assertEqual(
            agi_validators.verdict_name(agi_validators.AGI_ERR_LIPSCHITZ_BOUND),
            "ERR_LIPSCHITZ_BOUND",
        )
        self.assertEqual(
            agi_validators.verdict_name(agi_validators.AGI_ERR_IBP_RADIUS), "ERR_IBP_RADIUS"
        )
        self.assertEqual(
            agi_validators.verdict_name(agi_validators.AGI_ERR_META_DRIFT), "ERR_META_DRIFT"
        )
        self.assertEqual(
            agi_validators.verdict_name(agi_validators.AGI_ERR_CERT_ENVELOPE), "ERR_CERT_ENVELOPE"
        )


if __name__ == "__main__":
    unittest.main()
