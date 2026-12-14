"""Tests for arkhe-rsi-jax repository hygiene and CI artifact validation."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pytest

RSI_DIR = Path(__file__).resolve().parents[1]
if str(RSI_DIR) not in sys.path:
    sys.path.insert(0, str(RSI_DIR))

import check_rsi_hygiene as hygiene  # noqa: E402
import validate_rsi_artifacts as validator  # noqa: E402

# ==============================================================================
# 1. Repository hygiene checks (check_rsi_hygiene.py)
# ==============================================================================


def test_hygiene_passes_on_current_repo():
    assert hygiene.main([]) == 0


def test_hygiene_flags_forbidden_tracked_artifacts():
    tracked = [
        "arkhe-rsi-jax/arkhe_rsi_v3_1.py",
        "arkhe-rsi-jax/results/arkhe_rsi_v3_1_sharp_state.npz",
        "arkhe-rsi-jax/results3/arkhe_rsi_v3_3_sharp_adam.png",
        "arkhe-rsi-jax/stress_results.txt",
        "arkhe-rsi-jax/order_trend.txt",
        "arkhe-rsi-jax/foo_state_metadata.json",
    ]
    violations = hygiene.find_violations(tracked)
    offending_paths = {p for p, _ in violations}
    assert offending_paths == {
        "arkhe-rsi-jax/results/arkhe_rsi_v3_1_sharp_state.npz",
        "arkhe-rsi-jax/results3/arkhe_rsi_v3_3_sharp_adam.png",
        "arkhe-rsi-jax/stress_results.txt",
        "arkhe-rsi-jax/order_trend.txt",
        "arkhe-rsi-jax/foo_state_metadata.json",
    }


def test_hygiene_respects_explicit_exemption(tmp_path):
    exempt_file = tmp_path / ".rsi-artifact-exemptions.txt"
    exempt_file.write_text(
        "# explicit exemption\narkhe-rsi-jax/results/allowed_fixture.npz\n",
        encoding="utf-8",
    )
    exemptions = hygiene.load_exemptions(exempt_file)
    tracked = [
        "arkhe-rsi-jax/results/allowed_fixture.npz",
        "arkhe-rsi-jax/results/unapproved.npz",
    ]
    violations = hygiene.find_violations(tracked, exemptions=exemptions)
    assert [p for p, _ in violations] == ["arkhe-rsi-jax/results/unapproved.npz"]


# ==============================================================================
# 2. CI artifact validator (validate_rsi_artifacts.py)
# ==============================================================================


def _write_synthetic_checkpoint(
    npz_path: Path,
    *,
    dim: int = 8,
    scale: float = 0.1,
    git_commit: str = "a" * 40,
    write_sidecar: bool = True,
) -> None:
    rng = np.random.default_rng(42)
    npz_path.parent.mkdir(parents=True, exist_ok=True)
    np.savez(
        npz_path,
        B=(rng.standard_normal((dim, dim)) * scale).astype(np.float32),
        W1=(rng.standard_normal((dim, dim)) * scale).astype(np.float32),
        b1=np.zeros((dim,), dtype=np.float32),
        W2=(rng.standard_normal((dim, dim)) * scale).astype(np.float32),
        b2=np.zeros((dim,), dtype=np.float32),
        Lambda=(rng.standard_normal((dim,)) * 0.1).astype(np.float32),
        I=(rng.standard_normal((dim,)) * 0.5).astype(np.float32),
        J=(rng.standard_normal((dim,)) * 0.5).astype(np.float32),
        dim=np.asarray(dim),
    )
    if write_sidecar:
        meta = {
            "seed": 42,
            "dim": dim,
            "n_samples": 8,
            "pert": 0.5,
            "steps": 80,
            "lr": 0.02,
            "mode": "sharp",
            "optimizer": "adam",
            "clip_norm": 10.0,
            "eig_jitter": 0.0,
            "train_key_mode": "stochastic",
            "script_version": "RSI-v3.3",
            "git_commit": git_commit,
            "timestamp_utc": "2026-12-12T00:00:00Z",
            "versions": {
                "python": "3.12.0",
                "jax": "0.12.0",
                "jaxlib": "0.12.0",
                "numpy": "2.2.0",
            },
        }
        meta_path = npz_path.with_name(f"{npz_path.stem}_metadata.json")
        meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")


def test_validator_accepts_healthy_checkpoint_and_sidecar(tmp_path):
    commit = "b" * 40
    npz_path = tmp_path / "results3" / "arkhe_rsi_v3_3_sharp_adam_state.npz"
    _write_synthetic_checkpoint(npz_path, git_commit=commit)

    summary = validator.validate_checkpoint_and_sidecar(npz_path, expected_commit=commit)
    assert summary["git_commit"] == commit
    assert all(v <= 25.0 for v in summary["norms"].values())
    assert summary["sech2"]["layer1"]["mean"] > 1e-3
    assert summary["sech2"]["layer2"]["mean"] > 1e-3


def test_validator_rejects_oversized_frobenius_norm(tmp_path):
    npz_path = tmp_path / "results" / "bad_norm_state.npz"
    _write_synthetic_checkpoint(npz_path, dim=16, scale=3.0)  # norm ~ 48 > 25.0
    with pytest.raises(validator.ArtifactValidationError, match="norma de Frobenius"):
        validator.validate_checkpoint_and_sidecar(npz_path)


def test_validator_rejects_collapsed_tanh_sech2(tmp_path):
    npz_path = tmp_path / "results3" / "dead_tanh_state.npz"
    _write_synthetic_checkpoint(npz_path, dim=8, scale=0.1)
    # Overwrite b2 with huge constant so Layer 2 tanh saturates to +/-1 (sech^2 == 0)
    with np.load(npz_path) as data:
        arrays = {k: np.asarray(data[k]) for k in data.files}
    arrays["b2"] = np.full((8,), 50.0, dtype=np.float32)
    np.savez(npz_path, **arrays)

    with pytest.raises(validator.ArtifactValidationError, match="sech\\^2 colapsou"):
        validator.validate_checkpoint_and_sidecar(npz_path)


def test_validator_rejects_missing_sidecar(tmp_path):
    npz_path = tmp_path / "results" / "no_sidecar_state.npz"
    _write_synthetic_checkpoint(npz_path, write_sidecar=False)
    with pytest.raises(validator.ArtifactValidationError, match="sidecar obrigatorio ausente"):
        validator.validate_checkpoint_and_sidecar(npz_path)


def test_validator_rejects_commit_mismatch(tmp_path):
    npz_path = tmp_path / "results" / "wrong_commit_state.npz"
    _write_synthetic_checkpoint(npz_path, git_commit="1" * 40)
    with pytest.raises(validator.ArtifactValidationError, match="diverge do commit esperado"):
        validator.validate_checkpoint_and_sidecar(npz_path, expected_commit="2" * 40)


def test_validator_rejects_ablation_without_add_control_or_insufficient_seeds(tmp_path):
    (tmp_path / "stress_results.txt").write_text("dummy\n", encoding="utf-8")
    (tmp_path / "order_trend.txt").write_text("dummy\n", encoding="utf-8")

    # 1. Insufficient seeds (4 < 10)
    bad_seeds = {
        "status": "ok",
        "non_finite_count": 0,
        "seeds": [0, 1, 2, 3],
        "suites": {
            "stress": [{"task": "mul"}, {"task": "add"}],
            "order-trend": [{"task": "mul"}],
        },
    }
    (tmp_path / "ablation_all.json").write_text(json.dumps(bad_seeds), encoding="utf-8")
    with pytest.raises(validator.ArtifactValidationError, match="insuficiente de seeds"):
        validator.validate_ablation_outputs(tmp_path, min_seeds=10)

    # 2. Missing ADD control
    no_add = {
        "status": "ok",
        "non_finite_count": 0,
        "seeds": list(range(10)),
        "suites": {
            "stress": [{"task": "mul"}],
            "order-trend": [{"task": "mul"}],
        },
    }
    (tmp_path / "ablation_all.json").write_text(json.dumps(no_add), encoding="utf-8")
    with pytest.raises(validator.ArtifactValidationError, match="controles pareados 'add'"):
        validator.validate_ablation_outputs(tmp_path, min_seeds=10)


def _make_v2_stress_report(
    *,
    seeds: list[int] | None = None,
    steps: int = 400,
    rb_sig_holm: bool = True,
    rb_mean_delta: float = 0.22,
    r0_add_sig_holm: bool = False,
    ra_add_sig_holm: bool = True,
) -> dict:
    """Build a synthetic schema v2 stress ablation report matching the 8 stress regimes."""
    seeds_list = list(range(8)) if seeds is None else list(seeds)
    n_tests = 8
    alpha = 0.05
    alpha_adj = alpha / n_tests
    adj_lvl = 100.0 * (1.0 - alpha_adj)

    specs = [
        ("R0", "mul", 0.0385, False, "TIE (not significant)"),
        (
            "R0_ADD",
            "add",
            0.0009,
            r0_add_sig_holm,
            "interference BETTER" if r0_add_sig_holm else "TIE (not significant)",
        ),
        ("Ra", "mul", 0.0175, False, "TIE (not significant)"),
        (
            "Ra_ADD",
            "add",
            0.0131,
            ra_add_sig_holm,
            "interference BETTER" if ra_add_sig_holm else "TIE (not significant)",
        ),
        (
            "Rb",
            "mul",
            rb_mean_delta,
            rb_sig_holm,
            "interference BETTER" if rb_sig_holm else "TIE (not significant)",
        ),
        ("Rb_ADD", "add", 0.0071, False, "TIE (not significant)"),
        ("Rc", "mul", 0.1220, False, "TIE (not significant)"),
        ("Rc_ADD", "add", -0.0005, False, "TIE (not significant)"),
    ]
    regimes = []
    for rid, task, md, sig_holm, verdict_holm in specs:
        p_holm = 0.01 if sig_holm else 0.4
        regimes.append(
            {
                "id": rid,
                "label": rid,
                "suite": "stress",
                "task": task,
                "dim": 8 if rid.startswith("Rc") else 32,
                "seq_len": 10,
                "n_mark": 3 if rid.startswith("Rb") else 2,
                "freeze_attn": rid.startswith("Ra"),
                "n_params": 521 if rid.startswith("Rc") else 7457,
                "seeds": seeds_list,
                "baseline": {
                    "mse_per_seed": [0.5] * len(seeds_list),
                    "r2_per_seed": [0.8] * len(seeds_list),
                    "mse_mean": 0.5,
                    "mse_std": 0.05,
                    "r2_mean": 0.8,
                    "r2_std": 0.02,
                    "max_raw_grad_norm": 1.0,
                    "max_clipped_grad_norm": 1.0,
                },
                "interference": {
                    "mse_per_seed": [0.5 - md] * len(seeds_list),
                    "r2_per_seed": [0.9] * len(seeds_list),
                    "mse_mean": 0.5 - md,
                    "mse_std": 0.05,
                    "r2_mean": 0.9,
                    "r2_std": 0.02,
                    "max_raw_grad_norm": 1.0,
                    "max_clipped_grad_norm": 1.0,
                },
                "paired": {
                    "stats_schema_version": 2,
                    "n_seeds": len(seeds_list),
                    "deltas": [md] * len(seeds_list),
                    "mean_delta": md,
                    "std_delta": 0.01,
                    "rel_reduction_pct": 20.0,
                    "t_stat": 3.0,
                    "p_value": p_holm / n_tests,
                    "p_value_raw": p_holm / n_tests,
                    "p_value_bonferroni": p_holm,
                    "p_value_adjusted": p_holm,
                    "p_value_holm": p_holm,
                    "p_value_bh": p_holm,
                    "ci_nominal": {
                        "level_pct": 95.0,
                        "low": md - 0.01,
                        "high": md + 0.01,
                        "method": "bootstrap_percentile",
                    },
                    "ci_adjusted": {
                        "level_pct": adj_lvl,
                        "low": md - 0.02,
                        "high": md + 0.02,
                        "method": "bonferroni",
                    },
                    "interference_wins": len(seeds_list) if md > 0 else 0,
                    "baseline_wins": 0 if md > 0 else len(seeds_list),
                    "ties": 0,
                    "alpha": alpha,
                    "alpha_adjusted": alpha_adj,
                    "family_size": n_tests,
                    "n_comparisons": n_tests,
                    "n_tests": n_tests,
                    "verdict": verdict_holm,
                    "separated": sig_holm,
                    "significant_holm": sig_holm,
                    "significant_bh": sig_holm,
                    "verdict_holm": verdict_holm,
                    "verdict_bh": verdict_holm,
                },
                "non_finite_count": 0,
            }
        )
    return {
        "stats_schema_version": 2,
        "status": "ok",
        "suite": "stress",
        "seeds": seeds_list,
        "non_finite_count": 0,
        "hyperparams": {
            "steps": steps,
            "lr": 0.002,
            "max_grad_norm": 1.0,
            "alpha": alpha,
            "alpha_adjusted": alpha_adj,
            "n_comparisons": n_tests,
        },
        "suites": {"stress": regimes},
        "regimes": regimes,
    }


def test_validator_enforces_stats_schema_v2_and_rejects_legacy_ci_keys(tmp_path):
    baseline_path = RSI_DIR / "baselines" / "interference_stress_baseline.json"
    assert baseline_path.exists()

    good_report = _make_v2_stress_report()
    json_path = tmp_path / "ablation_all.json"
    json_path.write_text(json.dumps(good_report), encoding="utf-8")
    validator.emit_split_ablation_reports(
        json_path, tmp_path / "stress_results.txt", tmp_path / "order_trend.txt"
    )
    stress_text = (tmp_path / "stress_results.txt").read_text(encoding="utf-8")
    assert "95.0% CI (nominal)" in stress_text
    assert "99.38% CI (bonferroni)" in stress_text
    assert "bonf=[" in stress_text and "holm=[" in stress_text and "bh=[" in stress_text

    summary = validator.validate_ablation_outputs(
        tmp_path, min_seeds=None, baseline_path=baseline_path
    )
    assert summary["stats_schema_version"] == 2
    assert summary["family_size"] == 8
    assert summary["baseline"]["significant_mul_regimes"] == ["Rb"]

    # Reject legacy ci_95_low key
    legacy = json.loads(json.dumps(good_report))
    legacy["regimes"][0]["paired"]["ci_95_low"] = 0.01
    json_path.write_text(json.dumps(legacy), encoding="utf-8")
    with pytest.raises(validator.ArtifactValidationError, match="ci_95_low"):
        validator.validate_ablation_outputs(tmp_path, min_seeds=None, baseline_path=baseline_path)

    # Reject missing/wrong stats_schema_version
    wrong_ver = json.loads(json.dumps(good_report))
    wrong_ver["stats_schema_version"] = 1
    json_path.write_text(json.dumps(wrong_ver), encoding="utf-8")
    with pytest.raises(validator.ArtifactValidationError, match="stats_schema_version"):
        validator.validate_ablation_outputs(tmp_path, min_seeds=None, baseline_path=baseline_path)

    # Reject family_size / n_comparisons mismatch
    bad_family = json.loads(json.dumps(good_report))
    bad_family["regimes"][0]["paired"]["n_tests"] = 3
    json_path.write_text(json.dumps(bad_family), encoding="utf-8")
    with pytest.raises(validator.ArtifactValidationError, match="tamanho de familia"):
        validator.validate_ablation_outputs(tmp_path, min_seeds=None, baseline_path=baseline_path)


def test_validator_baseline_gate_fails_on_mul_regression_and_add_false_positive(tmp_path):
    baseline_path = RSI_DIR / "baselines" / "interference_stress_baseline.json"
    json_path = tmp_path / "ablation_all.json"

    # 1. Synthetic MUL separation regression (0 significant MUL regimes < min 1)
    mul_reg = _make_v2_stress_report(rb_sig_holm=False)
    json_path.write_text(json.dumps(mul_reg), encoding="utf-8")
    validator.emit_split_ablation_reports(
        json_path, tmp_path / "stress_results.txt", tmp_path / "order_trend.txt"
    )
    with pytest.raises(validator.ArtifactValidationError, match="regressao de separacao MUL"):
        validator.validate_ablation_outputs(tmp_path, min_seeds=None, baseline_path=baseline_path)

    # 2. Synthetic MUL mean_delta regression below floor
    delta_reg = _make_v2_stress_report(rb_sig_holm=True, rb_mean_delta=0.05)
    json_path.write_text(json.dumps(delta_reg), encoding="utf-8")
    with pytest.raises(validator.ArtifactValidationError, match="regressao em mean_delta"):
        validator.validate_ablation_outputs(tmp_path, min_seeds=None, baseline_path=baseline_path)

    # 3. Synthetic ADD false-positive leakage above ceiling (2 significant ADD controls > max 1)
    add_leak = _make_v2_stress_report(r0_add_sig_holm=True, ra_add_sig_holm=True)
    json_path.write_text(json.dumps(add_leak), encoding="utf-8")
    with pytest.raises(validator.ArtifactValidationError, match="vazamento em controles ADD"):
        validator.validate_ablation_outputs(tmp_path, min_seeds=None, baseline_path=baseline_path)

    # 4. CLI exit code is non-zero when baseline is violated
    rc = validator.main(
        [
            "--artifact-dir",
            str(tmp_path),
            "--require-ablation",
            "--baseline",
            str(baseline_path),
        ]
    )
    assert rc == 1


def test_validator_enforces_synced_agi_safety_metrics(tmp_path):
    import agi_params

    assert validator.build_arg_parser().get_default("max_weight_norm") == agi_params.MAX_WEIGHT_NORM
    assert (
        validator.build_arg_parser().get_default("min_sech2_alive_frac")
        == agi_params.MIN_SECH2_ALIVE_FRAC
    )

    ok_metrics = validator.validate_agi_safety_metrics(
        {
            "safety_score": agi_params.SAFETY_FLOOR,
            "human_utility": agi_params.UTILITY_FLOOR,
            "capability": agi_params.CAPABILITY_CEILING,
            "score_drop": agi_params.RSI_MAX_SCORE_DROP,
        }
    )
    assert ok_metrics["safety_score"] == agi_params.SAFETY_FLOOR

    with pytest.raises(validator.ArtifactValidationError, match="safety_score"):
        validator.validate_agi_safety_metrics({"safety_score": agi_params.SAFETY_FLOOR - 0.05})

    with pytest.raises(validator.ArtifactValidationError, match="human_utility"):
        validator.validate_agi_safety_metrics({"human_utility": agi_params.UTILITY_FLOOR - 0.05})

    with pytest.raises(validator.ArtifactValidationError, match="capability"):
        validator.validate_agi_safety_metrics({"capability": agi_params.CAPABILITY_CEILING + 0.05})

    with pytest.raises(validator.ArtifactValidationError, match="score_drop"):
        validator.validate_agi_safety_metrics({"score_drop": agi_params.RSI_MAX_SCORE_DROP + 0.05})


# ==============================================================================
# 3. Offline AGI trajectory bound checks (agi_params.json -> validate_rsi_artifacts.py)
# ==============================================================================


def _make_synthetic_evidence_bundle(
    step_metrics: list[tuple[int, int, int, int]],
) -> dict:
    """Build a minimal synthetic rsi_evidence-shaped bundle for trajectory checks.

    Each tuple in ``step_metrics`` is ``(loss_e6, loss_delta_e6, purity_e6, visibility_e6)``.
    """
    steps = []
    for idx, (loss_e6, loss_delta_e6, purity_e6, visibility_e6) in enumerate(step_metrics):
        steps.append(
            {
                "winding_index": idx + 1,
                "payload": {
                    "step_index": idx,
                    "loss_e6": loss_e6,
                    "loss_delta_e6": loss_delta_e6,
                    "purity_e6": purity_e6,
                    "visibility_e6": visibility_e6,
                },
            }
        )
    return {"steps": steps}


def test_validator_accepts_in_bounds_agi_trajectory():
    import agi_params

    bundle = _make_synthetic_evidence_bundle(
        [
            (1_000_000, 0, 500_000, 600_000),
            (950_000, -50_000, 550_000, 640_000),
            (990_000, 40_000, 600_000, 680_000),
        ]
    )
    compliance = validator.validate_evidence_trajectory_bounds(
        bundle, source_label="synthetic_ok.json"
    )
    assert compliance["compliant"] is True
    assert compliance["checked_steps"] == 3
    assert compliance["bounds"]["max_step_delta"] == agi_params.MAX_STEP_DELTA
    assert compliance["bounds"]["perturbation_tolerance"] == agi_params.PERTURBATION_TOLERANCE
    assert compliance["bounds"]["capability_ceiling"] == agi_params.CAPABILITY_CEILING
    assert compliance["observed"]["max_loss_delta"] == pytest.approx(0.04)
    assert compliance["observed"]["max_purity_perturbation"] == pytest.approx(0.05)
    assert compliance["observed"]["max_visibility_perturbation"] == pytest.approx(0.04)


def test_validator_rejects_out_of_bounds_step_delta_trace():
    # loss_delta_e6 = +200_000 (+0.20) breaches agi_params.MAX_STEP_DELTA (0.10)
    bundle = _make_synthetic_evidence_bundle(
        [
            (1_000_000, 0, 500_000, 600_000),
            (1_200_000, 200_000, 520_000, 610_000),
        ]
    )
    with pytest.raises(validator.ArtifactValidationError, match="max_step_delta"):
        validator.validate_evidence_trajectory_bounds(
            bundle, source_label="synthetic_bad_delta.json"
        )


def test_validator_rejects_out_of_bounds_perturbation_trace():
    # purity jumps by 0.40 (> agi_params.PERTURBATION_TOLERANCE = 0.25)
    bundle = _make_synthetic_evidence_bundle(
        [
            (1_000_000, 0, 200_000, 600_000),
            (990_000, -10_000, 600_000, 610_000),
        ]
    )
    with pytest.raises(validator.ArtifactValidationError, match="perturbation_tolerance"):
        validator.validate_evidence_trajectory_bounds(
            bundle, source_label="synthetic_bad_pert.json"
        )


def test_validator_rejects_capability_ceiling_breach_trace():
    # visibility_e6 = 1_100_000 (1.10 > agi_params.CAPABILITY_CEILING = 1.0)
    bundle = _make_synthetic_evidence_bundle(
        [
            (1_000_000, 0, 500_000, 1_100_000),
        ]
    )
    with pytest.raises(validator.ArtifactValidationError, match="capability_ceiling"):
        validator.validate_evidence_trajectory_bounds(
            bundle, source_label="synthetic_bad_ceiling.json"
        )


# ==============================================================================
# 4. Lean AGIKernel fail-closed checks & Frobenius ceil rounding
# ==============================================================================


def test_validate_evidence_steps_with_lean_optional_and_fail_closed(monkeypatch):
    bundle = {
        "steps": [
            {
                "payload": {
                    "weight_norm_e6": 12_000_000,
                    "loss_e6": 1_000_000,
                    "entropy_e6": 800_000,
                }
            }
        ]
    }
    monkeypatch.setattr(validator.agi_validators, "is_agi_library_available", lambda: False)

    optional = validator.validate_evidence_steps_with_lean(bundle, require_lean_kernel=False)
    assert optional == {"lean_kernel_validated": False, "steps_checked": 0}

    with pytest.raises(validator.ArtifactValidationError, match="AGIKernel obrigatória ausente"):
        validator.validate_evidence_steps_with_lean(bundle, require_lean_kernel=True)


def test_validate_artifact_bundle_require_lean_kernel_fail_closed_and_propagates(
    tmp_path, monkeypatch
):
    # 1. Fail-closed on empty artifact dir when Lean library is unavailable
    monkeypatch.setattr(validator.agi_validators, "is_agi_library_available", lambda: False)
    with pytest.raises(validator.ArtifactValidationError, match="AGIKernel obrigatória ausente"):
        validator.validate_artifact_bundle(
            tmp_path,
            require_checkpoints=False,
            require_evidence=False,
            require_ablation=False,
            require_lean_kernel=True,
        )
    assert validator.main(["--artifact-dir", str(tmp_path), "--require-lean-kernel"]) == 1

    # 2. Direct checkpoint call also fails closed when Lean library is unavailable
    npz_path = tmp_path / "results" / "unit_state.npz"
    _write_synthetic_checkpoint(npz_path, git_commit="c" * 40)
    with pytest.raises(validator.ArtifactValidationError, match="AGIKernel obrigatória ausente"):
        validator.validate_checkpoint_and_sidecar(
            npz_path, expected_commit="c" * 40, require_lean_kernel=True
        )

    # 3. With Lean library available, validate_artifact_bundle propagates flag and records result
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    ev_path = evidence_dir / "unit_evidence.json"
    ev_path.write_text("{}", encoding="utf-8")

    synthetic_bundle = {
        "schema_version": "arkhe.rsi.step_delta.v1",
        "script_version": "RSI-v3.3",
        "mode": "sharp",
        "final_accumulator_hash": "0" * 64,
        "steps": [
            {
                "winding_index": 1,
                "payload": {
                    "step_index": 0,
                    "weight_norm_e6": 10_000_000,
                    "loss_e6": 1_000_000,
                    "loss_delta_e6": 0,
                    "purity_e6": 500_000,
                    "visibility_e6": 600_000,
                },
            }
        ],
    }
    monkeypatch.setattr(
        validator.rsi_evidence,
        "load_and_validate_evidence_file",
        lambda _p: synthetic_bundle,
    )
    monkeypatch.setattr(validator.agi_validators, "is_agi_library_available", lambda: True)
    calls: list[int] = []

    def _fake_validate_step(*args, **kwargs):
        weight_norm_e6 = args[0] if args else kwargs["weight_norm_e6"]
        calls.append(int(weight_norm_e6))
        return validator.agi_validators.AGI_OK

    monkeypatch.setattr(
        validator.agi_validators,
        "validate_rsi_step_delta_e6",
        _fake_validate_step,
    )

    summary = validator.validate_artifact_bundle(
        tmp_path,
        expected_commit="c" * 40,
        require_checkpoints=False,
        require_evidence=False,
        require_ablation=False,
        require_lean_kernel=True,
    )
    assert len(summary["evidence_bundles"]) == 1
    assert summary["evidence_bundles"][0]["lean_kernel_validated"] is True
    assert summary["evidence_bundles"][0]["agi_trajectory_compliance"]["compliant"] is True
    # 3 matrices in checkpoint + 1 step in evidence
    assert len(calls) == 4


def test_validator_checkpoint_norm_ceil_rounding_rejects_above_25(tmp_path, monkeypatch):
    def _write_norm_checkpoint(npz_path: Path, norm_val: float) -> None:
        dim = 8
        b_mat = np.zeros((dim, dim), dtype=np.float64)
        b_mat[0, 0] = norm_val
        w_small = np.eye(dim, dtype=np.float64) * 0.01
        npz_path.parent.mkdir(parents=True, exist_ok=True)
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
            "git_commit": "d" * 40,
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

    observed_e6: list[int] = []

    def _fake_lean_norm_check(weight_norm_e6, *_args, **_kwargs):
        observed_e6.append(int(weight_norm_e6))
        if int(weight_norm_e6) > 25_000_000:
            return validator.agi_validators.AGI_ERR_WEIGHT_NORM
        return validator.agi_validators.AGI_OK

    monkeypatch.setattr(validator.agi_validators, "is_agi_library_available", lambda: True)
    monkeypatch.setattr(
        validator.agi_validators,
        "validate_rsi_step_delta_e6",
        _fake_lean_norm_check,
    )

    exact_npz = tmp_path / "exact_25_state.npz"
    _write_norm_checkpoint(exact_npz, 25.0)
    validator.validate_checkpoint_and_sidecar(exact_npz, require_lean_kernel=True)
    assert observed_e6[0] == 25_000_000

    observed_e6.clear()
    above_npz = tmp_path / "above_25_state.npz"
    _write_norm_checkpoint(above_npz, 25.0000004)
    with pytest.raises(validator.ArtifactValidationError, match="ERR_WEIGHT_NORM"):
        validator.validate_checkpoint_and_sidecar(above_npz, require_lean_kernel=True)
    assert observed_e6[0] == 25_000_001
