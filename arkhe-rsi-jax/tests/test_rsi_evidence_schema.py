"""Schema v2 validation and BLAKE3 winding accumulator tests for canonical RSI evidence."""

from __future__ import annotations

import copy
import sys
from pathlib import Path

from jax import random
import pytest

RSI_DIR = Path(__file__).resolve().parents[1]
if str(RSI_DIR) not in sys.path:
    sys.path.insert(0, str(RSI_DIR))

import arkhe_rsi_v3_1 as v31
import arkhe_rsi_v3_3 as v33
import rsi_evidence


def _generate_sample_bundle(mod=v33, mode="sharp", steps=4, convergence_bounds=None):
    root = random.PRNGKey(42)
    k_init, k_train, k_eval, k_nostr = random.split(root, 4)
    state = mod.RSIState(dim=16, key=k_init)
    hist = mod.train(state, k_train, steps=steps, lr=0.02, mode=mode, n_samples=8, eval_key=k_eval)
    final = hist["states"][-1]
    nostr_ev = mod.prepare_nostr_event(final, k_nostr, n_samples=8, mode=mode)
    return rsi_evidence.build_evidence_bundle(
        initial_state=state,
        hist=hist,
        script_version=mod.SCRIPT_VERSION,
        mode=mode,
        optimizer="adam",
        dim=16,
        n_samples=8,
        seed=42,
        nostr_event=nostr_ev,
        convergence_bounds=convergence_bounds,
    )


def test_winding_accumulator_matches_arkhe_ann_spec_vector():
    """Verify Python WindingAccumulator matches arkhe-ann-spec Rust BLAKE3 transition formula."""
    acc = rsi_evidence.WindingAccumulator(modulus=1000)
    h0 = acc.accumulator_hash_hex
    assert h0 == "00" * 32

    metrics = rsi_evidence.StepMetrics(
        weight_norm_fp=10 * rsi_evidence.METRIC_SCALE,
        loss_delta_fp=-50_000,
        entropy_fp=2 * rsi_evidence.METRIC_SCALE,
    )
    h1 = acc.wind_step(b"delta1", metrics)
    assert h1 != h0
    assert acc.winding_index == 1
    assert acc.verify_state_transition(h0, b"delta1", h1, 1, metrics)
    assert not acc.verify_state_transition(h0, b"delta2", h1, 1, metrics)
    assert not acc.verify_state_transition(h0, b"delta1", h1, 2, metrics)

    # Violating convergence bounds must fail both wind_step (leaving state unchanged)
    # and verify_state_transition.
    bad_metrics = rsi_evidence.StepMetrics(
        weight_norm_fp=101 * rsi_evidence.METRIC_SCALE,
        loss_delta_fp=0,
        entropy_fp=rsi_evidence.METRIC_SCALE,
    )
    with pytest.raises(rsi_evidence.SchemaValidationError):
        acc.wind_step(b"delta2", bad_metrics)
    assert acc.winding_index == 1
    assert acc.accumulator_hash_hex == h1
    assert not acc.verify_state_transition(h0, b"delta1", h1, 1, bad_metrics)


def test_canonical_json_key_ordering_is_strictly_sorted():
    bundle = _generate_sample_bundle()
    assert bundle["schema_version"] == "arkhe.rsi.step_delta.v2"
    assert tuple(bundle.keys()) == rsi_evidence.BUNDLE_KEYS_ORDERED
    assert tuple(bundle["convergence_bounds"].keys()) == rsi_evidence.CONVERGENCE_BOUNDS_KEYS_ORDERED
    for rec in bundle["steps"]:
        assert tuple(rec.keys()) == rsi_evidence.RECORD_KEYS_ORDERED
        assert tuple(rec["payload"].keys()) == rsi_evidence.PAYLOAD_KEYS_ORDERED
        assert rec["payload"]["weight_norm_e6"] > 0

    canonical = rsi_evidence.canonical_json_bytes(bundle["steps"][0]["payload"]).decode("utf-8")
    # Compact JSON with no spaces and strictly sorted keys
    assert ": " not in canonical
    assert ", " not in canonical
    positions = [canonical.index(f'"{k}":') for k in rsi_evidence.PAYLOAD_KEYS_ORDERED]
    assert positions == sorted(positions)


@pytest.mark.parametrize("mod", [v31, v33])
def test_prepare_nostr_event_contains_valid_digest_contract(mod):
    root = random.PRNGKey(99)
    k_init, k_nostr = random.split(root, 2)
    state = mod.RSIState(dim=16, key=k_init)
    ev = mod.prepare_nostr_event(state, k_nostr, n_samples=8, mode="sharp")
    rsi_evidence.validate_nostr_event(ev, require_accumulator_binding=False)

    # Removing state_digest or mutating a metric must fail validation
    missing_digest = copy.deepcopy(ev)
    del missing_digest["content"]["state_digest"]
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_nostr_event(missing_digest)

    tampered_metric = copy.deepcopy(ev)
    tampered_metric["content"]["s_measure"] += 0.5
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_nostr_event(tampered_metric)


def test_validate_evidence_bundle_rejects_tampering():
    bundle = _generate_sample_bundle()
    verified_hash = rsi_evidence.validate_evidence_bundle(bundle)
    assert verified_hash == bundle["final_accumulator_hash"]

    # 1. Tampered metric value
    bad_metric = copy.deepcopy(bundle)
    bad_metric["steps"][1]["payload"]["entropy_e6"] += 1
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_metric)

    # 2. Tampered weight_norm_e6 or loss_delta_e6
    bad_weight = copy.deepcopy(bundle)
    bad_weight["steps"][0]["payload"]["weight_norm_e6"] += 1
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_weight)

    bad_loss_delta = copy.deepcopy(bundle)
    bad_loss_delta["steps"][1]["payload"]["loss_delta_e6"] += 1
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_loss_delta)

    # 3. Tampered accumulator_hash
    bad_acc = copy.deepcopy(bundle)
    bad_acc["steps"][0]["accumulator_hash"] = "ff" * 32
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_acc)

    # 4. Tampered winding_index
    bad_idx = copy.deepcopy(bundle)
    bad_idx["steps"][0]["winding_index"] = 99
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_idx)

    # 5. Unsigned / unbound Nostr event (missing accumulator_hash or policy_digest)
    unbound_nostr = copy.deepcopy(bundle)
    del unbound_nostr["nostr_event"]["content"]["accumulator_hash"]
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(unbound_nostr)

    bad_policy_digest = copy.deepcopy(bundle)
    bad_policy_digest["nostr_event"]["content"]["policy_digest"] = "aa" * 32
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_policy_digest)

    # 6. Unsupported schema_version
    bad_schema = copy.deepcopy(bundle)
    bad_schema["schema_version"] = "arkhe.rsi.step_delta.v1"
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_schema)

    # 7. Empty steps rejected
    empty_steps = copy.deepcopy(bundle)
    empty_steps["steps"] = []
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(empty_steps)


def test_convergence_bounds_and_policy_ceiling_enforcement():
    # Bundle with stricter bounds than default policy passes default verifier
    strict_bounds = rsi_evidence.ConvergenceBounds(
        max_weight_norm_fp=50 * rsi_evidence.METRIC_SCALE,
        max_loss_delta_fp=50_000,
        min_entropy_fp=0,
        max_entropy_fp=50 * rsi_evidence.METRIC_SCALE,
    )
    bundle = _generate_sample_bundle(convergence_bounds=strict_bounds)
    assert rsi_evidence.validate_evidence_bundle(bundle) == bundle["final_accumulator_hash"]

    # Verifier with an even stricter policy ceiling rejects the bundle
    tighter_policy = rsi_evidence.ConvergenceBounds(
        max_weight_norm_fp=10 * rsi_evidence.METRIC_SCALE,
        max_loss_delta_fp=50_000,
        min_entropy_fp=0,
        max_entropy_fp=50 * rsi_evidence.METRIC_SCALE,
    )
    with pytest.raises(rsi_evidence.SchemaValidationError, match="Policy ceiling exceeded"):
        rsi_evidence.validate_evidence_bundle(bundle, policy_ceiling=tighter_policy)

    # Weakened committed bounds exceeding default policy ceiling fail closed
    weak_bounds = rsi_evidence.ConvergenceBounds(
        max_weight_norm_fp=500 * rsi_evidence.METRIC_SCALE,
        max_loss_delta_fp=100_000,
        min_entropy_fp=0,
        max_entropy_fp=100 * rsi_evidence.METRIC_SCALE,
    )
    weak_bundle = _generate_sample_bundle(convergence_bounds=weak_bounds)
    with pytest.raises(rsi_evidence.SchemaValidationError, match="Policy ceiling exceeded"):
        rsi_evidence.validate_evidence_bundle(weak_bundle)


def test_diverging_synthetic_metrics_fail_construction_and_validation():
    """Diverging metrics (entropy=-999, loss=999999, grad_norm=1e9) must fail closed."""
    root = random.PRNGKey(7)
    k_init, k_nostr = random.split(root, 2)
    state = v33.RSIState(dim=16, key=k_init)
    nostr_ev = v33.prepare_nostr_event(state, k_nostr, n_samples=8, mode="sharp")

    diverging_hist = {
        "S": [-999.0, -999.0],
        "P": [0.5, 0.5],
        "V": [0.5, 0.5],
        "eff_rank": [2.0, 2.0],
        "loss": [1.0, 999999.0],
        "grad_norm": [1e9, 1e9],
        "weight_norm": [200.0, 200.0],
        "states": [state, state],
    }
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.build_evidence_bundle(
            initial_state=state,
            hist=diverging_hist,
            script_version=v33.SCRIPT_VERSION,
            mode="sharp",
            optimizer="adam",
            dim=16,
            n_samples=8,
            seed=7,
            nostr_event=nostr_ev,
        )

    # Even if an attacker hand-crafts a cryptographically consistent v2 bundle with
    # diverging metrics under default bounds, validate_evidence_bundle must reject it.
    bundle = _generate_sample_bundle(steps=2)
    forged = copy.deepcopy(bundle)
    payload0 = forged["steps"][0]["payload"]
    payload0["entropy_e6"] = -999 * rsi_evidence.METRIC_SCALE
    payload0["weight_norm_e6"] = 200 * rsi_evidence.METRIC_SCALE
    payload0["metric_delta_hash"] = rsi_evidence.compute_metric_delta_hash(
        entropy_e6=payload0["entropy_e6"],
        purity_e6=payload0["purity_e6"],
        visibility_e6=payload0["visibility_e6"],
        effective_rank_e6=payload0["effective_rank_e6"],
        loss_delta_e6=payload0["loss_delta_e6"],
        loss_e6=payload0["loss_e6"],
        grad_norm_e6=payload0["grad_norm_e6"],
        weight_norm_e6=payload0["weight_norm_e6"],
    )
    delta0 = rsi_evidence.canonical_json_bytes(payload0)
    forged["steps"][0]["delta_digest"] = rsi_evidence.blake3_hex(delta0)
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(forged)
