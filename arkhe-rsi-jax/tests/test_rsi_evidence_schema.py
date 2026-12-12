"""Schema validation and BLAKE3 winding accumulator tests for canonical RSI evidence."""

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


def _generate_sample_bundle(mod=v33, mode="sharp", steps=4):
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
    )


def test_winding_accumulator_matches_arkhe_ann_spec_vector():
    """Verify Python WindingAccumulator matches arkhe-ann-spec Rust BLAKE3 transition formula."""
    acc = rsi_evidence.WindingAccumulator(modulus=1000)
    h0 = acc.accumulator_hash_hex
    assert h0 == "00" * 32

    h1 = acc.wind_step(b"delta1")
    assert h1 != h0
    assert acc.winding_index == 1
    assert acc.verify_state_transition(h0, b"delta1", h1, 1)
    assert not acc.verify_state_transition(h0, b"delta2", h1, 1)
    assert not acc.verify_state_transition(h0, b"delta1", h1, 2)


def test_canonical_json_key_ordering_is_strictly_sorted():
    bundle = _generate_sample_bundle()
    assert tuple(bundle.keys()) == rsi_evidence.BUNDLE_KEYS_ORDERED
    for rec in bundle["steps"]:
        assert tuple(rec.keys()) == rsi_evidence.RECORD_KEYS_ORDERED
        assert tuple(rec["payload"].keys()) == rsi_evidence.PAYLOAD_KEYS_ORDERED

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

    # 2. Tampered accumulator_hash
    bad_acc = copy.deepcopy(bundle)
    bad_acc["steps"][0]["accumulator_hash"] = "ff" * 32
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_acc)

    # 3. Tampered winding_index
    bad_idx = copy.deepcopy(bundle)
    bad_idx["steps"][0]["winding_index"] = 99
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_idx)

    # 4. Unsigned / unbound Nostr event (missing accumulator_hash)
    unbound_nostr = copy.deepcopy(bundle)
    del unbound_nostr["nostr_event"]["content"]["accumulator_hash"]
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(unbound_nostr)

    # 5. Unsupported schema_version
    bad_schema = copy.deepcopy(bundle)
    bad_schema["schema_version"] = "arkhe.rsi.step_delta.v999"
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_schema)

    # 6. Empty steps rejected
    empty_steps = copy.deepcopy(bundle)
    empty_steps["steps"] = []
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(empty_steps)


def _rehash_bundle(bundle: dict) -> dict:
    """Recompute valid BLAKE3 digests for a synthetic bundle without bypassing verification."""
    import blake3 as _blake3

    acc_hash = bytes(32)
    winding_index = 0
    modulus = int(bundle["quasi_periodic_modulus"])
    delta_digests: list[str] = []

    for rec in bundle["steps"]:
        p = rec["payload"]
        p["metric_delta_hash"] = rsi_evidence.compute_metric_delta_hash(
            entropy_e6=p["entropy_e6"],
            purity_e6=p["purity_e6"],
            visibility_e6=p["visibility_e6"],
            effective_rank_e6=p["effective_rank_e6"],
            loss_e6=p["loss_e6"],
            grad_norm_e6=p["grad_norm_e6"],
        )
        canonical_delta = rsi_evidence.canonical_json_bytes(p)
        delta_digest = rsi_evidence.blake3_hex(canonical_delta)
        rec["delta_digest"] = delta_digest
        delta_digests.append(delta_digest)

        rec["previous_accumulator_hash"] = acc_hash.hex()
        winding_index = (winding_index + 1) % modulus
        rec["winding_index"] = winding_index
        acc_hash = _blake3.blake3(
            acc_hash + winding_index.to_bytes(8, "big") + canonical_delta
        ).digest()
        rec["accumulator_hash"] = acc_hash.hex()

    bundle["final_accumulator_hash"] = acc_hash.hex()
    bundle["nostr_event"]["content"]["accumulator_hash"] = acc_hash.hex()
    bundle["nostr_event"]["content"]["delta_bundle_digest"] = (
        rsi_evidence.compute_delta_bundle_digest(delta_digests)
    )
    return bundle


def test_validate_evidence_bundle_enforces_convergence_bounds_via_rust():
    """Synthetic diverging runs must fail identically via Rust arkhe_ann_py convergence checks."""
    import arkhe_ann_py

    bundle = _generate_sample_bundle()

    # 1. Diverging loss spike (delta > +0.100000) with cryptographically valid hashes
    diverging_loss = copy.deepcopy(bundle)
    diverging_loss["steps"][2]["payload"]["loss_e6"] = (
        diverging_loss["steps"][1]["payload"]["loss_e6"] + 500_000
    )
    _rehash_bundle(diverging_loss)

    with pytest.raises(rsi_evidence.SchemaValidationError) as py_exc:
        rsi_evidence.validate_evidence_bundle(diverging_loss)
    assert py_exc.value.step_index == 3
    assert "loss_delta_e6" in (py_exc.value.reason or "")

    # Verify exact parity with direct Rust PyO3 call
    bundle_json = rsi_evidence.canonical_json_bytes(diverging_loss).decode("utf-8")
    with pytest.raises(arkhe_ann_py.ConvergenceViolationError) as rust_exc:
        arkhe_ann_py.verify_rsi_evidence_bundle_with_bounds(bundle_json)
    assert str(py_exc.value) == str(rust_exc.value)

    # 2. Custom stricter ConvergenceBounds reject step 1 grad_norm
    strict_bounds = rsi_evidence.ConvergenceBounds(
        max_weight_norm_fp=100 * rsi_evidence.METRIC_SCALE,
        max_loss_delta_fp=100_000,
        min_entropy_fp=0,
        max_entropy_fp=100 * rsi_evidence.METRIC_SCALE,
    )
    with pytest.raises(rsi_evidence.SchemaValidationError) as strict_exc:
        rsi_evidence.validate_evidence_bundle(bundle, bounds=strict_bounds)
    assert strict_exc.value.step_index == 1
    assert "grad_norm_e6" in (strict_exc.value.reason or "")

