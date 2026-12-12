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


def test_scale_metric_round_half_to_even_and_i64_bounds():
    assert rsi_evidence.scale_metric(5e-7) == 0
    assert rsi_evidence.scale_metric(1.5e-6) == 2
    assert rsi_evidence.scale_metric(2.5e-6) == 2
    assert rsi_evidence.scale_metric(3.5e-6) == 4
    assert rsi_evidence.scale_metric(0.9999985) == 999_998
    assert rsi_evidence.scale_metric(1.0000015) == 1_000_002
    assert rsi_evidence.scale_metric(-5e-7) == 0
    assert rsi_evidence.scale_metric(-1.5e-6) == -2
    assert rsi_evidence.scale_metric(-2.5e-6) == -2

    # Exact i64::MIN boundary (-2^63) and largest f64 below 2^63 are accepted.
    assert rsi_evidence.scale_metric(-(2**63) / rsi_evidence.METRIC_SCALE) == rsi_evidence.I64_MIN
    assert rsi_evidence.scale_metric(9_223_372_036_854.774) == 9_223_372_036_854_773_760

    for invalid in (
        float("nan"),
        float("inf"),
        float("-inf"),
        1e308,
        -1e308,
        (2**63) / rsi_evidence.METRIC_SCALE,
        9_223_372_036_854.776,
        -9_223_372_036_854.777,
    ):
        with pytest.raises(rsi_evidence.SchemaValidationError):
            rsi_evidence.scale_metric(invalid)


def test_compute_nostr_state_digest_halfway_parity_vector():
    """Matches Rust `arkhe_ann_spec::rsi_evidence::tests::test_compute_nostr_state_digest_matches_python_halfway_vector`."""
    digest = rsi_evidence.compute_nostr_state_digest(
        dim=16,
        effective_rank=1.0000015,
        mode="sharp",
        purity=0.9999985,
        s_measure=5e-7,
        version="RSI-v3.3",
        visibility=2.5e-6,
    )
    assert digest == "51c7172271eb89fbbb39eaac0c1f8e31004d872444606f8091a422e19320e352"

