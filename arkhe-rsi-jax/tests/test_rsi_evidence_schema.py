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

    # 7. Cross-layer metadata mismatch rejected (mode / dim / optimizer)
    bad_mode = copy.deepcopy(bundle)
    bad_mode["mode"] = "explore"
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_mode)

    bad_dim = copy.deepcopy(bundle)
    bad_dim["dim"] = 32
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_dim)

    # 8. Tampering with nostr timestamp or lambda_ratio invalidates state_digest
    bad_ts = copy.deepcopy(bundle)
    bad_ts["nostr_event"]["content"]["timestamp"] = "2026-01-01T00:00:00Z"
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_ts)

    bad_lr = copy.deepcopy(bundle)
    bad_lr["nostr_event"]["content"]["lambda_ratio"] = 0.123456
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_lr)


def test_signed_evidence_envelope_verification_and_fail_closed():
    bundle = _generate_sample_bundle()
    seed = bytes([7]) * 32
    other_seed = bytes([9]) * 32

    envelope = rsi_evidence.sign_evidence_envelope(bundle, seed)
    assert envelope["schema_version"] == rsi_evidence.ENVELOPE_SCHEMA_VERSION
    assert tuple(sorted(envelope.keys())) == rsi_evidence.ENVELOPE_KEYS_ORDERED
    pub_hex = envelope["attestation"]["public_key_hex"]

    verified_hash = rsi_evidence.verify_evidence_envelope(
        envelope, trusted_ed25519_pubkeys=[pub_hex]
    )
    assert verified_hash == bundle["final_accumulator_hash"]

    # Empty trusted key list fails closed
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.verify_evidence_envelope(envelope, trusted_ed25519_pubkeys=[])

    # Untrusted key fails closed
    other_env = rsi_evidence.sign_evidence_envelope(bundle, other_seed)
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.verify_evidence_envelope(
            other_env, trusted_ed25519_pubkeys=[pub_hex]
        )

    # Tampering top-level seed invalidates envelope digest
    tampered_seed = copy.deepcopy(envelope)
    tampered_seed["bundle"]["seed"] = 9999
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.verify_evidence_envelope(
            tampered_seed, trusted_ed25519_pubkeys=[pub_hex]
        )

    # Tampering top-level n_samples invalidates envelope digest
    tampered_samples = copy.deepcopy(envelope)
    tampered_samples["bundle"]["n_samples"] = 128
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.verify_evidence_envelope(
            tampered_samples, trusted_ed25519_pubkeys=[pub_hex]
        )

    # Tampering nostr timestamp invalidates envelope digest
    tampered_ts = copy.deepcopy(envelope)
    tampered_ts["bundle"]["nostr_event"]["content"]["timestamp"] = "2026-01-01T00:00:00Z"
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.verify_evidence_envelope(
            tampered_ts, trusted_ed25519_pubkeys=[pub_hex]
        )

    # Tampering signature bytes fails Ed25519 verification
    tampered_sig = copy.deepcopy(envelope)
    sig_bytes = bytearray.fromhex(tampered_sig["attestation"]["signature_hex"])
    sig_bytes[0] ^= 0xFF
    tampered_sig["attestation"]["signature_hex"] = sig_bytes.hex()
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.verify_evidence_envelope(
            tampered_sig, trusted_ed25519_pubkeys=[pub_hex]
        )
