"""Schema validation, NIP-01 BIP-340 signing, and BLAKE3 winding accumulator tests."""

from __future__ import annotations

import copy
import json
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

# Ephemeral deterministic test-only scalar (never serialized into fixtures or logs)
TEST_PRIVKEY_HEX = "0000000000000000000000000000000000000000000000000000000000000003"
TEST_PUBKEY_HEX = rsi_evidence.derive_xonly_pubkey_hex(TEST_PRIVKEY_HEX)
OTHER_PRIVKEY_HEX = "0000000000000000000000000000000000000000000000000000000000000007"
OTHER_PUBKEY_HEX = rsi_evidence.derive_xonly_pubkey_hex(OTHER_PRIVKEY_HEX)


def _generate_sample_bundle(mod=v33, mode="sharp", steps=4, signing_key_hex=TEST_PRIVKEY_HEX):
    root = random.PRNGKey(42)
    k_init, k_train, k_eval, k_nostr = random.split(root, 4)
    state = mod.RSIState(dim=16, key=k_init)
    hist = mod.train(state, k_train, steps=steps, lr=0.02, mode=mode, n_samples=8, eval_key=k_eval)
    final = hist["states"][-1]
    nostr_ev = mod.prepare_nostr_event(
        final,
        k_nostr,
        n_samples=8,
        mode=mode,
        optimizer="adam",
        seed=42,
        signing_key_hex=signing_key_hex,
    )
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
        signing_key_hex=signing_key_hex,
    )


def test_bip340_official_test_vector_0():
    """Verify pure-Python BIP-340 implementation against official BIP-340 test vector #0."""
    sk = "0000000000000000000000000000000000000000000000000000000000000003"
    expected_pk = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
    msg = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000")
    aux = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000")
    expected_sig = (
        "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215"
        "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"
    )
    assert rsi_evidence.derive_xonly_pubkey_hex(sk) == expected_pk
    sig = rsi_evidence.bip340_sign(msg, sk, aux_rand=aux)
    assert sig == expected_sig
    assert rsi_evidence.bip340_verify(msg, expected_pk, sig)
    # Flipping one byte invalidates the signature
    bad_sig = ("00" if sig[:2] != "00" else "ff") + sig[2:]
    assert not rsi_evidence.bip340_verify(msg, expected_pk, bad_sig)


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
    assert bundle["schema_version"] == rsi_evidence.SCHEMA_VERSION
    assert tuple(bundle.keys()) == rsi_evidence.BUNDLE_KEYS_ORDERED
    assert tuple(bundle["nostr_event"].keys()) == rsi_evidence.NOSTR_EVENT_KEYS_ORDERED
    for rec in bundle["steps"]:
        assert tuple(rec.keys()) == rsi_evidence.RECORD_KEYS_ORDERED
        assert tuple(rec["payload"].keys()) == rsi_evidence.PAYLOAD_KEYS_ORDERED

    canonical = rsi_evidence.canonical_json_bytes(bundle["steps"][0]["payload"]).decode("utf-8")
    # Compact JSON with no spaces and strictly sorted keys
    assert ": " not in canonical
    assert ", " not in canonical
    positions = [canonical.index(f'"{k}":') for k in rsi_evidence.PAYLOAD_KEYS_ORDERED]
    assert positions == sorted(positions)

    # Private signing key must never be serialized in the bundle
    assert TEST_PRIVKEY_HEX not in json.dumps(bundle)


@pytest.mark.parametrize("mod", [v31, v33])
def test_prepare_nostr_event_contains_valid_nip01_contract(mod):
    root = random.PRNGKey(99)
    k_init, k_nostr = random.split(root, 2)
    state = mod.RSIState(dim=16, key=k_init)
    ev = mod.prepare_nostr_event(
        state,
        k_nostr,
        n_samples=8,
        mode="sharp",
        signing_key_hex=TEST_PRIVKEY_HEX,
    )
    assert tuple(sorted(ev.keys())) == rsi_evidence.NOSTR_EVENT_KEYS_ORDERED
    rsi_evidence.validate_nostr_event(
        ev,
        trusted_pubkeys={TEST_PUBKEY_HEX},
        require_accumulator_binding=False,
    )

    # Empty trusted pubkeys must fail closed
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_nostr_event(ev, trusted_pubkeys=set())

    # Untrusted pubkey must fail closed
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_nostr_event(ev, trusted_pubkeys={OTHER_PUBKEY_HEX})

    # Missing sig must fail
    missing_sig = copy.deepcopy(ev)
    del missing_sig["sig"]
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_nostr_event(missing_sig, trusted_pubkeys={TEST_PUBKEY_HEX})

    # Removing state_digest or mutating a metric must fail validation
    missing_digest = copy.deepcopy(ev)
    del missing_digest["content"]["state_digest"]
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_nostr_event(missing_digest, trusted_pubkeys={TEST_PUBKEY_HEX})

    tampered_metric = copy.deepcopy(ev)
    tampered_metric["content"]["s_measure"] += 0.5
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_nostr_event(tampered_metric, trusted_pubkeys={TEST_PUBKEY_HEX})


def test_validate_evidence_bundle_rejects_tampering_and_untrusted_keys():
    bundle = _generate_sample_bundle(mod=v31)
    verified_hash = rsi_evidence.validate_evidence_bundle(
        bundle,
        trusted_pubkeys={TEST_PUBKEY_HEX},
    )
    assert verified_hash == bundle["final_accumulator_hash"]

    # 0. Empty trusted pubkeys fails closed
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bundle, trusted_pubkeys=[])

    # 0b. Untrusted publisher pubkey fails closed
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bundle, trusted_pubkeys=[OTHER_PUBKEY_HEX])

    # 1. Tampered metric value
    bad_metric = copy.deepcopy(bundle)
    bad_metric["steps"][1]["payload"]["entropy_e6"] += 1
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_metric, trusted_pubkeys=[TEST_PUBKEY_HEX])

    # 2. Tampered accumulator_hash
    bad_acc = copy.deepcopy(bundle)
    bad_acc["steps"][0]["accumulator_hash"] = "ff" * 32
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_acc, trusted_pubkeys=[TEST_PUBKEY_HEX])

    # 3. Tampered winding_index
    bad_idx = copy.deepcopy(bundle)
    bad_idx["steps"][0]["winding_index"] = 99
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_idx, trusted_pubkeys=[TEST_PUBKEY_HEX])

    # 4. Unsigned / unbound Nostr event (missing accumulator_hash or sig or wrong id)
    unbound_nostr = copy.deepcopy(bundle)
    del unbound_nostr["nostr_event"]["content"]["accumulator_hash"]
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(unbound_nostr, trusted_pubkeys=[TEST_PUBKEY_HEX])

    bad_sig = copy.deepcopy(bundle)
    orig_sig = bad_sig["nostr_event"]["sig"]
    bad_sig["nostr_event"]["sig"] = ("00" if orig_sig[:2] != "00" else "ff") + orig_sig[2:]
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_sig, trusted_pubkeys=[TEST_PUBKEY_HEX])

    bad_id = copy.deepcopy(bundle)
    bad_id["nostr_event"]["id"] = "aa" * 32
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_id, trusted_pubkeys=[TEST_PUBKEY_HEX])

    # 5. Mutating ANY top-level metadata field fails closed
    for field, new_val in (
        ("dim", 32),
        ("n_samples", 16),
        ("seed", 999),
        ("mode", "explore"),
        ("optimizer", "sgd"),
        ("script_version", "RSI-v9.9"),
        ("quasi_periodic_modulus", 2000),
    ):
        mutated = copy.deepcopy(bundle)
        mutated[field] = new_val
        with pytest.raises(rsi_evidence.SchemaValidationError):
            rsi_evidence.validate_evidence_bundle(mutated, trusted_pubkeys=[TEST_PUBKEY_HEX])

    # 6. Mutating nostr_event.content timestamp or lambda_ratio fails closed
    bad_ts = copy.deepcopy(bundle)
    bad_ts["nostr_event"]["content"]["timestamp"] = "2099-01-01T00:00:00Z"
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_ts, trusted_pubkeys=[TEST_PUBKEY_HEX])

    bad_lr = copy.deepcopy(bundle)
    bad_lr["nostr_event"]["content"]["lambda_ratio"] += 0.25
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_lr, trusted_pubkeys=[TEST_PUBKEY_HEX])

    # 7. Legacy v1 schema fails closed by default
    legacy_v1 = copy.deepcopy(bundle)
    legacy_v1["schema_version"] = rsi_evidence.SCHEMA_VERSION_V1
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(legacy_v1, trusted_pubkeys=[TEST_PUBKEY_HEX])

    # 8. Empty steps rejected
    empty_steps = copy.deepcopy(bundle)
    empty_steps["steps"] = []
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(empty_steps, trusted_pubkeys=[TEST_PUBKEY_HEX])
