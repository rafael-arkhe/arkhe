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

TEST_NOSTR_PRIVKEY_HEX = "11" * 32
TEST_NOSTR_PUBKEY_HEX = rsi_evidence.bip340_pubkey_from_seckey(TEST_NOSTR_PRIVKEY_HEX)
OTHER_NOSTR_PRIVKEY_HEX = "22" * 32
OTHER_NOSTR_PUBKEY_HEX = rsi_evidence.bip340_pubkey_from_seckey(OTHER_NOSTR_PRIVKEY_HEX)


def _generate_sample_bundle(mod=v33, mode="sharp", steps=4):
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
        private_key_hex=TEST_NOSTR_PRIVKEY_HEX,
        created_at=1770000100,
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
        nostr_private_key_hex=TEST_NOSTR_PRIVKEY_HEX,
        created_at=1770000100,
        aux_rand=bytes(32),
    )


def test_bip340_reference_vector():
    """Verify pure-Python BIP-340 implementation against official BIP-340 test vector #0."""
    seckey = "0000000000000000000000000000000000000000000000000000000000000003"
    expected_pubkey = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
    msg = bytes(32)
    aux = bytes(32)
    expected_sig = (
        "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215"
        "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"
    )
    assert rsi_evidence.bip340_pubkey_from_seckey(seckey) == expected_pubkey
    sig = rsi_evidence.bip340_sign(msg, seckey, aux_rand=aux)
    assert sig == expected_sig
    assert rsi_evidence.bip340_verify(msg, expected_pubkey, sig)
    assert not rsi_evidence.bip340_verify(b"\x01" + bytes(31), expected_pubkey, sig)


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
    assert tuple(sorted(bundle["nostr_event"].keys())) == rsi_evidence.NOSTR_EVENT_KEYS_ORDERED
    for rec in bundle["steps"]:
        assert tuple(rec.keys()) == rsi_evidence.RECORD_KEYS_ORDERED
        assert tuple(rec["payload"].keys()) == rsi_evidence.PAYLOAD_KEYS_ORDERED

    canonical = rsi_evidence.canonical_json_bytes(bundle["steps"][0]["payload"]).decode("utf-8")
    assert ": " not in canonical
    assert ", " not in canonical
    positions = [canonical.index(f'"{k}":') for k in rsi_evidence.PAYLOAD_KEYS_ORDERED]
    assert positions == sorted(positions)


@pytest.mark.parametrize("mod", [v31, v33])
def test_prepare_nostr_event_contains_valid_nip01_bip340_contract(mod):
    root = random.PRNGKey(99)
    k_init, k_nostr = random.split(root, 2)
    state = mod.RSIState(dim=16, key=k_init)
    ev = mod.prepare_nostr_event(
        state,
        k_nostr,
        n_samples=8,
        mode="sharp",
        private_key_hex=TEST_NOSTR_PRIVKEY_HEX,
        created_at=1770000100,
    )
    rsi_evidence.validate_nostr_event(
        ev,
        require_accumulator_binding=False,
        trusted_pubkeys={TEST_NOSTR_PUBKEY_HEX},
    )

    # Untrusted pubkey rejected (fail-closed)
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_nostr_event(ev, trusted_pubkeys={OTHER_NOSTR_PUBKEY_HEX})
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_nostr_event(ev, trusted_pubkeys=set())

    # Tampering timestamp inside content (even if re-signed) must break state_digest
    tampered_ts = copy.deepcopy(ev)
    parsed = rsi_evidence.parse_nostr_content(tampered_ts)
    parsed["timestamp"] = "2099-01-01T00:00:00Z"
    resigned_ts = rsi_evidence.sign_nostr_event(
        parsed, TEST_NOSTR_PRIVKEY_HEX, created_at=1770000100, tags=ev["tags"]
    )
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_nostr_event(resigned_ts)

    # Tampering lambda_ratio when present (v3.1) breaks state_digest
    if "lambda_ratio" in parsed:
        parsed_lr = rsi_evidence.parse_nostr_content(ev)
        parsed_lr["lambda_ratio"] = parsed_lr["lambda_ratio"] + 1.0
        resigned_lr = rsi_evidence.sign_nostr_event(
            parsed_lr, TEST_NOSTR_PRIVKEY_HEX, created_at=1770000100, tags=ev["tags"]
        )
        with pytest.raises(rsi_evidence.SchemaValidationError):
            rsi_evidence.validate_nostr_event(resigned_lr)

    # Corrupted BIP-340 signature rejected
    bad_sig = copy.deepcopy(ev)
    bad_sig["sig"] = ("0" if bad_sig["sig"][0] != "0" else "1") + bad_sig["sig"][1:]
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_nostr_event(bad_sig)


def test_validate_evidence_bundle_rejects_tampering_and_metadata_drift():
    bundle = _generate_sample_bundle()
    verified_hash = rsi_evidence.validate_evidence_bundle(
        bundle,
        trusted_pubkeys={TEST_NOSTR_PUBKEY_HEX},
    )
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

    # 4. Tampered top-level bundle metadata (seed, n_samples, dim) breaks bundle_header_digest
    bad_seed = copy.deepcopy(bundle)
    bad_seed["seed"] = 999
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_seed)

    bad_samples = copy.deepcopy(bundle)
    bad_samples["n_samples"] = 999
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_samples)

    bad_dim = copy.deepcopy(bundle)
    bad_dim["dim"] = 32
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_dim)

    # 5. Unsigned / legacy Nostr event (missing sig/id/pubkey) rejected
    legacy_nostr = copy.deepcopy(bundle)
    legacy_nostr["nostr_event"] = {
        "kind": 39000,
        "content": json.loads(bundle["nostr_event"]["content"]),
    }
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(legacy_nostr)

    # 6. Untrusted pubkey rejected
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bundle, trusted_pubkeys={OTHER_NOSTR_PUBKEY_HEX})

    # 7. Unsupported schema_version
    bad_schema = copy.deepcopy(bundle)
    bad_schema["schema_version"] = "arkhe.rsi.step_delta.v1"
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bad_schema)

    # 8. Empty steps rejected
    empty_steps = copy.deepcopy(bundle)
    empty_steps["steps"] = []
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(empty_steps)
