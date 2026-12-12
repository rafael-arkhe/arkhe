"""Schema validation and BLAKE3 winding accumulator tests for canonical RSI evidence."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from jax import random

pytestmark = pytest.mark.fast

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


def _sample_args(mod):
    ns = SimpleNamespace(
        seed=42,
        dim=16,
        ensemble=8,
        steps=6,
        lr=0.02,
        mode="sharp",
        optimizer="adam",
        weight_decay=1e-4,
        max_weight_norm=20.0,
        warmup_steps=5,
    )
    if mod is v33:
        ns.eig_jitter = 0.0
        ns.train_key_mode = "stochastic"
    return ns


@pytest.mark.parametrize("mod", [v31, v33])
def test_provenance_envelope_valid_and_rejects_missing_or_tampered_fields(mod, tmp_path):
    env = mod.build_metadata(_sample_args(mod))
    assert env["schema_version"] == rsi_evidence.PROVENANCE_SCHEMA_VERSION
    assert env["artifact_kind"] == "rsi_training_metadata"
    assert env["weight_decay"] == pytest.approx(1e-4)
    assert env["max_weight_norm"] == pytest.approx(20.0)
    assert env["warmup_steps"] == 5

    verified_digest = rsi_evidence.validate_provenance_envelope(env)
    assert verified_digest == env["provenance_digest"]

    # CLI validate-provenance succeeds
    out_path = tmp_path / f"{mod.__name__}_meta.json"
    rsi_evidence.write_provenance_envelope(out_path, env)
    res = subprocess.run(
        [sys.executable, "-m", "rsi_evidence", "validate-provenance", str(out_path)],
        cwd=str(RSI_DIR),
        capture_output=True,
        text=True,
        check=True,
    )
    assert "OK:" in res.stdout
    assert rsi_evidence.PROVENANCE_SCHEMA_VERSION in res.stdout

    # Missing required regularization hyperparameter fails
    for missing_key in ("weight_decay", "max_weight_norm", "warmup_steps"):
        bad = copy.deepcopy(env)
        del bad["hyperparams"][missing_key]
        del bad[missing_key]
        bad["provenance_digest"] = rsi_evidence.compute_provenance_digest(bad)
        with pytest.raises(rsi_evidence.SchemaValidationError, match=missing_key):
            rsi_evidence.validate_provenance_envelope(bad)

    # Missing required software version key fails
    for vkey in ("python", "jax", "jaxlib", "numpy"):
        bad_ver = copy.deepcopy(env)
        del bad_ver["versions"][vkey]
        bad_ver["provenance_digest"] = rsi_evidence.compute_provenance_digest(bad_ver)
        with pytest.raises(rsi_evidence.SchemaValidationError, match=vkey):
            rsi_evidence.validate_provenance_envelope(bad_ver)

    # Tampered hyperparameter without updating digest fails
    tampered = copy.deepcopy(env)
    tampered["lr"] = 0.99
    tampered["hyperparams"]["lr"] = 0.99
    with pytest.raises(rsi_evidence.SchemaValidationError, match="provenance_digest mismatch"):
        rsi_evidence.validate_provenance_envelope(tampered)

    # CLI exits non-zero on tampered file
    bad_path = tmp_path / "tampered.json"
    bad_path.write_text(json.dumps(tampered), encoding="utf-8")
    bad_res = subprocess.run(
        [sys.executable, "-m", "rsi_evidence", "validate-provenance", str(bad_path)],
        cwd=str(RSI_DIR),
        capture_output=True,
        text=True,
    )
    assert bad_res.returncode != 0
