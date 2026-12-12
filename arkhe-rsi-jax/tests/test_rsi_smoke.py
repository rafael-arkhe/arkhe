"""Deterministic CPU smoke tests for arkhe_rsi_v3_1 and arkhe_rsi_v3_3."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import jax.numpy as jnp
from jax import random
import numpy as np
import pytest

RSI_DIR = Path(__file__).resolve().parents[1]
if str(RSI_DIR) not in sys.path:
    sys.path.insert(0, str(RSI_DIR))

import arkhe_rsi_v3_1 as v31
import arkhe_rsi_v3_3 as v33
import rsi_evidence


@pytest.mark.parametrize("mod,grad_key", [(v31, "global_norm"), (v33, "grad_norm")])
@pytest.mark.parametrize("mode", ["sharp", "explore"])
def test_short_step_smoke_finite_metrics_and_trends(mod, grad_key, mode):
    """Run deterministic short-step CPU smoke training and assert finite metrics & trends."""
    root_key = random.PRNGKey(42)
    k_init, k_train, k_eval = random.split(root_key, 3)
    state = mod.RSIState(dim=16, key=k_init)

    kwargs = dict(
        steps=18,
        lr=0.05,
        mode=mode,
        optimizer="adam",
        n_samples=8,
        eval_key=k_eval,
        warmup_steps=2,
    )
    hist = mod.train(state, k_train, **kwargs)

    assert hist["aborted"] is False, f"Unexpected abort: {hist['abort_reason']}"
    assert len(hist["S"]) == 18

    for metric_name in ("S", "P", "V", "F", "eff_rank", "loss", grad_key):
        arr = np.asarray(hist[metric_name], dtype=np.float64)
        assert arr.shape == (18,), f"Unexpected length for {metric_name}"
        assert np.all(np.isfinite(arr)), f"Non-finite values in {metric_name}"

    # Bounds checks on density matrix quantities
    S = np.asarray(hist["S"], dtype=np.float64)
    P = np.asarray(hist["P"], dtype=np.float64)
    assert np.all(S >= -1e-6)
    assert np.all((P > 0.0) & (P <= 1.0 + 1e-5))

    # Expected directional trends
    if mode == "sharp":
        assert S[-1] < S[0], f"Expected entropy S to decrease in sharp mode: {S[0]:.4f} -> {S[-1]:.4f}"
        assert P[-1] > P[0], f"Expected purity P to increase in sharp mode: {P[0]:.4f} -> {P[-1]:.4f}"
    else:
        if mod is v33:
            assert P[-1] < P[0], f"Expected purity P to decrease in v3.3 explore mode: {P[0]:.4f} -> {P[-1]:.4f}"
            assert hist["eff_rank"][-1] > hist["eff_rank"][0]
        else:
            assert S[-1] > S[0], f"Expected entropy S to increase in v3.1 explore mode: {S[0]:.4f} -> {S[-1]:.4f}"


@pytest.mark.parametrize("mode", ["sharp", "explore"])
def test_v3_3_deterministic_replay(mode):
    """Repeated runs with the same seed must produce bit-identical trajectories."""
    def _run():
        root = random.PRNGKey(1337)
        k_init, k_train, k_eval = random.split(root, 3)
        st = v33.RSIState(dim=16, key=k_init)
        return v33.train(st, k_train, steps=6, lr=0.02, mode=mode, n_samples=8, eval_key=k_eval)

    h1 = _run()
    h2 = _run()
    for key in ("S", "P", "eff_rank", "loss", "grad_norm"):
        assert np.array_equal(np.asarray(h1[key]), np.asarray(h2[key]))


@pytest.mark.parametrize(
    "script,expected_version",
    [
        ("arkhe_rsi_v3_1.py", "RSI-v3.1"),
        ("arkhe_rsi_v3_3.py", "RSI-v3.3"),
    ],
)
def test_cli_emits_valid_canonical_evidence_bundle(tmp_path, script, expected_version):
    """CLI --no-plot --nostr --evidence-out writes a schema-valid canonical evidence bundle."""
    evidence_path = tmp_path / f"{Path(script).stem}_evidence.json"
    cmd = [
        sys.executable,
        str(RSI_DIR / script),
        "--mode",
        "sharp",
        "--steps",
        "5",
        "--dim",
        "16",
        "--ensemble",
        "8",
        "--seed",
        "42",
        "--no-plot",
        "--nostr",
        "--output",
        str(tmp_path),
        "--evidence-out",
        str(evidence_path),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    assert "COMPLETO" in res.stdout
    assert evidence_path.exists()

    bundle = rsi_evidence.load_and_validate_evidence_file(evidence_path)
    assert bundle["schema_version"] == rsi_evidence.SCHEMA_VERSION
    assert bundle["script_version"] == expected_version
    assert len(bundle["steps"]) == 5
    assert bundle["nostr_event"]["kind"] == 39000
    assert (
        bundle["nostr_event"]["content"]["accumulator_hash"]
        == bundle["final_accumulator_hash"]
    )


def test_cli_emits_valid_signed_evidence_envelope(tmp_path):
    """CLI --envelope-out --signing-key-hex emits a verified SignedRsiEvidenceEnvelope."""
    envelope_path = tmp_path / "arkhe_rsi_v3_3_envelope.json"
    seed_hex = "07" * 32
    cmd = [
        sys.executable,
        str(RSI_DIR / "arkhe_rsi_v3_3.py"),
        "--mode",
        "sharp",
        "--steps",
        "4",
        "--dim",
        "16",
        "--ensemble",
        "8",
        "--seed",
        "42",
        "--no-plot",
        "--nostr",
        "--output",
        str(tmp_path),
        "--envelope-out",
        str(envelope_path),
        "--signing-key-hex",
        seed_hex,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    assert "COMPLETO" in res.stdout
    assert envelope_path.exists()

    raw = json.loads(envelope_path.read_text(encoding="utf-8"))
    pub_hex = raw["attestation"]["public_key_hex"]
    verified = rsi_evidence.load_and_verify_envelope_file(
        envelope_path, trusted_ed25519_pubkeys=[pub_hex]
    )
    assert verified["schema_version"] == rsi_evidence.ENVELOPE_SCHEMA_VERSION
    assert len(verified["bundle"]["steps"]) == 4

    cli_verify = subprocess.run(
        [
            sys.executable,
            "-m",
            "rsi_evidence",
            "verify-envelope",
            "--trusted-pubkey",
            pub_hex,
            str(envelope_path),
        ],
        cwd=str(RSI_DIR),
        capture_output=True,
        text=True,
        check=True,
    )
    assert "OK:" in cli_verify.stdout
