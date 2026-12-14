"""Fail-closed verification tests for rsi_evidence trusted_pubkeys enforcement."""

from __future__ import annotations

import copy
import functools
import sys
from pathlib import Path

import pytest
from jax import random

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import arkhe_rsi_v3_3 as v33  # noqa: E402
import rsi_evidence  # noqa: E402

TEST_NOSTR_PRIVKEY_HEX = "11" * 32
TEST_NOSTR_PUBKEY_HEX = rsi_evidence.bip340_pubkey_from_seckey(TEST_NOSTR_PRIVKEY_HEX)


@functools.lru_cache(maxsize=1)
def _build_cached_sample_bundle() -> dict:
    root = random.PRNGKey(42)
    k_init, k_train, k_eval, k_nostr = random.split(root, 4)
    state = v33.RSIState(dim=16, key=k_init)
    hist = v33.train(
        state,
        k_train,
        steps=2,
        lr=0.02,
        mode="sharp",
        n_samples=8,
        eval_key=k_eval,
    )
    final = hist["states"][-1]
    nostr_ev = v33.prepare_nostr_event(
        final,
        k_nostr,
        n_samples=8,
        mode="sharp",
        private_key_hex=TEST_NOSTR_PRIVKEY_HEX,
        created_at=1770000100,
    )
    return rsi_evidence.build_evidence_bundle(
        initial_state=state,
        hist=hist,
        script_version=v33.SCRIPT_VERSION,
        mode="sharp",
        optimizer="adam",
        dim=16,
        n_samples=8,
        seed=42,
        nostr_event=nostr_ev,
        nostr_private_key_hex=TEST_NOSTR_PRIVKEY_HEX,
        created_at=1770000100,
        aux_rand=bytes(32),
    )


def _sample_bundle() -> dict:
    return copy.deepcopy(_build_cached_sample_bundle())


def test_validate_evidence_bundle_requires_trusted_pubkeys_by_default() -> None:
    bundle = _sample_bundle()
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_info:
        rsi_evidence.validate_evidence_bundle(bundle)
    assert exc_info.value.reason == "missing_trusted_pubkeys"


def test_validate_evidence_bundle_rust_requires_trusted_pubkeys_by_default() -> None:
    bundle = _sample_bundle()
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_info:
        rsi_evidence.validate_evidence_bundle_rust(bundle)
    assert exc_info.value.reason == "missing_trusted_pubkeys"


def test_validate_evidence_bundle_rejects_empty_and_ephemeral_pubkeys() -> None:
    bundle = _sample_bundle()
    signer_pubkey = bundle["nostr_event"]["pubkey"]

    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(bundle, trusted_pubkeys=[])

    # Ephemeral / untrusted pubkey allowlist must reject the bundle
    wrong_pubkey = "0" * 64 if signer_pubkey != "0" * 64 else "1" * 64
    with pytest.raises(rsi_evidence.SchemaValidationError):
        rsi_evidence.validate_evidence_bundle(
            bundle, trusted_pubkeys=[wrong_pubkey], verify_with_rust=False
        )

    # Pinned pubkey succeeds
    verified = rsi_evidence.validate_evidence_bundle(
        bundle, trusted_pubkeys=[signer_pubkey], verify_with_rust=False
    )
    assert verified == bundle["final_accumulator_hash"]


def test_validate_evidence_bundle_allows_explicit_lab_opt_in() -> None:
    bundle = copy.deepcopy(_sample_bundle())
    verified = rsi_evidence.validate_evidence_bundle(
        bundle, allow_untrusted_pubkeys=True, verify_with_rust=False
    )
    assert verified == bundle["final_accumulator_hash"]


def test_validate_evidence_bundle_rust_propagates_revoked_pubkeys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bundle = _sample_bundle()
    signer_pubkey = bundle["nostr_event"]["pubkey"]
    monkeypatch.setattr(rsi_evidence, "_arkhe_ann_py", None)

    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_revoked:
        rsi_evidence.validate_evidence_bundle_rust(
            bundle,
            trusted_pubkeys=[signer_pubkey],
            revoked_pubkeys=[signer_pubkey],
        )
    assert exc_revoked.value.reason == "revoked_nostr_pubkey"

    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_unavail:
        rsi_evidence.validate_evidence_bundle_rust(
            bundle,
            trusted_pubkeys=[signer_pubkey],
        )
    assert exc_unavail.value.reason == "rust_verifier_unavailable"


def test_validate_rsi_artifacts_cli_enforces_trusted_pubkey(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import json

    import validate_rsi_artifacts

    bundle = _sample_bundle()
    signer_pubkey = bundle["nostr_event"]["pubkey"]
    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir(parents=True)
    (ev_dir / "sample_evidence.json").write_text(json.dumps(bundle), encoding="utf-8")

    rc_missing = validate_rsi_artifacts.main(["--artifact-dir", str(tmp_path)])
    captured = capsys.readouterr()
    assert rc_missing == 1
    assert "trusted_pubkeys allowlist is required" in captured.err

    rc_ok = validate_rsi_artifacts.main(
        ["--artifact-dir", str(tmp_path), "--trusted-pubkey", signer_pubkey]
    )
    assert rc_ok == 0
