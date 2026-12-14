"""Fail-closed verification tests for rsi_evidence trusted_pubkeys enforcement."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from jax import random

RSI_DIR = Path(__file__).resolve().parents[1]
if str(RSI_DIR) not in sys.path:
    sys.path.insert(0, str(RSI_DIR))

import arkhe_rsi_v3_3 as v33  # noqa: E402
import rsi_evidence  # noqa: E402

FIXTURE_PATH = (
    RSI_DIR
    / ".."
    / ".."
    / "arkhe-chain"
    / "p2p"
    / "tests"
    / "fixtures"
    / "rsi_step_delta_v3_3_sharp.json"
)
TRUSTED_PRIVKEY_HEX = "11" * 32
TRUSTED_PUBKEY_HEX = rsi_evidence.bip340_pubkey_from_seckey(TRUSTED_PRIVKEY_HEX)
ALT_PRIVKEY_HEX = "22" * 32
ALT_PUBKEY_HEX = rsi_evidence.bip340_pubkey_from_seckey(ALT_PRIVKEY_HEX)
THIRD_PUBKEY_HEX = rsi_evidence.bip340_pubkey_from_seckey("33" * 32)
FOURTH_PUBKEY_HEX = rsi_evidence.bip340_pubkey_from_seckey("44" * 32)
EPHEMERAL_PRIVKEY = os.urandom(32)


def _sample_bundle() -> dict:
    if FIXTURE_PATH.is_file():
        return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    # Self-contained fallback bundle signed with a known key
    root = random.PRNGKey(42)
    k_init, k_train, k_eval, k_nostr = random.split(root, 4)
    state = v33.RSIState(dim=16, key=k_init)
    _, convergence_bounds = rsi_evidence.select_convergence_bounds_profile("sharp", 8)
    hist = v33.train(
        state,
        k_train,
        steps=2,
        lr=0.02,
        mode="sharp",
        n_samples=8,
        eval_key=k_eval,
    )
    final_state = hist["states"][-1]
    nostr_ev = v33.prepare_nostr_event(
        final_state,
        k_nostr,
        n_samples=8,
        mode="sharp",
        private_key_hex=TRUSTED_PRIVKEY_HEX,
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
        convergence_bounds=convergence_bounds,
        nostr_private_key_hex=TRUSTED_PRIVKEY_HEX,
        created_at=1770000100,
        aux_rand=bytes(32),
    )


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


def test_validate_evidence_bundle_rust_flat_pubkeys_and_revocation(monkeypatch) -> None:
    """validate_evidence_bundle_rust recebe lista plana de chaves hex e respeita revoked_pubkeys."""
    bundle = _sample_bundle()
    signer_pubkey = bundle["nostr_event"]["pubkey"]
    captured: dict[str, object] = {}

    class _FakeRustModule:
        class ConvergenceBounds:
            def __init__(self, *args):
                self.args = args

        @staticmethod
        def verify_rsi_evidence_bundle_json(
            bundle_json, *, trusted_pubkeys=None, policy_ceiling=None, max_grad_norm_fp=0
        ):
            captured["trusted_pubkeys"] = trusted_pubkeys
            return bundle["final_accumulator_hash"]

    monkeypatch.setattr(rsi_evidence, "_arkhe_ann_py", _FakeRustModule)

    verified = rsi_evidence.validate_evidence_bundle(
        bundle,
        trusted_pubkeys=[signer_pubkey, ALT_PUBKEY_HEX],
        revoked_pubkeys=[ALT_PUBKEY_HEX],
        verify_with_rust=True,
    )
    assert verified == bundle["final_accumulator_hash"]
    assert captured["trusted_pubkeys"] == [signer_pubkey]
    assert all(isinstance(pk, str) for pk in captured["trusted_pubkeys"])

    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_revoked:
        rsi_evidence.validate_evidence_bundle_rust(
            bundle,
            trusted_pubkeys=[signer_pubkey, ALT_PUBKEY_HEX],
            revoked_pubkeys=[signer_pubkey],
        )
    assert exc_revoked.value.reason == "revoked_nostr_pubkey"

    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_lab_revoked:
        rsi_evidence.validate_evidence_bundle_rust(
            bundle,
            revoked_pubkeys=[signer_pubkey],
            allow_untrusted_pubkeys=True,
        )
    assert exc_lab_revoked.value.reason == "revoked_nostr_pubkey"


def test_trust_policy_deterministic_precedence(tmp_path: Path) -> None:
    """Precedência: explícito > --trust-store > ARKHE_TRUST_STORE_PATH > ARKHE_TRUSTED_PUBKEYS > lab."""
    store_arg = rsi_evidence.write_trust_store(
        tmp_path / "store_arg.json",
        trusted_pubkeys=[ALT_PUBKEY_HEX],
        revoked_pubkeys=[FOURTH_PUBKEY_HEX],
    )
    store_env = rsi_evidence.write_trust_store(
        tmp_path / "store_env.json",
        trusted_pubkeys=[THIRD_PUBKEY_HEX],
    )
    env = {
        rsi_evidence.ENV_TRUST_STORE_PATH: str(store_env),
        rsi_evidence.ENV_TRUSTED_PUBKEYS: FOURTH_PUBKEY_HEX,
    }

    # 1. Explicit trusted_pubkeys overrides all lower sources
    p_explicit = rsi_evidence.resolve_trust_policy(
        trusted_pubkeys=[TRUSTED_PUBKEY_HEX],
        revoked_pubkeys=[ALT_PUBKEY_HEX],
        trust_store=store_arg,
        env=env,
    )
    assert p_explicit.source == "explicit"
    assert p_explicit.trusted_pubkeys == frozenset({TRUSTED_PUBKEY_HEX})
    assert p_explicit.revoked_pubkeys == frozenset({ALT_PUBKEY_HEX})

    # 2. --trust-store overrides ARKHE_TRUST_STORE_PATH and ARKHE_TRUSTED_PUBKEYS
    p_store_arg = rsi_evidence.resolve_trust_policy(
        trust_store=store_arg,
        revoked_pubkeys=[THIRD_PUBKEY_HEX],
        env=env,
    )
    assert p_store_arg.source == "trust_store_arg"
    assert p_store_arg.trusted_pubkeys == frozenset({ALT_PUBKEY_HEX})
    assert p_store_arg.revoked_pubkeys == frozenset({THIRD_PUBKEY_HEX, FOURTH_PUBKEY_HEX})

    # 3. ARKHE_TRUST_STORE_PATH overrides ARKHE_TRUSTED_PUBKEYS
    p_store_env = rsi_evidence.resolve_trust_policy(env=env)
    assert p_store_env.source == "trust_store_env"
    assert p_store_env.trusted_pubkeys == frozenset({THIRD_PUBKEY_HEX})

    # 4. ARKHE_TRUSTED_PUBKEYS used when no higher source is present
    p_env_keys = rsi_evidence.resolve_trust_policy(
        env={rsi_evidence.ENV_TRUSTED_PUBKEYS: f" {TRUSTED_PUBKEY_HEX} , {ALT_PUBKEY_HEX} "}
    )
    assert p_env_keys.source == "trusted_pubkeys_env"
    assert p_env_keys.trusted_pubkeys == frozenset({TRUSTED_PUBKEY_HEX, ALT_PUBKEY_HEX})

    # 5. Explicit lab opt-in when no source defines keys
    p_lab = rsi_evidence.resolve_trust_policy(allow_untrusted_pubkeys=True, env={})
    assert p_lab.source == "allow_untrusted_lab"
    assert p_lab.trusted_pubkeys is None
    assert p_lab.allow_untrusted_pubkeys is True

    # 6. No source and allow_untrusted_pubkeys=False fails closed
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_missing:
        rsi_evidence.resolve_trust_policy(env={})
    assert exc_missing.value.reason == "missing_trusted_pubkeys"


def test_trust_policy_fail_closed_on_malformed_env_and_trust_store(tmp_path: Path) -> None:
    """Variáveis vazias/malformadas e trust-stores inválidos devem falhar fechado."""
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_empty_env:
        rsi_evidence.resolve_trust_policy(env={rsi_evidence.ENV_TRUSTED_PUBKEYS: ""})
    assert exc_empty_env.value.reason == "empty_trusted_pubkeys"

    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_bad_env:
        rsi_evidence.resolve_trust_policy(env={rsi_evidence.ENV_TRUSTED_PUBKEYS: "not-a-hex-key"})
    assert exc_bad_env.value.reason == "invalid_nostr_pubkey"

    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_trailing_comma:
        rsi_evidence.resolve_trust_policy(
            env={rsi_evidence.ENV_TRUSTED_PUBKEYS: f"{TRUSTED_PUBKEY_HEX},"}
        )
    assert exc_trailing_comma.value.reason == "invalid_nostr_pubkey"

    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_empty_store_env:
        rsi_evidence.resolve_trust_policy(env={rsi_evidence.ENV_TRUST_STORE_PATH: ""})
    assert exc_empty_store_env.value.reason == "invalid_trust_store"

    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_missing_file:
        rsi_evidence.resolve_trust_policy(trust_store=tmp_path / "does_not_exist.json", env={})
    assert exc_missing_file.value.reason == "invalid_trust_store"

    bad_version = tmp_path / "bad_version.json"
    bad_version.write_text(
        json.dumps(
            {"schema_version": "arkhe.rsi.trust_store.v99", "trusted_pubkeys": [TRUSTED_PUBKEY_HEX]}
        ),
        encoding="utf-8",
    )
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_ver:
        rsi_evidence.load_trust_store(bad_version)
    assert exc_ver.value.reason == "unsupported_trust_store_schema_version"

    empty_list = tmp_path / "empty_list.json"
    empty_list.write_text(
        json.dumps(
            {"schema_version": rsi_evidence.TRUST_STORE_SCHEMA_VERSION, "trusted_pubkeys": []}
        ),
        encoding="utf-8",
    )
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_empty_list:
        rsi_evidence.load_trust_store(empty_list)
    assert exc_empty_list.value.reason == "empty_trusted_pubkeys"

    bad_key = tmp_path / "bad_key.json"
    bad_key.write_text(
        json.dumps(
            {
                "schema_version": rsi_evidence.TRUST_STORE_SCHEMA_VERSION,
                "trusted_pubkeys": ["zzzz"],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_bad_key:
        rsi_evidence.load_trust_store(bad_key)
    assert exc_bad_key.value.reason == "invalid_nostr_pubkey"

    unknown_field = tmp_path / "unknown_field.json"
    unknown_field.write_text(
        json.dumps(
            {
                "schema_version": rsi_evidence.TRUST_STORE_SCHEMA_VERSION,
                "trusted_pubkeys": [TRUSTED_PUBKEY_HEX],
                "unexpected": True,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_unknown:
        rsi_evidence.load_trust_store(unknown_field)
    assert exc_unknown.value.reason == "invalid_trust_store"


def test_cli_parity_rsi_evidence_and_validate_rsi_artifacts(tmp_path: Path) -> None:
    """Ambas as CLIs compartilham o mesmo trust-store, rejeitam chaves ausentes/revogadas e suportam perfil lab."""
    bundle = _sample_bundle()
    signer_pubkey = bundle["nostr_event"]["pubkey"]
    artifact_dir = tmp_path / "artifacts"
    ev_dir = artifact_dir / "evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)
    ev_path = ev_dir / "sample_evidence.json"
    rsi_evidence.write_evidence_bundle(ev_path, bundle, trusted_pubkeys=[signer_pubkey])

    valid_store = rsi_evidence.write_trust_store(
        tmp_path / "trust_store_valid.json",
        trusted_pubkeys=[signer_pubkey],
    )
    revoked_store = rsi_evidence.write_trust_store(
        tmp_path / "trust_store_revoked.json",
        trusted_pubkeys=[signer_pubkey],
        revoked_pubkeys=[signer_pubkey],
    )

    clean_env = {
        k: v
        for k, v in os.environ.items()
        if k not in (rsi_evidence.ENV_TRUST_STORE_PATH, rsi_evidence.ENV_TRUSTED_PUBKEYS)
    }
    clean_env["JAX_PLATFORMS"] = "cpu"

    # 1. Fail closed without trust policy on both CLIs
    r_ev_fail = subprocess.run(
        [sys.executable, "-m", "rsi_evidence", "validate", str(ev_path)],
        cwd=str(RSI_DIR),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_ev_fail.returncode != 0
    assert "missing_trusted_pubkeys" in r_ev_fail.stderr

    r_art_fail = subprocess.run(
        [
            sys.executable,
            str(RSI_DIR / "validate_rsi_artifacts.py"),
            "--artifact-dir",
            str(artifact_dir),
        ],
        cwd=str(RSI_DIR),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_art_fail.returncode != 0
    assert "trusted_pubkeys" in r_art_fail.stderr

    # 2. Succeed with shared --trust-store and ARKHE_TRUST_STORE_PATH on both CLIs
    r_ev_store = subprocess.run(
        [
            sys.executable,
            "-m",
            "rsi_evidence",
            "validate",
            "--trust-store",
            str(valid_store),
            str(ev_path),
        ],
        cwd=str(RSI_DIR),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_ev_store.returncode == 0, r_ev_store.stderr
    assert "OK:" in r_ev_store.stdout

    env_with_store = dict(clean_env)
    env_with_store[rsi_evidence.ENV_TRUST_STORE_PATH] = str(valid_store)
    r_art_env = subprocess.run(
        [
            sys.executable,
            str(RSI_DIR / "validate_rsi_artifacts.py"),
            "--artifact-dir",
            str(artifact_dir),
        ],
        cwd=str(RSI_DIR),
        env=env_with_store,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_art_env.returncode == 0, r_art_env.stderr
    assert "ok: artefatos RSI validados" in r_art_env.stdout

    # 3. Reject revoked pubkey with non-zero exit code on both CLIs
    r_ev_rev = subprocess.run(
        [
            sys.executable,
            "-m",
            "rsi_evidence",
            "validate",
            "--trust-store",
            str(revoked_store),
            str(ev_path),
        ],
        cwd=str(RSI_DIR),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_ev_rev.returncode != 0
    assert "revoked_nostr_pubkey" in r_ev_rev.stderr

    r_art_rev = subprocess.run(
        [
            sys.executable,
            str(RSI_DIR / "validate_rsi_artifacts.py"),
            "--artifact-dir",
            str(artifact_dir),
            "--trust-store",
            str(revoked_store),
        ],
        cwd=str(RSI_DIR),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_art_rev.returncode != 0
    assert "Revoked" in r_art_rev.stderr

    # 4. Lab profile --allow-untrusted-pubkeys succeeds with explicit warning on stderr
    r_ev_lab = subprocess.run(
        [
            sys.executable,
            "-m",
            "rsi_evidence",
            "validate",
            "--allow-untrusted-pubkeys",
            str(ev_path),
        ],
        cwd=str(RSI_DIR),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_ev_lab.returncode == 0, r_ev_lab.stderr
    assert "AVISO [perfil-laboratorio]" in r_ev_lab.stderr

    r_art_lab = subprocess.run(
        [
            sys.executable,
            str(RSI_DIR / "validate_rsi_artifacts.py"),
            "--artifact-dir",
            str(artifact_dir),
            "--allow-untrusted-pubkeys",
        ],
        cwd=str(RSI_DIR),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_art_lab.returncode == 0, r_art_lab.stderr
    assert "AVISO [perfil-laboratorio]" in r_art_lab.stderr


def test_resolve_trust_policy_from_args_emits_warning_only_for_lab_mode(capsys) -> None:
    args_lab = SimpleNamespace(
        trusted_pubkey=None,
        revoked_pubkey=None,
        trust_store=None,
        allow_untrusted_pubkeys=True,
    )
    policy = rsi_evidence.resolve_trust_policy_from_args(args_lab, env={})
    assert policy.allow_untrusted_pubkeys is True
    assert "AVISO [perfil-laboratorio]" in capsys.readouterr().err

    args_pinned = SimpleNamespace(
        trusted_pubkey=[TRUSTED_PUBKEY_HEX],
        revoked_pubkey=None,
        trust_store=None,
        allow_untrusted_pubkeys=False,
    )
    policy_pinned = rsi_evidence.resolve_trust_policy_from_args(args_pinned, env={})
    assert policy_pinned.trusted_pubkeys == frozenset({TRUSTED_PUBKEY_HEX})
    assert capsys.readouterr().err == ""
