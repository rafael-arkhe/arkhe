"""Unit and API tests for EIP-4361 checks in catedral_os_agent_v84.SIWEVerifier."""

from __future__ import annotations

import importlib.util
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import pytest
from eth_account import Account
from eth_account.messages import encode_defunct


def _load_agent_module():
    module_path = (
        Path(__file__).resolve().parent.parent / "arkhe-monorepo" / "catedral_os_agent_v84.py"
    )
    spec = importlib.util.spec_from_file_location("catedral_os_agent_v84", module_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


agent_mod = _load_agent_module()
NonceStore = agent_mod.NonceStore
SIWEVerifier = agent_mod.SIWEVerifier
CatedralOSAgent = agent_mod.CatedralOSAgent


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _build_message(
    domain: str,
    address: str,
    uri: str,
    nonce: str,
    issued_at: Optional[str] = None,
    expiration_time: Optional[str] = None,
    not_before: Optional[str] = None,
    chain_id: int = 999,
) -> str:
    now_str = issued_at if issued_at is not None else _iso(datetime.now(timezone.utc))
    lines = [
        f"{domain} wants you to sign in with your Ethereum account:",
        address,
        "",
        "Sign in with Ethereum to Catedral OS.",
        "",
        f"URI: {uri}",
        "Version: 1",
        f"Chain ID: {chain_id}",
        f"Nonce: {nonce}",
        f"Issued At: {now_str}",
    ]
    if expiration_time is not None:
        lines.append(f"Expiration Time: {expiration_time}")
    if not_before is not None:
        lines.append(f"Not Before: {not_before}")
    return "\n".join(lines)


def _sign(account, message: str) -> str:
    return account.sign_message(encode_defunct(text=message)).signature.hex()


class TestSIWEVerifierEIP4361:
    def test_valid_first_time_login_succeeds(self):
        verifier = SIWEVerifier(expected_domain="catedral.arkhe", nonce_ttl=300)
        acct = Account.create()
        nonce = verifier.issue_nonce()
        now = datetime.now(timezone.utc)
        msg = _build_message(
            domain="catedral.arkhe",
            address=acct.address,
            uri="https://catedral.arkhe/login",
            nonce=nonce,
            not_before=_iso(now - timedelta(minutes=1)),
            expiration_time=_iso(now + timedelta(minutes=5)),
        )
        sig = _sign(acct, msg)

        valid, recovered, meta = verifier.verify(msg, sig)
        assert valid is True
        assert recovered.lower() == acct.address.lower()
        assert meta["valid"] is True
        assert meta["domain"] == "catedral.arkhe"
        assert meta["nonce"] == nonce

    def test_replayed_nonce_rejected(self):
        verifier = SIWEVerifier(expected_domain="catedral.arkhe", nonce_ttl=300)
        acct = Account.create()
        nonce = verifier.issue_nonce()
        msg = _build_message(
            domain="catedral.arkhe",
            address=acct.address,
            uri="https://catedral.arkhe/login",
            nonce=nonce,
        )
        sig = _sign(acct, msg)

        ok1, _, _ = verifier.verify(msg, sig)
        assert ok1 is True

        ok2, _, meta2 = verifier.verify(msg, sig)
        assert ok2 is False
        assert meta2["valid"] is False
        assert "nonce" in meta2["error"].lower()

    def test_unknown_client_chosen_nonce_rejected(self):
        verifier = SIWEVerifier(expected_domain="catedral.arkhe", nonce_ttl=300)
        acct = Account.create()
        msg = _build_message(
            domain="catedral.arkhe",
            address=acct.address,
            uri="https://catedral.arkhe/login",
            nonce="clientfabricated123",
        )
        sig = _sign(acct, msg)

        ok, _, meta = verifier.verify(msg, sig)
        assert ok is False
        assert "nonce" in meta["error"].lower()

    def test_expired_nonce_ttl_rejected(self):
        verifier = SIWEVerifier(expected_domain="catedral.arkhe", nonce_ttl=-1)
        acct = Account.create()
        nonce = verifier.issue_nonce()
        msg = _build_message(
            domain="catedral.arkhe",
            address=acct.address,
            uri="https://catedral.arkhe/login",
            nonce=nonce,
        )
        sig = _sign(acct, msg)

        ok, _, meta = verifier.verify(msg, sig)
        assert ok is False
        assert "nonce" in meta["error"].lower()

    def test_expired_expiration_time_rejected(self):
        verifier = SIWEVerifier(expected_domain="catedral.arkhe", nonce_ttl=300)
        acct = Account.create()
        nonce = verifier.issue_nonce()
        past = _iso(datetime.now(timezone.utc) - timedelta(seconds=10))
        msg = _build_message(
            domain="catedral.arkhe",
            address=acct.address,
            uri="https://catedral.arkhe/login",
            nonce=nonce,
            expiration_time=past,
        )
        sig = _sign(acct, msg)

        ok, _, meta = verifier.verify(msg, sig)
        assert ok is False
        assert "expirada" in meta["error"].lower()

    def test_future_not_before_rejected(self):
        verifier = SIWEVerifier(expected_domain="catedral.arkhe", nonce_ttl=300)
        acct = Account.create()
        nonce = verifier.issue_nonce()
        future = _iso(datetime.now(timezone.utc) + timedelta(minutes=5))
        msg = _build_message(
            domain="catedral.arkhe",
            address=acct.address,
            uri="https://catedral.arkhe/login",
            nonce=nonce,
            not_before=future,
        )
        sig = _sign(acct, msg)

        ok, _, meta = verifier.verify(msg, sig)
        assert ok is False
        assert "not before" in meta["error"].lower()

    @pytest.mark.parametrize("bad_ts", ["", "not-a-timestamp", "2026-12-10T12:00:00"])
    def test_malformed_timestamps_fail_closed(self, bad_ts):
        verifier = SIWEVerifier(expected_domain="catedral.arkhe", nonce_ttl=300)
        acct = Account.create()

        n1 = verifier.issue_nonce()
        msg_exp = _build_message(
            domain="catedral.arkhe",
            address=acct.address,
            uri="https://catedral.arkhe/login",
            nonce=n1,
            expiration_time=bad_ts,
        )
        ok_exp, _, meta_exp = verifier.verify(msg_exp, _sign(acct, msg_exp))
        assert ok_exp is False
        assert "expiration time" in meta_exp["error"].lower()

        n2 = verifier.issue_nonce()
        msg_nbf = _build_message(
            domain="catedral.arkhe",
            address=acct.address,
            uri="https://catedral.arkhe/login",
            nonce=n2,
            not_before=bad_ts,
        )
        ok_nbf, _, meta_nbf = verifier.verify(msg_nbf, _sign(acct, msg_nbf))
        assert ok_nbf is False
        assert "not before" in meta_nbf["error"].lower()

    def test_foreign_header_domain_rejected(self):
        verifier = SIWEVerifier(expected_domain="catedral.arkhe", nonce_ttl=300)
        acct = Account.create()
        nonce = verifier.issue_nonce()
        msg = _build_message(
            domain="evil.example",
            address=acct.address,
            uri="https://evil.example/login",
            nonce=nonce,
        )
        sig = _sign(acct, msg)

        ok, _, meta = verifier.verify(msg, sig)
        assert ok is False
        assert "domínio" in meta["error"].lower()

    def test_foreign_uri_host_rejected(self):
        verifier = SIWEVerifier(expected_domain="catedral.arkhe", nonce_ttl=300)
        acct = Account.create()
        nonce = verifier.issue_nonce()
        msg = _build_message(
            domain="catedral.arkhe",
            address=acct.address,
            uri="https://evil.example/login",
            nonce=nonce,
        )
        sig = _sign(acct, msg)

        ok, _, meta = verifier.verify(msg, sig)
        assert ok is False
        assert "uri" in meta["error"].lower()

    def test_forged_signature_rejected(self):
        verifier = SIWEVerifier(expected_domain="catedral.arkhe", nonce_ttl=300)
        victim = Account.create()
        attacker = Account.create()
        nonce = verifier.issue_nonce()
        msg = _build_message(
            domain="catedral.arkhe",
            address=victim.address,
            uri="https://catedral.arkhe/login",
            nonce=nonce,
        )
        sig = _sign(attacker, msg)

        ok, _, meta = verifier.verify(msg, sig)
        assert ok is False
        assert "forjada" in meta["error"].lower()

    def test_missing_eth_account_fails_closed(self, monkeypatch):
        verifier = SIWEVerifier(expected_domain="catedral.arkhe", nonce_ttl=300)
        acct = Account.create()
        nonce = verifier.issue_nonce()
        msg = _build_message(
            domain="catedral.arkhe",
            address=acct.address,
            uri="https://catedral.arkhe/login",
            nonce=nonce,
        )
        sig = _sign(acct, msg)

        monkeypatch.setattr(agent_mod, "HAS_ETH_ACCOUNT", False)
        ok, _, meta = verifier.verify(msg, sig)
        assert ok is False
        assert "eth_account" in meta["error"].lower()

    def test_concurrent_replay_allows_only_one_success(self):
        verifier = SIWEVerifier(expected_domain="catedral.arkhe", nonce_ttl=300)
        acct = Account.create()
        nonce = verifier.issue_nonce()
        msg = _build_message(
            domain="catedral.arkhe",
            address=acct.address,
            uri="https://catedral.arkhe/login",
            nonce=nonce,
        )
        sig = _sign(acct, msg)

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: verifier.verify(msg, sig)[0], range(8)))

        assert results.count(True) == 1
        assert results.count(False) == 7

    def test_nonce_store_evicts_expired_entries(self):
        store = NonceStore(ttl=0, cleanup_interval=0.0)
        store.issue("old1")
        store.issue("old2")
        # Force timestamps in the past
        for k in list(store._seen.keys()):
            store._seen[k] -= 10.0
        store.issue("fresh")
        assert "old1" not in store._seen
        assert "old2" not in store._seen
        assert "fresh" in store._seen


class TestCatedralOSAgentAndFlaskSIWE:
    def test_agent_config_and_env_propagation(self, tmp_path, monkeypatch):
        state_file = str(tmp_path / "tgn_state.json")
        agent_cfg = CatedralOSAgent(
            {
                "state_file": state_file,
                "siwe_domain": "app.catedral.local",
                "siwe_nonce_ttl": 120,
            }
        )
        assert agent_cfg.siwe.expected_domain == "app.catedral.local"
        assert agent_cfg.siwe.nonce_store.ttl == 120

        monkeypatch.setenv("SIWE_DOMAIN", "env.catedral.local")
        agent_env = CatedralOSAgent({"state_file": str(tmp_path / "tgn_state_env.json")})
        assert agent_env.siwe.expected_domain == "env.catedral.local"

    def test_flask_siwe_nonce_and_verify_endpoints(self, tmp_path, monkeypatch):
        assert agent_mod.HAS_FLASK is True
        test_agent = CatedralOSAgent(
            {
                "state_file": str(tmp_path / "flask_state.json"),
                "siwe_domain": "catedral.arkhe",
                "siwe_nonce_ttl": 300,
            }
        )
        monkeypatch.setattr(agent_mod, "agent", test_agent)

        client = agent_mod.app.test_client()
        token = client.get("/api/login").get_json()["token"]
        headers = {"Authorization": f"Bearer {token}"}

        # 1. Obtain server-issued nonce
        nonce_resp = client.get("/siwe/nonce", headers=headers)
        assert nonce_resp.status_code == 200
        nonce_data = nonce_resp.get_json()
        assert nonce_data["domain"] == "catedral.arkhe"
        nonce = nonce_data["nonce"]

        # 2. Valid first-time login returns 200
        acct = Account.create()
        msg = _build_message(
            domain="catedral.arkhe",
            address=acct.address,
            uri="https://catedral.arkhe/login",
            nonce=nonce,
        )
        sig = _sign(acct, msg)
        ok_resp = client.post(
            "/siwe/verify", json={"message": msg, "signature": sig}, headers=headers
        )
        assert ok_resp.status_code == 200
        assert ok_resp.get_json()["valid"] is True

        # 3. Replay returns 401
        replay_resp = client.post(
            "/siwe/verify", json={"message": msg, "signature": sig}, headers=headers
        )
        assert replay_resp.status_code == 401
        assert replay_resp.get_json()["valid"] is False

        # 4. Foreign domain returns 401
        nonce2 = client.get("/siwe/nonce", headers=headers).get_json()["nonce"]
        evil_msg = _build_message(
            domain="evil.example",
            address=acct.address,
            uri="https://evil.example/login",
            nonce=nonce2,
        )
        evil_resp = client.post(
            "/siwe/verify",
            json={"message": evil_msg, "signature": _sign(acct, evil_msg)},
            headers=headers,
        )
        assert evil_resp.status_code == 401
        assert evil_resp.get_json()["valid"] is False

        # 5. Missing fields returns 400
        bad_resp = client.post("/siwe/verify", json={}, headers=headers)
        assert bad_resp.status_code == 400
