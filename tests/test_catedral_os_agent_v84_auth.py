"""Tests for POST /api/login authentication and expiring HMAC-SHA256 tokens
in arkhe-monorepo/catedral_os_agent_v84.py.
"""

import base64
import importlib.util
import json
import logging
from pathlib import Path
from types import SimpleNamespace

import pytest

MODULE_PATH = Path(__file__).resolve().parent.parent / "arkhe-monorepo" / "catedral_os_agent_v84.py"


def _load_v84_module():
    spec = importlib.util.spec_from_file_location("catedral_os_agent_v84", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def v84():
    return _load_v84_module()


class _StubAgent:
    """Minimal agent stub so all seven protected routes return HTTP 200 when authorized."""

    def __init__(self):
        self.percolation = SimpleNamespace(
            state=SimpleNamespace(
                phi_c=0.85,
                phi_critical=0.57735,
                giant_component_size=10,
                total_nodes=12,
                is_awake=True,
                fragmentation_risk=0.05,
                phase="SUPERCRITICAL",
                percolation_probability=0.92,
            )
        )

    def get_status(self):
        return {"phi_c": 0.85, "phase": "SUPERCRITICAL"}

    def update_coherence(self, text):
        return {"phi_c": 0.86, "text_len": len(text)}

    def recover_transaction(self, tx_hash, private_key, chain_id):
        return {"recovered": True, "tx_hash": tx_hash, "chain_id": chain_id}

    def verify_siwe(self, message, signature):
        return {"valid": True}

    def submit_trustgraph_proof(self, proof_data, proof):
        return 1

    def verify_trustgraph_proof(self, proof_id):
        return True


@pytest.fixture()
def client(v84, monkeypatch):
    monkeypatch.setenv("CATEDRAL_API_SECRET", "test-signing-secret-0123456789abcdef")
    monkeypatch.setenv("CATEDRAL_API_USER", "operator")
    monkeypatch.setenv("CATEDRAL_API_PASSWORD", "super-secret-passphrase")
    monkeypatch.delenv("CATHEDRAL_ADMIN", raising=False)
    monkeypatch.delenv("CATHEDRAL_PASS", raising=False)
    monkeypatch.delenv("CATEDRAL_TOKEN_TTL_SECONDS", raising=False)
    monkeypatch.setattr(v84, "agent", _StubAgent())
    v84.app.config["TESTING"] = True
    return v84.app.test_client()


def _basic_header(user: str, password: str) -> dict:
    raw = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return {"Authorization": f"Basic {raw}"}


def _decode_token_payload(token: str) -> dict:
    payload_b64, _ = token.split(".", 1)
    padding = "=" * (-len(payload_b64) % 4)
    return json.loads(base64.urlsafe_b64decode(payload_b64 + padding).decode("utf-8"))


PROTECTED_ENDPOINTS = [
    ("GET", "/status", None),
    ("POST", "/update", {"text": "coherence check"}),
    ("POST", "/recover", {"tx_hash": "0xabc", "private_key": "0x123"}),
    ("POST", "/siwe/verify", {"message": "msg", "signature": "0xsig"}),
    ("POST", "/trustgraph/submit", {"data": {"k": "v"}, "proof": "deadbeef"}),
    ("GET", "/trustgraph/verify/1", None),
    ("GET", "/percolation", None),
]


def test_health_is_unauthenticated_and_safe(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["status"] == "healthy"
    assert "token" not in body
    assert "secret" not in str(body).lower()
    assert "password" not in str(body).lower()


def test_get_login_returns_405_and_no_token(client):
    resp = client.get("/api/login")
    assert resp.status_code == 405
    assert b"token" not in resp.data


@pytest.mark.parametrize(
    "missing_env",
    [
        ("CATEDRAL_API_SECRET", None),
        ("CATEDRAL_API_SECRET", ""),
        ("CATEDRAL_API_SECRET", "   "),
        ("CATEDRAL_API_PASSWORD", None),
        ("CATEDRAL_API_PASSWORD", ""),
        ("CATEDRAL_API_PASSWORD", "   "),
    ],
)
def test_login_fails_closed_when_unconfigured(client, monkeypatch, missing_env):
    key, value = missing_env
    if value is None:
        monkeypatch.delenv(key, raising=False)
    else:
        monkeypatch.setenv(key, value)

    resp = client.post(
        "/api/login",
        headers=_basic_header("operator", "super-secret-passphrase"),
    )
    assert resp.status_code == 401
    assert "token" not in (resp.get_json() or {})


def test_login_rejects_missing_and_invalid_credentials(client):
    # No credentials
    assert client.post("/api/login").status_code == 401
    # Wrong Basic password
    assert client.post("/api/login", headers=_basic_header("operator", "wrong")).status_code == 401
    # Wrong Basic username
    assert (
        client.post(
            "/api/login", headers=_basic_header("wrong", "super-secret-passphrase")
        ).status_code
        == 401
    )
    # Malformed Basic header
    assert (
        client.post("/api/login", headers={"Authorization": "Basic !!!not-base64!!!"}).status_code
        == 401
    )
    # Wrong JSON credentials
    assert (
        client.post("/api/login", json={"username": "operator", "password": "wrong"}).status_code
        == 401
    )
    # Non-string JSON credentials
    assert (
        client.post(
            "/api/login", json={"username": ["operator"], "password": "super-secret-passphrase"}
        ).status_code
        == 401
    )


def test_login_succeeds_with_basic_auth_and_json_and_issues_unique_expiring_tokens(client):
    resp_basic = client.post(
        "/api/login",
        headers=_basic_header("operator", "super-secret-passphrase"),
    )
    assert resp_basic.status_code == 200
    data_basic = resp_basic.get_json()
    assert data_basic["token_type"] == "Bearer"
    assert isinstance(data_basic["expires_at"], int)
    assert data_basic["expires_in"] == 3600

    payload_basic = _decode_token_payload(data_basic["token"])
    assert payload_basic["sub"] == "operator"
    assert isinstance(payload_basic["iat"], int)
    assert payload_basic["exp"] == data_basic["expires_at"]
    assert payload_basic["exp"] > payload_basic["iat"]
    assert isinstance(payload_basic["nonce"], str) and len(payload_basic["nonce"]) >= 16

    resp_json = client.post(
        "/api/login",
        json={"username": "operator", "password": "super-secret-passphrase"},
    )
    assert resp_json.status_code == 200
    data_json = resp_json.get_json()
    payload_json = _decode_token_payload(data_json["token"])
    assert data_json["token"] != data_basic["token"]
    assert payload_json["nonce"] != payload_basic["nonce"]


@pytest.mark.parametrize("method,path,json_body", PROTECTED_ENDPOINTS)
def test_protected_routes_reject_unauthenticated_tampered_and_expired_tokens(
    v84, client, monkeypatch, method, path, json_body
):
    # 1. Missing token
    resp = client.open(path, method=method, json=json_body)
    assert resp.status_code == 401

    # Issue a valid token at a controlled timestamp
    base_time = 1_700_000_000.0
    monkeypatch.setattr(v84.time, "time", lambda: base_time)
    login_resp = client.post(
        "/api/login",
        headers=_basic_header("operator", "super-secret-passphrase"),
    )
    assert login_resp.status_code == 200
    token = login_resp.get_json()["token"]
    payload_b64, sig = token.split(".", 1)

    # 2. Tampered signature
    bad_sig = ("0" if sig[0] != "0" else "1") + sig[1:]
    resp = client.open(
        path,
        method=method,
        json=json_body,
        headers={"Authorization": f"Bearer {payload_b64}.{bad_sig}"},
    )
    assert resp.status_code == 401

    # 3. Tampered payload
    tampered_payload = (
        base64.urlsafe_b64encode(
            json.dumps(
                {
                    "sub": "attacker",
                    "iat": int(base_time),
                    "exp": int(base_time) + 9999,
                    "nonce": "abc",
                }
            ).encode()
        )
        .rstrip(b"=")
        .decode("ascii")
    )
    resp = client.open(
        path,
        method=method,
        json=json_body,
        headers={"Authorization": f"Bearer {tampered_payload}.{sig}"},
    )
    assert resp.status_code == 401

    # 4. Malformed token
    resp = client.open(
        path,
        method=method,
        json=json_body,
        headers={"Authorization": "Bearer not-a-valid-token"},
    )
    assert resp.status_code == 401

    # 5. Valid token within TTL returns HTTP 200
    resp = client.open(
        path,
        method=method,
        json=json_body,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200

    # 6. Expired token returns HTTP 401
    monkeypatch.setattr(v84.time, "time", lambda: base_time + 3601.0)
    resp = client.open(
        path,
        method=method,
        json=json_body,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 401


def test_run_api_fails_closed_and_defaults_to_localhost_without_logging_secrets(
    v84, monkeypatch, caplog
):
    monkeypatch.delenv("CATEDRAL_API_SECRET", raising=False)
    monkeypatch.delenv("CATEDRAL_API_PASSWORD", raising=False)
    monkeypatch.delenv("CATHEDRAL_PASS", raising=False)
    monkeypatch.delenv("CATEDRAL_API_HOST", raising=False)

    with pytest.raises(RuntimeError):
        v84.run_api()

    secret = "super-sensitive-signing-secret-xyz"
    password = "super-sensitive-operator-password-xyz"
    monkeypatch.setenv("CATEDRAL_API_SECRET", secret)
    monkeypatch.setenv("CATEDRAL_API_PASSWORD", password)

    captured = {}

    def _fake_app_run(host=None, port=None, debug=None):
        captured["host"] = host
        captured["port"] = port
        captured["debug"] = debug

    monkeypatch.setattr(v84, "CatedralOSAgent", _StubAgent)
    monkeypatch.setattr(v84.app, "run", _fake_app_run)

    with caplog.at_level(logging.INFO, logger="CatedralOS"):
        v84.run_api()

    assert captured == {"host": "127.0.0.1", "port": 9120, "debug": False}
    combined_logs = "\n".join(caplog.messages)
    assert "GET /api/login" not in combined_logs
    assert secret not in combined_logs
    assert password not in combined_logs

    # Explicit network interface override works when configured
    monkeypatch.setenv("CATEDRAL_API_HOST", "0.0.0.0")
    v84.run_api()
    assert captured["host"] == "0.0.0.0"
