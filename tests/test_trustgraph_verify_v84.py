"""Regression tests ensuring TrustGraphs proof verification fails closed
when on-chain verification is unconfigured or unavailable in
arkhe-monorepo/catedral_os_agent_v84.py.
"""

from __future__ import annotations

import base64
import importlib.util
from pathlib import Path
from unittest.mock import MagicMock

import pytest

pytest.importorskip("requests")
pytest.importorskip("flask")

MODULE_PATH = Path(__file__).resolve().parent.parent / "arkhe-monorepo" / "catedral_os_agent_v84.py"


def _load_v84_module():
    spec = importlib.util.spec_from_file_location("catedral_os_agent_v84", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def v84():
    return _load_v84_module()


def _basic_header(user: str, password: str) -> dict[str, str]:
    raw = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
    return {"Authorization": f"Basic {raw}"}


@pytest.fixture()
def api_client_and_token(v84, monkeypatch):
    monkeypatch.setenv("CATEDRAL_API_SECRET", "test-signing-secret-0123456789abcdef")
    monkeypatch.setenv("CATEDRAL_API_USER", "operator")
    monkeypatch.setenv("CATEDRAL_API_PASSWORD", "super-secret-passphrase")
    monkeypatch.delenv("CATHEDRAL_ADMIN", raising=False)
    monkeypatch.delenv("CATHEDRAL_PASS", raising=False)
    monkeypatch.delenv("CATEDRAL_TOKEN_TTL_SECONDS", raising=False)
    v84.app.config["TESTING"] = True
    client = v84.app.test_client()
    resp = client.post(
        "/api/login",
        headers=_basic_header("operator", "super-secret-passphrase"),
    )
    assert resp.status_code == 200
    token = resp.get_json()["token"]
    return client, {"Authorization": f"Bearer {token}"}


class _TrustAgentWrapper:
    """Minimal agent wrapper delegating verify_trustgraph_proof to a real TrustGraphsClient."""

    def __init__(self, trust_client):
        self.trust = trust_client

    def verify_trustgraph_proof(self, proof_id: int) -> bool:
        return self.trust.verify_proof(proof_id)


def test_verify_proof_raises_when_contract_or_private_key_unset(v84, monkeypatch):
    monkeypatch.delenv("TRUSTGRAPH_CONTRACT", raising=False)
    monkeypatch.delenv("PRIVATE_KEY", raising=False)

    client = v84.TrustGraphsClient()
    assert client.contract is None

    with pytest.raises((v84.TrustGraphsUnavailableError, RuntimeError)):
        client.verify_proof(999999)


def test_verify_proof_raises_when_only_one_env_var_is_set(v84, monkeypatch):
    monkeypatch.setenv("TRUSTGRAPH_CONTRACT", "0x0000000000000000000000000000000000000001")
    monkeypatch.delenv("PRIVATE_KEY", raising=False)
    client_no_key = v84.TrustGraphsClient()
    assert client_no_key.contract is None
    with pytest.raises(v84.TrustGraphsUnavailableError):
        client_no_key.verify_proof(1)

    monkeypatch.delenv("TRUSTGRAPH_CONTRACT", raising=False)
    monkeypatch.setenv("PRIVATE_KEY", "0x" + "11" * 32)
    client_no_contract = v84.TrustGraphsClient()
    assert client_no_contract.contract is None
    with pytest.raises(v84.TrustGraphsUnavailableError):
        client_no_contract.verify_proof(1)


@pytest.mark.parametrize("invalid_proof_id", [0, -1, -999999, False, True])
def test_verify_proof_rejects_non_positive_or_bool_without_rpc_call(
    v84, monkeypatch, invalid_proof_id
):
    monkeypatch.delenv("TRUSTGRAPH_CONTRACT", raising=False)
    monkeypatch.delenv("PRIVATE_KEY", raising=False)

    client = v84.TrustGraphsClient()
    mock_contract = MagicMock()
    client.contract = mock_contract

    assert client.verify_proof(invalid_proof_id) is False
    mock_contract.functions.verifyProof.assert_not_called()


def test_verify_proof_delegates_to_contract_when_configured(v84, monkeypatch):
    monkeypatch.delenv("TRUSTGRAPH_CONTRACT", raising=False)
    monkeypatch.delenv("PRIVATE_KEY", raising=False)

    client = v84.TrustGraphsClient()
    mock_contract = MagicMock()
    mock_contract.functions.verifyProof.return_value.call.side_effect = [True, False]
    client.contract = mock_contract

    assert client.verify_proof(42) is True
    assert client.verify_proof(43) is False
    assert mock_contract.functions.verifyProof.call_count == 2


def test_verify_proof_fails_closed_on_rpc_exception(v84, monkeypatch):
    monkeypatch.delenv("TRUSTGRAPH_CONTRACT", raising=False)
    monkeypatch.delenv("PRIVATE_KEY", raising=False)

    client = v84.TrustGraphsClient()
    mock_contract = MagicMock()
    mock_contract.functions.verifyProof.return_value.call.side_effect = TimeoutError(
        "RPC timed out"
    )
    client.contract = mock_contract

    with pytest.raises(v84.TrustGraphsUnavailableError):
        client.verify_proof(999999)


def test_api_trustgraph_verify_returns_503_when_unconfigured(
    v84, api_client_and_token, monkeypatch
):
    monkeypatch.delenv("TRUSTGRAPH_CONTRACT", raising=False)
    monkeypatch.delenv("PRIVATE_KEY", raising=False)
    monkeypatch.setattr(v84, "agent", _TrustAgentWrapper(v84.TrustGraphsClient()))

    client, auth_headers = api_client_and_token
    resp = client.get("/trustgraph/verify/999999", headers=auth_headers)

    assert resp.status_code == 503
    assert resp.get_json() == {
        "valid": False,
        "error": "TrustGraphs on-chain verification unavailable",
    }


def test_api_trustgraph_verify_returns_503_on_rpc_failure(v84, api_client_and_token, monkeypatch):
    monkeypatch.delenv("TRUSTGRAPH_CONTRACT", raising=False)
    monkeypatch.delenv("PRIVATE_KEY", raising=False)

    trust_client = v84.TrustGraphsClient()
    mock_contract = MagicMock()
    mock_contract.functions.verifyProof.return_value.call.side_effect = ConnectionError(
        "RPC node unreachable"
    )
    trust_client.contract = mock_contract
    monkeypatch.setattr(v84, "agent", _TrustAgentWrapper(trust_client))

    client, auth_headers = api_client_and_token
    resp = client.get("/trustgraph/verify/123", headers=auth_headers)

    assert resp.status_code == 503
    assert resp.get_json() == {
        "valid": False,
        "error": "TrustGraphs on-chain verification unavailable",
    }


def test_api_trustgraph_verify_returns_200_when_onchain_completes(
    v84, api_client_and_token, monkeypatch
):
    monkeypatch.delenv("TRUSTGRAPH_CONTRACT", raising=False)
    monkeypatch.delenv("PRIVATE_KEY", raising=False)

    trust_client = v84.TrustGraphsClient()
    mock_contract = MagicMock()
    mock_contract.functions.verifyProof.return_value.call.side_effect = [True, False]
    trust_client.contract = mock_contract
    monkeypatch.setattr(v84, "agent", _TrustAgentWrapper(trust_client))

    client, auth_headers = api_client_and_token

    resp_valid = client.get("/trustgraph/verify/7", headers=auth_headers)
    assert resp_valid.status_code == 200
    assert resp_valid.get_json() == {"valid": True}

    resp_invalid = client.get("/trustgraph/verify/8", headers=auth_headers)
    assert resp_invalid.status_code == 200
    assert resp_invalid.get_json() == {"valid": False}

    resp_zero = client.get("/trustgraph/verify/0", headers=auth_headers)
    assert resp_zero.status_code == 200
    assert resp_zero.get_json() == {"valid": False}
    assert mock_contract.functions.verifyProof.call_count == 2
