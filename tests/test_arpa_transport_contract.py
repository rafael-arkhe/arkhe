"""Contract tests for the ARPA Randcast JSON-RPC transport protocol."""

from __future__ import annotations

import importlib.util
import sys
import types
from typing import Any, Protocol, runtime_checkable

import arpa_integration
import pytest

from tests.arpa_fake_transport import FakeTransport

CONSUMER_ADDRESS = "0x" + "42" * 20
REQUEST_ID_HEX = "cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe"
SAMPLE_RANDOMNESS = 7032342083477022982271402651651555127564410957179645516121180568454384


@runtime_checkable
class ARPATransportProtocol(Protocol):
    """Expected JSON-RPC transport contract consumed by ARPARandcastClient."""

    def make_request(self, method: str, params: Any) -> dict[str, Any]: ...


class _StubHTTPProvider:
    def __init__(self, endpoint_uri: str) -> None:
        self.endpoint_uri = endpoint_uri

    def make_request(self, method: str, params: Any) -> dict[str, Any]:
        return {"result": "0x0", "method": method, "params": params}


class _StubMiddlewareOnion:
    def __init__(self) -> None:
        self.injected: list[tuple[Any, int]] = []

    def inject(self, middleware: Any, layer: int = 0) -> None:
        self.injected.append((middleware, layer))


class _StubEth:
    def contract(self, address: str, abi: Any) -> dict[str, Any]:
        return {"address": address, "abi": abi}


class _StubWeb3:
    HTTPProvider = _StubHTTPProvider

    def __init__(self, provider: Any = None) -> None:
        self.provider = provider
        self.middleware_onion = _StubMiddlewareOnion()
        self.eth = _StubEth()

    @staticmethod
    def to_checksum_address(address: str) -> str:
        return address


@pytest.fixture(autouse=True)
def _ensure_web3_available(monkeypatch: pytest.MonkeyPatch) -> None:
    """Install a minimal web3 stub only when web3 is not installed in the test env."""
    if importlib.util.find_spec("web3") is not None:
        return

    web3_mod = types.ModuleType("web3")
    web3_mod.Web3 = _StubWeb3  # type: ignore[attr-defined]

    middleware_mod = types.ModuleType("web3.middleware")
    middleware_mod.ExtraDataToPOAMiddleware = object()  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "web3", web3_mod)
    monkeypatch.setitem(sys.modules, "web3.middleware", middleware_mod)


def test_fake_transport_is_restricted_to_test_scope() -> None:
    assert not hasattr(arpa_integration, "FakeTransport")


def test_fake_transport_conforms_to_transport_protocol() -> None:
    transport = FakeTransport(
        request_id_hex=REQUEST_ID_HEX,
        randomness_int=SAMPLE_RANDOMNESS,
    )
    assert isinstance(transport, ARPATransportProtocol)
    assert isinstance(transport, arpa_integration.RPCTransport)
    assert callable(transport.make_request)

    logs_resp = transport.make_request("eth_getLogs", [])
    assert isinstance(logs_resp, dict)
    assert isinstance(logs_resp["result"], list)
    assert len(logs_resp["result"]) == 1
    assert logs_resp["result"][0]["topics"][1] == "0x" + REQUEST_ID_HEX

    tx_resp = transport.make_request("eth_sendRawTransaction", ["0x00"])
    assert tx_resp == {"result": "0x" + "ab" * 32}

    nonce_resp = transport.make_request("eth_getTransactionCount", [CONSUMER_ADDRESS, "latest"])
    assert nonce_resp == {"result": "0x1"}

    gas_resp = transport.make_request("eth_gasPrice", [])
    assert gas_resp == {"result": "0x3b9aca00"}

    with pytest.raises(NotImplementedError):
        transport.make_request("eth_unsupportedMethod", [])


def test_real_transport_selection_requires_rpc_url_when_unit_test_disabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ARPA_UNIT_TEST", "0")
    monkeypatch.delenv("ARPA_RPC_URL", raising=False)

    with pytest.raises(ValueError, match="ARPA_RPC_URL"):
        arpa_integration.ARPARandcastClient(consumer_address=CONSUMER_ADDRESS)


def test_real_transport_selection_binds_rpc_provider_satisfying_protocol(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ARPA_UNIT_TEST", "0")
    monkeypatch.setenv("ARPA_RPC_URL", "https://rpc.example.invalid")

    client = arpa_integration.ARPARandcastClient(consumer_address=CONSUMER_ADDRESS)
    assert client._fake_transport is False
    assert isinstance(client._rpc, ARPATransportProtocol)
    assert not isinstance(client._rpc, FakeTransport)


def test_rpc_call_raises_runtime_error_on_jsonrpc_error_payload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ARPA_UNIT_TEST", "0")
    monkeypatch.setenv("ARPA_RPC_URL", "https://rpc.example.invalid")

    client = arpa_integration.ARPARandcastClient(consumer_address=CONSUMER_ADDRESS)

    class _ErrorTransport:
        def make_request(self, method: str, params: Any) -> dict[str, Any]:
            return {"error": {"code": -32000, "message": f"failed {method}"}}

    assert isinstance(_ErrorTransport(), ARPATransportProtocol)
    client._rpc = _ErrorTransport()

    with pytest.raises(RuntimeError, match="RPC eth_gasPrice"):
        client._rpc_call("eth_gasPrice", [])
