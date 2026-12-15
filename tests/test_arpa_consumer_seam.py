"""Consumer seam tests for ARPARandcastClient fail-closed default and transport injection."""

from __future__ import annotations

import importlib.util
import sys
import types
from typing import Any

import arpa_integration
import pytest

from tests.arpa_fake_transport import FakeTransport

CONSUMER_ADDRESS = "0x" + "42" * 20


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


class _RecordingTransport:
    """Explicitly injected test transport recording JSON-RPC calls."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []

    def make_request(self, method: str, params: Any) -> dict[str, Any]:
        self.calls.append((method, params))
        if method == "eth_getTransactionCount":
            return {"result": "0x7"}
        if method == "eth_gasPrice":
            return {"result": "0x3b9aca00"}
        return {"result": "0x0"}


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


def test_is_hermetic_defaults_to_false_when_env_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ARPA_UNIT_TEST", raising=False)
    assert arpa_integration._is_hermetic() is False


def test_unset_arpa_unit_test_fails_closed_without_rpc_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ARPA_UNIT_TEST", raising=False)
    monkeypatch.delenv("ARPA_RPC_URL", raising=False)

    with pytest.raises(ValueError, match="ARPA_RPC_URL"):
        arpa_integration.ARPARandcastClient(consumer_address=CONSUMER_ADDRESS)


def test_unset_arpa_unit_test_with_rpc_url_does_not_bind_fake_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ARPA_UNIT_TEST", raising=False)
    monkeypatch.setenv("ARPA_RPC_URL", "https://rpc.example.invalid")

    client = arpa_integration.ARPARandcastClient(consumer_address=CONSUMER_ADDRESS)
    assert client._fake_transport is False
    assert type(client._rpc).__name__ != "FakeTransport"


def test_explicit_transport_injection_binds_and_delegates_rpc_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ARPA_UNIT_TEST", raising=False)
    monkeypatch.delenv("ARPA_RPC_URL", raising=False)

    injected = _RecordingTransport()
    client = arpa_integration.ARPARandcastClient(
        consumer_address=CONSUMER_ADDRESS,
        transport=injected,
    )

    assert client._rpc is injected
    assert client._fake_transport is False
    assert client._nonce(CONSUMER_ADDRESS) == 7
    assert injected.calls == [("eth_getTransactionCount", [CONSUMER_ADDRESS, "latest"])]


def test_explicit_transport_injection_rejects_invalid_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ARPA_UNIT_TEST", raising=False)
    monkeypatch.delenv("ARPA_RPC_URL", raising=False)

    with pytest.raises(TypeError, match="make_request"):
        arpa_integration.ARPARandcastClient(
            consumer_address=CONSUMER_ADDRESS,
            transport=object(),  # type: ignore[arg-type]
        )


def test_arpa_unit_test_env_without_explicit_transport_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ARPA_UNIT_TEST", "1")
    monkeypatch.delenv("ARPA_RPC_URL", raising=False)

    with pytest.raises(ValueError, match="transport="):
        arpa_integration.ARPARandcastClient(consumer_address=CONSUMER_ADDRESS)


def test_explicit_fake_transport_injection_works_in_tests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ARPA_UNIT_TEST", raising=False)
    monkeypatch.delenv("ARPA_RPC_URL", raising=False)

    fake = FakeTransport(
        request_id_hex="cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe",
        randomness_int=42,
    )
    client = arpa_integration.ARPARandcastClient(
        consumer_address=CONSUMER_ADDRESS,
        transport=fake,
    )
    assert client._rpc is fake
    assert client._fake_transport is True
    assert client._nonce(CONSUMER_ADDRESS) == 1
