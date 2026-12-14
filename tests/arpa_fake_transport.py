"""Test-only deterministic JSON-RPC transport for ARPA Randcast tests."""

from __future__ import annotations

from typing import Any


class FakeTransport:
    """Responde eth_sendRawTransaction e eth_getLogs com dados sintéticos (somente testes)."""

    is_fake = True

    def __init__(self, request_id_hex: str, randomness_int: int) -> None:
        check = "0x" + request_id_hex.removeprefix("0x").lower().zfill(64)
        rnd = f"{randomness_int:064x}"
        ts = f"{1_752_540_000:064x}"
        topic0 = "0x43bb0ea8184311848533a3793417198bab8a0c056ae1842abe24397adfc03b44"
        self._logs = [
            {
                "address": "0x" + "42" * 20,
                "topics": [topic0, check],
                "data": "0x" + rnd + ts,
                "blockNumber": "0x2d4b61",
                "transactionHash": "0x" + "ab" * 32,
                "transactionIndex": "0x0",
                "logIndex": "0x5",
                "blockHash": "0x" + "cd" * 32,
                "removed": False,
            }
        ]

    def make_request(self, method: str, params: Any) -> dict[str, Any]:  # noqa: ARG002
        if method == "eth_getLogs":
            return {"result": self._logs}
        if method == "eth_sendRawTransaction":
            return {"result": "0x" + "ab" * 32}
        if method == "eth_getTransactionCount":
            return {"result": "0x1"}
        if method == "eth_gasPrice":
            return {"result": "0x3b9aca00"}
        raise NotImplementedError(method)
