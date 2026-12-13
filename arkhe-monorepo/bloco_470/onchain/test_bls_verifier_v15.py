# =============================================================================
# Testes unitários para bls_verifier_v15.py (EIP-2537 / Pectra)
# =============================================================================
from unittest.mock import MagicMock

import pytest
from bls_verifier_v15 import (
    BLS12_381_FIELD_MODULUS,
    BLS12_PAIRING_PRECOMPILE,
    BLS_FP_BYTES,
    BLS_G1_BYTES,
    BLS_G2_BYTES,
    BLS_PAIRING_PAIR_BYTES,
    BLSVerifierOnChain,
)


def test_be64_encoding_and_bounds():
    assert BLSVerifierOnChain._be64(0) == bytes(BLS_FP_BYTES)
    one = BLSVerifierOnChain._be64(1)
    assert len(one) == BLS_FP_BYTES
    assert one[:63] == bytes(63)
    assert one[63] == 1

    max_fp = BLSVerifierOnChain._be64(BLS12_381_FIELD_MODULUS - 1)
    assert len(max_fp) == BLS_FP_BYTES
    assert max_fp[:16] == bytes(16)

    with pytest.raises(ValueError):
        BLSVerifierOnChain._be64(-1)
    with pytest.raises(ValueError):
        BLSVerifierOnChain._be64(BLS12_381_FIELD_MODULUS)


def test_g1_and_g2_point_lengths():
    g1 = BLSVerifierOnChain.g1_point_bytes(1, 2)
    assert len(g1) == BLS_G1_BYTES
    assert g1[:16] == bytes(16)
    assert g1[64:80] == bytes(16)

    g2 = BLSVerifierOnChain.g2_point_bytes(1, 2, 3, 4)
    assert len(g2) == BLS_G2_BYTES


def test_encode_signature_rejects_infinity_and_bad_lengths():
    with pytest.raises(ValueError, match="ponto no infinito"):
        BLSVerifierOnChain.encode_signature("0x" + "00" * BLS_G1_BYTES)

    with pytest.raises(ValueError, match="128 bytes"):
        BLSVerifierOnChain.encode_signature("0x" + "11" * 96)

    valid_hex = "0x" + ("00" * 63 + "01") + ("00" * 63 + "02")
    encoded = BLSVerifierOnChain.encode_signature(valid_hex)
    assert len(encoded) == BLS_G1_BYTES
    assert BLSVerifierOnChain.encode_signature([1, 2]) == encoded


def test_verify_calls_contract_with_signature_and_public_input(monkeypatch):
    monkeypatch.setenv("BLS_VERIFIER_ADDRESS", "0x0000000000000000000000000000000000001234")
    verifier = BLSVerifierOnChain(rpc_url="http://127.0.0.1:8545")

    mock_call = MagicMock(return_value=True)
    mock_verify_fn = MagicMock(return_value=MagicMock(call=mock_call))
    verifier.contract = MagicMock()
    verifier.contract.functions.verify = mock_verify_fn

    sig_bytes = BLSVerifierOnChain.g1_point_bytes(1, 2)
    res = verifier.verify(
        {
            "proof": {"signature": "0x" + sig_bytes.hex()},
            "public_signals": {"phi": 85},
        }
    )

    assert res["verified"] is True
    assert res["phi"] == 85
    mock_verify_fn.assert_called_once_with(sig_bytes, [(85).to_bytes(32, "big")])


def test_verify_rejects_all_zero_signature(monkeypatch):
    monkeypatch.setenv("BLS_VERIFIER_ADDRESS", "0x0000000000000000000000000000000000001234")
    verifier = BLSVerifierOnChain(rpc_url="http://127.0.0.1:8545")

    res = verifier.verify(
        {
            "proof": {"signature": "0x" + "00" * BLS_G1_BYTES},
            "public_signals": {"phi": 85},
        }
    )
    assert res["verified"] is False
    assert "ponto no infinito" in res["error"]


def test_is_eip2537_active_fallback_probes_0x0f_with_384_bytes(monkeypatch):
    monkeypatch.setenv("BLS_VERIFIER_ADDRESS", "0x0000000000000000000000000000000000001234")
    verifier = BLSVerifierOnChain(rpc_url="http://127.0.0.1:8545")

    verifier.contract = MagicMock()
    verifier.contract.functions.isEip2537Active.side_effect = RuntimeError("no contract")

    mock_eth_call = MagicMock(return_value=(1).to_bytes(32, "big"))
    verifier.w3.eth.call = mock_eth_call

    assert verifier.is_eip2537_active() is True
    called_tx = mock_eth_call.call_args[0][0]
    assert called_tx["to"].lower() == BLS12_PAIRING_PRECOMPILE
    assert called_tx["data"] == "0x" + "00" * BLS_PAIRING_PAIR_BYTES
