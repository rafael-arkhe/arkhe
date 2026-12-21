import hashlib
import json
import sys
from pathlib import Path

import pytest
from core.crypto import (
    ML_DSA_65_PUB_PREFIX,
    ML_DSA_65_SIG_PREFIX,
    ML_DSA_65_SIGNATURE_LEN,
    AfirReceipt,
    blake3_digest,
)

VECTORS_DIR = Path(__file__).resolve().parents[2] / "vectors" / "afir"


def _load_valid_receipt() -> dict:
    with (VECTORS_DIR / "valid_receipt.json").open(encoding="utf-8") as f:
        return json.load(f)


def test_valid_afir_schema():
    data = _load_valid_receipt()
    receipt = AfirReceipt(data)
    assert receipt.data["epoch"] == 100
    assert receipt.verify_signature(data["public_key"]) is True


def test_forged_signature_derived_from_pubkey_rejected():
    data = _load_valid_receipt()
    public_key = data["public_key"]
    pub_id = public_key[len(ML_DSA_65_PUB_PREFIX) :]
    receipt = AfirReceipt(data)
    msg = receipt.get_signing_bytes()

    # 1. Tentativa de forja usando o esquema legado do MLDSA65Simulator (apenas com public_key).
    legacy_forged_hex = hashlib.sha3_512(
        f"seed-{pub_id}".encode() + b":ML-DSA-65:" + msg
    ).hexdigest()
    forged_legacy = dict(data)
    forged_legacy["signature"] = f"{ML_DSA_65_SIG_PREFIX}{legacy_forged_hex}"
    assert AfirReceipt(forged_legacy).verify_signature(public_key) is False

    # 2. Tentativa de forja com tamanho exato ML-DSA-65 (3309 bytes) derivada apenas da chave pública.
    full_len_forged_hex = hashlib.shake_256(public_key.encode() + msg).hexdigest(
        ML_DSA_65_SIGNATURE_LEN
    )
    forged_full_len = dict(data)
    forged_full_len["signature"] = f"{ML_DSA_65_SIG_PREFIX}{full_len_forged_hex}"
    assert AfirReceipt(forged_full_len).verify_signature(public_key) is False


def test_invalid_signature_tampered_payload_and_wrong_context_rejected():
    data = _load_valid_receipt()
    public_key = data["public_key"]

    with (VECTORS_DIR / "invalid_signature_receipt.json").open(encoding="utf-8") as f:
        invalid_sig_data = json.load(f)
    assert AfirReceipt(invalid_sig_data).verify_signature(public_key) is False

    # 1-bit flip na assinatura ML-DSA-65 real deve falhar.
    sig_bytes = bytearray(bytes.fromhex(data["signature"][len(ML_DSA_65_SIG_PREFIX) :]))
    sig_bytes[0] ^= 0x01
    flipped_sig_data = dict(data)
    flipped_sig_data["signature"] = f"{ML_DSA_65_SIG_PREFIX}{sig_bytes.hex()}"
    assert AfirReceipt(flipped_sig_data).verify_signature(public_key) is False

    # Adulteração do payload assinado deve falhar.
    tampered_payload = dict(data)
    tampered_payload["epoch"] = 101
    assert AfirReceipt(tampered_payload).verify_signature(public_key) is False

    # Contexto FIPS 204 divergente ou vazio deve falhar fechado.
    receipt = AfirReceipt(data)
    assert receipt.verify_signature(public_key, context=b"arkhe-wormgraph-v1") is False
    assert receipt.verify_signature(public_key, context=b"") is False


def test_blake3_missing_fails_closed(monkeypatch):
    monkeypatch.setitem(sys.modules, "blake3", None)
    with pytest.raises(ImportError):
        blake3_digest(b"arkhe-fail-closed-check")


def test_missing_fields_raises_error():
    bad_data = {
        "receipt_id": "r1",
        "epoch": 1,
    }
    with pytest.raises(ValueError, match="missing required fields"):
        AfirReceipt(bad_data)


def test_invalid_epoch_raises_error():
    data = _load_valid_receipt()
    data["epoch"] = -5
    with pytest.raises(ValueError, match="epoch must be non-negative"):
        AfirReceipt(data)
