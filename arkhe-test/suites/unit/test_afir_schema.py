import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import core.crypto as crypto
import pytest
from core.crypto import AfirReceipt

VALID_RECEIPT_PATH = Path(__file__).resolve().parents[2] / "vectors" / "afir" / "valid_receipt.json"
EMPTY_BLAKE3_HEX = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"


def test_valid_afir_schema():
    with open(VALID_RECEIPT_PATH) as f:
        data = json.load(f)
    receipt = AfirReceipt(data)
    assert receipt.data["epoch"] == 100
    assert receipt.get_signing_bytes()
    assert len(receipt.calculate_hash()) == 64


def test_missing_fields_raises_error():
    bad_data = {
        "receipt_id": "r1",
        "epoch": 1,
    }
    with pytest.raises(ValueError, match="missing required fields"):
        AfirReceipt(bad_data)


def test_invalid_epoch_raises_error():
    with open(VALID_RECEIPT_PATH) as f:
        data = json.load(f)
    data["epoch"] = -5
    with pytest.raises(ValueError, match="epoch must be non-negative"):
        AfirReceipt(data)


def test_empty_signature_raises_error():
    with open(VALID_RECEIPT_PATH) as f:
        data = json.load(f)
    data["signature"] = "   "
    with pytest.raises(ValueError, match="signature must be a non-empty string"):
        AfirReceipt(data)


def test_no_mldsa65_simulator_in_crypto_module():
    """Garante que a verificação ML-DSA-65 simulada foi removida de core.crypto."""
    assert not hasattr(crypto, "MLDSA65Simulator")
    assert not hasattr(AfirReceipt, "verify_signature")
    assert crypto.AFIR_SIGNATURE_VERIFIER_CRATE == "arkhe-verify-primitives"


def test_blake3_digest_requires_real_blake3_fail_closed(monkeypatch):
    """Falha se blake3_digest aceitar fallback SHA-256 emulado em vez de blake3 real."""
    digest = crypto.blake3_digest(b"")
    assert digest.hex() == EMPTY_BLAKE3_HEX
    assert digest != hashlib.sha256(b"BLAKE3_EMULATED:").digest()
    assert "BLAKE3_EMULATED" not in Path(crypto.__file__).read_text(encoding="utf-8")

    monkeypatch.setitem(sys.modules, "blake3", None)
    spec = importlib.util.spec_from_file_location(
        "_arkhe_crypto_fail_closed_probe", crypto.__file__
    )
    assert spec is not None and spec.loader is not None
    probe_module = importlib.util.module_from_spec(spec)
    with pytest.raises(ImportError):
        spec.loader.exec_module(probe_module)
