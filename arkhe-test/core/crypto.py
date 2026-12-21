"""
Arkhe Cryptographic Primitives & Canonical Serialization.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Protocol, runtime_checkable

import blake3

FIPS204_CTX_AFIR_V2: bytes = b"arkhe-afir-v2"
ML_DSA_65_PUBLIC_KEY_LEN: int = 1952
ML_DSA_65_SIGNATURE_LEN: int = 3309
ML_DSA_65_PUB_PREFIX: str = "mldsa65-pub:"
ML_DSA_65_SIG_PREFIX: str = "mldsa65-sig:"


@runtime_checkable
class AfirCryptoBackend(Protocol):
    """Contrato criptográfico canônico para hashing BLAKE3 e ML-DSA-65 (NIST FIPS 204)."""

    def blake3_digest(self, data: bytes) -> bytes: ...

    def sign_mldsa65(
        self,
        private_key: bytes,
        message: bytes,
        *,
        context: bytes = FIPS204_CTX_AFIR_V2,
    ) -> str: ...

    def verify_mldsa65(
        self,
        public_key: str,
        message: bytes,
        signature: str,
        *,
        context: bytes = FIPS204_CTX_AFIR_V2,
    ) -> bool: ...


DEFAULT_CRYPTO_BACKEND: AfirCryptoBackend | None = None


def blake3_digest(data: bytes) -> bytes:
    """Computes a 32-byte BLAKE3 digest fail-closed (no emulated fallback)."""
    if sys.modules.get("blake3") is None:
        raise ImportError("Pacote obrigatório 'blake3' indisponível (fallback emulado removido)")
    return blake3.blake3(data).digest()


def canonical_json_bytes(obj: Any) -> bytes:
    """RFC 8785 canonical JSON serializer: sorted keys, no whitespace separators."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8"
    )


def canonical_json_str(obj: Any) -> str:
    """Canonical JSON string."""
    return canonical_json_bytes(obj).decode("utf-8")


def compute_chunk_hash(data: bytes) -> str:
    """Computes BLAKE3 hex digest for raw chunk bytes."""
    return blake3_digest(data).hex()


def compute_cid_v1(data: bytes, codec: str = "raw") -> str:
    h = compute_chunk_hash(data)
    return f"bafy-arkhe-{codec}-{h[:32]}"


class NonceRegistry:
    """Tracks observed nonces to guarantee replay protection (I-03)."""

    def __init__(self):
        self._used_nonces: set[str] = set()

    def check_and_record(self, nonce: str) -> bool:
        if not nonce or nonce in self._used_nonces:
            return False
        self._used_nonces.add(nonce)
        return True

    def is_used(self, nonce: str) -> bool:
        return nonce in self._used_nonces

    def clear(self):
        self._used_nonces.clear()


class AfirReceipt:
    REQUIRED_FIELDS = {
        "receipt_id",
        "epoch",
        "worker_did",
        "task_cid",
        "result_hash",
        "nonce",
        "timestamp",
        "signature",
    }

    def __init__(self, data: dict[str, Any]):
        self.data = dict(data)
        self.validate_schema()

    def validate_schema(self):
        missing = self.REQUIRED_FIELDS - set(self.data.keys())
        if missing:
            raise ValueError(f"AFiR receipt missing required fields: {sorted(missing)}")
        if not isinstance(self.data["epoch"], int) or self.data["epoch"] < 0:
            raise ValueError("epoch must be non-negative integer")
        if not isinstance(self.data["nonce"], str) or len(self.data["nonce"]) < 8:
            raise ValueError("nonce must be at least 8 chars")

    def get_signing_bytes(self) -> bytes:
        signable_payload = {k: v for k, v in self.data.items() if k != "signature"}
        return canonical_json_bytes(signable_payload)

    def calculate_hash(self) -> str:
        return compute_chunk_hash(canonical_json_bytes(self.data))

    def verify_signature(
        self,
        public_key: str,
        *,
        backend: AfirCryptoBackend | None = None,
        context: bytes = FIPS204_CTX_AFIR_V2,
    ) -> bool:
        active_backend = backend if backend is not None else DEFAULT_CRYPTO_BACKEND
        if active_backend is None:
            raise NotImplementedError(
                "AfirCryptoBackend real ainda não conectado (contrato pendente de implementação)"
            )
        sig = self.data.get("signature", "")
        msg = self.get_signing_bytes()
        return active_backend.verify_mldsa65(public_key, msg, sig, context=context)
