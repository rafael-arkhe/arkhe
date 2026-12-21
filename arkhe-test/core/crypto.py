"""
Arkhe Cryptographic Helpers, Canonical Serialization & Real NIST FIPS 204 ML-DSA-65.

Contrato criptográfico:
- `blake3` é dependência obrigatória (fail-closed, sem fallback SHA-256 emulado).
- Assinatura e verificação ML-DSA-65 seguem NIST FIPS 204 (`dilithium-py`),
  alinhadas byte-a-byte ao verificador canônico Rust `arkhe-verify-primitives`
  (`safe-core-monorepo/crates/arkhe-verify-primitives`).
"""

from __future__ import annotations

import json
import sys
from typing import Any, Protocol, runtime_checkable

import blake3
from dilithium_py.ml_dsa import ML_DSA_65

AFIR_SIGNATURE_VERIFIER_CRATE: str = "arkhe-verify-primitives"
FIPS204_CTX_AFIR_V2: bytes = b"arkhe-afir-v2"
ML_DSA_65_PUBLIC_KEY_LEN: int = 1952
ML_DSA_65_PRIVATE_KEY_LEN: int = 4032
ML_DSA_65_SIGNATURE_LEN: int = 3309
ML_DSA_65_SEED_LEN: int = 32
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


def blake3_digest(data: bytes) -> bytes:
    """Computes a real 32-byte BLAKE3 digest fail-closed (no emulated fallback)."""
    if sys.modules.get("blake3") is None:
        raise ImportError("Pacote obrigatório 'blake3' indisponível (fallback emulado removido)")
    return blake3.blake3(data).digest()


class Fips204AfirCryptoBackend:
    """Backend criptográfico real (BLAKE3 obrigatório + ML-DSA-65 NIST FIPS 204)."""

    def blake3_digest(self, data: bytes) -> bytes:
        return blake3_digest(data)

    def sign_mldsa65(
        self,
        private_key: bytes,
        message: bytes,
        *,
        context: bytes = FIPS204_CTX_AFIR_V2,
    ) -> str:
        if not context or len(context) > 255:
            raise ValueError("Contexto FIPS 204 deve ter entre 1 e 255 bytes")
        if not isinstance(private_key, bytes) or len(private_key) != ML_DSA_65_PRIVATE_KEY_LEN:
            raise ValueError(
                f"Chave privada ML-DSA-65 deve ter exatamente {ML_DSA_65_PRIVATE_KEY_LEN} bytes"
            )
        sig_bytes = ML_DSA_65.sign(private_key, message, ctx=context, deterministic=True)
        return f"{ML_DSA_65_SIG_PREFIX}{sig_bytes.hex()}"

    def verify_mldsa65(
        self,
        public_key: str,
        message: bytes,
        signature: str,
        *,
        context: bytes = FIPS204_CTX_AFIR_V2,
    ) -> bool:
        if not context or len(context) > 255:
            return False
        if not isinstance(public_key, str) or not public_key.startswith(ML_DSA_65_PUB_PREFIX):
            return False
        if not isinstance(signature, str) or not signature.startswith(ML_DSA_65_SIG_PREFIX):
            return False
        try:
            pk_bytes = bytes.fromhex(public_key[len(ML_DSA_65_PUB_PREFIX) :])
            sig_bytes = bytes.fromhex(signature[len(ML_DSA_65_SIG_PREFIX) :])
        except ValueError:
            return False
        if len(pk_bytes) != ML_DSA_65_PUBLIC_KEY_LEN or len(sig_bytes) != ML_DSA_65_SIGNATURE_LEN:
            return False
        try:
            return bool(ML_DSA_65.verify(pk_bytes, message, sig_bytes, ctx=context))
        except ValueError:
            return False


DEFAULT_CRYPTO_BACKEND: AfirCryptoBackend = Fips204AfirCryptoBackend()


def generate_mldsa65_keypair(seed: bytes | None = None) -> tuple[str, bytes]:
    """Gera par de chaves ML-DSA-65 real (FIPS 204), opcionalmente determinístico a partir de 32 bytes."""
    if seed is not None:
        if not isinstance(seed, bytes) or len(seed) != ML_DSA_65_SEED_LEN:
            raise ValueError(f"Seed ML-DSA-65 deve ter exatamente {ML_DSA_65_SEED_LEN} bytes")
        pk_bytes, sk_bytes = ML_DSA_65.key_derive(seed)
    else:
        pk_bytes, sk_bytes = ML_DSA_65.keygen()
    return f"{ML_DSA_65_PUB_PREFIX}{pk_bytes.hex()}", sk_bytes


def sign_mldsa65(
    private_key: bytes,
    message: bytes,
    *,
    context: bytes = FIPS204_CTX_AFIR_V2,
    backend: AfirCryptoBackend | None = None,
) -> str:
    active_backend = backend if backend is not None else DEFAULT_CRYPTO_BACKEND
    return active_backend.sign_mldsa65(private_key, message, context=context)


def verify_mldsa65(
    public_key: str,
    message: bytes,
    signature: str,
    *,
    context: bytes = FIPS204_CTX_AFIR_V2,
    backend: AfirCryptoBackend | None = None,
) -> bool:
    active_backend = backend if backend is not None else DEFAULT_CRYPTO_BACKEND
    return active_backend.verify_mldsa65(public_key, message, signature, context=context)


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
    """Validação estrutural e verificação ML-DSA-65 (NIST FIPS 204) de recibo AFiR."""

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
        if not isinstance(self.data["signature"], str) or not self.data["signature"].strip():
            raise ValueError("signature must be a non-empty string")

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
