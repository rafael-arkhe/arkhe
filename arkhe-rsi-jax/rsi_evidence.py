"""Canonical RSI step-delta evidence schema, BLAKE3 winding accumulator, and NIP-01 BIP-340 signing.

Produces deterministic UTF-8 canonical JSON byte sequences that are byte-for-byte
identical to ``arkhe_ann_spec::rsi_evidence`` in ``arkhe-agi-p2p``, ensuring
BLAKE3 digests, NIP-01 SHA-256 event IDs, and BIP-340 Schnorr signatures match
Rust ``arkhe-ann-spec`` and ``WindingAccumulatorState``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import secrets
import sys
import time
from pathlib import Path
from typing import Any, Collection, Mapping, Sequence

import blake3
import numpy as np

SCHEMA_VERSION_V1 = "arkhe.rsi.step_delta.v1"
SCHEMA_VERSION = "arkhe.rsi.step_delta.v2"
DEFAULT_QUASI_PERIODIC_MODULUS = 1000
ZERO_DIGEST_HEX = "00" * 32
METRIC_SCALE = 1_000_000

PAYLOAD_KEYS_ORDERED_V1 = (
    "effective_rank_e6",
    "entropy_e6",
    "grad_norm_e6",
    "loss_e6",
    "metric_delta_hash",
    "mode",
    "optimizer",
    "param_delta_hash",
    "purity_e6",
    "schema_version",
    "script_version",
    "step_index",
    "visibility_e6",
)

PAYLOAD_KEYS_ORDERED = (
    "effective_rank_e6",
    "entropy_e6",
    "grad_norm_e6",
    "loss_e6",
    "metric_delta_hash",
    "mode",
    "optimizer",
    "param_delta_hash",
    "purity_e6",
    "schema_version",
    "script_version",
    "step_index",
    "visibility_e6",
    "weight_norm_e6",
)

RECORD_KEYS_ORDERED = (
    "accumulator_hash",
    "delta_digest",
    "payload",
    "previous_accumulator_hash",
    "winding_index",
)

NOSTR_EVENT_KEYS_ORDERED = (
    "content",
    "created_at",
    "id",
    "kind",
    "pubkey",
    "sig",
    "tags",
)

BUNDLE_KEYS_ORDERED_V1 = (
    "dim",
    "final_accumulator_hash",
    "mode",
    "n_samples",
    "nostr_event",
    "optimizer",
    "quasi_periodic_modulus",
    "schema_version",
    "script_version",
    "seed",
    "steps",
)

BUNDLE_KEYS_ORDERED = (
    "bundle_header_digest",
    "dim",
    "final_accumulator_hash",
    "mode",
    "n_samples",
    "nostr_event",
    "optimizer",
    "quasi_periodic_modulus",
    "schema_version",
    "script_version",
    "seed",
    "steps",
)

# ---------------------------------------------------------------------------
# Pure-Python BIP-340 Schnorr over secp256k1 (zero external native deps)
# ---------------------------------------------------------------------------

_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def _point_add(
    p1: tuple[int, int] | None, p2: tuple[int, int] | None
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, _SECP256K1_P - 2, _SECP256K1_P)) % _SECP256K1_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, _SECP256K1_P - 2, _SECP256K1_P)) % _SECP256K1_P
    x3 = (lam * lam - x1 - x2) % _SECP256K1_P
    y3 = (lam * (x1 - x3) - y1) % _SECP256K1_P
    return (x3, y3)


def _point_mul(point: tuple[int, int] | None, scalar: int) -> tuple[int, int] | None:
    result: tuple[int, int] | None = None
    addend = point
    k = scalar % _SECP256K1_N
    while k > 0:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _lift_x(x: int) -> tuple[int, int] | None:
    if x >= _SECP256K1_P:
        return None
    y_sq = (pow(x, 3, _SECP256K1_P) + 7) % _SECP256K1_P
    y = pow(y_sq, (_SECP256K1_P + 1) // 4, _SECP256K1_P)
    if pow(y, 2, _SECP256K1_P) != y_sq:
        return None
    return (x, y if y % 2 == 0 else _SECP256K1_P - y)


def generate_secp256k1_privkey_hex() -> str:
    """Generate a cryptographically random 32-byte secp256k1 private key (hex).

    Callers MUST NEVER serialize this value into evidence bundles, logs, or fixtures.
    """
    while True:
        candidate = secrets.token_bytes(32)
        val = int.from_bytes(candidate, "big")
        if 1 <= val < _SECP256K1_N:
            return candidate.hex()


def derive_xonly_pubkey_hex(privkey_hex: str) -> str:
    """Derive the 32-byte x-only BIP-340 public key (64-char lowercase hex)."""
    if not _is_hex_digest(privkey_hex):
        raise SchemaValidationError("Invalid secp256k1 private key hex")
    d0 = int.from_bytes(bytes.fromhex(privkey_hex), "big")
    if not (1 <= d0 < _SECP256K1_N):
        raise SchemaValidationError("secp256k1 private key scalar out of range")
    pt = _point_mul(_SECP256K1_G, d0)
    if pt is None:
        raise SchemaValidationError("Failed to derive public key")
    return pt[0].to_bytes(32, "big").hex()


def bip340_sign(msg32: bytes, privkey_hex: str, aux_rand: bytes | None = None) -> str:
    """Create a 64-byte BIP-340 Schnorr signature (128-char lowercase hex) over ``msg32``."""
    if len(msg32) != 32:
        raise SchemaValidationError("BIP-340 message must be exactly 32 bytes")
    if not _is_hex_digest(privkey_hex):
        raise SchemaValidationError("Invalid secp256k1 private key hex")
    if aux_rand is None:
        aux_rand = secrets.token_bytes(32)
    if len(aux_rand) != 32:
        raise SchemaValidationError("BIP-340 aux_rand must be exactly 32 bytes")

    d0 = int.from_bytes(bytes.fromhex(privkey_hex), "big")
    if not (1 <= d0 < _SECP256K1_N):
        raise SchemaValidationError("secp256k1 private key scalar out of range")
    pt = _point_mul(_SECP256K1_G, d0)
    if pt is None:
        raise SchemaValidationError("Invalid secp256k1 public key point")
    d = d0 if pt[1] % 2 == 0 else _SECP256K1_N - d0
    pk_bytes = pt[0].to_bytes(32, "big")

    aux_hash = _tagged_hash("BIP0340/aux", aux_rand)
    t = bytes(a ^ b for a, b in zip(d.to_bytes(32, "big"), aux_hash))
    rand = _tagged_hash("BIP0340/nonce", t + pk_bytes + msg32)
    k0 = int.from_bytes(rand, "big") % _SECP256K1_N
    if k0 == 0:
        raise SchemaValidationError("BIP-340 nonce derivation produced zero scalar")
    r_pt = _point_mul(_SECP256K1_G, k0)
    if r_pt is None:
        raise SchemaValidationError("BIP-340 nonce point is infinity")
    k = k0 if r_pt[1] % 2 == 0 else _SECP256K1_N - k0
    r_bytes = r_pt[0].to_bytes(32, "big")

    e = int.from_bytes(_tagged_hash("BIP0340/challenge", r_bytes + pk_bytes + msg32), "big")
    e %= _SECP256K1_N
    s_bytes = ((k + e * d) % _SECP256K1_N).to_bytes(32, "big")
    sig_bytes = r_bytes + s_bytes
    if not bip340_verify(msg32, pk_bytes.hex(), sig_bytes.hex()):
        raise SchemaValidationError("Generated BIP-340 signature failed self-verification")
    return sig_bytes.hex()


def bip340_verify(msg32: bytes, pubkey_hex: str, sig_hex: str) -> bool:
    """Verify a 64-byte BIP-340 Schnorr signature over a 32-byte message."""
    if len(msg32) != 32:
        return False
    if not _is_hex_digest(pubkey_hex) or not _is_hex_sig(sig_hex):
        return False
    pk_bytes = bytes.fromhex(pubkey_hex)
    sig_bytes = bytes.fromhex(sig_hex)
    pt = _lift_x(int.from_bytes(pk_bytes, "big"))
    if pt is None:
        return False
    r = int.from_bytes(sig_bytes[:32], "big")
    s = int.from_bytes(sig_bytes[32:], "big")
    if r >= _SECP256K1_P or s >= _SECP256K1_N:
        return False
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", sig_bytes[:32] + pk_bytes + msg32), "big")
    e %= _SECP256K1_N
    r_pt = _point_add(_point_mul(_SECP256K1_G, s), _point_mul(pt, _SECP256K1_N - e))
    if r_pt is None or r_pt[1] % 2 != 0 or r_pt[0] != r:
        return False
    return True


class SchemaValidationError(ValueError):
    """Raised when an RSI evidence bundle or Nostr event violates the canonical contract."""


def _is_hex_digest(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def _is_hex_sig(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 128:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def scale_metric(value: float) -> int:
    """Convert a finite float metric to a deterministic scaled integer (1e6)."""
    fval = float(value)
    if not math.isfinite(fval):
        raise SchemaValidationError(f"Non-finite metric value cannot be serialized: {value!r}")
    return int(round(fval * METRIC_SCALE))


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize an object to deterministic, compact UTF-8 JSON with sorted keys."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def blake3_hex(data: bytes) -> str:
    """Compute lowercase 64-char hex BLAKE3 digest matching ``arkhe_core::hash_blake3``."""
    return blake3.blake3(data).hexdigest()


def compute_bundle_header_digest(
    *,
    dim: int,
    mode: str,
    n_samples: int,
    optimizer: str,
    quasi_periodic_modulus: int,
    script_version: str,
    seed: int,
) -> str:
    """Compute canonical BLAKE3 digest over top-level RSI bundle header metadata."""
    canonical_header = {
        "dim": int(dim),
        "mode": str(mode),
        "n_samples": int(n_samples),
        "optimizer": str(optimizer),
        "quasi_periodic_modulus": int(quasi_periodic_modulus),
        "script_version": str(script_version),
        "seed": int(seed),
    }
    return blake3_hex(canonical_json_bytes(canonical_header))


def compute_state_weight_norm(state: Any) -> float:
    """Compute L2 Frobenius norm over model parameters ``(B, W1, b1, W2, b2, Lambda)``."""
    sq_sum = 0.0
    for field_name in ("B", "W1", "b1", "W2", "b2", "Lambda"):
        arr = np.asarray(getattr(state, field_name), dtype=np.float64)
        if not np.all(np.isfinite(arr)):
            raise SchemaValidationError(f"Non-finite parameter tensor in {field_name}")
        sq_sum += float(np.sum(arr * arr))
    return math.sqrt(sq_sum)


def compute_param_delta_hash(prev_state: Any, next_state: Any) -> str:
    """Compute BLAKE3 digest of little-endian float32 parameter deltas."""
    hasher = blake3.blake3()
    for field_name in ("B", "W1", "b1", "W2", "b2", "Lambda"):
        prev_arr = np.asarray(getattr(prev_state, field_name), dtype=np.float32)
        next_arr = np.asarray(getattr(next_state, field_name), dtype=np.float32)
        delta = np.ascontiguousarray(next_arr - prev_arr, dtype="<f4")
        if not np.all(np.isfinite(delta)):
            raise SchemaValidationError(f"Non-finite parameter delta in {field_name}")
        hasher.update(field_name.encode("ascii"))
        hasher.update(b":")
        hasher.update(delta.tobytes())
    return hasher.hexdigest()


def compute_metric_delta_hash(
    *,
    entropy_e6: int,
    purity_e6: int,
    visibility_e6: int,
    effective_rank_e6: int,
    loss_e6: int,
    grad_norm_e6: int,
    weight_norm_e6: int | None = None,
) -> str:
    """Compute BLAKE3 digest of the canonical scaled metric dictionary."""
    canonical_metrics: dict[str, int] = {
        "effective_rank_e6": int(effective_rank_e6),
        "entropy_e6": int(entropy_e6),
        "grad_norm_e6": int(grad_norm_e6),
        "loss_e6": int(loss_e6),
        "purity_e6": int(purity_e6),
        "visibility_e6": int(visibility_e6),
    }
    if weight_norm_e6 is not None:
        canonical_metrics["weight_norm_e6"] = int(weight_norm_e6)
    return blake3_hex(canonical_json_bytes(canonical_metrics))


def compute_nostr_state_digest(
    *,
    bundle_header_digest: str,
    dim: int,
    effective_rank: float,
    mode: str,
    purity: float,
    s_measure: float,
    timestamp: str,
    version: str,
    visibility: float,
    lambda_ratio: float | None = None,
) -> str:
    """Compute deterministic BLAKE3 digest over canonical kind:39000 telemetry state."""
    if not _is_hex_digest(bundle_header_digest):
        raise SchemaValidationError(f"Invalid bundle_header_digest: {bundle_header_digest!r}")
    if not isinstance(timestamp, str) or not timestamp.strip():
        raise SchemaValidationError("nostr_event.content.timestamp must be a non-empty string")
    canonical: dict[str, Any] = {
        "bundle_header_digest": str(bundle_header_digest),
        "dim": int(dim),
        "effective_rank_e6": scale_metric(effective_rank),
        "mode": str(mode),
        "purity_e6": scale_metric(purity),
        "s_measure_e6": scale_metric(s_measure),
        "timestamp": str(timestamp),
        "version": str(version),
        "visibility_e6": scale_metric(visibility),
    }
    if lambda_ratio is not None:
        canonical["lambda_ratio_e6"] = scale_metric(lambda_ratio)
    return blake3_hex(canonical_json_bytes(canonical))


def _compute_nostr_state_digest_v1(
    *,
    dim: int,
    effective_rank: float,
    mode: str,
    purity: float,
    s_measure: float,
    version: str,
    visibility: float,
) -> str:
    canonical = {
        "dim": int(dim),
        "effective_rank_e6": scale_metric(effective_rank),
        "mode": str(mode),
        "purity_e6": scale_metric(purity),
        "s_measure_e6": scale_metric(s_measure),
        "version": str(version),
        "visibility_e6": scale_metric(visibility),
    }
    return blake3_hex(canonical_json_bytes(canonical))


def canonical_nostr_content_json(content: Mapping[str, Any]) -> str:
    """Serialize ``nostr_event.content`` to an integer-only canonical JSON string for NIP-01.

    All floating-point metrics are scaled via ``scale_metric`` (1e6) so Python and Rust
    produce byte-for-byte identical NIP-01 ``serialized_content`` strings without float
    formatting drift.
    """
    canonical: dict[str, Any] = {
        "dim": int(content["dim"]),
        "effective_rank_e6": scale_metric(content["effective_rank"]),
        "mode": str(content["mode"]),
        "purity_e6": scale_metric(content["purity"]),
        "s_measure_e6": scale_metric(content["s_measure"]),
        "timestamp": str(content["timestamp"]),
        "version": str(content["version"]),
        "visibility_e6": scale_metric(content["visibility"]),
    }
    if content.get("accumulator_hash") is not None:
        canonical["accumulator_hash"] = str(content["accumulator_hash"])
    if content.get("bundle_header_digest") is not None:
        canonical["bundle_header_digest"] = str(content["bundle_header_digest"])
    if content.get("delta_bundle_digest") is not None:
        canonical["delta_bundle_digest"] = str(content["delta_bundle_digest"])
    if content.get("lambda_ratio") is not None:
        canonical["lambda_ratio_e6"] = scale_metric(content["lambda_ratio"])
    if content.get("schema_version") is not None:
        canonical["schema_version"] = str(content["schema_version"])
    if content.get("state_digest") is not None:
        canonical["state_digest"] = str(content["state_digest"])
    return canonical_json_bytes(canonical).decode("utf-8")


def compute_nip01_event_id(
    *,
    pubkey: str,
    created_at: int,
    kind: int,
    tags: Sequence[Sequence[str]],
    serialized_content: str,
) -> str:
    """Compute NIP-01 event ID: SHA-256 of ``[0, pubkey, created_at, kind, tags, serialized_content]``."""
    if not _is_hex_digest(pubkey):
        raise SchemaValidationError(f"Invalid NIP-01 pubkey: {pubkey!r}")
    if not isinstance(created_at, int) or isinstance(created_at, bool) or created_at < 0:
        raise SchemaValidationError(f"Invalid NIP-01 created_at: {created_at!r}")
    if not isinstance(kind, int) or isinstance(kind, bool) or kind < 0:
        raise SchemaValidationError(f"Invalid NIP-01 kind: {kind!r}")
    normalized_tags = [[str(item) for item in tag] for tag in tags]
    preimage = json.dumps(
        [0, pubkey, int(created_at), int(kind), normalized_tags, str(serialized_content)],
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(preimage).hexdigest()


def sign_nostr_event(
    *,
    content: Mapping[str, Any],
    signing_key_hex: str,
    kind: int = 39000,
    created_at: int | None = None,
    tags: Sequence[Sequence[str]] | None = None,
    aux_rand: bytes | None = None,
) -> dict[str, Any]:
    """Assemble and BIP-340 sign a full NIP-01 ``kind:39000`` event."""
    pubkey = derive_xonly_pubkey_hex(signing_key_hex)
    ts = int(time.time()) if created_at is None else int(created_at)
    event_tags: list[list[str]] = (
        [[str(item) for item in tag] for tag in tags]
        if tags is not None
        else [
            ["d", "arkhe-rsi"],
            ["schema", str(content.get("schema_version", SCHEMA_VERSION))],
        ]
    )
    serialized_content = canonical_nostr_content_json(content)
    event_id = compute_nip01_event_id(
        pubkey=pubkey,
        created_at=ts,
        kind=int(kind),
        tags=event_tags,
        serialized_content=serialized_content,
    )
    sig = bip340_sign(bytes.fromhex(event_id), signing_key_hex, aux_rand=aux_rand)
    return {
        "content": dict(content),
        "created_at": ts,
        "id": event_id,
        "kind": int(kind),
        "pubkey": pubkey,
        "sig": sig,
        "tags": event_tags,
    }


def compute_delta_bundle_digest(delta_digests: Sequence[str]) -> str:
    """Compute BLAKE3 digest over the ordered sequence of step delta digests."""
    hasher = blake3.blake3()
    for digest_hex in delta_digests:
        if not _is_hex_digest(digest_hex):
            raise SchemaValidationError(f"Invalid step delta digest: {digest_hex!r}")
        hasher.update(bytes.fromhex(digest_hex))
    return hasher.hexdigest()


class WindingAccumulator:
    """Python mirror of ``arkhe_ann_spec::WindingAccumulatorState``."""

    def __init__(self, modulus: int = DEFAULT_QUASI_PERIODIC_MODULUS) -> None:
        if modulus <= 0:
            raise ValueError("quasi_periodic_modulus must be positive")
        self.winding_index: int = 0
        self.accumulator_hash: bytes = bytes(32)
        self.quasi_periodic_modulus: int = int(modulus)
        self.invariant_roots: list[str] = []

    @property
    def accumulator_hash_hex(self) -> str:
        return self.accumulator_hash.hex()

    def wind_step(self, state_delta: bytes) -> str:
        self.winding_index = (self.winding_index + 1) % self.quasi_periodic_modulus
        data = (
            self.accumulator_hash
            + self.winding_index.to_bytes(8, byteorder="big", signed=False)
            + state_delta
        )
        self.accumulator_hash = blake3.blake3(data).digest()
        hex_digest = self.accumulator_hash.hex()
        self.invariant_roots.append(hex_digest)
        return hex_digest

    @staticmethod
    def verify_state_transition(
        previous_hash_hex: str,
        delta: bytes,
        expected_hash_hex: str,
        step: int,
    ) -> bool:
        if not (_is_hex_digest(previous_hash_hex) and _is_hex_digest(expected_hash_hex)):
            return False
        data = (
            bytes.fromhex(previous_hash_hex)
            + int(step).to_bytes(8, byteorder="big", signed=False)
            + delta
        )
        return blake3.blake3(data).hexdigest() == expected_hash_hex


def build_step_delta_payload(
    *,
    step_index: int,
    script_version: str,
    mode: str,
    optimizer: str,
    entropy: float,
    purity: float,
    visibility: float,
    effective_rank: float,
    loss: float,
    grad_norm: float,
    weight_norm: float,
    param_delta_hash: str,
) -> dict[str, Any]:
    """Construct a canonical v2 step-delta payload dictionary with exact sorted keys."""
    if not _is_hex_digest(param_delta_hash):
        raise SchemaValidationError(f"Invalid param_delta_hash: {param_delta_hash!r}")

    entropy_e6 = scale_metric(entropy)
    purity_e6 = scale_metric(purity)
    visibility_e6 = scale_metric(visibility)
    effective_rank_e6 = scale_metric(effective_rank)
    loss_e6 = scale_metric(loss)
    grad_norm_e6 = scale_metric(grad_norm)
    weight_norm_e6 = scale_metric(weight_norm)
    metric_delta_hash = compute_metric_delta_hash(
        entropy_e6=entropy_e6,
        purity_e6=purity_e6,
        visibility_e6=visibility_e6,
        effective_rank_e6=effective_rank_e6,
        loss_e6=loss_e6,
        grad_norm_e6=grad_norm_e6,
        weight_norm_e6=weight_norm_e6,
    )

    return {
        "effective_rank_e6": effective_rank_e6,
        "entropy_e6": entropy_e6,
        "grad_norm_e6": grad_norm_e6,
        "loss_e6": loss_e6,
        "metric_delta_hash": metric_delta_hash,
        "mode": str(mode),
        "optimizer": str(optimizer),
        "param_delta_hash": param_delta_hash,
        "purity_e6": purity_e6,
        "schema_version": SCHEMA_VERSION,
        "script_version": str(script_version),
        "step_index": int(step_index),
        "visibility_e6": visibility_e6,
        "weight_norm_e6": weight_norm_e6,
    }


def build_evidence_bundle(
    *,
    initial_state: Any,
    hist: Mapping[str, Any],
    script_version: str,
    mode: str,
    optimizer: str,
    dim: int,
    n_samples: int,
    seed: int,
    nostr_event: Mapping[str, Any],
    quasi_periodic_modulus: int = DEFAULT_QUASI_PERIODIC_MODULUS,
    signing_key_hex: str | None = None,
    created_at: int | None = None,
    aux_rand: bytes | None = None,
) -> dict[str, Any]:
    """Build a complete canonical v2 signed RSI step-delta evidence bundle."""
    n_steps = len(hist.get("S", []))
    if n_steps == 0:
        raise SchemaValidationError("Cannot build evidence bundle from zero completed steps")

    grad_key = "grad_norm" if "grad_norm" in hist else "global_norm"
    acc = WindingAccumulator(modulus=quasi_periodic_modulus)
    records: list[dict[str, Any]] = []
    delta_digests: list[str] = []

    prev_state = initial_state
    for idx in range(n_steps):
        next_state = hist["states"][idx]
        param_delta_hash = compute_param_delta_hash(prev_state, next_state)
        weight_norm = compute_state_weight_norm(next_state)
        payload = build_step_delta_payload(
            step_index=idx + 1,
            script_version=script_version,
            mode=mode,
            optimizer=optimizer,
            entropy=hist["S"][idx],
            purity=hist["P"][idx],
            visibility=hist["V"][idx],
            effective_rank=hist["eff_rank"][idx],
            loss=hist["loss"][idx],
            grad_norm=hist[grad_key][idx],
            weight_norm=weight_norm,
            param_delta_hash=param_delta_hash,
        )
        canonical_delta = canonical_json_bytes(payload)
        delta_digest = blake3_hex(canonical_delta)
        prev_hash_hex = acc.accumulator_hash_hex
        next_hash_hex = acc.wind_step(canonical_delta)
        delta_digests.append(delta_digest)
        records.append(
            {
                "accumulator_hash": next_hash_hex,
                "delta_digest": delta_digest,
                "payload": payload,
                "previous_accumulator_hash": prev_hash_hex,
                "winding_index": acc.winding_index,
            }
        )
        prev_state = next_state

    final_hash_hex = acc.accumulator_hash_hex
    bundle_digest = compute_delta_bundle_digest(delta_digests)
    header_digest = compute_bundle_header_digest(
        dim=int(dim),
        mode=str(mode),
        n_samples=int(n_samples),
        optimizer=str(optimizer),
        quasi_periodic_modulus=int(quasi_periodic_modulus),
        script_version=str(script_version),
        seed=int(seed),
    )

    bound_nostr_content = dict(nostr_event.get("content", {}))
    bound_nostr_content["accumulator_hash"] = final_hash_hex
    bound_nostr_content["bundle_header_digest"] = header_digest
    bound_nostr_content["delta_bundle_digest"] = bundle_digest
    bound_nostr_content["dim"] = int(dim)
    bound_nostr_content["mode"] = str(mode)
    bound_nostr_content["schema_version"] = SCHEMA_VERSION
    bound_nostr_content["version"] = str(script_version)
    bound_nostr_content["state_digest"] = compute_nostr_state_digest(
        bundle_header_digest=header_digest,
        dim=bound_nostr_content["dim"],
        effective_rank=bound_nostr_content["effective_rank"],
        lambda_ratio=bound_nostr_content.get("lambda_ratio"),
        mode=bound_nostr_content["mode"],
        purity=bound_nostr_content["purity"],
        s_measure=bound_nostr_content["s_measure"],
        timestamp=bound_nostr_content["timestamp"],
        version=bound_nostr_content["version"],
        visibility=bound_nostr_content["visibility"],
    )

    key_hex = signing_key_hex if signing_key_hex is not None else generate_secp256k1_privkey_hex()
    ev_created_at = (
        created_at
        if created_at is not None
        else nostr_event.get("created_at")
    )
    tags = [
        ["d", "arkhe-rsi"],
        ["schema", SCHEMA_VERSION],
        ["header", header_digest],
    ]
    bound_nostr = sign_nostr_event(
        content=bound_nostr_content,
        signing_key_hex=key_hex,
        kind=int(nostr_event.get("kind", 39000)),
        created_at=ev_created_at,
        tags=tags,
        aux_rand=aux_rand,
    )

    bundle = {
        "bundle_header_digest": header_digest,
        "dim": int(dim),
        "final_accumulator_hash": final_hash_hex,
        "mode": str(mode),
        "n_samples": int(n_samples),
        "nostr_event": bound_nostr,
        "optimizer": str(optimizer),
        "quasi_periodic_modulus": int(quasi_periodic_modulus),
        "schema_version": SCHEMA_VERSION,
        "script_version": str(script_version),
        "seed": int(seed),
        "steps": records,
    }
    validate_evidence_bundle(bundle, trusted_pubkeys={bound_nostr["pubkey"]})
    return bundle


def _validate_trusted_pubkeys(trusted_pubkeys: Collection[str] | None) -> set[str]:
    if not trusted_pubkeys:
        raise SchemaValidationError("trusted_pubkeys allowlist cannot be empty (fail closed)")
    normalized: set[str] = set()
    for pk in trusted_pubkeys:
        if not _is_hex_digest(pk):
            raise SchemaValidationError(f"Invalid trusted publisher pubkey: {pk!r}")
        normalized.add(pk)
    return normalized


def validate_nostr_event(
    event: Mapping[str, Any],
    *,
    trusted_pubkeys: Collection[str] | None = None,
    require_accumulator_binding: bool = False,
    allow_legacy_v1_migration: bool = False,
) -> None:
    """Validate a NIP-01 kind:39000 Nostr event, BIP-340 signature, and canonical digests."""
    allowed_pubkeys = _validate_trusted_pubkeys(trusted_pubkeys)

    if not isinstance(event, Mapping):
        raise SchemaValidationError("nostr_event must be a JSON object")
    if event.get("kind") != 39000:
        raise SchemaValidationError(f"Expected nostr_event.kind == 39000, got {event.get('kind')!r}")

    content = event.get("content")
    if not isinstance(content, Mapping):
        raise SchemaValidationError("nostr_event.content must be a JSON object")

    schema_version = content.get("schema_version")
    is_v1 = schema_version == SCHEMA_VERSION_V1
    if schema_version == SCHEMA_VERSION:
        pass
    elif is_v1 and allow_legacy_v1_migration:
        pass
    else:
        raise SchemaValidationError(f"Unsupported nostr_event schema_version: {schema_version!r}")

    required_fields = [
        "dim",
        "effective_rank",
        "mode",
        "purity",
        "s_measure",
        "schema_version",
        "state_digest",
        "timestamp",
        "version",
        "visibility",
    ]
    if not is_v1:
        required_fields.append("bundle_header_digest")
    for field in required_fields:
        if field not in content:
            raise SchemaValidationError(f"Missing required nostr_event.content field: {field}")

    if not isinstance(content["timestamp"], str) or not content["timestamp"].strip():
        raise SchemaValidationError("nostr_event.content.timestamp must be a non-empty string")

    if is_v1:
        expected_state_digest = _compute_nostr_state_digest_v1(
            dim=content["dim"],
            effective_rank=content["effective_rank"],
            mode=content["mode"],
            purity=content["purity"],
            s_measure=content["s_measure"],
            version=content["version"],
            visibility=content["visibility"],
        )
    else:
        expected_state_digest = compute_nostr_state_digest(
            bundle_header_digest=content["bundle_header_digest"],
            dim=content["dim"],
            effective_rank=content["effective_rank"],
            lambda_ratio=content.get("lambda_ratio"),
            mode=content["mode"],
            purity=content["purity"],
            s_measure=content["s_measure"],
            timestamp=content["timestamp"],
            version=content["version"],
            visibility=content["visibility"],
        )

    if content["state_digest"] != expected_state_digest:
        raise SchemaValidationError(
            f"nostr_event.content.state_digest mismatch: expected {expected_state_digest}, "
            f"got {content['state_digest']!r}"
        )

    if require_accumulator_binding:
        if not _is_hex_digest(content.get("accumulator_hash")):
            raise SchemaValidationError("Missing or invalid nostr_event.content.accumulator_hash")
        if not _is_hex_digest(content.get("delta_bundle_digest")):
            raise SchemaValidationError("Missing or invalid nostr_event.content.delta_bundle_digest")

    if is_v1:
        return

    # Full NIP-01 + BIP-340 verification (mandatory for v2)
    for field in ("id", "pubkey", "created_at", "tags", "sig"):
        if field not in event or event[field] is None:
            raise SchemaValidationError(f"Missing required NIP-01 field: nostr_event.{field}")

    pubkey = event["pubkey"]
    if not _is_hex_digest(pubkey):
        raise SchemaValidationError(f"Invalid NIP-01 pubkey format: {pubkey!r}")
    if pubkey not in allowed_pubkeys:
        raise SchemaValidationError(f"Untrusted NIP-01 publisher pubkey: {pubkey}")

    created_at = event["created_at"]
    if not isinstance(created_at, int) or isinstance(created_at, bool) or created_at < 0:
        raise SchemaValidationError(f"Invalid NIP-01 created_at: {created_at!r}")

    tags = event["tags"]
    if not isinstance(tags, list) or not all(
        isinstance(t, list) and all(isinstance(v, str) for v in t) for t in tags
    ):
        raise SchemaValidationError("Invalid NIP-01 tags: must be list[list[str]]")

    event_id = event["id"]
    if not _is_hex_digest(event_id):
        raise SchemaValidationError(f"Invalid NIP-01 event id format: {event_id!r}")

    sig = event["sig"]
    if not _is_hex_sig(sig):
        raise SchemaValidationError("Missing or invalid NIP-01 BIP-340 sig format")

    serialized_content = canonical_nostr_content_json(content)
    expected_id = compute_nip01_event_id(
        pubkey=pubkey,
        created_at=created_at,
        kind=int(event["kind"]),
        tags=tags,
        serialized_content=serialized_content,
    )
    if event_id != expected_id:
        raise SchemaValidationError(
            f"NIP-01 event id mismatch: expected {expected_id}, got {event_id}"
        )

    if not bip340_verify(bytes.fromhex(event_id), pubkey, sig):
        raise SchemaValidationError("Invalid NIP-01 BIP-340 Schnorr signature")


def validate_evidence_bundle(
    bundle: Mapping[str, Any],
    *,
    trusted_pubkeys: Collection[str] | None = None,
    allow_legacy_v1_migration: bool = False,
) -> str:
    """Validate a canonical RSI evidence bundle, NIP-01 signature, metadata, and BLAKE3 chain.

    Returns the verified ``final_accumulator_hash``.
    """
    allowed_pubkeys = _validate_trusted_pubkeys(trusted_pubkeys)

    if not isinstance(bundle, Mapping):
        raise SchemaValidationError("Evidence bundle must be a JSON object")

    schema_version = bundle.get("schema_version")
    is_v1 = schema_version == SCHEMA_VERSION_V1
    if schema_version == SCHEMA_VERSION:
        expected_bundle_keys = BUNDLE_KEYS_ORDERED
        expected_payload_keys = PAYLOAD_KEYS_ORDERED
    elif is_v1 and allow_legacy_v1_migration:
        expected_bundle_keys = BUNDLE_KEYS_ORDERED_V1
        expected_payload_keys = PAYLOAD_KEYS_ORDERED_V1
    else:
        raise SchemaValidationError(f"Unsupported schema_version: {schema_version!r}")

    if tuple(sorted(bundle.keys())) != expected_bundle_keys:
        raise SchemaValidationError(
            f"Bundle keys mismatch: expected {expected_bundle_keys}, "
            f"got {tuple(sorted(bundle.keys()))}"
        )

    modulus = bundle["quasi_periodic_modulus"]
    if not isinstance(modulus, int) or isinstance(modulus, bool) or modulus <= 0:
        raise SchemaValidationError(f"Invalid quasi_periodic_modulus: {modulus!r}")

    computed_header_digest = compute_bundle_header_digest(
        dim=bundle["dim"],
        mode=bundle["mode"],
        n_samples=bundle["n_samples"],
        optimizer=bundle["optimizer"],
        quasi_periodic_modulus=modulus,
        script_version=bundle["script_version"],
        seed=bundle["seed"],
    )
    if not is_v1:
        if bundle["bundle_header_digest"] != computed_header_digest:
            raise SchemaValidationError("Bundle bundle_header_digest mismatch")

    steps = bundle["steps"]
    if not isinstance(steps, list) or len(steps) == 0:
        raise SchemaValidationError("Evidence bundle must contain at least one step record")

    acc = WindingAccumulator(modulus=modulus)
    delta_digests: list[str] = []

    for idx, record in enumerate(steps, start=1):
        if not isinstance(record, Mapping):
            raise SchemaValidationError(f"Step {idx} record must be a JSON object")
        if tuple(sorted(record.keys())) != RECORD_KEYS_ORDERED:
            raise SchemaValidationError(f"Step {idx} record keys do not match canonical schema")

        payload = record["payload"]
        if not isinstance(payload, Mapping):
            raise SchemaValidationError(f"Step {idx} payload must be a JSON object")
        if tuple(sorted(payload.keys())) != expected_payload_keys:
            raise SchemaValidationError(f"Step {idx} payload keys do not match canonical schema")

        # Cross-layer metadata checks: bundle <-> step payload
        if payload["schema_version"] != schema_version:
            raise SchemaValidationError(f"Step {idx} payload schema_version mismatch")
        if payload["mode"] != bundle["mode"]:
            raise SchemaValidationError(f"Step {idx} payload mode mismatch")
        if payload["optimizer"] != bundle["optimizer"]:
            raise SchemaValidationError(f"Step {idx} payload optimizer mismatch")
        if payload["script_version"] != bundle["script_version"]:
            raise SchemaValidationError(f"Step {idx} payload script_version mismatch")

        if payload["step_index"] != idx:
            raise SchemaValidationError(
                f"Step {idx} expected step_index={idx}, got {payload['step_index']!r}"
            )
        if not _is_hex_digest(payload["param_delta_hash"]):
            raise SchemaValidationError(f"Step {idx} invalid param_delta_hash")

        expected_metric_hash = compute_metric_delta_hash(
            entropy_e6=payload["entropy_e6"],
            purity_e6=payload["purity_e6"],
            visibility_e6=payload["visibility_e6"],
            effective_rank_e6=payload["effective_rank_e6"],
            loss_e6=payload["loss_e6"],
            grad_norm_e6=payload["grad_norm_e6"],
            weight_norm_e6=payload.get("weight_norm_e6"),
        )
        if payload["metric_delta_hash"] != expected_metric_hash:
            raise SchemaValidationError(f"Step {idx} metric_delta_hash mismatch")

        canonical_delta = canonical_json_bytes(payload)
        computed_delta_digest = blake3_hex(canonical_delta)
        if record["delta_digest"] != computed_delta_digest:
            raise SchemaValidationError(f"Step {idx} delta_digest mismatch")
        delta_digests.append(computed_delta_digest)

        prev_hash_hex = acc.accumulator_hash_hex
        if record["previous_accumulator_hash"] != prev_hash_hex:
            raise SchemaValidationError(f"Step {idx} previous_accumulator_hash mismatch")

        next_hash_hex = acc.wind_step(canonical_delta)
        if record["winding_index"] != acc.winding_index:
            raise SchemaValidationError(f"Step {idx} winding_index mismatch")
        if record["accumulator_hash"] != next_hash_hex:
            raise SchemaValidationError(f"Step {idx} accumulator_hash mismatch")
        if not acc.verify_state_transition(
            prev_hash_hex, canonical_delta, next_hash_hex, record["winding_index"]
        ):
            raise SchemaValidationError(f"Step {idx} verify_state_transition failed")

    final_hash_hex = acc.accumulator_hash_hex
    if bundle["final_accumulator_hash"] != final_hash_hex:
        raise SchemaValidationError("Bundle final_accumulator_hash mismatch")

    validate_nostr_event(
        bundle["nostr_event"],
        trusted_pubkeys=allowed_pubkeys,
        require_accumulator_binding=True,
        allow_legacy_v1_migration=allow_legacy_v1_migration,
    )
    nostr_content = bundle["nostr_event"]["content"]

    # Cross-layer metadata checks: bundle <-> nostr_event.content
    if nostr_content["schema_version"] != schema_version:
        raise SchemaValidationError("nostr_event schema_version does not match bundle")
    if nostr_content["dim"] != bundle["dim"]:
        raise SchemaValidationError("nostr_event dim does not match bundle")
    if nostr_content["mode"] != bundle["mode"]:
        raise SchemaValidationError("nostr_event mode does not match bundle")
    if nostr_content["version"] != bundle["script_version"]:
        raise SchemaValidationError("nostr_event version does not match bundle script_version")
    if not is_v1 and nostr_content["bundle_header_digest"] != computed_header_digest:
        raise SchemaValidationError("nostr_event bundle_header_digest mismatch")
    if nostr_content["accumulator_hash"] != final_hash_hex:
        raise SchemaValidationError("nostr_event accumulator_hash does not match bundle final hash")
    expected_bundle_digest = compute_delta_bundle_digest(delta_digests)
    if nostr_content["delta_bundle_digest"] != expected_bundle_digest:
        raise SchemaValidationError("nostr_event delta_bundle_digest mismatch")

    return final_hash_hex


def write_evidence_bundle(
    path: str | Path,
    bundle: Mapping[str, Any],
    *,
    trusted_pubkeys: Collection[str] | None = None,
) -> Path:
    """Validate and write a canonical JSON evidence bundle to disk."""
    pubkeys = trusted_pubkeys
    if pubkeys is None:
        ev_pk = bundle.get("nostr_event", {}).get("pubkey")
        if _is_hex_digest(ev_pk):
            pubkeys = {ev_pk}
    validate_evidence_bundle(bundle, trusted_pubkeys=pubkeys)
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(canonical_json_bytes(bundle) + b"\n")
    return out_path


def load_and_validate_evidence_file(
    path: str | Path,
    *,
    trusted_pubkeys: Collection[str] | None = None,
    allow_legacy_v1_migration: bool = False,
) -> dict[str, Any]:
    """Load an evidence bundle JSON file, verify NIP-01 signature, and validate digests."""
    raw_text = Path(path).read_text(encoding="utf-8")
    data = json.loads(raw_text)
    validate_evidence_bundle(
        data,
        trusted_pubkeys=trusted_pubkeys,
        allow_legacy_v1_migration=allow_legacy_v1_migration,
    )
    return data


def _cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate canonical RSI step-delta evidence files")
    sub = parser.add_subparsers(dest="command", required=True)
    val_p = sub.add_parser("validate", help="Validate one or more evidence JSON files")
    val_p.add_argument("files", nargs="+", help="Paths to evidence JSON files")
    val_p.add_argument(
        "--trusted-pubkey",
        action="append",
        dest="trusted_pubkeys",
        default=[],
        help="Trusted 64-char hex x-only secp256k1 publisher pubkey (repeatable)",
    )
    val_p.add_argument(
        "--allow-legacy-v1",
        action="store_true",
        help="Explicitly allow legacy arkhe.rsi.step_delta.v1 migration bundles",
    )
    args = parser.parse_args(argv)

    if args.command == "validate":
        for file_path in args.files:
            raw = json.loads(Path(file_path).read_text(encoding="utf-8"))
            pubkeys = list(args.trusted_pubkeys)
            if not pubkeys:
                ev_pk = raw.get("nostr_event", {}).get("pubkey")
                if _is_hex_digest(ev_pk):
                    pubkeys = [ev_pk]
            validate_evidence_bundle(
                raw,
                trusted_pubkeys=pubkeys,
                allow_legacy_v1_migration=args.allow_legacy_v1,
            )
            print(
                f"OK: {file_path} "
                f"(schema={raw['schema_version']}, steps={len(raw['steps'])}, "
                f"final_hash={raw['final_accumulator_hash'][:16]}..., "
                f"pubkey={raw['nostr_event'].get('pubkey', 'legacy')[:16]}...)"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli(sys.argv[1:]))
