"""Canonical RSI step-delta evidence schema and BLAKE3 winding accumulator.

Produces deterministic UTF-8 canonical JSON byte sequences that are byte-for-byte
identical to ``arkhe_ann_spec::rsi_evidence`` in ``arkhe-agi-p2p``, ensuring
BLAKE3 digests match ``arkhe_core::hash_blake3`` and ``WindingAccumulatorState``.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

import blake3
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
import numpy as np

SCHEMA_VERSION = "arkhe.rsi.step_delta.v1"
ENVELOPE_SCHEMA_VERSION = "arkhe.rsi.evidence_envelope.v2"
ENVELOPE_DOMAIN = "ARKHE:RSI:EVIDENCE_BUNDLE:v2"
DEFAULT_QUASI_PERIODIC_MODULUS = 1000
ZERO_DIGEST_HEX = "00" * 32
METRIC_SCALE = 1_000_000

ENVELOPE_KEYS_ORDERED = (
    "attestation",
    "bundle",
    "envelope_digest",
    "schema_version",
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
)

RECORD_KEYS_ORDERED = (
    "accumulator_hash",
    "delta_digest",
    "payload",
    "previous_accumulator_hash",
    "winding_index",
)

BUNDLE_KEYS_ORDERED = (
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


class SchemaValidationError(ValueError):
    """Raised when an RSI evidence bundle or Nostr event violates the canonical contract."""


def _is_hex_digest(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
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


def blake3_domain_hex(domain: str, data: bytes) -> str:
    """Compute domain-separated keyed BLAKE3 digest matching ``arkhe_core::hash_domain``."""
    key = blake3.blake3(b"ARKHE:DOMAIN_KEY:v1:" + domain.encode("utf-8")).digest()
    return blake3.blake3(data, key=key).hexdigest()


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
) -> str:
    """Compute BLAKE3 digest of the canonical scaled metric dictionary."""
    canonical_metrics = {
        "effective_rank_e6": int(effective_rank_e6),
        "entropy_e6": int(entropy_e6),
        "grad_norm_e6": int(grad_norm_e6),
        "loss_e6": int(loss_e6),
        "purity_e6": int(purity_e6),
        "visibility_e6": int(visibility_e6),
    }
    return blake3_hex(canonical_json_bytes(canonical_metrics))


def compute_nostr_state_digest(
    *,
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
    """Compute deterministic BLAKE3 digest over canonical kind:39000 telemetry metrics."""
    canonical = {
        "dim": int(dim),
        "effective_rank_e6": scale_metric(effective_rank),
        "lambda_ratio_e6": scale_metric(lambda_ratio) if lambda_ratio is not None else None,
        "mode": str(mode),
        "purity_e6": scale_metric(purity),
        "s_measure_e6": scale_metric(s_measure),
        "timestamp": str(timestamp),
        "version": str(version),
        "visibility_e6": scale_metric(visibility),
    }
    return blake3_hex(canonical_json_bytes(canonical))


def compute_envelope_digest(bundle: Mapping[str, Any]) -> str:
    """Compute domain-separated BLAKE3 digest (``ARKHE:RSI:EVIDENCE_BUNDLE:v2``)
    over all top-level metadata, step records, and ``nostr_event`` fields,
    byte-for-byte identical to ``arkhe_ann_spec::compute_envelope_digest``.
    """
    nostr_event = bundle["nostr_event"]
    content = nostr_event["content"]
    lambda_ratio = content.get("lambda_ratio")
    canonical_bundle = {
        "dim": int(bundle["dim"]),
        "final_accumulator_hash": str(bundle["final_accumulator_hash"]),
        "mode": str(bundle["mode"]),
        "n_samples": int(bundle["n_samples"]),
        "nostr_event": {
            "content": {
                "accumulator_hash": content.get("accumulator_hash"),
                "delta_bundle_digest": content.get("delta_bundle_digest"),
                "dim": int(content["dim"]),
                "effective_rank_e6": scale_metric(content["effective_rank"]),
                "lambda_ratio_e6": scale_metric(lambda_ratio)
                if lambda_ratio is not None
                else None,
                "mode": str(content["mode"]),
                "purity_e6": scale_metric(content["purity"]),
                "s_measure_e6": scale_metric(content["s_measure"]),
                "schema_version": content.get("schema_version"),
                "state_digest": content.get("state_digest"),
                "timestamp": str(content["timestamp"]),
                "version": str(content["version"]),
                "visibility_e6": scale_metric(content["visibility"]),
            },
            "kind": int(nostr_event["kind"]),
        },
        "optimizer": str(bundle["optimizer"]),
        "quasi_periodic_modulus": int(bundle["quasi_periodic_modulus"]),
        "schema_version": str(bundle["schema_version"]),
        "script_version": str(bundle["script_version"]),
        "seed": int(bundle["seed"]),
        "steps": bundle["steps"],
    }
    return blake3_domain_hex(ENVELOPE_DOMAIN, canonical_json_bytes(canonical_bundle))


def _parse_hex_bytes(value: str | bytes, expected_len: int, field_name: str) -> bytes:
    if isinstance(value, bytes):
        raw = value
    elif isinstance(value, str):
        try:
            raw = bytes.fromhex(value.strip())
        except ValueError as exc:
            raise SchemaValidationError(f"Invalid hex for {field_name}: {exc}") from exc
    else:
        raise SchemaValidationError(f"Invalid type for {field_name}: {type(value).__name__}")
    if len(raw) != expected_len:
        raise SchemaValidationError(
            f"Invalid byte length for {field_name}: expected {expected_len}, got {len(raw)}"
        )
    return raw


def sign_evidence_envelope(
    bundle: Mapping[str, Any],
    private_key_seed: bytes | str,
) -> dict[str, Any]:
    """Validate an RSI evidence bundle and seal it in a ``SignedRsiEvidenceEnvelope``."""
    validate_evidence_bundle(bundle)
    seed_bytes = _parse_hex_bytes(private_key_seed, 32, "ed25519_private_key_seed")
    priv_key = Ed25519PrivateKey.from_private_bytes(seed_bytes)
    pub_bytes = priv_key.public_key().public_bytes_raw()

    envelope_digest = compute_envelope_digest(bundle)
    signature = priv_key.sign(bytes.fromhex(envelope_digest))
    return {
        "attestation": {
            "public_key_hex": pub_bytes.hex(),
            "scheme": "ed25519",
            "signature_hex": signature.hex(),
        },
        "bundle": dict(bundle),
        "envelope_digest": envelope_digest,
        "schema_version": ENVELOPE_SCHEMA_VERSION,
    }


def verify_evidence_envelope(
    envelope: Mapping[str, Any],
    *,
    trusted_ed25519_pubkeys: Sequence[str | bytes],
) -> str:
    """Verify a ``SignedRsiEvidenceEnvelope`` against externally pinned Ed25519 trust roots.

    Fails closed when ``trusted_ed25519_pubkeys`` is empty, the signer key is untrusted,
    the signature is invalid, or any bundle field has been tampered with.
    Returns the verified ``final_accumulator_hash``.
    """
    if not isinstance(envelope, Mapping):
        raise SchemaValidationError("Evidence envelope must be a JSON object")
    if tuple(sorted(envelope.keys())) != ENVELOPE_KEYS_ORDERED:
        raise SchemaValidationError(
            f"Envelope keys mismatch: expected {ENVELOPE_KEYS_ORDERED}, "
            f"got {tuple(sorted(envelope.keys()))}"
        )
    if envelope["schema_version"] != ENVELOPE_SCHEMA_VERSION:
        raise SchemaValidationError(
            f"Unsupported envelope schema_version: {envelope['schema_version']!r}"
        )
    if not trusted_ed25519_pubkeys:
        raise SchemaValidationError("Trusted Ed25519 public key list cannot be empty (fail closed)")

    pinned_keys = {
        _parse_hex_bytes(k, 32, "trusted_ed25519_pubkey") for k in trusted_ed25519_pubkeys
    }

    declared_digest = envelope["envelope_digest"]
    if not _is_hex_digest(declared_digest):
        raise SchemaValidationError(f"Invalid envelope_digest: {declared_digest!r}")
    bundle = envelope["bundle"]
    if not isinstance(bundle, Mapping):
        raise SchemaValidationError("Envelope bundle must be a JSON object")
    try:
        computed_digest = compute_envelope_digest(bundle)
    except (KeyError, TypeError, ValueError) as exc:
        raise SchemaValidationError(f"Malformed bundle inside envelope: {exc}") from exc
    if declared_digest != computed_digest:
        raise SchemaValidationError("Envelope digest mismatch (bundle was altered)")

    attestation = envelope["attestation"]
    if not isinstance(attestation, Mapping):
        raise SchemaValidationError("Envelope attestation must be a JSON object")
    if attestation.get("scheme") != "ed25519":
        raise SchemaValidationError(
            f"Unsupported attestation scheme in Python verifier: {attestation.get('scheme')!r}"
        )
    pub_bytes = _parse_hex_bytes(
        attestation.get("public_key_hex", ""), 32, "attestation.public_key_hex"
    )
    if pub_bytes not in pinned_keys:
        raise SchemaValidationError("Envelope signer public key is not in pinned trust roots")
    sig_bytes = _parse_hex_bytes(
        attestation.get("signature_hex", ""), 64, "attestation.signature_hex"
    )
    try:
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(
            sig_bytes, bytes.fromhex(computed_digest)
        )
    except InvalidSignature as exc:
        raise SchemaValidationError("Invalid Ed25519 envelope signature") from exc

    return validate_evidence_bundle(bundle)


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
    param_delta_hash: str,
) -> dict[str, Any]:
    """Construct a canonical step-delta payload dictionary with exact sorted keys."""
    if not _is_hex_digest(param_delta_hash):
        raise SchemaValidationError(f"Invalid param_delta_hash: {param_delta_hash!r}")

    entropy_e6 = scale_metric(entropy)
    purity_e6 = scale_metric(purity)
    visibility_e6 = scale_metric(visibility)
    effective_rank_e6 = scale_metric(effective_rank)
    loss_e6 = scale_metric(loss)
    grad_norm_e6 = scale_metric(grad_norm)
    metric_delta_hash = compute_metric_delta_hash(
        entropy_e6=entropy_e6,
        purity_e6=purity_e6,
        visibility_e6=visibility_e6,
        effective_rank_e6=effective_rank_e6,
        loss_e6=loss_e6,
        grad_norm_e6=grad_norm_e6,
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
) -> dict[str, Any]:
    """Build a complete canonical RSI step-delta evidence bundle from a training run."""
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

    bound_nostr_content = dict(nostr_event.get("content", {}))
    bound_nostr_content["accumulator_hash"] = final_hash_hex
    bound_nostr_content["delta_bundle_digest"] = bundle_digest
    bound_nostr_content["schema_version"] = SCHEMA_VERSION

    bound_nostr = {
        "content": bound_nostr_content,
        "kind": int(nostr_event.get("kind", 39000)),
    }

    bundle = {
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
    validate_evidence_bundle(bundle)
    return bundle


def validate_nostr_event(
    event: Mapping[str, Any],
    *,
    require_accumulator_binding: bool = False,
) -> None:
    """Validate kind:39000 Nostr telemetry payload and canonical digest fields."""
    if not isinstance(event, Mapping):
        raise SchemaValidationError("nostr_event must be a JSON object")
    if event.get("kind") != 39000:
        raise SchemaValidationError(f"Expected nostr_event.kind == 39000, got {event.get('kind')!r}")

    content = event.get("content")
    if not isinstance(content, Mapping):
        raise SchemaValidationError("nostr_event.content must be a JSON object")

    required_fields = (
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
    )
    for field in required_fields:
        if field not in content:
            raise SchemaValidationError(f"Missing required nostr_event.content field: {field}")

    if content["schema_version"] != SCHEMA_VERSION:
        raise SchemaValidationError(
            f"Unsupported nostr_event schema_version: {content['schema_version']!r}"
        )

    if not isinstance(content["timestamp"], str) or not content["timestamp"].strip():
        raise SchemaValidationError("nostr_event.content.timestamp must be a non-empty string")

    expected_state_digest = compute_nostr_state_digest(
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


def validate_evidence_bundle(bundle: Mapping[str, Any]) -> str:
    """Validate a canonical RSI evidence bundle and replay its BLAKE3 accumulator chain.

    Returns the verified ``final_accumulator_hash``.
    """
    if not isinstance(bundle, Mapping):
        raise SchemaValidationError("Evidence bundle must be a JSON object")

    if tuple(sorted(bundle.keys())) != BUNDLE_KEYS_ORDERED:
        raise SchemaValidationError(
            f"Bundle keys mismatch: expected {BUNDLE_KEYS_ORDERED}, "
            f"got {tuple(sorted(bundle.keys()))}"
        )

    if bundle["schema_version"] != SCHEMA_VERSION:
        raise SchemaValidationError(f"Unsupported schema_version: {bundle['schema_version']!r}")

    if not isinstance(bundle["dim"], int) or bundle["dim"] <= 0:
        raise SchemaValidationError(f"Invalid dim: {bundle['dim']!r}")
    if not isinstance(bundle["n_samples"], int) or bundle["n_samples"] <= 0:
        raise SchemaValidationError(f"Invalid n_samples: {bundle['n_samples']!r}")

    modulus = bundle["quasi_periodic_modulus"]
    if not isinstance(modulus, int) or modulus <= 0:
        raise SchemaValidationError(f"Invalid quasi_periodic_modulus: {modulus!r}")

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
        if tuple(sorted(payload.keys())) != PAYLOAD_KEYS_ORDERED:
            raise SchemaValidationError(f"Step {idx} payload keys do not match canonical schema")

        if payload["schema_version"] != SCHEMA_VERSION:
            raise SchemaValidationError(f"Step {idx} payload schema_version mismatch")
        if payload["step_index"] != idx:
            raise SchemaValidationError(
                f"Step {idx} expected step_index={idx}, got {payload['step_index']!r}"
            )
        if payload["mode"] != bundle["mode"]:
            raise SchemaValidationError(
                f"Step {idx} payload mode ({payload['mode']!r}) != bundle mode ({bundle['mode']!r})"
            )
        if payload["optimizer"] != bundle["optimizer"]:
            raise SchemaValidationError(
                f"Step {idx} payload optimizer ({payload['optimizer']!r}) != bundle optimizer ({bundle['optimizer']!r})"
            )
        if payload["script_version"] != bundle["script_version"]:
            raise SchemaValidationError(
                f"Step {idx} payload script_version ({payload['script_version']!r}) != "
                f"bundle script_version ({bundle['script_version']!r})"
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

    validate_nostr_event(bundle["nostr_event"], require_accumulator_binding=True)
    nostr_content = bundle["nostr_event"]["content"]
    if nostr_content["dim"] != bundle["dim"]:
        raise SchemaValidationError(
            f"nostr_event dim ({nostr_content['dim']!r}) != bundle dim ({bundle['dim']!r})"
        )
    if nostr_content["mode"] != bundle["mode"]:
        raise SchemaValidationError(
            f"nostr_event mode ({nostr_content['mode']!r}) != bundle mode ({bundle['mode']!r})"
        )
    if nostr_content["version"] != bundle["script_version"]:
        raise SchemaValidationError(
            f"nostr_event version ({nostr_content['version']!r}) != "
            f"bundle script_version ({bundle['script_version']!r})"
        )
    if nostr_content["accumulator_hash"] != final_hash_hex:
        raise SchemaValidationError("nostr_event accumulator_hash does not match bundle final hash")
    expected_bundle_digest = compute_delta_bundle_digest(delta_digests)
    if nostr_content["delta_bundle_digest"] != expected_bundle_digest:
        raise SchemaValidationError("nostr_event delta_bundle_digest mismatch")

    return final_hash_hex


def write_evidence_bundle(path: str | Path, bundle: Mapping[str, Any]) -> Path:
    """Validate and write a canonical JSON evidence bundle to disk."""
    validate_evidence_bundle(bundle)
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(canonical_json_bytes(bundle) + b"\n")
    return out_path


def write_signed_envelope(path: str | Path, envelope: Mapping[str, Any]) -> Path:
    """Write a canonical ``SignedRsiEvidenceEnvelope`` JSON file to disk."""
    pub_hex = envelope["attestation"]["public_key_hex"]
    verify_evidence_envelope(envelope, trusted_ed25519_pubkeys=[pub_hex])
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(canonical_json_bytes(envelope) + b"\n")
    return out_path


def load_and_validate_evidence_file(path: str | Path) -> dict[str, Any]:
    """Load an evidence bundle JSON file, verify canonical formatting, and validate digests."""
    raw_text = Path(path).read_text(encoding="utf-8")
    data = json.loads(raw_text)
    validate_evidence_bundle(data)
    return data


def load_and_verify_envelope_file(
    path: str | Path,
    *,
    trusted_ed25519_pubkeys: Sequence[str | bytes],
) -> dict[str, Any]:
    """Load and verify a ``SignedRsiEvidenceEnvelope`` JSON file against pinned trust roots."""
    raw_text = Path(path).read_text(encoding="utf-8")
    data = json.loads(raw_text)
    verify_evidence_envelope(data, trusted_ed25519_pubkeys=trusted_ed25519_pubkeys)
    return data


def _cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate canonical RSI step-delta evidence files")
    sub = parser.add_subparsers(dest="command", required=True)
    val_p = sub.add_parser("validate", help="Validate one or more evidence JSON files")
    val_p.add_argument("files", nargs="+", help="Paths to evidence JSON files")

    env_p = sub.add_parser(
        "verify-envelope",
        help="Verify one or more signed RSI evidence envelope JSON files against pinned keys",
    )
    env_p.add_argument(
        "--trusted-pubkey",
        action="append",
        required=True,
        help="Pinned 32-byte Ed25519 public key (64 hex chars); may be repeated",
    )
    env_p.add_argument("files", nargs="+", help="Paths to signed envelope JSON files")
    args = parser.parse_args(argv)

    if args.command == "validate":
        for file_path in args.files:
            bundle = load_and_validate_evidence_file(file_path)
            print(
                f"OK: {file_path} "
                f"(schema={bundle['schema_version']}, steps={len(bundle['steps'])}, "
                f"final_hash={bundle['final_accumulator_hash'][:16]}...)"
            )
    elif args.command == "verify-envelope":
        for file_path in args.files:
            envelope = load_and_verify_envelope_file(
                file_path, trusted_ed25519_pubkeys=args.trusted_pubkey
            )
            bundle = envelope["bundle"]
            print(
                f"OK: {file_path} "
                f"(schema={envelope['schema_version']}, "
                f"envelope_digest={envelope['envelope_digest'][:16]}..., "
                f"steps={len(bundle['steps'])})"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli(sys.argv[1:]))
