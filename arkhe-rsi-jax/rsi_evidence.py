"""Canonical RSI step-delta evidence schema (v2) and BLAKE3 winding accumulator.

Produces deterministic UTF-8 canonical JSON byte sequences that are byte-for-byte
identical to ``arkhe_ann_spec::rsi_evidence`` in ``arkhe-agi-p2p``, ensuring
BLAKE3 digests match ``arkhe_core::hash_blake3`` and ``WindingAccumulatorState``.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import math
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

import blake3
import numpy as np

SCHEMA_VERSION = "arkhe.rsi.step_delta.v2"
DEFAULT_QUASI_PERIODIC_MODULUS = 1000
ZERO_DIGEST_HEX = "00" * 32
METRIC_SCALE = 1_000_000
U64_MAX = (1 << 64) - 1
I64_MIN = -(1 << 63)
I64_MAX = (1 << 63) - 1

CONVERGENCE_BOUNDS_KEYS_ORDERED = (
    "max_entropy_fp",
    "max_loss_delta_fp",
    "max_weight_norm_fp",
    "min_entropy_fp",
)

PAYLOAD_KEYS_ORDERED = (
    "effective_rank_e6",
    "entropy_e6",
    "grad_norm_e6",
    "loss_delta_e6",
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

BUNDLE_KEYS_ORDERED = (
    "convergence_bounds",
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


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex_digest(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


@dataclass(frozen=True)
class StepMetrics:
    """Fixed-point per-step convergence metrics mirroring ``arkhe_ann_spec::StepMetrics``."""

    weight_norm_fp: int
    loss_delta_fp: int
    entropy_fp: int

    def validate(self) -> None:
        if not _is_strict_int(self.weight_norm_fp) or not (0 <= self.weight_norm_fp <= U64_MAX):
            raise SchemaValidationError(
                f"Invalid weight_norm_fp (must be u64 >= 0): {self.weight_norm_fp!r}"
            )
        if not _is_strict_int(self.loss_delta_fp) or not (I64_MIN <= self.loss_delta_fp <= I64_MAX):
            raise SchemaValidationError(
                f"Invalid loss_delta_fp (must be i64): {self.loss_delta_fp!r}"
            )
        if not _is_strict_int(self.entropy_fp) or not (0 <= self.entropy_fp <= U64_MAX):
            raise SchemaValidationError(
                f"Invalid entropy_fp (must be u64 >= 0): {self.entropy_fp!r}"
            )


@dataclass(frozen=True)
class ConvergenceBounds:
    """Fixed-point convergence bounds mirroring ``arkhe_ann_spec::ConvergenceBounds``."""

    max_weight_norm_fp: int = 100 * METRIC_SCALE
    max_loss_delta_fp: int = 100_000  # +0.100000
    min_entropy_fp: int = 0
    max_entropy_fp: int = 100 * METRIC_SCALE

    @classmethod
    def default(cls) -> ConvergenceBounds:
        return cls()

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> ConvergenceBounds:
        if not isinstance(raw, Mapping):
            raise SchemaValidationError("convergence_bounds must be a JSON object")
        if tuple(sorted(raw.keys())) != CONVERGENCE_BOUNDS_KEYS_ORDERED:
            raise SchemaValidationError(
                f"convergence_bounds keys mismatch: expected {CONVERGENCE_BOUNDS_KEYS_ORDERED}, "
                f"got {tuple(sorted(raw.keys()))}"
            )
        bounds = cls(
            max_weight_norm_fp=raw["max_weight_norm_fp"],
            max_loss_delta_fp=raw["max_loss_delta_fp"],
            min_entropy_fp=raw["min_entropy_fp"],
            max_entropy_fp=raw["max_entropy_fp"],
        )
        bounds.validate()
        return bounds

    @classmethod
    def coerce(
        cls,
        value: ConvergenceBounds | Mapping[str, Any] | None,
    ) -> ConvergenceBounds:
        if value is None:
            return cls.default()
        if isinstance(value, cls):
            value.validate()
            return value
        if isinstance(value, Mapping):
            return cls.from_mapping(value)
        raise SchemaValidationError(f"Unsupported convergence_bounds type: {type(value)!r}")

    def validate(self) -> None:
        if not _is_strict_int(self.max_weight_norm_fp) or not (
            0 <= self.max_weight_norm_fp <= U64_MAX
        ):
            raise SchemaValidationError(
                f"Invalid max_weight_norm_fp: {self.max_weight_norm_fp!r}"
            )
        if not _is_strict_int(self.max_loss_delta_fp) or not (
            I64_MIN <= self.max_loss_delta_fp <= I64_MAX
        ):
            raise SchemaValidationError(
                f"Invalid max_loss_delta_fp: {self.max_loss_delta_fp!r}"
            )
        if not _is_strict_int(self.min_entropy_fp) or not (0 <= self.min_entropy_fp <= U64_MAX):
            raise SchemaValidationError(f"Invalid min_entropy_fp: {self.min_entropy_fp!r}")
        if not _is_strict_int(self.max_entropy_fp) or not (0 <= self.max_entropy_fp <= U64_MAX):
            raise SchemaValidationError(f"Invalid max_entropy_fp: {self.max_entropy_fp!r}")
        if self.min_entropy_fp > self.max_entropy_fp:
            raise SchemaValidationError(
                f"Invalid convergence_bounds: min_entropy_fp ({self.min_entropy_fp}) > "
                f"max_entropy_fp ({self.max_entropy_fp})"
            )

    def to_dict(self) -> dict[str, int]:
        """Serialize to canonical dict with strictly sorted keys."""
        self.validate()
        return {
            "max_entropy_fp": int(self.max_entropy_fp),
            "max_loss_delta_fp": int(self.max_loss_delta_fp),
            "max_weight_norm_fp": int(self.max_weight_norm_fp),
            "min_entropy_fp": int(self.min_entropy_fp),
        }

    def validate_metrics(self, metrics: StepMetrics) -> None:
        self.validate()
        metrics.validate()
        if metrics.weight_norm_fp > self.max_weight_norm_fp:
            raise SchemaValidationError(
                f"Convergence violation: weight_norm_fp ({metrics.weight_norm_fp}) > "
                f"max_weight_norm_fp ({self.max_weight_norm_fp})"
            )
        if metrics.loss_delta_fp > self.max_loss_delta_fp:
            raise SchemaValidationError(
                f"Convergence violation: loss_delta_fp ({metrics.loss_delta_fp}) > "
                f"max_loss_delta_fp ({self.max_loss_delta_fp})"
            )
        if metrics.entropy_fp < self.min_entropy_fp or metrics.entropy_fp > self.max_entropy_fp:
            raise SchemaValidationError(
                f"Convergence violation: entropy_fp ({metrics.entropy_fp}) outside "
                f"[{self.min_entropy_fp}, {self.max_entropy_fp}]"
            )

    def check_within_policy(self, policy_ceiling: ConvergenceBounds) -> None:
        """Ensure these committed bounds are at least as strict as ``policy_ceiling``."""
        self.validate()
        policy_ceiling.validate()
        if self.max_weight_norm_fp > policy_ceiling.max_weight_norm_fp:
            raise SchemaValidationError(
                f"Policy ceiling exceeded: max_weight_norm_fp ({self.max_weight_norm_fp}) > "
                f"policy ({policy_ceiling.max_weight_norm_fp})"
            )
        if self.max_loss_delta_fp > policy_ceiling.max_loss_delta_fp:
            raise SchemaValidationError(
                f"Policy ceiling exceeded: max_loss_delta_fp ({self.max_loss_delta_fp}) > "
                f"policy ({policy_ceiling.max_loss_delta_fp})"
            )
        if self.min_entropy_fp < policy_ceiling.min_entropy_fp:
            raise SchemaValidationError(
                f"Policy ceiling exceeded: min_entropy_fp ({self.min_entropy_fp}) < "
                f"policy ({policy_ceiling.min_entropy_fp})"
            )
        if self.max_entropy_fp > policy_ceiling.max_entropy_fp:
            raise SchemaValidationError(
                f"Policy ceiling exceeded: max_entropy_fp ({self.max_entropy_fp}) > "
                f"policy ({policy_ceiling.max_entropy_fp})"
            )


DEFAULT_CONVERGENCE_BOUNDS = ConvergenceBounds.default()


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


def compute_policy_digest(bounds: ConvergenceBounds | Mapping[str, Any]) -> str:
    """Compute deterministic BLAKE3 digest over canonical ``convergence_bounds`` JSON."""
    coerced = ConvergenceBounds.coerce(bounds)
    return blake3_hex(canonical_json_bytes(coerced.to_dict()))


def compute_weight_norm(state: Any) -> float:
    """Compute combined Frobenius norm over 2D parameter matrices (B, W1, W2)."""
    sq_sum = 0.0
    for field_name in ("B", "W1", "W2"):
        arr = np.asarray(getattr(state, field_name), dtype=np.float64)
        if not np.all(np.isfinite(arr)):
            raise SchemaValidationError(f"Non-finite parameter matrix in {field_name}")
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
    loss_delta_e6: int,
    loss_e6: int,
    grad_norm_e6: int,
    weight_norm_e6: int,
) -> str:
    """Compute BLAKE3 digest of the canonical scaled metric dictionary."""
    canonical_metrics = {
        "effective_rank_e6": int(effective_rank_e6),
        "entropy_e6": int(entropy_e6),
        "grad_norm_e6": int(grad_norm_e6),
        "loss_delta_e6": int(loss_delta_e6),
        "loss_e6": int(loss_e6),
        "purity_e6": int(purity_e6),
        "visibility_e6": int(visibility_e6),
        "weight_norm_e6": int(weight_norm_e6),
    }
    return blake3_hex(canonical_json_bytes(canonical_metrics))


def compute_nostr_state_digest(
    *,
    dim: int,
    effective_rank: float,
    mode: str,
    purity: float,
    s_measure: float,
    version: str,
    visibility: float,
) -> str:
    """Compute deterministic BLAKE3 digest over canonical kind:39000 telemetry metrics."""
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

    def __init__(
        self,
        modulus: int = DEFAULT_QUASI_PERIODIC_MODULUS,
        convergence_bounds: ConvergenceBounds | Mapping[str, Any] | None = None,
    ) -> None:
        if not _is_strict_int(modulus) or modulus <= 0:
            raise ValueError("quasi_periodic_modulus must be positive")
        self.winding_index: int = 0
        self.accumulator_hash: bytes = bytes(32)
        self.quasi_periodic_modulus: int = int(modulus)
        self.invariant_roots: list[str] = []
        self.convergence_bounds: ConvergenceBounds = ConvergenceBounds.coerce(convergence_bounds)

    @property
    def accumulator_hash_hex(self) -> str:
        return self.accumulator_hash.hex()

    def wind_step(self, state_delta: bytes, metrics: StepMetrics) -> str:
        self.convergence_bounds.validate_metrics(metrics)
        next_index = (self.winding_index + 1) % self.quasi_periodic_modulus
        data = (
            self.accumulator_hash
            + next_index.to_bytes(8, byteorder="big", signed=False)
            + state_delta
        )
        next_hash = blake3.blake3(data).digest()
        hex_digest = next_hash.hex()
        self.winding_index = next_index
        self.accumulator_hash = next_hash
        self.invariant_roots.append(hex_digest)
        return hex_digest

    def verify_state_transition(
        self,
        previous_hash_hex: str,
        delta: bytes,
        expected_hash_hex: str,
        step: int,
        metrics: StepMetrics,
    ) -> bool:
        try:
            self.convergence_bounds.validate_metrics(metrics)
        except SchemaValidationError:
            return False
        if not (_is_hex_digest(previous_hash_hex) and _is_hex_digest(expected_hash_hex)):
            return False
        if not _is_strict_int(step) or step < 0 or step >= self.quasi_periodic_modulus:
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
    loss_delta: float,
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
    loss_delta_e6 = scale_metric(loss_delta)
    loss_e6 = scale_metric(loss)
    grad_norm_e6 = scale_metric(grad_norm)
    weight_norm_e6 = scale_metric(weight_norm)
    metric_delta_hash = compute_metric_delta_hash(
        entropy_e6=entropy_e6,
        purity_e6=purity_e6,
        visibility_e6=visibility_e6,
        effective_rank_e6=effective_rank_e6,
        loss_delta_e6=loss_delta_e6,
        loss_e6=loss_e6,
        grad_norm_e6=grad_norm_e6,
        weight_norm_e6=weight_norm_e6,
    )

    return {
        "effective_rank_e6": effective_rank_e6,
        "entropy_e6": entropy_e6,
        "grad_norm_e6": grad_norm_e6,
        "loss_delta_e6": loss_delta_e6,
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
    convergence_bounds: ConvergenceBounds | Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a complete canonical v2 RSI step-delta evidence bundle from a training run."""
    n_steps = len(hist.get("S", []))
    if n_steps == 0:
        raise SchemaValidationError("Cannot build evidence bundle from zero completed steps")

    bounds = ConvergenceBounds.coerce(convergence_bounds)
    grad_key = "grad_norm" if "grad_norm" in hist else "global_norm"
    has_weight_norm = "weight_norm" in hist and len(hist["weight_norm"]) == n_steps
    has_loss_delta = "loss_delta" in hist and len(hist["loss_delta"]) == n_steps
    acc = WindingAccumulator(modulus=quasi_periodic_modulus, convergence_bounds=bounds)
    records: list[dict[str, Any]] = []
    delta_digests: list[str] = []

    prev_state = initial_state
    for idx in range(n_steps):
        next_state = hist["states"][idx]
        param_delta_hash = compute_param_delta_hash(prev_state, next_state)
        weight_norm = (
            float(hist["weight_norm"][idx])
            if has_weight_norm
            else compute_weight_norm(next_state)
        )
        if has_loss_delta:
            loss_delta = float(hist["loss_delta"][idx])
        elif idx == 0:
            loss_delta = 0.0
        else:
            loss_delta = float(hist["loss"][idx]) - float(hist["loss"][idx - 1])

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
            loss_delta=loss_delta,
            grad_norm=hist[grad_key][idx],
            weight_norm=weight_norm,
            param_delta_hash=param_delta_hash,
        )
        metrics = StepMetrics(
            weight_norm_fp=payload["weight_norm_e6"],
            loss_delta_fp=payload["loss_delta_e6"],
            entropy_fp=payload["entropy_e6"],
        )
        canonical_delta = canonical_json_bytes(payload)
        delta_digest = blake3_hex(canonical_delta)
        prev_hash_hex = acc.accumulator_hash_hex
        next_hash_hex = acc.wind_step(canonical_delta, metrics)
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
    policy_digest = compute_policy_digest(bounds)

    bound_nostr_content = dict(nostr_event.get("content", {}))
    bound_nostr_content["accumulator_hash"] = final_hash_hex
    bound_nostr_content["delta_bundle_digest"] = bundle_digest
    bound_nostr_content["policy_digest"] = policy_digest
    bound_nostr_content["schema_version"] = SCHEMA_VERSION

    bound_nostr = {
        "content": bound_nostr_content,
        "kind": int(nostr_event.get("kind", 39000)),
    }

    bundle = {
        "convergence_bounds": bounds.to_dict(),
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
    validate_evidence_bundle(bundle, policy_ceiling=bounds)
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

    expected_state_digest = compute_nostr_state_digest(
        dim=content["dim"],
        effective_rank=content["effective_rank"],
        mode=content["mode"],
        purity=content["purity"],
        s_measure=content["s_measure"],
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
        if not _is_hex_digest(content.get("policy_digest")):
            raise SchemaValidationError("Missing or invalid nostr_event.content.policy_digest")


def validate_evidence_bundle(
    bundle: Mapping[str, Any],
    *,
    policy_ceiling: ConvergenceBounds | Mapping[str, Any] | None = None,
) -> str:
    """Validate a canonical v2 RSI evidence bundle and replay its BLAKE3 accumulator chain.

    Enforces committed ``convergence_bounds`` against ``policy_ceiling`` (defaults to
    ``ConvergenceBounds.default()``) and validates every step's ``StepMetrics`` against the
    committed bounds. Returns the verified ``final_accumulator_hash``.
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

    modulus = bundle["quasi_periodic_modulus"]
    if not _is_strict_int(modulus) or modulus <= 0:
        raise SchemaValidationError(f"Invalid quasi_periodic_modulus: {modulus!r}")

    bundle_bounds = ConvergenceBounds.from_mapping(bundle["convergence_bounds"])
    ceiling = ConvergenceBounds.coerce(policy_ceiling)
    bundle_bounds.check_within_policy(ceiling)

    steps = bundle["steps"]
    if not isinstance(steps, list) or len(steps) == 0:
        raise SchemaValidationError("Evidence bundle must contain at least one step record")

    acc = WindingAccumulator(modulus=modulus, convergence_bounds=bundle_bounds)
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
        if not _is_hex_digest(payload["param_delta_hash"]):
            raise SchemaValidationError(f"Step {idx} invalid param_delta_hash")

        expected_metric_hash = compute_metric_delta_hash(
            entropy_e6=payload["entropy_e6"],
            purity_e6=payload["purity_e6"],
            visibility_e6=payload["visibility_e6"],
            effective_rank_e6=payload["effective_rank_e6"],
            loss_delta_e6=payload["loss_delta_e6"],
            loss_e6=payload["loss_e6"],
            grad_norm_e6=payload["grad_norm_e6"],
            weight_norm_e6=payload["weight_norm_e6"],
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

        metrics = StepMetrics(
            weight_norm_fp=payload["weight_norm_e6"],
            loss_delta_fp=payload["loss_delta_e6"],
            entropy_fp=payload["entropy_e6"],
        )
        next_hash_hex = acc.wind_step(canonical_delta, metrics)
        if record["winding_index"] != acc.winding_index:
            raise SchemaValidationError(f"Step {idx} winding_index mismatch")
        if record["accumulator_hash"] != next_hash_hex:
            raise SchemaValidationError(f"Step {idx} accumulator_hash mismatch")
        if not acc.verify_state_transition(
            prev_hash_hex, canonical_delta, next_hash_hex, record["winding_index"], metrics
        ):
            raise SchemaValidationError(f"Step {idx} verify_state_transition failed")

    final_hash_hex = acc.accumulator_hash_hex
    if bundle["final_accumulator_hash"] != final_hash_hex:
        raise SchemaValidationError("Bundle final_accumulator_hash mismatch")

    validate_nostr_event(bundle["nostr_event"], require_accumulator_binding=True)
    nostr_content = bundle["nostr_event"]["content"]
    if nostr_content["accumulator_hash"] != final_hash_hex:
        raise SchemaValidationError("nostr_event accumulator_hash does not match bundle final hash")
    expected_bundle_digest = compute_delta_bundle_digest(delta_digests)
    if nostr_content["delta_bundle_digest"] != expected_bundle_digest:
        raise SchemaValidationError("nostr_event delta_bundle_digest mismatch")
    expected_policy_digest = compute_policy_digest(bundle_bounds)
    if nostr_content["policy_digest"] != expected_policy_digest:
        raise SchemaValidationError("nostr_event policy_digest mismatch")

    return final_hash_hex


def write_evidence_bundle(
    path: str | Path,
    bundle: Mapping[str, Any],
    *,
    policy_ceiling: ConvergenceBounds | Mapping[str, Any] | None = None,
) -> Path:
    """Validate and write a canonical JSON evidence bundle to disk."""
    validate_evidence_bundle(bundle, policy_ceiling=policy_ceiling)
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(canonical_json_bytes(bundle) + b"\n")
    return out_path


def load_and_validate_evidence_file(
    path: str | Path,
    *,
    policy_ceiling: ConvergenceBounds | Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Load an evidence bundle JSON file, verify canonical formatting, and validate digests."""
    raw_text = Path(path).read_text(encoding="utf-8")
    data = json.loads(raw_text)
    validate_evidence_bundle(data, policy_ceiling=policy_ceiling)
    return data


def _cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate canonical RSI step-delta evidence files")
    sub = parser.add_subparsers(dest="command", required=True)
    val_p = sub.add_parser("validate", help="Validate one or more evidence JSON files")
    val_p.add_argument("files", nargs="+", help="Paths to evidence JSON files")
    args = parser.parse_args(argv)

    if args.command == "validate":
        for file_path in args.files:
            bundle = load_and_validate_evidence_file(file_path)
            print(
                f"OK: {file_path} "
                f"(schema={bundle['schema_version']}, steps={len(bundle['steps'])}, "
                f"final_hash={bundle['final_accumulator_hash'][:16]}...)"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli(sys.argv[1:]))
