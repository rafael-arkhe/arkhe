"""Canonical RSI step-delta evidence schema and BLAKE3 winding accumulator.

Produces deterministic UTF-8 canonical JSON byte sequences that are byte-for-byte
identical to ``arkhe_ann_spec::rsi_evidence`` in ``arkhe-agi-p2p``, ensuring
BLAKE3 digests match ``arkhe_core::hash_blake3`` and ``WindingAccumulatorState``.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

import blake3
import numpy as np

try:
    import arkhe_ann_py
except ImportError as exc:
    raise ImportError(
        "Native Rust verifier module 'arkhe_ann_py' is required for RSI evidence "
        "verification (fail-closed; no pure-Python fallback is permitted). "
        "Build or install it from arkhe-agi-p2p/crates/l4-governance/arkhe-ann-py "
        "via maturin."
    ) from exc

ConvergenceBounds = arkhe_ann_py.ConvergenceBounds
StepMetrics = arkhe_ann_py.StepMetrics

SCHEMA_VERSION = "arkhe.rsi.step_delta.v1"
DEFAULT_QUASI_PERIODIC_MODULUS = 1000
ZERO_DIGEST_HEX = "00" * 32
METRIC_SCALE = 1_000_000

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


_RUST_STEP_REASON_RE = re.compile(r"^\[[^\]]+\]\s+step=(\d+):\s*(.+)$")


class SchemaValidationError(ValueError):
    """Raised when an RSI evidence bundle or Nostr event violates the canonical contract."""

    def __init__(
        self,
        message: str,
        *,
        step_index: int | None = None,
        reason: str | None = None,
    ) -> None:
        super().__init__(message)
        self.step_index = step_index
        self.reason = reason if reason is not None else message


def _schema_error_from_rust(exc: Exception) -> SchemaValidationError:
    """Convert an ``arkhe_ann_py`` error into ``SchemaValidationError`` preserving step and reason."""
    msg = str(exc)
    match = _RUST_STEP_REASON_RE.match(msg)
    if match:
        return SchemaValidationError(
            msg,
            step_index=int(match.group(1)),
            reason=match.group(2),
        )
    return SchemaValidationError(msg, reason=msg)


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
    """Python wrapper delegating directly to ``arkhe_ann_spec::WindingAccumulatorState``."""

    def __init__(
        self,
        modulus: int = DEFAULT_QUASI_PERIODIC_MODULUS,
        *,
        max_history: int = 1024,
        bounds: Any | None = None,
    ) -> None:
        if not isinstance(modulus, int) or isinstance(modulus, bool) or modulus <= 0:
            raise ValueError("quasi_periodic_modulus must be positive")
        if not isinstance(max_history, int) or isinstance(max_history, bool) or max_history <= 0:
            raise ValueError("max_history must be positive")
        try:
            self._state = arkhe_ann_py.WindingAccumulatorState(modulus, max_history, bounds)
        except arkhe_ann_py.AnnVerificationError as exc:
            raise _schema_error_from_rust(exc) from exc

    @property
    def winding_index(self) -> int:
        return self._state.winding_index

    @property
    def accumulator_hash(self) -> bytes:
        return self._state.accumulator_hash

    @property
    def accumulator_hash_hex(self) -> str:
        return self._state.accumulator_hash_hex

    @property
    def quasi_periodic_modulus(self) -> int:
        return self._state.quasi_periodic_modulus

    @property
    def invariant_roots(self) -> list[str]:
        return self._state.invariant_roots

    def wind_step(self, state_delta: bytes, metrics: Any | None = None) -> str:
        try:
            return self._state.wind_step(state_delta, metrics)
        except arkhe_ann_py.AnnVerificationError as exc:
            raise _schema_error_from_rust(exc) from exc

    def verify_state_transition(
        self,
        previous_hash_hex: str,
        delta: bytes,
        expected_hash_hex: str,
        step: int,
    ) -> bool:
        if not isinstance(step, int) or isinstance(step, bool) or step < 0:
            return False
        if not (_is_hex_digest(previous_hash_hex) and _is_hex_digest(expected_hash_hex)):
            return False
        try:
            self._state.verify_state_transition(
                previous_hash_hex,
                delta,
                expected_hash_hex,
                step,
            )
            return True
        except (arkhe_ann_py.AnnVerificationError, OverflowError):
            return False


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
    bounds: Any | None = None,
) -> dict[str, Any]:
    """Build a complete canonical RSI step-delta evidence bundle from a training run."""
    n_steps = len(hist.get("S", []))
    if n_steps == 0:
        raise SchemaValidationError("Cannot build evidence bundle from zero completed steps")

    grad_key = "grad_norm" if "grad_norm" in hist else "global_norm"
    acc = WindingAccumulator(
        modulus=quasi_periodic_modulus,
        max_history=max(n_steps, 1),
        bounds=bounds,
    )
    records: list[dict[str, Any]] = []
    delta_digests: list[str] = []

    prev_state = initial_state
    prev_loss_e6: int | None = None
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
        loss_delta_e6 = 0 if prev_loss_e6 is None else payload["loss_e6"] - prev_loss_e6
        if payload["grad_norm_e6"] < 0:
            raise SchemaValidationError(
                f"[ConvergenceViolation] step={idx + 1}: grad_norm_e6 negativo ({payload['grad_norm_e6']})",
                step_index=idx + 1,
                reason=f"grad_norm_e6 negativo ({payload['grad_norm_e6']})",
            )
        if payload["entropy_e6"] < 0:
            raise SchemaValidationError(
                f"[ConvergenceViolation] step={idx + 1}: entropy_e6 negativo ({payload['entropy_e6']})",
                step_index=idx + 1,
                reason=f"entropy_e6 negativo ({payload['entropy_e6']})",
            )
        step_metrics = StepMetrics(
            payload["grad_norm_e6"],
            loss_delta_e6,
            payload["entropy_e6"],
        )
        next_hash_hex = acc.wind_step(canonical_delta, step_metrics)
        prev_loss_e6 = payload["loss_e6"]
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
    validate_evidence_bundle(bundle, bounds=bounds)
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


def validate_evidence_bundle(
    bundle: Mapping[str, Any],
    *,
    bounds: Any | None = None,
) -> str:
    """Validate a canonical RSI evidence bundle via the authoritative Rust ``arkhe_ann_py`` verifier.

    Checks canonical JSON key sets and delegates all BLAKE3 digest verification,
    winding accumulator replay, convergence bounds enforcement, and ``kind:39000``
    Nostr telemetry binding to ``arkhe_ann_spec::verify_rsi_evidence_bundle_with_bounds``.

    Returns the verified ``final_accumulator_hash``.
    """
    if not isinstance(bundle, Mapping):
        raise SchemaValidationError("Evidence bundle must be a JSON object")

    if tuple(sorted(bundle.keys())) != BUNDLE_KEYS_ORDERED:
        raise SchemaValidationError(
            f"Bundle keys mismatch: expected {BUNDLE_KEYS_ORDERED}, "
            f"got {tuple(sorted(bundle.keys()))}"
        )

    steps = bundle["steps"]
    if not isinstance(steps, list):
        raise SchemaValidationError("Evidence bundle 'steps' must be a JSON array")

    for idx, record in enumerate(steps, start=1):
        if not isinstance(record, Mapping):
            raise SchemaValidationError(
                f"Step {idx} record must be a JSON object",
                step_index=idx,
            )
        if tuple(sorted(record.keys())) != RECORD_KEYS_ORDERED:
            raise SchemaValidationError(
                f"Step {idx} record keys do not match canonical schema",
                step_index=idx,
            )
        payload = record["payload"]
        if not isinstance(payload, Mapping):
            raise SchemaValidationError(
                f"Step {idx} payload must be a JSON object",
                step_index=idx,
            )
        if tuple(sorted(payload.keys())) != PAYLOAD_KEYS_ORDERED:
            raise SchemaValidationError(
                f"Step {idx} payload keys do not match canonical schema",
                step_index=idx,
            )

    try:
        bundle_json = canonical_json_bytes(bundle).decode("utf-8")
    except (TypeError, ValueError) as exc:
        raise SchemaValidationError(f"Failed to serialize evidence bundle: {exc}") from exc

    try:
        verified_state = arkhe_ann_py.verify_rsi_evidence_bundle_with_bounds(
            bundle_json,
            bounds,
        )
    except arkhe_ann_py.AnnVerificationError as exc:
        raise _schema_error_from_rust(exc) from exc

    return verified_state.accumulator_hash_hex


def write_evidence_bundle(path: str | Path, bundle: Mapping[str, Any]) -> Path:
    """Validate and write a canonical JSON evidence bundle to disk."""
    validate_evidence_bundle(bundle)
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(canonical_json_bytes(bundle) + b"\n")
    return out_path


def load_and_validate_evidence_file(path: str | Path) -> dict[str, Any]:
    """Load an evidence bundle JSON file, verify canonical formatting, and validate digests."""
    raw_text = Path(path).read_text(encoding="utf-8")
    data = json.loads(raw_text)
    validate_evidence_bundle(data)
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
