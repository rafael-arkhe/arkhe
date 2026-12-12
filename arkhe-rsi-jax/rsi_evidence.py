"""Canonical RSI step-delta evidence schema and BLAKE3 winding accumulator.

Produces deterministic UTF-8 canonical JSON byte sequences that are byte-for-byte
identical to ``arkhe_ann_spec::rsi_evidence`` in ``arkhe-agi-p2p``, ensuring
BLAKE3 digests match ``arkhe_core::hash_blake3`` and ``WindingAccumulatorState``.
"""

from __future__ import annotations

import argparse
import datetime
import json
import math
import os
import platform
import subprocess
import sys
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import Any, Mapping, Sequence

import blake3
import numpy as np

SCHEMA_VERSION = "arkhe.rsi.step_delta.v1"
PROVENANCE_SCHEMA_VERSION = "arkhe.rsi.provenance.v1"
DEFAULT_QUASI_PERIODIC_MODULUS = 1000
ZERO_DIGEST_HEX = "00" * 32
METRIC_SCALE = 1_000_000

PROVENANCE_ARTIFACT_KINDS = (
    "interference_ablation_report",
    "rsi_training_metadata",
)

REQUIRED_PROVENANCE_VERSION_KEYS = (
    "jax",
    "jaxlib",
    "numpy",
    "python",
)

REQUIRED_COMMON_HYPERPARAM_KEYS = (
    "lr",
    "max_weight_norm",
    "steps",
    "warmup_steps",
    "weight_decay",
)

RSI_TRAINING_REQUIRED_HYPERPARAM_KEYS = (
    "clip_norm",
    "dim",
    "eig_jitter",
    "lr",
    "max_weight_norm",
    "mode",
    "n_samples",
    "optimizer",
    "pert",
    "seed",
    "steps",
    "train_key_mode",
    "warmup_steps",
    "weight_decay",
)

INTERFERENCE_REQUIRED_HYPERPARAM_KEYS = (
    "alpha",
    "batch_size",
    "bootstrap_resamples",
    "bootstrap_seed",
    "eval_n",
    "lr",
    "max_grad_norm",
    "max_weight_norm",
    "seq_len",
    "steps",
    "warmup_steps",
    "weight_decay",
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


def load_and_validate_evidence_file(path: str | Path) -> dict[str, Any]:
    """Load an evidence bundle JSON file, verify canonical formatting, and validate digests."""
    raw_text = Path(path).read_text(encoding="utf-8")
    data = json.loads(raw_text)
    validate_evidence_bundle(data)
    return data


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and len(value.strip()) > 0


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def get_git_commit(repo_dir: str | Path | None = None) -> str:
    """Resolve current git HEAD commit SHA, degrading gracefully to 'unknown'."""
    cwd = str(repo_dir) if repo_dir is not None else os.path.dirname(os.path.abspath(__file__))
    try:
        res = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=cwd,
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
        sha = res.stdout.strip()
        return sha if sha else "unknown"
    except Exception:
        return "unknown"


def _pkg_version(name: str, fallback: str = "unknown") -> str:
    try:
        return importlib_metadata.version(name)
    except Exception:
        return fallback


def collect_runtime_versions(
    *,
    jax_module: Any = None,
    numpy_module: Any = None,
    extra_packages: Sequence[str] = (),
) -> dict[str, str]:
    """Collect runtime software versions for provenance envelopes."""
    versions: dict[str, str] = {
        "blake3": _pkg_version("blake3", getattr(blake3, "__version__", "unknown")),
        "jax": _pkg_version("jax", getattr(jax_module, "__version__", "unknown")),
        "jaxlib": _pkg_version("jaxlib"),
        "numpy": _pkg_version(
            "numpy", getattr(numpy_module, "__version__", getattr(np, "__version__", "unknown"))
        ),
        "python": platform.python_version(),
    }
    for pkg in extra_packages:
        versions[str(pkg)] = _pkg_version(str(pkg))
    return dict(sorted(versions.items()))


def utc_timestamp_now() -> str:
    """Return current UTC ISO-8601 timestamp with trailing 'Z'."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def compute_provenance_digest(envelope: Mapping[str, Any]) -> str:
    """Compute BLAKE3 digest over canonical JSON of all provenance envelope fields except provenance_digest."""
    unsigned = {k: v for k, v in envelope.items() if k != "provenance_digest"}
    return blake3_hex(canonical_json_bytes(unsigned))


def build_provenance_envelope(
    *,
    artifact_kind: str,
    script_version: str,
    hyperparams: Mapping[str, Any],
    payload_fields: Mapping[str, Any] | None = None,
    git_commit: str | None = None,
    timestamp_utc: str | None = None,
    versions: Mapping[str, Any] | None = None,
    repo_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Construct, digest, and strictly validate an ``arkhe.rsi.provenance.v1`` envelope."""
    envelope: dict[str, Any] = {}
    if payload_fields:
        for key, value in payload_fields.items():
            if key in ("schema_version", "artifact_kind", "provenance_digest"):
                raise SchemaValidationError(
                    f"Reserved provenance key cannot be passed in payload_fields: {key!r}"
                )
            envelope[key] = value

    envelope["schema_version"] = PROVENANCE_SCHEMA_VERSION
    envelope["artifact_kind"] = str(artifact_kind)
    envelope["script_version"] = str(script_version)
    envelope["git_commit"] = get_git_commit(repo_dir) if git_commit is None else str(git_commit)
    envelope["timestamp_utc"] = utc_timestamp_now() if timestamp_utc is None else str(timestamp_utc)
    envelope["versions"] = (
        collect_runtime_versions()
        if versions is None
        else {str(k): str(v) for k, v in sorted(versions.items())}
    )
    envelope["hyperparams"] = dict(sorted(hyperparams.items()))

    if artifact_kind == "rsi_training_metadata":
        for key, value in envelope["hyperparams"].items():
            envelope[key] = value

    envelope["provenance_digest"] = compute_provenance_digest(envelope)
    ordered = {k: envelope[k] for k in sorted(envelope.keys())}
    validate_provenance_envelope(ordered)
    return ordered


def _validate_iso_utc_timestamp(ts: Any) -> None:
    if not _is_nonempty_str(ts) or not ts.endswith("Z"):
        raise SchemaValidationError(
            f"timestamp_utc must be an ISO-8601 UTC string ending in 'Z', got {ts!r}"
        )
    try:
        datetime.datetime.fromisoformat(ts[:-1] + "+00:00")
    except ValueError as exc:
        raise SchemaValidationError(f"Invalid timestamp_utc format: {ts!r}") from exc


def _validate_common_hyperparams(hyperparams: Mapping[str, Any]) -> None:
    for key in REQUIRED_COMMON_HYPERPARAM_KEYS:
        if key not in hyperparams:
            raise SchemaValidationError(f"Missing required hyperparameter key: {key}")

    if not _is_finite_number(hyperparams["lr"]) or float(hyperparams["lr"]) <= 0.0:
        raise SchemaValidationError(f"Invalid hyperparameter lr: {hyperparams['lr']!r}")
    if not _is_int(hyperparams["steps"]) or hyperparams["steps"] < 1:
        raise SchemaValidationError(f"Invalid hyperparameter steps: {hyperparams['steps']!r}")
    if (
        not _is_finite_number(hyperparams["weight_decay"])
        or float(hyperparams["weight_decay"]) < 0.0
    ):
        raise SchemaValidationError(
            f"Invalid hyperparameter weight_decay: {hyperparams['weight_decay']!r}"
        )
    if (
        not _is_finite_number(hyperparams["max_weight_norm"])
        or float(hyperparams["max_weight_norm"]) < 0.0
    ):
        raise SchemaValidationError(
            f"Invalid hyperparameter max_weight_norm: {hyperparams['max_weight_norm']!r}"
        )
    if not _is_int(hyperparams["warmup_steps"]) or hyperparams["warmup_steps"] < 0:
        raise SchemaValidationError(
            f"Invalid hyperparameter warmup_steps: {hyperparams['warmup_steps']!r}"
        )


def validate_provenance_envelope(envelope: Mapping[str, Any]) -> str:
    """Validate an ``arkhe.rsi.provenance.v1`` envelope and verify its BLAKE3 provenance digest.

    Returns the verified ``provenance_digest``.
    """
    if not isinstance(envelope, Mapping):
        raise SchemaValidationError("Provenance envelope must be a JSON object")

    if envelope.get("schema_version") != PROVENANCE_SCHEMA_VERSION:
        raise SchemaValidationError(
            f"Unsupported provenance schema_version: {envelope.get('schema_version')!r} "
            f"(expected {PROVENANCE_SCHEMA_VERSION!r})"
        )

    artifact_kind = envelope.get("artifact_kind")
    if artifact_kind not in PROVENANCE_ARTIFACT_KINDS:
        raise SchemaValidationError(
            f"Unsupported provenance artifact_kind: {artifact_kind!r} "
            f"(expected one of {PROVENANCE_ARTIFACT_KINDS})"
        )

    if not _is_nonempty_str(envelope.get("script_version")):
        raise SchemaValidationError("Missing or empty script_version")
    if not _is_nonempty_str(envelope.get("git_commit")):
        raise SchemaValidationError("Missing or empty git_commit")
    _validate_iso_utc_timestamp(envelope.get("timestamp_utc"))

    versions = envelope.get("versions")
    if not isinstance(versions, Mapping):
        raise SchemaValidationError("versions must be a JSON object")
    for vkey in REQUIRED_PROVENANCE_VERSION_KEYS:
        if vkey not in versions or not _is_nonempty_str(versions[vkey]):
            raise SchemaValidationError(f"Missing or invalid versions.{vkey}")

    hyperparams = envelope.get("hyperparams")
    if not isinstance(hyperparams, Mapping):
        raise SchemaValidationError("hyperparams must be a JSON object")
    _validate_common_hyperparams(hyperparams)

    if artifact_kind == "rsi_training_metadata":
        for key in RSI_TRAINING_REQUIRED_HYPERPARAM_KEYS:
            if key not in hyperparams:
                raise SchemaValidationError(
                    f"Missing required rsi_training_metadata hyperparams.{key}"
                )
            if key not in envelope:
                raise SchemaValidationError(
                    f"Missing required rsi_training_metadata top-level key: {key}"
                )
            if envelope[key] != hyperparams[key]:
                raise SchemaValidationError(
                    f"Mismatch between top-level {key!r} and hyperparams.{key!r}"
                )
        if not _is_int(hyperparams["seed"]):
            raise SchemaValidationError(f"Invalid seed: {hyperparams['seed']!r}")
        if not _is_int(hyperparams["dim"]) or hyperparams["dim"] < 1:
            raise SchemaValidationError(f"Invalid dim: {hyperparams['dim']!r}")
        if not _is_int(hyperparams["n_samples"]) or hyperparams["n_samples"] < 1:
            raise SchemaValidationError(f"Invalid n_samples: {hyperparams['n_samples']!r}")
        if not _is_finite_number(hyperparams["pert"]) or float(hyperparams["pert"]) < 0.0:
            raise SchemaValidationError(f"Invalid pert: {hyperparams['pert']!r}")
        if (
            not _is_finite_number(hyperparams["clip_norm"])
            or float(hyperparams["clip_norm"]) <= 0.0
        ):
            raise SchemaValidationError(f"Invalid clip_norm: {hyperparams['clip_norm']!r}")
        if (
            not _is_finite_number(hyperparams["eig_jitter"])
            or float(hyperparams["eig_jitter"]) < 0.0
        ):
            raise SchemaValidationError(f"Invalid eig_jitter: {hyperparams['eig_jitter']!r}")
        if not _is_nonempty_str(hyperparams["mode"]):
            raise SchemaValidationError(f"Invalid mode: {hyperparams['mode']!r}")
        if not _is_nonempty_str(hyperparams["optimizer"]):
            raise SchemaValidationError(f"Invalid optimizer: {hyperparams['optimizer']!r}")
        if not _is_nonempty_str(hyperparams["train_key_mode"]):
            raise SchemaValidationError(
                f"Invalid train_key_mode: {hyperparams['train_key_mode']!r}"
            )

    elif artifact_kind == "interference_ablation_report":
        for key in INTERFERENCE_REQUIRED_HYPERPARAM_KEYS:
            if key not in hyperparams:
                raise SchemaValidationError(
                    f"Missing required interference_ablation_report hyperparams.{key}"
                )
        if envelope.get("status") not in ("ok", "failed"):
            raise SchemaValidationError(f"Invalid report status: {envelope.get('status')!r}")
        if not _is_nonempty_str(envelope.get("suite")):
            raise SchemaValidationError(f"Invalid report suite: {envelope.get('suite')!r}")
        seeds = envelope.get("seeds")
        if not isinstance(seeds, list) or len(seeds) == 0 or not all(_is_int(s) for s in seeds):
            raise SchemaValidationError(f"Invalid report seeds: {seeds!r}")
        if len(set(seeds)) != len(seeds):
            raise SchemaValidationError(
                f"Duplicate seeds are not allowed in provenance report: {seeds!r}"
            )
        if not _is_int(envelope.get("non_finite_count")) or envelope["non_finite_count"] < 0:
            raise SchemaValidationError(
                f"Invalid non_finite_count: {envelope.get('non_finite_count')!r}"
            )
        if not isinstance(envelope.get("suites"), Mapping):
            raise SchemaValidationError("report.suites must be a JSON object")
        if not isinstance(envelope.get("regimes"), list):
            raise SchemaValidationError("report.regimes must be a JSON list")

    digest = envelope.get("provenance_digest")
    if not _is_hex_digest(digest):
        raise SchemaValidationError(f"Missing or invalid provenance_digest: {digest!r}")
    expected_digest = compute_provenance_digest(envelope)
    if digest != expected_digest:
        raise SchemaValidationError(
            f"provenance_digest mismatch: expected {expected_digest}, got {digest!r}"
        )
    return digest


def write_provenance_envelope(path: str | Path, envelope: Mapping[str, Any]) -> Path:
    """Validate and write a canonical JSON provenance envelope to disk."""
    validate_provenance_envelope(envelope)
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(canonical_json_bytes(envelope) + b"\n")
    return out_path


def load_and_validate_provenance_file(path: str | Path) -> dict[str, Any]:
    """Load a provenance envelope JSON file and verify its schema and BLAKE3 digest."""
    raw_text = Path(path).read_text(encoding="utf-8")
    data = json.loads(raw_text)
    validate_provenance_envelope(data)
    return data


def _cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate canonical RSI step-delta evidence and provenance files"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    val_p = sub.add_parser("validate", help="Validate one or more step-delta evidence JSON files")
    val_p.add_argument("files", nargs="+", help="Paths to evidence JSON files")
    prov_p = sub.add_parser(
        "validate-provenance",
        help="Validate one or more arkhe.rsi.provenance.v1 JSON files",
    )
    prov_p.add_argument("files", nargs="+", help="Paths to provenance JSON files")
    args = parser.parse_args(argv)

    if args.command == "validate":
        for file_path in args.files:
            bundle = load_and_validate_evidence_file(file_path)
            print(
                f"OK: {file_path} "
                f"(schema={bundle['schema_version']}, steps={len(bundle['steps'])}, "
                f"final_hash={bundle['final_accumulator_hash'][:16]}...)"
            )
    elif args.command == "validate-provenance":
        for file_path in args.files:
            env = load_and_validate_provenance_file(file_path)
            print(
                f"OK: {file_path} "
                f"(schema={env['schema_version']}, kind={env['artifact_kind']}, "
                f"digest={env['provenance_digest'][:16]}...)"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli(sys.argv[1:]))
