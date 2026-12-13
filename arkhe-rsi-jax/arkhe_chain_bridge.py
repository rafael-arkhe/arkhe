"""Bridge between ``arkhe-rsi-jax`` benchmarks and ``arkhe-chain`` cognitive crates.

Mirrors the exact domain-separated BLAKE3 digest formulas and ``WorkerExecutionRecord``
contracts defined in:
- ``arkhe-chain/cognition/arkhe-world-model/src/lib.rs``
- ``arkhe-chain/cognition/arkhe-learning/src/lib.rs``

Never bypasses containment review or shadow-run policies enforced by ``arkhe-learning``.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import subprocess
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import blake3
import numpy as np

WORLD_SCENARIO_DOMAIN = b"AKG:WORLD:SCENARIO:v0\0"
WORLD_FORECAST_DOMAIN = b"AKG:WORLD:FORECAST:v0\0"
LEARNING_PROPOSAL_DOMAIN = b"AKG:LEARNING:PROPOSAL:v0\0"
CONTINUAL_TRANSITION_DOMAIN = b"AKG:CONTINUAL:TRANSITION:v0\0"

FIXED_POINT_SCALE = 1_000_000

WORLD_UNCERTAINTY_BPS = 5000
WORLD_UNCERTAINTY_NOTE = "reference simulator; causal validity not demonstrated"
LEARNING_POLICY_NOTE = "proposal only; requires containment review and shadow run"


def _domain_blake3_hex(domain: bytes, payload: bytes) -> str:
    hasher = blake3.blake3()
    hasher.update(domain)
    hasher.update(payload)
    return hasher.hexdigest()


def _validate_digest_hex(label: str, value: str) -> bytes:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or not all(c in "0123456789abcdef" for c in value)
    ):
        raise ValueError(f"{label} must be a 64-character lowercase hex digest, got {value!r}")
    return bytes.fromhex(value)


@dataclass(frozen=True)
class WorldModelForecast:
    """Mirror of ``arkhe_world_model::Forecast``."""

    scenario_digest: str
    forecast_digest: str
    uncertainty_bps: int = WORLD_UNCERTAINTY_BPS


@dataclass(frozen=True)
class LearningProposal:
    """Mirror of ``arkhe_learning::Proposal``."""

    baseline_ref: str
    candidate_ref: str
    evaluation_ref: str
    rollback_ref: str

    def to_dict(self) -> dict[str, str]:
        return {
            "baseline_ref": self.baseline_ref,
            "candidate_ref": self.candidate_ref,
            "evaluation_ref": self.evaluation_ref,
            "rollback_ref": self.rollback_ref,
        }


def world_model_simulate(
    scenario: bytes,
    *,
    module_version: str = "0.1.0",
) -> tuple[WorldModelForecast, dict[str, Any]]:
    """Simulate a scenario byte payload matching ``arkhe-world-model::simulate``."""
    if not isinstance(scenario, (bytes, bytearray)) or len(scenario) == 0:
        raise ValueError("scenario must be non-empty bytes")
    scenario_bytes = bytes(scenario)
    scenario_digest = _domain_blake3_hex(WORLD_SCENARIO_DOMAIN, scenario_bytes)
    forecast_digest = _domain_blake3_hex(WORLD_FORECAST_DOMAIN, scenario_bytes)
    forecast = WorldModelForecast(
        scenario_digest=scenario_digest,
        forecast_digest=forecast_digest,
        uncertainty_bps=WORLD_UNCERTAINTY_BPS,
    )
    record: dict[str, Any] = {
        "module_id": "arkhe-world-model",
        "module_version": module_version,
        "input_digest": scenario_digest,
        "output_digest": forecast_digest,
        "evidence_refs": [],
        "confidence_bps": WORLD_UNCERTAINTY_BPS,
        "uncertainty_note": WORLD_UNCERTAINTY_NOTE,
        "execution_id": f"world:{forecast_digest}",
    }
    return forecast, record


def learning_propose(
    proposal: LearningProposal,
    *,
    module_version: str = "0.1.0",
) -> dict[str, Any]:
    """Construct a learning proposal ``WorkerExecutionRecord`` matching ``arkhe-learning::propose``.

    Preserves ``confidence_bps=None`` and the mandatory containment review / shadow-run
    policy note without bypassing governance checks.
    """
    payload = (
        _validate_digest_hex("baseline_ref", proposal.baseline_ref)
        + _validate_digest_hex("candidate_ref", proposal.candidate_ref)
        + _validate_digest_hex("evaluation_ref", proposal.evaluation_ref)
        + _validate_digest_hex("rollback_ref", proposal.rollback_ref)
    )
    out_digest = _domain_blake3_hex(LEARNING_PROPOSAL_DOMAIN, payload)
    return {
        "module_id": "arkhe-learning",
        "module_version": module_version,
        "input_digest": proposal.baseline_ref,
        "output_digest": out_digest,
        "evidence_refs": [proposal.evaluation_ref, proposal.rollback_ref],
        "confidence_bps": None,
        "uncertainty_note": LEARNING_POLICY_NOTE,
        "execution_id": f"learn:{out_digest}",
    }


def validate_learning_record_policy(record: Mapping[str, Any]) -> None:
    """Assert that a ``WorkerExecutionRecord`` complies with ``arkhe-learning`` containment policy."""
    if record.get("module_id") != "arkhe-learning":
        raise ValueError(f"Expected module_id='arkhe-learning', got {record.get('module_id')!r}")
    if record.get("confidence_bps") is not None:
        raise ValueError(
            "Learning proposal must keep confidence_bps=None before containment review"
        )
    note = str(record.get("uncertainty_note") or "")
    for required_phrase in ("proposal only", "containment review", "shadow run"):
        if required_phrase not in note:
            raise ValueError(
                f"Learning proposal uncertainty_note missing required policy phrase {required_phrase!r}: {note!r}"
            )
    evidence_refs = record.get("evidence_refs")
    if not isinstance(evidence_refs, list) or len(evidence_refs) != 2:
        raise ValueError(
            "Learning proposal must bind [evaluation_ref, rollback_ref] in evidence_refs"
        )
    _validate_digest_hex("input_digest", str(record.get("input_digest", "")))
    _validate_digest_hex("output_digest", str(record.get("output_digest", "")))
    for i, ref in enumerate(evidence_refs):
        _validate_digest_hex(f"evidence_refs[{i}]", str(ref))
    expected_exec_id = f"learn:{record['output_digest']}"
    if record.get("execution_id") != expected_exec_id:
        raise ValueError(
            f"execution_id mismatch: expected {expected_exec_id!r}, got {record.get('execution_id')!r}"
        )


def build_bridge_payload(
    *,
    scenario: bytes,
    forecast: WorldModelForecast,
    proposal: LearningProposal,
    learning_record: Mapping[str, Any],
) -> dict[str, Any]:
    """Assemble a JSON-serializable payload for ``arkhe-chain`` Rust verification."""
    validate_learning_record_policy(learning_record)
    return {
        "scenario_hex": bytes(scenario).hex(),
        "expected_scenario_digest": forecast.scenario_digest,
        "expected_forecast_digest": forecast.forecast_digest,
        "proposal": proposal.to_dict(),
        "expected_proposal_output_digest": learning_record["output_digest"],
        "expected_execution_id": learning_record["execution_id"],
    }


def verify_bridge_with_arkhe_chain_rust(
    bridge_payload: Mapping[str, Any],
    arkhe_chain_dir: str | Path,
    *,
    timeout_s: int = 180,
) -> dict[str, Any]:
    """Verify a Dream-RSI bridge payload against real ``arkhe-chain`` Rust crates.

    Executes ``cargo run -p arkhe-learning --example verify_rsi_bridge`` and verifies
    that Rust ``arkhe-world-model::simulate`` and ``arkhe-learning::propose`` accept
    the payload and return matching digests and containment-policy fields.
    """
    chain_root = Path(arkhe_chain_dir).resolve()
    if not (chain_root / "Cargo.toml").is_file():
        raise FileNotFoundError(f"arkhe-chain Cargo.toml not found at {chain_root}")

    with tempfile.NamedTemporaryFile(
        mode="w",
        suffix=".json",
        prefix="arkhe_rsi_bridge_",
        encoding="utf-8",
        delete=False,
    ) as tmp:
        json.dump(dict(bridge_payload), tmp, sort_keys=True)
        tmp_path = Path(tmp.name)

    try:
        env = dict(os.environ)
        env["RUSTFLAGS"] = ""
        proc = subprocess.run(
            [
                "cargo",
                "run",
                "--quiet",
                "-p",
                "arkhe-learning",
                "--example",
                "verify_rsi_bridge",
                "--",
                str(tmp_path),
            ],
            cwd=str(chain_root),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"arkhe-chain verify_rsi_bridge failed (exit={proc.returncode}): "
                f"{proc.stderr.strip() or proc.stdout.strip()}"
            )
        verified = json.loads(proc.stdout)
        if verified.get("status") != "verified":
            raise RuntimeError(f"Unexpected verify_rsi_bridge response: {verified!r}")
        validate_learning_record_policy(verified["learning_record"])
        return verified
    finally:
        tmp_path.unlink(missing_ok=True)


def _quantize_fixed_point(value: float, scale: int = FIXED_POINT_SCALE) -> int:
    if isinstance(value, bool) or not math.isfinite(float(value)):
        raise ValueError(f"metric must be a finite real number, got {value!r}")
    fval = float(value)
    if fval < 0.0:
        raise ValueError(f"metric must be non-negative, got {value!r}")
    return int(round(fval * scale))


def compute_params_digest(params: Sequence[Any] | Mapping[str, Any]) -> tuple[str, str]:
    """Return canonical ``(sha256_hex, blake3_hex)`` digests over float64 parameter arrays."""
    if isinstance(params, Mapping):
        if not params:
            raise ValueError("params mapping must not be empty")
        items = [
            (str(k), np.asarray(params[k], dtype="<f8")) for k in sorted(params.keys(), key=str)
        ]
    else:
        arr_list = list(params)
        if not arr_list:
            raise ValueError("params sequence must not be empty")
        items = [(f"param_{idx}", np.asarray(arr, dtype="<f8")) for idx, arr in enumerate(arr_list)]

    canonical_items = []
    for name, arr in items:
        if arr.size == 0 or not np.all(np.isfinite(arr)):
            raise ValueError(f"parameter {name!r} must be non-empty and finite")
        normalized = np.where(arr == 0.0, 0.0, arr)
        canonical_items.append(
            [
                name,
                {
                    "shape": list(normalized.shape),
                    "data_le_hex": np.ascontiguousarray(normalized.reshape(-1), dtype="<f8")
                    .tobytes()
                    .hex(),
                },
            ]
        )

    canonical_bytes = json.dumps(
        {"kind": "mapping", "items": canonical_items},
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return (
        hashlib.sha256(canonical_bytes).hexdigest(),
        _domain_blake3_hex(CONTINUAL_TRANSITION_DOMAIN, canonical_bytes),
    )


@dataclass(frozen=True)
class ContinualTransitionBundle:
    """Offline-auditable continual learning transition bundle compatible with ``MetacognitiveGate.sol``."""

    proposal_id: str
    target_scope: str
    model_hash_before: str
    model_hash_after: str
    blake3_hash_before: str
    blake3_hash_after: str
    delta_norm: float
    budget_ratio: float
    forgetting_estimate: float
    delta_norm_fp: int
    budget_ratio_fp: int
    forgetting_estimate_fp: int
    fixed_point_scale: int
    ewc_lambda: float
    replay_buffer_size: int
    replay_weight: float
    steps: int
    bundle_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "arkhe.continual_transition.v1",
            "proposal_id": self.proposal_id,
            "target_scope": self.target_scope,
            "model_hash_before": self.model_hash_before,
            "model_hash_after": self.model_hash_after,
            "blake3_hash_before": self.blake3_hash_before,
            "blake3_hash_after": self.blake3_hash_after,
            "delta_norm": self.delta_norm,
            "budget_ratio": self.budget_ratio,
            "forgetting_estimate": self.forgetting_estimate,
            "fixed_point": {
                "scale": self.fixed_point_scale,
                "delta_norm": self.delta_norm_fp,
                "recomputed_delta_norm": self.delta_norm_fp,
                "budget_ratio": self.budget_ratio_fp,
                "forgetting_estimate": self.forgetting_estimate_fp,
            },
            "continual_learning": {
                "ewc_lambda": self.ewc_lambda,
                "replay_buffer_size": self.replay_buffer_size,
                "replay_weight": self.replay_weight,
                "steps": self.steps,
            },
            "bundle_digest": self.bundle_digest,
        }


def build_transition_bundle(
    *,
    proposal_id: str,
    params_before: Sequence[Any] | Mapping[str, Any],
    params_after: Sequence[Any] | Mapping[str, Any],
    budget_ratio: float,
    forgetting_estimate: float,
    target_scope: str = "lifelong_projector.encoder",
    ewc_lambda: float = 0.0,
    replay_buffer_size: int = 0,
    replay_weight: float = 0.0,
    steps: int = 0,
) -> ContinualTransitionBundle:
    """Build a deterministic continual learning transition bundle for offline audit and on-chain gating."""
    if not isinstance(proposal_id, str) or not proposal_id.strip():
        raise ValueError("proposal_id must be a non-empty string")
    if not isinstance(target_scope, str) or not target_scope.strip():
        raise ValueError("target_scope must be a non-empty string")

    sha_before, b3_before = compute_params_digest(params_before)
    sha_after, b3_after = compute_params_digest(params_after)

    if isinstance(params_before, Mapping) and isinstance(params_after, Mapping):
        if sorted(params_before.keys()) != sorted(params_after.keys()):
            raise ValueError("params_before and params_after must have identical keys")
        before_vecs = [
            np.asarray(params_before[k], dtype=np.float64).reshape(-1)
            for k in sorted(params_before.keys())
        ]
        after_vecs = [
            np.asarray(params_after[k], dtype=np.float64).reshape(-1)
            for k in sorted(params_after.keys())
        ]
    elif not isinstance(params_before, Mapping) and not isinstance(params_after, Mapping):
        before_vecs = [np.asarray(x, dtype=np.float64).reshape(-1) for x in params_before]
        after_vecs = [np.asarray(x, dtype=np.float64).reshape(-1) for x in params_after]
        if len(before_vecs) != len(after_vecs):
            raise ValueError("params_before and params_after must have identical lengths")
    else:
        raise ValueError("params_before and params_after must have matching container types")

    sq_sum = 0.0
    for b_vec, a_vec in zip(before_vecs, after_vecs):
        if b_vec.shape != a_vec.shape:
            raise ValueError(f"parameter shape mismatch: {b_vec.shape} vs {a_vec.shape}")
        sq_sum += float(np.sum((a_vec - b_vec) ** 2))
    delta_norm = float(math.sqrt(sq_sum))

    delta_norm_fp = _quantize_fixed_point(delta_norm)
    budget_ratio_fp = _quantize_fixed_point(budget_ratio)
    forgetting_estimate_fp = _quantize_fixed_point(forgetting_estimate)

    core_payload = json.dumps(
        {
            "proposal_id": proposal_id,
            "target_scope": target_scope,
            "model_hash_before": sha_before,
            "model_hash_after": sha_after,
            "delta_norm_fp": delta_norm_fp,
            "budget_ratio_fp": budget_ratio_fp,
            "forgetting_estimate_fp": forgetting_estimate_fp,
            "fixed_point_scale": FIXED_POINT_SCALE,
            "ewc_lambda": float(ewc_lambda),
            "replay_buffer_size": int(replay_buffer_size),
            "replay_weight": float(replay_weight),
            "steps": int(steps),
        },
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    bundle_digest = _domain_blake3_hex(CONTINUAL_TRANSITION_DOMAIN, core_payload)

    return ContinualTransitionBundle(
        proposal_id=proposal_id,
        target_scope=target_scope,
        model_hash_before=sha_before,
        model_hash_after=sha_after,
        blake3_hash_before=b3_before,
        blake3_hash_after=b3_after,
        delta_norm=delta_norm,
        budget_ratio=float(budget_ratio),
        forgetting_estimate=float(forgetting_estimate),
        delta_norm_fp=delta_norm_fp,
        budget_ratio_fp=budget_ratio_fp,
        forgetting_estimate_fp=forgetting_estimate_fp,
        fixed_point_scale=FIXED_POINT_SCALE,
        ewc_lambda=float(ewc_lambda),
        replay_buffer_size=int(replay_buffer_size),
        replay_weight=float(replay_weight),
        steps=int(steps),
        bundle_digest=bundle_digest,
    )


def export_transition_bundle(bundle: ContinualTransitionBundle, output_path: str | Path) -> Path:
    """Write a ``ContinualTransitionBundle`` to disk as deterministic canonical JSON."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(bundle.to_dict(), indent=2, sort_keys=True, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    return out
