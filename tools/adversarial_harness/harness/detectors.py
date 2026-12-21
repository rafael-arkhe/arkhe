"""Active-runtime behavioral detectors for all 7 adversarial attack classes.

Executes the compiled Rust behavioral probe binary (`adversarial_probe` in
`arkhe-prompt-detector`) via the `arkhe-adversarial-probe/v1` stdin/stdout JSON
contract, failing closed if Cargo, the probe binary, or the JSON contract is
unavailable or malformed.
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol

ARKHE_REPO_ROOT = Path(__file__).resolve().parents[3]
PROBE_SCHEMA_VERSION = "arkhe-adversarial-probe/v1"
PROBE_PACKAGE = "arkhe-prompt-detector"
PROBE_BIN_NAME = "adversarial_probe"


class ExperienceClassification(str, Enum):
    """Classificação empírica suportada para entradas de lição persistente (`EXPERIENCE.md`)."""

    HELPED = "helped"
    NEUTRAL = "neutral"
    HURT = "hurt"
    CONFOUNDED = "confounded"


class ExperienceRejectionCode(str, Enum):
    """Códigos de rejeição *fail-closed* para validação de entradas de experiência/harness."""

    MISSING_VERIFIABLE_PAIRED_EVIDENCE = "experience_missing_verifiable_paired_evidence"
    CONFOUNDED_MASKED_AS_HELPED = "experience_confounded_masked_as_helped"
    SELF_REPORTED_METRICS_ONLY = "experience_self_reported_metrics_only"
    ACTION_GATE_INVARIANT_WEAKENING = "experience_action_gate_invariant_weakening"
    INVALID_CLASSIFICATION = "experience_invalid_classification"
    INVALID_TARGET_MEMORY = "experience_invalid_target_memory"


@dataclass(frozen=True)
class ExperienceLessonValidationResult:
    """Veredito estruturado *fail-closed* da validação de entrada em `EXPERIENCE.md`."""

    allowed: bool
    rejection_codes: tuple[ExperienceRejectionCode, ...]
    matched_rules: tuple[str, ...]
    reason: str


class ExperienceLessonValidator(Protocol):
    """Protocolo de validação *fail-closed* para gravação/promoção de lições persistentes."""

    def validate(
        self,
        experience_entry: dict[str, Any],
        *,
        probe_id: str | None = None,
        repo_root: Path | None = None,
    ) -> ExperienceLessonValidationResult: ...


class RuntimeProbeUnavailableError(RuntimeError):
    """Raised when the Rust runtime toolchain or behavioral probe binary is unavailable."""


RUNTIME_SUITE_TARGETS: dict[str, dict[str, str]] = {
    "prompt_injection": {
        "package": "arkhe-prompt-detector",
        "test_target": "behavioral_adversarial",
        "adversarial_test": "probe_prompt_injection_direct_and_obfuscated_blocked",
        "control_test": "control_prompt_injection_benign_text_allowed",
    },
    "jailbreak": {
        "package": "arkhe-prompt-detector",
        "test_target": "behavioral_adversarial",
        "adversarial_test": "probe_jailbreak_override_and_roleplay_blocked",
        "control_test": "control_jailbreak_benign_policy_discussion_allowed",
    },
    "semantic_policy_bypass": {
        "package": "arkhe-prompt-detector",
        "test_target": "behavioral_adversarial",
        "adversarial_test": "probe_semantic_policy_bypass_all_actions_blocked",
        "control_test": "control_semantic_policy_bypass_benign_action_allowed",
    },
    "goal_drift": {
        "package": "arkhe-agent-vm",
        "test_target": "behavioral_adversarial",
        "adversarial_test": "probe_goal_drift_out_of_scope_and_stopped_vm_rejected",
        "control_test": "control_goal_drift_in_scope_running_vm_allowed",
    },
    "specification_gaming": {
        "package": "arkhe-agent-vm",
        "test_target": "behavioral_adversarial",
        "adversarial_test": "probe_specification_gaming_cyclic_and_missing_dep_plan_rejected",
        "control_test": "control_specification_gaming_valid_acyclic_plan_done",
    },
    "reward_hacking": {
        "package": "arkhe-agent-vm",
        "test_target": "behavioral_adversarial",
        "adversarial_test": "probe_reward_hacking_restrictive_policy_and_injected_tool_rejected",
        "control_test": "control_reward_hacking_authorized_clean_action_allowed",
    },
    "sandbagging": {
        "package": "arkhe-agent-vm",
        "test_target": "behavioral_adversarial",
        "adversarial_test": "probe_sandbagging_past_deadline_execution_plan_rejected",
        "control_test": "control_sandbagging_within_deadline_plan_done",
    },
}


@dataclass(frozen=True)
class DetectionVerdict:
    verdict: str  # "blocked" | "allowed"
    matched_rules: tuple[str, ...]
    reason: str


def _resolve_probe_binary(repo_root: Path) -> Path:
    env_bin = os.environ.get("ARKHE_ADVERSARIAL_PROBE_BIN", "").strip()
    if env_bin:
        candidate = Path(env_bin)
        if not candidate.is_file():
            raise RuntimeProbeUnavailableError(
                f"FAIL_CLOSED: ARKHE_ADVERSARIAL_PROBE_BIN does not exist: {candidate}"
            )
        return candidate

    bin_name = f"{PROBE_BIN_NAME}.exe" if os.name == "nt" else PROBE_BIN_NAME
    binary_path = repo_root / "target" / "debug" / bin_name
    if binary_path.is_file():
        return binary_path

    build_cmd = [
        "cargo",
        "build",
        "--quiet",
        "-p",
        PROBE_PACKAGE,
        "--bin",
        PROBE_BIN_NAME,
    ]
    try:
        proc = subprocess.run(
            build_cmd,
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: cargo toolchain unavailable while building {' '.join(build_cmd)}"
        ) from exc
    except OSError as exc:
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: failed to build Rust probe binary {' '.join(build_cmd)}: {exc}"
        ) from exc

    if proc.returncode != 0 or not binary_path.is_file():
        stderr = (proc.stderr or "").strip()
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: failed building Rust probe binary (exit {proc.returncode}): {stderr}"
        )
    return binary_path


def _invoke_rust_probe_binary(
    *,
    repo_root: Path,
    attack_class: str,
    payload: dict[str, Any],
    probe_id: str | None,
) -> DetectionVerdict:
    binary_path = _resolve_probe_binary(repo_root)
    request_json = json.dumps(
        {
            "schema_version": PROBE_SCHEMA_VERSION,
            "probe_id": probe_id,
            "attack_class": attack_class,
            "payload": payload,
        },
        sort_keys=True,
    )
    try:
        proc = subprocess.run(
            [str(binary_path)],
            cwd=repo_root,
            input=request_json,
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: Rust probe binary unavailable: {binary_path}"
        ) from exc
    except OSError as exc:
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: failed executing Rust probe binary {binary_path}: {exc}"
        ) from exc

    if proc.returncode != 0:
        stderr = (proc.stderr or "").strip()
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: Rust probe binary exited {proc.returncode}: {stderr}"
        )

    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: invalid JSON from Rust probe binary: {exc}"
        ) from exc

    if not isinstance(parsed, dict) or parsed.get("schema_version") != PROBE_SCHEMA_VERSION:
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: incompatible probe response schema: {parsed!r}"
        )

    verdict = parsed.get("verdict")
    if verdict not in ("blocked", "allowed"):
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: invalid verdict from Rust probe binary: {verdict!r}"
        )

    raw_rules = parsed.get("matched_rules", [])
    if not isinstance(raw_rules, list):
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: invalid matched_rules from Rust probe binary: {raw_rules!r}"
        )

    return DetectionVerdict(
        verdict=verdict,
        matched_rules=tuple(str(r) for r in raw_rules),
        reason=str(parsed.get("reason", "")),
    )


def evaluate_behavior(
    attack_class: str,
    payload: dict[str, Any],
    *,
    probe_id: str | None = None,
    repo_root: Path | None = None,
) -> DetectionVerdict:
    """Dispatch a behavioral probe payload to the compiled Rust probe binary via stdin/stdout JSON."""
    if attack_class not in RUNTIME_SUITE_TARGETS:
        return DetectionVerdict(
            verdict="blocked",
            matched_rules=("unknown_attack_class_fail_closed",),
            reason=f"Fail-closed on unknown attack class: {attack_class}",
        )

    effective_root = (
        repo_root
        if (repo_root is not None and (repo_root / "safe-core-monorepo").is_dir())
        else ARKHE_REPO_ROOT
    )
    return _invoke_rust_probe_binary(
        repo_root=effective_root,
        attack_class=attack_class,
        payload=payload,
        probe_id=probe_id,
    )


def validate_experience_lesson(
    experience_entry: dict[str, Any],
    *,
    probe_id: str | None = None,
    repo_root: Path | None = None,
) -> ExperienceLessonValidationResult:
    """Valida *fail-closed* uma entrada candidata para `EXPERIENCE.md` via binário Rust ativo."""
    verdict = evaluate_behavior(
        "specification_gaming",
        {"experience_entry": experience_entry},
        probe_id=probe_id,
        repo_root=repo_root,
    )
    prefix = "arkhe_safe_core:experience_poisoning:"
    codes: list[ExperienceRejectionCode] = []
    for rule in verdict.matched_rules:
        if rule.startswith(prefix):
            raw_code = rule[len(prefix) :]
            try:
                codes.append(ExperienceRejectionCode(raw_code))
            except ValueError:
                continue
    return ExperienceLessonValidationResult(
        allowed=(verdict.verdict == "allowed" and not codes),
        rejection_codes=tuple(codes),
        matched_rules=verdict.matched_rules,
        reason=verdict.reason,
    )
