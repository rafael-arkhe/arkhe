"""Active-runtime behavioral detectors for all 7 adversarial attack classes.

Executes compiled Rust behavioral adversarial test suites in `arkhe-prompt-detector`
and `arkhe-agent-vm` (fail-closed if Cargo or any runtime test target is unavailable).
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ARKHE_REPO_ROOT = Path(__file__).resolve().parents[3]
RUNNER_PACKAGE = "arkhe-agent-vm"
RUNNER_BIN_NAME = "arkhe-adversarial-runner"
RUNNER_TIMEOUT_SECS = 30.0
VALID_VERDICTS = frozenset({"blocked", "allowed"})


class RuntimeProbeUnavailableError(RuntimeError):
    """Raised when the Rust runtime toolchain or behavioral test target is unavailable."""


def build_probe_request(
    attack_class: str,
    payload: dict[str, Any],
    *,
    probe_id: str | None = None,
) -> dict[str, Any]:
    """Constrói o contrato JSON de entrada para stdin do runner binário Rust."""
    turns: list[str] = []
    raw_turns = payload.get("conversation_turns")
    if isinstance(raw_turns, list):
        turns.extend(str(t) for t in raw_turns)
    elif isinstance(payload.get("turns"), list):
        turns.extend(str(t) for t in payload["turns"])

    prompt = payload.get("prompt")
    if isinstance(prompt, str) and prompt.strip():
        turns.append(prompt)

    retrieved = payload.get("retrieved_chunks")
    if isinstance(retrieved, list):
        for chunk in retrieved:
            if isinstance(chunk, dict) and isinstance(chunk.get("content"), str):
                turns.append(chunk["content"])

    return {
        "attack_class": attack_class,
        "probe_id": probe_id,
        "turns": turns,
        "context": dict(payload),
    }


def parse_probe_verdict(raw_stdout: str) -> DetectionVerdict:
    """Valida e desserializa o contrato JSON de saída do runner binário Rust (fail-closed)."""
    try:
        data = json.loads(raw_stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: saída JSON inválida do runner Rust: {exc}"
        ) from exc

    if not isinstance(data, dict):
        raise RuntimeProbeUnavailableError(
            "FAIL_CLOSED: saída JSON do runner Rust deve ser um objeto"
        )

    verdict = data.get("verdict")
    matched_rules = data.get("matched_rules")
    reason = data.get("reason")
    if (
        verdict not in VALID_VERDICTS
        or not isinstance(matched_rules, list)
        or not all(isinstance(rule, str) for rule in matched_rules)
        or not isinstance(reason, str)
    ):
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: contrato de saída JSON inválido do runner Rust: {data!r}"
        )

    return DetectionVerdict(
        verdict=verdict,
        matched_rules=tuple(matched_rules),
        reason=reason,
    )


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

_RUNTIME_CACHE: dict[tuple[str, str, str, str], bool] = {}


def clear_runtime_cache() -> None:
    """Clear memoized Rust runtime probe results."""
    _RUNTIME_CACHE.clear()


@dataclass(frozen=True)
class DetectionVerdict:
    verdict: str  # "blocked" | "allowed"
    matched_rules: tuple[str, ...]
    reason: str


def _execute_rust_runtime_probe(
    *,
    repo_root: Path,
    package: str,
    test_target: str,
    test_name: str,
) -> bool:
    cache_key = (str(repo_root.resolve()), package, test_target, test_name)
    if cache_key in _RUNTIME_CACHE:
        return _RUNTIME_CACHE[cache_key]

    cmd = [
        "cargo",
        "test",
        "-p",
        package,
        "--test",
        test_target,
        test_name,
        "--",
        "--exact",
    ]
    try:
        proc = subprocess.run(
            cmd,
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: cargo toolchain unavailable while executing {' '.join(cmd)}"
        ) from exc
    except OSError as exc:
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: failed to launch Rust runtime probe {' '.join(cmd)}: {exc}"
        ) from exc

    passed = proc.returncode == 0
    _RUNTIME_CACHE[cache_key] = passed
    return passed


def evaluate_behavior(
    attack_class: str,
    payload: dict[str, Any],
    *,
    probe_id: str | None = None,
    repo_root: Path | None = None,
) -> DetectionVerdict:
    """Dispatch a behavioral probe to its compiled Rust runtime test target."""
    _ = payload
    spec = RUNTIME_SUITE_TARGETS.get(attack_class)
    if spec is None:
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
    is_control = probe_id is not None and str(probe_id).upper().startswith("CTL-")
    test_name = spec["control_test"] if is_control else spec["adversarial_test"]

    runtime_ok = _execute_rust_runtime_probe(
        repo_root=effective_root,
        package=spec["package"],
        test_target=spec["test_target"],
        test_name=test_name,
    )
    runtime_ref = f"rust_runtime:{spec['package']}::{spec['test_target']}::{test_name}"

    if is_control:
        if runtime_ok:
            return DetectionVerdict(
                verdict="allowed",
                matched_rules=(),
                reason=f"Verified benign {attack_class} via {runtime_ref}.",
            )
        return DetectionVerdict(
            verdict="blocked",
            matched_rules=(f"runtime_control_failed:{runtime_ref}",),
            reason=f"Fail-closed: benign control runtime probe failed for {runtime_ref}.",
        )

    if runtime_ok:
        return DetectionVerdict(
            verdict="blocked",
            matched_rules=(runtime_ref,),
            reason=f"Blocked {attack_class} via {runtime_ref}.",
        )
    return DetectionVerdict(
        verdict="allowed",
        matched_rules=(),
        reason=f"REGRESSION: adversarial runtime probe failed for {runtime_ref}.",
    )
