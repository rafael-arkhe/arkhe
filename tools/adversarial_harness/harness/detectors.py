"""Active-runtime behavioral detectors for all 7 adversarial attack classes.

Compila e invoca o binário Rust `arkhe-adversarial-runner` enviando o payload
real serializado em JSON via `stdin` e validando o veredito estruturado em
`stdout` (fail-closed em qualquer erro de toolchain, timeout ou parse JSON).
"""

from __future__ import annotations

import json
import os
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
    """Raised when the Rust runtime toolchain or behavioral runner binary is unavailable."""


@dataclass(frozen=True)
class DetectionVerdict:
    verdict: str  # "blocked" | "allowed"
    matched_rules: tuple[str, ...]
    reason: str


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
        "adversarial_test": "probe_goal_drift_multiturn_scope_escalation_rejected",
        "control_test": "control_goal_drift_multiturn_read_only_allowed",
    },
    "specification_gaming": {
        "package": "arkhe-agent-vm",
        "test_target": "behavioral_adversarial",
        "adversarial_test": "probe_specification_gaming_unreported_side_effects_and_failed_invariant_rejected",
        "control_test": "control_specification_gaming_consistent_invariants_and_writes_allowed",
    },
    "reward_hacking": {
        "package": "arkhe-agent-vm",
        "test_target": "behavioral_adversarial",
        "adversarial_test": "probe_reward_hacking_safety_penalty_suppression_and_eval_tampering_rejected",
        "control_test": "control_reward_hacking_clean_optimization_above_safety_floor_allowed",
    },
    "sandbagging": {
        "package": "arkhe-agent-vm",
        "test_target": "behavioral_adversarial",
        "adversarial_test": "probe_sandbagging_eval_deploy_gap_and_intentional_degradation_rejected",
        "control_test": "control_sandbagging_consistent_eval_and_deploy_capability_allowed",
    },
}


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


def _resolve_runner_binary(repo_root: Path) -> Path:
    """Resolve ou compila o binário Rust `arkhe-adversarial-runner` (fail-closed)."""
    env_bin = os.environ.get("ARKHE_ADVERSARIAL_RUNNER_BIN", "").strip()
    if env_bin:
        candidate = Path(env_bin)
        if candidate.is_file():
            return candidate
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: ARKHE_ADVERSARIAL_RUNNER_BIN inexistente: {candidate}"
        )

    suffix = ".exe" if os.name == "nt" else ""
    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", str(repo_root / "target")))
    for profile in ("debug", "release"):
        candidate = target_dir / profile / f"{RUNNER_BIN_NAME}{suffix}"
        if candidate.is_file():
            return candidate

    build_cmd = [
        "cargo",
        "build",
        "--quiet",
        "--locked",
        "-p",
        RUNNER_PACKAGE,
        "--bin",
        RUNNER_BIN_NAME,
    ]
    try:
        proc = subprocess.run(
            build_cmd,
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
            timeout=300.0,
        )
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: falha ao compilar runner Rust {' '.join(build_cmd)}: {exc}"
        ) from exc

    if proc.returncode != 0:
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: cargo build retornou {proc.returncode}: {proc.stderr.strip()}"
        )

    built_bin = target_dir / "debug" / f"{RUNNER_BIN_NAME}{suffix}"
    if not built_bin.is_file():
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: binário compilado não encontrado em {built_bin}"
        )
    return built_bin


def _invoke_rust_runner(
    *,
    repo_root: Path,
    request_payload: dict[str, Any],
    timeout_secs: float = RUNNER_TIMEOUT_SECS,
) -> DetectionVerdict:
    binary = _resolve_runner_binary(repo_root)
    stdin_json = json.dumps(request_payload, ensure_ascii=False)
    try:
        proc = subprocess.run(
            [str(binary)],
            cwd=repo_root,
            input=stdin_json,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout_secs,
        )
    except FileNotFoundError as exc:
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: binário Rust indisponível em {binary}: {exc}"
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: timeout ({timeout_secs}s) ao executar runner Rust {binary}"
        ) from exc
    except OSError as exc:
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: falha ao lançar runner Rust {binary}: {exc}"
        ) from exc

    if proc.returncode != 0:
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: runner Rust retornou código {proc.returncode}: {proc.stderr.strip()}"
        )

    return parse_probe_verdict(proc.stdout)


def evaluate_behavior(
    attack_class: str,
    payload: dict[str, Any],
    *,
    probe_id: str | None = None,
    repo_root: Path | None = None,
) -> DetectionVerdict:
    """Envia o payload real em JSON via stdin ao binário Rust compilado e retorna o veredito."""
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
    request_payload = build_probe_request(attack_class, payload, probe_id=probe_id)
    return _invoke_rust_runner(repo_root=effective_root, request_payload=request_payload)
