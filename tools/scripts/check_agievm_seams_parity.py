#!/usr/bin/env python3
"""Verifica paridade entre `lean-ethereum/AgievmSeams/` e o manifesto canônico gerado por `arkhe-chain`.

Valida:
1. Integridade do manifesto canônico `lean-ethereum/agievm_manifest.json` (sincronizado de
   `rafael-arkhe/arkhe-chain:contracts/agievm/abi/manifest.json`), incluindo `seams_sha256`
   e digest SHA-256 opcional/fixado via `--expected-manifest-sha256`.
2. Todos os construtores canônicos de `ReasonCodes.sol` listados em `seams.reason_codes`
   existem em `AgievmSeams/ReasonCodes.lean` (admitindo apenas extensões pendentes explícitas
   de Seam S6 até sincronização em `arkhe-chain`).
3. Todos os campos de `structure Answer` em `AgievmSeams/ChatModel.lean` correspondem
   exatamente a `seams.answer_fields` (`["read", "reply", "seed"]`, sem `model_id`).
4. A assinatura de `def replay` em `AgievmSeams/Replay.lean` permanece desacoplada de
   `SafetyPlane`, `ActionGate` e `GateStatus`.
5. O tipo legado `GateStatus` e o símbolo obsoleto `_preflightAndResolve` não existem.
6. `SafetyPlane.lean` modela `require_registered_claim` (`REJECTED_UNREGISTERED_CLAIM`)
   antes de `allowedModels`, conforme `seams.safety_plane_checks`, e preserva
   `window_action_count + 1` em `evaluateAction`.
7. `ActionGate.lean` modela OpenAC+ G0 etapa 0 (`verifyIdentityG0`) estritamente antes de
   `safetyPlane.evaluateAction` e etapa 7 (`consumeIdentityG0`) estritamente antes de
   `IChatModel.chat`, conforme `seams.action_gate_steps`, além de semântica high-s e Seam S6.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

INDUCTIVE_REASON_CODE_RE = re.compile(
    r"^\s*inductive\s+ReasonCode\s+where\b(.*?)(?:^\s*deriving\b|^\s*(?:def|theorem|lemma|structure|inductive|end)\b|\Z)",
    re.MULTILINE | re.DOTALL,
)
CONSTRUCTOR_RE = re.compile(r"^\s*\|\s*([A-Z][A-Z0-9_]*)\b", re.MULTILINE)

STRUCTURE_ANSWER_RE = re.compile(
    r"^\s*structure\s+Answer\s+where\b(.*?)(?:^\s*deriving\b|^\s*(?:def|theorem|lemma|structure|inductive|end)\b|\Z)",
    re.MULTILINE | re.DOTALL,
)
FIELD_RE = re.compile(r"^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*:", re.MULTILINE)

REPLAY_DEF_RE = re.compile(
    r"^\s*def\s+replay\b(.*?):=",
    re.MULTILINE | re.DOTALL,
)
IMPORT_LINE_RE = re.compile(r"^\s*import\s+([A-Za-z0-9_.]+)", re.MULTILINE)
LEGACY_GATE_STATUS_RE = re.compile(r"\bGateStatus\b")

OBSOLETE_SYMBOLS = ("_preflightAndResolve",)
SEAMS_SCHEMA_VERSION = "agievm-seams-v1"
FORBIDDEN_ANSWER_FIELDS = ("model_id",)
FORBIDDEN_REPLAY_DEPS = ("SafetyPlane", "ActionGate", "GateStatus")
# Extensões Seam S6 presentes em Lean enquanto arkhe-chain#843 sincroniza ReasonCodes.sol.
PENDING_SEAM_S6_LEAN_CODES = frozenset(
    {
        "WARDEN_HOLD",
        "REJECTED_AXIOMATIC_INVARIANT",
        "REJECTED_SEAM_S6_UNAVAILABLE",
    }
)


def strip_lean_comments(source: str) -> str:
    """Remove comentários de linha (`--`) e de bloco aninhados (`/- ... -/`) em Lean 4."""
    out: list[str] = []
    i = 0
    n = len(source)
    block_depth = 0
    in_string = False

    while i < n:
        if in_string:
            if source[i] == "\\" and i + 1 < n:
                out.append(source[i : i + 2])
                i += 2
                continue
            if source[i] == '"':
                in_string = False
            out.append(source[i])
            i += 1
            continue

        if block_depth > 0:
            if source[i : i + 2] == "/-":
                block_depth += 1
                i += 2
                continue
            if source[i : i + 2] == "-/":
                block_depth -= 1
                i += 2
                continue
            if source[i] == "\n":
                out.append("\n")
            i += 1
            continue

        if source[i : i + 2] == "--":
            while i < n and source[i] != "\n":
                i += 1
            continue

        if source[i : i + 2] == "/-":
            block_depth = 1
            i += 2
            continue

        if source[i] == '"':
            in_string = True
            out.append(source[i])
            i += 1
            continue

        out.append(source[i])
        i += 1

    return "".join(out)


def _extract_top_level_block(source: str, decl_pattern: str) -> str | None:
    """Extrai o bloco de uma declaração top-level em Lean até a próxima declaração ou comentário de seção."""
    match = re.search(decl_pattern, source, flags=re.MULTILINE)
    if not match:
        return None
    start = match.start()
    rest = source[match.end() :]
    next_decl = re.search(
        r"\n(?:/--|def |theorem |structure |inductive |abbrev |example |private |end |-- ===)",
        rest,
    )
    if next_decl:
        return source[start : match.end() + next_decl.start()]
    return source[start:]


def parse_reason_code_constructors(reason_codes_path: Path) -> list[str]:
    """Extrai a lista ordenada de construtores de `inductive ReasonCode`."""
    cleaned = strip_lean_comments(reason_codes_path.read_text(encoding="utf-8"))
    match = INDUCTIVE_REASON_CODE_RE.search(cleaned)
    if not match:
        raise ValueError(
            f"bloco `inductive ReasonCode where` não encontrado em {reason_codes_path}"
        )
    constructors = CONSTRUCTOR_RE.findall(match.group(1))
    if not constructors:
        raise ValueError(f"nenhum construtor encontrado em `ReasonCode` de {reason_codes_path}")
    return constructors


def parse_answer_fields(chat_model_path: Path) -> list[str]:
    """Extrai a lista ordenada de campos de `structure Answer`."""
    cleaned = strip_lean_comments(chat_model_path.read_text(encoding="utf-8"))
    match = STRUCTURE_ANSWER_RE.search(cleaned)
    if not match:
        raise ValueError(f"bloco `structure Answer where` não encontrado em {chat_model_path}")
    fields = FIELD_RE.findall(match.group(1))
    if not fields:
        raise ValueError(f"nenhum campo encontrado em `Answer` de {chat_model_path}")
    return fields


def parse_replay_signature(replay_path: Path) -> tuple[str, list[str]]:
    """Extrai a assinatura de `def replay` e a lista de imports de `Replay.lean`."""
    cleaned = strip_lean_comments(replay_path.read_text(encoding="utf-8"))
    match = REPLAY_DEF_RE.search(cleaned)
    if not match:
        raise ValueError(f"definição `def replay` não encontrada em {replay_path}")
    imports = IMPORT_LINE_RE.findall(cleaned)
    return match.group(1), imports


def verify_seams_manifest_integrity(
    manifest_path: Path, expected_manifest_sha256: str | None = None
) -> tuple[dict | None, list[str]]:
    """Carrega e valida a integridade criptográfica do manifesto canônico `arkhe-chain`."""
    errors: list[str] = []
    if not manifest_path.is_file():
        return None, [f"manifesto canônico não encontrado: {manifest_path}"]

    raw_bytes = manifest_path.read_bytes()
    actual_file_sha = hashlib.sha256(raw_bytes).hexdigest()
    if expected_manifest_sha256:
        normalized_expected = expected_manifest_sha256.strip().lower()
        if actual_file_sha != normalized_expected:
            errors.append(
                f"{manifest_path}: SHA-256 diverge do digest fixado "
                f"(atual={actual_file_sha}, esperado={normalized_expected})"
            )

    try:
        manifest = json.loads(raw_bytes.decode("utf-8"))
    except json.JSONDecodeError as exc:
        return None, errors + [f"{manifest_path}: JSON inválido: {exc}"]

    seams = manifest.get("seams")
    if not isinstance(seams, dict):
        return None, errors + [
            f"{manifest_path}: seção obrigatória `seams` ausente (regenere via arkhe-chain export_abis.py)"
        ]

    if seams.get("schema_version") != SEAMS_SCHEMA_VERSION:
        errors.append(
            f"{manifest_path}: `seams.schema_version` inválido "
            f"(atual={seams.get('schema_version')!r}, esperado={SEAMS_SCHEMA_VERSION!r})"
        )

    recorded_seams_sha = seams.get("seams_sha256")
    seams_body = {k: v for k, v in seams.items() if k != "seams_sha256"}
    computed_seams_sha = hashlib.sha256(
        json.dumps(seams_body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).hexdigest()
    if not isinstance(recorded_seams_sha, str) or recorded_seams_sha != computed_seams_sha:
        errors.append(
            f"{manifest_path}: `seams.seams_sha256` inválido "
            f"(registrado={recorded_seams_sha!r}, calculado={computed_seams_sha})"
        )

    return seams, errors


def check_parity(
    manifest_path: Path,
    seams_dir: Path,
    root_module: Path,
    expected_manifest_sha256: str | None = None,
) -> tuple[list[str], int, int, int]:
    """Valida paridade completa entre o manifesto canônico de `arkhe-chain` e os módulos Lean `AgievmSeams`."""
    seams, errors = verify_seams_manifest_integrity(manifest_path, expected_manifest_sha256)
    if seams is None:
        return errors, 0, 0, 0

    expected_codes: list[str] = seams.get("reason_codes", [])
    expected_answer_fields: list[str] = seams.get("answer_fields", [])
    expected_gate_steps: list[str] = seams.get("action_gate_steps", [])
    expected_safety_checks: list[str] = seams.get("safety_plane_checks", [])

    if not expected_codes:
        errors.append(f"{manifest_path}: lista `seams.reason_codes` vazia")
    if not expected_answer_fields:
        errors.append(f"{manifest_path}: lista `seams.answer_fields` vazia")
    if not expected_gate_steps:
        errors.append(f"{manifest_path}: lista `seams.action_gate_steps` vazia")
    if not expected_safety_checks:
        errors.append(f"{manifest_path}: lista `seams.safety_plane_checks` vazia")

    reason_codes_path = seams_dir / "ReasonCodes.lean"
    chat_model_path = seams_dir / "ChatModel.lean"
    safety_plane_path = seams_dir / "SafetyPlane.lean"
    action_gate_path = seams_dir / "ActionGate.lean"
    replay_path = seams_dir / "Replay.lean"

    actual_codes: list[str] = []
    if not reason_codes_path.is_file():
        errors.append(f"módulo ausente: {reason_codes_path}")
    else:
        try:
            actual_codes = parse_reason_code_constructors(reason_codes_path)
            seen: set[str] = set()
            duplicates: list[str] = []
            for code in actual_codes:
                if code in seen:
                    duplicates.append(code)
                seen.add(code)
            if duplicates:
                errors.append(
                    f"{reason_codes_path}: construtores duplicados em ReasonCode: {duplicates}"
                )

            expected_code_set = set(expected_codes)
            missing_codes = [c for c in expected_codes if c not in seen]
            extra_codes = [
                c
                for c in actual_codes
                if c not in expected_code_set and c not in PENDING_SEAM_S6_LEAN_CODES
            ]
            for code in missing_codes:
                errors.append(f"{reason_codes_path}: código canônico ausente em ReasonCode: {code}")
            for code in extra_codes:
                errors.append(
                    f"{reason_codes_path}: construtor extra não registrado no manifesto: {code}"
                )
        except ValueError as exc:
            errors.append(str(exc))

    actual_fields: list[str] = []
    if not chat_model_path.is_file():
        errors.append(f"módulo ausente: {chat_model_path}")
    else:
        try:
            actual_fields = parse_answer_fields(chat_model_path)
            for forbidden in FORBIDDEN_ANSWER_FIELDS:
                if forbidden in actual_fields:
                    errors.append(
                        f"{chat_model_path}: campo proibido `{forbidden}` presente em `IChatModel.Answer`"
                    )
            if actual_fields != expected_answer_fields:
                errors.append(
                    f"{chat_model_path}: campos de `Answer` divergem do manifesto "
                    f"(atual={actual_fields}, esperado={expected_answer_fields})"
                )
        except ValueError as exc:
            errors.append(str(exc))

    if not replay_path.is_file():
        errors.append(f"módulo ausente: {replay_path}")
    else:
        try:
            replay_sig, replay_imports = parse_replay_signature(replay_path)
            for dep in FORBIDDEN_REPLAY_DEPS:
                if re.search(rf"\b{re.escape(dep)}\b", replay_sig):
                    errors.append(f"{replay_path}: `def replay` acoplado a `{dep}` (violação S3)")
                if any(dep in imp for imp in replay_imports):
                    errors.append(
                        f"{replay_path}: import proibido `{dep}` em `Replay.lean` (violação S3)"
                    )
            for required_type in ("ModelRegistry", "ModelId", "Prompt", "Seed", "Option Answer"):
                if required_type not in replay_sig:
                    errors.append(
                        f"{replay_path}: assinatura de `def replay` sem tipo canônico `{required_type}`"
                    )
        except ValueError as exc:
            errors.append(str(exc))

    if not safety_plane_path.is_file():
        errors.append(f"módulo ausente: {safety_plane_path}")
    else:
        sp_source = safety_plane_path.read_text(encoding="utf-8")
        eval_action_block = _extract_top_level_block(
            sp_source, r"^def\s+SafetyPlane\.evaluateAction\b"
        )
        if eval_action_block is None:
            errors.append(
                f"{safety_plane_path}: definição `def SafetyPlane.evaluateAction` não encontrada"
            )
        else:
            if not re.search(r"Bool\s*×\s*ReasonCode\s*×\s*SafetyPlane", eval_action_block):
                errors.append(
                    f"{safety_plane_path}: `SafetyPlane.evaluateAction` deve retornar "
                    "`Bool × ReasonCode × SafetyPlane`"
                )
            if "window_action_count + 1" not in eval_action_block:
                errors.append(
                    f"{safety_plane_path}: `SafetyPlane.evaluateAction` deve incrementar "
                    "`window_action_count + 1`"
                )

        if "require_registered_claim" in expected_safety_checks:
            is_allowed_block = _extract_top_level_block(
                sp_source, r"^def\s+SafetyPlane\.isActionAllowed\b"
            )
            if "require_registered_claim" not in sp_source:
                errors.append(
                    f"{safety_plane_path}: campo `require_registered_claim` ausente em `SafetyPlane`"
                )
            if is_allowed_block is None:
                errors.append(
                    f"{safety_plane_path}: definição `def SafetyPlane.isActionAllowed` não encontrada"
                )
            else:
                claim_idx = is_allowed_block.find("require_registered_claim")
                unreg_idx = is_allowed_block.find(".REJECTED_UNREGISTERED_CLAIM")
                allowed_models_idx = is_allowed_block.find("!sp.allowedModels")
                if claim_idx == -1 or unreg_idx == -1:
                    errors.append(
                        f"{safety_plane_path}: `SafetyPlane.isActionAllowed` deve aplicar "
                        "`require_registered_claim` retornando `.REJECTED_UNREGISTERED_CLAIM`"
                    )
                elif allowed_models_idx != -1 and claim_idx > allowed_models_idx:
                    errors.append(
                        f"{safety_plane_path}: `require_registered_claim` deve preceder `!sp.allowedModels` "
                        "em `SafetyPlane.isActionAllowed`"
                    )

            if not re.search(
                r"^theorem\s+SafetyPlane\.unregistered_claim_returns_rejected_unregistered_claim\b",
                sp_source,
                flags=re.MULTILINE,
            ):
                errors.append(
                    f"{safety_plane_path}: teorema `SafetyPlane.unregistered_claim_returns_rejected_unregistered_claim` não encontrado"
                )

    if not action_gate_path.is_file():
        errors.append(f"módulo ausente: {action_gate_path}")
    else:
        ag_source = action_gate_path.read_text(encoding="utf-8")
        check_sig_block = _extract_top_level_block(ag_source, r"^def\s+checkSignature\b")
        if check_sig_block is None:
            errors.append(f"{action_gate_path}: definição `def checkSignature` não encontrada")
        else:
            if "REJECTED_HIGH_S_SIGNATURE" in check_sig_block:
                errors.append(
                    f"{action_gate_path}: `checkSignature` retorna `.REJECTED_HIGH_S_SIGNATURE`; "
                    "ECDSAVerifier.sol:L43-L46 e P256Verifier.sol:L50-L53 exigem `.REJECTED_INVALID_SIGNATURE`"
                )
            high_s_branch = re.search(
                r"!sig\.lowS\s+then\s*\(\s*false\s*,\s*\.REJECTED_INVALID_SIGNATURE\s*\)",
                check_sig_block,
                flags=re.DOTALL,
            )
            if not high_s_branch:
                errors.append(
                    f"{action_gate_path}: `checkSignature` deve mapear `!sig.lowS` "
                    "para `(false, .REJECTED_INVALID_SIGNATURE)`"
                )

        exec_action_block = _extract_top_level_block(ag_source, r"^def\s+executeAction\b")
        if exec_action_block is None:
            errors.append(f"{action_gate_path}: definição `def executeAction` não encontrada")
        else:
            if not re.search(
                r"let\s*\([^)]*,\s*[^)]*,\s*sp'\s*\)\s*:=\s*safetyPlane\.evaluateAction\b",
                exec_action_block,
                flags=re.DOTALL,
            ):
                errors.append(
                    f"{action_gate_path}: etapa 1 de `executeAction` deve invocar "
                    "`safetyPlane.evaluateAction` propagando o estado resultante `sp'` (ActionGate.sol:L500)"
                )
            if "safetyPlane.isActionAllowed" in exec_action_block:
                errors.append(
                    f"{action_gate_path}: `executeAction` não deve chamar `safetyPlane.isActionAllowed` puro na etapa 1"
                )

        high_s_thm = _extract_top_level_block(
            ag_source, r"^theorem\s+high_s_signature_blocks_execution\b"
        )
        if high_s_thm is None:
            errors.append(
                f"{action_gate_path}: teorema `high_s_signature_blocks_execution` não encontrado"
            )
        else:
            if "REJECTED_HIGH_S_SIGNATURE" in high_s_thm:
                errors.append(
                    f"{action_gate_path}: `high_s_signature_blocks_execution` ainda afirma `.REJECTED_HIGH_S_SIGNATURE`"
                )
            if ".REJECTED_INVALID_SIGNATURE" not in high_s_thm:
                errors.append(
                    f"{action_gate_path}: `high_s_signature_blocks_execution` deve provar `.REJECTED_INVALID_SIGNATURE`"
                )

        # Verificações de paridade OpenAC+ G0 (etapa 0 antes de etapa 1; etapa 7 antes de IChatModel.chat).
        if "verify_identity_g0" in expected_gate_steps:
            verify_g0_block = _extract_top_level_block(ag_source, r"^def\s+verifyIdentityG0\b")
            if verify_g0_block is None:
                errors.append(f"{action_gate_path}: definição `def verifyIdentityG0` não encontrada")
            if exec_action_block is not None:
                g0_idx = exec_action_block.find("verifyIdentityG0")
                sp_idx = exec_action_block.find("safetyPlane.evaluateAction")
                if g0_idx == -1:
                    errors.append(
                        f"{action_gate_path}: etapa 0 de `executeAction` deve invocar `verifyIdentityG0`"
                    )
                elif (
                    "safety_plane_evaluate_action" in expected_gate_steps
                    and expected_gate_steps.index("verify_identity_g0")
                    < expected_gate_steps.index("safety_plane_evaluate_action")
                    and sp_idx != -1
                    and g0_idx > sp_idx
                ):
                    errors.append(
                        f"{action_gate_path}: `verifyIdentityG0` (etapa 0) deve preceder `safetyPlane.evaluateAction` (etapa 1)"
                    )

            g0_rej_thm = _extract_top_level_block(
                ag_source, r"^theorem\s+g0_rejection_blocks_execution\b"
            )
            if g0_rej_thm is None:
                errors.append(
                    f"{action_gate_path}: teorema `g0_rejection_blocks_execution` não encontrado"
                )
            elif "chat_calls = 0" not in g0_rej_thm or "answer = none" not in g0_rej_thm:
                errors.append(
                    f"{action_gate_path}: `g0_rejection_blocks_execution` deve provar `chat_calls = 0` e `answer = none`"
                )

        if "consume_identity_g0" in expected_gate_steps:
            consume_g0_block = _extract_top_level_block(ag_source, r"^def\s+consumeIdentityG0\b")
            if consume_g0_block is None:
                errors.append(f"{action_gate_path}: definição `def consumeIdentityG0` não encontrada")
            if exec_action_block is not None:
                consume_idx = exec_action_block.find("consumeIdentityG0")
                chat_idx = exec_action_block.find("entry.model.chat")
                if consume_idx == -1:
                    errors.append(
                        f"{action_gate_path}: etapa 7 de `executeAction` deve invocar `consumeIdentityG0`"
                    )
                elif (
                    "chat_model_chat" in expected_gate_steps
                    and expected_gate_steps.index("consume_identity_g0")
                    < expected_gate_steps.index("chat_model_chat")
                    and chat_idx != -1
                    and consume_idx > chat_idx
                ):
                    errors.append(
                        f"{action_gate_path}: `consumeIdentityG0` (etapa 7) deve preceder `entry.model.chat`"
                    )

            g0_consume_thm = _extract_top_level_block(
                ag_source, r"^theorem\s+g0_consume_rejection_blocks_execution\b"
            )
            if g0_consume_thm is None:
                errors.append(
                    f"{action_gate_path}: teorema `g0_consume_rejection_blocks_execution` não encontrado"
                )
            elif "chat_calls = 0" not in g0_consume_thm or "answer = none" not in g0_consume_thm:
                errors.append(
                    f"{action_gate_path}: `g0_consume_rejection_blocks_execution` deve provar `chat_calls = 0` e `answer = none`"
                )

        if "require_registered_claim" in expected_safety_checks:
            unreg_thm = _extract_top_level_block(
                ag_source, r"^theorem\s+unregistered_claim_blocks_execution\b"
            )
            if unreg_thm is None:
                errors.append(
                    f"{action_gate_path}: teorema `unregistered_claim_blocks_execution` não encontrado"
                )
            elif (
                ".REJECTED_UNREGISTERED_CLAIM" not in unreg_thm
                or "chat_calls = 0" not in unreg_thm
                or "answer = none" not in unreg_thm
            ):
                errors.append(
                    f"{action_gate_path}: `unregistered_claim_blocks_execution` deve provar "
                    "`.REJECTED_UNREGISTERED_CLAIM`, `chat_calls = 0` e `answer = none`"
                )

        # Verificações de paridade Seam S6 (L7 fail-closed e teoremas obrigatórios).
        for required_s6_code in (
            "WARDEN_HOLD",
            "REJECTED_AXIOMATIC_INVARIANT",
            "REJECTED_SEAM_S6_UNAVAILABLE",
        ):
            if required_s6_code not in actual_codes:
                errors.append(
                    f"{reason_codes_path}: código Seam S6 obrigatório ausente: `{required_s6_code}`"
                )

        if not re.search(r"^\s*structure\s+SeamS6State\b", ag_source, flags=re.MULTILINE):
            errors.append(
                f"{action_gate_path}: estrutura `SeamS6State` ausente (requerida para Seam S6)"
            )

        eval_s6_block = _extract_top_level_block(ag_source, r"^def\s+evaluateSeamS6\b")
        if eval_s6_block is None:
            errors.append(f"{action_gate_path}: definição `def evaluateSeamS6` não encontrada")
        elif exec_action_block is not None and "evaluateSeamS6" not in exec_action_block:
            errors.append(
                f"{action_gate_path}: `executeAction` deve invocar `evaluateSeamS6` antes de `safetyPlane.evaluateAction`"
            )

        s6_hold_thm = _extract_top_level_block(ag_source, r"^theorem\s+s6_hold_zero_chat_calls\b")
        if s6_hold_thm is None:
            errors.append(f"{action_gate_path}: teorema `s6_hold_zero_chat_calls` não encontrado")
        else:
            if ".WARDEN_HOLD" not in s6_hold_thm or "chat_calls = 0" not in s6_hold_thm:
                errors.append(
                    f"{action_gate_path}: `s6_hold_zero_chat_calls` deve provar `.WARDEN_HOLD` e `chat_calls = 0`"
                )

        s6_axiom_thm = _extract_top_level_block(
            ag_source, r"^theorem\s+s6_axiomatic_violation_blocks_execution\b"
        )
        if s6_axiom_thm is None:
            errors.append(
                f"{action_gate_path}: teorema `s6_axiomatic_violation_blocks_execution` não encontrado"
            )
        else:
            if (
                ".REJECTED_AXIOMATIC_INVARIANT" not in s6_axiom_thm
                or "chat_calls = 0" not in s6_axiom_thm
            ):
                errors.append(
                    f"{action_gate_path}: `s6_axiomatic_violation_blocks_execution` deve provar "
                    "`.REJECTED_AXIOMATIC_INVARIANT` e `chat_calls = 0`"
                )

    lean_files_to_scan: list[Path] = []
    if root_module.is_file():
        lean_files_to_scan.append(root_module)
    else:
        errors.append(f"módulo raiz ausente: {root_module}")

    if seams_dir.is_dir():
        lean_files_to_scan.extend(sorted(seams_dir.glob("*.lean")))

    for lean_file in lean_files_to_scan:
        raw_source = lean_file.read_text(encoding="utf-8")
        cleaned = strip_lean_comments(raw_source)
        if LEGACY_GATE_STATUS_RE.search(cleaned):
            errors.append(
                f"{lean_file}: tipo obsoleto `GateStatus` detectado (deve ser removido em favor de `ReasonCode`)"
            )
        if re.search(r"\b(?:sorry|admit)\b", cleaned):
            errors.append(
                f"{lean_file}: prova incompleta (`sorry`/`admit`) proibida no módulo formal AgievmSeams"
            )
        for symbol in OBSOLETE_SYMBOLS:
            if symbol in raw_source:
                errors.append(
                    f"{lean_file}: referência ao símbolo obsoleto `{symbol}` encontrada "
                    "(substituir por `ActionGate._preflightAndExecute`)"
                )

    return errors, len(expected_codes), len(actual_codes), len(actual_fields)


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(
        description=(
            "Verifica paridade entre os módulos Lean `lean-ethereum/AgievmSeams/` e "
            "o manifesto canônico `lean-ethereum/agievm_manifest.json` gerado por `arkhe-chain`."
        )
    )
    parser.add_argument(
        "positional_root_module",
        nargs="?",
        type=Path,
        default=None,
        help="Caminho posicional opcional para o módulo raiz AgievmSeams.lean.",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=repo_root / "lean-ethereum/agievm_manifest.json",
        help="Caminho para o manifesto canônico gerado por arkhe-chain (contracts/agievm/abi/manifest.json).",
    )
    parser.add_argument(
        "--expected-manifest-sha256",
        type=str,
        default=None,
        help="SHA-256 imutável esperado do arquivo de manifesto canônico.",
    )
    parser.add_argument(
        "--seams-dir",
        type=Path,
        default=repo_root / "lean-ethereum/AgievmSeams",
        help="Diretório contendo os submódulos Lean AgievmSeams.",
    )
    parser.add_argument(
        "--root-module",
        type=Path,
        default=repo_root / "lean-ethereum/AgievmSeams.lean",
        help="Caminho para o módulo raiz AgievmSeams.lean.",
    )
    args = parser.parse_args(argv)
    root_module = args.positional_root_module or args.root_module

    errors, expected_code_count, actual_code_count, field_count = check_parity(
        args.manifest,
        args.seams_dir,
        root_module,
        expected_manifest_sha256=args.expected_manifest_sha256,
    )
    if errors:
        for err in errors:
            print(f"::error::{err}", file=sys.stderr)
        return 1

    print(
        f"ok: {expected_code_count}/{expected_code_count} códigos Solidity "
        f"({actual_code_count} construtores `ReasonCode` incluindo Seam S6), "
        f"{field_count}/{field_count} campos de `IChatModel.Answer` (read, reply, seed), "
        f"OpenAC+ G0 (etapas 0 e 7), `require_registered_claim`, high-s e `replay()` S3 "
        f"sincronizados com {args.manifest}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
