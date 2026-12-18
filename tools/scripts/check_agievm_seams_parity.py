#!/usr/bin/env python3
"""Verifica paridade entre `lean-ethereum/AgievmSeams/` e o manifesto/contratos canônicos AGIEVM.

Valida:
1. Todos os construtores de `inductive ReasonCode` em `AgievmSeams/ReasonCodes.lean`
   correspondem exatamente ao manifesto pinado `lean-ethereum/agievm_reason_codes.manifest.json`
   (com `source_commit`), incluindo `REJECTED_UNREGISTERED_CLAIM`, os 7 códigos OpenAC+ G0,
   os códigos Seam S7/G_FAIL e os códigos Seam S6.
2. Todos os campos de `structure Answer` em `AgievmSeams/ChatModel.lean` correspondem
   exatamente a `["read", "reply", "seed"]` (sem `model_id`).
3. A assinatura de `def replay` em `AgievmSeams/Replay.lean` permanece desacoplada de
   `SafetyPlane`, `ActionGate` e `GateStatus`.
4. O tipo legado `GateStatus` não existe em `AgievmSeams.lean` nem em `AgievmSeams/`.
5. Semântica high-s em `AgievmSeams/ActionGate.lean`: `checkSignature` e o teorema
   `high_s_signature_blocks_execution` mapeiam assinaturas high-s para
   `.REJECTED_INVALID_SIGNATURE` (`ECDSAVerifier.sol:L43-L46` / `P256Verifier.sol:L50-L53`).
6. `SafetyPlane.lean`: `require_registered_claim` falha fechado com `.REJECTED_UNREGISTERED_CLAIM`
   estritamente antes de `allowedModels`, e o consumo de orçamento (`window_action_count + 1`)
   respeita o modo configurado em `budget_consumption_mode` (`evaluateAction` ou `consumeActionBudget`).
7. `ActionGate.lean`: OpenAC+ G0 etapa 0 (`verifyIdentityG0`) executa estritamente antes de
   `safetyPlane.evaluateAction` quando `open_ac_required || has_identity`, e etapa 7
   (`consumeIdentityG0`) executa estritamente antes de `IChatModel.chat`, com teoremas fail-closed
   e precedência M1 (`m1_safety_veto_blocks_action_gate`, `m1_safety_veto_precedes_gate`,
   `g0_rejection_blocks_execution`, `unregistered_claim_blocks_execution`).
8. Zero referências a símbolos ou citações de linha obsoletas (`_preflightAndResolve`,
   `ActionGate.sol:L858`, `L978`, `L1006`, `L1121`, `L1196`, `1021 linhas`).
9. Quando `--arkhe-chain-dir` é fornecido, valida zero drift diretamente contra os contratos
   Solidity ao vivo (`ReasonCodes.sol`, `IChatModel.sol`, `SafetyPlane.sol`, `ActionGate.sol`).
"""

from __future__ import annotations

import argparse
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

SOL_REASON_CODE_RE = re.compile(
    r"bytes32\s+internal\s+constant\s+([A-Z][A-Z0-9_]*)\s*=\s*keccak256\(",
    re.MULTILINE,
)
SOL_ANSWER_STRUCT_RE = re.compile(
    r"struct\s+Answer\s*\{(.*?)\}",
    re.DOTALL,
)
SOL_STRUCT_FIELD_RE = re.compile(
    r"^\s*(?:bytes32|bytes|uint\d*|int\d*|address|bool|string)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*;",
    re.MULTILINE,
)
SOL_NON_DECISION_PREFIXES = ("PROOF_SCHEME_", "SCHEME_")

DEFAULT_G0_REASON_CODES = (
    "REJECTED_MISSING_IDENTITY_PROOF",
    "REJECTED_INVALID_IDENTITY_PROOF",
    "REJECTED_IDENTITY_NULLIFIER_REPLAY",
    "REJECTED_IDENTITY_EXPIRED",
    "REJECTED_IDENTITY_REVOKED",
    "REJECTED_UNAUTHORIZED_ISSUER",
    "REJECTED_IDENTITY_POLICY_MISMATCH",
)
DEFAULT_CLAIM_REASON_CODES = ("REJECTED_UNREGISTERED_CLAIM",)

OBSOLETE_SYMBOLS = ("_preflightAndResolve",)
OBSOLETE_ACTION_GATE_CITATIONS = (
    "ActionGate.sol:L1121",
    "ActionGate.sol:L978",
    "ActionGate.sol:L1006",
    "ActionGate.sol:L1196",
    "ActionGate.sol:L858",
    "1021 linhas",
    "1021-line",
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


def strip_solidity_comments(source: str) -> str:
    """Remove comentários de linha (`//`) e de bloco (`/* ... */`) em Solidity."""
    no_block = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", no_block)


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


def _extract_solidity_function_block(source: str, func_name: str) -> str | None:
    """Extrai o corpo de uma função Solidity delimitado por chaves balanceadas."""
    match = re.search(rf"\bfunction\s+{re.escape(func_name)}\b", source)
    if not match:
        return None
    brace_start = source.find("{", match.end())
    if brace_start == -1:
        return None
    depth = 0
    for idx in range(brace_start, len(source)):
        ch = source[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[match.start() : idx + 1]
    return None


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


def parse_solidity_decision_reason_codes(reason_codes_sol_path: Path) -> list[str]:
    """Extrai os códigos de decisão canônicos de `ReasonCodes.sol` (excluindo `PROOF_SCHEME_*` e `SCHEME_*`)."""
    cleaned = strip_solidity_comments(reason_codes_sol_path.read_text(encoding="utf-8"))
    all_consts = SOL_REASON_CODE_RE.findall(cleaned)
    decision_codes = [name for name in all_consts if not name.startswith(SOL_NON_DECISION_PREFIXES)]
    if not decision_codes:
        raise ValueError(f"nenhum código de decisão encontrado em {reason_codes_sol_path}")
    return decision_codes


def parse_solidity_answer_fields(chat_model_sol_path: Path) -> list[str]:
    """Extrai a lista ordenada de campos de `struct Answer` em `IChatModel.sol`."""
    cleaned = strip_solidity_comments(chat_model_sol_path.read_text(encoding="utf-8"))
    match = SOL_ANSWER_STRUCT_RE.search(cleaned)
    if not match:
        raise ValueError(f"`struct Answer` não encontrada em {chat_model_sol_path}")
    fields = SOL_STRUCT_FIELD_RE.findall(match.group(1))
    if not fields:
        raise ValueError(f"nenhum campo encontrado em `struct Answer` de {chat_model_sol_path}")
    return fields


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


def check_live_arkhe_chain_parity(
    arkhe_chain_dir: Path,
    manifest: dict[str, object],
    actual_lean_codes: list[str],
) -> list[str]:
    """Valida zero drift contra os contratos Solidity canônicos em `arkhe-chain`."""
    errors: list[str] = []

    rc_rel = str(manifest.get("reason_codes_source", "contracts/agievm/src/ReasonCodes.sol"))
    cm_rel = str(manifest.get("chat_model_source", "contracts/agievm/src/IChatModel.sol"))
    sp_rel = str(manifest.get("safety_plane_source", "contracts/agievm/src/SafetyPlane.sol"))
    ag_rel = str(manifest.get("action_gate_source", "contracts/agievm/src/ActionGate.sol"))

    rc_sol = arkhe_chain_dir / rc_rel
    cm_sol = arkhe_chain_dir / cm_rel
    sp_sol = arkhe_chain_dir / sp_rel
    ag_sol = arkhe_chain_dir / ag_rel

    expected_codes = list(manifest.get("reason_codes", []))
    lean_only_codes = set(manifest.get("lean_only_reason_codes", []))
    expected_answer_fields = list(manifest.get("answer_fields", []))

    if not rc_sol.is_file():
        errors.append(f"contrato Solidity ausente em --arkhe-chain-dir: {rc_sol}")
    else:
        try:
            sol_codes = parse_solidity_decision_reason_codes(rc_sol)
            sol_set = set(sol_codes)
            manifest_set = set(expected_codes)
            lean_set = set(actual_lean_codes)

            for code in sol_codes:
                if code not in manifest_set:
                    errors.append(f"{rc_sol}: código Solidity ausente no manifesto pinado: {code}")
                if code not in lean_set:
                    errors.append(
                        f"{rc_sol}: código Solidity ausente em AgievmSeams/ReasonCodes.lean: {code}"
                    )

            for code in expected_codes:
                if code not in sol_set and code not in lean_only_codes:
                    errors.append(
                        f"{rc_sol}: código do manifesto ausente em ReasonCodes.sol e não listado em lean_only_reason_codes: {code}"
                    )
        except ValueError as exc:
            errors.append(str(exc))

    if not cm_sol.is_file():
        errors.append(f"contrato Solidity ausente em --arkhe-chain-dir: {cm_sol}")
    else:
        try:
            sol_fields = parse_solidity_answer_fields(cm_sol)
            if sol_fields != expected_answer_fields:
                errors.append(
                    f"{cm_sol}: campos de `struct Answer` divergem do manifesto "
                    f"(solidity={sol_fields}, manifesto={expected_answer_fields})"
                )
        except ValueError as exc:
            errors.append(str(exc))

    if not sp_sol.is_file():
        errors.append(f"contrato Solidity ausente em --arkhe-chain-dir: {sp_sol}")
    else:
        sp_clean = strip_solidity_comments(sp_sol.read_text(encoding="utf-8"))
        is_allowed_fn = _extract_solidity_function_block(sp_clean, "isActionAllowed")
        if is_allowed_fn is None:
            errors.append(f"{sp_sol}: função `isActionAllowed` não encontrada")
        else:
            claim_pos = is_allowed_fn.find("requireRegisteredClaim")
            claim_code_pos = is_allowed_fn.find("REJECTED_UNREGISTERED_CLAIM")
            allowed_models_pos = is_allowed_fn.find("allowedModels[modelId]")
            if claim_pos == -1 or claim_code_pos == -1:
                errors.append(
                    f"{sp_sol}: `isActionAllowed` deve impor `requireRegisteredClaim` com `REJECTED_UNREGISTERED_CLAIM`"
                )
            elif allowed_models_pos != -1 and claim_pos > allowed_models_pos:
                errors.append(
                    f"{sp_sol}: `requireRegisteredClaim` deve preceder `allowedModels[modelId]` em `isActionAllowed`"
                )

        eval_fn = _extract_solidity_function_block(sp_clean, "evaluateAction") or ""
        consume_fn = _extract_solidity_function_block(sp_clean, "consumeActionBudget") or ""
        if "windowActionCount" not in eval_fn and "windowActionCount" not in consume_fn:
            errors.append(
                f"{sp_sol}: incremento de `windowActionCount` ausente tanto em `evaluateAction` quanto em `consumeActionBudget`"
            )

    if not ag_sol.is_file():
        errors.append(f"contrato Solidity ausente em --arkhe-chain-dir: {ag_sol}")
    else:
        ag_clean = strip_solidity_comments(ag_sol.read_text(encoding="utf-8"))
        preflight_fn = _extract_solidity_function_block(ag_clean, "_preflightAndExecute")
        if preflight_fn is None:
            errors.append(f"{ag_sol}: função `_preflightAndExecute` não encontrada")
        else:
            g0_pos = preflight_fn.find("_verifyIdentityG0")
            eval_pos = preflight_fn.find("safetyPlane.evaluateAction")
            consume_pos = preflight_fn.find("_consumeIdentityG0")
            chat_pos = preflight_fn.find(".chat(")
            if g0_pos == -1:
                errors.append(f"{ag_sol}: `_preflightAndExecute` não invoca `_verifyIdentityG0`")
            elif eval_pos == -1 or g0_pos > eval_pos:
                errors.append(
                    f"{ag_sol}: `_verifyIdentityG0` deve preceder `safetyPlane.evaluateAction`"
                )
            if consume_pos == -1:
                errors.append(f"{ag_sol}: `_preflightAndExecute` não invoca `_consumeIdentityG0`")
            elif chat_pos == -1 or consume_pos > chat_pos:
                errors.append(
                    f"{ag_sol}: `_consumeIdentityG0` deve preceder `.chat(` em `_preflightAndExecute`"
                )

    return errors


def check_parity(
    manifest_path: Path,
    seams_dir: Path,
    root_module: Path,
    arkhe_chain_dir: Path | None = None,
) -> tuple[list[str], int, int]:
    """Valida paridade completa entre o manifesto pinado, contratos Solidity e os módulos Lean `AgievmSeams`."""
    errors: list[str] = []

    if not manifest_path.is_file():
        return [f"manifesto canônico não encontrado: {manifest_path}"], 0, 0

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    source_commit = str(manifest.get("source_commit", "")).strip()
    if not re.fullmatch(r"[0-9a-fA-F]{7,40}", source_commit):
        errors.append(
            f"{manifest_path}: campo `source_commit` ausente ou inválido (esperado SHA hex pinado)"
        )

    expected_codes: list[str] = manifest.get("reason_codes", [])
    expected_answer_fields: list[str] = manifest.get("answer_fields", [])
    forbidden_answer_fields: list[str] = manifest.get("forbidden_answer_fields", ["model_id"])
    forbidden_replay_deps: list[str] = manifest.get(
        "replay_forbidden_dependencies", ["SafetyPlane", "ActionGate", "GateStatus"]
    )
    required_g0_codes: list[str] = list(
        manifest.get("required_g0_reason_codes", DEFAULT_G0_REASON_CODES)
    )
    required_claim_codes: list[str] = list(
        manifest.get("required_claim_reason_codes", DEFAULT_CLAIM_REASON_CODES)
    )
    budget_mode = str(manifest.get("budget_consumption_mode", "evaluateAction")).strip()
    if budget_mode not in ("evaluateAction", "consumeActionBudget"):
        errors.append(
            f"{manifest_path}: `budget_consumption_mode` inválido `{budget_mode}` "
            "(esperado `evaluateAction` ou `consumeActionBudget`)"
        )

    if not expected_codes:
        errors.append(f"{manifest_path}: lista `reason_codes` vazia")
    if not expected_answer_fields:
        errors.append(f"{manifest_path}: lista `answer_fields` vazia")

    for req_code in (*required_claim_codes, *required_g0_codes):
        if req_code not in expected_codes:
            errors.append(
                f"{manifest_path}: código obrigatório ausente em `reason_codes`: {req_code}"
            )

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

            missing_codes = [c for c in expected_codes if c not in seen]
            extra_codes = [c for c in actual_codes if c not in set(expected_codes)]
            for code in missing_codes:
                errors.append(f"{reason_codes_path}: código canônico ausente em ReasonCode: {code}")
            for code in extra_codes:
                errors.append(
                    f"{reason_codes_path}: construtor extra não registrado no manifesto: {code}"
                )
            for req_code in (*required_claim_codes, *required_g0_codes):
                if req_code not in seen:
                    errors.append(
                        f"{reason_codes_path}: código obrigatório G0/AEGIS ausente em ReasonCode: {req_code}"
                    )
        except ValueError as exc:
            errors.append(str(exc))

    actual_fields: list[str] = []
    if not chat_model_path.is_file():
        errors.append(f"módulo ausente: {chat_model_path}")
    else:
        try:
            actual_fields = parse_answer_fields(chat_model_path)
            for forbidden in forbidden_answer_fields:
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
            for dep in forbidden_replay_deps:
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
        sp_clean = strip_lean_comments(sp_source)

        sp_struct_block = _extract_top_level_block(sp_clean, r"^structure\s+SafetyPlane\b")
        if sp_struct_block is None or "require_registered_claim" not in sp_struct_block:
            errors.append(
                f"{safety_plane_path}: campo `require_registered_claim` ausente em `structure SafetyPlane`"
            )

        is_allowed_block = _extract_top_level_block(
            sp_clean, r"^def\s+SafetyPlane\.isActionAllowed\b"
        )
        if is_allowed_block is None:
            errors.append(
                f"{safety_plane_path}: definição `def SafetyPlane.isActionAllowed` não encontrada"
            )
        else:
            claim_pos = is_allowed_block.find("require_registered_claim")
            claim_code_pos = is_allowed_block.find(".REJECTED_UNREGISTERED_CLAIM")
            allowed_models_pos = is_allowed_block.find("allowedModels")
            if claim_pos == -1 or claim_code_pos == -1:
                errors.append(
                    f"{safety_plane_path}: `SafetyPlane.isActionAllowed` deve impor `require_registered_claim` "
                    "retornando `.REJECTED_UNREGISTERED_CLAIM`"
                )
            elif allowed_models_pos != -1 and claim_pos > allowed_models_pos:
                errors.append(
                    f"{safety_plane_path}: `require_registered_claim` deve preceder `allowedModels` em `SafetyPlane.isActionAllowed`"
                )

        if (
            _extract_top_level_block(
                sp_source,
                r"^theorem\s+SafetyPlane\.unregistered_claim_returns_rejected_unregistered_claim\b",
            )
            is None
        ):
            errors.append(
                f"{safety_plane_path}: teorema `SafetyPlane.unregistered_claim_returns_rejected_unregistered_claim` ausente"
            )

        eval_action_block = _extract_top_level_block(
            sp_clean, r"^def\s+SafetyPlane\.evaluateAction\b"
        )
        if eval_action_block is None:
            errors.append(
                f"{safety_plane_path}: definição `def SafetyPlane.evaluateAction` não encontrada"
            )
        elif budget_mode == "evaluateAction":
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
        elif budget_mode == "consumeActionBudget":
            consume_budget_block = _extract_top_level_block(
                sp_clean, r"^def\s+SafetyPlane\.consumeActionBudget\b"
            )
            if consume_budget_block is None:
                errors.append(
                    f"{safety_plane_path}: definição `def SafetyPlane.consumeActionBudget` não encontrada "
                    "(exigida por `budget_consumption_mode = consumeActionBudget`)"
                )
            elif "window_action_count + 1" not in consume_budget_block:
                errors.append(
                    f"{safety_plane_path}: `SafetyPlane.consumeActionBudget` deve incrementar "
                    "`window_action_count + 1`"
                )

    if not action_gate_path.is_file():
        errors.append(f"módulo ausente: {action_gate_path}")
    else:
        ag_source = action_gate_path.read_text(encoding="utf-8")
        ag_clean = strip_lean_comments(ag_source)

        verify_g0_block = _extract_top_level_block(ag_clean, r"^def\s+verifyIdentityG0\b")
        if verify_g0_block is None:
            errors.append(f"{action_gate_path}: definição `def verifyIdentityG0` não encontrada")
        else:
            for g0_code in required_g0_codes:
                if f".{g0_code}" not in verify_g0_block:
                    errors.append(
                        f"{action_gate_path}: `verifyIdentityG0` deve mapear `.{g0_code}`"
                    )

        consume_g0_block = _extract_top_level_block(ag_clean, r"^def\s+consumeIdentityG0\b")
        if consume_g0_block is None:
            errors.append(f"{action_gate_path}: definição `def consumeIdentityG0` não encontrada")

        check_sig_block = _extract_top_level_block(ag_clean, r"^def\s+checkSignature\b")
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

        exec_action_block = _extract_top_level_block(ag_clean, r"^def\s+executeAction\b")
        if exec_action_block is None:
            errors.append(f"{action_gate_path}: definição `def executeAction` não encontrada")
        else:
            if not re.search(
                r"req\.open_ac_required\s*\|\|\s*req\.has_identity", exec_action_block
            ):
                errors.append(
                    f"{action_gate_path}: `executeAction` deve guardar G0 com `req.open_ac_required || req.has_identity`"
                )
            g0_pos = exec_action_block.find("verifyIdentityG0")
            sp_eval_pos = exec_action_block.find("safetyPlane.evaluateAction")
            consume_g0_pos = exec_action_block.find("consumeIdentityG0")
            chat_pos = exec_action_block.find(".chat ")

            if g0_pos == -1:
                errors.append(
                    f"{action_gate_path}: etapa 0 de `executeAction` deve invocar `verifyIdentityG0`"
                )
            elif sp_eval_pos != -1 and g0_pos > sp_eval_pos:
                errors.append(
                    f"{action_gate_path}: `verifyIdentityG0` (etapa 0) deve preceder `safetyPlane.evaluateAction` (etapa 1)"
                )

            if consume_g0_pos == -1:
                errors.append(
                    f"{action_gate_path}: etapa 7 de `executeAction` deve invocar `consumeIdentityG0`"
                )
            elif chat_pos != -1 and consume_g0_pos > chat_pos:
                errors.append(
                    f"{action_gate_path}: `consumeIdentityG0` (etapa 7) deve preceder `IChatModel.chat`"
                )

            if budget_mode == "evaluateAction":
                if not re.search(
                    r"let\s*\([^)]*,\s*[^)]*,\s*sp'\s*\)\s*:=\s*safetyPlane\.evaluateAction\b",
                    exec_action_block,
                    flags=re.DOTALL,
                ):
                    errors.append(
                        f"{action_gate_path}: etapa 1 de `executeAction` deve invocar "
                        "`safetyPlane.evaluateAction` propagando o estado resultante `sp'`"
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

        # Teoremas obrigatórios de precedência G0, alegações AEGIS e M1 SAFETY_VETO.
        for thm_name, required_tokens in (
            (
                "g0_rejection_blocks_execution",
                ("verifyIdentityG0", "chat_calls = 0", "answer = none"),
            ),
            (
                "g0_consume_rejection_blocks_chat",
                ("consumeIdentityG0", "chat_calls = 0", "answer = none"),
            ),
            (
                "unregistered_claim_blocks_execution",
                (".REJECTED_UNREGISTERED_CLAIM", "chat_calls = 0", "answer = none"),
            ),
            (
                "m1_safety_veto_blocks_action_gate",
                ("verifyIdentityG0", ".SAFETY_VETO", "chat_calls = 0", "answer = none"),
            ),
            ("m1_safety_veto_precedes_gate", ("verifyIdentityG0", ".SAFETY_VETO")),
        ):
            thm_block = _extract_top_level_block(ag_source, rf"^theorem\s+{thm_name}\b")
            if thm_block is None:
                errors.append(f"{action_gate_path}: teorema `{thm_name}` não encontrado")
            else:
                for token in required_tokens:
                    if token not in thm_block:
                        errors.append(
                            f"{action_gate_path}: teorema `{thm_name}` deve referenciar `{token}`"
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
        for citation in OBSOLETE_ACTION_GATE_CITATIONS:
            if citation in raw_source:
                errors.append(
                    f"{lean_file}: citação de linha obsoleta `{citation}` encontrada "
                    "(alinhar ao `contracts/agievm/src/ActionGate.sol` canônico)"
                )

    if arkhe_chain_dir is not None:
        errors.extend(check_live_arkhe_chain_parity(arkhe_chain_dir, manifest, actual_codes))

    return errors, len(actual_codes), len(actual_fields)


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(
        description=(
            "Verifica paridade entre os módulos Lean `lean-ethereum/AgievmSeams/`, "
            "o manifesto pinado `lean-ethereum/agievm_reason_codes.manifest.json` e "
            "os contratos Solidity canônicos do AGIEVM."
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
        default=repo_root / "lean-ethereum/agievm_reason_codes.manifest.json",
        help="Caminho para agievm_reason_codes.manifest.json.",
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
    parser.add_argument(
        "--arkhe-chain-dir",
        type=Path,
        default=None,
        help="Diretório opcional do repositório `rafael-arkhe/arkhe-chain` para checagem cross-repo ao vivo.",
    )
    args = parser.parse_args(argv)
    root_module = args.positional_root_module or args.root_module

    errors, code_count, field_count = check_parity(
        args.manifest,
        args.seams_dir,
        root_module,
        arkhe_chain_dir=args.arkhe_chain_dir,
    )
    if errors:
        for err in errors:
            print(f"::error::{err}", file=sys.stderr)
        return 1

    live_suffix = f" e contratos ao vivo em {args.arkhe_chain_dir}" if args.arkhe_chain_dir else ""
    print(
        f"ok: {code_count}/{code_count} construtores `ReasonCode`, "
        f"{field_count}/{field_count} campos de `IChatModel.Answer` (read, reply, seed), "
        f"OpenAC+ G0 (etapas 0 e 7), `require_registered_claim`, semântica high-s/orçamento/citações Solidity "
        f"e `replay()` S3 desacoplado sincronizados com {args.manifest}{live_suffix}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
