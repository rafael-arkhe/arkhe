#!/usr/bin/env python3
"""Verifica paridade entre `lean-ethereum/AgievmSeams/` e o manifesto/contratos canônicos AGIEVM.

Valida:
1. Todos os 46 construtores de `inductive ReasonCode` em `AgievmSeams/ReasonCodes.lean`
   correspondem exatamente a `lean-ethereum/agievm_reason_codes.manifest.json`
   (preservando `REJECTED_HIGH_S_SIGNATURE` para paridade com `ReasonCodes.sol:L51`).
2. Todos os campos de `structure Answer` em `AgievmSeams/ChatModel.lean` correspondem
   exatamente a `["read", "reply", "seed"]` (sem `model_id`).
3. A assinatura de `def replay` em `AgievmSeams/Replay.lean` permanece desacoplada de
   `SafetyPlane`, `ActionGate` e `GateStatus`.
4. O tipo legado `GateStatus` não existe em `AgievmSeams.lean` nem em `AgievmSeams/`.
5. Semântica high-s em `AgievmSeams/ActionGate.lean`: `checkSignature` e o teorema
   `high_s_signature_blocks_execution` mapeiam assinaturas high-s para
   `.REJECTED_INVALID_SIGNATURE` (`ECDSAVerifier.sol:L43-L46` / `P256Verifier.sol:L50-L53`).
6. Efeito colateral em `AgievmSeams/SafetyPlane.lean`: `SafetyPlane.evaluateAction` retorna
   `Bool × ReasonCode × SafetyPlane` e incrementa `window_action_count + 1`
   (`SafetyPlane.sol:L440`), propagado na etapa 1 de `executeAction` em `ActionGate.lean`.
7. Zero referências a símbolos ou citações de linha obsoletas (`_preflightAndResolve`,
   `ActionGate.sol:L858`, `L978`, `L1006`, `L1121`, `L1196`).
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

OBSOLETE_SYMBOLS = ("_preflightAndResolve",)
OBSOLETE_ACTION_GATE_CITATIONS = (
    "ActionGate.sol:L1121",
    "ActionGate.sol:L978",
    "ActionGate.sol:L1006",
    "ActionGate.sol:L1196",
    "ActionGate.sol:L858",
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


def check_parity(
    manifest_path: Path, seams_dir: Path, root_module: Path
) -> tuple[list[str], int, int]:
    """Valida paridade completa entre o manifesto canônico, contratos Solidity e os módulos Lean `AgievmSeams`."""
    errors: list[str] = []

    if not manifest_path.is_file():
        return [f"manifesto canônico não encontrado: {manifest_path}"], 0, 0

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected_codes: list[str] = manifest.get("reason_codes", [])
    expected_answer_fields: list[str] = manifest.get("answer_fields", [])
    forbidden_answer_fields: list[str] = manifest.get("forbidden_answer_fields", ["model_id"])
    forbidden_replay_deps: list[str] = manifest.get(
        "replay_forbidden_dependencies", ["SafetyPlane", "ActionGate", "GateStatus"]
    )

    if not expected_codes:
        errors.append(f"{manifest_path}: lista `reason_codes` vazia")
    if not expected_answer_fields:
        errors.append(f"{manifest_path}: lista `answer_fields` vazia")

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
                    "`window_action_count + 1` (SafetyPlane.sol:L440)"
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
            errors.append(
                f"{action_gate_path}: definição `def evaluateSeamS6` não encontrada"
            )
        elif exec_action_block is not None and "evaluateSeamS6" not in exec_action_block:
            errors.append(
                f"{action_gate_path}: `executeAction` deve invocar `evaluateSeamS6` antes de `safetyPlane.evaluateAction`"
            )

        s6_hold_thm = _extract_top_level_block(
            ag_source, r"^theorem\s+s6_hold_zero_chat_calls\b"
        )
        if s6_hold_thm is None:
            errors.append(
                f"{action_gate_path}: teorema `s6_hold_zero_chat_calls` não encontrado"
            )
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
                    "(alinhar ao ActionGate.sol canônico de 1021 linhas)"
                )

    return errors, len(actual_codes), len(actual_fields)


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(
        description=(
            "Verifica paridade entre os módulos Lean `lean-ethereum/AgievmSeams/`, "
            "o manifesto canônico `lean-ethereum/agievm_reason_codes.manifest.json` e "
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
    args = parser.parse_args(argv)
    root_module = args.positional_root_module or args.root_module

    errors, code_count, field_count = check_parity(args.manifest, args.seams_dir, root_module)
    if errors:
        for err in errors:
            print(f"::error::{err}", file=sys.stderr)
        return 1

    print(
        f"ok: {code_count}/{code_count} construtores `ReasonCode`, "
        f"{field_count}/{field_count} campos de `IChatModel.Answer` (read, reply, seed), "
        f"semântica high-s/SafetyPlane.evaluateAction/citações Solidity e `replay()` S3 "
        f"desacoplado sincronizados com {args.manifest}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
