#!/usr/bin/env python3
"""Verifica paridade entre `lean-ethereum/AgievmSeams/` e o manifesto canônico AGIEVM.

Valida:
1. Todos os 46 construtores de `inductive ReasonCode` em `AgievmSeams/ReasonCodes.lean`
   correspondem exatamente a `lean-ethereum/agievm_reason_codes.manifest.json`.
2. Todos os campos de `structure Answer` em `AgievmSeams/ChatModel.lean` correspondem
   exatamente a `["read", "reply", "seed"]` (sem `model_id`).
3. A assinatura de `def replay` em `AgievmSeams/Replay.lean` permanece desacoplada de
   `SafetyPlane`, `ActionGate` e `GateStatus`.
4. O tipo legado `GateStatus` não existe em `AgievmSeams.lean` nem em `AgievmSeams/`.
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
    """Valida paridade completa entre o manifesto canônico e os módulos Lean `AgievmSeams`."""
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

    lean_files_to_scan: list[Path] = []
    if root_module.is_file():
        lean_files_to_scan.append(root_module)
    else:
        errors.append(f"módulo raiz ausente: {root_module}")

    if seams_dir.is_dir():
        lean_files_to_scan.extend(sorted(seams_dir.glob("*.lean")))

    for lean_file in lean_files_to_scan:
        cleaned = strip_lean_comments(lean_file.read_text(encoding="utf-8"))
        if LEGACY_GATE_STATUS_RE.search(cleaned):
            errors.append(
                f"{lean_file}: tipo obsoleto `GateStatus` detectado (deve ser removido em favor de `ReasonCode`)"
            )

    return errors, len(actual_codes), len(actual_fields)


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(
        description=(
            "Verifica paridade entre os módulos Lean `lean-ethereum/AgievmSeams/` "
            "e o manifesto canônico `lean-ethereum/agievm_reason_codes.manifest.json`."
        )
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

    errors, code_count, field_count = check_parity(args.manifest, args.seams_dir, args.root_module)
    if errors:
        for err in errors:
            print(f"::error::{err}", file=sys.stderr)
        return 1

    print(
        f"ok: {code_count}/{code_count} construtores `ReasonCode`, "
        f"{field_count}/{field_count} campos de `IChatModel.Answer` (read, reply, seed) "
        f"e `replay()` S3 desacoplado sincronizados com {args.manifest}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
