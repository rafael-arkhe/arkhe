#!/usr/bin/env python3
"""Verifica a paridade de `lean-ethereum/AgievmSeams.lean` com os contratos Solidity canônicos do AGIEVM."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

OBSOLETE_SYMBOLS = ("_preflightAndResolve",)
OBSOLETE_ACTION_GATE_CITATIONS = (
    "ActionGate.sol:L1121",
    "ActionGate.sol:L978",
    "ActionGate.sol:L1006",
    "ActionGate.sol:L1196",
    "ActionGate.sol:L858",
)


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


def check_agievm_seams_parity(lean_path: Path) -> list[str]:
    """Valida invariantes de paridade entre `AgievmSeams.lean` e `arkhe-chain/contracts/agievm/src/`."""
    errors: list[str] = []
    if not lean_path.is_file():
        return [f"arquivo Lean não encontrado: {lean_path}"]

    source = lean_path.read_text(encoding="utf-8")

    # 1. ReasonCode deve preservar REJECTED_HIGH_S_SIGNATURE (paridade com ReasonCodes.sol:L51 / CosmWasm).
    reason_code_block = _extract_top_level_block(source, r"^inductive\s+ReasonCode\b")
    if reason_code_block is None:
        errors.append(f"{lean_path}: declaração `inductive ReasonCode` não encontrada")
    elif not re.search(r"\|\s*REJECTED_HIGH_S_SIGNATURE\b", reason_code_block):
        errors.append(
            f"{lean_path}: construtor `REJECTED_HIGH_S_SIGNATURE` ausente em `ReasonCode` "
            "(necessário para paridade com ReasonCodes.sol:L51)"
        )

    # 2. verifySignature não pode mapear high-s para REJECTED_HIGH_S_SIGNATURE; deve retornar REJECTED_INVALID_SIGNATURE.
    verify_sig_block = _extract_top_level_block(source, r"^def\s+verifySignature\b")
    if verify_sig_block is None:
        errors.append(f"{lean_path}: definição `def verifySignature` não encontrada")
    else:
        if "REJECTED_HIGH_S_SIGNATURE" in verify_sig_block:
            errors.append(
                f"{lean_path}: `verifySignature` retorna `.REJECTED_HIGH_S_SIGNATURE`; "
                "ECDSAVerifier.sol:L43-L46 e P256Verifier.sol:L50-L53 exigem `.REJECTED_INVALID_SIGNATURE`"
            )
        high_s_branch = re.search(
            r"sig\.s\s*>\s*sig\.curve_half_n\s+then\s*\(\s*false\s*,\s*\.REJECTED_INVALID_SIGNATURE\s*\)",
            verify_sig_block,
            flags=re.DOTALL,
        )
        if not high_s_branch:
            errors.append(
                f"{lean_path}: `verifySignature` deve mapear `sig.s > sig.curve_half_n` "
                "para `(false, .REJECTED_INVALID_SIGNATURE)`"
            )

    # 3. SafetyPlane.evaluateAction deve retornar Bool × ReasonCode × SafetyPlane e incrementar window_action_count.
    eval_action_block = _extract_top_level_block(source, r"^def\s+SafetyPlane\.evaluateAction\b")
    if eval_action_block is None:
        errors.append(f"{lean_path}: definição `def SafetyPlane.evaluateAction` não encontrada")
    else:
        if not re.search(r"Bool\s*×\s*ReasonCode\s*×\s*SafetyPlane", eval_action_block):
            errors.append(
                f"{lean_path}: `SafetyPlane.evaluateAction` deve retornar `Bool × ReasonCode × SafetyPlane`"
            )
        if "window_action_count + 1" not in eval_action_block:
            errors.append(
                f"{lean_path}: `SafetyPlane.evaluateAction` deve incrementar `window_action_count + 1` "
                "(SafetyPlane.sol:L440)"
            )

    # 4. Etapa 1 do pré-voo deve invocar evaluateAction com propagação de estado.
    preflight_block = _extract_top_level_block(source, r"^def\s+preflightAndExecute\b")
    if preflight_block is None:
        errors.append(f"{lean_path}: definição `def preflightAndExecute` não encontrada")
    else:
        if not re.search(
            r"let\s*\([^)]*,\s*[^)]*,\s*sp'\s*\)\s*:=\s*sp\.evaluateAction\b", preflight_block
        ):
            errors.append(
                f"{lean_path}: etapa 1 de `preflightAndExecute` deve invocar `sp.evaluateAction` "
                "propagando o estado resultante `sp'` (ActionGate.sol:L500)"
            )
        if "sp.isActionAllowed" in preflight_block:
            errors.append(
                f"{lean_path}: `preflightAndExecute` não deve chamar `sp.isActionAllowed` puro na etapa 1"
            )

    # 5. Teorema s2_high_s_signature_zero_chat_calls deve provar REJECTED_INVALID_SIGNATURE.
    high_s_thm = _extract_top_level_block(
        source, r"^theorem\s+s2_high_s_signature_zero_chat_calls\b"
    )
    if high_s_thm is None:
        errors.append(f"{lean_path}: teorema `s2_high_s_signature_zero_chat_calls` não encontrado")
    else:
        if "REJECTED_HIGH_S_SIGNATURE" in high_s_thm:
            errors.append(
                f"{lean_path}: `s2_high_s_signature_zero_chat_calls` ainda afirma `.REJECTED_HIGH_S_SIGNATURE`"
            )
        if ".REJECTED_INVALID_SIGNATURE" not in high_s_thm:
            errors.append(
                f"{lean_path}: `s2_high_s_signature_zero_chat_calls` deve provar `.REJECTED_INVALID_SIGNATURE`"
            )

    # 6. Zero referências ao símbolo obsoleto `_preflightAndResolve` ou linhas obsoletas de ActionGate.sol.
    for symbol in OBSOLETE_SYMBOLS:
        if symbol in source:
            errors.append(
                f"{lean_path}: referência ao símbolo obsoleto `{symbol}` encontrada "
                "(substituir por `ActionGate._preflightAndExecute`)"
            )
    for citation in OBSOLETE_ACTION_GATE_CITATIONS:
        if citation in source:
            errors.append(
                f"{lean_path}: citação de linha obsoleta `{citation}` encontrada "
                "(alinhar ao ActionGate.sol canônico de 1021 linhas)"
            )

    return errors


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(
        description=(
            "Verifica a paridade semântica, de efeito colateral e de rastreabilidade entre "
            "lean-ethereum/AgievmSeams.lean e os contratos Solidity canônicos do AGIEVM."
        )
    )
    parser.add_argument(
        "--lean-file",
        type=Path,
        default=repo_root / "lean-ethereum/AgievmSeams.lean",
        help="Caminho para o arquivo AgievmSeams.lean.",
    )
    args = parser.parse_args(argv)

    errors = check_agievm_seams_parity(args.lean_file)
    if errors:
        for err in errors:
            print(f"::error::{err}", file=sys.stderr)
        return 1

    print(
        f"ok: paridade de {args.lean_file} verificada com os contratos Solidity canônicos do AGIEVM."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
