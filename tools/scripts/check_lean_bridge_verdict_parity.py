#!/usr/bin/env python3
"""Verifica paridade entre códigos `CODE_*` de `AGIKernel.lean`, `AgiVerdictCode` e `arkhe-verify-wasm`."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

LEAN_CODE_RE = re.compile(r"^\s*def\s+CODE_([A-Z0-9_]+)\s*:\s*UInt8\s*:=\s*(\d+)\s*$")
FROM_RAW_ARM_RE = re.compile(r"^\s*(\d+)\s*=>\s*Self::([A-Za-z0-9_]+)\s*,?\s*$")
DISPLAY_ARM_RE = re.compile(
    r'^\s*Self::([A-Za-z0-9_]+)\s*=>\s*write!\(\s*f\s*,\s*"([^"]+)"\s*\)\s*,?\s*$'
)
WASM_CODE_CONST_RE = re.compile(r"^\s*pub\s+const\s+CODE_([A-Z0-9_]+)\s*:\s*u8\s*=\s*(\d+)\s*;\s*$")
WASM_VERDICT_LABEL_ARM_RE = re.compile(r'^\s*CODE_([A-Z0-9_]+)\s*=>\s*"([^"]+)"\s*,?\s*$')


def parse_lean_verdict_codes(lean_path: Path) -> dict[int, str]:
    """Extrai o mapeamento `{codigo_u8: rotulo}` das definições `def CODE_*` em `AGIKernel.lean`."""
    codes: dict[int, str] = {}
    for line in lean_path.read_text(encoding="utf-8").splitlines():
        match = LEAN_CODE_RE.match(line)
        if not match:
            continue
        label, raw_num = match.group(1), int(match.group(2))
        if raw_num in codes:
            raise ValueError(f"código duplicado {raw_num} em {lean_path}")
        codes[raw_num] = label
    if not codes:
        raise ValueError(f"nenhuma definição `def CODE_* : UInt8` encontrada em {lean_path}")
    return codes


def _extract_brace_block(source: str, anchor: str) -> str:
    idx = source.find(anchor)
    if idx == -1:
        raise ValueError(f"bloco `{anchor}` não encontrado")
    brace_start = source.find("{", idx)
    if brace_start == -1:
        raise ValueError(f"chave de abertura ausente após `{anchor}`")
    depth = 0
    for pos in range(brace_start, len(source)):
        ch = source[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[brace_start : pos + 1]
    raise ValueError(f"chave de fechamento ausente para `{anchor}`")


def parse_rust_from_raw(rust_path: Path) -> dict[int, str]:
    """Extrai o mapeamento `{codigo_u8: variante}` de `pub const fn from_raw` em Rust."""
    source = rust_path.read_text(encoding="utf-8")
    block = _extract_brace_block(source, "pub const fn from_raw")
    arms: dict[int, str] = {}
    for line in block.splitlines():
        match = FROM_RAW_ARM_RE.match(line)
        if not match:
            continue
        raw_num, variant = int(match.group(1)), match.group(2)
        if raw_num in arms:
            raise ValueError(f"braço duplicado {raw_num} em from_raw de {rust_path}")
        arms[raw_num] = variant
    if not arms:
        raise ValueError(f"nenhum braço numérico encontrado em from_raw de {rust_path}")
    return arms


def parse_rust_display(rust_path: Path) -> dict[str, str]:
    """Extrai o mapeamento `{variante: rotulo}` de `impl fmt::Display for AgiVerdictCode`."""
    source = rust_path.read_text(encoding="utf-8")
    block = _extract_brace_block(source, "impl fmt::Display for AgiVerdictCode")
    labels: dict[str, str] = {}
    for line in block.splitlines():
        match = DISPLAY_ARM_RE.match(line)
        if not match:
            continue
        variant, label = match.group(1), match.group(2)
        labels[variant] = label
    return labels


def parse_wasm_verdict_codes(wasm_path: Path) -> dict[int, str]:
    """Extrai o mapeamento `{codigo_u8: rotulo}` de `pub const CODE_*: u8 = N;` em `agi_invariants.rs`."""
    codes: dict[int, str] = {}
    seen_names: set[str] = set()
    for line in wasm_path.read_text(encoding="utf-8").splitlines():
        match = WASM_CODE_CONST_RE.match(line)
        if not match:
            continue
        label, raw_num = match.group(1), int(match.group(2))
        if raw_num in codes:
            raise ValueError(f"código duplicado {raw_num} em {wasm_path}")
        if label in seen_names:
            raise ValueError(f"constante duplicada CODE_{label} em {wasm_path}")
        seen_names.add(label)
        codes[raw_num] = label
    if not codes:
        raise ValueError(f"nenhuma constante `pub const CODE_* : u8` encontrada em {wasm_path}")
    return codes


def parse_wasm_verdict_labels(wasm_path: Path) -> dict[str, str]:
    """Extrai o mapeamento `{nome_const: rotulo}` de `pub const fn verdict_label` em `agi_invariants.rs`."""
    source = wasm_path.read_text(encoding="utf-8")
    block = _extract_brace_block(source, "pub const fn verdict_label")
    labels: dict[str, str] = {}
    for line in block.splitlines():
        match = WASM_VERDICT_LABEL_ARM_RE.match(line)
        if not match:
            continue
        const_suffix, label = match.group(1), match.group(2)
        if const_suffix in labels:
            raise ValueError(f"braço duplicado CODE_{const_suffix} em verdict_label de {wasm_path}")
        labels[const_suffix] = label
    if not labels:
        raise ValueError(
            f'nenhum braço `CODE_* => "..."` encontrado em verdict_label de {wasm_path}'
        )
    return labels


def _resolve_verdict_source(bridge_path: Path) -> Path:
    """Resolve ``abi_generated.rs`` se ``bridge_path`` delegar ``AgiVerdictCode`` via ``mod abi_generated;``."""
    source = bridge_path.read_text(encoding="utf-8")
    if "pub const fn from_raw" not in source and "mod abi_generated;" in source:
        generated = bridge_path.parent / "abi_generated.rs"
        if generated.is_file():
            return generated
    return bridge_path


def check_wasm_parity(
    lean_codes: dict[int, str],
    lean_path: Path,
    wasm_path: Path,
) -> list[str]:
    """Valida a paridade entre `AGIKernel.lean` e um arquivo WASM `agi_invariants.rs`."""
    errors: list[str] = []
    if not wasm_path.is_file():
        return [f"arquivo Rust WASM de invariantes não encontrado: {wasm_path}"]

    wasm_codes = parse_wasm_verdict_codes(wasm_path)
    wasm_labels = parse_wasm_verdict_labels(wasm_path)

    for code, expected_label in sorted(lean_codes.items()):
        if code not in wasm_codes:
            errors.append(
                f"{wasm_path}: código {code} (CODE_{expected_label}) ausente em constantes `pub const CODE_*`"
            )
        else:
            actual_const = wasm_codes[code]
            if actual_const != expected_label:
                errors.append(
                    f"{wasm_path}: código {code} declarado como CODE_{actual_const}, "
                    f"esperado CODE_{expected_label}"
                )

        if expected_label not in wasm_labels:
            errors.append(
                f"{wasm_path}: código {code} (CODE_{expected_label}) ausente em verdict_label()"
            )
        elif wasm_labels[expected_label] != expected_label:
            errors.append(
                f"{wasm_path}: CODE_{expected_label} em verdict_label() retorna "
                f"{wasm_labels[expected_label]!r}, esperado {expected_label!r}"
            )

    extra_codes = sorted(set(wasm_codes) - set(lean_codes))
    for extra in extra_codes:
        errors.append(
            f"{wasm_path}: código {extra} (CODE_{wasm_codes[extra]}) presente em constantes WASM "
            f"mas ausente em {lean_path}"
        )

    expected_label_set = set(lean_codes.values())
    extra_arms = sorted(set(wasm_labels) - expected_label_set)
    for extra_arm in extra_arms:
        errors.append(
            f"{wasm_path}: braço CODE_{extra_arm} presente em verdict_label() "
            f"mas ausente em {lean_path}"
        )

    return errors


def check_parity(
    lean_path: Path,
    bridge_paths: list[Path],
    wasm_invariants_paths: list[Path] | None = None,
) -> list[str]:
    """Valida a paridade entre `AGIKernel.lean`, pontes Rust e invariantes WASM informados."""
    errors: list[str] = []
    lean_codes = parse_lean_verdict_codes(lean_path)

    for bridge_path in bridge_paths:
        if not bridge_path.is_file():
            errors.append(f"arquivo Rust de ponte não encontrado: {bridge_path}")
            continue
        effective_path = _resolve_verdict_source(bridge_path)
        rust_arms = parse_rust_from_raw(effective_path)
        rust_display = parse_rust_display(effective_path)

        for code, expected_label in sorted(lean_codes.items()):
            if code not in rust_arms:
                errors.append(
                    f"{bridge_path}: código {code} (CODE_{expected_label}) ausente em AgiVerdictCode::from_raw"
                )
                continue
            variant = rust_arms[code]
            actual_label = rust_display.get(variant)
            if actual_label != expected_label:
                errors.append(
                    f"{bridge_path}: código {code} (Self::{variant}) formata como "
                    f"{actual_label!r}, esperado {expected_label!r} (CODE_{expected_label})"
                )

        extra_codes = sorted(set(rust_arms) - set(lean_codes))
        for extra in extra_codes:
            errors.append(
                f"{bridge_path}: código {extra} (Self::{rust_arms[extra]}) presente em from_raw "
                f"mas ausente em {lean_path}"
            )

    for wasm_path in wasm_invariants_paths or []:
        errors.extend(check_wasm_parity(lean_codes, lean_path, wasm_path))

    return errors


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(
        description=(
            "Verifica se AgiVerdictCode::from_raw, Display e arkhe-verify-wasm/src/agi_invariants.rs "
            "correspondem aos códigos CODE_* definidos em lean-llm-agi/AGIKernel.lean."
        )
    )
    parser.add_argument(
        "--lean-kernel",
        type=Path,
        default=repo_root / "lean-llm-agi/AGIKernel.lean",
        help="Caminho para AGIKernel.lean.",
    )
    parser.add_argument(
        "--bridge-rs",
        type=Path,
        action="append",
        dest="bridge_paths",
        help="Caminho para arquivo Rust com AgiVerdictCode (pode ser repetido).",
    )
    parser.add_argument(
        "--wasm-invariants-rs",
        type=Path,
        action="append",
        dest="wasm_invariants_paths",
        help="Caminho para arquivo Rust WASM com CODE_* e verdict_label (pode ser repetido).",
    )
    args = parser.parse_args(argv)

    bridge_paths = args.bridge_paths or [
        repo_root / "safe-core-monorepo/crates/arkhe-agi-lean-bridge/src/lib.rs"
    ]
    wasm_invariants_paths = args.wasm_invariants_paths or [
        repo_root / "safe-core-monorepo/crates/arkhe-verify-wasm/src/agi_invariants.rs"
    ]

    try:
        errors = check_parity(args.lean_kernel, bridge_paths, wasm_invariants_paths)
    except ValueError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1

    if errors:
        for err in errors:
            print(f"::error::{err}", file=sys.stderr)
        return 1

    lean_codes = parse_lean_verdict_codes(args.lean_kernel)
    total_rust_files = len(bridge_paths) + len(wasm_invariants_paths)
    print(
        f"ok: {len(lean_codes)} códigos de veredito (0..={max(lean_codes)}) sincronizados entre "
        f"{args.lean_kernel} e {total_rust_files} arquivo(s) Rust."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
