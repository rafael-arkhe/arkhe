#!/usr/bin/env python3
"""Verifica paridade entre códigos `CODE_*` de `AGIKernel.lean`, `AgiVerdictCode` e `arkhe-verify-wasm`."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from strict_json_f01 import StrictJsonError, parse_strict_json  # noqa: E402

LEAN_CODE_RE = re.compile(r"^\s*def\s+CODE_([A-Z0-9_]+)\s*:\s*UInt8\s*:=\s*(\d+)\s*$")
FROM_RAW_ARM_RE = re.compile(r"^\s*(\d+)\s*=>\s*Self::([A-Za-z0-9_]+)\s*,?\s*$")
DISPLAY_ARM_RE = re.compile(
    r'^\s*Self::([A-Za-z0-9_]+)\s*=>\s*write!\(\s*f\s*,\s*"([^"]+)"\s*\)\s*,?\s*$'
)
WASM_CODE_CONST_RE = re.compile(r"^\s*pub\s+const\s+CODE_([A-Z0-9_]+)\s*:\s*u8\s*=\s*(\d+)\s*;\s*$")
WASM_VERDICT_LABEL_ARM_RE = re.compile(r'^\s*CODE_([A-Z0-9_]+)\s*=>\s*"([^"]+)"\s*,?\s*$')
HEX_64_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z", re.ASCII)
ACAL_DIGEST_PREFIXES = ("sha256:", "blake3:", "0x")
ACAL_RUNTIME_HTTP_ALLOWED_TAU = frozenset({"DERIVADO", "REPORTADO", "HIPÓTESE"})
ACAL_RUNTIME_HTTP_REJECTED_TAU = frozenset({"CONFIRMADO", "NÃO ENCONTRADO"})
PY_VERDICT_ENTRY_RE = re.compile(r'^\s*(\d+)\s*:\s*"([A-Z0-9_]+)"\s*,?\s*$')

# Tabela canônica AACA (Plano C / Seam S2) sincronizada com `lean-llm-agi/AacaFormalVerification.lean`.
CANONICAL_AACA_VERDICT_CODES: dict[int, str] = {
    0: "OK",
    32: "ERR_AACA_OVERFLOW",
    33: "ERR_AACA_VJP_LIP",
    34: "ERR_AACA_ATTN_SIMPLEX",
    35: "ERR_AACA_ATTN_ENVELOPE",
    36: "ERR_AACA_RL_KERNEL",
    37: "ERR_AACA_RL_SAFETY_FLOOR",
    38: "ERR_AACA_VANILLA_GAP_MISSING",
    39: "ERR_AACA_UNSCOPED_PROOF",
}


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


def is_valid_attestation_digest_str(raw: str | None) -> bool:
    """Valida digest hexadecimal de 32 bytes (64 hex) não-zero (paridade com AcalAttestationRef::parse_hex)."""
    if not isinstance(raw, str):
        return False
    trimmed = raw.strip()
    if not trimmed:
        return False
    hex_part = trimmed
    for prefix in ACAL_DIGEST_PREFIXES:
        if trimmed.startswith(prefix):
            hex_part = trimmed[len(prefix) :]
            break
    if not HEX_64_RE.fullmatch(hex_part):
        return False
    return any(ch != "0" for ch in hex_part)


def _strip_digest_prefix(raw: str) -> str:
    trimmed = raw.strip()
    for prefix in ACAL_DIGEST_PREFIXES:
        if trimmed.startswith(prefix):
            return trimmed[len(prefix) :]
    return trimmed


def check_acal_epistemic_vectors_parity(
    vectors_path: Path,
    arkhe_chain_dir: Path | None = None,
) -> list[str]:
    """Valida invariantes estritos de 64-hex não-zero e `runtime_http_observed` nos vetores ACAL."""
    errors: list[str] = []
    if not vectors_path.is_file():
        return [f"arquivo de vetores ACAL não encontrado: {vectors_path}"]

    try:
        payload = parse_strict_json(vectors_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, StrictJsonError) as exc:
        return [f"{vectors_path}: JSON inválido: {exc}"]

    vectors = payload.get("vectors")
    if not isinstance(vectors, list) or not vectors:
        return [f"{vectors_path}: lista 'vectors' ausente ou vazia"]

    if payload.get("vector_count") != len(vectors):
        errors.append(
            f"{vectors_path}: vector_count={payload.get('vector_count')} diverge de len(vectors)={len(vectors)}"
        )

    valid_digest_vectors = 0
    saw_truncated_16hex = False
    saw_zero_64hex = False
    runtime_http_vectors = 0
    runtime_http_rejected_seen: set[str] = set()
    runtime_http_allowed_seen: set[str] = set()

    for vec in vectors:
        name = str(vec.get("name", ""))
        prov = vec.get("provenance")
        digest = vec.get("attestation_digest")
        tau = vec.get("tau_status")
        lesion = vec.get("lesion_mode")
        expected_tau_ok = vec.get("expected_tau_ok")
        expected_coupling_ok = vec.get("expected_coupling_ok")

        if name.startswith("hardware_attested_valid_digest__"):
            valid_digest_vectors += 1
            if not is_valid_attestation_digest_str(digest):
                errors.append(
                    f"{vectors_path}: vetor '{name}' exige digest 64-hex não-zero, observado {digest!r}"
                )
            if expected_tau_ok is not True:
                errors.append(f"{vectors_path}: vetor '{name}' deve ter expected_tau_ok == true")

        if prov == "hardware_attested" and isinstance(digest, str):
            hex_part = _strip_digest_prefix(digest)
            if len(hex_part) == 16 and all(c in "0123456789abcdefABCDEF" for c in hex_part):
                saw_truncated_16hex = True
                if expected_tau_ok is not False or expected_coupling_ok is not False:
                    errors.append(
                        f"{vectors_path}: vetor de digest truncado (16-hex) '{name}' deve falhar fechado"
                    )
            if len(hex_part) == 64 and all(c == "0" for c in hex_part):
                saw_zero_64hex = True
                if expected_tau_ok is not False or expected_coupling_ok is not False:
                    errors.append(
                        f"{vectors_path}: vetor de digest zerado (64 zeros) '{name}' deve falhar fechado"
                    )
            if expected_tau_ok is True and not is_valid_attestation_digest_str(digest):
                errors.append(
                    f"{vectors_path}: vetor '{name}' marcou expected_tau_ok=true com digest inválido {digest!r}"
                )

        if prov == "runtime_http_observed":
            runtime_http_vectors += 1
            if tau in ACAL_RUNTIME_HTTP_REJECTED_TAU:
                runtime_http_rejected_seen.add(str(tau))
                if expected_tau_ok is not False or expected_coupling_ok is not False:
                    errors.append(
                        f"{vectors_path}: runtime_http_observed deve rejeitar '{tau}' em '{name}'"
                    )
            elif tau in ACAL_RUNTIME_HTTP_ALLOWED_TAU:
                runtime_http_allowed_seen.add(str(tau))
                if expected_tau_ok is not True:
                    errors.append(
                        f"{vectors_path}: runtime_http_observed deve aceitar '{tau}' em '{name}'"
                    )
                expected_coupling = lesion == "none"
                if expected_coupling_ok is not expected_coupling:
                    errors.append(
                        f"{vectors_path}: coupling inesperado para runtime_http_observed em '{name}'"
                    )

    if valid_digest_vectors == 0:
        errors.append(f"{vectors_path}: nenhum vetor hardware_attested_valid_digest__* encontrado")
    if not saw_truncated_16hex:
        errors.append(f"{vectors_path}: caso negativo de digest truncado (16-hex) ausente")
    if not saw_zero_64hex:
        errors.append(f"{vectors_path}: caso negativo de digest zerado (64 zeros) ausente")
    if runtime_http_vectors == 0:
        errors.append(f"{vectors_path}: proveniência runtime_http_observed ausente")
    missing_rejected = sorted(ACAL_RUNTIME_HTTP_REJECTED_TAU - runtime_http_rejected_seen)
    if missing_rejected:
        errors.append(
            f"{vectors_path}: runtime_http_observed sem cobertura de rejeição para {missing_rejected}"
        )
    missing_allowed = sorted(ACAL_RUNTIME_HTTP_ALLOWED_TAU - runtime_http_allowed_seen)
    if missing_allowed:
        errors.append(
            f"{vectors_path}: runtime_http_observed sem cobertura de aceitação para {missing_allowed}"
        )

    if arkhe_chain_dir is not None:
        chain_vectors = (
            arkhe_chain_dir / "cognition" / "conformance" / "acal_epistemic_vectors.v1.json"
        )
        if not chain_vectors.is_file():
            errors.append(f"arquivo espelho em arkhe-chain não encontrado: {chain_vectors}")
        else:
            try:
                chain_payload = parse_strict_json(chain_vectors.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, StrictJsonError) as exc:
                errors.append(f"{chain_vectors}: JSON inválido: {exc}")
            else:
                if chain_payload != payload:
                    errors.append(
                        f"drift entre {vectors_path} e {chain_vectors}: "
                        f"arkhe={len(vectors)} vetores vs arkhe-chain={len(chain_payload.get('vectors', []))} vetores"
                    )

    return errors


def parse_python_aaca_verdict_codes(py_path: Path) -> dict[int, str]:
    """Extrai o mapeamento `{codigo_u8: rotulo}` de `AACA_LEAN_VERDICT_CODES` em Python."""
    source = py_path.read_text(encoding="utf-8")
    block = _extract_brace_block(source, "AACA_LEAN_VERDICT_CODES")
    codes: dict[int, str] = {}
    for line in block.splitlines():
        match = PY_VERDICT_ENTRY_RE.match(line)
        if not match:
            continue
        raw_num, label = int(match.group(1)), match.group(2)
        if raw_num in codes:
            raise ValueError(f"código AACA duplicado {raw_num} em {py_path}")
        codes[raw_num] = label
    if not codes:
        raise ValueError(f"nenhuma entrada em AACA_LEAN_VERDICT_CODES de {py_path}")
    return codes


def check_aaca_verdict_parity(
    aaca_lean_path: Path,
    arkhe_chain_dir: Path | None = None,
) -> list[str]:
    """Valida fechamento dos 9 códigos AACA (`0, 32..39`) e paridade opcional com `arkhe-chain`."""
    if not aaca_lean_path.is_file():
        return [f"arquivo Lean AACA não encontrado: {aaca_lean_path}"]

    try:
        lean_codes = parse_lean_verdict_codes(aaca_lean_path)
    except ValueError as exc:
        return [str(exc)]

    errors: list[str] = []
    for code, expected_label in sorted(CANONICAL_AACA_VERDICT_CODES.items()):
        actual_label = lean_codes.get(code)
        if actual_label is None:
            errors.append(f"{aaca_lean_path}: código AACA {code} (CODE_{expected_label}) ausente")
        elif actual_label != expected_label:
            errors.append(
                f"{aaca_lean_path}: código AACA {code} declarado como CODE_{actual_label}, "
                f"esperado CODE_{expected_label}"
            )

    for extra in sorted(set(lean_codes) - set(CANONICAL_AACA_VERDICT_CODES)):
        errors.append(
            f"{aaca_lean_path}: código AACA {extra} (CODE_{lean_codes[extra]}) "
            "não autorizado fora da tabela canônica (0, 32..39)"
        )

    if arkhe_chain_dir is not None:
        py_bridge_path = (
            arkhe_chain_dir
            / "cognition"
            / "arkhe-runtime"
            / "arkhe_runtime"
            / "aaca_formal_bridge.py"
        )
        if not py_bridge_path.is_file():
            errors.append(f"arquivo Python de ponte AACA não encontrado: {py_bridge_path}")
        else:
            try:
                py_codes = parse_python_aaca_verdict_codes(py_bridge_path)
            except ValueError as exc:
                errors.append(str(exc))
            else:
                for code, expected_label in sorted(lean_codes.items()):
                    actual_label = py_codes.get(code)
                    if actual_label is None:
                        errors.append(
                            f"{py_bridge_path}: código AACA {code} (CODE_{expected_label}) "
                            "ausente em AACA_LEAN_VERDICT_CODES"
                        )
                    elif actual_label != expected_label:
                        errors.append(
                            f"{py_bridge_path}: código AACA {code} mapeado como "
                            f"{actual_label!r}, esperado {expected_label!r}"
                        )
                for extra in sorted(set(py_codes) - set(lean_codes)):
                    errors.append(
                        f"{py_bridge_path}: código AACA {extra} ({py_codes[extra]}) "
                        f"presente em Python mas ausente em {aaca_lean_path}"
                    )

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
    parser.add_argument(
        "--aaca-lean",
        type=Path,
        default=repo_root / "lean-llm-agi/AacaFormalVerification.lean",
        help="Caminho para lean-llm-agi/AacaFormalVerification.lean.",
    )
    parser.add_argument(
        "--acal-vectors",
        type=Path,
        default=repo_root / "lean-llm-agi/acal_epistemic_vectors.json",
        help="Caminho para lean-llm-agi/acal_epistemic_vectors.json.",
    )
    parser.add_argument(
        "--arkhe-chain-dir",
        type=Path,
        default=None,
        help=(
            "Diretório opcional do clone local de rafael-arkhe/arkhe-chain para validar "
            "paridade dos vetores ACAL e de aaca_formal_bridge.py."
        ),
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

    if args.acal_vectors is not None:
        errors.extend(
            check_acal_epistemic_vectors_parity(
                args.acal_vectors,
                arkhe_chain_dir=args.arkhe_chain_dir,
            )
        )

    errors.extend(
        check_aaca_verdict_parity(
            args.aaca_lean,
            arkhe_chain_dir=args.arkhe_chain_dir,
        )
    )

    if errors:
        for err in errors:
            print(f"::error::{err}", file=sys.stderr)
        return 1

    lean_codes = parse_lean_verdict_codes(args.lean_kernel)
    aaca_codes = parse_lean_verdict_codes(args.aaca_lean)
    total_rust_files = len(bridge_paths) + len(wasm_invariants_paths)
    print(
        f"ok: {len(lean_codes)} códigos de veredito (0..={max(lean_codes)}) sincronizados entre "
        f"{args.lean_kernel} e {total_rust_files} arquivo(s) Rust; "
        f"{len(aaca_codes)} códigos AACA (0, 32..=39) verificados em {args.aaca_lean}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
