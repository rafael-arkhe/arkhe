#!/usr/bin/env python3
"""Deterministic generator and CI drift checker for shared Zeno safety parameters.

Reads the canonical ``zeno_params.json`` manifest and generates or validates:
  - ``zeno_params.h`` (C99 / AURIX TC4x-compatible header included by ``zeno_veto.c``)
  - ``lean-llm-agi/ZenoParams.lean`` (Lean 4 constants imported by ``Percolation.lean``)

Usage (from repository root):
    python3 tools/scripts/sync_zeno_params.py --generate
    python3 tools/scripts/sync_zeno_params.py --check
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import sys
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

MANIFEST_REL = Path("zeno_params.json")
C_HEADER_REL = Path("crates/arkhe-safety-kernels-sys/csrc/zeno_params.h")
LEAN_MODULE_REL = Path("lean-llm-agi/ZenoParams.lean")
C_SOURCE_REL = Path("crates/arkhe-safety-kernels-sys/csrc/zeno_veto.c")
OBSERVADOR_C_REL = Path("crates/arkhe-safety-kernels-sys/csrc/observador_primordial.c")
LEAN_PERCOLATION_REL = Path("lean-llm-agi/Percolation.lean")

REQUIRED_KEYS = (
    "target_ratio",
    "tolerance",
    "restore_phi_c",
    "restore_ratio",
    "restore_entropy",
)

INCLUDE_RE = re.compile(r'^\s*#\s*include\s+"zeno_params\.h"\s*$', re.MULTILINE)
IMPORT_RE = re.compile(r"^\s*import\s+ZenoParams\s*$", re.MULTILINE)


def _format_decimal(value: Decimal) -> str:
    """Format a Decimal without scientific notation while preserving exact value."""
    text = format(value, "f")
    if "." not in text:
        text = f"{text}.0"
    return text


def load_manifest(manifest_path: Path) -> dict[str, Decimal]:
    """Load and validate the canonical Zeno parameter manifest."""
    if not manifest_path.exists():
        raise ValueError(f"Manifesto ausente: {manifest_path}")

    raw = json.loads(manifest_path.read_text(encoding="utf-8"), parse_float=Decimal)
    if not isinstance(raw, dict):
        raise ValueError("zeno_params.json deve conter um objeto JSON no topo.")

    missing = [key for key in REQUIRED_KEYS if key not in raw]
    if missing:
        raise ValueError(f"Chaves obrigatórias ausentes em zeno_params.json: {', '.join(missing)}")

    extra = sorted(set(raw.keys()) - set(REQUIRED_KEYS))
    if extra:
        raise ValueError(f"Chaves desconhecidas em zeno_params.json: {', '.join(extra)}")

    params: dict[str, Decimal] = {}
    for key in REQUIRED_KEYS:
        val = raw[key]
        if isinstance(val, bool) or not isinstance(val, (Decimal, int)):
            raise ValueError(f"Valor inválido para '{key}': esperado número finito.")
        dec = Decimal(val)
        if not dec.is_finite():
            raise ValueError(f"Valor não finito para '{key}': {val!r}")
        if dec < Decimal("0") or dec > Decimal("1"):
            raise ValueError(f"Valor fora do intervalo [0, 1] para '{key}': {dec}")
        params[key] = dec

    veto_threshold = params["target_ratio"] - params["tolerance"]
    if veto_threshold <= Decimal("0"):
        raise ValueError(
            f"Limiar de veto inválido (target_ratio - tolerance = {veto_threshold} <= 0)."
        )
    if params["restore_ratio"] != params["restore_phi_c"]:
        raise ValueError(
            f"restore_ratio ({params['restore_ratio']}) deve coincidir com "
            f"restore_phi_c ({params['restore_phi_c']})."
        )
    if params["restore_ratio"] + params["restore_entropy"] != Decimal("1"):
        raise ValueError(
            "restore_ratio + restore_entropy deve ser exatamente 1 "
            f"(obtido {params['restore_ratio']} + {params['restore_entropy']})."
        )
    if params["restore_ratio"] <= params["target_ratio"]:
        raise ValueError(
            f"restore_ratio ({params['restore_ratio']}) deve exceder "
            f"target_ratio ({params['target_ratio']})."
        )

    return params


def render_c_header(params: dict[str, Decimal]) -> str:
    """Render the C99 / AURIX TC4x-compatible Zeno parameter header."""
    target_ratio = _format_decimal(params["target_ratio"])
    tolerance = _format_decimal(params["tolerance"])
    restore_phi_c = _format_decimal(params["restore_phi_c"])
    restore_ratio = _format_decimal(params["restore_ratio"])
    restore_entropy = _format_decimal(params["restore_entropy"])

    return (
        "/*\n"
        " * zeno_params.h — Parâmetros canônicos do Efeito Zeno (gerado automaticamente)\n"
        " * Fonte canônica: zeno_params.json\n"
        " * Gerador: python3 tools/scripts/sync_zeno_params.py --generate\n"
        " * NÃO EDITE MANUALMENTE — altere zeno_params.json e execute o gerador.\n"
        " */\n"
        "\n"
        "#ifndef ZENO_PARAMS_H\n"
        "#define ZENO_PARAMS_H\n"
        "\n"
        f"#define ZENO_TARGET_RATIO    {target_ratio}\n"
        f"#define ZENO_TOLERANCE       {tolerance}\n"
        f"#define ZENO_RESTORE_PHI_C   {restore_phi_c}\n"
        f"#define ZENO_RESTORE_RATIO   {restore_ratio}\n"
        f"#define ZENO_RESTORE_ENTROPY {restore_entropy}\n"
        "#define ZENO_VETO_THRESHOLD  (ZENO_TARGET_RATIO - ZENO_TOLERANCE)\n"
        "\n"
        "#endif /* ZENO_PARAMS_H */\n"
    )


def render_lean_module(params: dict[str, Decimal]) -> str:
    """Render the Lean 4 ZenoParams module with exact decimal literals."""
    target_ratio = _format_decimal(params["target_ratio"])
    tolerance = _format_decimal(params["tolerance"])
    restore_phi_c = _format_decimal(params["restore_phi_c"])
    restore_ratio = _format_decimal(params["restore_ratio"])
    restore_entropy = _format_decimal(params["restore_entropy"])

    return (
        "/-\n"
        "  ZenoParams.lean — Parâmetros canônicos do Efeito Zeno (gerado automaticamente)\n"
        "  Fonte canônica: ../zeno_params.json\n"
        "  Gerador: python3 tools/scripts/sync_zeno_params.py --generate\n"
        "  NÃO EDITE MANUALMENTE — altere zeno_params.json e execute o gerador.\n"
        "-/\n"
        "import Mathlib.Data.Real.Basic\n"
        "\n"
        "namespace ZenoParams\n"
        "\n"
        "/-- Limiar alvo de coerência φ⁻¹ (`ZENO_TARGET_RATIO`). -/\n"
        f"def target_ratio : ℝ := {target_ratio}\n"
        "\n"
        "/-- Margem de histerese do veto Zeno (`ZENO_TOLERANCE`). -/\n"
        f"def tolerance : ℝ := {tolerance}\n"
        "\n"
        "/-- Limiar efetivo de disparo de veto (`target_ratio - tolerance`). -/\n"
        "def veto_threshold : ℝ := target_ratio - tolerance\n"
        "\n"
        "/-- Coerência Φ_C restaurada pelo MemHarness (`ZENO_RESTORE_PHI_C`). -/\n"
        f"def restore_phi_c : ℝ := {restore_phi_c}\n"
        "\n"
        "/-- Razão de coerência restaurada pelo MemHarness (`ZENO_RESTORE_RATIO`). -/\n"
        f"def restore_ratio : ℝ := {restore_ratio}\n"
        "\n"
        "/-- Entropia restaurada pelo MemHarness (`ZENO_RESTORE_ENTROPY`). -/\n"
        f"def restore_entropy : ℝ := {restore_entropy}\n"
        "\n"
        "end ZenoParams\n"
    )


def check_target(path: Path, expected: str, root: Path) -> list[str]:
    """Return error messages if ``path`` is missing or differs from ``expected``."""
    rel = path.relative_to(root).as_posix()
    if not path.exists():
        return [f"Arquivo gerado ausente: {rel} (execute sync_zeno_params.py --generate)"]

    actual = path.read_text(encoding="utf-8")
    if actual == expected:
        return []

    diff = "".join(
        difflib.unified_diff(
            actual.splitlines(keepends=True),
            expected.splitlines(keepends=True),
            fromfile=f"a/{rel}",
            tofile=f"b/{rel} (esperado de zeno_params.json)",
        )
    )
    return [
        f"Desvio detectado em {rel} em relação a zeno_params.json:\n{diff}"
        "Execute: python3 tools/scripts/sync_zeno_params.py --generate"
    ]


def check_wiring(root: Path) -> list[str]:
    """Verify that zeno_veto.c and observador_primordial.c include zeno_params.h and Percolation.lean imports ZenoParams."""
    errors: list[str] = []
    for c_rel in (C_SOURCE_REL, OBSERVADOR_C_REL):
        c_source = root / c_rel
        if not c_source.exists():
            errors.append(f"Arquivo C ausente: {c_rel.as_posix()}")
        elif not INCLUDE_RE.search(c_source.read_text(encoding="utf-8")):
            errors.append(f'{c_rel.as_posix()} deve incluir #include "zeno_params.h".')

    lean_perc = root / LEAN_PERCOLATION_REL
    if not lean_perc.exists():
        errors.append(f"Arquivo Lean ausente: {LEAN_PERCOLATION_REL.as_posix()}")
    elif not IMPORT_RE.search(lean_perc.read_text(encoding="utf-8")):
        errors.append(f"{LEAN_PERCOLATION_REL.as_posix()} deve importar `import ZenoParams`.")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Gera ou valida cabeçalho C e módulo Lean a partir de zeno_params.json."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--generate",
        action="store_true",
        help="Gera zeno_params.h e lean-llm-agi/ZenoParams.lean a partir de zeno_params.json.",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="Valida que os arquivos gerados e os imports coincidem com zeno_params.json.",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Diretório raiz do repositório (padrão: raiz detectada automaticamente).",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()

    try:
        params = load_manifest(root / MANIFEST_REL)
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1

    c_header_content = render_c_header(params)
    lean_module_content = render_lean_module(params)
    c_header_path = root / C_HEADER_REL
    lean_module_path = root / LEAN_MODULE_REL

    if args.check:
        errors = []
        errors.extend(check_target(c_header_path, c_header_content, root))
        errors.extend(check_target(lean_module_path, lean_module_content, root))
        errors.extend(check_wiring(root))
        if errors:
            for err in errors:
                print(f"::error::{err}", file=sys.stderr)
            return 1
        print(
            "ok: zeno_params.h e lean-llm-agi/ZenoParams.lean estão sincronizados com "
            "zeno_params.json."
        )
        return 0

    c_header_path.write_text(c_header_content, encoding="utf-8")
    lean_module_path.write_text(lean_module_content, encoding="utf-8")
    print(f"Gerado: {C_HEADER_REL.as_posix()}")
    print(f"Gerado: {LEAN_MODULE_REL.as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
