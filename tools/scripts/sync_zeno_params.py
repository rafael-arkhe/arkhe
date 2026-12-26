#!/usr/bin/env python3
"""Deterministic generator and CI drift checker for shared Zeno safety parameters.

Reads the canonical ``zeno_params.json`` manifest and generates or validates:
  - ``kernel/zeno-veto/src/zeno_params.rs`` (Rust ``no_std`` constants for ``arkhe-zeno-veto``)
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

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from strict_json_f01 import parse_strict_json  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]

MANIFEST_REL = Path("zeno_params.json")
RUST_MODULE_REL = Path("kernel/zeno-veto/src/zeno_params.rs")
LEAN_MODULE_REL = Path("lean-llm-agi/ZenoParams.lean")
RUST_ZENO_LIB_REL = Path("kernel/zeno-veto/src/lib.rs")
RUST_OBSERVADOR_LIB_REL = Path("kernel/observador-primordial/src/lib.rs")
LEAN_PERCOLATION_REL = Path("lean-llm-agi/Percolation.lean")

REQUIRED_KEYS = (
    "target_ratio",
    "tolerance",
    "restore_phi_c",
    "restore_ratio",
    "restore_entropy",
)

RUST_MOD_RE = re.compile(r"^\s*pub\s+mod\s+zeno_params\s*;\s*$", re.MULTILINE)
RUST_OBS_USE_RE = re.compile(r"\bZENO_VETO_THRESHOLD\b")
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

    raw = parse_strict_json(manifest_path.read_text(encoding="utf-8"), parse_float=Decimal)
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


def render_rust_module(params: dict[str, Decimal]) -> str:
    """Render the Rust no_std Zeno parameter module."""
    target_ratio = _format_decimal(params["target_ratio"])
    tolerance = _format_decimal(params["tolerance"])
    restore_phi_c = _format_decimal(params["restore_phi_c"])
    restore_ratio = _format_decimal(params["restore_ratio"])
    restore_entropy = _format_decimal(params["restore_entropy"])

    return (
        "// zeno_params.rs — Parâmetros canônicos do Efeito Zeno (gerado automaticamente)\n"
        "// Fonte canônica: zeno_params.json\n"
        "// Gerador: python3 tools/scripts/sync_zeno_params.py --generate\n"
        "// NÃO EDITE MANUALMENTE — altere zeno_params.json e execute o gerador.\n"
        "\n"
        "/// Limiar alvo de coerência φ⁻¹ (`ZENO_TARGET_RATIO`).\n"
        f"pub const ZENO_TARGET_RATIO: f64 = {target_ratio};\n"
        "\n"
        "/// Margem de histerese do veto Zeno (`ZENO_TOLERANCE`).\n"
        f"pub const ZENO_TOLERANCE: f64 = {tolerance};\n"
        "\n"
        "/// Coerência Φ_C restaurada pelo MemHarness (`ZENO_RESTORE_PHI_C`).\n"
        f"pub const ZENO_RESTORE_PHI_C: f64 = {restore_phi_c};\n"
        "\n"
        "/// Razão de coerência restaurada pelo MemHarness (`ZENO_RESTORE_RATIO`).\n"
        f"pub const ZENO_RESTORE_RATIO: f64 = {restore_ratio};\n"
        "\n"
        "/// Entropia restaurada pelo MemHarness (`ZENO_RESTORE_ENTROPY`).\n"
        f"pub const ZENO_RESTORE_ENTROPY: f64 = {restore_entropy};\n"
        "\n"
        "/// Limiar efetivo de disparo de veto (`ZENO_TARGET_RATIO - ZENO_TOLERANCE`).\n"
        "pub const ZENO_VETO_THRESHOLD: f64 = ZENO_TARGET_RATIO - ZENO_TOLERANCE;\n"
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
    """Verify that Rust no_std kernels and Percolation.lean consume generated Zeno params."""
    errors: list[str] = []

    zeno_lib = root / RUST_ZENO_LIB_REL
    if not zeno_lib.exists():
        errors.append(f"Arquivo Rust ausente: {RUST_ZENO_LIB_REL.as_posix()}")
    elif not RUST_MOD_RE.search(zeno_lib.read_text(encoding="utf-8")):
        errors.append(f"{RUST_ZENO_LIB_REL.as_posix()} deve declarar `pub mod zeno_params;`.")

    obs_lib = root / RUST_OBSERVADOR_LIB_REL
    if not obs_lib.exists():
        errors.append(f"Arquivo Rust ausente: {RUST_OBSERVADOR_LIB_REL.as_posix()}")
    elif not RUST_OBS_USE_RE.search(obs_lib.read_text(encoding="utf-8")):
        errors.append(
            f"{RUST_OBSERVADOR_LIB_REL.as_posix()} deve referenciar `ZENO_VETO_THRESHOLD`."
        )

    lean_perc = root / LEAN_PERCOLATION_REL
    if not lean_perc.exists():
        errors.append(f"Arquivo Lean ausente: {LEAN_PERCOLATION_REL.as_posix()}")
    elif not IMPORT_RE.search(lean_perc.read_text(encoding="utf-8")):
        errors.append(f"{LEAN_PERCOLATION_REL.as_posix()} deve importar `import ZenoParams`.")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Gera ou valida módulo Rust no_std e módulo Lean a partir de zeno_params.json."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--generate",
        action="store_true",
        help="Gera kernel/zeno-veto/src/zeno_params.rs e lean-llm-agi/ZenoParams.lean.",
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

    rust_module_content = render_rust_module(params)
    lean_module_content = render_lean_module(params)
    rust_module_path = root / RUST_MODULE_REL
    lean_module_path = root / LEAN_MODULE_REL

    if args.check:
        errors = []
        errors.extend(check_target(rust_module_path, rust_module_content, root))
        errors.extend(check_target(lean_module_path, lean_module_content, root))
        errors.extend(check_wiring(root))
        if errors:
            for err in errors:
                print(f"::error::{err}", file=sys.stderr)
            return 1
        print(
            "ok: kernel/zeno-veto/src/zeno_params.rs e lean-llm-agi/ZenoParams.lean estão "
            "sincronizados com zeno_params.json."
        )
        return 0

    rust_module_path.parent.mkdir(parents=True, exist_ok=True)
    rust_module_path.write_text(rust_module_content, encoding="utf-8")
    lean_module_path.write_text(lean_module_content, encoding="utf-8")
    print(f"Gerado: {RUST_MODULE_REL.as_posix()}")
    print(f"Gerado: {LEAN_MODULE_REL.as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
