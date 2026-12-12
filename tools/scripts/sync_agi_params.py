#!/usr/bin/env python3
"""Deterministic generator and CI drift checker for shared AGI safety parameters.

Reads the canonical ``agi_params.json`` manifest and generates or validates:
  - ``lean-llm-agi/AGIParams.lean`` (Lean 4 constants imported by ``AGI.lean``)
  - ``arkhe-rsi-jax/agi_params.py`` (Python constants imported by ``validate_rsi_artifacts.py``)

Usage (from repository root):
    python3 tools/scripts/sync_agi_params.py --generate
    python3 tools/scripts/sync_agi_params.py --check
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

MANIFEST_REL = Path("agi_params.json")
LEAN_MODULE_REL = Path("lean-llm-agi/AGIParams.lean")
PY_MODULE_REL = Path("arkhe-rsi-jax/agi_params.py")
LEAN_AGI_REL = Path("lean-llm-agi/AGI.lean")
PY_VALIDATOR_REL = Path("arkhe-rsi-jax/validate_rsi_artifacts.py")

METRIC_SCALE = 1_000_000

REQUIRED_KEYS = (
    "safety_score_min",
    "human_utility_min",
    "robustness_min",
    "explainability_center",
    "explainability_variance_max",
    "capability_ceiling",
    "max_step_delta",
    "perturbation_tolerance",
)

LEAN_IMPORT_RE = re.compile(r"^\s*import\s+AGIParams\s*$", re.MULTILINE)
PY_IMPORT_RE = re.compile(r"^\s*import\s+agi_params\b", re.MULTILINE)


def _format_decimal(value: Decimal) -> str:
    """Format a Decimal without scientific notation while preserving exact value."""
    text = format(value, "f")
    if "." not in text:
        text = f"{text}.0"
    return text


def _to_scaled_e6(value: Decimal) -> int:
    """Convert a Decimal to an exact fixed-point integer scaled by 1_000_000."""
    scaled = value * Decimal(METRIC_SCALE)
    if scaled != int(scaled):
        raise ValueError(
            f"Valor '{value}' excede a precisão de 6 casas decimais (escala {METRIC_SCALE})."
        )
    return int(scaled)


def load_manifest(manifest_path: Path) -> dict[str, Decimal]:
    """Load and validate the canonical AGI parameter manifest."""
    if not manifest_path.exists():
        raise ValueError(f"Manifesto ausente: {manifest_path}")

    raw = json.loads(manifest_path.read_text(encoding="utf-8"), parse_float=Decimal)
    if not isinstance(raw, dict):
        raise ValueError("agi_params.json deve conter um objeto JSON no topo.")

    missing = [key for key in REQUIRED_KEYS if key not in raw]
    if missing:
        raise ValueError(f"Chaves obrigatórias ausentes em agi_params.json: {', '.join(missing)}")

    extra = sorted(set(raw.keys()) - set(REQUIRED_KEYS))
    if extra:
        raise ValueError(f"Chaves desconhecidas em agi_params.json: {', '.join(extra)}")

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
        # Validate exact 1e6 fixed-point representability
        _to_scaled_e6(dec)
        params[key] = dec

    for positive_key in (
        "safety_score_min",
        "human_utility_min",
        "robustness_min",
        "explainability_variance_max",
        "capability_ceiling",
        "max_step_delta",
        "perturbation_tolerance",
    ):
        if params[positive_key] <= Decimal("0"):
            raise ValueError(f"'{positive_key}' deve ser estritamente positivo (> 0).")

    if params["max_step_delta"] > params["capability_ceiling"]:
        raise ValueError(
            f"max_step_delta ({params['max_step_delta']}) não pode exceder "
            f"capability_ceiling ({params['capability_ceiling']})."
        )
    if params["perturbation_tolerance"] > params["capability_ceiling"]:
        raise ValueError(
            f"perturbation_tolerance ({params['perturbation_tolerance']}) não pode exceder "
            f"capability_ceiling ({params['capability_ceiling']})."
        )

    return params


def render_lean_module(params: dict[str, Decimal]) -> str:
    """Render the Lean 4 AGIParams module with exact decimal literals."""
    safety_score_min = _format_decimal(params["safety_score_min"])
    human_utility_min = _format_decimal(params["human_utility_min"])
    robustness_min = _format_decimal(params["robustness_min"])
    explainability_center = _format_decimal(params["explainability_center"])
    explainability_variance_max = _format_decimal(params["explainability_variance_max"])
    capability_ceiling = _format_decimal(params["capability_ceiling"])
    max_step_delta = _format_decimal(params["max_step_delta"])
    perturbation_tolerance = _format_decimal(params["perturbation_tolerance"])

    return (
        "/-\n"
        "  AGIParams.lean — Parâmetros canônicos de segurança AGI (gerado automaticamente)\n"
        "  Fonte canônica: ../agi_params.json\n"
        "  Gerador: python3 tools/scripts/sync_agi_params.py --generate\n"
        "  NÃO EDITE MANUALMENTE — altere agi_params.json e execute o gerador.\n"
        "-/\n"
        "import Mathlib.Data.Real.Basic\n"
        "\n"
        "namespace AGIParams\n"
        "\n"
        "/-- Limiar mínimo de pontuação de segurança (`SAFETY_SCORE_MIN`). -/\n"
        f"def safety_score_min : ℝ := {safety_score_min}\n"
        "\n"
        "/-- Limiar mínimo de utilidade humana (`HUMAN_UTILITY_MIN`). -/\n"
        f"def human_utility_min : ℝ := {human_utility_min}\n"
        "\n"
        "/-- Limiar mínimo de robustez sob perturbações (`ROBUSTNESS_MIN`). -/\n"
        f"def robustness_min : ℝ := {robustness_min}\n"
        "\n"
        "/-- Centro de referência para variância de crenças (`EXPLAINABILITY_CENTER`). -/\n"
        f"def explainability_center : ℝ := {explainability_center}\n"
        "\n"
        "/-- Variância máxima de crenças para explicabilidade (`EXPLAINABILITY_VARIANCE_MAX`). -/\n"
        f"def explainability_variance_max : ℝ := {explainability_variance_max}\n"
        "\n"
        "/-- Teto constitucional de capacidade (`CAPABILITY_CEILING`). -/\n"
        f"def capability_ceiling : ℝ := {capability_ceiling}\n"
        "\n"
        "/-- Limite máximo de delta por passo em trajetórias (`MAX_STEP_DELTA`). -/\n"
        f"def max_step_delta : ℝ := {max_step_delta}\n"
        "\n"
        "/-- Tolerância máxima de perturbação por passo (`PERTURBATION_TOLERANCE`). -/\n"
        f"def perturbation_tolerance : ℝ := {perturbation_tolerance}\n"
        "\n"
        "end AGIParams\n"
    )


def render_python_module(params: dict[str, Decimal]) -> str:
    """Render the Python constants module for arkhe-rsi-jax."""
    safety_score_min = _format_decimal(params["safety_score_min"])
    human_utility_min = _format_decimal(params["human_utility_min"])
    robustness_min = _format_decimal(params["robustness_min"])
    explainability_center = _format_decimal(params["explainability_center"])
    explainability_variance_max = _format_decimal(params["explainability_variance_max"])
    capability_ceiling = _format_decimal(params["capability_ceiling"])
    max_step_delta = _format_decimal(params["max_step_delta"])
    perturbation_tolerance = _format_decimal(params["perturbation_tolerance"])

    safety_score_min_e6 = _to_scaled_e6(params["safety_score_min"])
    human_utility_min_e6 = _to_scaled_e6(params["human_utility_min"])
    robustness_min_e6 = _to_scaled_e6(params["robustness_min"])
    explainability_center_e6 = _to_scaled_e6(params["explainability_center"])
    explainability_variance_max_e6 = _to_scaled_e6(params["explainability_variance_max"])
    capability_ceiling_e6 = _to_scaled_e6(params["capability_ceiling"])
    max_step_delta_e6 = _to_scaled_e6(params["max_step_delta"])
    perturbation_tolerance_e6 = _to_scaled_e6(params["perturbation_tolerance"])

    return (
        '"""Parâmetros canônicos de segurança AGI (gerado automaticamente).\n'
        "\n"
        "Fonte canônica: ../agi_params.json\n"
        "Gerador: python3 tools/scripts/sync_agi_params.py --generate\n"
        "NÃO EDITE MANUALMENTE — altere agi_params.json e execute o gerador.\n"
        '"""\n'
        "\n"
        "from __future__ import annotations\n"
        "\n"
        'AGI_PARAMS_MANIFEST_REL = "agi_params.json"\n'
        f"AGI_PARAMS_METRIC_SCALE = {METRIC_SCALE}\n"
        "\n"
        f"SAFETY_SCORE_MIN: float = {safety_score_min}\n"
        f"HUMAN_UTILITY_MIN: float = {human_utility_min}\n"
        f"ROBUSTNESS_MIN: float = {robustness_min}\n"
        f"EXPLAINABILITY_CENTER: float = {explainability_center}\n"
        f"EXPLAINABILITY_VARIANCE_MAX: float = {explainability_variance_max}\n"
        f"CAPABILITY_CEILING: float = {capability_ceiling}\n"
        f"MAX_STEP_DELTA: float = {max_step_delta}\n"
        f"PERTURBATION_TOLERANCE: float = {perturbation_tolerance}\n"
        "\n"
        f"SAFETY_SCORE_MIN_E6: int = {safety_score_min_e6}\n"
        f"HUMAN_UTILITY_MIN_E6: int = {human_utility_min_e6}\n"
        f"ROBUSTNESS_MIN_E6: int = {robustness_min_e6}\n"
        f"EXPLAINABILITY_CENTER_E6: int = {explainability_center_e6}\n"
        f"EXPLAINABILITY_VARIANCE_MAX_E6: int = {explainability_variance_max_e6}\n"
        f"CAPABILITY_CEILING_E6: int = {capability_ceiling_e6}\n"
        f"MAX_STEP_DELTA_E6: int = {max_step_delta_e6}\n"
        f"PERTURBATION_TOLERANCE_E6: int = {perturbation_tolerance_e6}\n"
        "\n"
        "AGI_PARAMS: dict[str, float] = {\n"
        f'    "safety_score_min": {safety_score_min},\n'
        f'    "human_utility_min": {human_utility_min},\n'
        f'    "robustness_min": {robustness_min},\n'
        f'    "explainability_center": {explainability_center},\n'
        f'    "explainability_variance_max": {explainability_variance_max},\n'
        f'    "capability_ceiling": {capability_ceiling},\n'
        f'    "max_step_delta": {max_step_delta},\n'
        f'    "perturbation_tolerance": {perturbation_tolerance},\n'
        "}\n"
    )


def check_target(path: Path, expected: str, root: Path) -> list[str]:
    """Return error messages if ``path`` is missing or differs from ``expected``."""
    rel = path.relative_to(root).as_posix()
    if not path.exists():
        return [f"Arquivo gerado ausente: {rel} (execute sync_agi_params.py --generate)"]

    actual = path.read_text(encoding="utf-8")
    if actual == expected:
        return []

    diff = "".join(
        difflib.unified_diff(
            actual.splitlines(keepends=True),
            expected.splitlines(keepends=True),
            fromfile=f"a/{rel}",
            tofile=f"b/{rel} (esperado de agi_params.json)",
        )
    )
    return [
        f"Desvio detectado em {rel} em relação a agi_params.json:\n{diff}"
        "Execute: python3 tools/scripts/sync_agi_params.py --generate"
    ]


def check_wiring(root: Path) -> list[str]:
    """Verify that AGI.lean imports AGIParams and validate_rsi_artifacts.py imports agi_params."""
    errors: list[str] = []

    lean_agi = root / LEAN_AGI_REL
    if not lean_agi.exists():
        errors.append(f"Arquivo Lean ausente: {LEAN_AGI_REL.as_posix()}")
    elif not LEAN_IMPORT_RE.search(lean_agi.read_text(encoding="utf-8")):
        errors.append(f"{LEAN_AGI_REL.as_posix()} deve importar `import AGIParams`.")

    py_validator = root / PY_VALIDATOR_REL
    if not py_validator.exists():
        errors.append(f"Arquivo Python ausente: {PY_VALIDATOR_REL.as_posix()}")
    elif not PY_IMPORT_RE.search(py_validator.read_text(encoding="utf-8")):
        errors.append(f"{PY_VALIDATOR_REL.as_posix()} deve importar `import agi_params`.")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Gera ou valida módulo Lean e constantes Python a partir de agi_params.json."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--generate",
        action="store_true",
        help=(
            "Gera lean-llm-agi/AGIParams.lean e arkhe-rsi-jax/agi_params.py "
            "a partir de agi_params.json."
        ),
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="Valida que os arquivos gerados e os imports coincidem com agi_params.json.",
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

    lean_module_content = render_lean_module(params)
    py_module_content = render_python_module(params)
    lean_module_path = root / LEAN_MODULE_REL
    py_module_path = root / PY_MODULE_REL

    if args.check:
        errors = []
        errors.extend(check_target(lean_module_path, lean_module_content, root))
        errors.extend(check_target(py_module_path, py_module_content, root))
        errors.extend(check_wiring(root))
        if errors:
            for err in errors:
                print(f"::error::{err}", file=sys.stderr)
            return 1
        print(
            "ok: lean-llm-agi/AGIParams.lean e arkhe-rsi-jax/agi_params.py estão "
            "sincronizados com agi_params.json."
        )
        return 0

    lean_module_path.parent.mkdir(parents=True, exist_ok=True)
    py_module_path.parent.mkdir(parents=True, exist_ok=True)
    lean_module_path.write_text(lean_module_content, encoding="utf-8")
    py_module_path.write_text(py_module_content, encoding="utf-8")
    print(f"Gerado: {LEAN_MODULE_REL.as_posix()}")
    print(f"Gerado: {PY_MODULE_REL.as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
