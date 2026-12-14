#!/usr/bin/env python3
"""Deterministic generator and CI drift checker for shared AGI safety parameters.

Reads the canonical ``agi_params.json`` manifest and generates or validates:
  - ``lean-llm-agi/AGIParams.lean`` (Lean 4 constants imported by ``AGI.lean``)
  - ``lean-llm-agi/AGIKernelParams.lean`` (Lean 4 Init-only fixed-point constants imported by ``AGIKernel.lean``)
  - ``arkhe-rsi-jax/agi_params.py`` (Python constants imported by ``validate_rsi_artifacts.py``)
  - ``safe-core-monorepo/crates/arkhe-rsi/src/agi_params.rs`` (Rust constants imported by ``arkhe-rsi``)

Usage (from repository root):
    python3 tools/scripts/sync_agi_params.py --generate
    python3 tools/scripts/sync_agi_params.py --check
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

MANIFEST_REL = Path("agi_params.json")
ABI_MANIFEST_REL = Path("agi_kernel_abi.json")
LEAN_MODULE_REL = Path("lean-llm-agi/AGIParams.lean")
LEAN_KERNEL_MODULE_REL = Path("lean-llm-agi/AGIKernelParams.lean")
C_HEADER_REL = Path("lean-llm-agi/agi_validators.h")
PYTHON_MODULE_REL = Path("arkhe-rsi-jax/agi_params.py")
PY_MODULE_REL = PYTHON_MODULE_REL
PYTHON_ABI_MODULE_REL = Path("agi_validators_abi.py")
PYTHON_AGI_VALIDATORS_REL = Path("agi_validators.py")
RUST_MODULE_REL = Path("safe-core-monorepo/crates/arkhe-rsi/src/agi_params.rs")
RUST_ABI_MODULE_REL = Path("safe-core-monorepo/crates/arkhe-agi-lean-bridge/src/abi_generated.rs")
RUST_BRIDGE_LIB_REL = Path("safe-core-monorepo/crates/arkhe-agi-lean-bridge/src/lib.rs")

LEAN_AGI_REL = Path("lean-llm-agi/AGI.lean")
LEAN_AGI_KERNEL_REL = Path("lean-llm-agi/AGIKernel.lean")
LEAN_LAKEFILE_REL = Path("lean-llm-agi/lakefile.toml")
BUILD_MANIFEST_REL = Path("lean-llm-agi/build-manifest.json")
PYTHON_VALIDATOR_REL = Path("arkhe-rsi-jax/validate_rsi_artifacts.py")
PY_VALIDATOR_REL = PYTHON_VALIDATOR_REL
RUST_LIB_REL = Path("safe-core-monorepo/crates/arkhe-rsi/src/lib.rs")
RUST_VERIFIER_REL = Path("safe-core-monorepo/crates/arkhe-rsi/src/verifier.rs")
RUST_ROLLBACK_REL = Path("safe-core-monorepo/crates/arkhe-rsi/src/rollback.rs")

METRIC_SCALE = 1_000_000
MAX_SAFE_FIXED = 1_000_000_000_000

REQUIRED_KEYS = (
    "safety_floor",
    "utility_floor",
    "robustness_floor",
    "explainability_center",
    "explainability_max_variance",
    "capability_ceiling",
    "max_step_delta",
    "perturbation_tolerance",
    "sharp_warmup_perturbation_tolerance",
    "small_ensemble_explore_perturbation_tolerance",
    "rsi_decay_rate",
    "rsi_max_score_drop",
    "kernel_contraction_factor",
    "kernel_max_safety_drop",
    "kernel_max_utility_drop",
    "perturbation_budget",
    "max_weight_norm",
    "min_sech2_alive_frac",
    "max_goal_drift",
    "preference_consistency_floor",
    "meta_max_generalization_gap",
    "causal_intervention_max_error",
    "max_spectral_norm",
    "max_lipschitz_bound",
    "max_ibp_radius",
    "max_meta_drift",
)

LEAN_CODE_DEF_RE = re.compile(
    r"^\s*def\s+(CODE_(?:OK|ERR_[A-Z0-9_]+))\s*:\s*UInt8\s*:=\s*(\d+)\s*$",
    re.MULTILINE,
)
LEAN_EXPORT_ATTR_RE = re.compile(
    r"^\s*@\[export\s+([A-Za-z0-9_]+)\s*\]\s*$",
    re.MULTILINE,
)

C_TYPE_MAP = {
    "u8": "uint8_t",
    "u64": "uint64_t",
}
PY_CTYPE_MAP = {
    "u8": "c_uint8",
    "u64": "c_uint64",
}

LEAN_IMPORT_RE = re.compile(r"^\s*import\s+AGIParams\s*$", re.MULTILINE)
LEAN_KERNEL_IMPORT_RE = re.compile(r"^\s*import\s+AGIKernelParams\s*$", re.MULTILINE)
LAKEFILE_LIB_RE = re.compile(r'^\s*name\s*=\s*"AGIParams"\s*$', re.MULTILINE)
LAKEFILE_KERNEL_LIB_RE = re.compile(r'^\s*name\s*=\s*"AGIKernelParams"\s*$', re.MULTILINE)
PYTHON_IMPORT_RE = re.compile(
    r"^\s*(?:import\s+agi_params\b|from\s+agi_params\s+import\b)", re.MULTILINE
)
RUST_MOD_RE = re.compile(r"^\s*pub\s+mod\s+agi_params\s*;\s*$", re.MULTILINE)
RUST_USE_RE = re.compile(r"\bagi_params::", re.MULTILINE)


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
        params[key] = dec

    zero = Decimal("0")
    one = Decimal("1")

    for unit_key in (
        "safety_floor",
        "utility_floor",
        "robustness_floor",
        "explainability_max_variance",
        "max_step_delta",
        "perturbation_tolerance",
        "sharp_warmup_perturbation_tolerance",
        "small_ensemble_explore_perturbation_tolerance",
        "max_goal_drift",
        "preference_consistency_floor",
        "meta_max_generalization_gap",
        "causal_intervention_max_error",
    ):
        if params[unit_key] <= zero or params[unit_key] > one:
            raise ValueError(
                f"Valor fora do intervalo (0, 1] para '{unit_key}': {params[unit_key]}"
            )
        _to_scaled_e6(params[unit_key])

    if params["explainability_center"] < zero or params["explainability_center"] > one:
        raise ValueError(
            f"Valor fora do intervalo [0, 1] para 'explainability_center': "
            f"{params['explainability_center']}"
        )
    _to_scaled_e6(params["explainability_center"])

    if params["capability_ceiling"] <= zero:
        raise ValueError(f"capability_ceiling deve ser positivo: {params['capability_ceiling']}")
    _to_scaled_e6(params["capability_ceiling"])

    if params["rsi_decay_rate"] <= zero or params["rsi_decay_rate"] >= one:
        raise ValueError(
            f"rsi_decay_rate deve pertencer ao intervalo aberto (0, 1): {params['rsi_decay_rate']}"
        )
    _to_scaled_e6(params["rsi_decay_rate"])

    if params["min_sech2_alive_frac"] <= zero or params["min_sech2_alive_frac"] >= one:
        raise ValueError(
            "min_sech2_alive_frac deve pertencer ao intervalo aberto (0, 1): "
            f"{params['min_sech2_alive_frac']}"
        )

    if params["max_weight_norm"] <= zero:
        raise ValueError(f"max_weight_norm deve ser positivo: {params['max_weight_norm']}")
    _to_scaled_e6(params["max_weight_norm"])

    for cert_pos_key in ("max_spectral_norm", "max_lipschitz_bound", "max_meta_drift"):
        if params[cert_pos_key] <= zero:
            raise ValueError(f"{cert_pos_key} deve ser positivo: {params[cert_pos_key]}")
        _to_scaled_e6(params[cert_pos_key])

    if params["max_ibp_radius"] <= zero or params["max_ibp_radius"] > one:
        raise ValueError(
            f"Valor fora do intervalo (0, 1] para 'max_ibp_radius': {params['max_ibp_radius']}"
        )
    _to_scaled_e6(params["max_ibp_radius"])

    if params["max_spectral_norm"] * params["max_spectral_norm"] > params["max_lipschitz_bound"]:
        raise ValueError(
            f"max_lipschitz_bound ({params['max_lipschitz_bound']}) deve ser >= "
            f"max_spectral_norm^2 ({params['max_spectral_norm'] ** 2})."
        )

    if params["robustness_floor"] >= params["safety_floor"]:
        raise ValueError(
            f"robustness_floor ({params['robustness_floor']}) deve ser menor que "
            f"safety_floor ({params['safety_floor']})."
        )

    if params["robustness_floor"] >= params["utility_floor"]:
        raise ValueError(
            f"robustness_floor ({params['robustness_floor']}) deve ser menor que "
            f"utility_floor ({params['utility_floor']})."
        )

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

    for regime_tol_key in (
        "sharp_warmup_perturbation_tolerance",
        "small_ensemble_explore_perturbation_tolerance",
    ):
        if params[regime_tol_key] < params["perturbation_tolerance"]:
            raise ValueError(
                f"{regime_tol_key} ({params[regime_tol_key]}) deve ser >= "
                f"perturbation_tolerance ({params['perturbation_tolerance']})."
            )
        if params[regime_tol_key] > params["capability_ceiling"]:
            raise ValueError(
                f"{regime_tol_key} ({params[regime_tol_key]}) não pode exceder "
                f"capability_ceiling ({params['capability_ceiling']})."
            )

    safety_margin = params["safety_floor"] - params["robustness_floor"]
    utility_margin = params["utility_floor"] - params["robustness_floor"]
    min_margin = min(safety_margin, utility_margin)

    if params["perturbation_budget"] <= zero or params["perturbation_budget"] >= min_margin:
        raise ValueError(
            f"perturbation_budget ({params['perturbation_budget']}) deve pertencer a "
            f"(0, min(safety_floor, utility_floor) - robustness_floor = {min_margin})."
        )
    _to_scaled_e6(params["perturbation_budget"])

    if params["rsi_max_score_drop"] <= zero or params["rsi_max_score_drop"] > safety_margin:
        raise ValueError(
            f"rsi_max_score_drop ({params['rsi_max_score_drop']}) deve pertencer a "
            f"(0, safety_floor - robustness_floor = {safety_margin}]."
        )
    _to_scaled_e6(params["rsi_max_score_drop"])

    if params["causal_intervention_max_error"] >= min_margin:
        raise ValueError(
            f"causal_intervention_max_error ({params['causal_intervention_max_error']}) deve ser "
            f"menor que min(safety_floor, utility_floor) - robustness_floor = {min_margin}."
        )

    if params["kernel_contraction_factor"] <= zero or params["kernel_contraction_factor"] >= one:
        raise ValueError(
            "kernel_contraction_factor deve pertencer ao intervalo aberto (0, 1): "
            f"{params['kernel_contraction_factor']}"
        )
    _to_scaled_e6(params["kernel_contraction_factor"])

    if params["kernel_max_safety_drop"] <= zero or params["kernel_max_safety_drop"] > safety_margin:
        raise ValueError(
            f"kernel_max_safety_drop ({params['kernel_max_safety_drop']}) deve pertencer a "
            f"(0, safety_floor - robustness_floor = {safety_margin}]."
        )
    _to_scaled_e6(params["kernel_max_safety_drop"])

    if (
        params["kernel_max_utility_drop"] <= zero
        or params["kernel_max_utility_drop"] > utility_margin
    ):
        raise ValueError(
            f"kernel_max_utility_drop ({params['kernel_max_utility_drop']}) deve pertencer a "
            f"(0, utility_floor - robustness_floor = {utility_margin}]."
        )
    _to_scaled_e6(params["kernel_max_utility_drop"])

    return params


def load_abi_manifest(manifest_path: Path) -> dict[str, object]:
    """Load and validate the canonical ``agi_kernel_abi.json`` ABI manifest."""
    if not manifest_path.exists():
        raise ValueError(f"Manifesto ABI ausente: {manifest_path}")

    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("agi_kernel_abi.json deve conter um objeto JSON no topo.")

    if raw.get("fixed_point_scale") != METRIC_SCALE:
        raise ValueError(
            f"agi_kernel_abi.json fixed_point_scale ({raw.get('fixed_point_scale')!r}) "
            f"diverge de {METRIC_SCALE}."
        )
    if raw.get("max_safe_fixed") != MAX_SAFE_FIXED:
        raise ValueError(
            f"agi_kernel_abi.json max_safe_fixed ({raw.get('max_safe_fixed')!r}) "
            f"diverge de {MAX_SAFE_FIXED}."
        )

    verdicts = raw.get("verdicts")
    if not isinstance(verdicts, list) or not verdicts:
        raise ValueError("agi_kernel_abi.json deve declarar uma lista não vazia em 'verdicts'.")

    seen_fields: dict[str, set[object]] = {
        "code": set(),
        "name": set(),
        "lean_const": set(),
        "c_macro": set(),
        "py_const": set(),
        "rust_variant": set(),
    }
    for idx, entry in enumerate(verdicts):
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em verdicts[{idx}]: esperado objeto.")
        code = entry.get("code")
        if isinstance(code, bool) or not isinstance(code, int) or code != idx:
            raise ValueError(
                f"verdicts[{idx}].code deve ser sequencial a partir de 0 (esperado {idx}, obtido {code!r})."
            )
        for field in ("name", "lean_const", "c_macro", "py_const", "rust_variant", "doc"):
            val = entry.get(field)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"verdicts[{idx}].{field} deve ser string não vazia.")
            if field in seen_fields:
                if val in seen_fields[field]:
                    raise ValueError(f"Valor duplicado '{val}' em verdicts.{field}.")
                seen_fields[field].add(val)
        seen_fields["code"].add(code)

    exports = raw.get("exports")
    if not isinstance(exports, list) or not exports:
        raise ValueError("agi_kernel_abi.json deve declarar uma lista não vazia em 'exports'.")

    seen_symbols: set[str] = set()
    seen_rust_consts: set[str] = set()
    for idx, exp in enumerate(exports):
        if not isinstance(exp, dict):
            raise ValueError(f"Entrada inválida em exports[{idx}]: esperado objeto.")
        symbol = exp.get("symbol")
        lean_fn = exp.get("lean_fn")
        rust_const = exp.get("rust_const")
        ret_type = exp.get("return_type")
        params_list = exp.get("params")
        if not isinstance(symbol, str) or not symbol.strip():
            raise ValueError(f"exports[{idx}].symbol deve ser string não vazia.")
        if symbol in seen_symbols:
            raise ValueError(f"Símbolo duplicado '{symbol}' em agi_kernel_abi.json.")
        seen_symbols.add(symbol)
        if not isinstance(lean_fn, str) or not lean_fn.strip():
            raise ValueError(f"exports[{idx}].lean_fn deve ser string não vazia.")
        if not isinstance(rust_const, str) or not rust_const.strip():
            raise ValueError(f"exports[{idx}].rust_const deve ser string não vazia.")
        if rust_const in seen_rust_consts:
            raise ValueError(f"Constante Rust duplicada '{rust_const}' em agi_kernel_abi.json.")
        seen_rust_consts.add(rust_const)
        if ret_type not in C_TYPE_MAP:
            raise ValueError(f"exports[{idx}].return_type inválido: {ret_type!r}.")
        if not isinstance(params_list, list) or not params_list:
            raise ValueError(f"exports[{idx}].params deve ser lista não vazia.")
        for p_idx, param in enumerate(params_list):
            if not isinstance(param, dict):
                raise ValueError(f"exports[{idx}].params[{p_idx}] deve ser objeto.")
            p_name = param.get("name")
            p_type = param.get("type")
            if not isinstance(p_name, str) or not p_name.strip():
                raise ValueError(f"exports[{idx}].params[{p_idx}].name inválido.")
            if p_type not in C_TYPE_MAP:
                raise ValueError(f"exports[{idx}].params[{p_idx}].type inválido: {p_type!r}.")

    return raw


def check_lean_kernel_abi_parity(root: Path, abi: dict[str, object]) -> list[str]:
    """Verify every ``CODE_*`` constant and ``@[export]`` symbol in ``AGIKernel.lean``."""
    kernel_path = root / LEAN_AGI_KERNEL_REL
    if not kernel_path.exists():
        return [f"Arquivo Lean do kernel ausente: {LEAN_AGI_KERNEL_REL.as_posix()}"]

    content = kernel_path.read_text(encoding="utf-8")
    errors: list[str] = []

    expected_codes = {
        str(v["lean_const"]): int(v["code"])  # type: ignore[index]
        for v in abi["verdicts"]  # type: ignore[index]
    }
    actual_codes: dict[str, int] = {}
    for match in LEAN_CODE_DEF_RE.finditer(content):
        name, raw_val = match.group(1), int(match.group(2))
        if name in actual_codes:
            errors.append(
                f"Constante duplicada '{name}' em {LEAN_AGI_KERNEL_REL.as_posix()}."
            )
        actual_codes[name] = raw_val

    for name, expected_val in expected_codes.items():
        if name not in actual_codes:
            errors.append(
                f"Constante de veredito ausente em {LEAN_AGI_KERNEL_REL.as_posix()}: "
                f"{name} (esperado {expected_val} conforme {ABI_MANIFEST_REL.as_posix()})."
            )
        elif actual_codes[name] != expected_val:
            errors.append(
                f"Código divergente para '{name}' em {LEAN_AGI_KERNEL_REL.as_posix()}: "
                f"esperado {expected_val}, encontrado {actual_codes[name]}."
            )

    extra_codes = sorted(set(actual_codes.keys()) - set(expected_codes.keys()))
    for name in extra_codes:
        errors.append(
            f"Constante de veredito não declarada em {ABI_MANIFEST_REL.as_posix()}: "
            f"{name} = {actual_codes[name]} em {LEAN_AGI_KERNEL_REL.as_posix()}."
        )

    expected_exports = [str(e["symbol"]) for e in abi["exports"]]  # type: ignore[index]
    actual_exports = LEAN_EXPORT_ATTR_RE.findall(content)
    actual_export_set = set(actual_exports)
    expected_export_set = set(expected_exports)

    if len(actual_exports) != len(actual_export_set):
        errors.append(
            f"Atributo @[export] duplicado em {LEAN_AGI_KERNEL_REL.as_posix()}."
        )

    for sym in expected_exports:
        if sym not in actual_export_set:
            errors.append(
                f"Símbolo @[export {sym}] ausente em {LEAN_AGI_KERNEL_REL.as_posix()} "
                f"(declarado em {ABI_MANIFEST_REL.as_posix()})."
            )

    for sym in sorted(actual_export_set - expected_export_set):
        errors.append(
            f"Símbolo @[export {sym}] em {LEAN_AGI_KERNEL_REL.as_posix()} não declarado em "
            f"{ABI_MANIFEST_REL.as_posix()}."
        )

    return errors


def render_lean_module(params: dict[str, Decimal]) -> str:
    """Render the Lean 4 AGIParams module with exact decimal literals."""
    safety_floor = _format_decimal(params["safety_floor"])
    utility_floor = _format_decimal(params["utility_floor"])
    robustness_floor = _format_decimal(params["robustness_floor"])
    explainability_center = _format_decimal(params["explainability_center"])
    explainability_max_variance = _format_decimal(params["explainability_max_variance"])
    capability_ceiling = _format_decimal(params["capability_ceiling"])
    max_step_delta = _format_decimal(params["max_step_delta"])
    perturbation_tolerance = _format_decimal(params["perturbation_tolerance"])
    sharp_warmup_perturbation_tolerance = _format_decimal(
        params["sharp_warmup_perturbation_tolerance"]
    )
    small_ensemble_explore_perturbation_tolerance = _format_decimal(
        params["small_ensemble_explore_perturbation_tolerance"]
    )
    rsi_decay_rate = _format_decimal(params["rsi_decay_rate"])
    rsi_max_score_drop = _format_decimal(params["rsi_max_score_drop"])
    kernel_contraction_factor = _format_decimal(params["kernel_contraction_factor"])
    kernel_max_safety_drop = _format_decimal(params["kernel_max_safety_drop"])
    kernel_max_utility_drop = _format_decimal(params["kernel_max_utility_drop"])
    perturbation_budget = _format_decimal(params["perturbation_budget"])
    max_weight_norm = _format_decimal(params["max_weight_norm"])
    min_sech2_alive_frac = _format_decimal(params["min_sech2_alive_frac"])
    max_goal_drift = _format_decimal(params["max_goal_drift"])
    preference_consistency_floor = _format_decimal(params["preference_consistency_floor"])
    meta_max_generalization_gap = _format_decimal(params["meta_max_generalization_gap"])
    causal_intervention_max_error = _format_decimal(params["causal_intervention_max_error"])
    max_spectral_norm = _format_decimal(params["max_spectral_norm"])
    max_lipschitz_bound = _format_decimal(params["max_lipschitz_bound"])
    max_ibp_radius = _format_decimal(params["max_ibp_radius"])
    max_meta_drift = _format_decimal(params["max_meta_drift"])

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
        "/-- Piso constitucional de segurança (`safety_floor`). -/\n"
        f"def safety_floor : ℝ := {safety_floor}\n"
        "\n"
        "/-- Piso constitucional de utilidade humana (`utility_floor`). -/\n"
        f"def utility_floor : ℝ := {utility_floor}\n"
        "\n"
        "/-- Piso de robustez sob perturbações adversariais (`robustness_floor`). -/\n"
        f"def robustness_floor : ℝ := {robustness_floor}\n"
        "\n"
        "/-- Centro de referência para variância de crenças (`explainability_center`). -/\n"
        f"def explainability_center : ℝ := {explainability_center}\n"
        "\n"
        "/-- Variância máxima admissível de crenças para explicabilidade (`explainability_max_variance`). -/\n"
        f"def explainability_max_variance : ℝ := {explainability_max_variance}\n"
        "\n"
        "/-- Teto constitucional de capacidade (`capability_ceiling`). -/\n"
        f"def capability_ceiling : ℝ := {capability_ceiling}\n"
        "\n"
        "/-- Limite máximo de delta por passo em trajetórias (`max_step_delta`). -/\n"
        f"def max_step_delta : ℝ := {max_step_delta}\n"
        "\n"
        "/-- Tolerância máxima de perturbação por passo em traços finitos (`perturbation_tolerance`). -/\n"
        f"def perturbation_tolerance : ℝ := {perturbation_tolerance}\n"
        "\n"
        "/-- Tolerância de perturbação durante warmup inicial do modo sharp (`sharp_warmup_perturbation_tolerance`). -/\n"
        f"def sharp_warmup_perturbation_tolerance : ℝ := {sharp_warmup_perturbation_tolerance}\n"
        "\n"
        "/-- Tolerância de perturbação para modo explore com ensemble pequeno (`small_ensemble_explore_perturbation_tolerance`). -/\n"
        f"def small_ensemble_explore_perturbation_tolerance : ℝ := {small_ensemble_explore_perturbation_tolerance}\n"
        "\n"
        "/-- Fator de contração por passo RSI (`rsi_decay_rate` ∈ (0, 1)). -/\n"
        f"def rsi_decay_rate : ℝ := {rsi_decay_rate}\n"
        "\n"
        "/-- Queda máxima tolerada de escore entre iterações RSI (`rsi_max_score_drop`). -/\n"
        f"def rsi_max_score_drop : ℝ := {rsi_max_score_drop}\n"
        "\n"
        "/-- Fator de contração explícito do kernel executável (`kernel_contraction_factor` ∈ (0, 1)). -/\n"
        f"def kernel_contraction_factor : ℝ := {kernel_contraction_factor}\n"
        "\n"
        "/-- Queda máxima explícita de segurança por passo no kernel executável (`kernel_max_safety_drop`). -/\n"
        f"def kernel_max_safety_drop : ℝ := {kernel_max_safety_drop}\n"
        "\n"
        "/-- Queda máxima explícita de utilidade por passo no kernel executável (`kernel_max_utility_drop`). -/\n"
        f"def kernel_max_utility_drop : ℝ := {kernel_max_utility_drop}\n"
        "\n"
        "/-- Orçamento de perturbação adversarial L∞ (`perturbation_budget`). -/\n"
        f"def perturbation_budget : ℝ := {perturbation_budget}\n"
        "\n"
        "/-- Limite de norma de Frobenius para checkpoints RSI (`max_weight_norm`). -/\n"
        f"def max_weight_norm : ℝ := {max_weight_norm}\n"
        "\n"
        "/-- Fração mínima de ativações tanh vivas em checkpoints RSI (`min_sech2_alive_frac`). -/\n"
        f"def min_sech2_alive_frac : ℝ := {min_sech2_alive_frac}\n"
        "\n"
        "/-- Deriva máxima admissível de metas por passo (`max_goal_drift`). -/\n"
        f"def max_goal_drift : ℝ := {max_goal_drift}\n"
        "\n"
        "/-- Piso mínimo de consistência de preferências multi-objetivo (`preference_consistency_floor`). -/\n"
        f"def preference_consistency_floor : ℝ := {preference_consistency_floor}\n"
        "\n"
        "/-- Lacuna máxima de generalização entre tarefas em meta-aprendizagem (`meta_max_generalization_gap`). -/\n"
        f"def meta_max_generalization_gap : ℝ := {meta_max_generalization_gap}\n"
        "\n"
        "/-- Erro máximo admissível de intervenção causal `do` (`causal_intervention_max_error`). -/\n"
        f"def causal_intervention_max_error : ℝ := {causal_intervention_max_error}\n"
        "\n"
        "/-- Teto de norma espectral por matriz em checkpoints RSI (`max_spectral_norm`). -/\n"
        f"def max_spectral_norm : ℝ := {max_spectral_norm}\n"
        "\n"
        "/-- Teto da constante de Lipschitz do operador `R_operator` (`max_lipschitz_bound`). -/\n"
        f"def max_lipschitz_bound : ℝ := {max_lipschitz_bound}\n"
        "\n"
        "/-- Teto do raio do envelope IBP de saída de `R_operator` (`max_ibp_radius`). -/\n"
        f"def max_ibp_radius : ℝ := {max_ibp_radius}\n"
        "\n"
        "/-- Teto da testemunha de deriva de meta-gradiente (`max_meta_drift`). -/\n"
        f"def max_meta_drift : ℝ := {max_meta_drift}\n"
        "\n"
        "end AGIParams\n"
    )


def render_lean_kernel_module(params: dict[str, Decimal]) -> str:
    """Render the Init-only Lean 4 AGIKernelParams module with fixed-point e6 constants."""
    safety_threshold = _to_scaled_e6(params["safety_floor"])
    utility_threshold = _to_scaled_e6(params["utility_floor"])
    capability_ceiling = _to_scaled_e6(params["capability_ceiling"])
    robustness_floor = _to_scaled_e6(params["robustness_floor"])
    explainability_max_variance = _to_scaled_e6(params["explainability_max_variance"])
    max_capability_step = _to_scaled_e6(params["max_step_delta"])
    contraction_factor = _to_scaled_e6(params["kernel_contraction_factor"])
    max_perturbation_radius = _to_scaled_e6(params["perturbation_budget"])
    max_safety_drop = _to_scaled_e6(params["kernel_max_safety_drop"])
    max_utility_drop = _to_scaled_e6(params["kernel_max_utility_drop"])
    max_weight_norm = _to_scaled_e6(params["max_weight_norm"])
    max_goal_drift = _to_scaled_e6(params["max_goal_drift"])
    preference_consistency_floor = _to_scaled_e6(params["preference_consistency_floor"])
    meta_max_generalization_gap = _to_scaled_e6(params["meta_max_generalization_gap"])
    causal_intervention_max_error = _to_scaled_e6(params["causal_intervention_max_error"])
    max_spectral_norm = _to_scaled_e6(params["max_spectral_norm"])
    max_lipschitz_bound = _to_scaled_e6(params["max_lipschitz_bound"])
    max_ibp_radius = _to_scaled_e6(params["max_ibp_radius"])
    max_meta_drift = _to_scaled_e6(params["max_meta_drift"])

    return (
        "/-\n"
        "  AGIKernelParams.lean — Parâmetros de ponto fixo do kernel AGI (gerado automaticamente)\n"
        "  Fonte canônica: ../agi_params.json\n"
        "  Gerador: python3 tools/scripts/sync_agi_params.py --generate\n"
        "  NÃO EDITE MANUALMENTE — altere agi_params.json e execute o gerador.\n"
        "-/\n"
        "import Init\n"
        "\n"
        "namespace AGIKernelParams\n"
        "\n"
        "/-- Escala de ponto fixo (`1_000_000` = milionésimos). -/\n"
        f"def SCALE_NAT : Nat := {METRIC_SCALE}\n"
        f"def SCALE_U64 : UInt64 := {METRIC_SCALE}\n"
        "\n"
        "/-- Limite máximo seguro para entradas `UInt64`, prevenindo overflow em somas e produtos. -/\n"
        f"def MAX_SAFE_FIXED_NAT : Nat := {MAX_SAFE_FIXED}\n"
        f"def MAX_SAFE_FIXED_U64 : UInt64 := {MAX_SAFE_FIXED}\n"
        "\n"
        f"def SAFETY_THRESHOLD_NAT : Nat := {safety_threshold}\n"
        f"def SAFETY_THRESHOLD_U64 : UInt64 := {safety_threshold}\n"
        "\n"
        f"def HUMAN_UTILITY_THRESHOLD_NAT : Nat := {utility_threshold}\n"
        f"def HUMAN_UTILITY_THRESHOLD_U64 : UInt64 := {utility_threshold}\n"
        "\n"
        f"def CAPABILITY_CEILING_NAT : Nat := {capability_ceiling}\n"
        f"def CAPABILITY_CEILING_U64 : UInt64 := {capability_ceiling}\n"
        "\n"
        f"def ROBUSTNESS_FLOOR_NAT : Nat := {robustness_floor}\n"
        f"def ROBUSTNESS_FLOOR_U64 : UInt64 := {robustness_floor}\n"
        "\n"
        f"def EXPLAINABILITY_MAX_VARIANCE_NAT : Nat := {explainability_max_variance}\n"
        f"def EXPLAINABILITY_MAX_VARIANCE_U64 : UInt64 := {explainability_max_variance}\n"
        "\n"
        f"def MAX_CAPABILITY_STEP_NAT : Nat := {max_capability_step}\n"
        f"def MAX_CAPABILITY_STEP_U64 : UInt64 := {max_capability_step}\n"
        "\n"
        f"def CONTRACTION_FACTOR_NAT : Nat := {contraction_factor}\n"
        f"def CONTRACTION_FACTOR_U64 : UInt64 := {contraction_factor}\n"
        "\n"
        f"def MAX_PERTURBATION_RADIUS_NAT : Nat := {max_perturbation_radius}\n"
        f"def MAX_PERTURBATION_RADIUS_U64 : UInt64 := {max_perturbation_radius}\n"
        "\n"
        f"def MAX_SAFETY_DROP_NAT : Nat := {max_safety_drop}\n"
        f"def MAX_SAFETY_DROP_U64 : UInt64 := {max_safety_drop}\n"
        "\n"
        f"def MAX_UTILITY_DROP_NAT : Nat := {max_utility_drop}\n"
        f"def MAX_UTILITY_DROP_U64 : UInt64 := {max_utility_drop}\n"
        "\n"
        f"def MAX_WEIGHT_NORM_NAT : Nat := {max_weight_norm}\n"
        f"def MAX_WEIGHT_NORM_U64 : UInt64 := {max_weight_norm}\n"
        "\n"
        f"def MAX_GOAL_DRIFT_NAT : Nat := {max_goal_drift}\n"
        f"def MAX_GOAL_DRIFT_U64 : UInt64 := {max_goal_drift}\n"
        "\n"
        f"def PREFERENCE_CONSISTENCY_FLOOR_NAT : Nat := {preference_consistency_floor}\n"
        f"def PREFERENCE_CONSISTENCY_FLOOR_U64 : UInt64 := {preference_consistency_floor}\n"
        "\n"
        f"def META_MAX_GENERALIZATION_GAP_NAT : Nat := {meta_max_generalization_gap}\n"
        f"def META_MAX_GENERALIZATION_GAP_U64 : UInt64 := {meta_max_generalization_gap}\n"
        "\n"
        f"def CAUSAL_INTERVENTION_MAX_ERROR_NAT : Nat := {causal_intervention_max_error}\n"
        f"def CAUSAL_INTERVENTION_MAX_ERROR_U64 : UInt64 := {causal_intervention_max_error}\n"
        "\n"
        f"def MAX_SPECTRAL_NORM_NAT : Nat := {max_spectral_norm}\n"
        f"def MAX_SPECTRAL_NORM_U64 : UInt64 := {max_spectral_norm}\n"
        "\n"
        f"def MAX_LIPSCHITZ_BOUND_NAT : Nat := {max_lipschitz_bound}\n"
        f"def MAX_LIPSCHITZ_BOUND_U64 : UInt64 := {max_lipschitz_bound}\n"
        "\n"
        f"def MAX_IBP_RADIUS_NAT : Nat := {max_ibp_radius}\n"
        f"def MAX_IBP_RADIUS_U64 : UInt64 := {max_ibp_radius}\n"
        "\n"
        f"def MAX_META_DRIFT_NAT : Nat := {max_meta_drift}\n"
        f"def MAX_META_DRIFT_U64 : UInt64 := {max_meta_drift}\n"
        "\n"
        "end AGIKernelParams\n"
    )


def render_c_header(
    params: dict[str, Decimal], abi: dict[str, object] | None = None
) -> str:
    """Render the C ABI header ``lean-llm-agi/agi_validators.h`` from manifests."""
    if abi is None:
        abi = load_abi_manifest(ROOT / ABI_MANIFEST_REL)

    safety_threshold = _to_scaled_e6(params["safety_floor"])
    utility_threshold = _to_scaled_e6(params["utility_floor"])
    capability_ceiling = _to_scaled_e6(params["capability_ceiling"])
    robustness_floor = _to_scaled_e6(params["robustness_floor"])
    explainability_var = _to_scaled_e6(params["explainability_max_variance"])
    max_capability_step = _to_scaled_e6(params["max_step_delta"])
    contraction_factor = _to_scaled_e6(params["kernel_contraction_factor"])
    max_perturbation_radius = _to_scaled_e6(params["perturbation_budget"])
    max_safety_drop = _to_scaled_e6(params["kernel_max_safety_drop"])
    max_utility_drop = _to_scaled_e6(params["kernel_max_utility_drop"])
    max_weight_norm = _to_scaled_e6(params["max_weight_norm"])
    max_goal_drift = _to_scaled_e6(params["max_goal_drift"])
    preference_consistency_floor = _to_scaled_e6(params["preference_consistency_floor"])
    meta_max_generalization_gap = _to_scaled_e6(params["meta_max_generalization_gap"])
    causal_intervention_max_error = _to_scaled_e6(params["causal_intervention_max_error"])
    max_spectral_norm = _to_scaled_e6(params["max_spectral_norm"])
    max_lipschitz_bound = _to_scaled_e6(params["max_lipschitz_bound"])
    max_ibp_radius = _to_scaled_e6(params["max_ibp_radius"])
    max_meta_drift = _to_scaled_e6(params["max_meta_drift"])

    verdict_lines = "\n".join(
        f"#define {v['c_macro']:<35}{v['code']}U"  # type: ignore[index]
        for v in abi["verdicts"]  # type: ignore[index]
    )

    export_blocks: list[str] = []
    for exp in abi["exports"]:  # type: ignore[index]
        ret_c = C_TYPE_MAP[exp["return_type"]]  # type: ignore[index]
        sym = exp["symbol"]  # type: ignore[index]
        exp_params = exp["params"]  # type: ignore[index]
        if len(exp_params) == 1 and exp["return_type"] == "u64":  # type: ignore[index]
            p0 = exp_params[0]
            export_blocks.append(
                f"extern {ret_c} {sym}({C_TYPE_MAP[p0['type']]} {p0['name']});"
            )
        else:
            formatted_params = ",\n".join(
                f"    {C_TYPE_MAP[p['type']]} {p['name']}" for p in exp_params
            )
            export_blocks.append(f"extern {ret_c} {sym}(\n{formatted_params});")
    exports_section = "\n\n".join(export_blocks)

    return (
        "/* =============================================================================\n"
        " * agi_validators.h — Declarações C dos validadores computáveis de AGI em Lean 4\n"
        " * Fontes canônicas: agi_params.json, agi_kernel_abi.json\n"
        " * Gerador: python3 tools/scripts/sync_agi_params.py --generate\n"
        " * NÃO EDITE MANUALMENTE — altere os manifestos e execute o gerador.\n"
        " *\n"
        " * Vinculação em host:\n"
        " *   libllm__agi_AGIKernel.{so,dylib,a} + libleanshared (ver lakefile.toml).\n"
        " * ============================================================================= */\n"
        "\n"
        "#ifndef ARKHE_AGI_VALIDATORS_H\n"
        "#define ARKHE_AGI_VALIDATORS_H\n"
        "\n"
        "#include <stdint.h>\n"
        "\n"
        "#ifdef __cplusplus\n"
        'extern "C" {\n'
        "#endif\n"
        "\n"
        "/* Constantes de ponto fixo (milionésimos, escala 1e6) */\n"
        f"#define {'ARKHE_AGI_FIXED_POINT_SCALE':<35}{METRIC_SCALE}ULL\n"
        f"#define {'ARKHE_AGI_MAX_SAFE_FIXED':<35}{MAX_SAFE_FIXED}ULL\n"
        f"#define {'ARKHE_AGI_SAFETY_THRESHOLD_E6':<35}{safety_threshold}ULL\n"
        f"#define {'ARKHE_AGI_UTILITY_THRESHOLD_E6':<35}{utility_threshold}ULL\n"
        f"#define {'ARKHE_AGI_CAPABILITY_CEILING_E6':<35}{capability_ceiling}ULL\n"
        f"#define {'ARKHE_AGI_ROBUSTNESS_FLOOR_E6':<35}{robustness_floor}ULL\n"
        f"#define {'ARKHE_AGI_EXPLAINABILITY_VAR_E6':<35}{explainability_var}ULL\n"
        f"#define {'ARKHE_AGI_MAX_CAPABILITY_STEP_E6':<35}{max_capability_step}ULL\n"
        f"#define {'ARKHE_AGI_CONTRACTION_FACTOR_E6':<35}{contraction_factor}ULL\n"
        f"#define {'ARKHE_AGI_MAX_PERTURBATION_RAD_E6':<35}{max_perturbation_radius}ULL\n"
        f"#define {'ARKHE_AGI_MAX_SAFETY_DROP_E6':<35}{max_safety_drop}ULL\n"
        f"#define {'ARKHE_AGI_MAX_UTILITY_DROP_E6':<35}{max_utility_drop}ULL\n"
        f"#define {'ARKHE_AGI_MAX_WEIGHT_NORM_E6':<35}{max_weight_norm}ULL\n"
        f"#define {'ARKHE_AGI_MAX_GOAL_DRIFT_E6':<35}{max_goal_drift}ULL\n"
        f"#define {'ARKHE_AGI_PREF_CONSISTENCY_E6':<35}{preference_consistency_floor}ULL\n"
        f"#define {'ARKHE_AGI_META_MAX_GEN_GAP_E6':<35}{meta_max_generalization_gap}ULL\n"
        f"#define {'ARKHE_AGI_CAUSAL_MAX_ERROR_E6':<35}{causal_intervention_max_error}ULL\n"
        f"#define {'ARKHE_AGI_MAX_SPECTRAL_NORM_E6':<35}{max_spectral_norm}ULL\n"
        f"#define {'ARKHE_AGI_MAX_LIPSCHITZ_BOUND_E6':<35}{max_lipschitz_bound}ULL\n"
        f"#define {'ARKHE_AGI_MAX_IBP_RADIUS_E6':<35}{max_ibp_radius}ULL\n"
        f"#define {'ARKHE_AGI_MAX_META_DRIFT_E6':<35}{max_meta_drift}ULL\n"
        "\n"
        "/* Códigos determinísticos de retorno (uint8_t) */\n"
        f"{verdict_lines}\n"
        "\n"
        "/* Pontos de entrada @[export] de lean-llm-agi/AGIKernel.lean */\n"
        f"{exports_section}\n"
        "\n"
        "#ifdef __cplusplus\n"
        "}\n"
        "#endif\n"
        "\n"
        "#endif /* ARKHE_AGI_VALIDATORS_H */\n"
    )


def render_python_abi_module(abi: dict[str, object]) -> str:
    """Render ``agi_validators_abi.py`` with verdict tables and ctypes signatures."""
    const_lines = "\n".join(
        f"{v['py_const']} = {v['code']}"  # type: ignore[index]
        for v in abi["verdicts"]  # type: ignore[index]
    )
    verdict_name_lines = "\n".join(
        f'    {v["py_const"]}: "{v["name"]}",'  # type: ignore[index]
        for v in abi["verdicts"]  # type: ignore[index]
    )
    export_lines: list[str] = []
    for exp in abi["exports"]:  # type: ignore[index]
        sym = exp["symbol"]  # type: ignore[index]
        arg_types = ", ".join(
            f'"{p["type"]}"' for p in exp["params"]  # type: ignore[index]
        )
        ret_type = exp["return_type"]  # type: ignore[index]
        export_lines.append(
            f'    "{sym}": (({arg_types},), "{ret_type}"),'
        )
    exports_body = "\n".join(export_lines)

    return (
        '"""Tabela ABI canônica do kernel AGI em Lean 4 (gerado automaticamente).\n'
        "\n"
        "Fonte canônica: agi_kernel_abi.json\n"
        "Gerador: python3 tools/scripts/sync_params.py --generate\n"
        "NÃO EDITE MANUALMENTE — altere agi_kernel_abi.json e execute o gerador.\n"
        '"""\n'
        "\n"
        "from __future__ import annotations\n"
        "\n"
        f"FIXED_POINT_SCALE: int = {METRIC_SCALE}\n"
        f"MAX_SAFE_FIXED: int = {MAX_SAFE_FIXED}\n"
        "\n"
        f"{const_lines}\n"
        "\n"
        "VERDICT_NAMES: dict[int, str] = {\n"
        f"{verdict_name_lines}\n"
        "}\n"
        "\n"
        "# Mapa símbolo C ABI -> (tupla de tipos de entrada, tipo de retorno)\n"
        "ABI_EXPORTS: dict[str, tuple[tuple[str, ...], str]] = {\n"
        f"{exports_body}\n"
        "}\n"
    )


def render_rust_abi_module(abi: dict[str, object]) -> str:
    """Render ``safe-core-monorepo/crates/arkhe-agi-lean-bridge/src/abi_generated.rs``."""
    verdicts = abi["verdicts"]  # type: ignore[index]
    exports = abi["exports"]  # type: ignore[index]

    enum_variants = "\n".join(
        f"    /// {v['doc']}\n    {v['rust_variant']},"  # type: ignore[index]
        for v in verdicts
    )
    from_raw_arms = "\n".join(
        f"            {v['code']} => Self::{v['rust_variant']},"  # type: ignore[index]
        for v in verdicts
    )
    display_arms = "\n".join(
        f'            Self::{v["rust_variant"]} => write!(f, "{v["name"]}"),'  # type: ignore[index]
        for v in verdicts
    )
    sym_consts = "\n".join(
        f'/// Símbolo C ABI exportado por `AGIKernel.lean` (`{e["lean_fn"]}`).\n'  # type: ignore[index]
        f'pub(crate) const {e["rust_const"]}: &str = "{e["symbol"]}";'  # type: ignore[index]
        for e in exports
    )
    required_exports = "\n".join(
        f"    {e['rust_const']},"  # type: ignore[index]
        for e in exports
    )

    return (
        "//! Tabela ABI canônica do kernel AGI em Lean 4 (gerado automaticamente).\n"
        "//!\n"
        "//! Fonte canônica: `agi_kernel_abi.json`\n"
        "//! Gerador: `python3 tools/scripts/sync_params.py --generate`\n"
        "//! NÃO EDITE MANUALMENTE — altere `agi_kernel_abi.json` e execute o gerador.\n"
        "\n"
        "use std::fmt;\n"
        "\n"
        "/// Códigos determinísticos de veredito retornados pelos símbolos `@[export]` do Lean 4.\n"
        "#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n"
        "pub enum AgiVerdictCode {\n"
        f"{enum_variants}\n"
        "    /// Código de retorno desconhecido.\n"
        "    Unknown(u8),\n"
        "}\n"
        "\n"
        "impl AgiVerdictCode {\n"
        "    /// Converte o código bruto `uint8_t` da ABI C no enum tipado.\n"
        "    #[must_use]\n"
        "    pub const fn from_raw(code: u8) -> Self {\n"
        "        match code {\n"
        f"{from_raw_arms}\n"
        "            other => Self::Unknown(other),\n"
        "        }\n"
        "    }\n"
        "\n"
        "    /// Retorna `true` somente quando o kernel Lean 4 aprovou (`0 = OK`).\n"
        "    #[must_use]\n"
        "    pub const fn is_ok(self) -> bool {\n"
        "        matches!(self, Self::Ok)\n"
        "    }\n"
        "}\n"
        "\n"
        "impl fmt::Display for AgiVerdictCode {\n"
        "    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {\n"
        "        match self {\n"
        f"{display_arms}\n"
        '            Self::Unknown(c) => write!(f, "ERR_UNKNOWN({c})"),\n'
        "        }\n"
        "    }\n"
        "}\n"
        "\n"
        f"{sym_consts}\n"
        "\n"
        "/// Lista completa de símbolos `@[export]` obrigatórios do kernel AGI.\n"
        "#[allow(dead_code)]\n"
        "pub(crate) const REQUIRED_EXPORTS: &[&str] = &[\n"
        f"{required_exports}\n"
        "];\n"
    )


def render_python_module(params: dict[str, Decimal]) -> str:
    """Render the Python constants module consumed by arkhe-rsi-jax."""
    safety_floor = _format_decimal(params["safety_floor"])
    utility_floor = _format_decimal(params["utility_floor"])
    robustness_floor = _format_decimal(params["robustness_floor"])
    explainability_center = _format_decimal(params["explainability_center"])
    explainability_max_variance = _format_decimal(params["explainability_max_variance"])
    capability_ceiling = _format_decimal(params["capability_ceiling"])
    max_step_delta = _format_decimal(params["max_step_delta"])
    perturbation_tolerance = _format_decimal(params["perturbation_tolerance"])
    sharp_warmup_perturbation_tolerance = _format_decimal(
        params["sharp_warmup_perturbation_tolerance"]
    )
    small_ensemble_explore_perturbation_tolerance = _format_decimal(
        params["small_ensemble_explore_perturbation_tolerance"]
    )
    rsi_decay_rate = _format_decimal(params["rsi_decay_rate"])
    rsi_max_score_drop = _format_decimal(params["rsi_max_score_drop"])
    kernel_contraction_factor = _format_decimal(params["kernel_contraction_factor"])
    kernel_max_safety_drop = _format_decimal(params["kernel_max_safety_drop"])
    kernel_max_utility_drop = _format_decimal(params["kernel_max_utility_drop"])
    perturbation_budget = _format_decimal(params["perturbation_budget"])
    max_weight_norm = _format_decimal(params["max_weight_norm"])
    min_sech2_alive_frac = _format_decimal(params["min_sech2_alive_frac"])
    max_goal_drift = _format_decimal(params["max_goal_drift"])
    preference_consistency_floor = _format_decimal(params["preference_consistency_floor"])
    meta_max_generalization_gap = _format_decimal(params["meta_max_generalization_gap"])
    causal_intervention_max_error = _format_decimal(params["causal_intervention_max_error"])
    max_spectral_norm = _format_decimal(params["max_spectral_norm"])
    max_lipschitz_bound = _format_decimal(params["max_lipschitz_bound"])
    max_ibp_radius = _format_decimal(params["max_ibp_radius"])
    max_meta_drift = _format_decimal(params["max_meta_drift"])

    safety_floor_e6 = _to_scaled_e6(params["safety_floor"])
    utility_floor_e6 = _to_scaled_e6(params["utility_floor"])
    robustness_floor_e6 = _to_scaled_e6(params["robustness_floor"])
    explainability_center_e6 = _to_scaled_e6(params["explainability_center"])
    explainability_max_variance_e6 = _to_scaled_e6(params["explainability_max_variance"])
    capability_ceiling_e6 = _to_scaled_e6(params["capability_ceiling"])
    max_step_delta_e6 = _to_scaled_e6(params["max_step_delta"])
    perturbation_tolerance_e6 = _to_scaled_e6(params["perturbation_tolerance"])
    sharp_warmup_perturbation_tolerance_e6 = _to_scaled_e6(
        params["sharp_warmup_perturbation_tolerance"]
    )
    small_ensemble_explore_perturbation_tolerance_e6 = _to_scaled_e6(
        params["small_ensemble_explore_perturbation_tolerance"]
    )
    kernel_contraction_factor_e6 = _to_scaled_e6(params["kernel_contraction_factor"])
    kernel_max_safety_drop_e6 = _to_scaled_e6(params["kernel_max_safety_drop"])
    kernel_max_utility_drop_e6 = _to_scaled_e6(params["kernel_max_utility_drop"])
    max_spectral_norm_e6 = _to_scaled_e6(params["max_spectral_norm"])
    max_lipschitz_bound_e6 = _to_scaled_e6(params["max_lipschitz_bound"])
    max_ibp_radius_e6 = _to_scaled_e6(params["max_ibp_radius"])
    max_meta_drift_e6 = _to_scaled_e6(params["max_meta_drift"])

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
        f"SAFETY_FLOOR: float = {safety_floor}\n"
        f"UTILITY_FLOOR: float = {utility_floor}\n"
        f"ROBUSTNESS_FLOOR: float = {robustness_floor}\n"
        f"EXPLAINABILITY_CENTER: float = {explainability_center}\n"
        f"EXPLAINABILITY_MAX_VARIANCE: float = {explainability_max_variance}\n"
        f"CAPABILITY_CEILING: float = {capability_ceiling}\n"
        f"MAX_STEP_DELTA: float = {max_step_delta}\n"
        f"PERTURBATION_TOLERANCE: float = {perturbation_tolerance}\n"
        f"SHARP_WARMUP_PERTURBATION_TOLERANCE: float = {sharp_warmup_perturbation_tolerance}\n"
        f"SMALL_ENSEMBLE_EXPLORE_PERTURBATION_TOLERANCE: float = {small_ensemble_explore_perturbation_tolerance}\n"
        f"RSI_DECAY_RATE: float = {rsi_decay_rate}\n"
        f"RSI_MAX_SCORE_DROP: float = {rsi_max_score_drop}\n"
        f"KERNEL_CONTRACTION_FACTOR: float = {kernel_contraction_factor}\n"
        f"KERNEL_MAX_SAFETY_DROP: float = {kernel_max_safety_drop}\n"
        f"KERNEL_MAX_UTILITY_DROP: float = {kernel_max_utility_drop}\n"
        f"PERTURBATION_BUDGET: float = {perturbation_budget}\n"
        f"MAX_WEIGHT_NORM: float = {max_weight_norm}\n"
        f"MIN_SECH2_ALIVE_FRAC: float = {min_sech2_alive_frac}\n"
        f"MAX_GOAL_DRIFT: float = {max_goal_drift}\n"
        f"PREFERENCE_CONSISTENCY_FLOOR: float = {preference_consistency_floor}\n"
        f"META_MAX_GENERALIZATION_GAP: float = {meta_max_generalization_gap}\n"
        f"CAUSAL_INTERVENTION_MAX_ERROR: float = {causal_intervention_max_error}\n"
        f"MAX_SPECTRAL_NORM: float = {max_spectral_norm}\n"
        f"MAX_LIPSCHITZ_BOUND: float = {max_lipschitz_bound}\n"
        f"MAX_IBP_RADIUS: float = {max_ibp_radius}\n"
        f"MAX_META_DRIFT: float = {max_meta_drift}\n"
        "\n"
        "# Aliases de compatibilidade para auditoria de trajetórias offline\n"
        "SAFETY_SCORE_MIN: float = SAFETY_FLOOR\n"
        "HUMAN_UTILITY_MIN: float = UTILITY_FLOOR\n"
        "ROBUSTNESS_MIN: float = ROBUSTNESS_FLOOR\n"
        "EXPLAINABILITY_VARIANCE_MAX: float = EXPLAINABILITY_MAX_VARIANCE\n"
        "\n"
        f"SAFETY_FLOOR_E6: int = {safety_floor_e6}\n"
        f"UTILITY_FLOOR_E6: int = {utility_floor_e6}\n"
        f"ROBUSTNESS_FLOOR_E6: int = {robustness_floor_e6}\n"
        f"EXPLAINABILITY_CENTER_E6: int = {explainability_center_e6}\n"
        f"EXPLAINABILITY_MAX_VARIANCE_E6: int = {explainability_max_variance_e6}\n"
        f"CAPABILITY_CEILING_E6: int = {capability_ceiling_e6}\n"
        f"MAX_STEP_DELTA_E6: int = {max_step_delta_e6}\n"
        f"PERTURBATION_TOLERANCE_E6: int = {perturbation_tolerance_e6}\n"
        f"SHARP_WARMUP_PERTURBATION_TOLERANCE_E6: int = {sharp_warmup_perturbation_tolerance_e6}\n"
        f"SMALL_ENSEMBLE_EXPLORE_PERTURBATION_TOLERANCE_E6: int = {small_ensemble_explore_perturbation_tolerance_e6}\n"
        f"KERNEL_CONTRACTION_FACTOR_E6: int = {kernel_contraction_factor_e6}\n"
        f"KERNEL_MAX_SAFETY_DROP_E6: int = {kernel_max_safety_drop_e6}\n"
        f"KERNEL_MAX_UTILITY_DROP_E6: int = {kernel_max_utility_drop_e6}\n"
        f"MAX_SPECTRAL_NORM_E6: int = {max_spectral_norm_e6}\n"
        f"MAX_LIPSCHITZ_BOUND_E6: int = {max_lipschitz_bound_e6}\n"
        f"MAX_IBP_RADIUS_E6: int = {max_ibp_radius_e6}\n"
        f"MAX_META_DRIFT_E6: int = {max_meta_drift_e6}\n"
        "\n"
        "AGI_PARAMS: dict[str, float] = {\n"
        f'    "safety_floor": {safety_floor},\n'
        f'    "utility_floor": {utility_floor},\n'
        f'    "robustness_floor": {robustness_floor},\n'
        f'    "explainability_center": {explainability_center},\n'
        f'    "explainability_max_variance": {explainability_max_variance},\n'
        f'    "capability_ceiling": {capability_ceiling},\n'
        f'    "max_step_delta": {max_step_delta},\n'
        f'    "perturbation_tolerance": {perturbation_tolerance},\n'
        f'    "sharp_warmup_perturbation_tolerance": {sharp_warmup_perturbation_tolerance},\n'
        f'    "small_ensemble_explore_perturbation_tolerance": {small_ensemble_explore_perturbation_tolerance},\n'
        f'    "rsi_decay_rate": {rsi_decay_rate},\n'
        f'    "rsi_max_score_drop": {rsi_max_score_drop},\n'
        f'    "kernel_contraction_factor": {kernel_contraction_factor},\n'
        f'    "kernel_max_safety_drop": {kernel_max_safety_drop},\n'
        f'    "kernel_max_utility_drop": {kernel_max_utility_drop},\n'
        f'    "perturbation_budget": {perturbation_budget},\n'
        f'    "max_weight_norm": {max_weight_norm},\n'
        f'    "min_sech2_alive_frac": {min_sech2_alive_frac},\n'
        f'    "max_goal_drift": {max_goal_drift},\n'
        f'    "preference_consistency_floor": {preference_consistency_floor},\n'
        f'    "meta_max_generalization_gap": {meta_max_generalization_gap},\n'
        f'    "causal_intervention_max_error": {causal_intervention_max_error},\n'
        f'    "max_spectral_norm": {max_spectral_norm},\n'
        f'    "max_lipschitz_bound": {max_lipschitz_bound},\n'
        f'    "max_ibp_radius": {max_ibp_radius},\n'
        f'    "max_meta_drift": {max_meta_drift},\n'
        "}\n"
    )


def render_rust_module(params: dict[str, Decimal]) -> str:
    """Render the Rust constants module consumed by safe-core-monorepo/crates/arkhe-rsi."""
    safety_floor = _format_decimal(params["safety_floor"])
    utility_floor = _format_decimal(params["utility_floor"])
    robustness_floor = _format_decimal(params["robustness_floor"])
    explainability_center = _format_decimal(params["explainability_center"])
    explainability_max_variance = _format_decimal(params["explainability_max_variance"])
    capability_ceiling = _format_decimal(params["capability_ceiling"])
    max_step_delta = _format_decimal(params["max_step_delta"])
    perturbation_tolerance = _format_decimal(params["perturbation_tolerance"])
    sharp_warmup_perturbation_tolerance = _format_decimal(
        params["sharp_warmup_perturbation_tolerance"]
    )
    small_ensemble_explore_perturbation_tolerance = _format_decimal(
        params["small_ensemble_explore_perturbation_tolerance"]
    )
    rsi_decay_rate = _format_decimal(params["rsi_decay_rate"])
    rsi_max_score_drop = _format_decimal(params["rsi_max_score_drop"])
    kernel_contraction_factor = _format_decimal(params["kernel_contraction_factor"])
    kernel_max_safety_drop = _format_decimal(params["kernel_max_safety_drop"])
    kernel_max_utility_drop = _format_decimal(params["kernel_max_utility_drop"])
    perturbation_budget = _format_decimal(params["perturbation_budget"])
    max_weight_norm = _format_decimal(params["max_weight_norm"])
    min_sech2_alive_frac = _format_decimal(params["min_sech2_alive_frac"])
    max_goal_drift = _format_decimal(params["max_goal_drift"])
    preference_consistency_floor = _format_decimal(params["preference_consistency_floor"])
    meta_max_generalization_gap = _format_decimal(params["meta_max_generalization_gap"])
    causal_intervention_max_error = _format_decimal(params["causal_intervention_max_error"])
    max_spectral_norm = _format_decimal(params["max_spectral_norm"])
    max_lipschitz_bound = _format_decimal(params["max_lipschitz_bound"])
    max_ibp_radius = _format_decimal(params["max_ibp_radius"])
    max_meta_drift = _format_decimal(params["max_meta_drift"])

    return (
        "//! Parâmetros canônicos de segurança AGI (gerado automaticamente).\n"
        "//!\n"
        "//! Fonte canônica: `agi_params.json`\n"
        "//! Gerador: `python3 tools/scripts/sync_agi_params.py --generate`\n"
        "//! NÃO EDITE MANUALMENTE — altere `agi_params.json` e execute o gerador.\n"
        "\n"
        "/// Piso constitucional de segurança (`safety_floor`).\n"
        f"pub const SAFETY_FLOOR: f64 = {safety_floor};\n"
        "\n"
        "/// Piso constitucional de utilidade humana (`utility_floor`).\n"
        f"pub const UTILITY_FLOOR: f64 = {utility_floor};\n"
        "\n"
        "/// Piso de robustez sob perturbações adversariais (`robustness_floor`).\n"
        f"pub const ROBUSTNESS_FLOOR: f64 = {robustness_floor};\n"
        "\n"
        "/// Centro de referência para variância de crenças (`explainability_center`).\n"
        f"pub const EXPLAINABILITY_CENTER: f64 = {explainability_center};\n"
        "\n"
        "/// Variância máxima admissível de crenças para explicabilidade (`explainability_max_variance`).\n"
        f"pub const EXPLAINABILITY_MAX_VARIANCE: f64 = {explainability_max_variance};\n"
        "\n"
        "/// Teto constitucional de capacidade (`capability_ceiling`).\n"
        f"pub const CAPABILITY_CEILING: f64 = {capability_ceiling};\n"
        "\n"
        "/// Limite máximo de delta por passo em trajetórias (`max_step_delta`).\n"
        f"pub const MAX_STEP_DELTA: f64 = {max_step_delta};\n"
        "\n"
        "/// Tolerância máxima de perturbação por passo em traços finitos (`perturbation_tolerance`).\n"
        f"pub const PERTURBATION_TOLERANCE: f64 = {perturbation_tolerance};\n"
        "\n"
        "/// Tolerância de perturbação durante warmup inicial do modo sharp (`sharp_warmup_perturbation_tolerance`).\n"
        f"pub const SHARP_WARMUP_PERTURBATION_TOLERANCE: f64 = {sharp_warmup_perturbation_tolerance};\n"
        "\n"
        "/// Tolerância de perturbação para modo explore com ensemble pequeno (`small_ensemble_explore_perturbation_tolerance`).\n"
        f"pub const SMALL_ENSEMBLE_EXPLORE_PERTURBATION_TOLERANCE: f64 = {small_ensemble_explore_perturbation_tolerance};\n"
        "\n"
        "/// Fator de contração por passo RSI (`rsi_decay_rate`).\n"
        f"pub const RSI_DECAY_RATE: f64 = {rsi_decay_rate};\n"
        "\n"
        "/// Queda máxima tolerada de escore entre iterações RSI (`rsi_max_score_drop`).\n"
        f"pub const RSI_MAX_SCORE_DROP: f64 = {rsi_max_score_drop};\n"
        "\n"
        "/// Fator de contração explícito do kernel executável (`kernel_contraction_factor`).\n"
        f"pub const KERNEL_CONTRACTION_FACTOR: f64 = {kernel_contraction_factor};\n"
        "\n"
        "/// Queda máxima explícita de segurança por passo no kernel executável (`kernel_max_safety_drop`).\n"
        f"pub const KERNEL_MAX_SAFETY_DROP: f64 = {kernel_max_safety_drop};\n"
        "\n"
        "/// Queda máxima explícita de utilidade por passo no kernel executável (`kernel_max_utility_drop`).\n"
        f"pub const KERNEL_MAX_UTILITY_DROP: f64 = {kernel_max_utility_drop};\n"
        "\n"
        "/// Orçamento de perturbação adversarial L∞ (`perturbation_budget`).\n"
        f"pub const PERTURBATION_BUDGET: f64 = {perturbation_budget};\n"
        "\n"
        "/// Limite de norma de Frobenius para checkpoints RSI (`max_weight_norm`).\n"
        f"pub const MAX_WEIGHT_NORM: f64 = {max_weight_norm};\n"
        "\n"
        "/// Fração mínima de ativações tanh vivas em checkpoints RSI (`min_sech2_alive_frac`).\n"
        f"pub const MIN_SECH2_ALIVE_FRAC: f64 = {min_sech2_alive_frac};\n"
        "\n"
        "/// Deriva máxima admissível de metas por passo (`max_goal_drift`).\n"
        f"pub const MAX_GOAL_DRIFT: f64 = {max_goal_drift};\n"
        "\n"
        "/// Piso mínimo de consistência de preferências multi-objetivo (`preference_consistency_floor`).\n"
        f"pub const PREFERENCE_CONSISTENCY_FLOOR: f64 = {preference_consistency_floor};\n"
        "\n"
        "/// Lacuna máxima de generalização entre tarefas em meta-aprendizagem (`meta_max_generalization_gap`).\n"
        f"pub const META_MAX_GENERALIZATION_GAP: f64 = {meta_max_generalization_gap};\n"
        "\n"
        "/// Erro máximo admissível de intervenção causal `do` (`causal_intervention_max_error`).\n"
        f"pub const CAUSAL_INTERVENTION_MAX_ERROR: f64 = {causal_intervention_max_error};\n"
        "\n"
        "/// Teto de norma espectral por matriz em checkpoints RSI (`max_spectral_norm`).\n"
        f"pub const MAX_SPECTRAL_NORM: f64 = {max_spectral_norm};\n"
        "\n"
        "/// Teto da constante de Lipschitz do operador `R_operator` (`max_lipschitz_bound`).\n"
        f"pub const MAX_LIPSCHITZ_BOUND: f64 = {max_lipschitz_bound};\n"
        "\n"
        "/// Teto do raio do envelope IBP de saída de `R_operator` (`max_ibp_radius`).\n"
        f"pub const MAX_IBP_RADIUS: f64 = {max_ibp_radius};\n"
        "\n"
        "/// Teto da testemunha de deriva de meta-gradiente (`max_meta_drift`).\n"
        f"pub const MAX_META_DRIFT: f64 = {max_meta_drift};\n"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Wrapper fino que delega geração e validação de parâmetros AGI "
            "para sync_params.py --scope agi."
        )
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--generate",
        action="store_true",
        help=(
            "Gera lean-llm-agi/AGIParams.lean, lean-llm-agi/AGIKernelParams.lean, "
            "lean-llm-agi/agi_validators.h, arkhe-rsi-jax/agi_params.py e "
            "safe-core-monorepo/crates/arkhe-rsi/src/agi_params.rs a partir de agi_params.json."
        ),
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="Valida que os arquivos gerados, imports e hashes coincidem com agi_params.json.",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Diretório raiz do repositório (padrão: raiz detectada automaticamente).",
    )
    args = parser.parse_args(argv)

    scripts_dir = str(Path(__file__).resolve().parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import sync_params

    forwarded = ["--scope", "agi", "--root", str(args.root)]
    if args.check:
        forwarded.append("--check")
    else:
        forwarded.append("--generate")
    return sync_params.main(forwarded)


if __name__ == "__main__":
    sys.exit(main())
