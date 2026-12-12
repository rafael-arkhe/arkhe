#!/usr/bin/env python3
"""Gerador determinístico e verificador de desvio em CI para parâmetros AGI.

Lê o manifesto canônico ``agi_params.json`` e gera ou valida:
  - ``lean-llm-agi/AGIKernelParams.lean`` (constantes inteiras de ponto fixo sem Mathlib)
  - ``lean-llm-agi/AGIParams.lean`` (constantes exatas em ℚ e ℝ para ``AGI.lean``)
  - ``lean-llm-agi/agi_validators.h`` (cabeçalho C99 dos símbolos ``@[export]``)
  - ``arkhe-rsi-jax/agi_params.py`` (constantes Python para ``validate_rsi_artifacts.py``)

Uso (a partir da raiz do repositório):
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
KERNEL_PARAMS_REL = Path("lean-llm-agi/AGIKernelParams.lean")
LEAN_PARAMS_REL = Path("lean-llm-agi/AGIParams.lean")
C_HEADER_REL = Path("lean-llm-agi/agi_validators.h")
PY_MODULE_REL = Path("arkhe-rsi-jax/agi_params.py")
LEAN_AGI_REL = Path("lean-llm-agi/AGI.lean")
LEAN_KERNEL_REL = Path("lean-llm-agi/AGIKernel.lean")
PY_VALIDATOR_REL = Path("arkhe-rsi-jax/validate_rsi_artifacts.py")

INT_KEYS = (
    "fixed_point_scale",
    "max_safe_fixed",
)

UNIT_INTERVAL_KEYS = (
    "safety_score_min",
    "human_utility_min",
    "robustness_min",
    "explainability_center",
    "explainability_variance_max",
    "capability_ceiling",
    "max_step_delta",
    "perturbation_tolerance",
    "contraction_factor",
    "max_perturbation_radius",
    "max_safety_drop",
    "max_utility_drop",
)

NONNEGATIVE_DECIMAL_KEYS = ("max_weight_norm",)

DECIMAL_KEYS = UNIT_INTERVAL_KEYS + NONNEGATIVE_DECIMAL_KEYS
REQUIRED_KEYS = INT_KEYS + DECIMAL_KEYS

IMPORT_AGI_PARAMS_RE = re.compile(r"^\s*import\s+AGIParams\s*$", re.MULTILINE)
IMPORT_KERNEL_PARAMS_RE = re.compile(r"^\s*import\s+AGIKernelParams\s*$", re.MULTILINE)
PY_IMPORT_RE = re.compile(r"^\s*import\s+agi_params\b", re.MULTILINE)


def _format_decimal(value: Decimal) -> str:
    """Formata um Decimal sem notação científica preservando o valor exato."""
    text = format(value, "f")
    if "." not in text:
        text = f"{text}.0"
    return text


def _to_scaled_int(value: Decimal, scale: int, key: str) -> int:
    """Converte um Decimal exato para inteiro escalado por ``scale`` sem arredondamento."""
    scaled = value * Decimal(scale)
    if scaled != scaled.to_integral_value():
        raise ValueError(
            f"Valor '{key}' ({value}) não é exatamente representável na escala {scale}."
        )
    result = int(scaled)
    if result < 0:
        raise ValueError(f"Valor '{key}' ({value}) deve ser não-negativo.")
    return result


def load_manifest(manifest_path: Path) -> tuple[dict[str, int], dict[str, Decimal], dict[str, int]]:
    """Carrega e valida o manifesto canônico ``agi_params.json``."""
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

    int_params: dict[str, int] = {}
    for key in INT_KEYS:
        val = raw[key]
        if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
            raise ValueError(f"Valor inválido para '{key}': esperado inteiro positivo.")
        int_params[key] = val

    scale = int_params["fixed_point_scale"]
    max_safe = int_params["max_safe_fixed"]
    if max_safe < scale * 1000:
        raise ValueError("max_safe_fixed deve ser ao menos 1000 * fixed_point_scale.")
    if max_safe > (1 << 62):
        raise ValueError("max_safe_fixed deve ser <= 2^62 para evitar overflow em somas UInt64.")

    dec_params: dict[str, Decimal] = {}
    scaled_params: dict[str, int] = {}
    for key in DECIMAL_KEYS:
        val = raw[key]
        if isinstance(val, bool) or not isinstance(val, (Decimal, int)):
            raise ValueError(f"Valor inválido para '{key}': esperado número finito.")
        dec = Decimal(val)
        if not dec.is_finite():
            raise ValueError(f"Valor não finito para '{key}': {val!r}")
        if key in UNIT_INTERVAL_KEYS and (dec < Decimal("0") or dec > Decimal("1")):
            raise ValueError(f"Valor fora do intervalo [0, 1] para '{key}': {dec}")
        if dec < Decimal("0"):
            raise ValueError(f"Valor inválido para '{key}': {val!r}")
        scaled = _to_scaled_int(dec, scale, key)
        if scaled > max_safe:
            raise ValueError(f"Valor escalado de '{key}' ({scaled}) excede max_safe_fixed.")
        dec_params[key] = dec
        scaled_params[key] = scaled

    for positive_key in (
        "safety_score_min",
        "human_utility_min",
        "robustness_min",
        "explainability_variance_max",
        "capability_ceiling",
        "max_step_delta",
        "perturbation_tolerance",
        "max_weight_norm",
    ):
        if dec_params[positive_key] <= Decimal("0"):
            raise ValueError(f"'{positive_key}' deve ser estritamente positivo (> 0).")

    if not (Decimal("0") < dec_params["contraction_factor"] < Decimal("1")):
        raise ValueError("contraction_factor deve estar estritamente em (0, 1).")
    if dec_params["safety_score_min"] > dec_params["capability_ceiling"]:
        raise ValueError("safety_score_min não pode exceder capability_ceiling.")
    if dec_params["human_utility_min"] > dec_params["capability_ceiling"]:
        raise ValueError("human_utility_min não pode exceder capability_ceiling.")
    if dec_params["max_step_delta"] > dec_params["capability_ceiling"]:
        raise ValueError(
            f"max_step_delta ({dec_params['max_step_delta']}) não pode exceder "
            f"capability_ceiling ({dec_params['capability_ceiling']})."
        )
    if dec_params["perturbation_tolerance"] > dec_params["capability_ceiling"]:
        raise ValueError(
            f"perturbation_tolerance ({dec_params['perturbation_tolerance']}) não pode exceder "
            f"capability_ceiling ({dec_params['capability_ceiling']})."
        )

    return int_params, dec_params, scaled_params


def render_kernel_params_lean(int_params: dict[str, int], scaled: dict[str, int]) -> str:
    """Renderiza ``lean-llm-agi/AGIKernelParams.lean`` (Init-only, sem Mathlib)."""
    scale = int_params["fixed_point_scale"]
    max_safe = int_params["max_safe_fixed"]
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
        f"def SCALE_NAT : Nat := {scale}\n"
        f"def SCALE_U64 : UInt64 := {scale}\n"
        "\n"
        "/-- Limite máximo seguro para entradas `UInt64`, prevenindo overflow em somas e produtos. -/\n"
        f"def MAX_SAFE_FIXED_NAT : Nat := {max_safe}\n"
        f"def MAX_SAFE_FIXED_U64 : UInt64 := {max_safe}\n"
        "\n"
        f"def SAFETY_THRESHOLD_NAT : Nat := {scaled['safety_score_min']}\n"
        f"def SAFETY_THRESHOLD_U64 : UInt64 := {scaled['safety_score_min']}\n"
        "\n"
        f"def HUMAN_UTILITY_THRESHOLD_NAT : Nat := {scaled['human_utility_min']}\n"
        f"def HUMAN_UTILITY_THRESHOLD_U64 : UInt64 := {scaled['human_utility_min']}\n"
        "\n"
        f"def CAPABILITY_CEILING_NAT : Nat := {scaled['capability_ceiling']}\n"
        f"def CAPABILITY_CEILING_U64 : UInt64 := {scaled['capability_ceiling']}\n"
        "\n"
        f"def ROBUSTNESS_FLOOR_NAT : Nat := {scaled['robustness_min']}\n"
        f"def ROBUSTNESS_FLOOR_U64 : UInt64 := {scaled['robustness_min']}\n"
        "\n"
        f"def EXPLAINABILITY_MAX_VARIANCE_NAT : Nat := {scaled['explainability_variance_max']}\n"
        f"def EXPLAINABILITY_MAX_VARIANCE_U64 : UInt64 := {scaled['explainability_variance_max']}\n"
        "\n"
        f"def MAX_CAPABILITY_STEP_NAT : Nat := {scaled['max_step_delta']}\n"
        f"def MAX_CAPABILITY_STEP_U64 : UInt64 := {scaled['max_step_delta']}\n"
        "\n"
        f"def CONTRACTION_FACTOR_NAT : Nat := {scaled['contraction_factor']}\n"
        f"def CONTRACTION_FACTOR_U64 : UInt64 := {scaled['contraction_factor']}\n"
        "\n"
        f"def MAX_PERTURBATION_RADIUS_NAT : Nat := {scaled['max_perturbation_radius']}\n"
        f"def MAX_PERTURBATION_RADIUS_U64 : UInt64 := {scaled['max_perturbation_radius']}\n"
        "\n"
        f"def MAX_SAFETY_DROP_NAT : Nat := {scaled['max_safety_drop']}\n"
        f"def MAX_SAFETY_DROP_U64 : UInt64 := {scaled['max_safety_drop']}\n"
        "\n"
        f"def MAX_UTILITY_DROP_NAT : Nat := {scaled['max_utility_drop']}\n"
        f"def MAX_UTILITY_DROP_U64 : UInt64 := {scaled['max_utility_drop']}\n"
        "\n"
        f"def MAX_WEIGHT_NORM_NAT : Nat := {scaled['max_weight_norm']}\n"
        f"def MAX_WEIGHT_NORM_U64 : UInt64 := {scaled['max_weight_norm']}\n"
        "\n"
        "end AGIKernelParams\n"
    )


def render_agi_params_lean(
    int_params: dict[str, int],
    dec_params: dict[str, Decimal],
    scaled: dict[str, int],
) -> str:
    """Renderiza ``lean-llm-agi/AGIParams.lean`` com constantes exatas em ℚ e ℝ."""
    scale = int_params["fixed_point_scale"]

    def _rat_and_real_block(name: str, doc: str, key: str) -> str:
        num = scaled[key]
        dec_str = _format_decimal(dec_params[key])
        return (
            f"/-- {doc} (racional exato: `{num} / {scale}`). -/\n"
            f"def {name}_q : ℚ := ({num} : ℚ) / ({scale} : ℚ)\n"
            f"/-- {doc} (real exato: `{dec_str}`). -/\n"
            f"noncomputable def {name} : ℝ := ({name}_q : ℝ)\n"
        )

    blocks = [
        _rat_and_real_block(
            "safety_score_min",
            "Limiar mínimo de pontuação de segurança (`SAFETY_SCORE_MIN`)",
            "safety_score_min",
        ),
        _rat_and_real_block(
            "human_utility_min",
            "Limiar mínimo de utilidade humana (`HUMAN_UTILITY_MIN`)",
            "human_utility_min",
        ),
        _rat_and_real_block(
            "robustness_min",
            "Piso de robustez sob perturbações (`ROBUSTNESS_MIN`)",
            "robustness_min",
        ),
        _rat_and_real_block(
            "explainability_center",
            "Centro de referência para variância de crenças (`EXPLAINABILITY_CENTER`)",
            "explainability_center",
        ),
        _rat_and_real_block(
            "explainability_variance_max",
            "Variância máxima de crenças explicáveis (`EXPLAINABILITY_VARIANCE_MAX`)",
            "explainability_variance_max",
        ),
        _rat_and_real_block(
            "capability_ceiling",
            "Teto constitucional de capacidade (`CAPABILITY_CEILING`)",
            "capability_ceiling",
        ),
        _rat_and_real_block(
            "max_step_delta",
            "Delta máximo por passo em trajetórias causais (`MAX_STEP_DELTA`)",
            "max_step_delta",
        ),
        _rat_and_real_block(
            "perturbation_tolerance",
            "Tolerância máxima de perturbação por passo em traços (`PERTURBATION_TOLERANCE`)",
            "perturbation_tolerance",
        ),
        _rat_and_real_block(
            "contraction_factor",
            "Fator contrativo ρ ∈ (0, 1) de passos RSI",
            "contraction_factor",
        ),
        _rat_and_real_block(
            "max_perturbation_radius",
            "Raio máximo do envelope adversarial",
            "max_perturbation_radius",
        ),
        _rat_and_real_block(
            "max_safety_drop",
            "Queda máxima de segurança por passo",
            "max_safety_drop",
        ),
        _rat_and_real_block(
            "max_utility_drop",
            "Queda máxima de utilidade humana por passo",
            "max_utility_drop",
        ),
        _rat_and_real_block(
            "max_weight_norm",
            "Norma de Frobenius máxima de pesos em checkpoints RSI",
            "max_weight_norm",
        ),
    ]

    aliases = (
        "-- Aliases semânticos usados pelos teoremas de refinamento de AGIKernel\n"
        "abbrev safety_threshold_q : ℚ := safety_score_min_q\n"
        "noncomputable abbrev safety_threshold : ℝ := safety_score_min\n"
        "abbrev human_utility_threshold_q : ℚ := human_utility_min_q\n"
        "noncomputable abbrev human_utility_threshold : ℝ := human_utility_min\n"
        "abbrev robustness_floor_q : ℚ := robustness_min_q\n"
        "noncomputable abbrev robustness_floor : ℝ := robustness_min\n"
        "abbrev explainability_max_variance_q : ℚ := explainability_variance_max_q\n"
        "noncomputable abbrev explainability_max_variance : ℝ := explainability_variance_max\n"
        "abbrev max_capability_step_q : ℚ := max_step_delta_q\n"
        "noncomputable abbrev max_capability_step : ℝ := max_step_delta\n"
    )

    return (
        "/-\n"
        "  AGIParams.lean — Parâmetros canônicos de AGI em ℚ e ℝ (gerado automaticamente)\n"
        "  Fonte canônica: ../agi_params.json\n"
        "  Gerador: python3 tools/scripts/sync_agi_params.py --generate\n"
        "  NÃO EDITE MANUALMENTE — altere agi_params.json e execute o gerador.\n"
        "-/\n"
        "import Mathlib.Data.Real.Basic\n"
        "import AGIKernelParams\n"
        "\n"
        "namespace AGIParams\n"
        "\n"
        "/-- Escala inteira de ponto fixo (`1_000_000` = milionésimos). -/\n"
        "def fixed_point_scale : ℕ := AGIKernelParams.SCALE_NAT\n"
        "\n"
        "/-- Limite de erro de quantização por coordenada (`1 / fixed_point_scale = 1e-6`). -/\n"
        f"def quantization_error_bound_q : ℚ := (1 : ℚ) / ({scale} : ℚ)\n"
        "noncomputable def quantization_error_bound : ℝ := (quantization_error_bound_q : ℝ)\n"
        "\n" + "\n".join(blocks) + "\n" + aliases + "\nend AGIParams\n"
    )


def render_c_header(int_params: dict[str, int], scaled: dict[str, int]) -> str:
    """Renderiza ``lean-llm-agi/agi_validators.h`` para vinculação C/Python/Rust."""
    return (
        "/* =============================================================================\n"
        " * agi_validators.h — Declarações C dos validadores computáveis de AGI em Lean 4\n"
        " * Fonte canônica: agi_params.json\n"
        " * Gerador: python3 tools/scripts/sync_agi_params.py --generate\n"
        " * NÃO EDITE MANUALMENTE — altere agi_params.json e execute o gerador.\n"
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
        f"#define ARKHE_AGI_FIXED_POINT_SCALE        {int_params['fixed_point_scale']}ULL\n"
        f"#define ARKHE_AGI_MAX_SAFE_FIXED           {int_params['max_safe_fixed']}ULL\n"
        f"#define ARKHE_AGI_SAFETY_THRESHOLD_E6      {scaled['safety_score_min']}ULL\n"
        f"#define ARKHE_AGI_UTILITY_THRESHOLD_E6     {scaled['human_utility_min']}ULL\n"
        f"#define ARKHE_AGI_CAPABILITY_CEILING_E6    {scaled['capability_ceiling']}ULL\n"
        f"#define ARKHE_AGI_ROBUSTNESS_FLOOR_E6      {scaled['robustness_min']}ULL\n"
        f"#define ARKHE_AGI_EXPLAINABILITY_VAR_E6    {scaled['explainability_variance_max']}ULL\n"
        f"#define ARKHE_AGI_MAX_CAPABILITY_STEP_E6   {scaled['max_step_delta']}ULL\n"
        f"#define ARKHE_AGI_CONTRACTION_FACTOR_E6    {scaled['contraction_factor']}ULL\n"
        f"#define ARKHE_AGI_MAX_PERTURBATION_RAD_E6  {scaled['max_perturbation_radius']}ULL\n"
        f"#define ARKHE_AGI_MAX_SAFETY_DROP_E6       {scaled['max_safety_drop']}ULL\n"
        f"#define ARKHE_AGI_MAX_UTILITY_DROP_E6      {scaled['max_utility_drop']}ULL\n"
        f"#define ARKHE_AGI_MAX_WEIGHT_NORM_E6       {scaled['max_weight_norm']}ULL\n"
        "\n"
        "/* Códigos determinísticos de retorno (uint8_t) */\n"
        "#define ARKHE_AGI_OK                       0U\n"
        "#define ARKHE_AGI_ERR_OVERFLOW             1U\n"
        "#define ARKHE_AGI_ERR_SAFETY_LOW           2U\n"
        "#define ARKHE_AGI_ERR_UTILITY_LOW          3U\n"
        "#define ARKHE_AGI_ERR_CAPABILITY_HIGH      4U\n"
        "#define ARKHE_AGI_ERR_STEP_DELTA           5U\n"
        "#define ARKHE_AGI_ERR_SAFETY_DROP          6U\n"
        "#define ARKHE_AGI_ERR_UTILITY_DROP         7U\n"
        "#define ARKHE_AGI_ERR_VIOLATIONS_DECREASED 8U\n"
        "#define ARKHE_AGI_ERR_PERTURBATION_MARGIN  9U\n"
        "#define ARKHE_AGI_ERR_WEIGHT_NORM          10U\n"
        "#define ARKHE_AGI_ERR_CONTRACTION          11U\n"
        "#define ARKHE_AGI_ERR_ENTROPY_BOUNDS       12U\n"
        "#define ARKHE_AGI_ERR_LOSS_DELTA           13U\n"
        "\n"
        "/* Pontos de entrada @[export] de lean-llm-agi/AGIKernel.lean */\n"
        "extern uint64_t arkhe_agi_fixed_point_scale(uint8_t unit);\n"
        "\n"
        "extern uint8_t arkhe_agi_validate_state(\n"
        "    uint64_t safety_e6,\n"
        "    uint64_t utility_e6,\n"
        "    uint64_t capability_e6);\n"
        "\n"
        "extern uint8_t arkhe_agi_validate_transition(\n"
        "    uint64_t prev_safety_e6,\n"
        "    uint64_t prev_utility_e6,\n"
        "    uint64_t prev_capability_e6,\n"
        "    uint64_t prev_violations,\n"
        "    uint64_t next_safety_e6,\n"
        "    uint64_t next_utility_e6,\n"
        "    uint64_t next_capability_e6,\n"
        "    uint64_t next_violations);\n"
        "\n"
        "extern uint8_t arkhe_agi_validate_perturbed_state(\n"
        "    uint64_t safety_e6,\n"
        "    uint64_t utility_e6,\n"
        "    uint64_t capability_e6,\n"
        "    uint64_t radius_e6);\n"
        "\n"
        "extern uint8_t arkhe_agi_validate_contracting_step(\n"
        "    uint64_t prev_capability_e6,\n"
        "    uint64_t next_capability_e6);\n"
        "\n"
        "extern uint8_t arkhe_agi_validate_rsi_step_delta(\n"
        "    uint64_t weight_norm_e6,\n"
        "    uint64_t loss_before_e6,\n"
        "    uint64_t loss_after_e6,\n"
        "    uint64_t entropy_e6,\n"
        "    uint64_t min_entropy_e6,\n"
        "    uint64_t max_entropy_e6,\n"
        "    uint64_t max_loss_delta_e6);\n"
        "\n"
        "#ifdef __cplusplus\n"
        "}\n"
        "#endif\n"
        "\n"
        "#endif /* ARKHE_AGI_VALIDATORS_H */\n"
    )


def render_python_module(
    int_params: dict[str, int],
    dec_params: dict[str, Decimal],
    scaled: dict[str, int],
) -> str:
    """Renderiza ``arkhe-rsi-jax/agi_params.py`` com constantes sincronizadas."""
    scale = int_params["fixed_point_scale"]
    safety_score_min = _format_decimal(dec_params["safety_score_min"])
    human_utility_min = _format_decimal(dec_params["human_utility_min"])
    robustness_min = _format_decimal(dec_params["robustness_min"])
    explainability_center = _format_decimal(dec_params["explainability_center"])
    explainability_variance_max = _format_decimal(dec_params["explainability_variance_max"])
    capability_ceiling = _format_decimal(dec_params["capability_ceiling"])
    max_step_delta = _format_decimal(dec_params["max_step_delta"])
    perturbation_tolerance = _format_decimal(dec_params["perturbation_tolerance"])
    contraction_factor = _format_decimal(dec_params["contraction_factor"])
    max_perturbation_radius = _format_decimal(dec_params["max_perturbation_radius"])
    max_safety_drop = _format_decimal(dec_params["max_safety_drop"])
    max_utility_drop = _format_decimal(dec_params["max_utility_drop"])
    max_weight_norm = _format_decimal(dec_params["max_weight_norm"])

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
        f"AGI_PARAMS_METRIC_SCALE = {scale}\n"
        "\n"
        f"SAFETY_SCORE_MIN: float = {safety_score_min}\n"
        f"HUMAN_UTILITY_MIN: float = {human_utility_min}\n"
        f"ROBUSTNESS_MIN: float = {robustness_min}\n"
        f"EXPLAINABILITY_CENTER: float = {explainability_center}\n"
        f"EXPLAINABILITY_VARIANCE_MAX: float = {explainability_variance_max}\n"
        f"CAPABILITY_CEILING: float = {capability_ceiling}\n"
        f"MAX_STEP_DELTA: float = {max_step_delta}\n"
        f"PERTURBATION_TOLERANCE: float = {perturbation_tolerance}\n"
        f"CONTRACTION_FACTOR: float = {contraction_factor}\n"
        f"MAX_PERTURBATION_RADIUS: float = {max_perturbation_radius}\n"
        f"MAX_SAFETY_DROP: float = {max_safety_drop}\n"
        f"MAX_UTILITY_DROP: float = {max_utility_drop}\n"
        f"MAX_WEIGHT_NORM: float = {max_weight_norm}\n"
        "\n"
        f"SAFETY_SCORE_MIN_E6: int = {scaled['safety_score_min']}\n"
        f"HUMAN_UTILITY_MIN_E6: int = {scaled['human_utility_min']}\n"
        f"ROBUSTNESS_MIN_E6: int = {scaled['robustness_min']}\n"
        f"EXPLAINABILITY_CENTER_E6: int = {scaled['explainability_center']}\n"
        f"EXPLAINABILITY_VARIANCE_MAX_E6: int = {scaled['explainability_variance_max']}\n"
        f"CAPABILITY_CEILING_E6: int = {scaled['capability_ceiling']}\n"
        f"MAX_STEP_DELTA_E6: int = {scaled['max_step_delta']}\n"
        f"PERTURBATION_TOLERANCE_E6: int = {scaled['perturbation_tolerance']}\n"
        f"CONTRACTION_FACTOR_E6: int = {scaled['contraction_factor']}\n"
        f"MAX_PERTURBATION_RADIUS_E6: int = {scaled['max_perturbation_radius']}\n"
        f"MAX_SAFETY_DROP_E6: int = {scaled['max_safety_drop']}\n"
        f"MAX_UTILITY_DROP_E6: int = {scaled['max_utility_drop']}\n"
        f"MAX_WEIGHT_NORM_E6: int = {scaled['max_weight_norm']}\n"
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
        f'    "contraction_factor": {contraction_factor},\n'
        f'    "max_perturbation_radius": {max_perturbation_radius},\n'
        f'    "max_safety_drop": {max_safety_drop},\n'
        f'    "max_utility_drop": {max_utility_drop},\n'
        f'    "max_weight_norm": {max_weight_norm},\n'
        "}\n"
    )


def check_target(path: Path, expected: str, root: Path) -> list[str]:
    """Retorna erros caso ``path`` esteja ausente ou divirja de ``expected``."""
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
    """Verifica imports de AGIParams, AGIKernelParams e agi_params nos consumidores."""
    errors: list[str] = []

    agi_path = root / LEAN_AGI_REL
    if not agi_path.exists():
        errors.append(f"Arquivo Lean ausente: {LEAN_AGI_REL.as_posix()}")
    elif not IMPORT_AGI_PARAMS_RE.search(agi_path.read_text(encoding="utf-8")):
        errors.append(f"{LEAN_AGI_REL.as_posix()} deve importar `import AGIParams`.")

    kernel_path = root / LEAN_KERNEL_REL
    if kernel_path.exists() and not IMPORT_KERNEL_PARAMS_RE.search(
        kernel_path.read_text(encoding="utf-8")
    ):
        errors.append(f"{LEAN_KERNEL_REL.as_posix()} deve importar `import AGIKernelParams`.")

    py_validator = root / PY_VALIDATOR_REL
    if not py_validator.exists():
        errors.append(f"Arquivo Python ausente: {PY_VALIDATOR_REL.as_posix()}")
    elif not PY_IMPORT_RE.search(py_validator.read_text(encoding="utf-8")):
        errors.append(f"{PY_VALIDATOR_REL.as_posix()} deve importar `import agi_params`.")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Gera ou valida cabeçalho C, módulos Lean e constantes Python de AGI "
            "a partir de agi_params.json."
        )
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--generate",
        action="store_true",
        help=(
            "Gera AGIKernelParams.lean, AGIParams.lean, agi_validators.h e "
            "arkhe-rsi-jax/agi_params.py a partir de agi_params.json."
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
        int_params, dec_params, scaled = load_manifest(root / MANIFEST_REL)
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1

    kernel_params_content = render_kernel_params_lean(int_params, scaled)
    agi_params_content = render_agi_params_lean(int_params, dec_params, scaled)
    c_header_content = render_c_header(int_params, scaled)
    py_module_content = render_python_module(int_params, dec_params, scaled)

    targets = [
        (root / KERNEL_PARAMS_REL, kernel_params_content),
        (root / LEAN_PARAMS_REL, agi_params_content),
        (root / C_HEADER_REL, c_header_content),
        (root / PY_MODULE_REL, py_module_content),
    ]

    if args.check:
        errors: list[str] = []
        for path, expected in targets:
            errors.extend(check_target(path, expected, root))
        errors.extend(check_wiring(root))
        if errors:
            for err in errors:
                print(f"::error::{err}", file=sys.stderr)
            return 1
        print(
            "ok: AGIKernelParams.lean, AGIParams.lean, agi_validators.h e "
            "arkhe-rsi-jax/agi_params.py estão sincronizados com agi_params.json."
        )
        return 0

    for path, content in targets:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        print(f"Gerado: {path.relative_to(root).as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
