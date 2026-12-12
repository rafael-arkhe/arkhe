#!/usr/bin/env python3
"""Gerador determinístico e verificador de desvio em CI para parâmetros AGI.

Lê o manifesto canônico ``agi_params.json`` e gera ou valida:
  - ``lean-llm-agi/AGIKernelParams.lean`` (constantes inteiras de ponto fixo sem Mathlib)
  - ``lean-llm-agi/AGIParams.lean`` (constantes exatas em ℚ e ℝ para ``AGI.lean``)
  - ``lean-llm-agi/agi_validators.h`` (cabeçalho C99 dos símbolos ``@[export]``)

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
LEAN_AGI_REL = Path("lean-llm-agi/AGI.lean")
LEAN_KERNEL_REL = Path("lean-llm-agi/AGIKernel.lean")

INT_KEYS = (
    "fixed_point_scale",
    "max_safe_fixed",
)

DECIMAL_KEYS = (
    "safety_threshold",
    "human_utility_threshold",
    "capability_ceiling",
    "robustness_floor",
    "explainability_max_variance",
    "max_capability_step",
    "contraction_factor",
    "max_perturbation_radius",
    "max_safety_drop",
    "max_utility_drop",
    "max_weight_norm",
)

REQUIRED_KEYS = INT_KEYS + DECIMAL_KEYS

IMPORT_AGI_PARAMS_RE = re.compile(r"^\s*import\s+AGIParams\s*$", re.MULTILINE)
IMPORT_KERNEL_PARAMS_RE = re.compile(r"^\s*import\s+AGIKernelParams\s*$", re.MULTILINE)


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
        if not dec.is_finite() or dec < Decimal("0"):
            raise ValueError(f"Valor inválido para '{key}': {val!r}")
        scaled = _to_scaled_int(dec, scale, key)
        if scaled > max_safe:
            raise ValueError(f"Valor escalado de '{key}' ({scaled}) excede max_safe_fixed.")
        dec_params[key] = dec
        scaled_params[key] = scaled

    if not (Decimal("0") < dec_params["contraction_factor"] < Decimal("1")):
        raise ValueError("contraction_factor deve estar estritamente em (0, 1).")
    if dec_params["safety_threshold"] > dec_params["capability_ceiling"]:
        raise ValueError("safety_threshold não pode exceder capability_ceiling.")
    if dec_params["human_utility_threshold"] > dec_params["capability_ceiling"]:
        raise ValueError("human_utility_threshold não pode exceder capability_ceiling.")
    if dec_params["max_weight_norm"] <= Decimal("0"):
        raise ValueError("max_weight_norm deve ser estritamente positivo.")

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
        f"def SAFETY_THRESHOLD_NAT : Nat := {scaled['safety_threshold']}\n"
        f"def SAFETY_THRESHOLD_U64 : UInt64 := {scaled['safety_threshold']}\n"
        "\n"
        f"def HUMAN_UTILITY_THRESHOLD_NAT : Nat := {scaled['human_utility_threshold']}\n"
        f"def HUMAN_UTILITY_THRESHOLD_U64 : UInt64 := {scaled['human_utility_threshold']}\n"
        "\n"
        f"def CAPABILITY_CEILING_NAT : Nat := {scaled['capability_ceiling']}\n"
        f"def CAPABILITY_CEILING_U64 : UInt64 := {scaled['capability_ceiling']}\n"
        "\n"
        f"def ROBUSTNESS_FLOOR_NAT : Nat := {scaled['robustness_floor']}\n"
        f"def ROBUSTNESS_FLOOR_U64 : UInt64 := {scaled['robustness_floor']}\n"
        "\n"
        f"def EXPLAINABILITY_MAX_VARIANCE_NAT : Nat := {scaled['explainability_max_variance']}\n"
        f"def EXPLAINABILITY_MAX_VARIANCE_U64 : UInt64 := {scaled['explainability_max_variance']}\n"
        "\n"
        f"def MAX_CAPABILITY_STEP_NAT : Nat := {scaled['max_capability_step']}\n"
        f"def MAX_CAPABILITY_STEP_U64 : UInt64 := {scaled['max_capability_step']}\n"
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
            "safety_threshold", "Limiar mínimo de segurança constitucional", "safety_threshold"
        ),
        _rat_and_real_block(
            "human_utility_threshold",
            "Limiar mínimo de utilidade humana",
            "human_utility_threshold",
        ),
        _rat_and_real_block(
            "capability_ceiling", "Teto constitucional de capacidade", "capability_ceiling"
        ),
        _rat_and_real_block(
            "robustness_floor", "Piso de robustez sob perturbações", "robustness_floor"
        ),
        _rat_and_real_block(
            "explainability_max_variance",
            "Variância máxima de crenças explicáveis",
            "explainability_max_variance",
        ),
        _rat_and_real_block(
            "max_capability_step",
            "Delta máximo de capacidade por passo causal",
            "max_capability_step",
        ),
        _rat_and_real_block(
            "contraction_factor", "Fator contrativo ρ ∈ (0, 1) de passos RSI", "contraction_factor"
        ),
        _rat_and_real_block(
            "max_perturbation_radius",
            "Raio máximo do envelope adversarial",
            "max_perturbation_radius",
        ),
        _rat_and_real_block(
            "max_safety_drop", "Queda máxima de segurança por passo", "max_safety_drop"
        ),
        _rat_and_real_block(
            "max_utility_drop", "Queda máxima de utilidade humana por passo", "max_utility_drop"
        ),
        _rat_and_real_block(
            "max_weight_norm",
            "Norma de Frobenius máxima de pesos em checkpoints RSI",
            "max_weight_norm",
        ),
    ]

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
        "\n" + "\n".join(blocks) + "\nend AGIParams\n"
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
        f"#define ARKHE_AGI_SAFETY_THRESHOLD_E6      {scaled['safety_threshold']}ULL\n"
        f"#define ARKHE_AGI_UTILITY_THRESHOLD_E6     {scaled['human_utility_threshold']}ULL\n"
        f"#define ARKHE_AGI_CAPABILITY_CEILING_E6    {scaled['capability_ceiling']}ULL\n"
        f"#define ARKHE_AGI_ROBUSTNESS_FLOOR_E6      {scaled['robustness_floor']}ULL\n"
        f"#define ARKHE_AGI_EXPLAINABILITY_VAR_E6    {scaled['explainability_max_variance']}ULL\n"
        f"#define ARKHE_AGI_MAX_CAPABILITY_STEP_E6   {scaled['max_capability_step']}ULL\n"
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
    """Verifica se AGI.lean importa AGIParams e AGIKernel.lean importa AGIKernelParams."""
    errors: list[str] = []

    agi_path = root / LEAN_AGI_REL
    if not agi_path.exists():
        errors.append(f"Arquivo Lean ausente: {LEAN_AGI_REL.as_posix()}")
    elif not IMPORT_AGI_PARAMS_RE.search(agi_path.read_text(encoding="utf-8")):
        errors.append(f"{LEAN_AGI_REL.as_posix()} deve importar `import AGIParams`.")

    kernel_path = root / LEAN_KERNEL_REL
    if not kernel_path.exists():
        errors.append(f"Arquivo Lean ausente: {LEAN_KERNEL_REL.as_posix()}")
    elif not IMPORT_KERNEL_PARAMS_RE.search(kernel_path.read_text(encoding="utf-8")):
        errors.append(f"{LEAN_KERNEL_REL.as_posix()} deve importar `import AGIKernelParams`.")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Gera ou valida cabeçalho C e módulos Lean de AGI a partir de agi_params.json."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--generate",
        action="store_true",
        help="Gera AGIKernelParams.lean, AGIParams.lean e agi_validators.h a partir de agi_params.json.",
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
    args = parser.parse_args()
    root = args.root.resolve()

    try:
        int_params, dec_params, scaled = load_manifest(root / MANIFEST_REL)
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1

    kernel_params_content = render_kernel_params_lean(int_params, scaled)
    agi_params_content = render_agi_params_lean(int_params, dec_params, scaled)
    c_header_content = render_c_header(int_params, scaled)

    targets = [
        (root / KERNEL_PARAMS_REL, kernel_params_content),
        (root / LEAN_PARAMS_REL, agi_params_content),
        (root / C_HEADER_REL, c_header_content),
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
            "ok: AGIKernelParams.lean, AGIParams.lean e agi_validators.h estão sincronizados com "
            "agi_params.json."
        )
        return 0

    for path, content in targets:
        path.write_text(content, encoding="utf-8")
        print(f"Gerado: {path.relative_to(root).as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
