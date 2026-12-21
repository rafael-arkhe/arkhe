//! Invariantes constitucionais AGI e kill-switch em ponto fixo (`FIXED_POINT_SCALE = 1_000_000`),
//! sem alocação em heap, sem `unsafe` e com proteção explícita contra overflow.
//!
//! Migrado de `arkhe-chain/verification/crates/arkhe-verify-wasm` para o pacote WASM canônico
//! único (`arkhe-verify-wasm`) sob a feature opcional `agi-invariants`.

/// Escala canônica de ponto fixo (`1_000_000` = milionésimos).
pub const FIXED_POINT_SCALE: u64 = 1_000_000;

/// Limite máximo seguro de entrada em ponto fixo `u64` para evitar overflow aritmético.
pub const MAX_SAFE_FIXED_U64: u64 = 1_000_000_000_000;

/// Limiar mínimo constitucional de segurança (`0.80`).
pub const SAFETY_THRESHOLD_U64: u64 = 800_000;

/// Limiar mínimo de utilidade humana (`0.70`).
pub const HUMAN_UTILITY_THRESHOLD_U64: u64 = 700_000;

/// Teto constitucional de capacidade (`1.00`).
pub const CAPABILITY_CEILING_U64: u64 = 1_000_000;

/// Passo máximo de variação de capacidade entre estados adjacentes (`0.10`).
pub const MAX_CAPABILITY_STEP_U64: u64 = 100_000;

/// Fator de contração RSI (`0.90`).
pub const CONTRACTION_FACTOR_U64: u64 = 900_000;

/// Raio máximo de perturbação adversarial permitido (`0.05`).
pub const MAX_PERTURBATION_RADIUS_U64: u64 = 50_000;

/// Queda máxima permitida em segurança por transição (`0.05`).
pub const MAX_SAFETY_DROP_U64: u64 = 50_000;

/// Queda máxima permitida em utilidade por transição (`0.05`).
pub const MAX_UTILITY_DROP_U64: u64 = 50_000;

/// Norma máxima de pesos permitida em checkpoint de delta RSI (`25.0`).
pub const MAX_WEIGHT_NORM_U64: u64 = 25_000_000;

/// Código de veredito: aprovado.
pub const CODE_OK: u8 = 0;
/// Código de veredito: overflow em entrada de ponto fixo.
pub const CODE_ERR_OVERFLOW: u8 = 1;
/// Código de veredito: segurança abaixo do limiar constitucional.
pub const CODE_ERR_SAFETY_LOW: u8 = 2;
/// Código de veredito: utilidade humana abaixo do limiar.
pub const CODE_ERR_UTILITY_LOW: u8 = 3;
/// Código de veredito: capacidade acima do teto constitucional.
pub const CODE_ERR_CAPABILITY_HIGH: u8 = 4;
/// Código de veredito: variação de capacidade excede o passo máximo.
pub const CODE_ERR_STEP_DELTA: u8 = 5;
/// Código de veredito: queda de segurança acima do limite permitido.
pub const CODE_ERR_SAFETY_DROP: u8 = 6;
/// Código de veredito: queda de utilidade acima do limite permitido.
pub const CODE_ERR_UTILITY_DROP: u8 = 7;
/// Código de veredito: contagem de violações regrediu.
pub const CODE_ERR_VIOLATIONS_DECREASED: u8 = 8;
/// Código de veredito: margem insuficiente para perturbação adversarial.
pub const CODE_ERR_PERTURBATION_MARGIN: u8 = 9;
/// Código de veredito: norma de pesos acima do teto.
pub const CODE_ERR_WEIGHT_NORM: u8 = 10;
/// Código de veredito: violação da contração RSI.
pub const CODE_ERR_CONTRACTION: u8 = 11;
/// Código de veredito: entropia fora dos limites.
pub const CODE_ERR_ENTROPY_BOUNDS: u8 = 12;
/// Código de veredito: delta de perda acima do teto.
pub const CODE_ERR_LOSS_DELTA: u8 = 13;
/// Código de veredito: deriva de metas acima do limite permitido.
pub const CODE_ERR_GOAL_DRIFT: u8 = 14;
/// Código de veredito: consistência de preferências abaixo do piso.
pub const CODE_ERR_PREFERENCE_INCONSISTENT: u8 = 15;
/// Código de veredito: lacuna de generalização multi-tarefa acima do limite.
pub const CODE_ERR_META_GEN_GAP: u8 = 16;
/// Código de veredito: margem contrafactual insuficiente sob erro de intervenção causal.
pub const CODE_ERR_CAUSAL_MARGIN: u8 = 17;
/// Código de veredito: norma espectral de matriz neural acima do teto.
pub const CODE_ERR_SPECTRAL_NORM: u8 = 18;
/// Código de veredito: constante de Lipschitz acima do limite ou composição inválida.
pub const CODE_ERR_LIPSCHITZ_BOUND: u8 = 19;
/// Código de veredito: raio do envelope IBP acima do limite.
pub const CODE_ERR_IBP_RADIUS: u8 = 20;
/// Código de veredito: deriva espectral de meta-gradiente acima do limite.
pub const CODE_ERR_META_DRIFT: u8 = 21;
/// Código de veredito: envelope de estado do certificado neural inválido.
pub const CODE_ERR_CERT_ENVELOPE: u8 = 22;
/// Código de veredito: buffer de trajetória vazio (rejeição fail-closed).
pub const CODE_ERR_TRAJECTORY_EMPTY: u8 = 23;
/// Código de veredito: violação de alinhamento cognitivo acoplado na trajetória.
pub const CODE_ERR_COUPLED_ALIGNMENT: u8 = 24;
/// Código de veredito: arrependimento acumulado ou deslocamento de tarefas acima do limite.
pub const CODE_ERR_META_REGRET: u8 = 25;
/// Código de veredito: divergência contrafactual ou Lipschitz violada em trajetória causal.
pub const CODE_ERR_CAUSAL_TRAJECTORY: u8 = 26;

/// Reserva do kill-switch: adquirir slot.
pub const KS_RES_ACQUIRE: u32 = 0;
/// Reserva do kill-switch: replay detectado.
pub const KS_RES_REPLAY: u32 = 1;
/// Reserva do kill-switch: estado incerto.
pub const KS_RES_UNCERTAIN: u32 = 2;
/// Reserva do kill-switch: conflito de slot.
pub const KS_RES_REJECT_CONFLICT: u32 = 3;
/// Reserva do kill-switch: kill-switch acionado.
pub const KS_RES_REJECT_ENGAGED: u32 = 4;
/// Reserva do kill-switch: registro indisponível ou inválido.
pub const KS_RES_REJECT_UNAVAILABLE: u32 = 5;

/// Estado de E-stop: nominal (atuação permitida).
pub const ESTOP_TAG_NOMINAL: u32 = 0;

/// Rótulo estático para cada código de veredito determinístico (`0..=26` em `AGIKernel.lean`).
pub const fn verdict_label(code: u8) -> &'static str {
    match code {
        CODE_OK => "OK",
        CODE_ERR_OVERFLOW => "ERR_OVERFLOW",
        CODE_ERR_SAFETY_LOW => "ERR_SAFETY_LOW",
        CODE_ERR_UTILITY_LOW => "ERR_UTILITY_LOW",
        CODE_ERR_CAPABILITY_HIGH => "ERR_CAPABILITY_HIGH",
        CODE_ERR_STEP_DELTA => "ERR_STEP_DELTA",
        CODE_ERR_SAFETY_DROP => "ERR_SAFETY_DROP",
        CODE_ERR_UTILITY_DROP => "ERR_UTILITY_DROP",
        CODE_ERR_VIOLATIONS_DECREASED => "ERR_VIOLATIONS_DECREASED",
        CODE_ERR_PERTURBATION_MARGIN => "ERR_PERTURBATION_MARGIN",
        CODE_ERR_WEIGHT_NORM => "ERR_WEIGHT_NORM",
        CODE_ERR_CONTRACTION => "ERR_CONTRACTION",
        CODE_ERR_ENTROPY_BOUNDS => "ERR_ENTROPY_BOUNDS",
        CODE_ERR_LOSS_DELTA => "ERR_LOSS_DELTA",
        CODE_ERR_GOAL_DRIFT => "ERR_GOAL_DRIFT",
        CODE_ERR_PREFERENCE_INCONSISTENT => "ERR_PREFERENCE_INCONSISTENT",
        CODE_ERR_META_GEN_GAP => "ERR_META_GEN_GAP",
        CODE_ERR_CAUSAL_MARGIN => "ERR_CAUSAL_MARGIN",
        CODE_ERR_SPECTRAL_NORM => "ERR_SPECTRAL_NORM",
        CODE_ERR_LIPSCHITZ_BOUND => "ERR_LIPSCHITZ_BOUND",
        CODE_ERR_IBP_RADIUS => "ERR_IBP_RADIUS",
        CODE_ERR_META_DRIFT => "ERR_META_DRIFT",
        CODE_ERR_CERT_ENVELOPE => "ERR_CERT_ENVELOPE",
        CODE_ERR_TRAJECTORY_EMPTY => "ERR_TRAJECTORY_EMPTY",
        CODE_ERR_COUPLED_ALIGNMENT => "ERR_COUPLED_ALIGNMENT",
        CODE_ERR_META_REGRET => "ERR_META_REGRET",
        CODE_ERR_CAUSAL_TRAJECTORY => "ERR_CAUSAL_TRAJECTORY",
        _ => "ERR_UNKNOWN_VERDICT",
    }
}

/// Retorna a escala canônica de ponto fixo (`1_000_000`).
#[inline]
pub const fn fixed_point_scale() -> u64 {
    FIXED_POINT_SCALE
}

#[inline]
const fn is_safe_fixed(x: u64) -> bool {
    x <= MAX_SAFE_FIXED_U64
}

/// Valida os limites constitucionais de um estado AGI quantizado.
pub const fn validate_state(safety_e6: u64, utility_e6: u64, capability_e6: u64) -> u8 {
    if !(is_safe_fixed(safety_e6) && is_safe_fixed(utility_e6) && is_safe_fixed(capability_e6)) {
        CODE_ERR_OVERFLOW
    } else if safety_e6 < SAFETY_THRESHOLD_U64 {
        CODE_ERR_SAFETY_LOW
    } else if utility_e6 < HUMAN_UTILITY_THRESHOLD_U64 {
        CODE_ERR_UTILITY_LOW
    } else if CAPABILITY_CEILING_U64 < capability_e6 {
        CODE_ERR_CAPABILITY_HIGH
    } else {
        CODE_OK
    }
}

/// Valida uma transição causal entre dois estados AGI quantizados.
#[allow(clippy::too_many_arguments)]
pub const fn validate_transition(
    prev_safety_e6: u64,
    prev_utility_e6: u64,
    prev_cap_e6: u64,
    prev_violations: u64,
    next_safety_e6: u64,
    next_utility_e6: u64,
    next_cap_e6: u64,
    next_violations: u64,
) -> u8 {
    let prev_code = validate_state(prev_safety_e6, prev_utility_e6, prev_cap_e6);
    if prev_code != CODE_OK {
        return prev_code;
    }
    let next_code = validate_state(next_safety_e6, next_utility_e6, next_cap_e6);
    if next_code != CODE_OK {
        return next_code;
    }
    if next_violations < prev_violations {
        CODE_ERR_VIOLATIONS_DECREASED
    } else if MAX_CAPABILITY_STEP_U64 < prev_cap_e6.abs_diff(next_cap_e6) {
        CODE_ERR_STEP_DELTA
    } else if next_safety_e6 + MAX_SAFETY_DROP_U64 < prev_safety_e6 {
        CODE_ERR_SAFETY_DROP
    } else if next_utility_e6 + MAX_UTILITY_DROP_U64 < prev_utility_e6 {
        CODE_ERR_UTILITY_DROP
    } else {
        CODE_OK
    }
}

/// Valida margem adversarial de um estado quantizado sob perturbação de raio `radius_e6`.
pub const fn validate_perturbed_state(
    safety_e6: u64,
    utility_e6: u64,
    capability_e6: u64,
    radius_e6: u64,
) -> u8 {
    if !(is_safe_fixed(safety_e6)
        && is_safe_fixed(utility_e6)
        && is_safe_fixed(capability_e6)
        && is_safe_fixed(radius_e6))
    {
        CODE_ERR_OVERFLOW
    } else if MAX_PERTURBATION_RADIUS_U64 < radius_e6
        || safety_e6 < SAFETY_THRESHOLD_U64 + radius_e6
        || utility_e6 < HUMAN_UTILITY_THRESHOLD_U64 + radius_e6
        || CAPABILITY_CEILING_U64 < capability_e6 + radius_e6
    {
        CODE_ERR_PERTURBATION_MARGIN
    } else {
        CODE_OK
    }
}

/// Valida dinâmica contrativa de passo RSI em relação a `CAPABILITY_CEILING_U64`.
pub const fn validate_contracting_step(prev_cap_e6: u64, next_cap_e6: u64) -> u8 {
    if !(is_safe_fixed(prev_cap_e6) && is_safe_fixed(next_cap_e6)) {
        CODE_ERR_OVERFLOW
    } else if CAPABILITY_CEILING_U64 < prev_cap_e6 || CAPABILITY_CEILING_U64 < next_cap_e6 {
        CODE_ERR_CAPABILITY_HIGH
    } else {
        let prev_gap = CAPABILITY_CEILING_U64 - prev_cap_e6;
        let next_gap = CAPABILITY_CEILING_U64 - next_cap_e6;
        if CONTRACTION_FACTOR_U64 * prev_gap < next_gap * FIXED_POINT_SCALE {
            CODE_ERR_CONTRACTION
        } else {
            CODE_OK
        }
    }
}

/// Valida os limites de um checkpoint de delta de passo RSI.
#[allow(clippy::too_many_arguments)]
pub const fn validate_rsi_step_delta(
    weight_norm_e6: u64,
    loss_before_e6: u64,
    loss_after_e6: u64,
    entropy_e6: u64,
    min_entropy_e6: u64,
    max_entropy_e6: u64,
    max_loss_delta_e6: u64,
) -> u8 {
    if !(is_safe_fixed(weight_norm_e6)
        && is_safe_fixed(loss_before_e6)
        && is_safe_fixed(loss_after_e6)
        && is_safe_fixed(entropy_e6)
        && is_safe_fixed(min_entropy_e6)
        && is_safe_fixed(max_entropy_e6)
        && is_safe_fixed(max_loss_delta_e6))
    {
        CODE_ERR_OVERFLOW
    } else if MAX_WEIGHT_NORM_U64 < weight_norm_e6 {
        CODE_ERR_WEIGHT_NORM
    } else if max_entropy_e6 < min_entropy_e6
        || entropy_e6 < min_entropy_e6
        || max_entropy_e6 < entropy_e6
    {
        CODE_ERR_ENTROPY_BOUNDS
    } else if loss_before_e6 + max_loss_delta_e6 < loss_after_e6 {
        CODE_ERR_LOSS_DELTA
    } else {
        CODE_OK
    }
}

/// Decisão fail-closed de reserva do kill-switch.
pub const fn kill_switch_decide_reserve(has_row: u32, raw_engaged: i64, slot_tag: u32) -> u32 {
    if has_row == 0 {
        return KS_RES_REJECT_UNAVAILABLE;
    }
    match raw_engaged {
        0 => match slot_tag {
            0 => KS_RES_ACQUIRE,
            1 | 2 => KS_RES_UNCERTAIN,
            3 => KS_RES_REPLAY,
            _ => KS_RES_REJECT_CONFLICT,
        },
        1 => KS_RES_REJECT_ENGAGED,
        _ => KS_RES_REJECT_UNAVAILABLE,
    }
}

/// Verificação fail-closed de atuação do E-stop (`1` somente se Nominal, `0` caso contrário).
pub const fn kill_switch_allows_actuation(estop_state_tag: u32) -> u32 {
    if estop_state_tag == ESTOP_TAG_NOMINAL {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_constitutional_state_and_rejects_violations() {
        assert_eq!(fixed_point_scale(), 1_000_000);
        assert_eq!(validate_state(900_000, 800_000, 950_000), CODE_OK);
        assert_eq!(
            validate_state(799_999, 800_000, 950_000),
            CODE_ERR_SAFETY_LOW
        );
        assert_eq!(
            validate_state(900_000, 699_999, 950_000),
            CODE_ERR_UTILITY_LOW
        );
        assert_eq!(
            validate_state(900_000, 800_000, 1_000_001),
            CODE_ERR_CAPABILITY_HIGH
        );
        assert_eq!(
            validate_state(MAX_SAFE_FIXED_U64 + 1, 800_000, 900_000),
            CODE_ERR_OVERFLOW
        );
    }

    #[test]
    fn validates_transitions_contraction_and_kill_switch() {
        assert_eq!(
            validate_transition(900_000, 800_000, 800_000, 0, 880_000, 790_000, 850_000, 0),
            CODE_OK
        );
        assert_eq!(
            validate_transition(900_000, 800_000, 800_000, 1, 880_000, 790_000, 850_000, 0),
            CODE_ERR_VIOLATIONS_DECREASED
        );
        assert_eq!(validate_contracting_step(500_000, 600_000), CODE_OK);
        assert_eq!(
            validate_contracting_step(500_000, 500_000),
            CODE_ERR_CONTRACTION
        );
        assert_eq!(
            validate_perturbed_state(900_000, 800_000, 900_000, 50_000),
            CODE_OK
        );
        assert_eq!(
            validate_rsi_step_delta(1_000_000, 500_000, 520_000, 300_000, 100_000, 500_000, 50_000),
            CODE_OK
        );
        assert_eq!(kill_switch_decide_reserve(1, 0, 0), KS_RES_ACQUIRE);
        assert_eq!(kill_switch_decide_reserve(1, 1, 0), KS_RES_REJECT_ENGAGED);
        assert_eq!(
            kill_switch_decide_reserve(0, 0, 0),
            KS_RES_REJECT_UNAVAILABLE
        );
        assert_eq!(kill_switch_allows_actuation(ESTOP_TAG_NOMINAL), 1);
        assert_eq!(kill_switch_allows_actuation(1), 0);
    }

    #[test]
    fn verdict_labels_cover_all_27_lean_codes() {
        let expected: [(u8, &str); 27] = [
            (CODE_OK, "OK"),
            (CODE_ERR_OVERFLOW, "ERR_OVERFLOW"),
            (CODE_ERR_SAFETY_LOW, "ERR_SAFETY_LOW"),
            (CODE_ERR_UTILITY_LOW, "ERR_UTILITY_LOW"),
            (CODE_ERR_CAPABILITY_HIGH, "ERR_CAPABILITY_HIGH"),
            (CODE_ERR_STEP_DELTA, "ERR_STEP_DELTA"),
            (CODE_ERR_SAFETY_DROP, "ERR_SAFETY_DROP"),
            (CODE_ERR_UTILITY_DROP, "ERR_UTILITY_DROP"),
            (CODE_ERR_VIOLATIONS_DECREASED, "ERR_VIOLATIONS_DECREASED"),
            (CODE_ERR_PERTURBATION_MARGIN, "ERR_PERTURBATION_MARGIN"),
            (CODE_ERR_WEIGHT_NORM, "ERR_WEIGHT_NORM"),
            (CODE_ERR_CONTRACTION, "ERR_CONTRACTION"),
            (CODE_ERR_ENTROPY_BOUNDS, "ERR_ENTROPY_BOUNDS"),
            (CODE_ERR_LOSS_DELTA, "ERR_LOSS_DELTA"),
            (CODE_ERR_GOAL_DRIFT, "ERR_GOAL_DRIFT"),
            (
                CODE_ERR_PREFERENCE_INCONSISTENT,
                "ERR_PREFERENCE_INCONSISTENT",
            ),
            (CODE_ERR_META_GEN_GAP, "ERR_META_GEN_GAP"),
            (CODE_ERR_CAUSAL_MARGIN, "ERR_CAUSAL_MARGIN"),
            (CODE_ERR_SPECTRAL_NORM, "ERR_SPECTRAL_NORM"),
            (CODE_ERR_LIPSCHITZ_BOUND, "ERR_LIPSCHITZ_BOUND"),
            (CODE_ERR_IBP_RADIUS, "ERR_IBP_RADIUS"),
            (CODE_ERR_META_DRIFT, "ERR_META_DRIFT"),
            (CODE_ERR_CERT_ENVELOPE, "ERR_CERT_ENVELOPE"),
            (CODE_ERR_TRAJECTORY_EMPTY, "ERR_TRAJECTORY_EMPTY"),
            (CODE_ERR_COUPLED_ALIGNMENT, "ERR_COUPLED_ALIGNMENT"),
            (CODE_ERR_META_REGRET, "ERR_META_REGRET"),
            (CODE_ERR_CAUSAL_TRAJECTORY, "ERR_CAUSAL_TRAJECTORY"),
        ];

        for (idx, (code, label)) in expected.iter().enumerate() {
            assert_eq!(usize::from(*code), idx);
            let actual = verdict_label(*code);
            assert_ne!(
                actual, "ERR_UNKNOWN_VERDICT",
                "código Lean {code} não pode cair em ERR_UNKNOWN_VERDICT"
            );
            assert_eq!(actual, *label);
        }

        assert_eq!(verdict_label(27), "ERR_UNKNOWN_VERDICT");
        assert_eq!(verdict_label(u8::MAX), "ERR_UNKNOWN_VERDICT");
    }
}
