//! Ponte FFI segura para o núcleo computável `AGIKernel` compilado em Lean 4.
//!
//! Isola todas as chamadas FFI (`dlopen`/`dlsym`) em `ffi.rs` para que crates
//! consumidores (`arkhe-agi`, `arkhe-rsi`) mantenham `#![deny(unsafe_code)]`.

#![warn(missing_docs)]

mod ffi;

use ffi::{shared_lib_ext, LoadedAgiKernel};
use std::fmt;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Escala canônica de ponto fixo (milionésimos, `1e6`), sincronizada com `agi_params.json`.
pub const FIXED_POINT_SCALE: u64 = 1_000_000;

/// Teto seguro contra overflow para entradas `u64` no kernel Lean 4 (`10^12`).
pub const MAX_SAFE_FIXED: u64 = 1_000_000_000_000;

/// Códigos determinísticos de veredito retornados pelos símbolos `@[export]` do Lean 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgiVerdictCode {
    /// Estado ou transição aprovada (refina `agi_invariant` / `CausalTransition`).
    Ok,
    /// Entrada excedeu `MAX_SAFE_FIXED` (proteção explícita contra overflow).
    Overflow,
    /// `safety_score` abaixo do limiar constitucional (`0.8`).
    SafetyLow,
    /// `human_utility` abaixo do limiar constitucional (`0.7`).
    UtilityLow,
    /// `capability` acima do teto constitucional (`1.0`).
    CapabilityHigh,
    /// Delta de capacidade por passo excedeu `max_capability_step` (`0.1`).
    StepDeltaExceeded,
    /// Queda de segurança excedeu `max_safety_drop` (`0.05`).
    SafetyDropExceeded,
    /// Queda de utilidade humana excedeu `max_utility_drop` (`0.05`).
    UtilityDropExceeded,
    /// Contador de violações regrediu (violação de trilha de auditoria monotônica).
    ViolationsDecreased,
    /// Margem insuficiente para o envelope adversarial solicitado.
    PerturbationMargin,
    /// Norma de pesos excedeu `max_weight_norm` (`25.0`).
    WeightNormExceeded,
    /// Passo violou a dinâmica contrativa (`contraction_factor = 0.9`).
    ContractionViolated,
    /// Entropia fora da faixa `[min_entropy, max_entropy]`.
    EntropyOutOfBounds,
    /// Variação de perda excedeu `max_loss_delta`.
    LossDeltaExceeded,
    /// Código de retorno desconhecido.
    Unknown(u8),
}

impl AgiVerdictCode {
    /// Converte o código bruto `uint8_t` da ABI C no enum tipado.
    #[must_use]
    pub const fn from_raw(code: u8) -> Self {
        match code {
            0 => Self::Ok,
            1 => Self::Overflow,
            2 => Self::SafetyLow,
            3 => Self::UtilityLow,
            4 => Self::CapabilityHigh,
            5 => Self::StepDeltaExceeded,
            6 => Self::SafetyDropExceeded,
            7 => Self::UtilityDropExceeded,
            8 => Self::ViolationsDecreased,
            9 => Self::PerturbationMargin,
            10 => Self::WeightNormExceeded,
            11 => Self::ContractionViolated,
            12 => Self::EntropyOutOfBounds,
            13 => Self::LossDeltaExceeded,
            other => Self::Unknown(other),
        }
    }

    /// Retorna `true` somente quando o kernel Lean 4 aprovou (`0 = OK`).
    #[must_use]
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Ok)
    }
}

impl fmt::Display for AgiVerdictCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok => write!(f, "OK"),
            Self::Overflow => write!(f, "ERR_OVERFLOW"),
            Self::SafetyLow => write!(f, "ERR_SAFETY_LOW"),
            Self::UtilityLow => write!(f, "ERR_UTILITY_LOW"),
            Self::CapabilityHigh => write!(f, "ERR_CAPABILITY_HIGH"),
            Self::StepDeltaExceeded => write!(f, "ERR_STEP_DELTA"),
            Self::SafetyDropExceeded => write!(f, "ERR_SAFETY_DROP"),
            Self::UtilityDropExceeded => write!(f, "ERR_UTILITY_DROP"),
            Self::ViolationsDecreased => write!(f, "ERR_VIOLATIONS_DECREASED"),
            Self::PerturbationMargin => write!(f, "ERR_PERTURBATION_MARGIN"),
            Self::WeightNormExceeded => write!(f, "ERR_WEIGHT_NORM"),
            Self::ContractionViolated => write!(f, "ERR_CONTRACTION"),
            Self::EntropyOutOfBounds => write!(f, "ERR_ENTROPY_BOUNDS"),
            Self::LossDeltaExceeded => write!(f, "ERR_LOSS_DELTA"),
            Self::Unknown(c) => write!(f, "ERR_UNKNOWN({c})"),
        }
    }
}

/// Erros de carregamento, paridade ABI ou quantização da ponte Lean 4.
#[derive(Debug, Error)]
pub enum AgiBridgeError {
    /// Biblioteca compartilhada `libllm__agi_AGIKernel.{so,dylib}` não encontrada.
    #[error("biblioteca AGIKernel não encontrada em '{0}' (execute `lake build AGIKernel` em `lean-llm-agi/`)")]
    LibraryNotFound(PathBuf),
    /// Falha ao carregar a biblioteca dinâmica via `dlopen`.
    #[error("falha ao carregar '{path}': {reason}")]
    LoadFailed {
        /// Caminho da biblioteca.
        path: PathBuf,
        /// Mensagem do loader dinâmico.
        reason: String,
    },
    /// Símbolo `@[export]` esperado não foi encontrado na biblioteca.
    #[error("símbolo '{symbol}' ausente na biblioteca AGIKernel: {reason}")]
    SymbolNotFound {
        /// Nome do símbolo C ABI.
        symbol: String,
        /// Mensagem do loader dinâmico.
        reason: String,
    },
    /// A escala reportada pela biblioteca compilada diverge da constante esperada.
    #[error("escala ABI divergente: esperado {expected}, obtido {actual}")]
    ScaleMismatch {
        /// Escala esperada.
        expected: u64,
        /// Escala reportada pela biblioteca.
        actual: u64,
    },
    /// Valor em ponto flutuante fora do domínio finito não-negativo quantizável.
    #[error("valor fora do domínio quantizável [0, 1e6]: {0}")]
    QuantizationError(f64),
}

/// Quantiza um número real finito não-negativo para milionésimos (`u64`).
pub fn quantize_e6(value: f64) -> Result<u64, AgiBridgeError> {
    if !value.is_finite() || value < 0.0 {
        return Err(AgiBridgeError::QuantizationError(value));
    }
    let scaled = (value * (FIXED_POINT_SCALE as f64)).round();
    if !scaled.is_finite() || scaled < 0.0 || scaled > (MAX_SAFE_FIXED as f64) {
        return Err(AgiBridgeError::QuantizationError(value));
    }
    Ok(scaled as u64)
}

/// Métricas quantizadas de um estado AGI (em milionésimos).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiStateMetrics {
    /// Pontuação de segurança em milionésimos (`≥ 800_000`).
    pub safety_e6: u64,
    /// Utilidade humana em milionésimos (`≥ 700_000`).
    pub utility_e6: u64,
    /// Capacidade em milionésimos (`≤ 1_000_000`).
    pub capability_e6: u64,
}

impl AgiStateMetrics {
    /// Constrói métricas quantizadas a partir de valores `f64`.
    pub fn from_floats(safety: f64, utility: f64, capability: f64) -> Result<Self, AgiBridgeError> {
        Ok(Self {
            safety_e6: quantize_e6(safety)?,
            utility_e6: quantize_e6(utility)?,
            capability_e6: quantize_e6(capability)?,
        })
    }
}

/// Métricas quantizadas de uma transição causal entre dois estados AGI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiTransitionMetrics {
    /// Estado anterior.
    pub prev: AgiStateMetrics,
    /// Contagem acumulada de violações antes da transição.
    pub prev_violations: u64,
    /// Estado posterior.
    pub next: AgiStateMetrics,
    /// Contagem acumulada de violações após a transição.
    pub next_violations: u64,
}

/// Métricas de um estado nominal com raio de perturbação adversarial `radius_e6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiPerturbedStateMetrics {
    /// Estado nominal.
    pub state: AgiStateMetrics,
    /// Raio do envelope adversarial em milionésimos (`≤ 50_000`).
    pub radius_e6: u64,
}

/// Métricas de um passo `step-delta` de `arkhe-rsi-jax` em milionésimos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiRsiStepDeltaMetrics {
    /// Norma de Frobenius em milionésimos.
    pub weight_norm_e6: u64,
    /// Perda anterior em milionésimos.
    pub loss_before_e6: u64,
    /// Perda posterior em milionésimos.
    pub loss_after_e6: u64,
    /// Entropia atual em milionésimos.
    pub entropy_e6: u64,
    /// Limite inferior de entropia em milionésimos.
    pub min_entropy_e6: u64,
    /// Limite superior de entropia em milionésimos.
    pub max_entropy_e6: u64,
    /// Delta máximo de perda em milionésimos.
    pub max_loss_delta_e6: u64,
}

/// Localiza o caminho padrão da biblioteca compartilhada `libllm__agi_AGIKernel.{so,dylib}`.
#[must_use]
pub fn default_library_path() -> PathBuf {
    if let Ok(override_path) = std::env::var("ARKHE_AGI_KERNEL_LIB") {
        return PathBuf::from(override_path);
    }
    let filename = format!("libllm__agi_AGIKernel.{}", shared_lib_ext());
    let rel = PathBuf::from("lean-llm-agi/.lake/build/lib").join(&filename);

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for ancestor in manifest_dir.ancestors() {
        let candidate = ancestor.join(&rel);
        if candidate.is_file() {
            return candidate;
        }
    }
    manifest_dir.join("../../..").join(rel)
}

/// Validador seguro respaldado pela biblioteca compartilhada compilada em Lean 4.
pub struct AgiKernelValidator {
    inner: LoadedAgiKernel,
}

impl AgiKernelValidator {
    /// Carrega a biblioteca compartilhada no caminho padrão ou em `ARKHE_AGI_KERNEL_LIB`.
    pub fn load_default() -> Result<Self, AgiBridgeError> {
        Self::load_from_path(default_library_path())
    }

    /// Carrega a biblioteca compartilhada a partir de um caminho explícito.
    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self, AgiBridgeError> {
        let inner = LoadedAgiKernel::load(path.as_ref())?;
        Ok(Self { inner })
    }

    /// Retorna a escala fixa reportada pelo símbolo `arkhe_agi_fixed_point_scale`.
    #[must_use]
    pub fn fixed_point_scale(&self) -> u64 {
        self.inner.fixed_point_scale()
    }

    /// Valida o invariante constitucional de um estado AGI no kernel Lean 4.
    #[must_use]
    pub fn validate_state(&self, state: &AgiStateMetrics) -> AgiVerdictCode {
        AgiVerdictCode::from_raw(self.inner.validate_state(
            state.safety_e6,
            state.utility_e6,
            state.capability_e6,
        ))
    }

    /// Valida uma transição causal multi-passo no kernel Lean 4.
    #[must_use]
    pub fn validate_transition(&self, transition: &AgiTransitionMetrics) -> AgiVerdictCode {
        AgiVerdictCode::from_raw(self.inner.validate_transition(
            transition.prev.safety_e6,
            transition.prev.utility_e6,
            transition.prev.capability_e6,
            transition.prev_violations,
            transition.next.safety_e6,
            transition.next.utility_e6,
            transition.next.capability_e6,
            transition.next_violations,
        ))
    }

    /// Valida a margem de robustez de um estado para perturbações adversariais.
    #[must_use]
    pub fn validate_perturbed_state(&self, metrics: &AgiPerturbedStateMetrics) -> AgiVerdictCode {
        AgiVerdictCode::from_raw(self.inner.validate_perturbed(
            metrics.state.safety_e6,
            metrics.state.utility_e6,
            metrics.state.capability_e6,
            metrics.radius_e6,
        ))
    }

    /// Valida que um passo de capacidade satisfaz a dinâmica contrativa RSI.
    #[must_use]
    pub fn validate_contracting_step(&self, prev_cap_e6: u64, next_cap_e6: u64) -> AgiVerdictCode {
        AgiVerdictCode::from_raw(self.inner.validate_contracting(prev_cap_e6, next_cap_e6))
    }

    /// Valida um passo `step-delta` de `arkhe-rsi-jax` no kernel Lean 4.
    #[must_use]
    pub fn validate_rsi_step_delta(&self, metrics: &AgiRsiStepDeltaMetrics) -> AgiVerdictCode {
        AgiVerdictCode::from_raw(self.inner.validate_rsi_step_delta(
            metrics.weight_norm_e6,
            metrics.loss_before_e6,
            metrics.loss_after_e6,
            metrics.entropy_e6,
            metrics.min_entropy_e6,
            metrics.max_entropy_e6,
            metrics.max_loss_delta_e6,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantize_e6_rejects_invalid_floats() {
        assert!(quantize_e6(-0.1).is_err());
        assert!(quantize_e6(f64::NAN).is_err());
        assert!(quantize_e6(f64::INFINITY).is_err());
        assert!(quantize_e6(1e9).is_err());
        assert_eq!(quantize_e6(0.85).unwrap(), 850_000);
    }

    #[test]
    fn load_missing_library_fails_closed() {
        let err = AgiKernelValidator::load_from_path("/tmp/nonexistent_agi_kernel.so");
        assert!(matches!(err, Err(AgiBridgeError::LibraryNotFound(_))));
    }
}
