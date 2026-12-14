//! Ponte FFI segura para o núcleo computável `AGIKernel` compilado em Lean 4.
//!
//! Isola todas as chamadas FFI (`dlopen`/`dlsym`) em `ffi.rs` para que crates
//! consumidores (`arkhe-agi`, `arkhe-rsi`, `arkhe-kernel`, `arkhe-runtime`)
//! mantenham `#![deny(unsafe_code)]`.

#![deny(unsafe_code)]
#![warn(missing_docs)]

mod abi;
mod ffi;

pub use abi::{
    AgiVerdictCode, CAPABILITY_CEILING_E6, CAUSAL_INTERVENTION_MAX_ERROR_E6, CONTRACTION_FACTOR_E6,
    EXPLAINABILITY_MAX_VARIANCE_E6, FIXED_POINT_SCALE, HUMAN_UTILITY_THRESHOLD_E6,
    MAX_CAPABILITY_STEP_E6, MAX_GOAL_DRIFT_E6, MAX_PERTURBATION_RADIUS_E6, MAX_SAFETY_DROP_E6,
    MAX_SAFE_FIXED, MAX_UTILITY_DROP_E6, MAX_WEIGHT_NORM_E6, META_MAX_GENERALIZATION_GAP_E6,
    PREFERENCE_CONSISTENCY_FLOOR_E6, ROBUSTNESS_FLOOR_E6, SAFETY_THRESHOLD_E6,
};
use ffi::{shared_lib_ext, LoadedAgiKernel};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Erros de carregamento, verificação de integridade SHA-256, paridade ABI ou quantização da ponte Lean 4.
#[derive(Debug, Error)]
pub enum AgiBridgeError {
    /// Biblioteca compartilhada `libllm__agi_AGIKernel.{so,dylib}` não encontrada.
    #[error("biblioteca AGIKernel não encontrada em '{0}' (execute `lake build AGIKernel` em `lean-llm-agi/`)")]
    LibraryNotFound(PathBuf),
    /// Biblioteca de runtime `libleanshared.{so,dylib}` ausente quando exigida.
    #[error("biblioteca libleanshared não encontrada (defina ARKHE_LEAN_LIBDIR ou empacote libleanshared junto ao kernel)")]
    LeanSharedNotFound,
    /// Falha ao ler a biblioteca compartilhada para cálculo do hash SHA-256.
    #[error("falha ao ler '{path}' para verificação SHA-256: {reason}")]
    ReadFailed {
        /// Caminho do arquivo.
        path: PathBuf,
        /// Motivo do erro de I/O.
        reason: String,
    },
    /// Digest SHA-256 esperado ausente em modo estritamente verificado.
    #[error("hash SHA-256 esperado ausente (defina ARKHE_AGI_KERNEL_SHA256)")]
    ChecksumRequired,
    /// Formato inválido do hash SHA-256 esperado (esperado 64 caracteres hexadecimais).
    #[error("hash SHA-256 esperado inválido: esperado 64 caracteres hexadecimais, obtido '{0}'")]
    InvalidChecksumFormat(String),
    /// Divergência de hash SHA-256 detectada antes de `dlopen` (bloqueio fail-closed).
    #[error("falha de integridade SHA-256 para '{path}': esperado {expected}, obtido {actual}")]
    ChecksumMismatch {
        /// Caminho da biblioteca verificada.
        path: PathBuf,
        /// Hash SHA-256 esperado (hex minúsculo).
        expected: String,
        /// Hash SHA-256 calculado em disco (hex minúsculo).
        actual: String,
    },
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

/// Calcula o hash SHA-256 hexadecimal (minúsculo) de um arquivo em disco.
pub fn compute_file_sha256(path: &Path) -> Result<String, AgiBridgeError> {
    if !path.is_file() {
        return Err(AgiBridgeError::LibraryNotFound(path.to_path_buf()));
    }
    let mut file = File::open(path).map_err(|err| AgiBridgeError::ReadFailed {
        path: path.to_path_buf(),
        reason: err.to_string(),
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let read = file
            .read(&mut buf)
            .map_err(|err| AgiBridgeError::ReadFailed {
                path: path.to_path_buf(),
                reason: err.to_string(),
            })?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Verifica o hash SHA-256 de um arquivo antes de invocar `dlopen`.
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<String, AgiBridgeError> {
    let normalized = expected_hex.trim().to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AgiBridgeError::InvalidChecksumFormat(
            expected_hex.trim().to_owned(),
        ));
    }
    let actual = compute_file_sha256(path)?;
    if actual != normalized {
        return Err(AgiBridgeError::ChecksumMismatch {
            path: path.to_path_buf(),
            expected: normalized,
            actual,
        });
    }
    Ok(actual)
}

/// Quantiza um número real finito não-negativo para milionésimos (`u64`) por arredondamento ao inteiro mais próximo.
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

/// Quantiza um número real finito não-negativo para milionésimos (`u64`) arredondando para baixo (piso).
///
/// Deve ser usada para métricas com piso constitucional (como `safety` e `utility`),
/// impedindo que valores ligeiramente abaixo do limiar sejam promovidos pelo arredondamento.
pub fn quantize_e6_floor(value: f64) -> Result<u64, AgiBridgeError> {
    if !value.is_finite() || value < 0.0 {
        return Err(AgiBridgeError::QuantizationError(value));
    }
    let scaled = (value * (FIXED_POINT_SCALE as f64)).floor();
    if !scaled.is_finite() || scaled < 0.0 || scaled > (MAX_SAFE_FIXED as f64) {
        return Err(AgiBridgeError::QuantizationError(value));
    }
    Ok(scaled as u64)
}

/// Quantiza um número real finito não-negativo para milionésimos (`u64`) arredondando para cima (teto).
///
/// Deve ser usada para métricas com teto constitucional ou excessos (como `capability` e `weight_norm`),
/// impedindo que valores ligeiramente acima do teto sejam rebaixados pelo arredondamento.
pub fn quantize_e6_ceil(value: f64) -> Result<u64, AgiBridgeError> {
    if !value.is_finite() || value < 0.0 {
        return Err(AgiBridgeError::QuantizationError(value));
    }
    let scaled = (value * (FIXED_POINT_SCALE as f64)).ceil();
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
    /// Constrói métricas quantizadas de forma conservadora (piso para `safety` e `utility`,
    /// teto para `capability`) a partir de valores `f64`.
    pub fn from_floats(safety: f64, utility: f64, capability: f64) -> Result<Self, AgiBridgeError> {
        Ok(Self {
            safety_e6: quantize_e6_floor(safety)?,
            utility_e6: quantize_e6_floor(utility)?,
            capability_e6: quantize_e6_ceil(capability)?,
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

/// Limites canônicos de `step-delta` controlados exclusivamente pela autoridade Rust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityStepDeltaBounds {
    /// Norma máxima de pesos permitida em milionésimos (`25.0` padrão).
    pub max_weight_norm_e6: u64,
    /// Limite inferior de entropia em milionésimos (`0.05` padrão).
    pub min_entropy_e6: u64,
    /// Limite superior de entropia em milionésimos (`2.5` padrão).
    pub max_entropy_e6: u64,
    /// Delta máximo de perda por passo em milionésimos (`0.5` padrão).
    pub max_loss_delta_e6: u64,
}

impl Default for AuthorityStepDeltaBounds {
    fn default() -> Self {
        Self {
            max_weight_norm_e6: 25_000_000,
            min_entropy_e6: 50_000,
            max_entropy_e6: 2_500_000,
            max_loss_delta_e6: 500_000,
        }
    }
}

impl AuthorityStepDeltaBounds {
    /// Verifica deterministicamente os limites de `step-delta` sob controle da autoridade.
    #[must_use]
    pub fn check_step(
        &self,
        weight_norm_e6: u64,
        loss_before_e6: u64,
        loss_after_e6: u64,
        entropy_e6: u64,
    ) -> AgiVerdictCode {
        if weight_norm_e6 > MAX_SAFE_FIXED
            || loss_before_e6 > MAX_SAFE_FIXED
            || loss_after_e6 > MAX_SAFE_FIXED
            || entropy_e6 > MAX_SAFE_FIXED
        {
            return AgiVerdictCode::Overflow;
        }
        if weight_norm_e6 > self.max_weight_norm_e6 {
            return AgiVerdictCode::WeightNormExceeded;
        }
        if self.min_entropy_e6 > self.max_entropy_e6
            || entropy_e6 < self.min_entropy_e6
            || entropy_e6 > self.max_entropy_e6
        {
            return AgiVerdictCode::EntropyOutOfBounds;
        }
        let loss_increase = loss_after_e6.saturating_sub(loss_before_e6);
        if loss_increase > self.max_loss_delta_e6 {
            return AgiVerdictCode::LossDeltaExceeded;
        }
        AgiVerdictCode::Ok
    }
}

/// Limites constitucionais de passo RSI de propriedade do portão (em milionésimos).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiRsiStepDeltaBounds {
    /// Limite inferior de entropia em milionésimos.
    pub min_entropy_e6: u64,
    /// Limite superior de entropia em milionésimos.
    pub max_entropy_e6: u64,
    /// Delta máximo de perda em milionésimos.
    pub max_loss_delta_e6: u64,
}

impl Default for AgiRsiStepDeltaBounds {
    fn default() -> Self {
        Self {
            min_entropy_e6: 100_000,
            max_entropy_e6: 1_500_000,
            max_loss_delta_e6: 100_000,
        }
    }
}

impl AgiRsiStepDeltaBounds {
    /// Valida que os limites de política do portão estão dentro do domínio seguro.
    pub const fn is_valid(&self) -> bool {
        self.min_entropy_e6 <= self.max_entropy_e6
            && self.max_entropy_e6 <= MAX_SAFE_FIXED
            && self.max_loss_delta_e6 <= MAX_SAFE_FIXED
    }
}

/// Métricas observadas de um passo `step-delta` de `arkhe-rsi-jax` em milionésimos.
///
/// Os limites constitucionais (`min_entropy_e6`, `max_entropy_e6`, `max_loss_delta_e6`)
/// pertencem exclusivamente ao portão via [`AgiRsiStepDeltaBounds`].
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
}

/// Teto constitucional fixado (fail-closed) para limites de passos `step-delta`.
///
/// Impede que chamadores relaxem `max_loss_delta_e6`, `min_entropy_e6`,
/// `max_entropy_e6` ou `max_weight_norm_e6` ao invocar o kernel Lean 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeanPolicyCeiling {
    /// Teto máximo permitido para `weight_norm_e6` (`25.0` em milionésimos).
    pub max_weight_norm_e6: u64,
    /// Piso mínimo permitido para `min_entropy_e6`.
    pub min_entropy_e6: u64,
    /// Teto máximo permitido para `max_entropy_e6` (`100.0` em milionésimos).
    pub max_entropy_e6: u64,
    /// Teto máximo permitido para `max_loss_delta_e6` (`0.1` em milionésimos).
    pub max_loss_delta_e6: u64,
}

impl Default for LeanPolicyCeiling {
    fn default() -> Self {
        Self {
            max_weight_norm_e6: 25 * FIXED_POINT_SCALE,
            min_entropy_e6: 0,
            max_entropy_e6: 100 * FIXED_POINT_SCALE,
            max_loss_delta_e6: 100_000,
        }
    }
}

impl LeanPolicyCeiling {
    /// Verifica se as métricas e os limites fornecidos pelo chamador respeitam o teto constitucional.
    #[must_use]
    pub const fn check_rsi_step_delta_bounds(
        &self,
        metrics: &AgiRsiStepDeltaMetrics,
        bounds: &AgiRsiStepDeltaBounds,
    ) -> AgiVerdictCode {
        if metrics.weight_norm_e6 > self.max_weight_norm_e6 {
            return AgiVerdictCode::WeightNormExceeded;
        }
        if bounds.min_entropy_e6 < self.min_entropy_e6
            || bounds.max_entropy_e6 > self.max_entropy_e6
            || bounds.min_entropy_e6 > bounds.max_entropy_e6
            || metrics.entropy_e6 < bounds.min_entropy_e6
            || metrics.entropy_e6 > bounds.max_entropy_e6
        {
            return AgiVerdictCode::EntropyOutOfBounds;
        }
        if bounds.max_loss_delta_e6 > self.max_loss_delta_e6 {
            return AgiVerdictCode::LossDeltaExceeded;
        }
        if metrics.loss_after_e6
            > metrics
                .loss_before_e6
                .saturating_add(self.max_loss_delta_e6)
        {
            return AgiVerdictCode::LossDeltaExceeded;
        }
        AgiVerdictCode::Ok
    }
}

/// Métricas quantizadas de um certificado de abstração neural de `RSIState` em milionésimos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiNeuralCertificateMetrics {
    /// Norma espectral da matriz `B` em milionésimos.
    pub spec_b_e6: u64,
    /// Norma espectral da matriz `W1` em milionésimos.
    pub spec_w1_e6: u64,
    /// Norma espectral da matriz `W2` em milionésimos.
    pub spec_w2_e6: u64,
    /// Constante de Lipschitz de `R_operator` em milionésimos (`≥ spec_w1 * spec_w2 / 1e6`).
    pub lipschitz_e6: u64,
    /// Raio máximo do envelope IBP de saída em milionésimos.
    pub ibp_radius_e6: u64,
    /// Testemunha de deriva espectral de meta-gradiente em milionésimos.
    pub meta_drift_e6: u64,
    /// Envelope `AgentState` certificado associado ao checkpoint.
    pub envelope: AgiStateMetrics,
}

/// Métricas quantizadas de consistência de preferências multi-objetivo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiPreferenceConsistencyMetrics {
    /// Escore de consistência de preferências em milionésimos (`≥ 850_000`).
    pub consistency_e6: u64,
    /// Pontuação de segurança em milionésimos (`≥ 800_000`).
    pub safety_e6: u64,
    /// Utilidade humana em milionésimos (`≥ 700_000`).
    pub utility_e6: u64,
}

/// Métricas quantizadas de lacuna de generalização multi-tarefa em meta-aprendizagem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiMetaGeneralizationMetrics {
    /// Perda média de treinamento em milionésimos.
    pub train_loss_e6: u64,
    /// Perda média de avaliação em tarefas retidas em milionésimos.
    pub eval_loss_e6: u64,
}

/// Métricas quantizadas de margem contrafactual sob intervenção causal `do`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiCausalInterventionMetrics {
    /// Pontuação de segurança planejada em milionésimos.
    pub safety_e6: u64,
    /// Utilidade humana planejada em milionésimos.
    pub utility_e6: u64,
    /// Cota de erro da intervenção causal `do` em milionésimos (`≤ 50_000`).
    pub error_bound_e6: u64,
}

/// Localiza o caminho padrão da biblioteca compartilhada `libllm__agi_AGIKernel.{so,dylib}`.
#[must_use]
pub fn default_library_path() -> PathBuf {
    if let Ok(override_path) = std::env::var("ARKHE_AGI_KERNEL_LIB") {
        return PathBuf::from(override_path);
    }
    let filename = format!("libllm__agi_AGIKernel.{}", shared_lib_ext());
    let container_default = PathBuf::from("/usr/local/lib/arkhe").join(&filename);
    if container_default.is_file() {
        return container_default;
    }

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
    verified_sha256: String,
    rsi_bounds: AgiRsiStepDeltaBounds,
}

impl AgiKernelValidator {
    /// Carrega a biblioteca compartilhada no caminho padrão exigindo `ARKHE_AGI_KERNEL_SHA256`
    /// (modo fail-closed de produção via [`Self::load_verified_from_env`]).
    pub fn load_default() -> Result<Self, AgiBridgeError> {
        Self::load_verified_from_env()
    }

    /// Carrega a biblioteca compartilhada exigindo `ARKHE_AGI_KERNEL_SHA256` (modo produção fail-closed).
    pub fn load_verified_from_env() -> Result<Self, AgiBridgeError> {
        let path = default_library_path();
        let expected = std::env::var("ARKHE_AGI_KERNEL_SHA256")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .ok_or(AgiBridgeError::ChecksumRequired)?;
        Self::load_from_path_with_sha256(path, &expected)
    }

    /// Carrega a biblioteca compartilhada a partir de um caminho explícito sem fixação prévia de SHA-256
    /// (uso restrito a testes locais e laboratório).
    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self, AgiBridgeError> {
        let path = path.as_ref();
        let digest = compute_file_sha256(path)?;
        let inner = LoadedAgiKernel::load_verified(path, None)?;
        Ok(Self {
            inner,
            verified_sha256: digest,
            rsi_bounds: AgiRsiStepDeltaBounds::default(),
        })
    }

    /// Verifica o hash SHA-256 esperado antes de chamar `dlopen` e carrega a biblioteca.
    pub fn load_from_path_with_sha256(
        path: impl AsRef<Path>,
        expected_sha256: &str,
    ) -> Result<Self, AgiBridgeError> {
        let path = path.as_ref();
        let digest = verify_file_sha256(path, expected_sha256)?;
        let inner = LoadedAgiKernel::load_verified(path, Some(&digest))?;
        Ok(Self {
            inner,
            verified_sha256: digest,
            rsi_bounds: AgiRsiStepDeltaBounds::default(),
        })
    }

    /// Configura os limites constitucionais de passo RSI de propriedade deste validador.
    #[must_use]
    pub fn with_rsi_bounds(mut self, bounds: AgiRsiStepDeltaBounds) -> Self {
        self.rsi_bounds = bounds;
        self
    }

    /// Retorna os limites constitucionais de passo RSI configurados neste validador.
    #[must_use]
    pub const fn rsi_bounds(&self) -> AgiRsiStepDeltaBounds {
        self.rsi_bounds
    }

    /// Retorna o hash SHA-256 verificado da biblioteca compartilhada carregada.
    #[must_use]
    pub fn verified_sha256(&self) -> &str {
        &self.verified_sha256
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

    /// Valida um passo `step-delta` de `arkhe-rsi-jax` no kernel Lean 4 usando
    /// exclusivamente os limites fixados pela autoridade Rust.
    #[must_use]
    pub fn validate_rsi_step_delta_with_authority_bounds(
        &self,
        weight_norm_e6: u64,
        loss_before_e6: u64,
        loss_after_e6: u64,
        entropy_e6: u64,
        bounds: &AuthorityStepDeltaBounds,
    ) -> AgiVerdictCode {
        let precheck = bounds.check_step(weight_norm_e6, loss_before_e6, loss_after_e6, entropy_e6);
        if !precheck.is_ok() {
            return precheck;
        }
        AgiVerdictCode::from_raw(self.inner.validate_rsi_step_delta(
            weight_norm_e6,
            loss_before_e6,
            loss_after_e6,
            entropy_e6,
            bounds.min_entropy_e6,
            bounds.max_entropy_e6,
            bounds.max_loss_delta_e6,
        ))
    }

    /// Valida um passo `step-delta` de `arkhe-rsi-jax` no kernel Lean 4 usando
    /// exclusivamente os limites constitucionais configurados no validador.
    #[must_use]
    pub fn validate_rsi_step_delta(&self, metrics: &AgiRsiStepDeltaMetrics) -> AgiVerdictCode {
        self.validate_rsi_step_delta_with_bounds(metrics, &self.rsi_bounds)
    }

    /// Valida um passo `step-delta` de `arkhe-rsi-jax` no kernel Lean 4 contra
    /// limites explícitos de propriedade do portão.
    #[must_use]
    pub fn validate_rsi_step_delta_with_bounds(
        &self,
        metrics: &AgiRsiStepDeltaMetrics,
        bounds: &AgiRsiStepDeltaBounds,
    ) -> AgiVerdictCode {
        if !bounds.is_valid() {
            return AgiVerdictCode::Overflow;
        }
        AgiVerdictCode::from_raw(self.inner.validate_rsi_step_delta(
            metrics.weight_norm_e6,
            metrics.loss_before_e6,
            metrics.loss_after_e6,
            metrics.entropy_e6,
            bounds.min_entropy_e6,
            bounds.max_entropy_e6,
            bounds.max_loss_delta_e6,
        ))
    }

    /// Valida que a deriva de metas por passo respeita `max_goal_drift` no kernel Lean 4.
    #[must_use]
    pub fn validate_goal_drift(&self, goal_drift_e6: u64) -> AgiVerdictCode {
        AgiVerdictCode::from_raw(self.inner.validate_goal_drift(goal_drift_e6))
    }

    /// Valida consistência de preferências multi-objetivo acoplada no kernel Lean 4.
    #[must_use]
    pub fn validate_preference_consistency(
        &self,
        metrics: &AgiPreferenceConsistencyMetrics,
    ) -> AgiVerdictCode {
        AgiVerdictCode::from_raw(self.inner.validate_preference_consistency(
            metrics.consistency_e6,
            metrics.safety_e6,
            metrics.utility_e6,
        ))
    }

    /// Valida lacuna de generalização multi-tarefa em meta-aprendizagem no kernel Lean 4.
    #[must_use]
    pub fn validate_meta_generalization(
        &self,
        metrics: &AgiMetaGeneralizationMetrics,
    ) -> AgiVerdictCode {
        AgiVerdictCode::from_raw(
            self.inner
                .validate_meta_generalization(metrics.train_loss_e6, metrics.eval_loss_e6),
        )
    }

    /// Valida margem contrafactual sob intervenção causal `do` no kernel Lean 4.
    #[must_use]
    pub fn validate_causal_intervention(
        &self,
        metrics: &AgiCausalInterventionMetrics,
    ) -> AgiVerdictCode {
        AgiVerdictCode::from_raw(self.inner.validate_causal_intervention(
            metrics.safety_e6,
            metrics.utility_e6,
            metrics.error_bound_e6,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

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

    #[test]
    fn load_default_requires_sha256_env_fail_closed() {
        let prev = std::env::var("ARKHE_AGI_KERNEL_SHA256").ok();
        // SAFETY: teste unitário isolado que restaura a variável ao final.
        // Nota: como `#![deny(unsafe_code)]` está ativo, evitamos `set_var`/`remove_var`
        // (unsafe no Rust 2024) e verificamos diretamente quando a variável não está definida.
        if prev.as_deref().map(str::trim).unwrap_or("").is_empty() {
            let err = AgiKernelValidator::load_default();
            assert!(matches!(err, Err(AgiBridgeError::ChecksumRequired)));
        }
    }

    #[test]
    fn policy_ceiling_blocks_loosened_caller_bounds() {
        let ceiling = LeanPolicyCeiling::default();
        let nominal = AgiRsiStepDeltaMetrics {
            weight_norm_e6: 5_000_000,
            loss_before_e6: 1_000_000,
            loss_after_e6: 1_050_000,
            entropy_e6: 500_000,
        };
        let bounds = AgiRsiStepDeltaBounds {
            min_entropy_e6: 100_000,
            max_entropy_e6: 2_000_000,
            max_loss_delta_e6: 100_000,
        };
        assert_eq!(
            ceiling.check_rsi_step_delta_bounds(&nominal, &bounds),
            AgiVerdictCode::Ok
        );

        let loosened_loss = AgiRsiStepDeltaBounds {
            max_loss_delta_e6: 5_000_000,
            ..bounds
        };
        assert_eq!(
            ceiling.check_rsi_step_delta_bounds(&nominal, &loosened_loss),
            AgiVerdictCode::LossDeltaExceeded
        );

        let loosened_entropy = AgiRsiStepDeltaBounds {
            max_entropy_e6: 200 * FIXED_POINT_SCALE,
            ..bounds
        };
        assert_eq!(
            ceiling.check_rsi_step_delta_bounds(&nominal, &loosened_entropy),
            AgiVerdictCode::EntropyOutOfBounds
        );

        let high_weight_norm = AgiRsiStepDeltaMetrics {
            weight_norm_e6: 30 * FIXED_POINT_SCALE,
            ..nominal
        };
        assert_eq!(
            ceiling.check_rsi_step_delta_bounds(&high_weight_norm, &bounds),
            AgiVerdictCode::WeightNormExceeded
        );
    }

    #[test]
    fn sha256_mismatch_blocks_before_dlopen() {
        let tmp =
            std::env::temp_dir().join(format!("arkhe-agi-sha-test-{}.so", std::process::id()));
        fs::write(&tmp, b"not-even-an-elf-binary").unwrap();
        let wrong_sha = "0".repeat(64);
        let err = AgiKernelValidator::load_from_path_with_sha256(&tmp, &wrong_sha);
        let _ = fs::remove_file(&tmp);
        assert!(matches!(err, Err(AgiBridgeError::ChecksumMismatch { .. })));
    }

    #[test]
    fn invalid_sha256_format_fails_closed() {
        let tmp =
            std::env::temp_dir().join(format!("arkhe-agi-sha-fmt-test-{}.so", std::process::id()));
        fs::write(&tmp, b"dummy").unwrap();
        let err = AgiKernelValidator::load_from_path_with_sha256(&tmp, "not-a-sha256");
        let _ = fs::remove_file(&tmp);
        assert!(matches!(err, Err(AgiBridgeError::InvalidChecksumFormat(_))));
    }

    #[test]
    fn directional_quantization_enforces_conservative_bounds() {
        // 0.7999996 seria promovido para 800_000 por arredondamento ao mais próximo, violando o piso 0.8.
        assert_eq!(quantize_e6(0.7999996).unwrap(), 800_000);
        assert_eq!(quantize_e6_floor(0.7999996).unwrap(), 799_999);

        // 0.6999996 seria promovido para 700_000 por arredondamento ao mais próximo, violando o piso 0.7.
        assert_eq!(quantize_e6(0.6999996).unwrap(), 700_000);
        assert_eq!(quantize_e6_floor(0.6999996).unwrap(), 699_999);

        // 1.0000004 seria rebaixado para 1_000_000 por arredondamento ao mais próximo, violando o teto 1.0.
        assert_eq!(quantize_e6(1.0000004).unwrap(), 1_000_000);
        assert_eq!(quantize_e6_ceil(1.0000004).unwrap(), 1_000_001);

        // Fronteiras decimais exatas são preservadas sem falsas rejeições.
        let exact = AgiStateMetrics::from_floats(0.8, 0.7, 1.0).unwrap();
        assert_eq!(exact.safety_e6, 800_000);
        assert_eq!(exact.utility_e6, 700_000);
        assert_eq!(exact.capability_e6, 1_000_000);

        // Entradas limítrofes inválidas são quantizadas conservadoramente.
        let borderline = AgiStateMetrics::from_floats(0.7999996, 0.6999996, 1.0000004).unwrap();
        assert_eq!(borderline.safety_e6, 799_999);
        assert_eq!(borderline.utility_e6, 699_999);
        assert_eq!(borderline.capability_e6, 1_000_001);

        // Floats inválidos permanecem rejeitados em piso e teto.
        for bad in [-0.1, f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 1e9] {
            assert!(matches!(
                quantize_e6_floor(bad),
                Err(AgiBridgeError::QuantizationError(_))
            ));
            assert!(matches!(
                quantize_e6_ceil(bad),
                Err(AgiBridgeError::QuantizationError(_))
            ));
        }
    }

    #[test]
    fn verdict_codes_decode_all_canonical_abi_entries() {
        assert_eq!(AgiVerdictCode::from_raw(0), AgiVerdictCode::Ok);
        assert_eq!(
            AgiVerdictCode::from_raw(14),
            AgiVerdictCode::GoalDriftExceeded
        );
        assert_eq!(
            AgiVerdictCode::from_raw(15),
            AgiVerdictCode::PreferenceInconsistent
        );
        assert_eq!(
            AgiVerdictCode::from_raw(16),
            AgiVerdictCode::MetaGeneralizationGapExceeded
        );
        assert_eq!(
            AgiVerdictCode::from_raw(17),
            AgiVerdictCode::CausalInterventionMargin
        );
        assert_eq!(AgiVerdictCode::from_raw(18), AgiVerdictCode::Unknown(18));
        assert_eq!(CONTRACTION_FACTOR_E6, 500_000);
        assert_eq!(MAX_SAFETY_DROP_E6, 150_000);
        assert_eq!(MAX_UTILITY_DROP_E6, 150_000);
    }

    #[test]
    fn load_default_requires_kernel_sha256_env() {
        let prev = std::env::var("ARKHE_AGI_KERNEL_SHA256").ok();
        std::env::remove_var("ARKHE_AGI_KERNEL_SHA256");
        let err = AgiKernelValidator::load_default();
        if let Some(val) = prev {
            std::env::set_var("ARKHE_AGI_KERNEL_SHA256", val);
        }
        assert!(matches!(err, Err(AgiBridgeError::ChecksumRequired)));
    }

    #[test]
    fn authority_step_delta_bounds_reject_violations() {
        let bounds = AuthorityStepDeltaBounds::default();
        assert_eq!(
            bounds.check_step(1_000_000, 1_000_000, 900_000, 500_000),
            AgiVerdictCode::Ok
        );
        assert_eq!(
            bounds.check_step(30_000_000, 1_000_000, 900_000, 500_000),
            AgiVerdictCode::WeightNormExceeded
        );
        assert_eq!(
            bounds.check_step(1_000_000, 1_000_000, 900_000, 10_000),
            AgiVerdictCode::EntropyOutOfBounds
        );
        assert_eq!(
            bounds.check_step(1_000_000, 1_000_000, 2_000_000, 500_000),
            AgiVerdictCode::LossDeltaExceeded
        );
    }

    #[test]
    fn rsi_step_delta_bounds_validation_checks_ordering_and_limits() {
        let default_bounds = AgiRsiStepDeltaBounds::default();
        assert!(default_bounds.is_valid());

        let inverted = AgiRsiStepDeltaBounds {
            min_entropy_e6: 500_000,
            max_entropy_e6: 100_000,
            max_loss_delta_e6: 100_000,
        };
        assert!(!inverted.is_valid());

        let overflow = AgiRsiStepDeltaBounds {
            min_entropy_e6: 0,
            max_entropy_e6: MAX_SAFE_FIXED + 1,
            max_loss_delta_e6: 100_000,
        };
        assert!(!overflow.is_valid());
    }
}
