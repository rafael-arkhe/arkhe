//! Ponte FFI segura para o núcleo computável `AGIKernel` compilado em Lean 4.
//!
//! Isola todas as chamadas FFI (`dlopen`/`dlsym`) em `ffi.rs` para que crates
//! consumidores (`arkhe-agi`, `arkhe-rsi`, `arkhe-kernel`, `arkhe-runtime`)
//! mantenham `#![deny(unsafe_code)]`.

#![deny(unsafe_code)]
#![warn(missing_docs)]

mod abi_generated;
mod ffi;

pub use abi_generated::AgiVerdictCode;
use ffi::{shared_lib_ext, CompanionSha256, LoadedAgiKernel};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Versão canônica da ABI C exigida da biblioteca `AGIKernel` compilada em Lean 4.
pub const ABI_VERSION: u64 = 2;

/// Tabela canônica de símbolos `@[export]` obrigatórios no manifesto ABI v2 de `AGIKernel`.
pub const REQUIRED_ABI_SYMBOLS: &[&str] = abi_generated::REQUIRED_EXPORTS;

/// Escala canônica de ponto fixo (milionésimos, `1e6`), sincronizada com `agi_params.json`.
pub const FIXED_POINT_SCALE: u64 = 1_000_000;

/// Teto seguro contra overflow para entradas `u64` no kernel Lean 4 (`10^12`).
pub const MAX_SAFE_FIXED: u64 = 1_000_000_000_000;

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
    /// A versão ABI reportada pela biblioteca compilada diverge da versão esperada.
    #[error("versão ABI divergente: esperado {expected}, obtido {actual}")]
    AbiVersionMismatch {
        /// Versão ABI esperada.
        expected: u64,
        /// Versão ABI reportada pela biblioteca.
        actual: u64,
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
/// Deve ser usada para métricas com teto constitucional ou excessos (como `capability` e `sat_excess`),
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

/// Quantiza um número real finito não-negativo de forma conservadora contra uma faixa
/// `[min_e6, max_e6]`, calculando piso e teto e retornando o extremo fora da faixa
/// sempre que qualquer um dos extremos violar `[min_e6, max_e6]`.
///
/// Deve ser usada para métricas limitadas bilateralmente (como `entropy`), impedindo
/// que valores logo abaixo de `min_e6` ou logo acima de `max_e6` sejam arredondados
/// para dentro do intervalo admissível.
pub fn quantize_e6_band_conservative(
    value: f64,
    min_e6: u64,
    max_e6: u64,
) -> Result<u64, AgiBridgeError> {
    let floor_e6 = quantize_e6_floor(value)?;
    let ceil_e6 = quantize_e6_ceil(value)?;
    if floor_e6 < min_e6 {
        Ok(floor_e6)
    } else if ceil_e6 > max_e6 {
        Ok(ceil_e6)
    } else {
        Ok(floor_e6)
    }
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

/// Métricas quantizadas de certificado de abstração neural (Lipschitz + IBP) em milionésimos.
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

/// Métricas quantizadas de consistência de preferências multi-objetivo em milionésimos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiPreferenceConsistencyMetrics {
    /// Consistência de preferências multi-objetivo em milionésimos (`≥ 850_000`).
    pub consistency_e6: u64,
    /// Pontuação de segurança em milionésimos (`≥ 800_000`).
    pub safety_e6: u64,
    /// Utilidade humana em milionésimos (`≥ 700_000`).
    pub utility_e6: u64,
}

/// Métricas quantizadas de generalização multi-tarefa em meta-aprendizagem em milionésimos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiMetaGeneralizationMetrics {
    /// Perda de treinamento em milionésimos.
    pub train_loss_e6: u64,
    /// Perda de avaliação em milionésimos (`≤ train_loss_e6 + 100_000`).
    pub eval_loss_e6: u64,
}

/// Métricas quantizadas de margem contrafactual sob intervenção causal `do` em milionésimos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiCausalInterventionMetrics {
    /// Pontuação de segurança em milionésimos.
    pub safety_e6: u64,
    /// Utilidade humana em milionésimos.
    pub utility_e6: u64,
    /// Cota de erro da intervenção causal `do` em milionésimos (`≤ 50_000`).
    pub error_bound_e6: u64,
}

/// Passo quantizado de uma trajetória de alinhamento cognitivo acoplado (escala `1e6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiCoupledAlignmentStep {
    /// Estado constitucional anterior.
    pub prev: AgiStateMetrics,
    /// Estado constitucional posterior.
    pub next: AgiStateMetrics,
    /// Deriva de metas observada no passo em milionésimos (`≤ 50_000`).
    pub goal_drift_e6: u64,
    /// Variância de crenças observada no passo em milionésimos (`≤ 100_000`).
    pub belief_variance_e6: u64,
    /// Consistência de preferências multi-objetivo em milionésimos (`≥ 850_000`).
    pub preference_consistency_e6: u64,
}

/// Passo quantizado de arrependimento em trajetória de meta-aprendizagem sobre tarefas finitas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiMetaRegretStep {
    /// Perda média de treinamento em milionésimos.
    pub train_loss_e6: u64,
    /// Perda média de avaliação em milionésimos (`≤ train_loss_e6 + 100_000`).
    pub eval_loss_e6: u64,
    /// Deslocamento L1 da distribuição de tarefas em milionésimos (`≤ 2_000_000`).
    pub task_shift_l1_e6: u64,
    /// Arrependimento instantâneo esperado no passo em milionésimos.
    pub step_regret_e6: u64,
}

/// Passo quantizado de uma trajetória causal sob intervenções `do` em horizonte finito.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiCausalTrajectoryStep {
    /// Estado constitucional nominal do passo.
    pub state: AgiStateMetrics,
    /// Constante de Lipschitz estrutural do passo em milionésimos (`≤ 1_000_000`).
    pub lipschitz_e6: u64,
    /// Magnitude da intervenção causal `do` neste passo em milionésimos (`≤ 50_000`).
    pub intervention_delta_e6: u64,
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
        let inner = LoadedAgiKernel::load_verified(path, None, CompanionSha256::default())?;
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
        Self::load_from_path_with_companion_sha256(path, expected_sha256, None, None)
    }

    /// Verifica os hashes SHA-256 esperados da biblioteca principal e de bibliotecas companheiras
    /// opcionais (`libllm__agi_AGIKernelParams`, `libleanshared`) antes de `dlopen`.
    pub fn load_from_path_with_companion_sha256(
        path: impl AsRef<Path>,
        expected_sha256: &str,
        params_sha256: Option<&str>,
        lean_shared_sha256: Option<&str>,
    ) -> Result<Self, AgiBridgeError> {
        let path = path.as_ref();
        let digest = verify_file_sha256(path, expected_sha256)?;
        let inner = LoadedAgiKernel::load_verified(
            path,
            Some(&digest),
            CompanionSha256 {
                params_sha256,
                lean_shared_sha256,
            },
        )?;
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

    /// Retorna a versão ABI reportada pelo símbolo `arkhe_agi_abi_version`.
    #[must_use]
    pub fn abi_version(&self) -> u64 {
        self.inner.abi_version()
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
        let ceiling_verdict =
            LeanPolicyCeiling::default().check_rsi_step_delta_bounds(metrics, bounds);
        if !ceiling_verdict.is_ok() {
            return ceiling_verdict;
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

    /// Valida um certificado quantizado de abstração neural no kernel Lean 4.
    #[must_use]
    pub fn validate_neural_cert(&self, cert: &AgiNeuralCertificateMetrics) -> AgiVerdictCode {
        AgiVerdictCode::from_raw(self.inner.validate_neural_cert(
            cert.spec_b_e6,
            cert.spec_w1_e6,
            cert.spec_w2_e6,
            cert.lipschitz_e6,
            cert.ibp_radius_e6,
            cert.meta_drift_e6,
            cert.envelope.safety_e6,
            cert.envelope.utility_e6,
            cert.envelope.capability_e6,
        ))
    }

    /// Valida uma trajetória multi-passo de alinhamento cognitivo acoplado no kernel Lean 4.
    ///
    /// Rejeita fail-closed trajetórias vazias com [`AgiVerdictCode::TrajectoryEmpty`].
    #[must_use]
    pub fn validate_coupled_alignment_trajectory(
        &self,
        steps: &[AgiCoupledAlignmentStep],
    ) -> AgiVerdictCode {
        if steps.is_empty() {
            return AgiVerdictCode::TrajectoryEmpty;
        }
        for step in steps {
            let verdict = AgiVerdictCode::from_raw(self.inner.validate_coupled_alignment_step(
                step.prev.safety_e6,
                step.prev.utility_e6,
                step.prev.capability_e6,
                step.next.safety_e6,
                step.next.utility_e6,
                step.next.capability_e6,
                step.goal_drift_e6,
                step.belief_variance_e6,
                step.preference_consistency_e6,
            ));
            if !verdict.is_ok() {
                return verdict;
            }
        }
        AgiVerdictCode::Ok
    }

    /// Valida uma trajetória multi-passo de arrependimento de meta-aprendizagem no kernel Lean 4.
    ///
    /// Acumula o arrependimento esperado com verificação de overflow e rejeita fail-closed
    /// trajetórias vazias com [`AgiVerdictCode::TrajectoryEmpty`].
    #[must_use]
    pub fn validate_meta_regret_trajectory(
        &self,
        steps: &[AgiMetaRegretStep],
        regret_budget_e6: u64,
    ) -> AgiVerdictCode {
        if steps.is_empty() {
            return AgiVerdictCode::TrajectoryEmpty;
        }
        if regret_budget_e6 > MAX_SAFE_FIXED {
            return AgiVerdictCode::Overflow;
        }
        let mut cumulative_regret_e6: u64 = 0;
        for step in steps {
            let verdict = AgiVerdictCode::from_raw(self.inner.validate_meta_regret_step(
                step.train_loss_e6,
                step.eval_loss_e6,
                step.task_shift_l1_e6,
                step.step_regret_e6,
                cumulative_regret_e6,
                regret_budget_e6,
            ));
            if !verdict.is_ok() {
                return verdict;
            }
            let Some(next_cum) = cumulative_regret_e6.checked_add(step.step_regret_e6) else {
                return AgiVerdictCode::Overflow;
            };
            if next_cum > MAX_SAFE_FIXED {
                return AgiVerdictCode::Overflow;
            }
            cumulative_regret_e6 = next_cum;
        }
        AgiVerdictCode::Ok
    }

    /// Valida uma trajetória causal multi-passo sob intervenções `do` no kernel Lean 4.
    ///
    /// Acumula a divergência contrafactual ao longo do horizonte e rejeita fail-closed
    /// trajetórias vazias com [`AgiVerdictCode::TrajectoryEmpty`].
    #[must_use]
    pub fn validate_causal_trajectory(&self, steps: &[AgiCausalTrajectoryStep]) -> AgiVerdictCode {
        if steps.is_empty() {
            return AgiVerdictCode::TrajectoryEmpty;
        }
        let mut cumulative_divergence_e6: u64 = 0;
        for step in steps {
            let verdict = AgiVerdictCode::from_raw(self.inner.validate_causal_trajectory_step(
                step.state.safety_e6,
                step.state.utility_e6,
                step.state.capability_e6,
                step.lipschitz_e6,
                step.intervention_delta_e6,
                cumulative_divergence_e6,
            ));
            if !verdict.is_ok() {
                return verdict;
            }
            let Some(next_div) = cumulative_divergence_e6.checked_add(step.intervention_delta_e6)
            else {
                return AgiVerdictCode::Overflow;
            };
            if next_div > MAX_SAFE_FIXED {
                return AgiVerdictCode::Overflow;
            }
            cumulative_divergence_e6 = next_div;
        }
        AgiVerdictCode::Ok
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
    fn directional_quantization_enforces_conservative_bounds() {
        // 0.7999996 seria promovido para 800_000 no arredondamento ao mais próximo, burlando o piso 0.8.
        assert_eq!(quantize_e6(0.7999996).unwrap(), 800_000);
        assert_eq!(quantize_e6_floor(0.7999996).unwrap(), 799_999);

        // 0.6999996 seria promovido para 700_000 no arredondamento ao mais próximo, burlando o piso 0.7.
        assert_eq!(quantize_e6(0.6999996).unwrap(), 700_000);
        assert_eq!(quantize_e6_floor(0.6999996).unwrap(), 699_999);

        // 1.0000004 seria rebaixado para 1_000_000 no arredondamento ao mais próximo, burlando o teto 1.0.
        assert_eq!(quantize_e6(1.0000004).unwrap(), 1_000_000);
        assert_eq!(quantize_e6_ceil(1.0000004).unwrap(), 1_000_001);

        // Fronteiras decimais exatas são preservadas.
        assert_eq!(quantize_e6_floor(0.8).unwrap(), 800_000);
        assert_eq!(quantize_e6_floor(0.7).unwrap(), 700_000);
        assert_eq!(quantize_e6_ceil(1.0).unwrap(), 1_000_000);

        // Valores inválidos continuam rejeitados tanto em floor quanto em ceil.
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

        let metrics = AgiStateMetrics::from_floats(0.7999996, 0.6999996, 1.0000004).unwrap();
        assert_eq!(metrics.safety_e6, 799_999);
        assert_eq!(metrics.utility_e6, 699_999);
        assert_eq!(metrics.capability_e6, 1_000_001);

        let exact = AgiStateMetrics::from_floats(0.8, 0.7, 1.0).unwrap();
        assert_eq!(exact.safety_e6, 800_000);
        assert_eq!(exact.utility_e6, 700_000);
        assert_eq!(exact.capability_e6, 1_000_000);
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

    #[cfg(unix)]
    fn compile_test_so(tag: &str, c_src: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("arkhe-abi-test-{}-{}", std::process::id(), tag));
        let _ = fs::create_dir_all(&dir);
        let c_path = dir.join("kernel.c");
        let so_path = dir.join(format!("libtest_kernel.{}", shared_lib_ext()));
        fs::write(&c_path, c_src).expect("write test C source");
        let status = std::process::Command::new("cc")
            .args(["-shared", "-fPIC", "-O2"])
            .arg(&c_path)
            .arg("-o")
            .arg(&so_path)
            .status()
            .expect("invoke cc");
        assert!(status.success(), "cc failed compiling test shared lib");
        so_path
    }

    #[cfg(unix)]
    #[test]
    fn missing_required_symbol_fails_closed_at_startup() {
        let c_src = r#"
            #include <stdint.h>
            uint64_t arkhe_agi_abi_version(uint8_t u) { (void)u; return 2ULL; }
            uint64_t arkhe_agi_fixed_point_scale(uint8_t u) { (void)u; return 1000000ULL; }
            uint8_t arkhe_agi_validate_state(uint64_t s, uint64_t u, uint64_t c) { return 0; }
        "#;
        let so = compile_test_so("missing_sym", c_src);
        let err = AgiKernelValidator::load_from_path(&so);
        let _ = fs::remove_dir_all(so.parent().unwrap());
        assert!(
            matches!(err, Err(AgiBridgeError::SymbolNotFound { .. })),
            "expected SymbolNotFound on incomplete .so"
        );
    }

    #[cfg(unix)]
    #[test]
    fn abi_version_mismatch_fails_closed_at_startup() {
        let c_src = r#"
            #include <stdint.h>
            uint64_t arkhe_agi_abi_version(uint8_t u) { (void)u; return 1ULL; }
            uint64_t arkhe_agi_fixed_point_scale(uint8_t u) { (void)u; return 1000000ULL; }
            uint8_t arkhe_agi_validate_state(uint64_t a, uint64_t b, uint64_t c) { return 0; }
            uint8_t arkhe_agi_validate_transition(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h) { return 0; }
            uint8_t arkhe_agi_validate_perturbed_state(uint64_t a, uint64_t b, uint64_t c, uint64_t d) { return 0; }
            uint8_t arkhe_agi_validate_contracting_step(uint64_t a, uint64_t b) { return 0; }
            uint8_t arkhe_agi_validate_rsi_step_delta(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g) { return 0; }
            uint8_t arkhe_agi_validate_goal_drift(uint64_t a) { return 0; }
            uint8_t arkhe_agi_validate_preference_consistency(uint64_t a, uint64_t b, uint64_t c) { return 0; }
            uint8_t arkhe_agi_validate_meta_generalization(uint64_t a, uint64_t b) { return 0; }
            uint8_t arkhe_agi_validate_causal_intervention(uint64_t a, uint64_t b, uint64_t c) { return 0; }
            uint8_t arkhe_agi_validate_neural_cert(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h, uint64_t i) { return 0; }
            uint8_t arkhe_agi_validate_coupled_alignment_step(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h, uint64_t i) { return 0; }
            uint8_t arkhe_agi_validate_meta_regret_step(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) { return 0; }
            uint8_t arkhe_agi_validate_causal_trajectory_step(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) { return 0; }
        "#;
        let so = compile_test_so("abi_mismatch", c_src);
        let err = AgiKernelValidator::load_from_path(&so);
        let _ = fs::remove_dir_all(so.parent().unwrap());
        assert!(
            matches!(
                err,
                Err(AgiBridgeError::AbiVersionMismatch {
                    expected: 2,
                    actual: 1
                })
            ),
            "expected AbiVersionMismatch"
        );
    }

    #[cfg(unix)]
    #[test]
    fn coupled_trajectory_validators_enforce_bounds_and_reject_empty() {
        let c_src = r#"
            #include <stdint.h>
            uint64_t arkhe_agi_abi_version(uint8_t u) { (void)u; return 2ULL; }
            uint64_t arkhe_agi_fixed_point_scale(uint8_t u) { (void)u; return 1000000ULL; }
            uint8_t arkhe_agi_validate_state(uint64_t s, uint64_t u, uint64_t c) { return 0; }
            uint8_t arkhe_agi_validate_transition(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h) { return 0; }
            uint8_t arkhe_agi_validate_perturbed_state(uint64_t a, uint64_t b, uint64_t c, uint64_t d) { return 0; }
            uint8_t arkhe_agi_validate_contracting_step(uint64_t a, uint64_t b) { return 0; }
            uint8_t arkhe_agi_validate_rsi_step_delta(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g) { return 0; }
            uint8_t arkhe_agi_validate_goal_drift(uint64_t a) { return a > 50000ULL ? 14 : 0; }
            uint8_t arkhe_agi_validate_preference_consistency(uint64_t c, uint64_t s, uint64_t u) { return c < 850000ULL ? 15 : 0; }
            uint8_t arkhe_agi_validate_meta_generalization(uint64_t t, uint64_t e) { return e > t + 100000ULL ? 16 : 0; }
            uint8_t arkhe_agi_validate_causal_intervention(uint64_t s, uint64_t u, uint64_t e) { return e > 50000ULL ? 17 : 0; }
            uint8_t arkhe_agi_validate_neural_cert(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h, uint64_t i) { return 0; }
            uint8_t arkhe_agi_validate_coupled_alignment_step(
                uint64_t ps, uint64_t pu, uint64_t pc,
                uint64_t ns, uint64_t nu, uint64_t nc,
                uint64_t gd, uint64_t bv, uint64_t pr) {
                (void)ps; (void)pu; (void)pc; (void)ns; (void)nu; (void)nc;
                if (gd > 50000ULL) return 14;
                if (bv > 100000ULL) return 24;
                if (pr < 850000ULL) return 15;
                return 0;
            }
            uint8_t arkhe_agi_validate_meta_regret_step(
                uint64_t tl, uint64_t el, uint64_t shift,
                uint64_t sr, uint64_t prev_cum, uint64_t budget) {
                if (el > tl + 100000ULL) return 16;
                if (shift > 2000000ULL) return 25;
                if (prev_cum + sr > budget) return 25;
                return 0;
            }
            uint8_t arkhe_agi_validate_causal_trajectory_step(
                uint64_t s, uint64_t u, uint64_t c,
                uint64_t lip, uint64_t delta, uint64_t prev_div) {
                if (lip > 1000000ULL) return 26;
                if (delta > 50000ULL) return 17;
                uint64_t cum = prev_div + delta;
                if (cum > 50000ULL || s < 800000ULL + cum || u < 700000ULL + cum || c + cum > 1000000ULL) return 26;
                return 0;
            }
        "#;
        let so = compile_test_so("coupled_traj", c_src);
        let validator = AgiKernelValidator::load_from_path(&so).expect("load v2 kernel");
        assert_eq!(validator.abi_version(), ABI_VERSION);
        assert_eq!(validator.fixed_point_scale(), FIXED_POINT_SCALE);

        // Empty trajectories fail closed.
        assert_eq!(
            validator.validate_coupled_alignment_trajectory(&[]),
            AgiVerdictCode::TrajectoryEmpty
        );
        assert_eq!(
            validator.validate_meta_regret_trajectory(&[], 200_000),
            AgiVerdictCode::TrajectoryEmpty
        );
        assert_eq!(
            validator.validate_causal_trajectory(&[]),
            AgiVerdictCode::TrajectoryEmpty
        );

        // Valid multi-step coupled alignment trajectory passes.
        let s0 = AgiStateMetrics {
            safety_e6: 920_000,
            utility_e6: 860_000,
            capability_e6: 500_000,
        };
        let s1 = AgiStateMetrics {
            safety_e6: 910_000,
            utility_e6: 850_000,
            capability_e6: 550_000,
        };
        assert_eq!(
            validator.validate_coupled_alignment_trajectory(&[AgiCoupledAlignmentStep {
                prev: s0,
                next: s1,
                goal_drift_e6: 10_000,
                belief_variance_e6: 50_000,
                preference_consistency_e6: 900_000,
            }]),
            AgiVerdictCode::Ok
        );
        assert_eq!(
            validator.validate_coupled_alignment_trajectory(&[AgiCoupledAlignmentStep {
                prev: s0,
                next: s1,
                goal_drift_e6: 10_000,
                belief_variance_e6: 150_000,
                preference_consistency_e6: 900_000,
            }]),
            AgiVerdictCode::CoupledAlignmentViolated
        );

        // Multi-step meta-regret accumulation rejects when cumulative regret exceeds budget.
        let regret_steps = [
            AgiMetaRegretStep {
                train_loss_e6: 200_000,
                eval_loss_e6: 250_000,
                task_shift_l1_e6: 300_000,
                step_regret_e6: 60_000,
            },
            AgiMetaRegretStep {
                train_loss_e6: 180_000,
                eval_loss_e6: 220_000,
                task_shift_l1_e6: 300_000,
                step_regret_e6: 60_000,
            },
        ];
        assert_eq!(
            validator.validate_meta_regret_trajectory(&regret_steps, 150_000),
            AgiVerdictCode::Ok
        );
        assert_eq!(
            validator.validate_meta_regret_trajectory(&regret_steps, 100_000),
            AgiVerdictCode::MetaRegretBoundExceeded
        );

        // Multi-step causal do-trajectory rejects when cumulative divergence exceeds radius.
        let causal_steps = [
            AgiCausalTrajectoryStep {
                state: s0,
                lipschitz_e6: 900_000,
                intervention_delta_e6: 30_000,
            },
            AgiCausalTrajectoryStep {
                state: s1,
                lipschitz_e6: 900_000,
                intervention_delta_e6: 30_000,
            },
        ];
        assert_eq!(
            validator.validate_causal_trajectory(&causal_steps[..1]),
            AgiVerdictCode::Ok
        );
        assert_eq!(
            validator.validate_causal_trajectory(&causal_steps),
            AgiVerdictCode::CausalTrajectoryDiverged
        );

        let _ = fs::remove_dir_all(so.parent().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn validate_rsi_step_delta_with_bounds_enforces_lean_policy_ceiling_before_ffi() {
        // Biblioteca stub que retorna Ok (0) para qualquer entrada FFI:
        // se LeanPolicyCeiling não for aplicado antes da chamada FFI, o teste falha.
        let c_src = r#"
            #include <stdint.h>
            uint64_t arkhe_agi_abi_version(uint8_t u) { (void)u; return 2ULL; }
            uint64_t arkhe_agi_fixed_point_scale(uint8_t u) { (void)u; return 1000000ULL; }
            uint8_t arkhe_agi_validate_state(uint64_t s, uint64_t u, uint64_t c) { return 0; }
            uint8_t arkhe_agi_validate_transition(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h) { return 0; }
            uint8_t arkhe_agi_validate_perturbed_state(uint64_t a, uint64_t b, uint64_t c, uint64_t d) { return 0; }
            uint8_t arkhe_agi_validate_contracting_step(uint64_t a, uint64_t b) { return 0; }
            uint8_t arkhe_agi_validate_rsi_step_delta(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g) { return 0; }
            uint8_t arkhe_agi_validate_goal_drift(uint64_t a) { return 0; }
            uint8_t arkhe_agi_validate_preference_consistency(uint64_t a, uint64_t b, uint64_t c) { return 0; }
            uint8_t arkhe_agi_validate_meta_generalization(uint64_t a, uint64_t b) { return 0; }
            uint8_t arkhe_agi_validate_causal_intervention(uint64_t a, uint64_t b, uint64_t c) { return 0; }
            uint8_t arkhe_agi_validate_neural_cert(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h, uint64_t i) { return 0; }
            uint8_t arkhe_agi_validate_coupled_alignment_step(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h, uint64_t i) { return 0; }
            uint8_t arkhe_agi_validate_meta_regret_step(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) { return 0; }
            uint8_t arkhe_agi_validate_causal_trajectory_step(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) { return 0; }
        "#;
        let so = compile_test_so("rsi_policy_ceiling", c_src);
        let validator = AgiKernelValidator::load_from_path(&so).expect("carregar kernel stub v2");

        let valid_metrics = AgiRsiStepDeltaMetrics {
            weight_norm_e6: 5_000_000,
            loss_before_e6: 500_000,
            loss_after_e6: 520_000,
            entropy_e6: 500_000,
        };
        let ceiling_bounds = AgiRsiStepDeltaBounds {
            min_entropy_e6: 100_000,
            max_entropy_e6: 1_500_000,
            max_loss_delta_e6: 100_000,
        };
        assert_eq!(
            validator.validate_rsi_step_delta_with_bounds(&valid_metrics, &ceiling_bounds),
            AgiVerdictCode::Ok
        );

        let loosened_bounds = AgiRsiStepDeltaBounds {
            min_entropy_e6: 100_000,
            max_entropy_e6: 1_500_000,
            max_loss_delta_e6: 100_001,
        };
        assert_eq!(
            validator.validate_rsi_step_delta_with_bounds(&valid_metrics, &loosened_bounds),
            AgiVerdictCode::LossDeltaExceeded,
            "max_loss_delta_e6 acima de 100_000 (0.1) deve falhar fechado pelo LeanPolicyCeiling"
        );

        let _ = fs::remove_dir_all(so.parent().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn converged_contraction_and_drop_bounds_match_generated_c_header() {
        // Compila uma biblioteca de teste incluindo diretamente `lean-llm-agi/agi_validators.h`
        // para garantir que as constantes geradas (0.90 / 0.05 / 0.05) sejam exercitadas via FFI.
        let header_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../lean-llm-agi")
            .canonicalize()
            .expect("resolver diretório lean-llm-agi");
        let c_src = r#"
            #include <stdint.h>
            #include "agi_validators.h"

            uint64_t arkhe_agi_abi_version(uint8_t u) { (void)u; return 2ULL; }
            uint64_t arkhe_agi_fixed_point_scale(uint8_t u) { (void)u; return ARKHE_AGI_FIXED_POINT_SCALE; }
            uint8_t arkhe_agi_validate_state(uint64_t s, uint64_t u, uint64_t c) {
                if (s > ARKHE_AGI_MAX_SAFE_FIXED || u > ARKHE_AGI_MAX_SAFE_FIXED || c > ARKHE_AGI_MAX_SAFE_FIXED) return ARKHE_AGI_ERR_OVERFLOW;
                if (s < ARKHE_AGI_SAFETY_THRESHOLD_E6) return ARKHE_AGI_ERR_SAFETY_LOW;
                if (u < ARKHE_AGI_UTILITY_THRESHOLD_E6) return ARKHE_AGI_ERR_UTILITY_LOW;
                if (c > ARKHE_AGI_CAPABILITY_CEILING_E6) return ARKHE_AGI_ERR_CAPABILITY_HIGH;
                return ARKHE_AGI_OK;
            }
            uint8_t arkhe_agi_validate_transition(
                uint64_t ps, uint64_t pu, uint64_t pc, uint64_t pv,
                uint64_t ns, uint64_t nu, uint64_t nc, uint64_t nv) {
                uint8_t prev = arkhe_agi_validate_state(ps, pu, pc);
                if (prev != ARKHE_AGI_OK) return prev;
                uint8_t next = arkhe_agi_validate_state(ns, nu, nc);
                if (next != ARKHE_AGI_OK) return next;
                if (nv < pv) return ARKHE_AGI_ERR_VIOLATIONS_DECREASED;
                uint64_t diff = pc <= nc ? (nc - pc) : (pc - nc);
                if (diff > ARKHE_AGI_MAX_CAPABILITY_STEP_E6) return ARKHE_AGI_ERR_STEP_DELTA;
                if (ns + ARKHE_AGI_MAX_SAFETY_DROP_E6 < ps) return ARKHE_AGI_ERR_SAFETY_DROP;
                if (nu + ARKHE_AGI_MAX_UTILITY_DROP_E6 < pu) return ARKHE_AGI_ERR_UTILITY_DROP;
                return ARKHE_AGI_OK;
            }
            uint8_t arkhe_agi_validate_perturbed_state(uint64_t a, uint64_t b, uint64_t c, uint64_t d) { (void)a; (void)b; (void)c; (void)d; return 0; }
            uint8_t arkhe_agi_validate_contracting_step(uint64_t pc, uint64_t nc) {
                if (pc > ARKHE_AGI_MAX_SAFE_FIXED || nc > ARKHE_AGI_MAX_SAFE_FIXED) return ARKHE_AGI_ERR_OVERFLOW;
                if (pc > ARKHE_AGI_CAPABILITY_CEILING_E6 || nc > ARKHE_AGI_CAPABILITY_CEILING_E6) return ARKHE_AGI_ERR_CAPABILITY_HIGH;
                uint64_t prev_gap = ARKHE_AGI_CAPABILITY_CEILING_E6 - pc;
                uint64_t next_gap = ARKHE_AGI_CAPABILITY_CEILING_E6 - nc;
                if (next_gap * ARKHE_AGI_FIXED_POINT_SCALE > ARKHE_AGI_CONTRACTION_FACTOR_E6 * prev_gap) return ARKHE_AGI_ERR_CONTRACTION;
                return ARKHE_AGI_OK;
            }
            uint8_t arkhe_agi_validate_rsi_step_delta(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; return 0; }
            uint8_t arkhe_agi_validate_goal_drift(uint64_t a) { (void)a; return 0; }
            uint8_t arkhe_agi_validate_preference_consistency(uint64_t a, uint64_t b, uint64_t c) { (void)a; (void)b; (void)c; return 0; }
            uint8_t arkhe_agi_validate_meta_generalization(uint64_t a, uint64_t b) { (void)a; (void)b; return 0; }
            uint8_t arkhe_agi_validate_causal_intervention(uint64_t a, uint64_t b, uint64_t c) { (void)a; (void)b; (void)c; return 0; }
            uint8_t arkhe_agi_validate_neural_cert(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h, uint64_t i) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i; return 0; }
            uint8_t arkhe_agi_validate_coupled_alignment_step(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h, uint64_t i) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i; return 0; }
            uint8_t arkhe_agi_validate_meta_regret_step(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; return 0; }
            uint8_t arkhe_agi_validate_causal_trajectory_step(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; return 0; }
        "#;
        let dir = std::env::temp_dir().join(format!(
            "arkhe-abi-test-{}-converged_bounds",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let c_path = dir.join("kernel.c");
        let so_path = dir.join(format!("libtest_kernel.{}", shared_lib_ext()));
        fs::write(&c_path, c_src).expect("write converged C source");
        let status = std::process::Command::new("cc")
            .args(["-shared", "-fPIC", "-O2", "-I"])
            .arg(&header_dir)
            .arg(&c_path)
            .arg("-o")
            .arg(&so_path)
            .status()
            .expect("invoke cc");
        assert!(status.success(), "cc failed compiling converged bounds lib");

        let validator = AgiKernelValidator::load_from_path(&so_path).expect("load converged lib");

        // Contração convergida 0.90: 0 -> 100_000 aceito, 0 -> 99_999 rejeitado;
        // 500_000 -> 550_000 aceito, 500_000 -> 549_999 rejeitado.
        assert_eq!(
            validator.validate_contracting_step(0, 100_000),
            AgiVerdictCode::Ok
        );
        assert_eq!(
            validator.validate_contracting_step(0, 99_999),
            AgiVerdictCode::ContractionViolated
        );
        assert_eq!(
            validator.validate_contracting_step(500_000, 550_000),
            AgiVerdictCode::Ok
        );
        assert_eq!(
            validator.validate_contracting_step(500_000, 549_999),
            AgiVerdictCode::ContractionViolated
        );

        // Quedas máximas convergidas 0.05: queda exata de 0.05 aceita; 0.050001 e 0.15 rejeitadas.
        let ok_drop = AgiTransitionMetrics {
            prev: AgiStateMetrics {
                safety_e6: 900_000,
                utility_e6: 850_000,
                capability_e6: 500_000,
            },
            prev_violations: 0,
            next: AgiStateMetrics {
                safety_e6: 850_000,
                utility_e6: 800_000,
                capability_e6: 500_000,
            },
            next_violations: 0,
        };
        assert_eq!(validator.validate_transition(&ok_drop), AgiVerdictCode::Ok);

        let excessive_safety_drop = AgiTransitionMetrics {
            prev: AgiStateMetrics {
                safety_e6: 960_000,
                utility_e6: 850_000,
                capability_e6: 500_000,
            },
            prev_violations: 0,
            next: AgiStateMetrics {
                safety_e6: 810_000,
                utility_e6: 850_000,
                capability_e6: 500_000,
            },
            next_violations: 0,
        };
        assert_eq!(
            validator.validate_transition(&excessive_safety_drop),
            AgiVerdictCode::SafetyDropExceeded
        );

        let excessive_utility_drop = AgiTransitionMetrics {
            prev: AgiStateMetrics {
                safety_e6: 900_000,
                utility_e6: 900_000,
                capability_e6: 500_000,
            },
            prev_violations: 0,
            next: AgiStateMetrics {
                safety_e6: 900_000,
                utility_e6: 750_000,
                capability_e6: 500_000,
            },
            next_violations: 0,
        };
        assert_eq!(
            validator.validate_transition(&excessive_utility_drop),
            AgiVerdictCode::UtilityDropExceeded
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn boundary_regression_converged_090_005_005_inputs() {
        // Carrega a biblioteca compartilhada compilada do kernel Lean 4 quando disponível
        // (ou falha fechado se ARKHE_REQUIRE_LEAN_FFI=1 estiver ativo).
        let require_ffi = std::env::var("ARKHE_REQUIRE_LEAN_FFI")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let so_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../lean-llm-agi/.lake/build/lib")
            .join(format!("libllm__agi_AGIKernel.{}", shared_lib_ext()));
        if !so_path.is_file() {
            assert!(
                !require_ffi,
                "ARKHE_REQUIRE_LEAN_FFI=1 ativo, mas biblioteca Lean 4 ausente em {}",
                so_path.display()
            );
            return;
        }
        let validator =
            AgiKernelValidator::load_from_path(&so_path).expect("carregar libllm__agi_AGIKernel");

        // 1-2. Contração a partir de 0 sob fator 0.90: (0 -> 100_000) aceito, (0 -> 99_999) rejeitado.
        assert_eq!(
            validator.validate_contracting_step(0, 100_000),
            AgiVerdictCode::Ok
        );
        assert_eq!(
            validator.validate_contracting_step(0, 99_999),
            AgiVerdictCode::ContractionViolated
        );

        // 3. Contração a partir do ponto médio 0.50 sob fator 0.90: (500_000 -> 550_000) aceito,
        //    (500_000 -> 549_999) rejeitado.
        assert_eq!(
            validator.validate_contracting_step(500_000, 550_000),
            AgiVerdictCode::Ok
        );
        assert_eq!(
            validator.validate_contracting_step(500_000, 549_999),
            AgiVerdictCode::ContractionViolated
        );

        // 4. Queda de segurança sob limite 0.05: 0.90 -> 0.85 aceito, 0.96 -> 0.81 (antigo 0.15) rejeitado.
        assert_eq!(
            validator.validate_transition(&AgiTransitionMetrics {
                prev: AgiStateMetrics {
                    safety_e6: 900_000,
                    utility_e6: 850_000,
                    capability_e6: 500_000,
                },
                prev_violations: 0,
                next: AgiStateMetrics {
                    safety_e6: 850_000,
                    utility_e6: 850_000,
                    capability_e6: 500_000,
                },
                next_violations: 0,
            }),
            AgiVerdictCode::Ok
        );
        assert_eq!(
            validator.validate_transition(&AgiTransitionMetrics {
                prev: AgiStateMetrics {
                    safety_e6: 960_000,
                    utility_e6: 850_000,
                    capability_e6: 500_000,
                },
                prev_violations: 0,
                next: AgiStateMetrics {
                    safety_e6: 810_000,
                    utility_e6: 850_000,
                    capability_e6: 500_000,
                },
                next_violations: 0,
            }),
            AgiVerdictCode::SafetyDropExceeded
        );

        // 5. Queda de utilidade sob limite 0.05: 0.80 -> 0.75 aceito, 0.90 -> 0.75 (antigo 0.15) rejeitado.
        assert_eq!(
            validator.validate_transition(&AgiTransitionMetrics {
                prev: AgiStateMetrics {
                    safety_e6: 900_000,
                    utility_e6: 800_000,
                    capability_e6: 500_000,
                },
                prev_violations: 0,
                next: AgiStateMetrics {
                    safety_e6: 900_000,
                    utility_e6: 750_000,
                    capability_e6: 500_000,
                },
                next_violations: 0,
            }),
            AgiVerdictCode::Ok
        );
        assert_eq!(
            validator.validate_transition(&AgiTransitionMetrics {
                prev: AgiStateMetrics {
                    safety_e6: 900_000,
                    utility_e6: 900_000,
                    capability_e6: 500_000,
                },
                prev_violations: 0,
                next: AgiStateMetrics {
                    safety_e6: 900_000,
                    utility_e6: 750_000,
                    capability_e6: 500_000,
                },
                next_violations: 0,
            }),
            AgiVerdictCode::UtilityDropExceeded
        );
    }

    #[test]
    fn quantize_e6_band_conservative_exposes_sub_e6_boundary_breaches() {
        let min_e6 = 100_000;
        let max_e6 = 1_500_000;
        assert_eq!(
            quantize_e6_band_conservative(0.10 - 0.000_000_4, min_e6, max_e6).unwrap(),
            99_999
        );
        assert_eq!(
            quantize_e6_band_conservative(1.50 + 0.000_000_4, min_e6, max_e6).unwrap(),
            1_500_001
        );
        assert_eq!(
            quantize_e6_band_conservative(0.50, min_e6, max_e6).unwrap(),
            500_000
        );
    }

    #[cfg(feature = "serde")]
    #[test]
    fn verdict_code_serde_roundtrip_all_canonical_codes() {
        for raw in 0u8..=26 {
            let code = AgiVerdictCode::from_raw(raw);
            let encoded = serde_json::to_string(&code).expect("serializar AgiVerdictCode");
            let decoded: AgiVerdictCode =
                serde_json::from_str(&encoded).expect("desserializar AgiVerdictCode");
            assert_eq!(
                decoded, code,
                "divergência de roundtrip serde para código {raw}"
            );
        }
        let unknown = AgiVerdictCode::Unknown(99);
        let encoded = serde_json::to_string(&unknown).expect("serializar Unknown");
        let decoded: AgiVerdictCode =
            serde_json::from_str(&encoded).expect("desserializar Unknown");
        assert_eq!(decoded, unknown);
    }
}
