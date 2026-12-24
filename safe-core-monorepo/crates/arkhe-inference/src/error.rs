use crate::registry::ModelId;
use thiserror::Error;

/// Enum `InferenceError`.
#[derive(Debug, Error)]
pub enum InferenceError {
    /// Variant `ModelNotFound`.
    #[error("Modelo não encontrado: {0}")]
    ModelNotFound(String),

    /// Variant `LoadFailed`.
    #[error("Falha ao carregar modelo: {0}")]
    LoadFailed(String),

    /// Variant `InferenceFailed`.
    #[error("Falha na inferência: {0}")]
    InferenceFailed(String),

    /// Variant `ContextOverflow`.
    #[error("Comprimento de contexto excedido: solicitado {requested}, máximo {max}")]
    ContextOverflow {
        /// Requested token count.
        requested: usize,
        /// Maximum supported token count.
        max: usize,
    },

    /// Variant `UnsupportedCapability`.
    #[error("Capacidade não suportada: {0}")]
    UnsupportedCapability(String),

    /// Variant `BackendNotAvailable`.
    #[error("Backend indisponível: {0}. Habilite a feature '{1}' em Cargo.toml")]
    BackendNotAvailable(String, String),

    /// Variant `Timeout`.
    #[error("Tempo limite excedido após {0:?}")]
    Timeout(std::time::Duration),

    /// Variant `NotReady`.
    #[error("Motor não está pronto: {model_id}")]
    NotReady {
        /// Identifier of the model that is not ready.
        model_id: ModelId,
    },

    /// Variant `InvalidRequest`.
    #[error("Requisição inválida: {0}")]
    InvalidRequest(String),

    /// Variant `RegistryValidationFailed`.
    #[error("Validação de registro falhou: {0}")]
    RegistryValidationFailed(String),

    /// Variant `AdvisoryOnlyViolation`.
    #[error("Violação de contenção ADVISORY_ONLY: {0}")]
    AdvisoryOnlyViolation(String),

    /// Violação de integridade criptográfica de pesos open-weight.
    #[error("Violação de integridade de pesos open-weight: {0}")]
    IntegrityViolation(String),

    /// Violação de contenção de interface ou ausência de ancoragem TEE para efeito executável.
    #[error("Violação de contenção de interface open-weight: {0}")]
    InterfaceContainmentViolation(String),

    /// Variant `Internal`.
    #[error("Erro interno de inferência: {0}")]
    Internal(String),
}

// Conversão manual — evita #[from] ArkheError que causaria acoplamento circular.
impl From<arkhe_core::ArkheError> for InferenceError {
    fn from(e: arkhe_core::ArkheError) -> Self {
        InferenceError::Internal(e.to_string())
    }
}
