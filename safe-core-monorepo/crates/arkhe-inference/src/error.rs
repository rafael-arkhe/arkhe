use crate::registry::ModelId;
use thiserror::Error;

/// Enum `InferenceError`.
#[derive(Debug, Error)]
pub enum InferenceError {
    /// Variant `ModelNotFound`.
    #[error("Model not found: {0}")]
    ModelNotFound(String),

    /// Variant `LoadFailed`.
    #[error("Model load failed: {0}")]
    LoadFailed(String),

    /// Variant `InferenceFailed`.
    #[error("Inference failed: {0}")]
    InferenceFailed(String),

    /// Variant `ContextOverflow`.
    #[error("Context length exceeded: requested {requested}, max {max}")]
    ContextOverflow {
        /// Requested token count.
        requested: usize,
        /// Maximum supported token count.
        max: usize,
    },

    /// Variant `UnsupportedCapability`.
    #[error("Unsupported capability: {0}")]
    UnsupportedCapability(String),

    /// Variant `BackendNotAvailable`.
    #[error("Backend not available: {0}. Enable feature '{1}' in Cargo.toml")]
    BackendNotAvailable(String, String),

    /// Variant `Timeout`.
    #[error("Timeout after {0:?}")]
    Timeout(std::time::Duration),

    /// Variant `NotReady`.
    #[error("Engine not ready: {model_id}")]
    NotReady {
        /// Identifier of the model that is not ready.
        model_id: ModelId,
    },

    /// Variant `InvalidRequest`.
    #[error("Invalid request: {0}")]
    InvalidRequest(String),

    /// Variant `Internal`.
    #[error("Internal inference error: {0}")]
    Internal(String),
}

// Conversão manual — evita #[from] ArkheError que causaria acoplamento circular.
impl From<arkhe_core::ArkheError> for InferenceError {
    fn from(e: arkhe_core::ArkheError) -> Self {
        InferenceError::Internal(e.to_string())
    }
}
