//! Crate documentation.

#![warn(missing_docs)]
#![deny(unsafe_code)]

/// Module `engine`.
pub mod engine;
/// Module `error`.
pub mod error;
/// Module `null`.
pub mod null;
/// Module `registry`.
pub mod registry;
/// Module `types`.
pub mod types;

#[cfg(feature = "mistralrs-backend")]
pub mod mistralrs_backend;

#[cfg(feature = "candle-backend")]
pub mod candle_backend;

#[cfg(feature = "gguf-backend")]
pub mod gguf_backend;

pub use engine::InferenceEngine;
pub use error::InferenceError;
pub use null::NullEngine;
pub use registry::{
    enforce_inference_request_agency, verify_open_weight_bundle_on_load, AgencyThreshold,
    AllowedInterface, AttestedEvidentiaryAnchoring, BackendType, ModelCapabilities, ModelEntry,
    ModelId, ModelLicense, ModelRegistry, OpenWeightBundleSpec,
};
pub use types::{
    escape_untrusted_xml_delimiters, ChatMessage, ChatRole, FinishReason, InferenceRequest,
    InferenceResponse, PromptBuilderError, SafePromptBuilder, SamplingParams, StreamChunk,
    StreamEvent, TokenUsage, ToolCall, ToolDefinition, TrustLevel,
};

/// Type alias `InferenceResult`.
pub type InferenceResult<T> = Result<T, InferenceError>;
