#![warn(missing_docs)]
#![deny(unsafe_code)]

pub mod engine;
pub mod error;
pub mod null;
pub mod registry;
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
pub use registry::{BackendType, ModelCapabilities, ModelId, ModelLicense, ModelRegistry};
pub use types::{
    ChatMessage, ChatRole, FinishReason, InferenceRequest, InferenceResponse, SamplingParams,
    StreamChunk, StreamEvent, TokenUsage, ToolCall, ToolDefinition,
};

pub type InferenceResult<T> = Result<T, InferenceError>;
