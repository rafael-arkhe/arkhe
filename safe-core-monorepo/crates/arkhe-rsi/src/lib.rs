//! Verificador de invariantes do loop RSI.

#![deny(unsafe_code)]

pub mod agi_params;
pub mod approval;
pub mod checkpoint_store;
pub mod evaluator;
pub mod os_sandbox;
mod process_timeout;
pub mod registry;
pub mod rollback;
pub mod sled_backend;
pub mod validator;
pub mod verifier;
pub mod wasm_sandbox;
mod workspace;

pub use approval::{ApprovalWorkflow, Vote};
pub use checkpoint_store::{Checkpoint, CheckpointStore};
#[cfg(feature = "unsafe-host-evaluator")]
pub use evaluator::CargoTestEvaluator;
pub use evaluator::Evaluator;
#[cfg(any(test, feature = "test-utils"))]
pub use registry::InMemoryRegistryBackend;
pub use registry::{Registry, RegistryBackend};
pub use rollback::RollbackManager;
pub use sled_backend::SledRegistryBackend;
pub use validator::{RustClippyValidator, StaticValidator};
pub use verifier::Verifier;
pub use wasm_sandbox::WasmSandboxEvaluator;

/// Default [`Evaluator`] for `arkhe-rsi`: runs candidate tests inside the
/// capability-restricted WASI sandbox runner (`WasmSandboxEvaluator`).
pub type DefaultEvaluator = WasmSandboxEvaluator;
