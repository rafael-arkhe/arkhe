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
#[allow(deprecated)]
pub use evaluator::CargoTestEvaluator;
pub use evaluator::Evaluator;
pub use os_sandbox::{
    parse_test_events, validate_target_file, OsSandboxConfig, OsSandboxEvaluator, OsSandboxRuntime,
    TestEventSummary,
};
pub use registry::{InMemoryRegistryBackend, Registry, RegistryBackend};
pub use rollback::RollbackManager;
pub use sled_backend::SledRegistryBackend;
pub use validator::{RustClippyValidator, StaticValidator};
pub use verifier::Verifier;
pub use wasm_sandbox::WasmSandboxEvaluator;

/// Default [`Evaluator`] for `arkhe-rsi`: runs candidate tests inside the
/// capability-restricted WASI sandbox runner (`WasmSandboxEvaluator`).
pub type DefaultEvaluator = WasmSandboxEvaluator;
