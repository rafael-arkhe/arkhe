//! Arkhe Core — Tipos fundacionais e traits de integração.
//!
//! Este crate define:
//! - Tipos base (hash, erro, resultado)
//! - Traits de assinatura (para PEA/identity)
//! - **Traits de integração** (para arkhe-agi se comunicar com PEA e Memória
//!   sem dependência direta)

#![warn(missing_docs)]
#![deny(unsafe_code)]

pub mod error;
pub mod hash;
pub mod memory_traits;
pub mod safety;
pub mod typed_value;

pub use error::{ArkheError, ArkheHash, ArkheResult};
pub use memory_traits::{AgentMemory, InMemoryAgentMemory, MemoryEntry, MemoryLayer};
pub use safety::{AlwaysAllowVerifier, AlwaysRejectVerifier, SafetyVerdict, SafetyVerifier};
pub use typed_value::TypedValue;
