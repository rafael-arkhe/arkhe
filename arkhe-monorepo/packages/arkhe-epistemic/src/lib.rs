//! # arkhe-epistemic
//!
//! Módulo epistêmico do ARKHE OS (`no_std` + `alloc`).
//!
//! Fornece:
//! - Verificação aritmética de `a(p) ≠ p³ − p²` (sequência A051193)
//! - Disciplina epistêmica `τ` (`Confirmado`, `Reportado`, `Derivado`, `Hipotese`, `NaoEncontrado`)
//! - Typestate `RawClaim -> LabeledClaim` (elimina `Option<Tau>` e `UnlabeledClaim` por construção)
//! - Referências de evidência (`EvidenceRef`) e `AuditLog` append-only determinístico (clock injetado)
//! - Interface `HumanBoundary` (`OperatorId`, `ImputationPoint`, `ConsentScope`, sem `verify()`)
//! - Ponte para o Lean 4 (`ArkheEpistemic.lean`, sob feature `std`)
//!
//! ## Invariantes constitucionais impactados
//!
//! - **Ghost-3 / Correlation-1**: toda proposição verificada aqui é âncora
//!   de referência cruzada verificável.
//! - **Simplicity-1 / Simplicity-2**: dependências mínimas (`serde`, `num-bigint`,
//!   `num-traits`), sem `async`, sem `unsafe`, compatível com `no_std`.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod arithmetic;
pub mod human_boundary;
#[cfg(feature = "std")]
pub mod lean_bridge;
pub mod status;

pub use arithmetic::{a, verify_a_neq_p3_minus_p2, A051193};
pub use human_boundary::{
    BoundaryDecision, BoundaryError, ConsentScope, HumanBoundary, ImpactLevel, ImputationPoint,
    OperatorId, StrictConsentBoundary,
};
#[cfg(feature = "std")]
pub use lean_bridge::{LeanResult, LeanVerifier};
pub use status::{
    AuditEntry, AuditLog, Clock, EpistemicError, EvidenceKind, EvidenceRef, FixedClock,
    LabeledClaim, RawClaim, Tau,
};

/// Versão semântica do módulo.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
