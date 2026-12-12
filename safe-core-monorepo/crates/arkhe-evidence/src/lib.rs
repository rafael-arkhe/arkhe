//! Fachada operacional compatível de `arkhe-evidence`.
//!
//! Reexporta **exclusivamente** o cliente remoto `arkhe-evidence-client`.
//! `EvidenceChain`, `TeeEvidentialService` e `WitnessQuorumAnchor` residem
//! exclusivamente em `arkhe-evidence-service` e não fazem parte da árvore de
//! dependências dos crates operacionais.

#![deny(unsafe_code)]

pub use arkhe_evidence_client::*;
