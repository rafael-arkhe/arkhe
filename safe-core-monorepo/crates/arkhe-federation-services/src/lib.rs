//! Servidores gRPC mTLS para federação das camadas do `safe-core-monorepo`:
//! - [`cognition::CognitionGrpcService`] sobre `arkhe-agi`
//! - [`verifier::FormalVerificationGrpcService`] sobre `arkhe-agi-lean-bridge`
//! - [`evidence_anchor::EvidenceAnchorGrpcService`] sobre `arkhe-evidence-client`

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod cognition;
pub mod config;
pub mod evidence_anchor;
pub mod quarantine;
pub mod runtime_adapter;
pub mod verifier;

pub use cognition::CognitionGrpcService;
pub use config::ServiceRuntimeConfig;
pub use evidence_anchor::EvidenceAnchorGrpcService;
pub use quarantine::{
    AuditWriterQueueConfig, FederationQuarantineGrpcService, L10QuarantineState,
    NdjsonCorrelatedAuditWriter, ARKHE_QUARANTINE_STATE_PATH, AUDIT_SINK_OVERLOADED_CODE,
    DEFAULT_AUDIT_WRITER_QUEUE_CAPACITY,
};
pub use runtime_adapter::ArkheRuntimeFederationAdapter;
pub use verifier::{FormalVerificationGrpcService, LeanVerifierBackend};
