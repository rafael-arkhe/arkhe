//! Serviço evidencial remoto em enclave TEE/HSM (`arkhe-evidence-service`).
//!
//! Este crate é implantado em processo/enclave isolado e **nunca** deve ser
//! adicionado como dependência de crates operacionais (`arkhe-agi`,
//! `arkhe-web3-security`, `arkhe-wormgraph`, `arkhe-geometric-verifier`).

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod chain;
pub mod enclave;
pub mod service;
pub mod witness;

pub use chain::EvidenceChain;
pub use enclave::{EnclaveSigner, MonotonicEnclaveClock, SealedEnclaveSigner};
pub use service::{
    spawn_mtls_service, MtlsServerConfig, MtlsServerHandle, PersistWorkerConfig,
    TeeEvidentialService, DEFAULT_MAX_BATCH_SIZE, DEFAULT_PERSIST_QUEUE_CAPACITY,
};
pub use witness::{InMemoryWitness, RemoteWitness, WitnessQuorumAnchor};
