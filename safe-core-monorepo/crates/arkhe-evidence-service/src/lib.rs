//! Serviço evidencial remoto em enclave TEE/HSM (`arkhe-evidence-service`).
//!
//! Este crate é implantado em processo/enclave isolado e **nunca** deve ser
//! adicionado como dependência de crates operacionais (`arkhe-agi`,
//! `arkhe-web3-security`, `arkhe-wormgraph`, `arkhe-geometric-verifier`).

#![deny(unsafe_code)]
#![warn(missing_docs)]

#[cfg(all(feature = "local-dev-simulator", not(debug_assertions), not(test)))]
compile_error!("a feature `local-dev-simulator` nunca pode ser habilitada em builds de produção");

pub mod chain;
pub mod enclave;
pub mod service;
pub mod witness;

pub use chain::EvidenceChain;
#[cfg(any(test, feature = "local-dev-simulator"))]
pub use enclave::SealedEnclaveSigner;
pub use enclave::{
    EnclaveSigner, HardwareSealingKeyProvider, LinuxTdxQuoteProvider, MonotonicEnclaveClock,
    SealedKeyBlob, TdxEnclaveSigner, TdxHardwareSealingKeyProvider, TdxQuoteProvider,
};
pub use service::{
    spawn_mtls_service, MtlsServerConfig, MtlsServerHandle, PersistWorkerConfig,
    TeeEvidentialService, DEFAULT_MAX_BATCH_SIZE, DEFAULT_PERSIST_QUEUE_CAPACITY,
};
#[cfg(any(test, feature = "local-dev-simulator"))]
pub use witness::InMemoryWitness;
pub use witness::{
    spawn_witness_mtls_server, RemoteMtlsWitness, RemoteMtlsWitnessConfig, RemoteWitness,
    WitnessCosignRequest, WitnessCosignResponse, WitnessNodeService, WitnessQuorumAnchor,
    WitnessServerHandle, WitnessStateStore,
};
