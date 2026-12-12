//! FI-011/FI-017 — hash-chained, tamper-evident evidence log. See
//! [`chain`] for the full explanation of how this differs from
//! `arkhe-web3-security`'s flat `EvidenceBus`.

#![deny(unsafe_code)]

pub mod chain;
pub mod daemon;
pub mod mmr;

#[cfg(any(test, feature = "test-in-process-chain"))]
pub use chain::EvidenceChain;
pub use chain::{ChainError, EvidenceRecord, GENESIS_HASH};
#[cfg(any(test, feature = "ephemeral-dev"))]
pub use daemon::spawn_ephemeral_isolated_client;
pub use daemon::{
    generate_and_save_keypair, load_signing_keypair, spawn_isolated_daemon,
    verify_records_against_anchor, EvidenceClientError, EvidentialAnchor, EvidentialClient,
    EvidentialDaemon, EvidentialReceipt, FailClosedClient, FileWitnessAnchor, IsolatedDaemonHandle,
    MemoryWitnessAnchor, PeerCredPolicy, SignedCheckpoint, UnixEvidentialClient,
    ARKHE_EVIDENTIAL_SOCKET_ENV,
};
pub use mmr::{
    record_leaf_digest, verify_mmr_consistency, verify_mmr_inclusion, Blake3Mmr, ConsistencyProof,
    InclusionProof, MmrConsistencyProof, MmrError, MmrInclusionProof, PROFILE_ID,
};
