//! FI-011/FI-017 — hash-chained, tamper-evident evidence log. See
//! [`chain`] for the full explanation of how this differs from
//! `arkhe-web3-security`'s flat `EvidenceBus`.

#![deny(unsafe_code)]

pub mod chain;
pub mod daemon;
pub mod mmr;

pub use chain::{ChainError, EvidenceChain, EvidenceRecord, GENESIS_HASH};
pub use daemon::{
    spawn_ephemeral_isolated_client, spawn_isolated_daemon, verify_records_against_anchor,
    EvidenceClientError, EvidentialAnchor, EvidentialClient, EvidentialDaemon, EvidentialReceipt,
    FailClosedClient, FileWitnessAnchor, IsolatedDaemonHandle, MemoryWitnessAnchor,
    SignedCheckpoint, UnixEvidentialClient,
};
pub use mmr::{
    verify_consistency_proof, verify_inclusion_proof, ConsistencyProof, InclusionProof, Mmr,
    MmrConsistencyProof, MmrError, LEGACY_MMR_V1_PROFILE_ID, LEGACY_MMR_V1_REMOVAL_DATE,
    PROFILE_ID,
};
