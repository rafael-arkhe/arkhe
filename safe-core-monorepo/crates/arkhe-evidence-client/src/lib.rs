//! Cliente operacional remoto mTLS + SPIFFE/SPIRE para o log evidencial em enclave TEE.
//!
//! Este crate contém exclusivamente o contrato de cliente append-only, transporte
//! mTLS/SPIFFE e verificação fixada de atestação TEE + quórum de testemunhas.
//! Não expõe `EvidenceChain`, nem escrita direta em WAL, nem o servidor do daemon.

#![deny(unsafe_code)]
#![warn(missing_docs)]

#[cfg(all(feature = "local-dev-simulator", not(debug_assertions), not(test)))]
compile_error!("a feature `local-dev-simulator` nunca pode ser habilitada em builds de produção");

pub mod client;
pub mod mmr;
pub mod spiffe;
pub mod types;

#[cfg(any(test, feature = "local-dev-simulator"))]
pub mod simulator;

pub use client::{EvidentialClient, FailClosedClient, MtlsClientConfig, MtlsEvidentialClient};
pub use mmr::{
    record_leaf_digest, verify_consistency_proof_checked, verify_inclusion_proof_checked,
    verify_mmr_consistency, verify_mmr_inclusion, Blake3Mmr, ConsistencyProof, InclusionProof,
    MmrConsistencyProof, MmrError, MmrInclusionProof, BLAKE3_LEN, PROFILE_ID,
};
pub use spiffe::{
    extract_spiffe_id_from_cert_der, extract_spiffe_ids_from_cert_der, SpiffeIdentity,
};
pub use types::{
    decode_32, derive_enclave_report_data, verify_records_against_anchor, ChainError,
    DaemonRequest, DaemonResponse, EvidenceClientError, EvidenceRecord, EvidentialReceipt,
    PinnedEnclaveTrust, SignedCheckpoint, TdxAttestationVerification, TeeAttestationEvidence,
    TeePlatform, TrustedWitness, WitnessCosignature, ATTESTATION_CHAIN_DOMAIN, CHECKPOINT_DOMAIN,
    GENESIS_HASH, ML_DSA_65_CTX, RECORD_HASH_DOMAIN, REPORT_DATA_DOMAIN, WITNESS_COSIGN_DOMAIN,
};

#[cfg(any(test, feature = "local-dev-simulator"))]
pub use simulator::LocalDevSimulatorClient;
