//! Cliente operacional remoto mTLS + SPIFFE/SPIRE para o log evidencial em enclave TEE.
//!
//! Este crate contém exclusivamente o contrato de cliente append-only, transporte
//! mTLS/SPIFFE e delega toda a verificação criptográfica de recibos, checkpoints,
//! provas MMR, estado monotônico de âncora e SPIFFE X.509-SVID ao crate unificado
//! [`arkhe_evidence_verify`].

#![deny(unsafe_code)]
#![warn(missing_docs)]

#[cfg(all(feature = "local-dev-simulator", not(debug_assertions), not(test)))]
compile_error!("a feature `local-dev-simulator` nunca pode ser habilitada em builds de produção");

pub mod client;
pub mod types;

#[cfg(any(test, feature = "local-dev-simulator"))]
pub mod simulator;

pub use arkhe_evidence_verify::{anchor, mmr, receipt, spiffe};
pub use arkhe_evidence_verify::{
    derive_enclave_report_data, extract_spiffe_id_from_cert_der, extract_spiffe_ids_from_cert_der,
    record_leaf_digest, verify_consistency_proof_checked, verify_inclusion_proof_checked,
    verify_mmr_consistency, verify_mmr_inclusion, AnchorSnapshot, Blake3Mmr, Blake3MmrBatch,
    Blake3MmrDelta, ChainError, ConsistencyProof, EvidenceRecord, EvidenceVerifyError,
    EvidentialReceipt, InclusionProof, MmrBatchDelta, MmrBatchOverlay, MmrConsistencyProof,
    MmrError, MmrInclusionProof, MonotonicAnchorState, PinnedEnclaveTrust, SignedCheckpoint,
    SpiffeClientCertVerifier, SpiffeIdentity, SpiffeServerCertVerifier, TeeAttestationEvidence,
    TeePlatform, TrustedWitness, VerifiedReceipt, WitnessCosignature, ATTESTATION_CHAIN_DOMAIN,
    BLAKE3_LEN, CHECKPOINT_DOMAIN, GENESIS_HASH, ML_DSA_65_CTX, PROFILE_ID, RECORD_HASH_DOMAIN,
    REPORT_DATA_DOMAIN, WITNESS_COSIGN_DOMAIN,
};
pub use client::{
    read_bounded_line, BoundedLineRead, EvidentialClient, FailClosedClient, MtlsClientConfig,
    MtlsEvidentialClient, MtlsPoolConfig, DEFAULT_MAX_NDJSON_LINE_BYTES,
    DEFAULT_MTLS_MAX_CONNECTION_AGE, DEFAULT_MTLS_POOL_IDLE_TIMEOUT, DEFAULT_MTLS_POOL_MAX_SIZE,
};
pub use types::{
    decode_32, verify_records_against_anchor, DaemonRequest, DaemonResponse, EvidenceClientError,
};

#[cfg(any(test, feature = "local-dev-simulator"))]
pub use simulator::LocalDevSimulatorClient;
