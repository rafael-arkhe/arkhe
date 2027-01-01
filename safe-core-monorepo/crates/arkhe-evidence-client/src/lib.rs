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
pub mod grpc;
pub mod types;

#[cfg(any(test, feature = "local-dev-simulator"))]
pub mod simulator;

pub use arkhe_evidence_verify::{anchor, mmr, receipt, spiffe};
pub use arkhe_evidence_verify::{
    derive_enclave_report_data, extract_spiffe_id_from_cert_der, extract_spiffe_ids_from_cert_der,
    record_leaf_digest, verify_consistency_proof_checked, verify_inclusion_proof_checked,
    verify_mmr_consistency, verify_mmr_inclusion, AnchorSnapshot, Blake3Mmr, Blake3MmrCheckpoint,
    ChainError, ConsistencyProof, EvidenceRecord, EvidenceVerifyError, EvidentialReceipt,
    InclusionProof, MmrBatchDelta, MmrBatchOverlay, MmrCheckpoint, MmrConsistencyProof, MmrError,
    MmrInclusionProof, MonotonicAnchorState, PinnedEnclaveTrust, PqcTlsMode, PqcTlsProfile,
    SignedCheckpoint, SpiffeClientCertVerifier, SpiffeIdentity, SpiffeServerCertVerifier,
    TeeAttestationEvidence, TeePlatform, TrustedWitness, VerifiedReceipt, WitnessCosignature,
    ATTESTATION_CHAIN_DOMAIN, BLAKE3_LEN, CHECKPOINT_DOMAIN, GENESIS_HASH, ML_DSA_65_CTX,
    PQC_TRANSITION_DEADLINE_UTC, PROFILE_ID, RECORD_HASH_DOMAIN, REPORT_DATA_DOMAIN,
    WITNESS_COSIGN_DOMAIN,
};
pub use client::{EvidentialClient, FailClosedClient, MtlsClientConfig, MtlsEvidentialClient};
pub use grpc::{
    build_spiffe_tls_client_config, build_spiffe_tls_client_config_with_profile, map_tonic_status,
    GrpcTransportConfig, SpiffeMtlsChannelManager, TransportConnectError,
    DEFAULT_GRPC_MAX_MESSAGE_SIZE, DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL,
    DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT, DEFAULT_IDLE_TIMEOUT, DEFAULT_MAX_CONNECTION_AGE,
};
pub use types::{
    decode_32, verify_records_against_anchor, DaemonRequest, DaemonResponse, EvidenceClientError,
};

#[cfg(any(test, feature = "local-dev-simulator"))]
pub use simulator::LocalDevSimulatorClient;
