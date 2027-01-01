//! Crate unificado de verificação criptográfica para recibos evidenciais TEE,
//! checkpoints assinados (`ML-DSA-65` + quórum Ed25519), provas `AKG-MMR-v2`,
//! rastreamento monotônico de âncora e validação SPIFFE X.509-SVID em `rustls`.
//!
//! Este crate é a fonte única de verdade consumida por `safe-core-monorepo` e
//! `quadratic-agi`, eliminando divergências de verificação entre repositórios.

#![deny(unsafe_code)]
#![warn(missing_docs)]

#[cfg(all(
    feature = "dev-synthetic-attestation",
    not(debug_assertions),
    not(test)
))]
compile_error!(
    "a feature `dev-synthetic-attestation` não pode ser habilitada em builds de release"
);

pub mod anchor;
pub mod mmr;
pub mod receipt;
pub mod spiffe;
pub mod types;

pub use anchor::{AnchorSnapshot, MonotonicAnchorState};
pub use mmr::{
    record_leaf_digest, verify_consistency_proof_checked, verify_inclusion_proof_checked,
    verify_mmr_consistency, verify_mmr_inclusion, Blake3Mmr, Blake3MmrCheckpoint, ConsistencyProof,
    InclusionProof, MmrBatchDelta, MmrBatchOverlay, MmrCheckpoint, MmrConsistencyProof, MmrError,
    MmrInclusionProof, BLAKE3_LEN, PROFILE_ID,
};
pub use receipt::VerifiedReceipt;
pub use spiffe::{
    extract_spiffe_id_from_cert_der, extract_spiffe_ids_from_cert_der, PqcTlsMode, PqcTlsProfile,
    SpiffeClientCertVerifier, SpiffeIdentity, SpiffeServerCertVerifier,
    PQC_TRANSITION_DEADLINE_UTC,
};
pub use types::{
    decode_32, derive_enclave_report_data, verify_records_against_anchor, ChainError,
    EvidenceRecord, EvidenceVerifyError, EvidentialReceipt, PinnedEnclaveTrust, SignedCheckpoint,
    TdxAttestationVerification, TeeAttestationEvidence, TeePlatform, TrustedWitness,
    WitnessCosignature, ATTESTATION_CHAIN_DOMAIN, CHECKPOINT_DOMAIN, GENESIS_HASH, ML_DSA_65_CTX,
    RECORD_HASH_DOMAIN, REPORT_DATA_DOMAIN, WITNESS_COSIGN_DOMAIN,
};
