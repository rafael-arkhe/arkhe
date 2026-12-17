//! Strict Ed25519 and FIPS 204 ML-DSA-65 key parsing, canonical context
//! registry, and signature verification.

use std::fmt;

#[cfg(any(feature = "ml-dsa-44", feature = "ml-dsa-65"))]
use arkhe_pqc_core::PqcError;
#[cfg(feature = "ml-dsa-44")]
use arkhe_pqc_core::{MlDsa44PublicKey, ML_DSA_44_PK_LEN, ML_DSA_44_SIG_LEN};
#[cfg(feature = "ml-dsa-65")]
use arkhe_pqc_core::{MlDsa65PublicKey, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN};
use ed25519_dalek::{Signature, VerifyingKey};

/// Length of an Ed25519 public key in bytes.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Length of an Ed25519 signature in bytes.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Length of an ML-DSA-44 (NIST FIPS 204) public key in bytes.
#[cfg(feature = "ml-dsa-44")]
pub const ML_DSA_44_PUBLIC_KEY_LEN: usize = ML_DSA_44_PK_LEN;

/// Length of an ML-DSA-44 (NIST FIPS 204) signature in bytes.
#[cfg(feature = "ml-dsa-44")]
pub const ML_DSA_44_SIGNATURE_LEN: usize = ML_DSA_44_SIG_LEN;

/// Length of an ML-DSA-65 (NIST FIPS 204) public key in bytes.
#[cfg(feature = "ml-dsa-65")]
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = ML_DSA_65_PK_LEN;

/// Length of an ML-DSA-65 (NIST FIPS 204) signature in bytes.
#[cfg(feature = "ml-dsa-65")]
pub const ML_DSA_65_SIGNATURE_LEN: usize = ML_DSA_65_SIG_LEN;

/// Canonical FIPS 204 context for `arkhe-wormgraph` signed nodes.
pub const FIPS204_CTX_WORMGRAPH_V1: &[u8] = b"arkhe-wormgraph-v1";

/// Canonical FIPS 204 context for `arkhe-evidence` signed MMR checkpoints (v2).
pub const FIPS204_CTX_EVIDENTIAL_V2: &[u8] = b"arkhe-evidential-v2";

/// Canonical FIPS 204 context for `arkhe-evidence-client` signed TEE MMR checkpoints.
pub const FIPS204_CTX_EVIDENTIAL_V3: &[u8] = b"arkhe-evidential-v3";

/// Canonical FIPS 204 context for AFiR v2 receipts (profiles `0x01` and `0x03`).
pub const FIPS204_CTX_AFIR_V2: &[u8] = b"arkhe-afir-v2";

/// Canonical FIPS 204 context for AKG-RFC-0002 verification records and envelopes.
pub const FIPS204_CTX_RFC0002_V1: &[u8] = b"arkhe-rfc0002-v1";

/// Canonical FIPS 204 context for Arkhe C2PA claim signatures.
pub const FIPS204_CTX_C2PA_CLAIM_V1: &[u8] = b"arkhe-c2pa-claim-v1";

/// Canonical FIPS 204 context for RBB v3 checkpoint evidence signatures.
pub const FIPS204_CTX_RBB_EVIDENCE_V3: &[u8] = b"ARKHE_RBB_EVIDENCE_V3";

/// Canonical FIPS 204 context for RBB v1 witness attestation votes.
pub const FIPS204_CTX_RBB_ATTEST_V1: &[u8] = b"ARKHE_RBB_ATTEST_V1";

/// Canonical FIPS 204 context for `arkhe-chain` kernel ML-DSA-65 transactions.
pub const FIPS204_CTX_CHAIN_MLDSA65_V1: &[u8] = b"AKG:CHAIN:MLDSA65:v1";

/// Canonical FIPS 204 context for versioned cross-repository receipt envelopes.
pub const FIPS204_CTX_RECEIPT_ENVELOPE_V1: &[u8] = b"arkhe-receipt-envelope-v1";

/// Canonical FIPS 204 context for `arkhe-crypto-pqc` hybrid Ed25519 + ML-DSA-65 signatures.
pub const FIPS204_CTX_HYBRID_PQC_V1: &[u8] = b"arkhe-hybrid-pqc-v1";

/// Canonical FIPS 204 context for `arkhe-pqc` ML-DSA-87 signatures.
pub const FIPS204_CTX_PQC_MLDSA87_V1: &[u8] = b"arkhe-pqc-mldsa87-v1";

/// Contexto canônico FIPS 204 para assinaturas `ML-DSA-65` de `arkhe-pqc` e seus consumidores.
pub const FIPS204_CTX_ARKHE_PQC_V1: &[u8] = b"arkhe-pqc-v1";

/// Contexto canônico FIPS 204 para derivação e assinatura de identidade (`arkhe-identity`).
pub const FIPS204_CTX_IDENTITY_V1: &[u8] = b"arkhe-identity-v1";

/// Contexto canônico FIPS 204 para assinaturas de envelopes AID (`arkhe-verify-core::aid`).
pub const FIPS204_CTX_AID_V1: &[u8] = b"arkhe-aid-v1";

/// Canonical registry of NIST FIPS 204 domain-separation contexts accepted
/// across Arkhe verification and signing crates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fips204Context {
    /// `b"arkhe-wormgraph-v1"` — `arkhe-wormgraph` signed nodes.
    WormgraphV1,
    /// `b"arkhe-evidential-v2"` — `arkhe-evidence` signed checkpoints (v2).
    EvidentialV2,
    /// `b"arkhe-evidential-v3"` — `arkhe-evidence-client` signed TEE checkpoints.
    EvidentialV3,
    /// `b"arkhe-afir-v2"` — AFiR inference receipts.
    AfirV2,
    /// `b"arkhe-rfc0002-v1"` — AKG-RFC-0002 verification records.
    Rfc0002V1,
    /// `b"arkhe-c2pa-claim-v1"` — Arkhe C2PA claim signatures.
    C2paClaimV1,
    /// `b"ARKHE_RBB_EVIDENCE_V3"` — RBB v3 checkpoint evidence.
    RbbEvidenceV3,
    /// `b"ARKHE_RBB_ATTEST_V1"` — RBB v1 witness attestation votes.
    RbbAttestV1,
    /// `b"AKG:CHAIN:MLDSA65:v1"` — `arkhe-chain` kernel transactions.
    ChainMldsa65V1,
    /// `b"arkhe-receipt-envelope-v1"` — Versioned multi-suite receipt envelopes.
    ReceiptEnvelopeV1,
    /// `b"arkhe-hybrid-pqc-v1"` — `arkhe-crypto-pqc` hybrid Ed25519 + ML-DSA-65 signatures.
    HybridPqcV1,
    /// `b"arkhe-pqc-mldsa87-v1"` — `arkhe-pqc` ML-DSA-87 signatures.
    PqcMldsa87V1,
    /// `b"arkhe-pqc-v1"` — assinaturas `ML-DSA-65` de `arkhe-pqc` (`arkhe-hypergraph`, `arkhe-nostr`, `arkhe-timechain`).
    ArkhePqcV1,
    /// `b"arkhe-identity-v1"` — assinaturas `ML-DSA-65` de derivação de identidade (`arkhe-identity`).
    IdentityV1,
    /// `b"arkhe-aid-v1"` — assinaturas `ML-DSA-65` de envelopes AID (`arkhe-verify-core::aid`).
    AidV1,
}

impl Fips204Context {
    /// All registered non-empty FIPS 204 contexts in canonical order.
    pub const ALL: &'static [Self] = &[
        Self::WormgraphV1,
        Self::EvidentialV2,
        Self::EvidentialV3,
        Self::AfirV2,
        Self::Rfc0002V1,
        Self::C2paClaimV1,
        Self::RbbEvidenceV3,
        Self::RbbAttestV1,
        Self::ChainMldsa65V1,
        Self::ReceiptEnvelopeV1,
        Self::HybridPqcV1,
        Self::PqcMldsa87V1,
        Self::ArkhePqcV1,
        Self::IdentityV1,
        Self::AidV1,
    ];

    /// Raw context bytes passed to FIPS 204 `ML-DSA.Sign` / `ML-DSA.Verify`.
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::WormgraphV1 => FIPS204_CTX_WORMGRAPH_V1,
            Self::EvidentialV2 => FIPS204_CTX_EVIDENTIAL_V2,
            Self::EvidentialV3 => FIPS204_CTX_EVIDENTIAL_V3,
            Self::AfirV2 => FIPS204_CTX_AFIR_V2,
            Self::Rfc0002V1 => FIPS204_CTX_RFC0002_V1,
            Self::C2paClaimV1 => FIPS204_CTX_C2PA_CLAIM_V1,
            Self::RbbEvidenceV3 => FIPS204_CTX_RBB_EVIDENCE_V3,
            Self::RbbAttestV1 => FIPS204_CTX_RBB_ATTEST_V1,
            Self::ChainMldsa65V1 => FIPS204_CTX_CHAIN_MLDSA65_V1,
            Self::ReceiptEnvelopeV1 => FIPS204_CTX_RECEIPT_ENVELOPE_V1,
            Self::HybridPqcV1 => FIPS204_CTX_HYBRID_PQC_V1,
            Self::PqcMldsa87V1 => FIPS204_CTX_PQC_MLDSA87_V1,
            Self::ArkhePqcV1 => FIPS204_CTX_ARKHE_PQC_V1,
            Self::IdentityV1 => FIPS204_CTX_IDENTITY_V1,
            Self::AidV1 => FIPS204_CTX_AID_V1,
        }
    }

    /// Stable human-readable label for the context.
    pub const fn name(self) -> &'static str {
        match self {
            Self::WormgraphV1 => "arkhe-wormgraph-v1",
            Self::EvidentialV2 => "arkhe-evidential-v2",
            Self::EvidentialV3 => "arkhe-evidential-v3",
            Self::AfirV2 => "arkhe-afir-v2",
            Self::Rfc0002V1 => "arkhe-rfc0002-v1",
            Self::C2paClaimV1 => "arkhe-c2pa-claim-v1",
            Self::RbbEvidenceV3 => "ARKHE_RBB_EVIDENCE_V3",
            Self::RbbAttestV1 => "ARKHE_RBB_ATTEST_V1",
            Self::ChainMldsa65V1 => "AKG:CHAIN:MLDSA65:v1",
            Self::ReceiptEnvelopeV1 => "arkhe-receipt-envelope-v1",
            Self::HybridPqcV1 => "arkhe-hybrid-pqc-v1",
            Self::PqcMldsa87V1 => "arkhe-pqc-mldsa87-v1",
            Self::ArkhePqcV1 => "arkhe-pqc-v1",
            Self::IdentityV1 => "arkhe-identity-v1",
            Self::AidV1 => "arkhe-aid-v1",
        }
    }

    /// Resolves raw context bytes against the canonical registry.
    pub fn from_bytes(ctx: &[u8]) -> Option<Self> {
        match ctx {
            FIPS204_CTX_WORMGRAPH_V1 => Some(Self::WormgraphV1),
            FIPS204_CTX_EVIDENTIAL_V2 => Some(Self::EvidentialV2),
            FIPS204_CTX_EVIDENTIAL_V3 => Some(Self::EvidentialV3),
            FIPS204_CTX_AFIR_V2 => Some(Self::AfirV2),
            FIPS204_CTX_RFC0002_V1 => Some(Self::Rfc0002V1),
            FIPS204_CTX_C2PA_CLAIM_V1 => Some(Self::C2paClaimV1),
            FIPS204_CTX_RBB_EVIDENCE_V3 => Some(Self::RbbEvidenceV3),
            FIPS204_CTX_RBB_ATTEST_V1 => Some(Self::RbbAttestV1),
            FIPS204_CTX_CHAIN_MLDSA65_V1 => Some(Self::ChainMldsa65V1),
            FIPS204_CTX_RECEIPT_ENVELOPE_V1 => Some(Self::ReceiptEnvelopeV1),
            FIPS204_CTX_HYBRID_PQC_V1 => Some(Self::HybridPqcV1),
            FIPS204_CTX_PQC_MLDSA87_V1 => Some(Self::PqcMldsa87V1),
            FIPS204_CTX_ARKHE_PQC_V1 => Some(Self::ArkhePqcV1),
            FIPS204_CTX_IDENTITY_V1 => Some(Self::IdentityV1),
            FIPS204_CTX_AID_V1 => Some(Self::AidV1),
            _ => None,
        }
    }

    /// Returns `true` if `ctx` is registered in the canonical FIPS 204 registry.
    pub fn is_registered(ctx: &[u8]) -> bool {
        Self::from_bytes(ctx).is_some()
    }
}

impl AsRef<[u8]> for Fips204Context {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

/// Error returned when parsing keys or verifying Ed25519 / ML-DSA-65 signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureError {
    /// The bytes do not form a valid public key.
    InvalidPublicKey,
    /// The Ed25519 public key is a small-order (weak) point.
    WeakPublicKey,
    /// The public key slice does not have the required byte length.
    WrongPublicKeyLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length received.
        actual: usize,
    },
    /// The signature slice does not have the required byte length.
    WrongSignatureLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length received.
        actual: usize,
    },
    /// The supplied FIPS 204 context is not present in [`Fips204Context`].
    UnregisteredContext,
    /// The signature failed cryptographic verification.
    InvalidSignature,
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPublicKey => write!(f, "invalid public key"),
            Self::WeakPublicKey => write!(f, "weak Ed25519 public key"),
            Self::WrongPublicKeyLength { expected, actual } => {
                write!(f, "expected {expected} public key bytes, got {actual}")
            }
            Self::WrongSignatureLength { expected, actual } => {
                write!(f, "expected {expected} signature bytes, got {actual}")
            }
            Self::UnregisteredContext => write!(f, "unregistered FIPS 204 domain context"),
            Self::InvalidSignature => write!(f, "invalid signature"),
        }
    }
}

impl std::error::Error for SignatureError {}

/// Parses an Ed25519 verifying key and rejects small-order weak keys.
pub fn parse_verifying_key(
    key_bytes: &[u8; ED25519_PUBLIC_KEY_LEN],
) -> Result<VerifyingKey, SignatureError> {
    let key = VerifyingKey::from_bytes(key_bytes).map_err(|_| SignatureError::InvalidPublicKey)?;
    if key.is_weak() {
        return Err(SignatureError::WeakPublicKey);
    }
    Ok(key)
}

/// Verifies an Ed25519 signature strictly (`verify_strict`), rejecting
/// malformed keys, weak (small-order) keys, wrong-length signatures, and
/// non-canonical or invalid signatures.
pub fn verify_ed25519_strict(
    message: &[u8],
    signature: &[u8],
    key_bytes: &[u8; ED25519_PUBLIC_KEY_LEN],
) -> Result<(), SignatureError> {
    let verifying_key = parse_verifying_key(key_bytes)?;
    let actual = signature.len();
    if actual != ED25519_SIGNATURE_LEN {
        return Err(SignatureError::WrongSignatureLength {
            expected: ED25519_SIGNATURE_LEN,
            actual,
        });
    }
    let signature =
        Signature::from_slice(signature).map_err(|_| SignatureError::InvalidSignature)?;
    verifying_key
        .verify_strict(message, &signature)
        .map_err(|_| SignatureError::InvalidSignature)
}

/// Parses an ML-DSA-44 (NIST FIPS 204) public key from raw bytes.
#[cfg(feature = "ml-dsa-44")]
pub fn parse_ml_dsa_44_public_key(key_bytes: &[u8]) -> Result<MlDsa44PublicKey, SignatureError> {
    MlDsa44PublicKey::from_bytes(key_bytes).map_err(|err| match err {
        PqcError::InvalidPublicKeyLength { expected, actual } => {
            SignatureError::WrongPublicKeyLength { expected, actual }
        }
        _ => SignatureError::InvalidPublicKey,
    })
}

/// Verifies an ML-DSA-44 (NIST FIPS 204) signature using a registered
/// [`Fips204Context`].
#[cfg(feature = "ml-dsa-44")]
pub fn verify_ml_dsa_44(
    message: &[u8],
    signature: &[u8],
    key_bytes: &[u8],
    context: Fips204Context,
) -> Result<(), SignatureError> {
    let pk = parse_ml_dsa_44_public_key(key_bytes)?;
    pk.verify(message, signature, context.as_bytes())
        .map_err(|err| match err {
            PqcError::InvalidSignatureLength { expected, actual } => {
                SignatureError::WrongSignatureLength { expected, actual }
            }
            _ => SignatureError::InvalidSignature,
        })
}

/// Verifies an ML-DSA-44 (NIST FIPS 204) signature after checking that
/// `context_bytes` is present in [`Fips204Context`].
#[cfg(feature = "ml-dsa-44")]
pub fn verify_ml_dsa_44_with_context_bytes(
    message: &[u8],
    signature: &[u8],
    key_bytes: &[u8],
    context_bytes: &[u8],
) -> Result<(), SignatureError> {
    let context =
        Fips204Context::from_bytes(context_bytes).ok_or(SignatureError::UnregisteredContext)?;
    verify_ml_dsa_44(message, signature, key_bytes, context)
}

/// Parses an ML-DSA-65 (NIST FIPS 204) public key from raw bytes.
#[cfg(feature = "ml-dsa-65")]
pub fn parse_ml_dsa_65_public_key(key_bytes: &[u8]) -> Result<MlDsa65PublicKey, SignatureError> {
    MlDsa65PublicKey::from_bytes(key_bytes).map_err(|err| match err {
        PqcError::InvalidPublicKeyLength { expected, actual } => {
            SignatureError::WrongPublicKeyLength { expected, actual }
        }
        _ => SignatureError::InvalidPublicKey,
    })
}

/// Verifies an ML-DSA-65 (NIST FIPS 204) signature using a registered
/// [`Fips204Context`].
#[cfg(feature = "ml-dsa-65")]
pub fn verify_ml_dsa_65(
    message: &[u8],
    signature: &[u8],
    key_bytes: &[u8],
    context: Fips204Context,
) -> Result<(), SignatureError> {
    let pk = parse_ml_dsa_65_public_key(key_bytes)?;
    pk.verify(message, signature, context.as_bytes())
        .map_err(|err| match err {
            PqcError::InvalidSignatureLength { expected, actual } => {
                SignatureError::WrongSignatureLength { expected, actual }
            }
            _ => SignatureError::InvalidSignature,
        })
}

/// Verifies an ML-DSA-65 (NIST FIPS 204) signature after checking that
/// `context_bytes` is present in [`Fips204Context`].
#[cfg(feature = "ml-dsa-65")]
pub fn verify_ml_dsa_65_with_context_bytes(
    message: &[u8],
    signature: &[u8],
    key_bytes: &[u8],
    context_bytes: &[u8],
) -> Result<(), SignatureError> {
    let context =
        Fips204Context::from_bytes(context_bytes).ok_or(SignatureError::UnregisteredContext)?;
    verify_ml_dsa_65(message, signature, key_bytes, context)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "ml-dsa-65")]
    use arkhe_pqc_core::keygen_ml_dsa_65_from_seed;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn accepts_valid_signature_and_rejects_tampering() {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let pub_bytes = signing.verifying_key().to_bytes();
        let message = b"arkhe-primitives-test";
        let sig = signing.sign(message).to_bytes();

        assert_eq!(verify_ed25519_strict(message, &sig, &pub_bytes), Ok(()));
        assert_eq!(
            verify_ed25519_strict(b"other", &sig, &pub_bytes),
            Err(SignatureError::InvalidSignature)
        );
        assert_eq!(
            verify_ed25519_strict(message, &sig[..63], &pub_bytes),
            Err(SignatureError::WrongSignatureLength {
                expected: 64,
                actual: 63
            })
        );
    }

    #[test]
    fn rejects_weak_public_key() {
        // Identity point (compressed Edwards Y = 1, all other bytes 0) is weak.
        let mut weak_key = [0u8; 32];
        weak_key[0] = 1;
        assert_eq!(
            parse_verifying_key(&weak_key),
            Err(SignatureError::WeakPublicKey)
        );
        assert_eq!(
            verify_ed25519_strict(b"msg", &[0u8; 64], &weak_key),
            Err(SignatureError::WeakPublicKey)
        );
    }

    #[cfg(feature = "ml-dsa-65")]
    #[test]
    fn ml_dsa_65_verifies_registered_context_and_rejects_mismatch_or_tampering() {
        let (pk, sk) = keygen_ml_dsa_65_from_seed(&[0x42u8; 32]);
        let pk_bytes = pk.to_bytes();
        let message = b"arkhe-afir-payload";
        let sig = sk
            .sign_deterministic(message, Fips204Context::AfirV2.as_bytes())
            .expect("sign");

        assert_eq!(
            verify_ml_dsa_65(message, &sig, &pk_bytes, Fips204Context::AfirV2),
            Ok(())
        );
        assert_eq!(
            verify_ml_dsa_65_with_context_bytes(message, &sig, &pk_bytes, FIPS204_CTX_AFIR_V2),
            Ok(())
        );
        // Wrong registered context must fail verification.
        assert_eq!(
            verify_ml_dsa_65(message, &sig, &pk_bytes, Fips204Context::WormgraphV1),
            Err(SignatureError::InvalidSignature)
        );
        // Unregistered context must be rejected before verification.
        assert_eq!(
            verify_ml_dsa_65_with_context_bytes(message, &sig, &pk_bytes, b"unregistered-ctx"),
            Err(SignatureError::UnregisteredContext)
        );
        // Tampered signature must fail.
        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        assert_eq!(
            verify_ml_dsa_65(message, &bad_sig, &pk_bytes, Fips204Context::AfirV2),
            Err(SignatureError::InvalidSignature)
        );
        // Wrong lengths must fail cleanly.
        assert_eq!(
            verify_ml_dsa_65(message, &sig[..10], &pk_bytes, Fips204Context::AfirV2),
            Err(SignatureError::WrongSignatureLength {
                expected: ML_DSA_65_SIGNATURE_LEN,
                actual: 10
            })
        );
        assert_eq!(
            verify_ml_dsa_65(message, &sig, &pk_bytes[..10], Fips204Context::AfirV2),
            Err(SignatureError::WrongPublicKeyLength {
                expected: ML_DSA_65_PUBLIC_KEY_LEN,
                actual: 10
            })
        );
    }

    #[cfg(feature = "ml-dsa-65")]
    #[test]
    fn ml_dsa_65_verifies_evidential_v3_checkpoint_roundtrip() {
        let (pk, sk) = keygen_ml_dsa_65_from_seed(&[0x53u8; 32]);
        let pk_bytes = pk.to_bytes();
        let checkpoint_payload = b"arkhe-evidential/checkpoint/v3-tee-pqc:root=demo";
        let sig = sk
            .sign_deterministic(checkpoint_payload, FIPS204_CTX_EVIDENTIAL_V3)
            .expect("sign");

        assert_eq!(
            verify_ml_dsa_65(
                checkpoint_payload,
                &sig,
                &pk_bytes,
                Fips204Context::EvidentialV3
            ),
            Ok(())
        );
        assert_eq!(
            verify_ml_dsa_65_with_context_bytes(
                checkpoint_payload,
                &sig,
                &pk_bytes,
                b"arkhe-evidential-v3"
            ),
            Ok(())
        );
        // Cross-context verification against v2 or legacy empty must fail closed.
        assert_eq!(
            verify_ml_dsa_65(
                checkpoint_payload,
                &sig,
                &pk_bytes,
                Fips204Context::EvidentialV2
            ),
            Err(SignatureError::InvalidSignature)
        );
        assert_eq!(
            verify_ml_dsa_65_with_context_bytes(checkpoint_payload, &sig, &pk_bytes, b""),
            Err(SignatureError::UnregisteredContext)
        );
    }

    #[test]
    fn fips204_context_registry_roundtrips_all_entries() {
        assert_eq!(Fips204Context::ALL.len(), 15);
        for &ctx in Fips204Context::ALL {
            assert!(!ctx.as_bytes().is_empty());
            assert!(ctx.as_bytes().len() <= 255);
            assert!(Fips204Context::is_registered(ctx.as_bytes()));
            assert_eq!(Fips204Context::from_bytes(ctx.as_bytes()), Some(ctx));
        }
        assert_eq!(
            Fips204Context::from_bytes(b"arkhe-evidential-v3"),
            Some(Fips204Context::EvidentialV3)
        );
        assert_eq!(
            Fips204Context::from_bytes(b"arkhe-pqc-mldsa87-v1"),
            Some(Fips204Context::PqcMldsa87V1)
        );
        assert_eq!(
            Fips204Context::from_bytes(b"arkhe-aid-v1"),
            Some(Fips204Context::AidV1)
        );
        assert!(!Fips204Context::is_registered(b""));
        assert!(!Fips204Context::is_registered(b"unknown-context"));
    }

    #[cfg(feature = "ml-dsa-65")]
    #[test]
    fn ml_dsa_65_verifies_aid_v1_and_rejects_empty_or_wrong_context() {
        let (pk, sk) = keygen_ml_dsa_65_from_seed(&[0x91u8; 32]);
        let pk_bytes = pk.to_bytes();
        let message = b"ARKHE-AID-SIG-v1\0sha256:0000000000000000000000000000000000000000000000000000000000000000";
        let sig = sk
            .sign_deterministic(message, Fips204Context::AidV1.as_bytes())
            .expect("sign aid-v1");

        assert_eq!(
            verify_ml_dsa_65(message, &sig, &pk_bytes, Fips204Context::AidV1),
            Ok(())
        );
        assert_eq!(
            verify_ml_dsa_65_with_context_bytes(message, &sig, &pk_bytes, FIPS204_CTX_AID_V1),
            Ok(())
        );
        assert_eq!(
            verify_ml_dsa_65(message, &sig, &pk_bytes, Fips204Context::AfirV2),
            Err(SignatureError::InvalidSignature)
        );
        assert_eq!(
            verify_ml_dsa_65_with_context_bytes(message, &sig, &pk_bytes, b""),
            Err(SignatureError::UnregisteredContext)
        );
    }

    #[cfg(feature = "ml-dsa-65")]
    #[test]
    fn ml_dsa_65_verifies_evidential_v3_and_hybrid_pqc_v1() {
        let (pk, sk) = keygen_ml_dsa_65_from_seed(&[0x77u8; 32]);
        let pk_bytes = pk.to_bytes();

        let checkpoint = b"arkhe-evidential-v3-checkpoint";
        let ev_sig = sk
            .sign_deterministic(checkpoint, FIPS204_CTX_EVIDENTIAL_V3)
            .expect("sign evidential-v3");
        assert_eq!(
            verify_ml_dsa_65_with_context_bytes(
                checkpoint,
                &ev_sig,
                &pk_bytes,
                b"arkhe-evidential-v3"
            ),
            Ok(())
        );
        assert_eq!(
            verify_ml_dsa_65(checkpoint, &ev_sig, &pk_bytes, Fips204Context::EvidentialV2),
            Err(SignatureError::InvalidSignature)
        );

        let hybrid_msg = b"arkhe-hybrid-pqc-payload";
        let hyb_sig = sk
            .sign_deterministic(hybrid_msg, FIPS204_CTX_HYBRID_PQC_V1)
            .expect("sign hybrid-pqc-v1");
        assert_eq!(
            verify_ml_dsa_65_with_context_bytes(
                hybrid_msg,
                &hyb_sig,
                &pk_bytes,
                b"arkhe-hybrid-pqc-v1"
            ),
            Ok(())
        );
    }
}
