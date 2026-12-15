//! Cross-suite golden vector and downgrade-rejection tests for
//! `arkhe-verify-primitives` versioned multi-suite envelopes.

use arkhe_verify_primitives::{
    blake3_bytes, verify_receipt_envelope, EnvelopeError, Fips204Context, MmrProofRef,
    ReceiptEnvelope, SuiteId, SuitePolicy,
};
#[cfg(all(
    feature = "ml-dsa-65",
    feature = "ml-dsa-44",
    feature = "ed25519-legacy"
))]
use arkhe_verify_primitives::{decode_and_verify_receipt_envelope, RECEIPT_ENVELOPE_VERSION_V1};

const GOLDEN_PAYLOAD: &[u8] = b"arkhe-cross-repo-golden-receipt-v1";
const GOLDEN_MMR_ROOT: [u8; 32] = [0x5Au8; 32];

#[test]
fn golden_canonical_digest_binds_suite_id_deterministically() {
    let payload_digest = blake3_bytes(GOLDEN_PAYLOAD);
    let mmr = Some(MmrProofRef {
        root: GOLDEN_MMR_ROOT,
        leaf_index: 1,
        total_leaves: 4,
    });

    let env65 = ReceiptEnvelope::new_ml_dsa_65(
        Fips204Context::ReceiptEnvelopeV1,
        payload_digest,
        mmr,
        Vec::new(),
    );
    let env44 = ReceiptEnvelope {
        suite: SuiteId::MlDsa44,
        ..env65.clone()
    };
    let env_ed = ReceiptEnvelope {
        suite: SuiteId::Ed25519,
        ..env65.clone()
    };

    assert_ne!(env65.canonical_digest(), env44.canonical_digest());
    assert_ne!(env65.canonical_digest(), env_ed.canonical_digest());
    assert_ne!(env44.canonical_digest(), env_ed.canonical_digest());
}

#[test]
fn slh_dsa_sha2_128s_envelope_has_distinct_digest_and_fails_closed_under_default_policy() {
    let payload_digest = blake3_bytes(GOLDEN_PAYLOAD);
    let mmr = Some(MmrProofRef {
        root: GOLDEN_MMR_ROOT,
        leaf_index: 1,
        total_leaves: 4,
    });

    let env65 = ReceiptEnvelope::new_ml_dsa_65(
        Fips204Context::ReceiptEnvelopeV1,
        payload_digest,
        mmr,
        Vec::new(),
    );
    let env44 = ReceiptEnvelope {
        suite: SuiteId::MlDsa44,
        ..env65.clone()
    };
    let env_ed = ReceiptEnvelope {
        suite: SuiteId::Ed25519,
        ..env65.clone()
    };
    let env_slh = ReceiptEnvelope {
        suite: SuiteId::SlhDsaSha2_128s,
        ..env65.clone()
    };

    let d_slh = env_slh.canonical_digest();
    assert_ne!(d_slh, env65.canonical_digest());
    assert_ne!(d_slh, env44.canonical_digest());
    assert_ne!(d_slh, env_ed.canonical_digest());

    // Roundtrip CBOR canônico preserva SuiteId::SlhDsaSha2_128s.
    let encoded = env_slh.encode_cbor();
    let decoded = ReceiptEnvelope::decode_cbor(&encoded).expect("decode slh-dsa-sha2-128s");
    assert_eq!(decoded, env_slh);

    // Rejeitado de forma fail-closed por SuitePolicy::mldsa65_only() (padrão de produção).
    assert_eq!(
        verify_receipt_envelope(&env_slh, &[0u8; 32], &SuitePolicy::mldsa65_only()),
        Err(EnvelopeError::DisallowedSuite {
            suite: SuiteId::SlhDsaSha2_128s,
        })
    );
    assert_eq!(
        verify_receipt_envelope(&env_slh, &[0u8; 32], &SuitePolicy::default()),
        Err(EnvelopeError::DisallowedSuite {
            suite: SuiteId::SlhDsaSha2_128s,
        })
    );
}

#[cfg(all(
    feature = "ml-dsa-65",
    feature = "ml-dsa-44",
    feature = "ed25519-legacy"
))]
#[test]
fn golden_matrix_verifies_all_suites_and_blocks_downgrade() {
    use ed25519_dalek::{Signer, SigningKey};

    let payload_digest = blake3_bytes(GOLDEN_PAYLOAD);
    let mmr = Some(MmrProofRef {
        root: GOLDEN_MMR_ROOT,
        leaf_index: 1,
        total_leaves: 4,
    });

    // 1. ML-DSA-65 (default production suite)
    let (pk65, sk65) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x65u8; 32]);
    let mut env65 = ReceiptEnvelope::new_ml_dsa_65(
        Fips204Context::ReceiptEnvelopeV1,
        payload_digest,
        mmr,
        Vec::new(),
    );
    let d65 = env65.canonical_digest();
    env65.signature = sk65
        .sign_deterministic(&d65, env65.context.as_bytes())
        .expect("sign 65")
        .to_vec();
    let cbor65 = env65.encode_cbor();

    // 2. ML-DSA-44 (RBB legacy compatibility)
    let (pk44, sk44) = arkhe_pqc_core::keygen_ml_dsa_44_from_seed(&[0x44u8; 32]);
    let mut env44 = ReceiptEnvelope {
        version: RECEIPT_ENVELOPE_VERSION_V1,
        suite: SuiteId::MlDsa44,
        context: Fips204Context::RbbEvidenceV3,
        payload_digest,
        mmr_proof: mmr,
        signature: Vec::new(),
    };
    let d44 = env44.canonical_digest();
    env44.signature = sk44
        .sign_deterministic(&d44, env44.context.as_bytes())
        .expect("sign 44")
        .to_vec();
    let cbor44 = env44.encode_cbor();

    // 3. Ed25519 (legacy compatibility)
    let sk_ed = SigningKey::from_bytes(&[0x25u8; 32]);
    let pk_ed = sk_ed.verifying_key().to_bytes();
    let mut env_ed = ReceiptEnvelope {
        version: RECEIPT_ENVELOPE_VERSION_V1,
        suite: SuiteId::Ed25519,
        context: Fips204Context::ReceiptEnvelopeV1,
        payload_digest,
        mmr_proof: mmr,
        signature: Vec::new(),
    };
    let d_ed = env_ed.canonical_digest();
    env_ed.signature = sk_ed.sign(&d_ed).to_bytes().to_vec();
    let cbor_ed = env_ed.encode_cbor();

    // Production default policy: accepts ONLY ML-DSA-65, rejects ML-DSA-44 and Ed25519.
    let prod = SuitePolicy::mldsa65_only();
    assert!(decode_and_verify_receipt_envelope(&cbor65, &pk65.to_bytes(), &prod).is_ok());
    assert_eq!(
        decode_and_verify_receipt_envelope(&cbor44, &pk44.to_bytes(), &prod),
        Err(EnvelopeError::DisallowedSuite {
            suite: SuiteId::MlDsa44
        })
    );
    assert_eq!(
        decode_and_verify_receipt_envelope(&cbor_ed, &pk_ed, &prod),
        Err(EnvelopeError::DisallowedSuite {
            suite: SuiteId::Ed25519
        })
    );

    // Explicit RBB compatibility policy: accepts ML-DSA-65 and ML-DSA-44, rejects Ed25519.
    let rbb = SuitePolicy::rbb_compat();
    assert!(decode_and_verify_receipt_envelope(&cbor65, &pk65.to_bytes(), &rbb).is_ok());
    assert!(decode_and_verify_receipt_envelope(&cbor44, &pk44.to_bytes(), &rbb).is_ok());
    assert_eq!(
        decode_and_verify_receipt_envelope(&cbor_ed, &pk_ed, &rbb),
        Err(EnvelopeError::DisallowedSuite {
            suite: SuiteId::Ed25519
        })
    );

    // Explicit full-legacy policy: accepts all three suites.
    let full = SuitePolicy::rbb_compat().with_ed25519_legacy();
    assert!(verify_receipt_envelope(&env65, &pk65.to_bytes(), &full).is_ok());
    assert!(verify_receipt_envelope(&env44, &pk44.to_bytes(), &full).is_ok());
    assert!(verify_receipt_envelope(&env_ed, &pk_ed, &full).is_ok());
}

#[cfg(feature = "slh-dsa")]
#[test]
fn slh_dsa_sha2_128s_receipt_envelope_sign_cbor_policy_and_tamper_rejection() {
    use arkhe_verify_primitives::{
        decode_and_verify_receipt_envelope, SignatureError, RECEIPT_ENVELOPE_VERSION_V1,
    };

    let payload_digest = blake3_bytes(GOLDEN_PAYLOAD);
    let mmr = Some(MmrProofRef {
        root: GOLDEN_MMR_ROOT,
        leaf_index: 1,
        total_leaves: 4,
    });

    let seed = [0x5Au8; arkhe_pqc_core::SLH_DSA_SHA2_128S_SEED_LEN];
    let (pk, sk) = arkhe_pqc_core::keygen_slh_dsa_sha2_128s_from_seed(&seed)
        .expect("keygen slh-dsa-sha2-128s");
    let pk_bytes = pk.to_bytes();

    let mut env = ReceiptEnvelope {
        version: RECEIPT_ENVELOPE_VERSION_V1,
        suite: SuiteId::SlhDsaSha2_128s,
        context: Fips204Context::ReceiptEnvelopeV1,
        payload_digest,
        mmr_proof: mmr,
        signature: Vec::new(),
    };
    let digest = env.canonical_digest();
    env.signature = sk
        .sign_deterministic(&digest, env.context.as_bytes())
        .expect("sign slh-dsa-sha2-128s")
        .to_vec();
    assert_eq!(
        env.signature.len(),
        arkhe_pqc_core::SLH_DSA_SHA2_128S_SIG_LEN
    );

    // Roundtrip CBOR canônico.
    let cbor = env.encode_cbor();
    let decoded_raw = ReceiptEnvelope::decode_cbor(&cbor).expect("decode slh-dsa cbor");
    assert_eq!(decoded_raw, env);

    // Política padrão (mldsa65_only) rejeita fail-closed com DisallowedSuite.
    let prod = SuitePolicy::mldsa65_only();
    assert_eq!(
        decode_and_verify_receipt_envelope(&cbor, &pk_bytes, &prod),
        Err(EnvelopeError::DisallowedSuite {
            suite: SuiteId::SlhDsaSha2_128s,
        })
    );

    // Política explícita com SLH-DSA-SHA2-128s aprova e retorna o digest verificado.
    let with_slh = prod.with_slh_dsa_sha2_128s();
    let (decoded, verified_digest) =
        decode_and_verify_receipt_envelope(&cbor, &pk_bytes, &with_slh)
            .expect("verify slh-dsa-sha2-128s envelope");
    assert_eq!(decoded, env);
    assert_eq!(verified_digest, digest);

    // Adulteração de assinatura é rejeitada.
    let mut bad_sig_env = env.clone();
    bad_sig_env.signature[0] ^= 0x01;
    let bad_sig_cbor = bad_sig_env.encode_cbor();
    assert_eq!(
        decode_and_verify_receipt_envelope(&bad_sig_cbor, &pk_bytes, &with_slh),
        Err(EnvelopeError::Signature(SignatureError::InvalidSignature))
    );

    // Adulteração de contexto é rejeitada (altera canonical_digest e contexto FIPS 205).
    let mut bad_ctx_env = env;
    bad_ctx_env.context = Fips204Context::RbbEvidenceV3;
    let bad_ctx_cbor = bad_ctx_env.encode_cbor();
    assert_eq!(
        decode_and_verify_receipt_envelope(&bad_ctx_cbor, &pk_bytes, &with_slh),
        Err(EnvelopeError::Signature(SignatureError::InvalidSignature))
    );
}
