//! Integration tests for versioned multi-suite receipt envelopes in `arkhe-verify`.

use arkhe_pqc_core::keygen_ml_dsa_65_from_seed;
use arkhe_verify::{
    blake3_bytes, verify_receipt_envelope_with_policy, Fips204Context, MmrProofRef,
    ReceiptEnvelope, SuiteId, SuitePolicy, TrustRoot, RECEIPT_ENVELOPE_VERSION_V1,
};

#[test]
fn facade_verifies_ml_dsa_65_envelope_and_rejects_downgrade() {
    let (pk, sk) = keygen_ml_dsa_65_from_seed(&[0x65u8; 32]);
    let pk_hex = arkhe_verify::encoding::encode_hex(&pk.to_bytes());
    let trust_root = TrustRoot::parse(&format!("[\"{pk_hex}\"]")).expect("trust root");

    let payload_digest = blake3_bytes(b"arkhe-verify-facade-golden");
    let mmr = Some(MmrProofRef {
        root: [0x5Au8; 32],
        leaf_index: 0,
        total_leaves: 1,
    });
    let mut env = ReceiptEnvelope::new_ml_dsa_65(
        Fips204Context::ReceiptEnvelopeV1,
        payload_digest,
        mmr,
        Vec::new(),
    );
    let digest = env.canonical_digest();
    env.signature = sk
        .sign_deterministic(&digest, env.context.as_bytes())
        .expect("sign")
        .to_vec();

    let ok_report = verify_receipt_envelope_with_policy(
        &env,
        &pk_hex,
        &trust_root,
        &SuitePolicy::mldsa65_only(),
    );
    assert!(ok_report.ok, "expected pass, got: {:?}", ok_report.error);
    assert!(ok_report.trusted);

    // Downgrade to Ed25519 must fail closed under SuitePolicy::mldsa65_only().
    let downgrade_env = ReceiptEnvelope {
        version: RECEIPT_ENVELOPE_VERSION_V1,
        suite: SuiteId::Ed25519,
        context: Fips204Context::ReceiptEnvelopeV1,
        payload_digest,
        mmr_proof: mmr,
        signature: vec![0u8; 64],
    };
    let downgrade_report = verify_receipt_envelope_with_policy(
        &downgrade_env,
        &pk_hex,
        &trust_root,
        &SuitePolicy::mldsa65_only(),
    );
    assert!(!downgrade_report.ok);
    assert!(downgrade_report
        .error
        .as_deref()
        .unwrap_or("")
        .contains("disallowed"));
}

#[cfg(feature = "slh-dsa")]
#[test]
fn facade_verifies_slh_dsa_contingency_envelope_and_isolates_ed25519_keys() {
    let (pk, sk) = arkhe_pqc_core::keygen_slh_dsa_sha2_128s_from_seed(&[0x55u8; 48])
        .expect("deterministic SLH-DSA-SHA2-128s keygen");
    let pk_bytes = pk.to_bytes();
    let pk_hex = arkhe_verify::encoding::encode_hex(&pk_bytes);

    let slh_trust_root = TrustRoot::parse(&format!(
        r#"[{{"suite":"slh-dsa-sha2-128s","public_key_hex":"{pk_hex}"}}]"#
    ))
    .expect("typed SLH-DSA trust root");

    let payload_digest = blake3_bytes(b"arkhe-verify-slh-dsa-contingency");
    let mmr = Some(MmrProofRef {
        root: [0xA5u8; 32],
        leaf_index: 1,
        total_leaves: 2,
    });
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
        .expect("SLH-DSA deterministic sign")
        .to_vec();

    let contingency_policy = SuitePolicy::mldsa65_only().with_slh_dsa_sha2_128s();
    let ok_report =
        verify_receipt_envelope_with_policy(&env, &pk_hex, &slh_trust_root, &contingency_policy);
    assert!(ok_report.ok, "expected pass, got: {:?}", ok_report.error);
    assert!(ok_report.trusted);
    assert!(ok_report.error.is_none());

    // Default production policy (ML-DSA-65 only) must fail closed.
    let default_policy_report = verify_receipt_envelope_with_policy(
        &env,
        &pk_hex,
        &slh_trust_root,
        &SuitePolicy::mldsa65_only(),
    );
    assert!(!default_policy_report.ok);
    assert!(default_policy_report
        .error
        .as_deref()
        .unwrap_or("")
        .contains("disallowed"));

    // Cross-algorithm isolation: a bare 32-byte hex key is pinned strictly as Ed25519
    // and must never satisfy an SLH-DSA-SHA2-128s trust-root check.
    let ed25519_only_root =
        TrustRoot::parse(&format!("[\"{pk_hex}\"]")).expect("Ed25519 bare trust root");
    let cross_suite_report =
        verify_receipt_envelope_with_policy(&env, &pk_hex, &ed25519_only_root, &contingency_policy);
    assert!(!cross_suite_report.ok);
    assert!(!cross_suite_report.trusted);
    assert!(cross_suite_report
        .error
        .as_deref()
        .unwrap_or("")
        .contains("trust root"));

    // Reverse isolation: a key pinned only as SLH-DSA-SHA2-128s must never satisfy Ed25519.
    let ed_env = ReceiptEnvelope {
        version: RECEIPT_ENVELOPE_VERSION_V1,
        suite: SuiteId::Ed25519,
        context: Fips204Context::ReceiptEnvelopeV1,
        payload_digest,
        mmr_proof: mmr,
        signature: vec![0u8; 64],
    };
    let reverse_report = verify_receipt_envelope_with_policy(
        &ed_env,
        &pk_hex,
        &slh_trust_root,
        &SuitePolicy::mldsa65_only().with_ed25519_legacy(),
    );
    assert!(!reverse_report.ok);
    assert!(!reverse_report.trusted);
}

#[cfg(not(feature = "slh-dsa"))]
#[test]
fn facade_rejects_slh_dsa_envelope_when_feature_not_compiled() {
    let pk_bytes = [0x55u8; 32];
    let pk_hex = arkhe_verify::encoding::encode_hex(&pk_bytes);
    let slh_trust_root = TrustRoot::parse(&format!(
        r#"[{{"suite":"slh-dsa-sha2-128s","public_key_hex":"{pk_hex}"}}]"#
    ))
    .expect("typed SLH-DSA trust root");

    let env = ReceiptEnvelope {
        version: RECEIPT_ENVELOPE_VERSION_V1,
        suite: SuiteId::SlhDsaSha2_128s,
        context: Fips204Context::ReceiptEnvelopeV1,
        payload_digest: blake3_bytes(b"arkhe-verify-slh-dsa-not-compiled"),
        mmr_proof: None,
        signature: vec![0u8; 7856],
    };
    let report = verify_receipt_envelope_with_policy(
        &env,
        &pk_hex,
        &slh_trust_root,
        &SuitePolicy::mldsa65_only().with_slh_dsa_sha2_128s(),
    );
    assert!(!report.ok);
    assert!(report.trusted);
    assert_eq!(
        report.error.as_deref(),
        Some(
            arkhe_verify::EnvelopeError::SuiteNotCompiled(SuiteId::SlhDsaSha2_128s)
                .to_string()
                .as_str()
        )
    );
}
