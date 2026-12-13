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
