use arkhe_mmr::{
    verify_consistency_proof, verify_inclusion_proof, ConsistencyProof, InclusionProof, Mmr,
    PROFILE_DIGEST_HEX, PROFILE_ID,
};
use arkhe_verify_wasm::encoding::TrustRoot;
use arkhe_verify_wasm::ovb::{
    verify_ovb_bundle_inner, verify_ovb_bundle_with_trust_root_inner, OvbVerdictKind,
};
use arkhe_verify_wasm::signature::verify_ml_dsa_65_inner_with_context;
use base64::Engine;
use serde_json::Value;

const VECTORS_JSON: &str =
    include_str!("../../../../tests/vectors/akg_federated_conformance_v1.json");

fn decode_hex_32(hex_str: &str) -> [u8; 32] {
    hex::decode(hex_str)
        .expect("valid hex")
        .try_into()
        .expect("32 bytes")
}

#[test]
fn federated_conformance_mldsa65_mmr_v2_and_ovb_envelope() {
    let doc: Value = serde_json::from_str(VECTORS_JSON).expect("valid conformance json");
    assert_eq!(doc["schema"], "akg-federated-conformance/v1");
    assert_eq!(doc["profile"]["signature"], "ML-DSA-65");
    assert_eq!(doc["profile"]["mmr"], PROFILE_ID);
    assert_eq!(doc["profile"]["mmr_profile_digest_hex"], PROFILE_DIGEST_HEX);

    // 1. ML-DSA-65 valid named contexts
    let pk_hex = doc["ml_dsa_65"]["public_key_hex"].as_str().unwrap();
    let pk_bytes = hex::decode(pk_hex).unwrap();
    let trust_root = TrustRoot::parse(&format!("[\"{pk_hex}\"]")).expect("valid trust root");
    for entry in doc["ml_dsa_65"]["valid_vectors"].as_array().unwrap() {
        let ctx = hex::decode(entry["context_hex"].as_str().unwrap()).unwrap();
        let msg = hex::decode(entry["message_hex"].as_str().unwrap()).unwrap();
        let sig = hex::decode(entry["signature_hex"].as_str().unwrap()).unwrap();
        assert!(!ctx.is_empty());
        arkhe_pqc_core::verify_ml_dsa_65(&pk_bytes, &msg, &sig, &ctx)
            .unwrap_or_else(|e| panic!("valid vector {} failed pqc verify: {e}", entry["id"]));
        if arkhe_verify_primitives::signature::Fips204Context::is_registered(&ctx) {
            verify_ml_dsa_65_inner_with_context(&msg, &sig, pk_hex, &trust_root, &ctx)
                .unwrap_or_else(|e| panic!("valid vector {} failed wasm verify: {e}", entry["id"]));
        }
    }

    // 2. ML-DSA-65 invalid vectors (empty context & context mismatch fail closed)
    for entry in doc["ml_dsa_65"]["invalid_vectors"].as_array().unwrap() {
        let ctx = hex::decode(entry["context_hex"].as_str().unwrap()).unwrap();
        let msg = hex::decode(entry["message_hex"].as_str().unwrap()).unwrap();
        let sig = hex::decode(entry["signature_hex"].as_str().unwrap()).unwrap();
        assert!(
            verify_ml_dsa_65_inner_with_context(&msg, &sig, pk_hex, &trust_root, &ctx).is_err(),
            "invalid vector {} must be rejected",
            entry["id"]
        );
    }

    // 3. AKG-MMR-v2 root, inclusion proof, and consistency proof
    let leaves: Vec<[u8; 32]> = doc["akg_mmr_v2"]["leaves_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| decode_hex_32(v.as_str().unwrap()))
        .collect();
    let leaf_slices: Vec<&[u8]> = leaves.iter().map(|l| l.as_slice()).collect();
    let mmr = Mmr::from_raw_leaves(&leaf_slices);
    let expected_root = decode_hex_32(doc["akg_mmr_v2"]["root_hex"].as_str().unwrap());
    assert_eq!(mmr.root(), expected_root);

    let inc = &doc["akg_mmr_v2"]["valid_inclusion_proof"];
    let proof = InclusionProof {
        profile: inc["profile"].as_str().unwrap().to_string(),
        leaf_index: inc["leaf_index"].as_u64().unwrap(),
        total_leaves: inc["total_leaves"].as_u64().unwrap(),
        hashes: inc["hashes_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| decode_hex_32(h.as_str().unwrap()))
            .collect(),
        directions: inc["directions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d.as_str().unwrap().to_string())
            .collect(),
    };
    let leaf = decode_hex_32(inc["leaf_hex"].as_str().unwrap());
    assert!(verify_inclusion_proof(&leaf, &proof, &expected_root));
    let bad_root = decode_hex_32(doc["akg_mmr_v2"]["invalid_root_hex"].as_str().unwrap());
    assert!(!verify_inclusion_proof(&leaf, &proof, &bad_root));

    let cons = &doc["akg_mmr_v2"]["valid_consistency_proof"];
    let old_root = decode_hex_32(cons["old_root_hex"].as_str().unwrap());
    let new_root = decode_hex_32(cons["new_root_hex"].as_str().unwrap());
    let consistency = ConsistencyProof {
        profile: cons["profile"].as_str().unwrap().to_string(),
        old_size: cons["old_size"].as_u64().unwrap(),
        new_size: cons["new_size"].as_u64().unwrap(),
        old_peaks: cons["old_peaks_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| decode_hex_32(h.as_str().unwrap()))
            .collect(),
        right_siblings: cons["right_siblings_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| decode_hex_32(h.as_str().unwrap()))
            .collect(),
        new_peaks: cons["new_peaks_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| decode_hex_32(h.as_str().unwrap()))
            .collect(),
    };
    assert!(verify_consistency_proof(&old_root, &new_root, &consistency));

    // 4. OVB envelope full 10-phase verification
    let ovb = &doc["ovb_envelope"];
    let ovb_bytes = base64::engine::general_purpose::STANDARD
        .decode(ovb["bundle_base64"].as_str().unwrap())
        .expect("valid base64");
    assert_eq!(
        ovb_bytes.len(),
        ovb["bundle_len"].as_u64().unwrap() as usize
    );
    assert_eq!(
        hex::encode(blake3::hash(&ovb_bytes).as_bytes()),
        ovb["bundle_blake3_hex"].as_str().unwrap()
    );

    // Post-cutover federated OVB envelope signs AFiR receipts under AfirV2:
    // unanchored verification fails closed with UntrustedSigner, while anchored
    // verification passes all 10 phases with no warnings.
    let unanchored = verify_ovb_bundle_inner(&ovb_bytes);
    assert!(!unanchored.ok);
    assert_eq!(unanchored.verdict_kind, OvbVerdictKind::UntrustedSigner);

    let anchored = verify_ovb_bundle_with_trust_root_inner(&ovb_bytes, Some(&trust_root));
    assert_eq!(anchored.ok, ovb["expected_ok"].as_bool().unwrap());
    assert_eq!(
        anchored.passed_phases,
        ovb["expected_passed_phases"].as_u64().unwrap() as usize
    );
    assert_eq!(
        anchored.total_phases,
        ovb["expected_total_phases"].as_u64().unwrap() as usize
    );
    assert_eq!(
        anchored.receipts.len(),
        ovb["expected_receipts"].as_u64().unwrap() as usize
    );
    assert!(anchored.warnings.is_empty());

    // Deterministic pre-cutover OVB envelope (AFiR receipts signed under HybridPqcV1):
    // strict default verification must reject fail-closed with IntegrityViolation.
    let fresh_seed = ovb["demo_seed"].as_u64().unwrap();
    let fresh_count = ovb["receipt_count"].as_u64().unwrap() as usize;
    let (legacy_pk, legacy_sk) = arkhe_verify_wasm::pqc::deterministic_mldsa65_keypair(fresh_seed);
    let legacy_trust_root = TrustRoot::parse(&format!("[\"{}\"]", hex::encode(legacy_pk)))
        .expect("valid legacy trust root");
    let legacy_receipts = (0..fresh_count)
        .map(|i| {
            let seq = (i + 1) as u64;
            arkhe_verify_wasm::ovb::OvbReceiptSpec {
                id: format!("AFIR-LEGACY-{seq:02}"),
                sequence: seq,
                event_type: "pix.settlement".to_string(),
                amount_minor: 100_000 + seq * 2_500,
                currency: "BRL".to_string(),
                payload_blake3: arkhe_verify_wasm::blake3_domain(
                    b"arkhe-demo-payload/v2",
                    format!("{fresh_seed}:{seq}").as_bytes(),
                ),
            }
        })
        .collect();
    let legacy_spec = arkhe_verify_wasm::ovb::OvbBundleSpec {
        wasm_bytes: None,
        policy: arkhe_verify_wasm::ovb::OvbPolicySpec::default(),
        receipts: legacy_receipts,
        artifacts: Vec::new(),
    };
    let legacy_ovb =
        arkhe_verify_wasm::ovb::build_ovb_bundle_with_signer(&legacy_spec, &legacy_pk, |msg| {
            arkhe_verify_wasm::pqc::deterministic_mldsa65_sign(
                &legacy_sk,
                msg,
                arkhe_verify_primitives::signature::Fips204Context::HybridPqcV1,
            )
        })
        .expect("build pre-cutover OVB bundle");

    let legacy_unanchored = verify_ovb_bundle_inner(&legacy_ovb);
    assert!(!legacy_unanchored.ok);
    assert_eq!(
        legacy_unanchored.verdict_kind,
        OvbVerdictKind::IntegrityViolation
    );

    let strict_legacy =
        verify_ovb_bundle_with_trust_root_inner(&legacy_ovb, Some(&legacy_trust_root));
    assert!(!strict_legacy.ok);
    assert_eq!(
        strict_legacy.verdict_kind,
        OvbVerdictKind::IntegrityViolation
    );

    // Under opt-in legacy-fips204-context-audit, LegacyAudit verifies the pre-cutover bundle
    // and emits structured OVB_LEGACY_CONTEXT_USED warnings.
    #[cfg(feature = "legacy-fips204-context-audit")]
    {
        use arkhe_l10n::Locale;
        use arkhe_verify_wasm::ovb::{
            verify_ovb_bundle_with_policy_inner, OVB_LEGACY_CONTEXT_USED,
        };
        use arkhe_verify_wasm::pqc::ContextPolicy;

        let legacy_anchored = verify_ovb_bundle_with_policy_inner(
            &legacy_ovb,
            Some(&legacy_trust_root),
            Locale::EnUs,
            ContextPolicy::LegacyAudit,
        );
        assert_eq!(legacy_anchored.ok, ovb["expected_ok"].as_bool().unwrap());
        assert_eq!(
            legacy_anchored.passed_phases,
            ovb["expected_passed_phases"].as_u64().unwrap() as usize
        );
        assert_eq!(
            legacy_anchored.total_phases,
            ovb["expected_total_phases"].as_u64().unwrap() as usize
        );
        assert_eq!(
            legacy_anchored.receipts.len(),
            ovb["expected_receipts"].as_u64().unwrap() as usize
        );
        assert_eq!(legacy_anchored.warnings.len(), fresh_count);
        assert!(legacy_anchored
            .warnings
            .iter()
            .all(|w| w.code == OVB_LEGACY_CONTEXT_USED));
    }

    // Fresh post-cutover OVB envelope signs AFiR receipts under AfirV2 and passes strict verification.
    let fresh_ovb = arkhe_verify_wasm::ovb::build_demo_ovb_bundle(fresh_count, fresh_seed)
        .expect("build fresh OVB bundle");
    let fresh_trust_root = legacy_trust_root;

    let fresh_unanchored = verify_ovb_bundle_inner(&fresh_ovb);
    assert!(!fresh_unanchored.ok);
    assert_eq!(
        fresh_unanchored.verdict_kind,
        OvbVerdictKind::UntrustedSigner
    );

    let fresh_anchored =
        verify_ovb_bundle_with_trust_root_inner(&fresh_ovb, Some(&fresh_trust_root));
    assert_eq!(fresh_anchored.ok, ovb["expected_ok"].as_bool().unwrap());
    assert_eq!(
        fresh_anchored.passed_phases,
        ovb["expected_passed_phases"].as_u64().unwrap() as usize
    );
    assert_eq!(
        fresh_anchored.total_phases,
        ovb["expected_total_phases"].as_u64().unwrap() as usize
    );
    assert_eq!(
        fresh_anchored.receipts.len(),
        ovb["expected_receipts"].as_u64().unwrap() as usize
    );
    assert!(fresh_anchored.warnings.is_empty());
}
