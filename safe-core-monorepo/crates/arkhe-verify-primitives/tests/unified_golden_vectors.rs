#![cfg(feature = "ml-dsa-65")]

use arkhe_mmr::{verify_inclusion_proof, InclusionProof, Mmr, PROFILE_DIGEST_HEX, PROFILE_ID};
use arkhe_verify_primitives::signature::{
    verify_ml_dsa_65_with_context_bytes, Fips204Context, SignatureError,
};
use serde_json::Value;

const VECTORS_JSON: &str = include_str!("../../../../tests/vectors/akg_unified_v1.json");

fn decode_hex_32(hex_str: &str) -> [u8; 32] {
    let bytes = hex::decode(hex_str).expect("valid hex");
    bytes.try_into().expect("32 bytes")
}

#[test]
fn unified_golden_vectors_mldsa65_mmr_v2_and_legacy_rejection() {
    let doc: Value = serde_json::from_str(VECTORS_JSON).expect("valid unified vectors json");
    assert_eq!(doc["schema"], "akg-unified-golden-vectors/v1");
    assert_eq!(doc["profile"]["signature"], "ML-DSA-65");
    assert_eq!(doc["profile"]["fips204_version"], "0.4.6");
    assert_eq!(doc["profile"]["mmr"], PROFILE_ID);
    assert_eq!(doc["profile"]["mmr_profile_digest_hex"], PROFILE_DIGEST_HEX);

    // 1. Valid ML-DSA-65 vectors across registered contexts (including RBB).
    let pk = hex::decode(doc["ml_dsa_65"]["public_key_hex"].as_str().unwrap()).unwrap();
    for vec_entry in doc["ml_dsa_65"]["valid_vectors"].as_array().unwrap() {
        let ctx = hex::decode(vec_entry["context_hex"].as_str().unwrap()).unwrap();
        let msg = hex::decode(vec_entry["message_hex"].as_str().unwrap()).unwrap();
        let sig = hex::decode(vec_entry["signature_hex"].as_str().unwrap()).unwrap();
        assert!(
            Fips204Context::is_registered(&ctx),
            "context {:?} must be registered",
            vec_entry["context_ascii"]
        );
        verify_ml_dsa_65_with_context_bytes(&msg, &sig, &pk, &ctx)
            .unwrap_or_else(|e| panic!("vector {} failed: {e}", vec_entry["id"]));
    }

    // 2. Invalid ML-DSA-65 vectors and legacy ML-DSA-44 rejection (fail-closed).
    for vec_entry in doc["ml_dsa_65"]["invalid_vectors"].as_array().unwrap() {
        let bad_pk = hex::decode(vec_entry["public_key_hex"].as_str().unwrap()).unwrap();
        let ctx = hex::decode(vec_entry["context_hex"].as_str().unwrap()).unwrap();
        let msg = hex::decode(vec_entry["message_hex"].as_str().unwrap()).unwrap();
        let sig = hex::decode(vec_entry["signature_hex"].as_str().unwrap()).unwrap();
        let res = verify_ml_dsa_65_with_context_bytes(&msg, &sig, &bad_pk, &ctx);
        assert!(
            res.is_err(),
            "invalid vector {} must be rejected",
            vec_entry["id"]
        );
        if vec_entry["reason"] == "unregistered_context" {
            assert_eq!(res, Err(SignatureError::UnregisteredContext));
        }
        if vec_entry["reason"] == "legacy_mldsa44_rejected" {
            assert!(matches!(
                res,
                Err(SignatureError::WrongPublicKeyLength { .. })
            ));
        }
    }

    // 3. AKG-MMR-v2 inclusion proof and root verification.
    let leaves: Vec<[u8; 32]> = doc["akg_mmr_v2"]["leaves_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| decode_hex_32(v.as_str().unwrap()))
        .collect();
    let raw_slices: Vec<&[u8]> = leaves.iter().map(|l| l.as_slice()).collect();
    let mmr = Mmr::from_raw_leaves(&raw_slices);
    let expected_root = decode_hex_32(doc["akg_mmr_v2"]["root_hex"].as_str().unwrap());
    assert_eq!(mmr.root(), expected_root);

    let vp = &doc["akg_mmr_v2"]["valid_proof"];
    let proof = InclusionProof {
        profile: vp["profile"].as_str().unwrap().to_string(),
        leaf_index: vp["leaf_index"].as_u64().unwrap(),
        total_leaves: vp["total_leaves"].as_u64().unwrap(),
        hashes: vp["hashes_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| decode_hex_32(h.as_str().unwrap()))
            .collect(),
        directions: vp["directions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d.as_str().unwrap().to_string())
            .collect(),
    };
    let leaf = decode_hex_32(vp["leaf_hex"].as_str().unwrap());
    assert!(verify_inclusion_proof(&leaf, &proof, &expected_root));

    let bad_root = decode_hex_32(doc["akg_mmr_v2"]["invalid_root_hex"].as_str().unwrap());
    assert!(!verify_inclusion_proof(&leaf, &proof, &bad_root));
}
