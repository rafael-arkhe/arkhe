use arkhe_tee::co_attestation::{
    derive_co_attestation_report_data_for_profile, derive_evm_report_data_digest,
    evm_co_attestation_domain_hash, CoAttestationProfile, ProofSchemeId, CO_ATTESTATION_DOMAIN_V1,
};
use arkhe_tee::types::Digest32;
use serde_json::Value;

const VECTORS_JSON: &str =
    include_str!("../../../../tests/vectors/akg_federated_conformance_v1.json");

fn decode_hex_32(hex_str: &str) -> Digest32 {
    let bytes: [u8; 32] = hex::decode(hex_str)
        .expect("valid hex")
        .try_into()
        .expect("32 bytes");
    Digest32::from(bytes)
}

#[test]
fn federated_conformance_tee_cosmwasm_and_evm_profiles() {
    let doc: Value = serde_json::from_str(VECTORS_JSON).expect("valid conformance json");
    assert_eq!(doc["schema"], "akg-federated-conformance/v1");

    let tee = &doc["tee_co_attestation"];
    assert_eq!(
        tee["domain_ascii"].as_str().unwrap().as_bytes(),
        CO_ATTESTATION_DOMAIN_V1
    );
    assert_eq!(
        tee["scheme_id"].as_str().unwrap(),
        ProofSchemeId::Bn254Groth16.as_tag()
    );

    let action_digest = decode_hex_32(tee["action_digest_hex"].as_str().unwrap());
    let proof_digest = decode_hex_32(tee["proof_digest_hex"].as_str().unwrap());

    let cw_report_data = derive_co_attestation_report_data_for_profile(
        CoAttestationProfile::CosmWasmBlake3V1,
        ProofSchemeId::Bn254Groth16,
        &action_digest,
        &proof_digest,
    );
    assert_eq!(
        hex::encode(cw_report_data),
        tee["cosmwasm_blake3_v1"]["report_data_hex"]
            .as_str()
            .unwrap()
    );

    let evm = &tee["evm_keccak256_v1"];
    assert_eq!(
        hex::encode(evm_co_attestation_domain_hash().as_bytes()),
        evm["domain_hash_hex"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(ProofSchemeId::Bn254Groth16.evm_scheme_id().as_bytes()),
        evm["scheme_id_hex"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(
            derive_evm_report_data_digest(
                ProofSchemeId::Bn254Groth16,
                &action_digest,
                &proof_digest,
            )
            .as_bytes()
        ),
        evm["report_data_digest_hex"].as_str().unwrap()
    );
    let evm_report_data = derive_co_attestation_report_data_for_profile(
        CoAttestationProfile::EvmKeccak256V1,
        ProofSchemeId::Bn254Groth16,
        &action_digest,
        &proof_digest,
    );
    assert_eq!(
        hex::encode(evm_report_data),
        evm["report_data_hex"].as_str().unwrap()
    );
}
