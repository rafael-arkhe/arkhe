use crate::c2pa::claim::canonicalize_claim_v2;
use crate::cbor::canonical::encode_json;
use crate::error::VerifyError;
use crate::hash::blake3_256;
use arkhe_verify_primitives::hex::{decode_fixed_hex, HexError};
use arkhe_verify_primitives::signature::{
    parse_ml_dsa_65_public_key, parse_verifying_key, verify_ed25519_strict, verify_ml_dsa_65,
    Fips204Context, SignatureError, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const PROFILE: &str = "arkhe-c2pa-claim-signature-v1";
pub const DOMAIN: &[u8] = b"AKG:C2PA-CLAIM-SIG:v1\0";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signer {
    pub kid: String,
    pub issuer: String,
    pub alg: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub schema: u32,
    pub profile: String,
    pub claim: Value,
    pub signer: Signer,
    pub signature_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustRoot {
    pub kid: String,
    pub issuer: String,
    pub public_key_hex: String,
    pub status: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustRoots {
    pub schema: u32,
    pub profile: String,
    pub roots: Vec<TrustRoot>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SignatureVerification {
    pub schema: u32,
    pub profile: String,
    pub status: String,
    pub signature_verified: bool,
    pub signer_kid: Option<String>,
    pub signer_issuer: Option<String>,
    pub trust_root_status: String,
    pub claim_canonical_sha256: Option<String>,
    pub signed_payload_sha256: Option<String>,
    pub provenance_verification: String,
    pub c2pa_standard_validation: String,
    pub authority: bool,
    pub findings: Vec<String>,
}

fn parse_key_bytes(text: &str) -> Result<[u8; 32], VerifyError> {
    let bytes = decode_fixed_hex::<32>(text).map_err(|err| match err {
        HexError::InvalidHex(_) => {
            VerifyError::InvalidInput("trust root public key is not hex".into())
        }
        HexError::WrongLength { .. } => {
            VerifyError::InvalidInput("trust root public key must be 32 bytes".into())
        }
    })?;
    // Validate the key bytes eagerly so malformed trust root keys still report InvalidInput.
    if matches!(parse_verifying_key(&bytes), Err(SignatureError::InvalidPublicKey)) {
        return Err(VerifyError::InvalidInput(
            "trust root public key is invalid".into(),
        ));
    }
    Ok(bytes)
}

fn parse_ml_dsa_65_key_bytes(text: &str) -> Result<[u8; ML_DSA_65_PUBLIC_KEY_LEN], VerifyError> {
    let bytes = decode_fixed_hex::<ML_DSA_65_PUBLIC_KEY_LEN>(text).map_err(|err| match err {
        HexError::InvalidHex(_) => {
            VerifyError::InvalidInput("trust root public key is not hex".into())
        }
        HexError::WrongLength { .. } => VerifyError::InvalidInput(format!(
            "trust root public key must be {ML_DSA_65_PUBLIC_KEY_LEN} bytes for ML-DSA-65"
        )),
    })?;
    if matches!(
        parse_ml_dsa_65_public_key(&bytes),
        Err(SignatureError::InvalidPublicKey)
    ) {
        return Err(VerifyError::InvalidInput(
            "trust root ML-DSA-65 public key is invalid".into(),
        ));
    }
    Ok(bytes)
}

pub fn signing_payload(
    claim: &Value,
    kid: &str,
    issuer: &str,
    alg: &str,
) -> Result<Vec<u8>, VerifyError> {
    if kid.is_empty() || issuer.is_empty() || kid.len() > 256 || issuer.len() > 256 {
        return Err(VerifyError::InvalidInput(
            "signer kid/issuer must be non-empty and at most 256 bytes".into(),
        ));
    }
    let canonical = canonicalize_claim_v2(claim)?;
    let digest = hex::encode(blake3_256(&canonical));
    let message = json!({
        "profile": PROFILE,
        "kid": kid,
        "issuer": issuer,
        "alg": alg,
        "claim_sha256": digest,
    });
    let encoded = encode_json(&message)?;
    let mut payload = Vec::with_capacity(DOMAIN.len() + encoded.len());
    payload.extend_from_slice(DOMAIN);
    payload.extend_from_slice(&encoded);
    Ok(payload)
}

fn rejected(
    status: &str,
    trust_root_status: &str,
    envelope: Option<&Envelope>,
    claim_digest: Option<String>,
    payload_digest: Option<String>,
    findings: Vec<String>,
) -> SignatureVerification {
    SignatureVerification {
        schema: 1,
        profile: PROFILE.into(),
        status: status.into(),
        signature_verified: false,
        signer_kid: envelope.map(|e| e.signer.kid.clone()),
        signer_issuer: envelope.map(|e| e.signer.issuer.clone()),
        trust_root_status: trust_root_status.into(),
        claim_canonical_sha256: claim_digest,
        signed_payload_sha256: payload_digest,
        provenance_verification: "NOT_PERFORMED".into(),
        c2pa_standard_validation: "NOT_PERFORMED".into(),
        authority: false,
        findings,
    }
}

pub fn verify(
    envelope_json: &str,
    trust_roots_json: &str,
) -> Result<SignatureVerification, VerifyError> {
    let envelope: Envelope = serde_json::from_str(envelope_json)
        .map_err(|_| VerifyError::InvalidInput("signature envelope is malformed".into()))?;
    let roots: TrustRoots = serde_json::from_str(trust_roots_json)
        .map_err(|_| VerifyError::InvalidInput("trust roots are malformed".into()))?;

    if envelope.schema != 1 || roots.schema != 1 {
        return Err(VerifyError::InvalidInput(
            "signature envelope and trust roots require schema 1".into(),
        ));
    }
    if envelope.profile != PROFILE || roots.profile != PROFILE {
        return Err(VerifyError::Unsupported(format!(
            "signature profile must be {PROFILE}"
        )));
    }

    let canonical = canonicalize_claim_v2(&envelope.claim)?;
    let claim_digest = hex::encode(blake3_256(&canonical));
    let payload = signing_payload(
        &envelope.claim,
        &envelope.signer.kid,
        &envelope.signer.issuer,
        &envelope.signer.alg,
    )?;
    let payload_digest = hex::encode(blake3_256(&payload));

    let is_ed25519 = envelope.signer.alg == "Ed25519";
    let is_ml_dsa_65 =
        envelope.signer.alg == "ML-DSA-65" || envelope.signer.alg == "ml-dsa-65";
    if !is_ed25519 && !is_ml_dsa_65 {
        return Ok(rejected(
            "SIGNATURE_UNSUPPORTED",
            "NOT_EVALUATED",
            Some(&envelope),
            Some(claim_digest),
            Some(payload_digest),
            vec!["only Ed25519 and ML-DSA-65 signature algorithms are implemented".into()],
        ));
    }

    let mut seen = std::collections::BTreeSet::new();
    for root in &roots.roots {
        if !seen.insert((root.kid.clone(), root.issuer.clone())) {
            return Err(VerifyError::InvalidInput(
                "trust roots contain a duplicate kid/issuer".into(),
            ));
        }
        if root.issuer.is_empty() || root.kid.is_empty() {
            return Err(VerifyError::InvalidInput(
                "trust root kid/issuer must be non-empty".into(),
            ));
        }
    }

    let root = roots
        .roots
        .iter()
        .find(|root| root.kid == envelope.signer.kid && root.issuer == envelope.signer.issuer);
    let Some(root) = root else {
        return Ok(rejected(
            "TRUST_ROOT_REJECTED",
            "MISSING",
            Some(&envelope),
            Some(claim_digest),
            Some(payload_digest),
            vec!["signer is not present in the supplied trust roots".into()],
        ));
    };
    if root.status != "active" {
        return Ok(rejected(
            "TRUST_ROOT_REJECTED",
            "REVOKED",
            Some(&envelope),
            Some(claim_digest),
            Some(payload_digest),
            vec![format!("trust root status is {}", root.status)],
        ));
    }

    if is_ml_dsa_65 {
        let verified = crate::c2pa::mldsa65::verify_default(
            &payload,
            &envelope.signature_hex,
            &root.public_key_hex,
        )?;
        if !verified {
            return Ok(rejected(
                "SIGNATURE_INVALID",
                "ACTIVE",
                Some(&envelope),
                Some(claim_digest),
                Some(payload_digest),
                vec!["ML-DSA-65 signature does not verify over the Arkhe signing payload".into()],
            ));
        }
        return Ok(SignatureVerification {
            schema: 1,
            profile: PROFILE.into(),
            status: "SIGNATURE_VALID".into(),
            signature_verified: true,
            signer_kid: Some(envelope.signer.kid),
            signer_issuer: Some(envelope.signer.issuer),
            trust_root_status: "ACTIVE".into(),
            claim_canonical_sha256: Some(claim_digest),
            signed_payload_sha256: Some(payload_digest),
            provenance_verification: "NOT_PERFORMED".into(),
            c2pa_standard_validation: "NOT_PERFORMED".into(),
            authority: false,
            findings: vec![
                "signature verified against a pinned ML-DSA-65 trust root".into(),
                "trust root authenticity, revocation freshness and signer intent remain host obligations"
                    .into(),
            ],
        });
    }

    let key_bytes = parse_key_bytes(&root.public_key_hex)?;
    let signature_bytes = decode_fixed_hex::<64>(&envelope.signature_hex).map_err(|err| match err {
        HexError::InvalidHex(_) => VerifyError::InvalidInput("signature is not hex".into()),
        HexError::WrongLength { .. } => {
            VerifyError::InvalidInput("signature must be 64 bytes".into())
        }
        "ML-DSA-65" => {
            let key_bytes = parse_ml_dsa_65_key_bytes(&root.public_key_hex)?;
            let signature_bytes = decode_fixed_hex::<ML_DSA_65_SIGNATURE_LEN>(
                &envelope.signature_hex,
            )
            .map_err(|err| match err {
                HexError::InvalidHex(_) => {
                    VerifyError::InvalidInput("signature is not hex".into())
                }
                HexError::WrongLength { .. } => VerifyError::InvalidInput(format!(
                    "signature must be {ML_DSA_65_SIGNATURE_LEN} bytes for ML-DSA-65"
                )),
            })?;

            if verify_ml_dsa_65(
                &payload,
                &signature_bytes,
                &key_bytes,
                Fips204Context::C2paClaimV1,
            )
            .is_err()
            {
                return Ok(rejected(
                    "SIGNATURE_INVALID",
                    "ACTIVE",
                    Some(&envelope),
                    Some(claim_digest),
                    Some(payload_digest),
                    vec![
                        "ML-DSA-65 signature does not verify over the Arkhe signing payload".into(),
                    ],
                ));
            }
            "signature verified against a pinned ML-DSA-65 (FIPS 204) trust root"
        }
        _ => unreachable!(),
    };

    Ok(SignatureVerification {
        schema: 1,
        profile: PROFILE.into(),
        status: "SIGNATURE_VALID".into(),
        signature_verified: true,
        signer_kid: Some(envelope.signer.kid),
        signer_issuer: Some(envelope.signer.issuer),
        trust_root_status: "ACTIVE".into(),
        claim_canonical_sha256: Some(claim_digest),
        signed_payload_sha256: Some(payload_digest),
        provenance_verification: "NOT_PERFORMED".into(),
        c2pa_standard_validation: "NOT_PERFORMED".into(),
        authority: false,
        findings: vec![
            finding.into(),
            "trust root authenticity, revocation freshness and signer intent remain host obligations"
                .into(),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen, SerDes, Signer as MlDsaSigner};

    #[test]
    fn c2pa_verify_accepts_valid_mldsa65_and_rejects_tampered() {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x55u8; 32]);
        let pk_hex = hex::encode(pk.into_bytes());
        let claim = json!({
            "instanceID": "urn:uuid:00000000-0000-4000-8000-000000000001",
            "claim_generator_info": [{"name": "arkhe-test", "version": "1.0"}],
            "signature": "self#jumbf=c2pa.signature",
            "created_assertions": []
        });
        let payload = signing_payload(&claim, "kid-pqc-1", "issuer.arkhe.dev", "ML-DSA-65")
            .expect("payload");
        let sig = sk.try_sign_with_seed(&[0u8; 32], &payload, &[]).expect("sign");

        let roots = json!({
            "schema": 1,
            "profile": PROFILE,
            "roots": [{
                "kid": "kid-pqc-1",
                "issuer": "issuer.arkhe.dev",
                "public_key_hex": pk_hex,
                "status": "active"
            }]
        })
        .to_string();

        let envelope = json!({
            "schema": 1,
            "profile": PROFILE,
            "claim": claim,
            "signer": {
                "kid": "kid-pqc-1",
                "issuer": "issuer.arkhe.dev",
                "alg": "ML-DSA-65"
            },
            "signature_hex": hex::encode(sig)
        })
        .to_string();

        let ok = verify(&envelope, &roots).expect("verify ok");
        assert_eq!(ok.status, "SIGNATURE_VALID");
        assert!(ok.signature_verified);

        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        let bad_envelope = json!({
            "schema": 1,
            "profile": PROFILE,
            "claim": claim,
            "signer": {
                "kid": "kid-pqc-1",
                "issuer": "issuer.arkhe.dev",
                "alg": "ML-DSA-65"
            },
            "signature_hex": hex::encode(bad_sig)
        })
        .to_string();

        let rejected = verify(&bad_envelope, &roots).expect("verify rejected");
        assert_eq!(rejected.status, "SIGNATURE_INVALID");
        assert!(!rejected.signature_verified);
    }
}
