//! Debug/test-only hardware quote and X.509 certificate chain builders plus
//! shared cross-repository test vectors.
//!
//! This module is **strictly forbidden** in release builds: enabling the
//! `test-fixtures` feature under `not(debug_assertions)` triggers a compile-time
//! error.

#[cfg(all(feature = "test-fixtures", not(debug_assertions)))]
compile_error!(
    "arkhe-tee feature `test-fixtures` is strictly forbidden in release builds (`not(debug_assertions)`)"
);

use const_oid::ObjectIdentifier;
use core::time::Duration;
use der::{
    asn1::{BitString, GeneralizedTime, OctetString, SetOfVec, Uint},
    Any, Encode,
};
use p256::ecdsa::{
    signature::Signer as _, DerSignature as P256DerSignature, Signature as P256Signature,
    SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use sha2::{Digest, Sha256};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::{
    attr::AttributeTypeAndValue,
    certificate::{Certificate, TbsCertificate, Version},
    ext::{
        pkix::{BasicConstraints, KeyUsage, KeyUsages},
        Extension,
    },
    name::{Name, RdnSequence, RelativeDistinguishedName},
    serial_number::SerialNumber,
    time::{Time, Validity},
};

use crate::error::{TeeError, TeeResult};
use crate::measurement::{TeeHardwareQuote, TeeMeasurement, TeePlatform};
use crate::offline_verifier::{
    SEV_SNP_MEASUREMENT_OFFSET, SEV_SNP_REPORT_DATA_OFFSET, SEV_SNP_REPORT_LEN, SEV_SNP_SIGNED_LEN,
    SEV_SNP_SIG_OFFSET, TDX_ATT_KEY_TYPE_ECDSA_P256, TDX_MRTD_OFFSET, TDX_QE_REPORT_DATA_OFFSET,
    TDX_QE_REPORT_LEN, TDX_QUOTE_VERSION, TDX_REPORT_DATA_OFFSET, TDX_SIGNED_LEN, TDX_TEE_TYPE,
};
use crate::types::Digest48;

const OID_COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");

fn build_cn_name(cn: &str) -> TeeResult<Name> {
    let val = Any::new(der::Tag::Utf8String, cn.as_bytes())
        .map_err(|_| TeeError::internal("failed to encode CN UTF8String"))?;
    let atv = AttributeTypeAndValue {
        oid: OID_COMMON_NAME,
        value: val,
    };
    let mut set = SetOfVec::new();
    set.insert(atv)
        .map_err(|_| TeeError::internal("failed to build RDN set"))?;
    Ok(RdnSequence(vec![RelativeDistinguishedName(set)]))
}

/// Build a deterministic DER-encoded X.509 v3 certificate signed by a P-256 key.
#[allow(clippy::too_many_arguments)]
pub fn build_p256_cert_der(
    serial: u64,
    subject_cn: &str,
    issuer_cn: &str,
    not_before_unix_secs: u64,
    not_after_unix_secs: u64,
    subject_vk: &P256VerifyingKey,
    issuer_sk: &P256SigningKey,
    is_ca: bool,
) -> TeeResult<Vec<u8>> {
    let sig_alg = AlgorithmIdentifierOwned {
        oid: OID_ECDSA_WITH_SHA256,
        parameters: None,
    };
    let curve_param = Any::encode_from(&OID_SECP256R1)
        .map_err(|_| TeeError::internal("failed to encode secp256r1 OID"))?;
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: OID_EC_PUBLIC_KEY,
            parameters: Some(curve_param),
        },
        subject_public_key: BitString::from_bytes(subject_vk.to_sec1_point(false).as_bytes())
            .map_err(|_| TeeError::internal("failed to encode SPKI bitstring"))?,
    };

    let bc_der = BasicConstraints {
        ca: is_ca,
        path_len_constraint: None,
    }
    .to_der()
    .map_err(|_| TeeError::internal("failed to encode BasicConstraints"))?;
    let mut extensions = vec![Extension {
        extn_id: OID_BASIC_CONSTRAINTS,
        critical: true,
        extn_value: OctetString::new(bc_der)
            .map_err(|_| TeeError::internal("failed to encode BasicConstraints octet string"))?,
    }];

    if is_ca {
        let ku = KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign);
        let ku_der = ku
            .to_der()
            .map_err(|_| TeeError::internal("failed to encode KeyUsage"))?;
        extensions.push(Extension {
            extn_id: OID_KEY_USAGE,
            critical: true,
            extn_value: OctetString::new(ku_der)
                .map_err(|_| TeeError::internal("failed to encode KeyUsage octet string"))?,
        });
    }

    let serial_bytes = serial.to_be_bytes();
    let serial_uint = Uint::new(&serial_bytes)
        .map_err(|_| TeeError::internal("failed to encode serial number"))?;
    let serial_number = SerialNumber::new(serial_uint.as_bytes())
        .map_err(|_| TeeError::internal("failed to construct SerialNumber"))?;

    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number,
        signature: sig_alg.clone(),
        issuer: build_cn_name(issuer_cn)?,
        validity: Validity {
            not_before: Time::GeneralTime(
                GeneralizedTime::from_unix_duration(Duration::from_secs(not_before_unix_secs))
                    .map_err(|_| TeeError::internal("invalid not_before timestamp"))?,
            ),
            not_after: Time::GeneralTime(
                GeneralizedTime::from_unix_duration(Duration::from_secs(not_after_unix_secs))
                    .map_err(|_| TeeError::internal("invalid not_after timestamp"))?,
            ),
        },
        subject: build_cn_name(subject_cn)?,
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };

    let tbs_der = tbs
        .to_der()
        .map_err(|_| TeeError::internal("failed to encode TBSCertificate"))?;
    let der_sig: P256DerSignature = issuer_sk.sign(&tbs_der);
    let cert = Certificate {
        tbs_certificate: tbs,
        signature_algorithm: sig_alg,
        signature: BitString::from_bytes(der_sig.as_bytes())
            .map_err(|_| TeeError::internal("failed to encode cert signature bitstring"))?,
    };
    cert.to_der()
        .map_err(|_| TeeError::internal("failed to encode Certificate DER"))
}

/// Build a deterministic 3-certificate vendor chain `(root_der, inter_der, leaf_der, leaf_sk)`.
pub fn build_vendor_cert_chain(
    root_cn: &str,
    inter_cn: &str,
    leaf_cn: &str,
    not_before_unix_secs: u64,
    not_after_unix_secs: u64,
) -> TeeResult<(Vec<u8>, Vec<u8>, Vec<u8>, P256SigningKey)> {
    let root_key = P256SigningKey::from_bytes(&[0x41u8; 32].into())
        .map_err(|_| TeeError::internal("invalid root key seed"))?;
    let inter_key = P256SigningKey::from_bytes(&[0x42u8; 32].into())
        .map_err(|_| TeeError::internal("invalid intermediate key seed"))?;
    let leaf_key = P256SigningKey::from_bytes(&[0x43u8; 32].into())
        .map_err(|_| TeeError::internal("invalid leaf key seed"))?;

    let root_der = build_p256_cert_der(
        1,
        root_cn,
        root_cn,
        not_before_unix_secs,
        not_after_unix_secs,
        root_key.verifying_key(),
        &root_key,
        true,
    )?;
    let inter_der = build_p256_cert_der(
        2,
        inter_cn,
        root_cn,
        not_before_unix_secs,
        not_after_unix_secs,
        inter_key.verifying_key(),
        &root_key,
        true,
    )?;
    let leaf_der = build_p256_cert_der(
        3,
        leaf_cn,
        inter_cn,
        not_before_unix_secs,
        not_after_unix_secs,
        leaf_key.verifying_key(),
        &inter_key,
        false,
    )?;
    Ok((root_der, inter_der, leaf_der, leaf_key))
}

/// Build an AMD SEV-SNP ABI v2 binary hardware attestation report with a full 48-byte
/// SHA-384 launch measurement signed by a P-256 VCEK key.
pub fn build_amd_sev_snp_quote(
    measurement: &Digest48,
    report_data: &[u8; 64],
    vcek_signing_key: &P256SigningKey,
) -> TeeResult<Vec<u8>> {
    let mut report = vec![0u8; SEV_SNP_REPORT_LEN];
    report[0..4].copy_from_slice(&2u32.to_le_bytes()); // version = 2
    report[0x34..0x38].copy_from_slice(&2u32.to_le_bytes()); // signature_algo = ECDSA-P256
    report[SEV_SNP_REPORT_DATA_OFFSET..SEV_SNP_REPORT_DATA_OFFSET + 64]
        .copy_from_slice(report_data);
    report[SEV_SNP_MEASUREMENT_OFFSET..SEV_SNP_MEASUREMENT_OFFSET + 48]
        .copy_from_slice(measurement.as_bytes());
    let sig: P256Signature = vcek_signing_key.sign(&report[..SEV_SNP_SIGNED_LEN]);
    let raw = sig.to_bytes();
    report[SEV_SNP_SIG_OFFSET..SEV_SNP_SIG_OFFSET + 32].copy_from_slice(&raw[..32]);
    report[SEV_SNP_SIG_OFFSET + 72..SEV_SNP_SIG_OFFSET + 104].copy_from_slice(&raw[32..64]);
    Ok(report)
}

/// Convenience helper for building an AMD SEV-SNP hardware quote from a 32-byte P-256 VCEK seed.
pub fn build_amd_sev_snp_quote_from_seed(
    measurement: &Digest48,
    report_data: &[u8; 64],
    vcek_seed: &[u8; 32],
) -> TeeResult<Vec<u8>> {
    let vcek_key = P256SigningKey::from_bytes(vcek_seed.into())
        .map_err(|_| TeeError::internal("invalid P-256 VCEK seed"))?;
    build_amd_sev_snp_quote(measurement, report_data, &vcek_key)
}

/// Build an Intel TDX DCAP v4 binary hardware quote with a full 48-byte SHA-384 `MRTD`,
/// signed by an ephemeral P-256 attestation key bound inside a QE report signed by `pck_signing_key`.
pub fn build_intel_tdx_dcap_quote(
    mrtd: &Digest48,
    report_data: &[u8; 64],
    att_signing_key: &P256SigningKey,
    pck_signing_key: &P256SigningKey,
) -> TeeResult<Vec<u8>> {
    let mut quote = vec![0u8; TDX_SIGNED_LEN];
    quote[0..2].copy_from_slice(&TDX_QUOTE_VERSION.to_le_bytes());
    quote[2..4].copy_from_slice(&TDX_ATT_KEY_TYPE_ECDSA_P256.to_le_bytes());
    quote[4..8].copy_from_slice(&TDX_TEE_TYPE.to_le_bytes());
    quote[TDX_MRTD_OFFSET..TDX_MRTD_OFFSET + 48].copy_from_slice(mrtd.as_bytes());
    quote[TDX_REPORT_DATA_OFFSET..TDX_REPORT_DATA_OFFSET + 64].copy_from_slice(report_data);

    let quote_sig: P256Signature = att_signing_key.sign(&quote[..TDX_SIGNED_LEN]);
    let att_point = att_signing_key.verifying_key().to_sec1_point(false);
    let att_xy = &att_point.as_bytes()[1..65];

    let mut qe_report = vec![0u8; TDX_QE_REPORT_LEN];
    let qe_binding: [u8; 32] = Sha256::digest(att_xy).into();
    qe_report[TDX_QE_REPORT_DATA_OFFSET..TDX_QE_REPORT_DATA_OFFSET + 32]
        .copy_from_slice(&qe_binding);
    let qe_sig: P256Signature = pck_signing_key.sign(&qe_report);

    let mut sig_data = Vec::with_capacity(64 + 64 + TDX_QE_REPORT_LEN + 64);
    sig_data.extend_from_slice(&quote_sig.to_bytes());
    sig_data.extend_from_slice(att_xy);
    sig_data.extend_from_slice(&qe_report);
    sig_data.extend_from_slice(&qe_sig.to_bytes());

    quote.extend_from_slice(&(sig_data.len() as u32).to_le_bytes());
    quote.extend_from_slice(&sig_data);
    Ok(quote)
}

/// Deterministic cross-repository hardware attestation test vector.
#[derive(Debug, Clone)]
pub struct SharedHardwareVector {
    /// Hardware platform (`IntelTdx` or `AmdSevSnp`).
    pub platform: TeePlatform,
    /// Full 48-byte SHA-384 measurement.
    pub measurement: TeeMeasurement,
    /// 64-byte `REPORT_DATA` bound inside the quote.
    pub report_data: [u8; 64],
    /// Evaluation timestamp (Unix seconds) within the certificate chain validity window.
    pub evaluation_time_unix_secs: u64,
    /// Pinned vendor root CA DER certificate (hex-encoded).
    pub pinned_root_cert_der_hex: String,
    /// Hardware quote and certificate chain `[leaf, intermediate]`.
    pub hardware_quote: TeeHardwareQuote,
}

/// Shared cross-repository test vectors verifying valid 48-byte Intel TDX `MRTD`,
/// valid 48-byte AMD SEV-SNP launch measurement, and rejection of tampered 16-byte suffixes.
pub mod shared_vectors {
    use super::*;

    /// Evaluation timestamp inside the deterministic certificate validity window (`1_000..=5_000`).
    pub const VECTOR_EVAL_TIME: u64 = 1_700;

    /// Deterministic 48-byte Intel TDX `MRTD` with distinct first 32 bytes and last 16 bytes.
    pub fn tdx_mrtd_48() -> Digest48 {
        let mut bytes = [0u8; 48];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (0xA0u8).wrapping_add(i as u8);
        }
        Digest48(bytes)
    }

    /// Deterministic 48-byte AMD SEV-SNP launch measurement with distinct first 32 bytes and last 16 bytes.
    pub fn sev_snp_measurement_48() -> Digest48 {
        let mut bytes = [0u8; 48];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (0x50u8).wrapping_add(i as u8);
        }
        Digest48(bytes)
    }

    /// Valid Intel TDX DCAP v4 hardware quote vector with full 48-byte `MRTD`.
    pub fn valid_intel_tdx_vector(report_data: [u8; 64]) -> SharedHardwareVector {
        let (root_der, inter_der, pck_der, pck_key) = build_vendor_cert_chain(
            "Intel SGX-TDX Root CA",
            "Intel PCK Processor CA",
            "Intel PCK Leaf",
            1_000,
            5_000,
        )
        .expect("build TDX cert chain");
        let att_key = P256SigningKey::from_bytes(&[0x66u8; 32].into()).unwrap();
        let mrtd = tdx_mrtd_48();
        let quote_bytes =
            build_intel_tdx_dcap_quote(&mrtd, &report_data, &att_key, &pck_key).unwrap();
        SharedHardwareVector {
            platform: TeePlatform::IntelTdx,
            measurement: TeeMeasurement::Sha384(mrtd),
            report_data,
            evaluation_time_unix_secs: VECTOR_EVAL_TIME,
            pinned_root_cert_der_hex: hex::encode(root_der),
            hardware_quote: TeeHardwareQuote {
                quote_bytes_hex: hex::encode(quote_bytes),
                cert_chain_der_hex: vec![hex::encode(pck_der), hex::encode(inter_der)],
            },
        }
    }

    /// Valid AMD SEV-SNP ABI v2 hardware quote vector with full 48-byte launch measurement.
    pub fn valid_amd_sev_snp_vector(report_data: [u8; 64]) -> SharedHardwareVector {
        let (ark_der, ask_der, vcek_der, vcek_key) = build_vendor_cert_chain(
            "AMD ARK Root",
            "AMD ASK Intermediate",
            "AMD VCEK Leaf",
            1_000,
            5_000,
        )
        .expect("build SEV-SNP cert chain");
        let meas = sev_snp_measurement_48();
        let quote_bytes = build_amd_sev_snp_quote(&meas, &report_data, &vcek_key).unwrap();
        SharedHardwareVector {
            platform: TeePlatform::AmdSevSnp,
            measurement: TeeMeasurement::Sha384(meas),
            report_data,
            evaluation_time_unix_secs: VECTOR_EVAL_TIME,
            pinned_root_cert_der_hex: hex::encode(ark_der),
            hardware_quote: TeeHardwareQuote {
                quote_bytes_hex: hex::encode(quote_bytes),
                cert_chain_der_hex: vec![hex::encode(vcek_der), hex::encode(ask_der)],
            },
        }
    }

    /// Returns a copy of `measurement` with the last 16 bytes (bytes 32..48) tampered,
    /// keeping the first 32 bytes identical to catch any verifier that truncates to 32 bytes.
    pub fn tamper_last_16_bytes(measurement: &TeeMeasurement) -> TeeMeasurement {
        let mut raw = measurement
            .as_digest48()
            .expect("48-byte measurement")
            .to_array();
        raw[47] ^= 0xFF;
        TeeMeasurement::sha384(raw)
    }
}

#[cfg(test)]
mod tests {
    use super::shared_vectors::*;
    use crate::offline_verifier::verify_offline_hardware_quote;
    use crate::report_data::derive_report_data;

    #[test]
    fn shared_vectors_verify_tdx_48_byte_mrtd_and_reject_tampered_16_byte_suffix() {
        let report_data = derive_report_data(b"arkhe-cross-repo-test-pubkey");
        let vec = valid_intel_tdx_vector(report_data);

        let verified = verify_offline_hardware_quote(
            vec.platform,
            &vec.hardware_quote,
            &[vec.pinned_root_cert_der_hex.clone()],
            &vec.measurement,
            &vec.report_data,
            vec.evaluation_time_unix_secs,
        )
        .expect("valid 48-byte TDX vector must pass");
        assert_eq!(verified.measurement, vec.measurement);

        // Tamper byte 47 (last 16-byte suffix): first 32 bytes are still identical!
        let tampered = tamper_last_16_bytes(&vec.measurement);
        assert_eq!(
            &tampered.as_bytes()[..32],
            &vec.measurement.as_bytes()[..32]
        );
        assert!(verify_offline_hardware_quote(
            vec.platform,
            &vec.hardware_quote,
            &[vec.pinned_root_cert_der_hex.clone()],
            &tampered,
            &vec.report_data,
            vec.evaluation_time_unix_secs,
        )
        .is_err());
    }

    #[test]
    fn shared_vectors_verify_sev_snp_48_byte_measurement_and_reject_tampered_16_byte_suffix() {
        let report_data = derive_report_data(b"arkhe-cross-repo-sev-snp-pubkey");
        let vec = valid_amd_sev_snp_vector(report_data);

        let verified = verify_offline_hardware_quote(
            vec.platform,
            &vec.hardware_quote,
            &[vec.pinned_root_cert_der_hex.clone()],
            &vec.measurement,
            &vec.report_data,
            vec.evaluation_time_unix_secs,
        )
        .expect("valid 48-byte SEV-SNP vector must pass");
        assert_eq!(verified.measurement, vec.measurement);

        let tampered = tamper_last_16_bytes(&vec.measurement);
        assert_eq!(
            &tampered.as_bytes()[..32],
            &vec.measurement.as_bytes()[..32]
        );
        assert!(verify_offline_hardware_quote(
            vec.platform,
            &vec.hardware_quote,
            &[vec.pinned_root_cert_der_hex.clone()],
            &tampered,
            &vec.report_data,
            vec.evaluation_time_unix_secs,
        )
        .is_err());
    }
}
