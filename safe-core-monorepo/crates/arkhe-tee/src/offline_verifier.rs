//! Pure-offline hardware TEE quote and X.509 certificate chain verification
//! for Intel TDX DCAP v4 and AMD SEV-SNP ABI v2.
//!
//! Performs **zero** network, filesystem, or wall-clock I/O. All certificate
//! validity checks are evaluated deterministically against an explicit
//! `evaluation_time_unix_secs` parameter so offline auditors (`arkhe-verify-core`)
//! and online clients (`arkhe-evidence-verify`, `arkhe-evidence-client`) execute
//! the exact same fail-closed verification logic.

use const_oid::ObjectIdentifier;
use der::{referenced::OwnedToRef, Decode, Encode};
use p256::ecdsa::{
    signature::Verifier as _, Signature as P256Signature, VerifyingKey as P256VerifyingKey,
};
use p384::ecdsa::{Signature as P384Signature, VerifyingKey as P384VerifyingKey};
use sha2::{Digest, Sha256};
use spki::SubjectPublicKeyInfoRef;
use subtle::ConstantTimeEq;
use x509_cert::{
    ext::pkix::{BasicConstraints, KeyUsage, KeyUsages},
    time::Time,
    Certificate,
};

use crate::error::{TeeError, TeeResult};
use crate::measurement::{OfflineQuoteVerification, TeeHardwareQuote, TeeMeasurement, TeePlatform};
use crate::types::{Digest48, ReportData64};

/// Maximum accepted raw hardware quote size (64 KiB).
pub const MAX_HARDWARE_QUOTE_BYTES: usize = 64 * 1024;
/// Maximum accepted X.509 certificate chain depth.
pub const MAX_CERT_CHAIN_LEN: usize = 8;

/// AMD SEV-SNP attestation report constants (ABI v2, 1184 bytes).
pub const SEV_SNP_REPORT_LEN: usize = 1184;
/// Offset where the AMD SEV-SNP signed body ends and the signature block begins.
pub const SEV_SNP_SIGNED_LEN: usize = 0x2A0;
/// Offset of the AMD SEV-SNP ECDSA signature block.
pub const SEV_SNP_SIG_OFFSET: usize = 0x2A0;
/// Offset of the 64-byte `REPORT_DATA` field in an AMD SEV-SNP report.
pub const SEV_SNP_REPORT_DATA_OFFSET: usize = 0x50;
/// Offset of the 48-byte SHA-384 `MEASUREMENT` field in an AMD SEV-SNP report.
pub const SEV_SNP_MEASUREMENT_OFFSET: usize = 0x90;

/// Intel TDX DCAP Quote v4 constants.
pub const TDX_QUOTE_VERSION: u16 = 4;
/// ECDSA P-256 attestation key type identifier in Intel TDX DCAP v4.
pub const TDX_ATT_KEY_TYPE_ECDSA_P256: u16 = 2;
/// `tee_type` value for Intel TDX (`0x0000_0081`).
pub const TDX_TEE_TYPE: u32 = 0x0000_0081;
/// Length of the Intel TDX DCAP v4 quote header.
pub const TDX_HEADER_LEN: usize = 48;
/// Length of the Intel TDX 1.0 report body (`TDReport10`).
pub const TDX_BODY_LEN: usize = 584;
/// Length of the signed portion (`Header || TDReport10`) in a TDX v4 quote.
pub const TDX_SIGNED_LEN: usize = TDX_HEADER_LEN + TDX_BODY_LEN; // 632
/// Offset of the 48-byte SHA-384 `MRTD` field in a TDX v4 quote.
pub const TDX_MRTD_OFFSET: usize = TDX_HEADER_LEN + 136; // 184
/// Offset of the 64-byte `REPORT_DATA` field in a TDX v4 quote.
pub const TDX_REPORT_DATA_OFFSET: usize = TDX_HEADER_LEN + 520; // 568
/// Length of the SGX/TDX Quoting Enclave (QE) report body.
pub const TDX_QE_REPORT_LEN: usize = 384;
/// Offset of the 32-byte binding hash inside the QE report's `REPORT_DATA`.
pub const TDX_QE_REPORT_DATA_OFFSET: usize = 320;

const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const OID_ECDSA_WITH_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");

fn time_to_unix_secs(t: &Time) -> u64 {
    t.to_unix_duration().as_secs()
}

fn check_cert_validity_window(cert: &Certificate, eval_time: u64) -> TeeResult<()> {
    let not_before = time_to_unix_secs(&cert.tbs_certificate.validity.not_before);
    let not_after = time_to_unix_secs(&cert.tbs_certificate.validity.not_after);
    if eval_time < not_before || eval_time > not_after {
        return Err(TeeError::CertificateChainInvalid {
            reason: format!(
                "certificate not valid at evaluation timestamp {eval_time} (window {not_before}..={not_after})"
            ),
        });
    }
    Ok(())
}

fn check_ca_constraints(cert: &Certificate) -> TeeResult<()> {
    let exts = cert.tbs_certificate.extensions.as_deref().unwrap_or(&[]);
    let mut is_ca = false;
    for ext in exts {
        if ext.extn_id == OID_BASIC_CONSTRAINTS {
            let bc = BasicConstraints::from_der(ext.extn_value.as_bytes()).map_err(|_| {
                TeeError::CertificateChainInvalid {
                    reason: "malformed BasicConstraints extension".into(),
                }
            })?;
            is_ca = bc.ca;
        }
        if ext.extn_id == OID_KEY_USAGE {
            let ku = KeyUsage::from_der(ext.extn_value.as_bytes()).map_err(|_| {
                TeeError::CertificateChainInvalid {
                    reason: "malformed KeyUsage extension".into(),
                }
            })?;
            if !ku.0.contains(KeyUsages::KeyCertSign) {
                return Err(TeeError::CertificateChainInvalid {
                    reason: "CA certificate lacks KeyCertSign key usage".into(),
                });
            }
        }
    }
    if !is_ca {
        return Err(TeeError::CertificateChainInvalid {
            reason: "issuer certificate is not marked BasicConstraints CA=true".into(),
        });
    }
    Ok(())
}

fn verify_cert_signature(child: &Certificate, issuer: &Certificate) -> TeeResult<()> {
    let tbs_der =
        child
            .tbs_certificate
            .to_der()
            .map_err(|_| TeeError::CertificateChainInvalid {
                reason: "failed to encode child TBSCertificate DER".into(),
            })?;
    let sig_bytes =
        child
            .signature
            .as_bytes()
            .ok_or_else(|| TeeError::CertificateChainInvalid {
                reason: "malformed certificate signature bitstring".into(),
            })?;
    let spki: SubjectPublicKeyInfoRef<'_> = issuer
        .tbs_certificate
        .subject_public_key_info
        .owned_to_ref();
    let key_bytes =
        spki.subject_public_key
            .as_bytes()
            .ok_or_else(|| TeeError::CertificateChainInvalid {
                reason: "malformed issuer SPKI bitstring".into(),
            })?;
    let sig_oid = child.signature_algorithm.oid;
    let alg_oid = spki.algorithm.oid;

    if alg_oid != OID_EC_PUBLIC_KEY {
        return Err(TeeError::CertificateChainInvalid {
            reason: format!("unsupported issuer public key algorithm OID {alg_oid}"),
        });
    }

    let curve_oid = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<ObjectIdentifier>().ok());

    match (curve_oid, sig_oid) {
        (Some(c), s) if c == OID_SECP256R1 && s == OID_ECDSA_WITH_SHA256 => {
            let vk = P256VerifyingKey::from_sec1_bytes(key_bytes).map_err(|_| {
                TeeError::CertificateChainInvalid {
                    reason: "invalid issuer P-256 public key".into(),
                }
            })?;
            let sig = P256Signature::from_der(sig_bytes).map_err(|_| {
                TeeError::CertificateChainInvalid {
                    reason: "malformed P-256 DER signature on certificate".into(),
                }
            })?;
            vk.verify(&tbs_der, &sig)
                .map_err(|_| TeeError::CertificateChainInvalid {
                    reason: "P-256 certificate signature rejected".into(),
                })
        }
        (Some(c), s) if c == OID_SECP384R1 && s == OID_ECDSA_WITH_SHA384 => {
            let vk = P384VerifyingKey::from_sec1_bytes(key_bytes).map_err(|_| {
                TeeError::CertificateChainInvalid {
                    reason: "invalid issuer P-384 public key".into(),
                }
            })?;
            let sig = P384Signature::from_der(sig_bytes).map_err(|_| {
                TeeError::CertificateChainInvalid {
                    reason: "malformed P-384 DER signature on certificate".into(),
                }
            })?;
            vk.verify(&tbs_der, &sig)
                .map_err(|_| TeeError::CertificateChainInvalid {
                    reason: "P-384 certificate signature rejected".into(),
                })
        }
        _ => Err(TeeError::CertificateChainInvalid {
            reason: format!(
                "unsupported ECDSA curve/signature OID combination ({curve_oid:?}, {sig_oid})"
            ),
        }),
    }
}

/// Pure-offline X.509 certificate chain verification against pinned vendor root DER
/// certificates at an explicit `evaluation_time_unix_secs`.
///
/// Performs zero network, filesystem, or wall-clock I/O. Returns the verified leaf
/// certificate (`chain[0]`) on success.
pub fn verify_offline_x509_chain(
    chain_der: &[Vec<u8>],
    pinned_roots_der: &[Vec<u8>],
    evaluation_time_unix_secs: u64,
) -> TeeResult<Certificate> {
    if chain_der.is_empty() || chain_der.len() > MAX_CERT_CHAIN_LEN {
        return Err(TeeError::CertificateChainInvalid {
            reason: format!(
                "certificate chain length {} outside 1..={MAX_CERT_CHAIN_LEN}",
                chain_der.len()
            ),
        });
    }
    if pinned_roots_der.is_empty() {
        return Err(TeeError::CertificateChainInvalid {
            reason: "pinned vendor root X.509 certificates are required".into(),
        });
    }

    let mut chain = Vec::with_capacity(chain_der.len());
    for der_bytes in chain_der {
        let cert =
            Certificate::from_der(der_bytes).map_err(|_| TeeError::CertificateChainInvalid {
                reason: "malformed X.509 DER certificate in chain".into(),
            })?;
        check_cert_validity_window(&cert, evaluation_time_unix_secs)?;
        chain.push(cert);
    }

    // Verify each link in the presented chain.
    for idx in 0..chain.len().saturating_sub(1) {
        let child = &chain[idx];
        let issuer = &chain[idx + 1];
        check_ca_constraints(issuer)?;
        if child.tbs_certificate.issuer != issuer.tbs_certificate.subject {
            return Err(TeeError::CertificateChainInvalid {
                reason: format!("issuer/subject DN mismatch at chain index {idx}"),
            });
        }
        verify_cert_signature(child, issuer)?;
    }

    // Anchor the top of the chain to one of the pinned vendor root certificates.
    let top = chain.last().expect("chain is non-empty");
    let top_der = chain_der.last().expect("chain_der is non-empty");
    let mut anchored = false;

    for root_der in pinned_roots_der {
        let root_cert =
            Certificate::from_der(root_der).map_err(|_| TeeError::CertificateChainInvalid {
                reason: "malformed pinned vendor root X.509 DER certificate".into(),
            })?;
        if check_cert_validity_window(&root_cert, evaluation_time_unix_secs).is_err() {
            continue;
        }
        if check_ca_constraints(&root_cert).is_err() {
            continue;
        }
        if top_der == root_der {
            if verify_cert_signature(&root_cert, &root_cert).is_ok() {
                anchored = true;
                break;
            }
        } else if top.tbs_certificate.issuer == root_cert.tbs_certificate.subject
            && verify_cert_signature(top, &root_cert).is_ok()
        {
            anchored = true;
            break;
        }
    }

    if !anchored {
        return Err(TeeError::CertificateChainInvalid {
            reason: "certificate chain does not anchor to any pinned vendor root CA".into(),
        });
    }

    Ok(chain.remove(0))
}

fn extract_p256_verifying_key(cert: &Certificate) -> TeeResult<P256VerifyingKey> {
    let spki = cert.tbs_certificate.subject_public_key_info.owned_to_ref();
    let key_bytes =
        spki.subject_public_key
            .as_bytes()
            .ok_or_else(|| TeeError::OfflineQuoteInvalid {
                reason: "malformed leaf EC public key bitstring".into(),
            })?;
    P256VerifyingKey::from_sec1_bytes(key_bytes).map_err(|_| TeeError::OfflineQuoteInvalid {
        reason: "invalid leaf P-256 public key".into(),
    })
}

fn extract_p384_verifying_key(cert: &Certificate) -> TeeResult<P384VerifyingKey> {
    let spki = cert.tbs_certificate.subject_public_key_info.owned_to_ref();
    let key_bytes =
        spki.subject_public_key
            .as_bytes()
            .ok_or_else(|| TeeError::OfflineQuoteInvalid {
                reason: "malformed leaf EC public key bitstring".into(),
            })?;
    P384VerifyingKey::from_sec1_bytes(key_bytes).map_err(|_| TeeError::OfflineQuoteInvalid {
        reason: "invalid leaf P-384 public key".into(),
    })
}

/// Verify an AMD SEV-SNP ABI v2 binary hardware attestation report against a verified
/// VCEK leaf certificate, expected 64-byte `REPORT_DATA`, and full 48-byte SHA-384
/// launch `MEASUREMENT`.
pub fn verify_amd_sev_snp_offline_quote(
    quote: &[u8],
    leaf_cert: &Certificate,
    expected_report_data: &[u8; 64],
    expected_measurement: &Digest48,
) -> TeeResult<()> {
    if quote.len() != SEV_SNP_REPORT_LEN {
        return Err(TeeError::OfflineQuoteInvalid {
            reason: format!(
                "invalid AMD SEV-SNP report length: expected {SEV_SNP_REPORT_LEN}, got {}",
                quote.len()
            ),
        });
    }
    let version = u32::from_le_bytes(quote[0..4].try_into().unwrap());
    if version < 2 {
        return Err(TeeError::OfflineQuoteInvalid {
            reason: format!("unsupported AMD SEV-SNP report version: {version}"),
        });
    }
    let report_data = &quote[SEV_SNP_REPORT_DATA_OFFSET..SEV_SNP_REPORT_DATA_OFFSET + 64];
    if !bool::from(report_data.ct_eq(expected_report_data.as_slice())) {
        return Err(TeeError::OfflineQuoteInvalid {
            reason: "AMD SEV-SNP hardware REPORT_DATA mismatch".into(),
        });
    }
    let measurement = &quote[SEV_SNP_MEASUREMENT_OFFSET..SEV_SNP_MEASUREMENT_OFFSET + 48];
    if !bool::from(measurement.ct_eq(expected_measurement.as_bytes().as_slice())) {
        return Err(TeeError::OfflineQuoteInvalid {
            reason: "AMD SEV-SNP 48-byte hardware launch measurement mismatch".into(),
        });
    }

    let signed_body = &quote[..SEV_SNP_SIGNED_LEN];
    let sig_block = &quote[SEV_SNP_SIG_OFFSET..SEV_SNP_SIG_OFFSET + 144];

    // Check leaf certificate curve: AMD SEV-SNP supports P-384 (standard VCEK) and P-256.
    let spki = leaf_cert
        .tbs_certificate
        .subject_public_key_info
        .owned_to_ref();
    let curve_oid = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<ObjectIdentifier>().ok());

    if curve_oid == Some(OID_SECP384R1) {
        let mut rs = [0u8; 96];
        // P-384 raw signature in SEV-SNP ABI v2: r (48 bytes at +0, zero-padded to 72), s (48 bytes at +72).
        rs[..48].copy_from_slice(&sig_block[0..48]);
        rs[48..96].copy_from_slice(&sig_block[72..120]);
        let sig = P384Signature::from_slice(&rs).map_err(|_| TeeError::OfflineQuoteInvalid {
            reason: "malformed AMD SEV-SNP ECDSA P-384 signature".into(),
        })?;
        let vcek_vk = extract_p384_verifying_key(leaf_cert)?;
        vcek_vk
            .verify(signed_body, &sig)
            .map_err(|_| TeeError::OfflineQuoteInvalid {
                reason: "AMD SEV-SNP VCEK P-384 quote signature rejected".into(),
            })
    } else {
        let mut rs = [0u8; 64];
        let has_padded_slot =
            sig_block[32..72].iter().all(|&b| b == 0) && sig_block[72..104].iter().any(|&b| b != 0);
        if has_padded_slot {
            rs[..32].copy_from_slice(&sig_block[0..32]);
            rs[32..64].copy_from_slice(&sig_block[72..104]);
        } else {
            rs.copy_from_slice(&sig_block[0..64]);
        }
        let sig = P256Signature::from_slice(&rs).map_err(|_| TeeError::OfflineQuoteInvalid {
            reason: "malformed AMD SEV-SNP ECDSA P-256 signature".into(),
        })?;
        let vcek_vk = extract_p256_verifying_key(leaf_cert)?;
        vcek_vk
            .verify(signed_body, &sig)
            .map_err(|_| TeeError::OfflineQuoteInvalid {
                reason: "AMD SEV-SNP VCEK P-256 quote signature rejected".into(),
            })
    }
}

/// Verify an Intel TDX DCAP v4 binary hardware quote against a verified PCK leaf
/// certificate, expected 64-byte `REPORT_DATA`, and full 48-byte SHA-384 `MRTD`.
pub fn verify_intel_tdx_offline_quote(
    quote: &[u8],
    leaf_cert: &Certificate,
    expected_report_data: &[u8; 64],
    expected_mrtd: &Digest48,
) -> TeeResult<()> {
    // Header (48) + TD Report Body (584) + sig_data_len (4) + ecdsa_sig (64) + att_key (64) + qe_report (384) + qe_sig (64)
    const MIN_LEN: usize = TDX_SIGNED_LEN + 4 + 64 + 64 + TDX_QE_REPORT_LEN + 64;
    if quote.len() < MIN_LEN {
        return Err(TeeError::OfflineQuoteInvalid {
            reason: "truncated Intel TDX DCAP quote".into(),
        });
    }
    let version = u16::from_le_bytes(quote[0..2].try_into().unwrap());
    let att_key_type = u16::from_le_bytes(quote[2..4].try_into().unwrap());
    let tee_type = u32::from_le_bytes(quote[4..8].try_into().unwrap());
    if version != TDX_QUOTE_VERSION
        || att_key_type != TDX_ATT_KEY_TYPE_ECDSA_P256
        || tee_type != TDX_TEE_TYPE
    {
        return Err(TeeError::OfflineQuoteInvalid {
            reason: format!(
                "unsupported Intel TDX DCAP quote header (version={version}, att_key_type={att_key_type}, tee_type=0x{tee_type:08x})"
            ),
        });
    }

    // Compare FULL 48-byte SHA-384 MRTD (never truncate to 32 bytes).
    let mrtd = &quote[TDX_MRTD_OFFSET..TDX_MRTD_OFFSET + 48];
    if !bool::from(mrtd.ct_eq(expected_mrtd.as_bytes().as_slice())) {
        return Err(TeeError::OfflineQuoteInvalid {
            reason: "Intel TDX DCAP 48-byte MRTD measurement mismatch".into(),
        });
    }

    let report_data = &quote[TDX_REPORT_DATA_OFFSET..TDX_REPORT_DATA_OFFSET + 64];
    if !bool::from(report_data.ct_eq(expected_report_data.as_slice())) {
        return Err(TeeError::OfflineQuoteInvalid {
            reason: "Intel TDX DCAP hardware REPORT_DATA mismatch".into(),
        });
    }

    let sig_data_len = u32::from_le_bytes(
        quote[TDX_SIGNED_LEN..TDX_SIGNED_LEN + 4]
            .try_into()
            .unwrap(),
    ) as usize;
    let sig_data_start = TDX_SIGNED_LEN + 4;
    let sig_data_end =
        sig_data_start
            .checked_add(sig_data_len)
            .ok_or_else(|| TeeError::OfflineQuoteInvalid {
                reason: "Intel TDX signature data length overflow".into(),
            })?;
    if sig_data_end > quote.len() || sig_data_len < 64 + 64 + TDX_QE_REPORT_LEN + 64 {
        return Err(TeeError::OfflineQuoteInvalid {
            reason: "Intel TDX DCAP signature data out of bounds".into(),
        });
    }

    let sig_data = &quote[sig_data_start..sig_data_end];
    let quote_sig_bytes = &sig_data[0..64];
    let att_key_xy = &sig_data[64..128];
    let qe_report = &sig_data[128..128 + TDX_QE_REPORT_LEN];
    let qe_report_sig_bytes = &sig_data[128 + TDX_QE_REPORT_LEN..128 + TDX_QE_REPORT_LEN + 64];
    let qe_auth_data = &sig_data[128 + TDX_QE_REPORT_LEN + 64..];

    // 1. Verify QE report signature under PCK leaf certificate.
    let pck_vk = extract_p256_verifying_key(leaf_cert)?;
    let qe_sig = P256Signature::from_slice(qe_report_sig_bytes).map_err(|_| {
        TeeError::OfflineQuoteInvalid {
            reason: "malformed Intel TDX QE report signature".into(),
        }
    })?;
    pck_vk
        .verify(qe_report, &qe_sig)
        .map_err(|_| TeeError::OfflineQuoteInvalid {
            reason: "Intel TDX PCK QE report signature rejected".into(),
        })?;

    // 2. Verify QE report binds the attestation key via SHA-256(att_key || qe_auth_data).
    let mut binding_hasher = Sha256::new();
    binding_hasher.update(att_key_xy);
    binding_hasher.update(qe_auth_data);
    let expected_qe_binding: [u8; 32] = binding_hasher.finalize().into();
    let qe_report_data = &qe_report[TDX_QE_REPORT_DATA_OFFSET..TDX_QE_REPORT_DATA_OFFSET + 32];
    if !bool::from(qe_report_data.ct_eq(expected_qe_binding.as_slice())) {
        return Err(TeeError::OfflineQuoteInvalid {
            reason: "Intel TDX QE report does not bind attestation key".into(),
        });
    }

    // 3. Verify ECDSA P-256 quote signature over Header || TD Report Body using attestation key.
    let mut uncompressed = [0u8; 65];
    uncompressed[0] = 0x04;
    uncompressed[1..65].copy_from_slice(att_key_xy);
    let att_vk = P256VerifyingKey::from_sec1_bytes(&uncompressed).map_err(|_| {
        TeeError::OfflineQuoteInvalid {
            reason: "invalid Intel TDX attestation P-256 public key".into(),
        }
    })?;
    let quote_sig =
        P256Signature::from_slice(quote_sig_bytes).map_err(|_| TeeError::OfflineQuoteInvalid {
            reason: "malformed Intel TDX quote signature".into(),
        })?;
    att_vk
        .verify(&quote[..TDX_SIGNED_LEN], &quote_sig)
        .map_err(|_| TeeError::OfflineQuoteInvalid {
            reason: "Intel TDX DCAP quote signature rejected".into(),
        })
}

/// Canonical pure-offline hardware TEE quote verifier unifying Intel TDX DCAP v4
/// and AMD SEV-SNP ABI v2 verification against pinned vendor X.509 root certificates.
///
/// Performs zero network, filesystem, or wall-clock I/O. Fails closed on any missing
/// hardware quote, invalid/unanchored X.509 chain, mismatched 48-byte measurement,
/// or mismatched 64-byte `REPORT_DATA`.
pub fn verify_offline_hardware_quote(
    platform: TeePlatform,
    hardware_quote: &TeeHardwareQuote,
    pinned_vendor_root_certs_der_hex: &[String],
    expected_measurement: &TeeMeasurement,
    expected_report_data: &[u8; 64],
    evaluation_time_unix_secs: u64,
) -> TeeResult<OfflineQuoteVerification> {
    let measurement_48 = expected_measurement.validate_for_platform(platform)?;

    if hardware_quote.cert_chain_der_hex.is_empty()
        || hardware_quote.cert_chain_der_hex.len() > MAX_CERT_CHAIN_LEN
    {
        return Err(TeeError::CertificateChainInvalid {
            reason: "invalid TEE hardware certificate chain length".into(),
        });
    }
    let quote_bytes = hex::decode(&hardware_quote.quote_bytes_hex).map_err(|_| {
        TeeError::OfflineQuoteInvalid {
            reason: "invalid TEE hardware quote hex".into(),
        }
    })?;
    if quote_bytes.is_empty() || quote_bytes.len() > MAX_HARDWARE_QUOTE_BYTES {
        return Err(TeeError::OfflineQuoteInvalid {
            reason: "TEE hardware quote outside size bounds".into(),
        });
    }

    let mut chain_der = Vec::with_capacity(hardware_quote.cert_chain_der_hex.len());
    for cert_hex in &hardware_quote.cert_chain_der_hex {
        let der = hex::decode(cert_hex).map_err(|_| TeeError::CertificateChainInvalid {
            reason: "invalid TEE certificate DER hex".into(),
        })?;
        chain_der.push(der);
    }

    let mut pinned_roots_der = Vec::with_capacity(pinned_vendor_root_certs_der_hex.len());
    for root_hex in pinned_vendor_root_certs_der_hex {
        let der = hex::decode(root_hex).map_err(|_| TeeError::CertificateChainInvalid {
            reason: "invalid pinned vendor root cert DER hex".into(),
        })?;
        pinned_roots_der.push(der);
    }

    let leaf_cert =
        verify_offline_x509_chain(&chain_der, &pinned_roots_der, evaluation_time_unix_secs)?;

    match platform {
        TeePlatform::IntelTdx => verify_intel_tdx_offline_quote(
            &quote_bytes,
            &leaf_cert,
            expected_report_data,
            measurement_48,
        )?,
        TeePlatform::AmdSevSnp => verify_amd_sev_snp_offline_quote(
            &quote_bytes,
            &leaf_cert,
            expected_report_data,
            measurement_48,
        )?,
    }

    Ok(OfflineQuoteVerification {
        platform,
        measurement: expected_measurement.clone(),
        report_data: ReportData64(*expected_report_data),
    })
}
