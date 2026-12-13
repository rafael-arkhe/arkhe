//! Validação de identidade SPIFFE/SPIRE e extração estrita de SAN URI em certificados X.509-SVID.

use x509_cert::certificate::Version;
use x509_cert::der::oid::AssociatedOid;
use x509_cert::der::Decode;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::Certificate;

use crate::types::EvidenceClientError;

/// Identidade SPIFFE validada no formato `spiffe://<trust-domain>/<workload-path>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SpiffeIdentity {
    uri: String,
    trust_domain: String,
    path: String,
}

impl SpiffeIdentity {
    /// Analisa e valida uma URI SPIFFE segundo a especificação SPIFFE.
    pub fn parse(uri: impl Into<String>) -> Result<Self, EvidenceClientError> {
        let uri = uri.into();
        let rest = uri.strip_prefix("spiffe://").ok_or_else(|| {
            EvidenceClientError::SpiffeIdentityMismatch(format!(
                "SPIFFE ID deve iniciar com spiffe://, recebido `{uri}`"
            ))
        })?;
        if rest.contains('?') || rest.contains('#') {
            return Err(EvidenceClientError::SpiffeIdentityMismatch(format!(
                "SPIFFE ID não pode conter query ou fragmento: `{uri}`"
            )));
        }
        let (trust_domain, path) = match rest.split_once('/') {
            Some((td, p)) => (td, p),
            None => {
                return Err(EvidenceClientError::SpiffeIdentityMismatch(format!(
                    "SPIFFE ID deve incluir caminho de carga de trabalho: `{uri}`"
                )));
            }
        };
        if trust_domain.is_empty()
            || !trust_domain.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'_')
            })
        {
            return Err(EvidenceClientError::SpiffeIdentityMismatch(format!(
                "domínio de confiança SPIFFE inválido: `{trust_domain}`"
            )));
        }
        if path.is_empty()
            || path.split('/').any(|seg| {
                seg.is_empty()
                    || seg == "."
                    || seg == ".."
                    || !seg
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
            })
        {
            return Err(EvidenceClientError::SpiffeIdentityMismatch(format!(
                "caminho de carga de trabalho SPIFFE inválido: `{path}`"
            )));
        }
        let trust_domain = trust_domain.to_string();
        let path = format!("/{path}");
        Ok(Self {
            uri,
            trust_domain,
            path,
        })
    }

    /// Retorna a URI SPIFFE completa.
    pub fn as_str(&self) -> &str {
        &self.uri
    }

    /// Retorna o domínio de confiança SPIFFE.
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// Retorna o caminho da carga de trabalho SPIFFE.
    pub fn workload_path(&self) -> &str {
        &self.path
    }
}

/// Analisa estritamente um certificado X.509-SVID v3 codificado em DER e extrai sua
/// única identidade SPIFFE da extensão `SubjectAltName` (OID `2.5.29.17`).
///
/// Rejeita DER malformado, certificados não v3, ausência ou duplicidade da extensão
/// SubjectAltName, ausência ou multiplicidade de entradas URI SAN e URIs SPIFFE inválidas.
pub fn extract_spiffe_id_from_cert_der(der: &[u8]) -> Result<SpiffeIdentity, EvidenceClientError> {
    let cert = Certificate::from_der(der).map_err(|e| {
        EvidenceClientError::SpiffeIdentityMismatch(format!("certificado X.509 DER inválido: {e}"))
    })?;

    if cert.tbs_certificate().version() != Version::V3 {
        return Err(EvidenceClientError::SpiffeIdentityMismatch(
            "certificado X.509-SVID deve ser versão v3".to_string(),
        ));
    }

    let extensions = cert.tbs_certificate().extensions().ok_or_else(|| {
        EvidenceClientError::SpiffeIdentityMismatch(
            "certificado X.509-SVID não possui extensões".to_string(),
        )
    })?;

    let mut san_ext_value: Option<&[u8]> = None;
    for ext in extensions {
        if ext.extn_id == SubjectAltName::OID {
            if san_ext_value.is_some() {
                return Err(EvidenceClientError::SpiffeIdentityMismatch(
                    "certificado X.509-SVID contém extensões SubjectAltName duplicadas".to_string(),
                ));
            }
            san_ext_value = Some(ext.extn_value.as_bytes());
        }
    }

    let san_bytes = san_ext_value.ok_or_else(|| {
        EvidenceClientError::SpiffeIdentityMismatch(
            "extensão SubjectAltName (2.5.29.17) ausente no certificado X.509-SVID".to_string(),
        )
    })?;

    let san = SubjectAltName::from_der(san_bytes).map_err(|e| {
        EvidenceClientError::SpiffeIdentityMismatch(format!(
            "extensão SubjectAltName DER inválida: {e}"
        ))
    })?;

    let mut uri_sans = Vec::new();
    for name in &san.0 {
        if let GeneralName::UniformResourceIdentifier(uri) = name {
            uri_sans.push(uri.as_str());
        }
    }

    if uri_sans.len() != 1 {
        return Err(EvidenceClientError::SpiffeIdentityMismatch(format!(
            "certificado X.509-SVID deve conter exatamente uma URI SAN, encontradas {}",
            uri_sans.len()
        )));
    }

    SpiffeIdentity::parse(uri_sans[0])
}

/// Extrai a URI `spiffe://...` única e validada da extensão `SubjectAltName` (OID `2.5.29.17`)
/// de um certificado X.509-SVID v3 codificado em DER, sem código `unsafe`.
///
/// Retorna vetor vazio para DER malformado, extensões SAN duplicadas, múltiplas URI SANs
/// ou URIs SPIFFE inválidas.
pub fn extract_spiffe_ids_from_cert_der(der: &[u8]) -> Vec<String> {
    extract_spiffe_id_from_cert_der(der)
        .map(|id| vec![id.as_str().to_string()])
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, CustomExtension, DnType, KeyPair, SanType};
    use x509_cert::der::Encode;

    fn build_cert_der(sans: Vec<SanType>, custom_exts: Vec<CustomExtension>) -> Vec<u8> {
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "arkhe-spiffe-test");
        params.subject_alt_names = sans;
        params.custom_extensions = custom_exts;
        let key = KeyPair::generate().expect("keypair");
        let cert = params.self_signed(&key).expect("self-signed cert");
        cert.der().as_ref().to_vec()
    }

    #[test]
    fn accepts_valid_single_spiffe_uri_san_with_and_without_dns() {
        let spiffe = "spiffe://arkhe.local/ns/ops/sa/arkhe-agi";
        let der_uri_only = build_cert_der(vec![SanType::URI(spiffe.try_into().unwrap())], vec![]);
        assert_eq!(
            extract_spiffe_ids_from_cert_der(&der_uri_only),
            vec![spiffe]
        );
        assert_eq!(
            extract_spiffe_id_from_cert_der(&der_uri_only)
                .expect("valid single URI SAN")
                .as_str(),
            spiffe
        );

        let der_with_dns = build_cert_der(
            vec![
                SanType::DnsName("localhost".try_into().unwrap()),
                SanType::URI(spiffe.try_into().unwrap()),
            ],
            vec![],
        );
        assert_eq!(
            extract_spiffe_ids_from_cert_der(&der_with_dns),
            vec![spiffe]
        );
    }

    #[test]
    fn rejects_malformed_der_truncation_and_trailing_bytes() {
        assert!(extract_spiffe_ids_from_cert_der(&[]).is_empty());
        assert!(extract_spiffe_ids_from_cert_der(&[0x30, 0x03, 0x01, 0x02]).is_empty());
        // Comprimento não canônico (forma longa 0x81 para comprimento < 128) e BER indefinido (0x80)
        assert!(extract_spiffe_ids_from_cert_der(&[0x30, 0x81, 0x02, 0x05, 0x00]).is_empty());
        assert!(extract_spiffe_ids_from_cert_der(&[0x30, 0x80, 0x00, 0x00]).is_empty());

        let spiffe = "spiffe://arkhe.local/ns/ops/sa/arkhe-agi";
        let der = build_cert_der(vec![SanType::URI(spiffe.try_into().unwrap())], vec![]);

        // Truncamento em todos os pontos sem pânico
        for cut in 0..der.len() {
            assert!(extract_spiffe_ids_from_cert_der(&der[..cut]).is_empty());
        }

        // Trailing garbage no nível raiz
        let mut trailing = der;
        trailing.push(0x00);
        assert!(extract_spiffe_id_from_cert_der(&trailing).is_err());
        assert!(extract_spiffe_ids_from_cert_der(&trailing).is_empty());
    }

    #[test]
    fn rejects_spoofed_san_oid_bytes_in_non_san_extension_and_subject_cn() {
        // Constrói exatamente a sequência TLV que o antigo scanner de bytes brutos aceitaria:
        // OID 2.5.29.17 (06 03 55 1d 11) + OCTET STRING + SEQUENCE + [6] IA5String("spiffe://...")
        let uri = b"spiffe://arkhe.local/ns/ops/sa/spoofed";
        let mut general_name = vec![0x86, uri.len() as u8];
        general_name.extend_from_slice(uri);
        let mut seq = vec![0x30, general_name.len() as u8];
        seq.extend_from_slice(&general_name);
        let mut octet = vec![0x04, seq.len() as u8];
        octet.extend_from_slice(&seq);
        let mut spoofed_payload = vec![0x06, 0x03, 0x55, 0x1d, 0x11];
        spoofed_payload.extend_from_slice(&octet);

        let custom =
            CustomExtension::from_oid_content(&[1, 2, 840, 113549, 1, 9, 99], spoofed_payload);
        let der = build_cert_der(vec![], vec![custom]);

        assert!(extract_spiffe_id_from_cert_der(&der).is_err());
        assert!(extract_spiffe_ids_from_cert_der(&der).is_empty());

        // Também rejeita URI SPIFFE embutida apenas no Subject CN sem extensão SAN.
        let mut cn_params = CertificateParams::default();
        cn_params
            .distinguished_name
            .push(DnType::CommonName, "spiffe://arkhe.local/ns/ops/sa/spoofed");
        let key = KeyPair::generate().expect("keypair");
        let cn_cert = cn_params.self_signed(&key).expect("self-signed cert");
        assert!(extract_spiffe_id_from_cert_der(cn_cert.der().as_ref()).is_err());
        assert!(extract_spiffe_ids_from_cert_der(cn_cert.der().as_ref()).is_empty());
    }

    #[test]
    fn rejects_duplicate_san_extensions() {
        let spiffe = "spiffe://arkhe.local/ns/ops/sa/arkhe-agi";
        // Adiciona a extensão SAN padrão via subject_alt_names e uma segunda extensão
        // com o mesmo OID 2.5.29.17 via custom_extensions.
        let uri = spiffe.as_bytes();
        let mut general_name = vec![0x86, uri.len() as u8];
        general_name.extend_from_slice(uri);
        let mut seq = vec![0x30, general_name.len() as u8];
        seq.extend_from_slice(&general_name);

        let dup_san = CustomExtension::from_oid_content(&[2, 5, 29, 17], seq);
        let der = build_cert_der(
            vec![SanType::URI(spiffe.try_into().unwrap())],
            vec![dup_san],
        );

        // Confirma que o DER resultante é um certificado X.509 válido com 2 extensões SAN.
        let parsed = Certificate::from_der(&der).expect("valid DER with duplicate SAN");
        let san_count = parsed
            .tbs_certificate()
            .extensions()
            .unwrap()
            .iter()
            .filter(|e| e.extn_id == SubjectAltName::OID)
            .count();
        assert_eq!(san_count, 2);

        let err = extract_spiffe_id_from_cert_der(&der).unwrap_err();
        assert!(matches!(
            err,
            EvidenceClientError::SpiffeIdentityMismatch(_)
        ));
        assert!(extract_spiffe_ids_from_cert_der(&der).is_empty());
        let _ = parsed.to_der().expect("re-encode");
    }

    #[test]
    fn rejects_zero_or_multiple_uri_sans_and_non_spiffe_uri() {
        let der_no_uri = build_cert_der(
            vec![SanType::DnsName("localhost".try_into().unwrap())],
            vec![],
        );
        assert!(extract_spiffe_id_from_cert_der(&der_no_uri).is_err());
        assert!(extract_spiffe_ids_from_cert_der(&der_no_uri).is_empty());

        let der_two_spiffe = build_cert_der(
            vec![
                SanType::URI("spiffe://arkhe.local/ns/ops/sa/one".try_into().unwrap()),
                SanType::URI("spiffe://arkhe.local/ns/ops/sa/two".try_into().unwrap()),
            ],
            vec![],
        );
        assert!(extract_spiffe_id_from_cert_der(&der_two_spiffe).is_err());
        assert!(extract_spiffe_ids_from_cert_der(&der_two_spiffe).is_empty());

        let der_spiffe_and_https = build_cert_der(
            vec![
                SanType::URI("spiffe://arkhe.local/ns/ops/sa/one".try_into().unwrap()),
                SanType::URI("https://arkhe.local/workload".try_into().unwrap()),
            ],
            vec![],
        );
        assert!(extract_spiffe_id_from_cert_der(&der_spiffe_and_https).is_err());
        assert!(extract_spiffe_ids_from_cert_der(&der_spiffe_and_https).is_empty());

        let der_https_only = build_cert_der(
            vec![SanType::URI(
                "https://arkhe.local/workload".try_into().unwrap(),
            )],
            vec![],
        );
        assert!(extract_spiffe_id_from_cert_der(&der_https_only).is_err());
        assert!(extract_spiffe_ids_from_cert_der(&der_https_only).is_empty());
    }
}
