//! Validação de identidade SPIFFE/SPIRE e extração de SAN URI em certificados X.509.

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

/// Extrai todas as URIs `spiffe://...` da extensão SubjectAltName (OID `2.5.29.17`)
/// de um certificado X.509 v3 codificado em DER, sem código `unsafe`.
pub fn extract_spiffe_ids_from_cert_der(der: &[u8]) -> Vec<String> {
    const SAN_OID_TLV: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x11];
    let mut ids = Vec::new();
    let mut pos = 0;

    while pos + SAN_OID_TLV.len() < der.len() {
        if &der[pos..pos + SAN_OID_TLV.len()] == SAN_OID_TLV {
            let mut cursor = pos + SAN_OID_TLV.len();
            if cursor < der.len() && der[cursor] == 0x01 {
                if let Some((_, next)) = read_tlv(der, cursor) {
                    cursor = next;
                }
            }
            if cursor < der.len() && der[cursor] == 0x04 {
                if let Some((octet_val, _)) = read_tlv(der, cursor) {
                    if !octet_val.is_empty() && octet_val[0] == 0x30 {
                        if let Some((seq_val, _)) = read_tlv(octet_val, 0) {
                            let mut idx = 0;
                            while idx < seq_val.len() {
                                let tag = seq_val[idx];
                                let Some((item_val, next_idx)) = read_tlv(seq_val, idx) else {
                                    break;
                                };
                                if tag == 0x86 {
                                    if let Ok(s) = std::str::from_utf8(item_val) {
                                        if s.starts_with("spiffe://") {
                                            ids.push(s.to_string());
                                        }
                                    }
                                }
                                idx = next_idx;
                            }
                        }
                    }
                }
            }
        }
        pos += 1;
    }
    ids
}

fn read_tlv(data: &[u8], offset: usize) -> Option<(&[u8], usize)> {
    if offset + 2 > data.len() {
        return None;
    }
    let len_byte = data[offset + 1];
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2)
    } else {
        let count = (len_byte & 0x7f) as usize;
        if count == 0 || count > 4 || offset + 2 + count > data.len() {
            return None;
        }
        let mut l = 0usize;
        for i in 0..count {
            l = (l << 8) | (data[offset + 2 + i] as usize);
        }
        (l, 2 + count)
    };
    let start = offset + header_len;
    let end = start.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some((&data[start..end], end))
}
