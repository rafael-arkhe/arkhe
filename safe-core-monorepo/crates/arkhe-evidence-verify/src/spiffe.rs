//! Validação estrita de identidades SPIFFE X.509-SVID via `x509-cert` e
//! adaptadores `rustls` ([`SpiffeServerCertVerifier`] e [`SpiffeClientCertVerifier`])
//! executados durante o handshake TLS.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error as RustlsError, OtherError,
    SignatureScheme,
};
use x509_cert::der::oid::AssociatedOid;
use x509_cert::der::Decode;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::{Certificate, Version};

use crate::types::EvidenceVerifyError;

/// Identidade SPIFFE validada no formato `spiffe://<trust-domain>/<workload-path>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SpiffeIdentity {
    uri: String,
    trust_domain: String,
    path: String,
}

impl SpiffeIdentity {
    /// Analisa e valida uma URI SPIFFE segundo a especificação SPIFFE.
    pub fn parse(uri: impl Into<String>) -> Result<Self, EvidenceVerifyError> {
        let uri = uri.into();
        let rest = uri.strip_prefix("spiffe://").ok_or_else(|| {
            EvidenceVerifyError::SpiffeIdentityMismatch(format!(
                "SPIFFE ID deve iniciar com spiffe://, recebido `{uri}`"
            ))
        })?;
        if rest.contains('?') || rest.contains('#') {
            return Err(EvidenceVerifyError::SpiffeIdentityMismatch(format!(
                "SPIFFE ID não pode conter query ou fragmento: `{uri}`"
            )));
        }
        let (trust_domain, path) = match rest.split_once('/') {
            Some((td, p)) => (td, p),
            None => {
                return Err(EvidenceVerifyError::SpiffeIdentityMismatch(format!(
                    "SPIFFE ID deve incluir caminho de carga de trabalho: `{uri}`"
                )));
            }
        };
        if trust_domain.is_empty()
            || !trust_domain.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'_')
            })
        {
            return Err(EvidenceVerifyError::SpiffeIdentityMismatch(format!(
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
            return Err(EvidenceVerifyError::SpiffeIdentityMismatch(format!(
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

/// Extrai e valida a única URI SPIFFE X.509-SVID da extensão SubjectAltName
/// (OID `2.5.29.17`) de um certificado X.509 v3 codificado em DER usando `x509-cert`.
///
/// Conforme a especificação SPIFFE X.509-SVID:
/// - O certificado deve ser X.509 v3 DER bem-formado;
/// - Deve conter no máximo uma extensão `SubjectAltName`;
/// - A extensão `SubjectAltName` deve conter **exatamente uma** entrada URI
///   (`uniformResourceIdentifier`), que deve ser um [`SpiffeIdentity`] válido.
pub fn extract_spiffe_id_from_cert_der(der: &[u8]) -> Result<SpiffeIdentity, EvidenceVerifyError> {
    let cert = Certificate::from_der(der).map_err(|e| {
        EvidenceVerifyError::SpiffeIdentityMismatch(format!("certificado X.509 DER inválido: {e}"))
    })?;

    if cert.tbs_certificate().version() != Version::V3 {
        return Err(EvidenceVerifyError::SpiffeIdentityMismatch(
            "certificado X.509-SVID deve ser versão 3".to_string(),
        ));
    }

    let extensions = cert.tbs_certificate().extensions().ok_or_else(|| {
        EvidenceVerifyError::SpiffeIdentityMismatch(
            "certificado X.509 não possui extensões (SAN ausente)".to_string(),
        )
    })?;

    let mut san_ext_bytes: Option<&[u8]> = None;
    for ext in extensions.iter() {
        if ext.extn_id == SubjectAltName::OID {
            if san_ext_bytes.is_some() {
                return Err(EvidenceVerifyError::SpiffeIdentityMismatch(
                    "certificado X.509 contém múltiplas extensões SubjectAltName".to_string(),
                ));
            }
            san_ext_bytes = Some(ext.extn_value.as_bytes());
        }
    }

    let san_bytes = san_ext_bytes.ok_or_else(|| {
        EvidenceVerifyError::SpiffeIdentityMismatch(
            "certificado X.509 não contém extensão SubjectAltName (2.5.29.17)".to_string(),
        )
    })?;

    let san = SubjectAltName::from_der(san_bytes).map_err(|e| {
        EvidenceVerifyError::SpiffeIdentityMismatch(format!(
            "extensão SubjectAltName DER inválida: {e}"
        ))
    })?;

    let mut uri_sans: Vec<String> = Vec::new();
    for name in san.0.iter() {
        if let GeneralName::UniformResourceIdentifier(uri) = name {
            uri_sans.push(uri.as_str().to_string());
        }
    }

    match uri_sans.as_slice() {
        [] => Err(EvidenceVerifyError::SpiffeIdentityMismatch(
            "certificado X.509-SVID não contém URI SAN SPIFFE".to_string(),
        )),
        [single] => SpiffeIdentity::parse(single.as_str()),
        many => Err(EvidenceVerifyError::SpiffeIdentityMismatch(format!(
            "certificado X.509-SVID viola a especificação SPIFFE: múltiplas URI SANs encontradas ({})",
            many.len()
        ))),
    }
}

/// Extrai a URI `spiffe://...` única de um certificado X.509-SVID DER, retornando
/// vetor de 1 elemento quando válido ou vetor vazio em caso de violação SPIFFE.
pub fn extract_spiffe_ids_from_cert_der(der: &[u8]) -> Vec<String> {
    extract_spiffe_id_from_cert_der(der)
        .map(|id| vec![id.as_str().to_string()])
        .unwrap_or_default()
}

/// Adaptador `rustls` [`ServerCertVerifier`] que envolve [`WebPkiServerVerifier`]
/// e exige conformidade SPIFFE X.509-SVID de URI única correspondente ao
/// `expected_server_spiffe_id` durante o handshake TLS.
#[derive(Debug)]
pub struct SpiffeServerCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    expected_server_spiffe_id: SpiffeIdentity,
}

impl SpiffeServerCertVerifier {
    /// Constrói um verificador TLS de servidor envolvendo `inner` e exigindo `expected_server_spiffe_id`.
    pub fn new(
        inner: Arc<WebPkiServerVerifier>,
        expected_server_spiffe_id: SpiffeIdentity,
    ) -> Self {
        Self {
            inner,
            expected_server_spiffe_id,
        }
    }
}

impl ServerCertVerifier for SpiffeServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;

        let peer_id = extract_spiffe_id_from_cert_der(end_entity.as_ref()).map_err(|e| {
            RustlsError::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(e))))
        })?;

        if peer_id != self.expected_server_spiffe_id {
            let err = EvidenceVerifyError::SpiffeIdentityMismatch(format!(
                "SPIFFE ID do servidor divergente: esperado `{}`, obtido `{}`",
                self.expected_server_spiffe_id.as_str(),
                peer_id.as_str()
            ));
            return Err(RustlsError::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(err)),
            )));
        }

        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Adaptador `rustls` [`ClientCertVerifier`] que envolve um verificador WebPKI
/// de clientes (`WebPkiClientVerifier`) e exige conformidade SPIFFE X.509-SVID
/// de URI única autorizada durante o handshake mTLS.
#[derive(Debug)]
pub struct SpiffeClientCertVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    allowed_client_spiffe_ids: Vec<SpiffeIdentity>,
}

impl SpiffeClientCertVerifier {
    /// Constrói um verificador mTLS de clientes envolvendo `inner` e exigindo
    /// que a URI SPIFFE única do cliente pertença a `allowed_client_spiffe_ids`.
    pub fn new(
        inner: Arc<dyn ClientCertVerifier>,
        allowed_client_spiffe_ids: Vec<SpiffeIdentity>,
    ) -> Self {
        Self {
            inner,
            allowed_client_spiffe_ids,
        }
    }
}

impl ClientCertVerifier for SpiffeClientCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;

        let peer_id = extract_spiffe_id_from_cert_der(end_entity.as_ref()).map_err(|e| {
            RustlsError::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(e))))
        })?;

        if !self.allowed_client_spiffe_ids.contains(&peer_id) {
            let err = EvidenceVerifyError::SpiffeIdentityMismatch(format!(
                "SPIFFE ID do cliente `{}` não autorizado",
                peer_id.as_str()
            ));
            return Err(RustlsError::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(err)),
            )));
        }

        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Prazo-limite UTC da janela controlada de transição híbrida pós-2027 (`2028-01-01T00:00:00Z`).
pub const PQC_TRANSITION_DEADLINE_UTC: &str = "2028-01-01T00:00:00Z";

/// Modo de negociação KEM pós-quântica para conexões TLS/mTLS 1.3 + SPIFFE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PqcTlsMode {
    /// Modo padrão no período de transição (até `2028-01-01T00:00:00Z`):
    /// exige TLS 1.3 e prioriza `X25519MLKEM768`, mantendo grupos clássicos
    /// (`X25519`, `secp256r1`, `secp384r1`) como fallback controlado para interoperabilidade.
    #[default]
    PqcHybridTransition,
    /// Modo estrito (`pqc_strict`): exige TLS 1.3 e exclusivamente `X25519MLKEM768`.
    /// Rejeita qualquer downgrade clássico e falha fechado se o grupo híbrido for desabilitado.
    PqcStrict,
}

impl PqcTlsMode {
    /// Analisa o modo a partir de string canônica (`pqc_hybrid_transition` ou `pqc_strict`).
    pub fn parse(raw: &str) -> Result<Self, EvidenceVerifyError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pqc_hybrid_transition" | "hybrid_transition" | "transition" => {
                Ok(Self::PqcHybridTransition)
            }
            "pqc_strict" | "strict" => Ok(Self::PqcStrict),
            other => Err(EvidenceVerifyError::Crypto(format!(
                "modo PQC TLS inválido `{other}` (esperado `pqc_hybrid_transition` ou `pqc_strict`)"
            ))),
        }
    }

    /// Retorna o identificador canônico do modo.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::PqcHybridTransition => "pqc_hybrid_transition",
            Self::PqcStrict => "pqc_strict",
        }
    }
}

/// Perfil canônico de configuração TLS/mTLS PQC híbrido (`TLS 1.3` + `X25519MLKEM768`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqcTlsProfile {
    /// Política de transição ou enforcement estrito de KEM híbrido.
    pub mode: PqcTlsMode,
    /// Indica se o grupo KEM híbrido `X25519MLKEM768` está habilitado.
    /// Em modo [`PqcTlsMode::PqcStrict`], desabilitar este campo provoca erro explícito fail-closed.
    pub hybrid_kem_enabled: bool,
    /// Data-limite UTC da janela de interoperabilidade controlada (`2028-01-01T00:00:00Z`).
    pub transition_deadline_utc: &'static str,
}

impl Default for PqcTlsProfile {
    fn default() -> Self {
        Self::hybrid_transition()
    }
}

impl PqcTlsProfile {
    /// Perfil padrão de transição controlada até `2028-01-01T00:00:00Z`
    /// com `X25519MLKEM768` priorizado em TLS 1.3.
    pub const fn hybrid_transition() -> Self {
        Self {
            mode: PqcTlsMode::PqcHybridTransition,
            hybrid_kem_enabled: true,
            transition_deadline_utc: PQC_TRANSITION_DEADLINE_UTC,
        }
    }

    /// Perfil estrito (`pqc_strict`) exigindo exclusivamente `TLS 1.3` + `X25519MLKEM768`.
    pub const fn pqc_strict() -> Self {
        Self {
            mode: PqcTlsMode::PqcStrict,
            hybrid_kem_enabled: true,
            transition_deadline_utc: PQC_TRANSITION_DEADLINE_UTC,
        }
    }

    /// Carrega e valida o perfil a partir das variáveis de ambiente
    /// `ARKHE_MTLS_PQC_MODE` e `ARKHE_MTLS_HYBRID_KEM_DISABLED` em modo fail-closed.
    pub fn from_env() -> Result<Self, EvidenceVerifyError> {
        let mode = match std::env::var("ARKHE_MTLS_PQC_MODE") {
            Ok(raw) => PqcTlsMode::parse(&raw)?,
            Err(std::env::VarError::NotPresent) => PqcTlsMode::PqcHybridTransition,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(EvidenceVerifyError::Crypto(
                    "ARKHE_MTLS_PQC_MODE contém UTF-8 inválido".to_string(),
                ));
            }
        };
        let hybrid_disabled = match std::env::var("ARKHE_MTLS_HYBRID_KEM_DISABLED") {
            Ok(raw) => matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            ),
            Err(std::env::VarError::NotPresent) => false,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(EvidenceVerifyError::Crypto(
                    "ARKHE_MTLS_HYBRID_KEM_DISABLED contém UTF-8 inválido".to_string(),
                ));
            }
        };
        let profile = Self {
            mode,
            hybrid_kem_enabled: !hybrid_disabled,
            transition_deadline_utc: PQC_TRANSITION_DEADLINE_UTC,
        };
        profile.validate()?;
        Ok(profile)
    }

    /// Valida invariantes fail-closed do perfil PQC TLS/mTLS.
    pub fn validate(&self) -> Result<(), EvidenceVerifyError> {
        if self.mode == PqcTlsMode::PqcStrict && !self.hybrid_kem_enabled {
            return Err(EvidenceVerifyError::Crypto(
                "FAIL_CLOSED: grupo KEM híbrido X25519MLKEM768 não pode ser desabilitado em modo pqc_strict"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Versões de protocolo TLS permitidas (exclusivamente TLS 1.3; recusa TLS 1.2).
    pub fn protocol_versions(&self) -> &'static [&'static rustls::SupportedProtocolVersion] {
        static TLS13_ONLY: [&rustls::SupportedProtocolVersion; 1] = [&rustls::version::TLS13];
        &TLS13_ONLY
    }

    /// Constrói um [`rustls::crypto::CryptoProvider`] baseado em `aws-lc-rs`
    /// configurado com os grupos de troca de chave compatíveis com este perfil.
    pub fn build_crypto_provider(
        &self,
    ) -> Result<Arc<rustls::crypto::CryptoProvider>, EvidenceVerifyError> {
        self.validate()?;
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        let kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup> = match self.mode {
            PqcTlsMode::PqcStrict => {
                vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768]
            }
            PqcTlsMode::PqcHybridTransition => {
                if self.hybrid_kem_enabled {
                    vec![
                        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
                        rustls::crypto::aws_lc_rs::kx_group::X25519,
                        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
                        rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
                    ]
                } else {
                    vec![
                        rustls::crypto::aws_lc_rs::kx_group::X25519,
                        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
                        rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
                    ]
                }
            }
        };
        if self.mode == PqcTlsMode::PqcStrict
            && !kx_groups
                .iter()
                .any(|g| g.name() == rustls::NamedGroup::X25519MLKEM768)
        {
            return Err(EvidenceVerifyError::Crypto(
                "FAIL_CLOSED: provedor TLS sem grupo X25519MLKEM768 em modo pqc_strict".to_string(),
            ));
        }
        provider.kx_groups = kx_groups;
        Ok(Arc::new(provider))
    }
}
