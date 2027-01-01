//! Assinador remoto em KMS/HSM (`TeePlatform::HsmKms`) sem exportação de chave privada.
//!
//! O [`KmsEnclaveSigner`] delega todas as operações de assinatura `ML-DSA-65` a um
//! endpoint KMS/HSM autenticado por mTLS + SPIFFE, mantendo o material privado
//! exclusivamente dentro do hardware/serviço KMS e falhando fechado em qualquer
//! indisponibilidade, timeout ou divergência criptográfica.

use std::io::{BufRead, BufReader, Cursor, ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arkhe_evidence_client::{
    extract_spiffe_ids_from_cert_der, EvidenceClientError, PinnedEnclaveTrust, SpiffeIdentity,
    TeeAttestationEvidence, TeePlatform, TrustedWitness, ML_DSA_65_CTX,
};
use arkhe_pqc_core::verify_ml_dsa_65;
use arkhe_tee::derive_report_data;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::{Deserialize, Serialize};

use crate::enclave::EnclaveSigner;

/// Tempo limite padrão para conexão TCP e handshake mTLS com o KMS/HSM.
pub const DEFAULT_KMS_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Tempo limite padrão para cada operação RPC de assinatura no KMS/HSM.
pub const DEFAULT_KMS_RPC_TIMEOUT: Duration = Duration::from_secs(5);

/// Tempo máximo padrão de ociosidade antes de renovar a sessão mTLS persistente do KMS/HSM.
pub const DEFAULT_KMS_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Tempo de vida máximo padrão da sessão mTLS persistente do KMS/HSM antes de exigir novo handshake SPIFFE.
pub const DEFAULT_KMS_MAX_CONNECTION_AGE: Duration = Duration::from_secs(240);

/// Tamanho máximo (em bytes) aceito para uma linha de resposta NDJSON retornada pelo KMS/HSM.
pub const MAX_KMS_RESPONSE_LINE_BYTES: usize = 64 * 1024;

/// Política de reutilização da sessão mTLS persistente de [`KmsEnclaveSigner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KmsSessionConfig {
    /// Tempo máximo de ociosidade antes de descartar a sessão mTLS em cache.
    pub idle_timeout: Duration,
    /// Tempo de vida máximo da sessão mTLS antes de forçar reconexão e nova verificação SPIFFE.
    pub max_connection_age: Duration,
}

impl Default for KmsSessionConfig {
    fn default() -> Self {
        Self {
            idle_timeout: DEFAULT_KMS_IDLE_TIMEOUT,
            max_connection_age: DEFAULT_KMS_MAX_CONNECTION_AGE,
        }
    }
}

struct KmsSession {
    stream: BufReader<StreamOwned<ClientConnection, TcpStream>>,
    created_at: Instant,
    last_used: Instant,
}

/// Requisição RPC de assinatura enviada ao endpoint KMS/HSM sobre mTLS.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KmsSignRequest {
    /// Identificador opaco da chave `ML-DSA-65` gerenciada no KMS/HSM.
    pub key_id: String,
    /// Contexto criptográfico `ML-DSA-65` em hexadecimal.
    pub context_hex: String,
    /// Mensagem canônica do checkpoint em hexadecimal.
    pub message_hex: String,
}

/// Resposta RPC retornada pelo endpoint KMS/HSM.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum KmsSignResponse {
    /// Assinatura `ML-DSA-65` gerada pelo KMS/HSM em hexadecimal.
    Signature {
        /// Assinatura `ML-DSA-65` em hexadecimal.
        signature_hex: String,
    },
    /// Erro retornado pelo KMS/HSM (falha fechada).
    Err(String),
}

/// Configuração do assinador remoto [`KmsEnclaveSigner`] (`TeePlatform::HsmKms`).
#[derive(Debug, Clone)]
pub struct KmsSignerConfig {
    /// Endereço `host:porta` do serviço KMS/HSM.
    pub endpoint: String,
    /// Nome DNS/SNI TLS do serviço KMS/HSM.
    pub server_name: String,
    /// Identidade SPIFFE desta instância de `arkhe-evidence-service`.
    pub workload_spiffe_id: SpiffeIdentity,
    /// Identidade SPIFFE esperada do endpoint KMS/HSM.
    pub expected_kms_spiffe_id: SpiffeIdentity,
    /// Certificado cliente PEM mTLS (SVID SPIFFE).
    pub client_cert_pem: Vec<u8>,
    /// Chave privada cliente PEM mTLS.
    pub client_key_pem: Vec<u8>,
    /// Pacote CA PEM confiável para autenticar o endpoint KMS/HSM.
    pub ca_bundle_pem: Vec<u8>,
    /// Identificador da chave `ML-DSA-65` no KMS/HSM (referência opaca; sem chave privada).
    pub key_id: String,
    /// Chave pública `ML-DSA-65` correspondente à chave no KMS/HSM em hexadecimal.
    pub public_key_hex: String,
    /// Evidência de atestação provisionada vinculando medição e chave pública (`TeePlatform::HsmKms`).
    pub attestation: TeeAttestationEvidence,
    /// Chave pública raiz Ed25519 da cadeia de atestação provisionada.
    pub attestation_root_public_key_hex: String,
    /// Tempo limite de conexão TCP e handshake mTLS.
    pub connect_timeout: Duration,
    /// Tempo limite de leitura/escrita da chamada RPC de assinatura.
    pub rpc_timeout: Duration,
}

/// Implementação de [`EnclaveSigner`] respaldada por KMS/HSM remoto (`TeePlatform::HsmKms`).
///
/// Não armazena nem exporta material de chave privada `ML-DSA-65` no processo
/// `arkhe-evidence-service`. Reutiliza uma sessão mTLS NDJSON persistente com
/// reconexão automática em EOF ou encerramento remoto, preservando compatibilidade
/// com servidores KMS NDJSON externos sem abrir novo handshake a cada assinatura.
pub struct KmsEnclaveSigner {
    endpoint: String,
    server_name: ServerName<'static>,
    expected_kms_spiffe_id: SpiffeIdentity,
    tls_config: Arc<ClientConfig>,
    key_id: String,
    public_key_hex: String,
    public_key_bytes: Vec<u8>,
    attestation: TeeAttestationEvidence,
    attestation_root_public_key_hex: String,
    connect_timeout: Duration,
    rpc_timeout: Duration,
    session_config: KmsSessionConfig,
    session: Mutex<Option<KmsSession>>,
    dial_count: AtomicU64,
    reuse_count: AtomicU64,
}

impl KmsEnclaveSigner {
    /// Valida a configuração mTLS/SPIFFE e o pacote de atestação provisionado
    /// para `TeePlatform::HsmKms` usando [`KmsSessionConfig::default`], falhando
    /// fechado se qualquer campo for inválido.
    pub fn new(cfg: KmsSignerConfig) -> Result<Self, EvidenceClientError> {
        Self::with_session_config(cfg, KmsSessionConfig::default())
    }

    /// Valida a configuração mTLS/SPIFFE e inicializa [`KmsEnclaveSigner`] com
    /// política explícita de sessão mTLS persistente ([`KmsSessionConfig`]).
    pub fn with_session_config(
        cfg: KmsSignerConfig,
        session_config: KmsSessionConfig,
    ) -> Result<Self, EvidenceClientError> {
        if cfg.endpoint.trim().is_empty() {
            return Err(EvidenceClientError::Unavailable(
                "endpoint do KMS/HSM não pode ser vazio".to_string(),
            ));
        }
        if cfg.key_id.trim().is_empty() {
            return Err(EvidenceClientError::Crypto(
                "identificador da chave KMS/HSM (`key_id`) não pode ser vazio".to_string(),
            ));
        }
        if cfg.attestation.platform != TeePlatform::HsmKms {
            return Err(EvidenceClientError::AttestationFailed(format!(
                "KmsEnclaveSigner exige plataforma TeePlatform::HsmKms, obtido {:?}",
                cfg.attestation.platform
            )));
        }

        let public_key_bytes = hex::decode(&cfg.public_key_hex).map_err(|e| {
            EvidenceClientError::Crypto(format!("chave pública ML-DSA-65 do KMS inválida: {e}"))
        })?;
        let expected_report_data_hex = hex::encode(derive_report_data(&public_key_bytes));
        if cfg.attestation.report_data_hex != expected_report_data_hex {
            return Err(EvidenceClientError::AttestationFailed(
                "report_data da atestação KMS não vincula a chave pública ML-DSA-65 configurada"
                    .to_string(),
            ));
        }

        // Valida a assinatura da cadeia de atestação contra a chave raiz provisionada já na inicialização.
        let bootstrap_trust = PinnedEnclaveTrust {
            expected_platform: TeePlatform::HsmKms,
            expected_measurement_hex: cfg.attestation.enclave_measurement_hex.clone(),
            attestation_root_public_key_hex: cfg.attestation_root_public_key_hex.clone(),
            pinned_public_key_hex: cfg.public_key_hex.clone(),
            trusted_witnesses: Vec::new(),
            witness_quorum_threshold: 1,
            expected_rtmr_hex: None,
            tdx_pccs_url: None,
            tdx_collateral_cache_dir: None,
            tdx_collateral_ttl_secs: None,
            tdx_offline_cache_only: false,
            require_hardware_tdx_quote: false,
        };
        cfg.attestation.verify(&bootstrap_trust)?;

        let tls_config = build_mtls_client_config(
            &cfg.ca_bundle_pem,
            &cfg.client_cert_pem,
            &cfg.client_key_pem,
            &cfg.workload_spiffe_id,
        )?;
        let server_name = ServerName::try_from(cfg.server_name.clone())
            .map_err(|e| EvidenceClientError::Crypto(format!("SNI do KMS inválido: {e}")))?;

        Ok(Self {
            endpoint: cfg.endpoint,
            server_name,
            expected_kms_spiffe_id: cfg.expected_kms_spiffe_id,
            tls_config,
            key_id: cfg.key_id,
            public_key_hex: cfg.public_key_hex,
            public_key_bytes,
            attestation: cfg.attestation,
            attestation_root_public_key_hex: cfg.attestation_root_public_key_hex,
            connect_timeout: cfg.connect_timeout,
            rpc_timeout: cfg.rpc_timeout,
            session_config,
            session: Mutex::new(None),
            dial_count: AtomicU64::new(0),
            reuse_count: AtomicU64::new(0),
        })
    }

    /// Retorna o identificador opaco da chave no KMS/HSM.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Retorna o total acumulado de conexões TCP + handshakes mTLS estabelecidos com o KMS/HSM.
    pub fn connection_dials(&self) -> u64 {
        self.dial_count.load(Ordering::Relaxed)
    }

    /// Retorna o total acumulado de assinaturas atendidas na sessão mTLS persistente em cache.
    pub fn connection_reuses(&self) -> u64 {
        self.reuse_count.load(Ordering::Relaxed)
    }

    /// Retorna a quantidade de handshakes mTLS estabelecidos com o endpoint KMS/HSM.
    pub fn tls_handshake_count(&self) -> u64 {
        self.connection_dials()
    }

    fn is_session_expired(&self, session: &KmsSession, now: Instant) -> bool {
        self.session_config.idle_timeout.is_zero()
            || self.session_config.max_connection_age.is_zero()
            || now.saturating_duration_since(session.last_used) >= self.session_config.idle_timeout
            || now.saturating_duration_since(session.created_at)
                >= self.session_config.max_connection_age
    }

    /// Constrói a política [`PinnedEnclaveTrust`] correspondente a esta chave KMS/HSM
    /// e ao conjunto de testemunhas confiáveis fornecido.
    pub fn pinned_trust(
        &self,
        trusted_witnesses: Vec<TrustedWitness>,
        witness_quorum_threshold: usize,
    ) -> PinnedEnclaveTrust {
        PinnedEnclaveTrust {
            expected_platform: TeePlatform::HsmKms,
            expected_measurement_hex: self.attestation.enclave_measurement_hex.clone(),
            attestation_root_public_key_hex: self.attestation_root_public_key_hex.clone(),
            pinned_public_key_hex: self.public_key_hex.clone(),
            trusted_witnesses,
            witness_quorum_threshold,
            expected_rtmr_hex: None,
            tdx_pccs_url: None,
            tdx_collateral_cache_dir: None,
            tdx_collateral_ttl_secs: None,
            tdx_offline_cache_only: false,
            require_hardware_tdx_quote: false,
        }
    }

    fn dial_session(&self) -> Result<KmsSession, EvidenceClientError> {
        let mut addrs = self.endpoint.to_socket_addrs().map_err(|e| {
            EvidenceClientError::Unavailable(format!(
                "falha ao resolver endpoint KMS `{}`: {e}",
                self.endpoint
            ))
        })?;
        let sock_addr = addrs.next().ok_or_else(|| {
            EvidenceClientError::Unavailable(format!(
                "endpoint KMS `{}` não resolveu para nenhum endereço de rede",
                self.endpoint
            ))
        })?;

        let tcp = TcpStream::connect_timeout(&sock_addr, self.connect_timeout).map_err(|e| {
            if e.kind() == ErrorKind::TimedOut {
                EvidenceClientError::Timeout(format!(
                    "tempo limite ao conectar ao KMS `{}`",
                    self.endpoint
                ))
            } else {
                EvidenceClientError::Unavailable(format!(
                    "endpoint KMS `{}` inacessível: {e}",
                    self.endpoint
                ))
            }
        })?;
        let _ = tcp.set_nodelay(true);
        tcp.set_read_timeout(Some(self.rpc_timeout)).map_err(|e| {
            EvidenceClientError::Io(format!("falha ao configurar read_timeout: {e}"))
        })?;
        tcp.set_write_timeout(Some(self.rpc_timeout)).map_err(|e| {
            EvidenceClientError::Io(format!("falha ao configurar write_timeout: {e}"))
        })?;

        let mut conn =
            ClientConnection::new(Arc::clone(&self.tls_config), self.server_name.clone()).map_err(
                |e| EvidenceClientError::Crypto(format!("falha ao iniciar cliente TLS KMS: {e}")),
            )?;

        let mut tcp = tcp;
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp).map_err(|e| {
                if e.kind() == ErrorKind::TimedOut || e.kind() == ErrorKind::WouldBlock {
                    EvidenceClientError::Timeout(format!(
                        "tempo limite no handshake mTLS com o KMS `{}`",
                        self.endpoint
                    ))
                } else {
                    EvidenceClientError::Unavailable(format!(
                        "falha no handshake mTLS com o KMS `{}`: {e}",
                        self.endpoint
                    ))
                }
            })?;
        }

        let peer_certs = conn.peer_certificates().ok_or_else(|| {
            EvidenceClientError::SpiffeIdentityMismatch(
                "endpoint KMS não apresentou certificado TLS".to_string(),
            )
        })?;
        let leaf = peer_certs.first().ok_or_else(|| {
            EvidenceClientError::SpiffeIdentityMismatch(
                "cadeia de certificados do KMS vazia".to_string(),
            )
        })?;
        let peer_spiffe_ids = extract_spiffe_ids_from_cert_der(leaf.as_ref());
        if !peer_spiffe_ids
            .iter()
            .any(|id| id == self.expected_kms_spiffe_id.as_str())
        {
            return Err(EvidenceClientError::SpiffeIdentityMismatch(format!(
                "SPIFFE ID do KMS divergente: esperado `{}`, obtido {:?}",
                self.expected_kms_spiffe_id.as_str(),
                peer_spiffe_ids
            )));
        }

        self.dial_count.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        Ok(KmsSession {
            stream: BufReader::new(StreamOwned::new(conn, tcp)),
            created_at: now,
            last_used: now,
        })
    }

    fn exchange_on_session(
        &self,
        session: &mut KmsSession,
        encoded: &[u8],
    ) -> Result<KmsSignResponse, EvidenceClientError> {
        session
            .stream
            .get_mut()
            .write_all(encoded)
            .and_then(|()| session.stream.get_mut().flush())
            .map_err(|e| {
                if e.kind() == ErrorKind::TimedOut || e.kind() == ErrorKind::WouldBlock {
                    EvidenceClientError::Timeout(format!(
                        "tempo limite ao enviar requisição ao KMS `{}`",
                        self.endpoint
                    ))
                } else {
                    EvidenceClientError::Unavailable(format!(
                        "falha ao enviar requisição ao KMS `{}`: {e}",
                        self.endpoint
                    ))
                }
            })?;

        let line = match read_bounded_line_sync(&mut session.stream, MAX_KMS_RESPONSE_LINE_BYTES) {
            Ok(Some(line)) => line,
            Ok(None) => {
                return Err(EvidenceClientError::Unavailable(format!(
                    "KMS `{}` encerrou a conexão sem responder",
                    self.endpoint
                )));
            }
            Err(e) if e.kind() == ErrorKind::TimedOut || e.kind() == ErrorKind::WouldBlock => {
                return Err(EvidenceClientError::Timeout(format!(
                    "tempo limite aguardando resposta do KMS `{}`",
                    self.endpoint
                )));
            }
            Err(e) if e.kind() == ErrorKind::InvalidData => {
                return Err(EvidenceClientError::Rejected(format!(
                    "resposta do KMS `{}` rejeitada: {e}",
                    self.endpoint
                )));
            }
            Err(e) => {
                return Err(EvidenceClientError::Unavailable(format!(
                    "falha ao ler resposta do KMS `{}`: {e}",
                    self.endpoint
                )));
            }
        };

        crate::decode_strict_json::<KmsSignResponse>(line.trim().as_bytes())
    }
}

fn read_bounded_line_sync<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    let mut limited = reader.take((max_bytes + 1) as u64);
    let mut buf = Vec::new();
    let n = limited.read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!("resposta do KMS excede o limite máximo de {max_bytes} bytes"),
        ));
    }
    let line = String::from_utf8(buf).map_err(|e| {
        std::io::Error::new(
            ErrorKind::InvalidData,
            format!("resposta do KMS contém UTF-8 inválido: {e}"),
        )
    })?;
    Ok(Some(line))
}

impl EnclaveSigner for KmsEnclaveSigner {
    fn platform(&self) -> TeePlatform {
        TeePlatform::HsmKms
    }

    fn public_key_hex(&self) -> &str {
        &self.public_key_hex
    }

    fn attestation(&self) -> TeeAttestationEvidence {
        self.attestation.clone()
    }

    fn sign_checkpoint_bytes(&self, message: &[u8]) -> Result<String, EvidenceClientError> {
        let req = KmsSignRequest {
            key_id: self.key_id.clone(),
            context_hex: hex::encode(ML_DSA_65_CTX),
            message_hex: hex::encode(message),
        };
        let mut encoded = serde_json::to_string(&req)
            .map_err(|e| EvidenceClientError::Serialization(e.to_string()))?;
        encoded.push('\n');

        let resp = {
            let mut guard = match self.session.lock() {
                Ok(g) => g,
                Err(poisoned) => {
                    let mut g = poisoned.into_inner();
                    *g = None;
                    g
                }
            };

            let now = Instant::now();
            if let Some(existing) = guard.as_ref() {
                if self.is_session_expired(existing, now) {
                    *guard = None;
                }
            }

            let reused = guard.is_some();
            if reused {
                self.reuse_count.fetch_add(1, Ordering::Relaxed);
            } else {
                *guard = Some(self.dial_session()?);
            }

            let first_attempt = {
                let session = guard.as_mut().expect("sessão KMS inicializada");
                self.exchange_on_session(session, encoded.as_bytes())
            };

            match first_attempt {
                Ok(resp) => {
                    if let Some(session) = guard.as_mut() {
                        if self.is_session_expired(session, Instant::now()) {
                            *guard = None;
                        } else {
                            session.last_used = Instant::now();
                        }
                    }
                    resp
                }
                Err(err) => {
                    *guard = None;
                    let retryable = reused
                        && matches!(
                            err,
                            EvidenceClientError::Unavailable(_) | EvidenceClientError::Io(_)
                        );
                    if retryable {
                        let mut fresh = self.dial_session()?;
                        let resp = self.exchange_on_session(&mut fresh, encoded.as_bytes())?;
                        if !self.is_session_expired(&fresh, Instant::now()) {
                            fresh.last_used = Instant::now();
                            *guard = Some(fresh);
                        }
                        resp
                    } else {
                        return Err(err);
                    }
                }
            }
        };

        match resp {
            KmsSignResponse::Signature { signature_hex } => {
                let sig_bytes = hex::decode(&signature_hex).map_err(|e| {
                    EvidenceClientError::Crypto(format!(
                        "assinatura hexadecimal inválida retornada pelo KMS: {e}"
                    ))
                })?;
                verify_ml_dsa_65(&self.public_key_bytes, message, &sig_bytes, ML_DSA_65_CTX)
                    .map_err(|_| {
                        EvidenceClientError::Crypto(
                            "assinatura ML-DSA-65 retornada pelo KMS falhou na verificação local"
                                .to_string(),
                        )
                    })?;
                Ok(signature_hex)
            }
            KmsSignResponse::Err(msg) => Err(EvidenceClientError::Rejected(format!(
                "KMS rejeitou assinatura: {msg}"
            ))),
        }
    }
}

fn build_mtls_client_config(
    ca_bundle_pem: &[u8],
    client_cert_pem: &[u8],
    client_key_pem: &[u8],
    workload_spiffe_id: &SpiffeIdentity,
) -> Result<Arc<ClientConfig>, EvidenceClientError> {
    let mut root_store = RootCertStore::empty();
    let mut ca_cursor = Cursor::new(ca_bundle_pem);
    let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_cursor)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| EvidenceClientError::Crypto(format!("pacote CA PEM inválido: {e}")))?;
    if ca_certs.is_empty() {
        return Err(EvidenceClientError::Crypto(
            "pacote CA PEM sem certificados".to_string(),
        ));
    }
    for cert in ca_certs {
        root_store
            .add(cert)
            .map_err(|e| EvidenceClientError::Crypto(format!("erro ao adicionar CA: {e}")))?;
    }

    let mut cert_cursor = Cursor::new(client_cert_pem);
    let client_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_cursor)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            EvidenceClientError::Crypto(format!("certificado cliente PEM inválido: {e}"))
        })?;
    if client_certs.is_empty() {
        return Err(EvidenceClientError::Crypto(
            "certificado cliente PEM vazio".to_string(),
        ));
    }

    let local_spiffe_ids = extract_spiffe_ids_from_cert_der(client_certs[0].as_ref());
    if !local_spiffe_ids
        .iter()
        .any(|id| id == workload_spiffe_id.as_str())
    {
        return Err(EvidenceClientError::SpiffeIdentityMismatch(format!(
            "certificado local não contém SPIFFE ID `{}` (encontrado {:?})",
            workload_spiffe_id.as_str(),
            local_spiffe_ids
        )));
    }

    let mut key_cursor = Cursor::new(client_key_pem);
    let client_key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_cursor)
        .map_err(|e| {
            EvidenceClientError::Crypto(format!("chave privada cliente PEM inválida: {e}"))
        })?
        .ok_or_else(|| {
            EvidenceClientError::Crypto("chave privada cliente ausente no PEM".to_string())
        })?;

    let pqc_profile = arkhe_evidence_client::PqcTlsProfile::default();
    let provider = pqc_profile.build_crypto_provider()?;
    let tls_config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(pqc_profile.protocol_versions())
        .map_err(|e| EvidenceClientError::Crypto(format!("erro TLS: {e}")))?
        .with_root_certificates(root_store)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| EvidenceClientError::Crypto(format!("erro mTLS cliente: {e}")))?;

    Ok(Arc::new(tls_config))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::MtlsServerConfig;
    use arkhe_pqc_core::generate_ml_dsa_65_keypair;
    use ed25519_dalek::{Signer as _, SigningKey};
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn kms_enclave_signer_reuses_persistent_mtls_session_and_reconnects_on_eof() {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Arkhe KMS Unit Test CA");
        let ca_key = KeyPair::generate().expect("ca key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
        let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

        let sign_leaf = |cn: &str, spiffe: &str| -> (Vec<u8>, Vec<u8>) {
            let mut params = CertificateParams::default();
            params.distinguished_name.push(DnType::CommonName, cn);
            params.subject_alt_names = vec![
                SanType::DnsName("localhost".try_into().expect("dns")),
                SanType::URI(spiffe.try_into().expect("uri")),
            ];
            let key = KeyPair::generate().expect("leaf key");
            let cert = params.signed_by(&key, &ca_issuer).expect("sign leaf");
            (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
        };

        let kms_spiffe = "spiffe://arkhe.local/ns/kms/sa/hsm-unit";
        let svc_spiffe = "spiffe://arkhe.local/ns/evidence/sa/tee-unit";
        let (kms_cert, kms_key) = sign_leaf("kms-unit", kms_spiffe);
        let (svc_cert, svc_key) = sign_leaf("svc-unit", svc_spiffe);
        let ca_pem = ca_cert.pem().into_bytes();

        let (kms_pk, kms_sk) = generate_ml_dsa_65_keypair().expect("ml-dsa-65");
        let kms_pk_bytes = kms_pk.to_bytes();
        let kms_pk_hex = hex::encode(kms_pk_bytes);
        let measurement = "kms-unit-measurement".to_string();
        let report_data_hex = hex::encode(derive_report_data(&kms_pk_bytes));

        let att_root = SigningKey::from_bytes(&[0x99u8; 32]);
        let att_msg = TeeAttestationEvidence::signing_bytes(
            TeePlatform::HsmKms,
            &measurement,
            &report_data_hex,
        );
        let att_sig = att_root.sign(&att_msg);
        let attestation = TeeAttestationEvidence {
            platform: TeePlatform::HsmKms,
            enclave_measurement_hex: measurement,
            report_data_hex,
            attestation_chain_sig_hex: hex::encode(att_sig.to_bytes()),
            tdx_quote_bytes: None,
        };

        let server_cfg = MtlsServerConfig {
            server_cert_chain_pem: kms_cert,
            server_private_key_pem: kms_key,
            client_ca_cert_pem: ca_pem.clone(),
            allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(svc_spiffe).unwrap()],
        };
        let rustls_server = server_cfg.build_rustls_config().expect("server tls");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind kms mock");
        let addr = listener.local_addr().expect("kms addr");
        let accepted_conns = Arc::new(AtomicUsize::new(0));
        let accepted_conns_srv = Arc::clone(&accepted_conns);

        // Servidor NDJSON KMS que atende 3 requisições na primeira conexão e fecha (EOF),
        // depois atende a 4ª requisição na segunda conexão.
        let server_thread = std::thread::spawn(move || {
            for max_msgs in [3usize, 1usize] {
                let (tcp, _) = listener.accept().expect("accept");
                let conn =
                    rustls::ServerConnection::new(Arc::clone(&rustls_server)).expect("server conn");
                let mut stream = BufReader::new(StreamOwned::new(conn, tcp));
                accepted_conns_srv.fetch_add(1, Ordering::Relaxed);
                for _ in 0..max_msgs {
                    let mut line = String::new();
                    let n = stream.read_line(&mut line).expect("read req");
                    if n == 0 {
                        break;
                    }
                    let req: KmsSignRequest =
                        serde_json::from_str(line.trim()).expect("parse kms req");
                    let msg = hex::decode(&req.message_hex).expect("msg hex");
                    let ctx = hex::decode(&req.context_hex).expect("ctx hex");
                    let sig = kms_sk.sign(&msg, &ctx).expect("sign");
                    let mut resp = serde_json::to_string(&KmsSignResponse::Signature {
                        signature_hex: hex::encode(sig),
                    })
                    .expect("encode resp");
                    resp.push('\n');
                    stream
                        .get_mut()
                        .write_all(resp.as_bytes())
                        .expect("write resp");
                    stream.get_mut().flush().expect("flush resp");
                }
            }
        });

        let signer = KmsEnclaveSigner::new(KmsSignerConfig {
            endpoint: addr.to_string(),
            server_name: "localhost".to_string(),
            workload_spiffe_id: SpiffeIdentity::parse(svc_spiffe).unwrap(),
            expected_kms_spiffe_id: SpiffeIdentity::parse(kms_spiffe).unwrap(),
            client_cert_pem: svc_cert,
            client_key_pem: svc_key,
            ca_bundle_pem: ca_pem,
            key_id: "kms-unit-key".to_string(),
            public_key_hex: kms_pk_hex,
            attestation,
            attestation_root_public_key_hex: hex::encode(att_root.verifying_key().to_bytes()),
            connect_timeout: Duration::from_secs(5),
            rpc_timeout: Duration::from_secs(5),
        })
        .expect("kms signer");

        // 3 assinaturas consecutivas devem reutilizar a mesma sessão mTLS (1 handshake).
        for i in 0..3 {
            let sig = signer
                .sign_checkpoint_bytes(format!("checkpoint-msg-{i}").as_bytes())
                .expect("assinatura persistente");
            assert!(!sig.is_empty());
        }
        assert_eq!(
            signer.tls_handshake_count(),
            1,
            "3 chamadas ao KMS devem reutilizar 1 único handshake mTLS"
        );
        assert_eq!(accepted_conns.load(Ordering::Relaxed), 1);

        // A 4ª assinatura encontra EOF na conexão encerrada pelo servidor e reconecta automaticamente.
        let sig4 = signer
            .sign_checkpoint_bytes(b"checkpoint-msg-after-eof")
            .expect("reconexão automática após EOF do KMS");
        assert!(!sig4.is_empty());
        assert_eq!(
            signer.tls_handshake_count(),
            2,
            "reconexão após EOF deve contabilizar exatamente 2 handshakes mTLS"
        );
        assert_eq!(accepted_conns.load(Ordering::Relaxed), 2);

        server_thread.join().expect("server thread");
    }

    #[test]
    fn kms_enclave_signer_rejects_oversized_response_and_unknown_fields_fail_closed() {
        // 1. Contratos JSON do KMS devem rejeitar campos desconhecidos.
        let bad_req =
            "{\"key_id\":\"k\",\"context_hex\":\"00\",\"message_hex\":\"00\",\"extra\":1}";
        assert!(
            serde_json::from_str::<KmsSignRequest>(bad_req).is_err(),
            "KmsSignRequest deve rejeitar campo desconhecido"
        );
        let bad_resp = "{\"Signature\":{\"signature_hex\":\"00\",\"extra\":true}}";
        assert!(
            serde_json::from_str::<KmsSignResponse>(bad_resp).is_err(),
            "KmsSignResponse deve rejeitar campo desconhecido"
        );

        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Arkhe KMS Bounds Test CA");
        let ca_key = KeyPair::generate().expect("ca key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
        let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

        let sign_leaf = |cn: &str, spiffe: &str| -> (Vec<u8>, Vec<u8>) {
            let mut params = CertificateParams::default();
            params.distinguished_name.push(DnType::CommonName, cn);
            params.subject_alt_names = vec![
                SanType::DnsName("localhost".try_into().expect("dns")),
                SanType::URI(spiffe.try_into().expect("uri")),
            ];
            let key = KeyPair::generate().expect("leaf key");
            let cert = params.signed_by(&key, &ca_issuer).expect("sign leaf");
            (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
        };

        let kms_spiffe = "spiffe://arkhe.local/ns/kms/sa/hsm-bounds";
        let svc_spiffe = "spiffe://arkhe.local/ns/evidence/sa/tee-bounds";
        let (kms_cert, kms_key) = sign_leaf("kms-bounds", kms_spiffe);
        let (svc_cert, svc_key) = sign_leaf("svc-bounds", svc_spiffe);
        let ca_pem = ca_cert.pem().into_bytes();

        let (kms_pk, kms_sk) = generate_ml_dsa_65_keypair().expect("ml-dsa-65");
        let kms_pk_bytes = kms_pk.to_bytes();
        let kms_pk_hex = hex::encode(kms_pk_bytes);
        let measurement = "kms-bounds-measurement".to_string();
        let report_data_hex = hex::encode(derive_report_data(&kms_pk_bytes));

        let att_root = SigningKey::from_bytes(&[0x77u8; 32]);
        let att_msg = TeeAttestationEvidence::signing_bytes(
            TeePlatform::HsmKms,
            &measurement,
            &report_data_hex,
        );
        let att_sig = att_root.sign(&att_msg);
        let attestation = TeeAttestationEvidence {
            platform: TeePlatform::HsmKms,
            enclave_measurement_hex: measurement,
            report_data_hex,
            attestation_chain_sig_hex: hex::encode(att_sig.to_bytes()),
            tdx_quote_bytes: None,
        };

        let server_cfg = MtlsServerConfig {
            server_cert_chain_pem: kms_cert,
            server_private_key_pem: kms_key,
            client_ca_cert_pem: ca_pem.clone(),
            allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(svc_spiffe).unwrap()],
        };
        let rustls_server = server_cfg.build_rustls_config().expect("server tls");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind kms bounds mock");
        let addr = listener.local_addr().expect("kms addr");

        // Conexão 1: retorna resposta com campo desconhecido.
        // Conexão 2: retorna assinatura válida com padding acima de MAX_KMS_RESPONSE_LINE_BYTES.
        let server_thread = std::thread::spawn(move || {
            for mode in ["unknown_field", "oversized"] {
                let (tcp, _) = listener.accept().expect("accept");
                let conn =
                    rustls::ServerConnection::new(Arc::clone(&rustls_server)).expect("server conn");
                let mut stream = BufReader::new(StreamOwned::new(conn, tcp));
                let mut line = String::new();
                let n = stream.read_line(&mut line).expect("read req");
                assert!(n > 0);
                let req: KmsSignRequest = serde_json::from_str(line.trim()).expect("parse req");
                let msg = hex::decode(&req.message_hex).expect("msg hex");
                let ctx = hex::decode(&req.context_hex).expect("ctx hex");
                let sig_hex = hex::encode(kms_sk.sign(&msg, &ctx).expect("sign"));

                let resp = if mode == "unknown_field" {
                    format!(
                        "{{\"Signature\":{{\"signature_hex\":\"{sig_hex}\",\"extra\":true}}}}\n"
                    )
                } else {
                    let prefix = format!("{{\"Signature\":{{\"signature_hex\":\"{sig_hex}\"}}");
                    let suffix = "}\n";
                    let pad = (MAX_KMS_RESPONSE_LINE_BYTES + 64)
                        .saturating_sub(prefix.len() + suffix.len());
                    format!("{prefix}{}{suffix}", " ".repeat(pad))
                };
                let _ = stream.get_mut().write_all(resp.as_bytes());
                let _ = stream.get_mut().flush();
            }
        });

        let signer = KmsEnclaveSigner::new(KmsSignerConfig {
            endpoint: addr.to_string(),
            server_name: "localhost".to_string(),
            workload_spiffe_id: SpiffeIdentity::parse(svc_spiffe).unwrap(),
            expected_kms_spiffe_id: SpiffeIdentity::parse(kms_spiffe).unwrap(),
            client_cert_pem: svc_cert,
            client_key_pem: svc_key,
            ca_bundle_pem: ca_pem,
            key_id: "kms-bounds-key".to_string(),
            public_key_hex: kms_pk_hex,
            attestation,
            attestation_root_public_key_hex: hex::encode(att_root.verifying_key().to_bytes()),
            connect_timeout: Duration::from_secs(5),
            rpc_timeout: Duration::from_secs(5),
        })
        .expect("kms signer");

        // 2. Resposta mTLS com campo desconhecido deve ser rejeitada (Serialization).
        let err_unknown = signer
            .sign_checkpoint_bytes(b"checkpoint-unknown-field")
            .expect_err("resposta KMS com campo desconhecido deve falhar fechado");
        assert!(matches!(err_unknown, EvidenceClientError::Serialization(_)));

        // 3. Resposta mTLS acima de MAX_KMS_RESPONSE_LINE_BYTES deve falhar fechado (Rejected).
        let err_oversized = signer
            .sign_checkpoint_bytes(b"checkpoint-oversized-response")
            .expect_err("resposta KMS acima de MAX_KMS_RESPONSE_LINE_BYTES deve falhar fechado");
        assert!(
            matches!(err_oversized, EvidenceClientError::Rejected(_)),
            "esperado EvidenceClientError::Rejected para resposta acima do limite, obtido {err_oversized:?}"
        );

        server_thread.join().expect("server thread");
    }

    #[test]
    fn kms_sign_response_rejects_nfc_duplicate_keys_f01() {
        // 1. Colisão Unicode NFC ("é" U+00E9 vs "e\u{0301}" U+0065 U+0301) deve ser rejeitada sob F0.1.
        let nfc_collision = "{\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}";
        let err_nfc = crate::decode_strict_json::<KmsSignResponse>(nfc_collision.as_bytes())
            .expect_err("colisão NFC deve falhar fechado sob F0.1");
        assert!(
            matches!(&err_nfc, EvidenceClientError::Serialization(msg) if msg.contains("F0.1") && msg.contains("NFC")),
            "esperado erro de colisão NFC F0.1, obtido {err_nfc:?}"
        );

        // 2. Escape Unicode duplicado em chave de resposta KMS deve ser rejeitado sob F0.1.
        let escaped_dup = br#"{"Signature":{"signature_hex":"aa","signature\u005fhex":"bb"}}"#;
        let err_dup = crate::decode_strict_json::<KmsSignResponse>(escaped_dup)
            .expect_err("chave duplicada por escape Unicode deve falhar fechado sob F0.1");
        assert!(
            matches!(&err_dup, EvidenceClientError::Serialization(msg) if msg.contains("F0.1") && msg.contains("signature_hex")),
            "esperado erro de chave duplicada F0.1, obtido {err_dup:?}"
        );

        // 3. Caminho real mTLS: resposta do servidor KMS com colisão NFC deve ser rejeitada por F0.1.
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Arkhe KMS F0.1 NFC Test CA");
        let ca_key = KeyPair::generate().expect("ca key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
        let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

        let sign_leaf = |cn: &str, spiffe: &str| -> (Vec<u8>, Vec<u8>) {
            let mut params = CertificateParams::default();
            params.distinguished_name.push(DnType::CommonName, cn);
            params.subject_alt_names = vec![
                SanType::DnsName("localhost".try_into().expect("dns")),
                SanType::URI(spiffe.try_into().expect("uri")),
            ];
            let key = KeyPair::generate().expect("leaf key");
            let cert = params.signed_by(&key, &ca_issuer).expect("sign leaf");
            (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
        };

        let kms_spiffe = "spiffe://arkhe.local/ns/kms/sa/hsm-f01";
        let svc_spiffe = "spiffe://arkhe.local/ns/evidence/sa/tee-f01";
        let (kms_cert, kms_key) = sign_leaf("kms-f01", kms_spiffe);
        let (svc_cert, svc_key) = sign_leaf("svc-f01", svc_spiffe);
        let ca_pem = ca_cert.pem().into_bytes();

        let (kms_pk, _kms_sk) = generate_ml_dsa_65_keypair().expect("ml-dsa-65");
        let kms_pk_bytes = kms_pk.to_bytes();
        let kms_pk_hex = hex::encode(kms_pk_bytes);
        let measurement = "kms-f01-measurement".to_string();
        let report_data_hex = hex::encode(derive_report_data(&kms_pk_bytes));

        let att_root = SigningKey::from_bytes(&[0x55u8; 32]);
        let att_msg = TeeAttestationEvidence::signing_bytes(
            TeePlatform::HsmKms,
            &measurement,
            &report_data_hex,
        );
        let att_sig = att_root.sign(&att_msg);
        let attestation = TeeAttestationEvidence {
            platform: TeePlatform::HsmKms,
            enclave_measurement_hex: measurement,
            report_data_hex,
            attestation_chain_sig_hex: hex::encode(att_sig.to_bytes()),
            tdx_quote_bytes: None,
        };

        let server_cfg = MtlsServerConfig {
            server_cert_chain_pem: kms_cert,
            server_private_key_pem: kms_key,
            client_ca_cert_pem: ca_pem.clone(),
            allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(svc_spiffe).unwrap()],
        };
        let rustls_server = server_cfg.build_rustls_config().expect("server tls");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind kms f01 mock");
        let addr = listener.local_addr().expect("kms addr");

        let server_thread = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().expect("accept");
            let conn =
                rustls::ServerConnection::new(Arc::clone(&rustls_server)).expect("server conn");
            let mut stream = BufReader::new(StreamOwned::new(conn, tcp));
            let mut line = String::new();
            let n = stream.read_line(&mut line).expect("read req");
            assert!(n > 0);
            let resp = "{\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}\n";
            let _ = stream.get_mut().write_all(resp.as_bytes());
            let _ = stream.get_mut().flush();
        });

        let signer = KmsEnclaveSigner::new(KmsSignerConfig {
            endpoint: addr.to_string(),
            server_name: "localhost".to_string(),
            workload_spiffe_id: SpiffeIdentity::parse(svc_spiffe).unwrap(),
            expected_kms_spiffe_id: SpiffeIdentity::parse(kms_spiffe).unwrap(),
            client_cert_pem: svc_cert,
            client_key_pem: svc_key,
            ca_bundle_pem: ca_pem,
            key_id: "kms-f01-key".to_string(),
            public_key_hex: kms_pk_hex,
            attestation,
            attestation_root_public_key_hex: hex::encode(att_root.verifying_key().to_bytes()),
            connect_timeout: Duration::from_secs(5),
            rpc_timeout: Duration::from_secs(5),
        })
        .expect("kms signer");

        let err_mtls = signer
            .sign_checkpoint_bytes(b"checkpoint-nfc-f01")
            .expect_err("resposta KMS mTLS com colisão NFC deve falhar sob F0.1");
        assert!(
            matches!(&err_mtls, EvidenceClientError::Serialization(msg) if msg.contains("F0.1") && msg.contains("NFC")),
            "esperado erro de colisão NFC F0.1 no cliente KMS, obtido {err_mtls:?}"
        );

        server_thread.join().expect("server thread");
    }

    #[test]
    fn kms_sign_response_rejects_duplicate_key_and_nfc_collision_f01() {
        use arkhe_core::strict_json::{from_slice_strict, DEFAULT_MAX_JSON_DEPTH};

        let dup_resp = br#"{"Signature":{"signature_hex":"aa","signature_hex":"bb"}}"#;
        let dup_err = from_slice_strict::<KmsSignResponse>(dup_resp, DEFAULT_MAX_JSON_DEPTH)
            .expect_err("KmsSignResponse deve rejeitar chave duplicada sob F0.1");
        assert!(
            matches!(
                dup_err,
                arkhe_core::strict_json::StrictJsonError::DuplicateKey { .. }
            ),
            "esperado StrictJsonError::DuplicateKey, obtido {dup_err:?}"
        );

        let nfc_resp =
            "{\"Signature\":{\"signature_hex\":\"aa\",\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}}";
        let nfc_err =
            from_slice_strict::<KmsSignResponse>(nfc_resp.as_bytes(), DEFAULT_MAX_JSON_DEPTH)
                .expect_err("KmsSignResponse deve rejeitar colisão Unicode NFC sob F0.1");
        assert!(
            matches!(
                nfc_err,
                arkhe_core::strict_json::StrictJsonError::DuplicateKey { .. }
            ),
            "esperado StrictJsonError::DuplicateKey para colisão NFC, obtido {nfc_err:?}"
        );
    }
}
