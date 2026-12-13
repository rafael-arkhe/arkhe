//! Assinador remoto em KMS/HSM (`TeePlatform::HsmKms`) sem exportação de chave privada.
//!
//! O [`KmsEnclaveSigner`] delega todas as operações de assinatura `ML-DSA-65` a um
//! endpoint KMS/HSM autenticado por mTLS + SPIFFE, mantendo o material privado
//! exclusivamente dentro do hardware/serviço KMS e falhando fechado em qualquer
//! indisponibilidade, timeout ou divergência criptográfica.

use std::io::{BufRead, BufReader, Cursor, Write};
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
/// `arkhe-evidence-service`. Reutiliza uma sessão mTLS bloqueante persistente
/// protegida por mutex, renovando-a automaticamente por ociosidade, tempo de vida
/// ou erro de transporte (compatível com servidores KMS keep-alive e one-shot).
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

    fn is_session_expired(&self, session: &KmsSession, now: Instant) -> bool {
        self.session_config.idle_timeout.is_zero()
            || self.session_config.max_connection_age.is_zero()
            || now.saturating_duration_since(session.last_used) >= self.session_config.idle_timeout
            || now.saturating_duration_since(session.created_at)
                >= self.session_config.max_connection_age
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
            if e.kind() == std::io::ErrorKind::TimedOut {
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
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock
                {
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
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock
                {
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

        let mut line = String::new();
        let n = session.stream.read_line(&mut line).map_err(|e| {
            if e.kind() == std::io::ErrorKind::TimedOut
                || e.kind() == std::io::ErrorKind::WouldBlock
            {
                EvidenceClientError::Timeout(format!(
                    "tempo limite aguardando resposta do KMS `{}`",
                    self.endpoint
                ))
            } else {
                EvidenceClientError::Unavailable(format!(
                    "falha ao ler resposta do KMS `{}`: {e}",
                    self.endpoint
                ))
            }
        })?;
        if n == 0 {
            return Err(EvidenceClientError::Unavailable(format!(
                "KMS `{}` encerrou a conexão sem responder",
                self.endpoint
            )));
        }

        serde_json::from_str::<KmsSignResponse>(line.trim())
            .map_err(|e| EvidenceClientError::Serialization(e.to_string()))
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
        }
    }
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

pub(crate) fn build_mtls_client_config(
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

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| EvidenceClientError::Crypto(format!("erro TLS: {e}")))?
        .with_root_certificates(root_store)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| EvidenceClientError::Crypto(format!("erro mTLS cliente: {e}")))?;

    Ok(Arc::new(tls_config))
}
