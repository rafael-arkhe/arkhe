//! Cliente remoto assíncrono mTLS + SPIFFE/SPIRE para [`EvidentialClient`].

use std::collections::VecDeque;
use std::io::Cursor;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arkhe_core::ArkheHash;
use arkhe_evidence_verify::{
    extract_spiffe_id_from_cert_der, EvidenceVerifyError, MonotonicAnchorState, SpiffeIdentity,
    SpiffeServerCertVerifier, VerifiedReceipt,
};
use async_trait::async_trait;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::TcpStream;
use tokio::sync::{Mutex as TokioMutex, OwnedSemaphorePermit, Semaphore};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::mmr::MmrConsistencyProof;
use crate::types::{
    decode_32, DaemonRequest, DaemonResponse, EvidenceClientError, EvidenceRecord,
    PinnedEnclaveTrust, SignedCheckpoint,
};

/// Número máximo padrão de conexões mTLS simultâneas no pool do cliente evidencial.
pub const DEFAULT_MTLS_POOL_MAX_SIZE: usize = 16;

/// Tempo máximo padrão de ociosidade antes de descartar uma conexão mTLS do pool.
pub const DEFAULT_MTLS_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Tempo máximo padrão de vida de uma conexão mTLS no pool antes de exigir novo handshake SPIFFE.
pub const DEFAULT_MTLS_MAX_CONNECTION_AGE: Duration = Duration::from_secs(240);

/// Limite máximo padrão de bytes aceito por linha NDJSON de resposta RPC (16 MiB).
pub const DEFAULT_MAX_NDJSON_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Configuração do pool limitado de conexões mTLS persistentes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MtlsPoolConfig {
    /// Número máximo de conexões mTLS simultâneas (em uso + ociosas) no pool.
    pub max_pool_size: usize,
    /// Tempo máximo de ociosidade antes de descartar uma conexão do pool.
    pub idle_timeout: Duration,
    /// Tempo de vida máximo de uma conexão mTLS antes de forçar reconexão e nova verificação SPIFFE.
    pub max_connection_age: Duration,
    /// Limite máximo de bytes por linha NDJSON recebida na conexão.
    pub max_line_bytes: usize,
}

impl Default for MtlsPoolConfig {
    fn default() -> Self {
        Self {
            max_pool_size: DEFAULT_MTLS_POOL_MAX_SIZE,
            idle_timeout: DEFAULT_MTLS_POOL_IDLE_TIMEOUT,
            max_connection_age: DEFAULT_MTLS_MAX_CONNECTION_AGE,
            max_line_bytes: DEFAULT_MAX_NDJSON_LINE_BYTES,
        }
    }
}

/// Resultado da leitura limitada de uma linha NDJSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedLineRead {
    /// Fim do fluxo (EOF) sem dados pendentes.
    Eof,
    /// Linha completa lida dentro do limite configurado.
    Line,
    /// Linha excedeu o limite máximo de bytes permitido.
    TooLong,
}

/// Lê uma linha delimitada por `\n` em `buf` sem ultrapassar `max_bytes`.
pub async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<BoundedLineRead> {
    buf.clear();
    let limit = max_bytes.max(1);
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return if buf.is_empty() {
                Ok(BoundedLineRead::Eof)
            } else {
                Ok(BoundedLineRead::Line)
            };
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > limit {
                reader.consume(take);
                return Ok(BoundedLineRead::TooLong);
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(BoundedLineRead::Line);
        }
        let avail_len = available.len();
        if buf.len().saturating_add(avail_len) > limit {
            reader.consume(avail_len);
            return Ok(BoundedLineRead::TooLong);
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }
}

/// Interface append-only usada pelos runtimes operacionais (`AgiCoordinator`,
/// `EvidenceBus`, verificadores de grafo).
///
/// Nenhum carimbo de tempo do host operacional é aceito: o enclave evidencial
/// atribui carimbos estritamente monotônicos no momento do recebimento.
#[async_trait]
pub trait EvidentialClient: Send + Sync {
    /// Anexa `payload` ao log evidencial remoto e retorna o recibo criptograficamente verificado e selado.
    async fn append(&self, payload: Vec<u8>) -> Result<VerifiedReceipt, EvidenceClientError>;
    /// Retorna a quantidade de registros no log.
    async fn len(&self) -> Result<usize, EvidenceClientError>;
    /// Retorna `true` quando não há registros.
    async fn is_empty(&self) -> Result<bool, EvidenceClientError> {
        Ok(self.len().await? == 0)
    }
    /// Retorna o registro no índice especificado.
    async fn record_at(&self, index: u64) -> Result<Option<EvidenceRecord>, EvidenceClientError>;
    /// Retorna todos os registros do log.
    async fn all_records(&self) -> Result<Vec<EvidenceRecord>, EvidenceClientError>;
    /// Retorna o hash do último registro da cadeia.
    async fn latest_hash(&self) -> Result<ArkheHash, EvidenceClientError>;
    /// Retorna o último checkpoint assinado e coassinado.
    async fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidenceClientError>;
    /// Retorna uma prova de consistência MMR entre `first_size` e `second_size`.
    async fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<MmrConsistencyProof, EvidenceClientError>;
    /// Retorna a chave pública `ML-DSA-65` do enclave.
    async fn public_key_hex(&self) -> Result<String, EvidenceClientError>;
}

/// Cliente auxiliar que sempre falha fechado com [`EvidenceClientError::Unavailable`].
#[derive(Debug, Clone)]
pub struct FailClosedClient {
    reason: String,
}

impl FailClosedClient {
    /// Cria um cliente que sempre falha fechado com `reason`.
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

#[async_trait]
impl EvidentialClient for FailClosedClient {
    async fn append(&self, _payload: Vec<u8>) -> Result<VerifiedReceipt, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
    async fn len(&self) -> Result<usize, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
    async fn record_at(&self, _index: u64) -> Result<Option<EvidenceRecord>, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
    async fn all_records(&self) -> Result<Vec<EvidenceRecord>, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
    async fn latest_hash(&self) -> Result<ArkheHash, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
    async fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
    async fn consistency_proof(
        &self,
        _first_size: u64,
        _second_size: u64,
    ) -> Result<MmrConsistencyProof, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
    async fn public_key_hex(&self) -> Result<String, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
}

/// Configuração mTLS + SPIFFE/SPIRE e confiança fixada para [`MtlsEvidentialClient`].
#[derive(Debug, Clone)]
pub struct MtlsClientConfig {
    /// Endereço `host:porta` do serviço evidencial remoto.
    pub endpoint: String,
    /// Nome DNS/SNI TLS do servidor remoto.
    pub server_name: String,
    /// Identidade SPIFFE desta carga de trabalho operacional.
    pub workload_spiffe_id: SpiffeIdentity,
    /// Identidade SPIFFE esperada do serviço evidencial no enclave TEE.
    pub expected_server_spiffe_id: SpiffeIdentity,
    /// Certificado PEM da carga de trabalho (SVID X.509 emitido pelo SPIRE).
    pub client_cert_pem: Vec<u8>,
    /// Chave privada PEM da carga de trabalho.
    pub client_key_pem: Vec<u8>,
    /// Pacote CA PEM da raiz de confiança SPIRE.
    pub ca_bundle_pem: Vec<u8>,
    /// Política de confiança fixada (atestação TEE + chave `ML-DSA-65` + quórum de testemunhas).
    pub pinned_trust: PinnedEnclaveTrust,
    /// Limite máximo de tempo para conexão e handshake TLS.
    pub connect_timeout: Duration,
    /// Limite máximo de tempo para cada requisição RPC.
    pub rpc_timeout: Duration,
}

struct PooledTlsConn {
    stream: TokioBufReader<TlsStream<TcpStream>>,
    created_at: Instant,
    last_used: Instant,
}

/// Cliente remoto mTLS autenticado por certificados SPIFFE/SPIRE.
///
/// Valida a identidade SPIFFE X.509-SVID do servidor durante o handshake TLS,
/// reutiliza conexões NDJSON persistentes em um pool limitado, constrói
/// [`VerifiedReceipt`] via [`arkhe_evidence_verify`] e mantém estado monotônico
/// de âncora ([`MonotonicAnchorState`]) contra replay e rollback.
pub struct MtlsEvidentialClient {
    endpoint: String,
    server_name: ServerName<'static>,
    pinned_trust: PinnedEnclaveTrust,
    connector: TlsConnector,
    connect_timeout: Duration,
    rpc_timeout: Duration,
    pool_config: MtlsPoolConfig,
    pool_permits: Arc<Semaphore>,
    idle_conns: TokioMutex<VecDeque<PooledTlsConn>>,
    dial_count: AtomicU64,
    reuse_count: AtomicU64,
    anchor_state: MonotonicAnchorState,
    verify_consistency_on_advance: bool,
}

impl MtlsEvidentialClient {
    /// Constrói um cliente mTLS com política padrão de pool de conexões persistentes
    /// ([`MtlsPoolConfig::default`]), validando o certificado SVID SPIFFE local,
    /// a raiz CA configurada e instalando [`SpiffeServerCertVerifier`] no handshake TLS.
    pub fn new(cfg: MtlsClientConfig) -> Result<Self, EvidenceClientError> {
        Self::with_pool_config(cfg, MtlsPoolConfig::default())
    }

    /// Constrói um cliente mTLS com configuração explícita do pool de conexões persistentes.
    pub fn with_pool_config(
        cfg: MtlsClientConfig,
        pool_config: MtlsPoolConfig,
    ) -> Result<Self, EvidenceClientError> {
        let mut root_store = RootCertStore::empty();
        let mut ca_cursor = Cursor::new(&cfg.ca_bundle_pem);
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

        let mut cert_cursor = Cursor::new(&cfg.client_cert_pem);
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

        let local_spiffe_id = extract_spiffe_id_from_cert_der(client_certs[0].as_ref())?;
        if local_spiffe_id != cfg.workload_spiffe_id {
            return Err(EvidenceClientError::SpiffeIdentityMismatch(format!(
                "certificado local contém SPIFFE ID `{}` divergente do esperado `{}`",
                local_spiffe_id.as_str(),
                cfg.workload_spiffe_id.as_str()
            )));
        }

        let mut key_cursor = Cursor::new(&cfg.client_key_pem);
        let client_key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_cursor)
            .map_err(|e| {
                EvidenceClientError::Crypto(format!("chave privada cliente PEM inválida: {e}"))
            })?
            .ok_or_else(|| {
                EvidenceClientError::Crypto("chave privada cliente ausente no PEM".to_string())
            })?;

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let webpki_verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(root_store),
            Arc::clone(&provider),
        )
        .build()
        .map_err(|e| {
            EvidenceClientError::Crypto(format!("erro ao construir verificador WebPKI: {e}"))
        })?;
        let spiffe_verifier = Arc::new(SpiffeServerCertVerifier::new(
            webpki_verifier,
            cfg.expected_server_spiffe_id,
        ));

        let tls_config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| EvidenceClientError::Crypto(format!("erro TLS: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(spiffe_verifier)
            .with_client_auth_cert(client_certs, client_key)
            .map_err(|e| EvidenceClientError::Crypto(format!("erro mTLS cliente: {e}")))?;

        let server_name = ServerName::try_from(cfg.server_name.clone())
            .map_err(|e| EvidenceClientError::Crypto(format!("SNI inválido: {e}")))?;

        let max_pool_size = pool_config.max_pool_size.max(1);
        let normalized_pool = MtlsPoolConfig {
            max_pool_size,
            ..pool_config
        };

        Ok(Self {
            endpoint: cfg.endpoint,
            server_name,
            pinned_trust: cfg.pinned_trust,
            connector: TlsConnector::from(Arc::new(tls_config)),
            connect_timeout: cfg.connect_timeout,
            rpc_timeout: cfg.rpc_timeout,
            pool_config: normalized_pool,
            pool_permits: Arc::new(Semaphore::new(max_pool_size)),
            idle_conns: TokioMutex::new(VecDeque::with_capacity(max_pool_size)),
            dial_count: AtomicU64::new(0),
            reuse_count: AtomicU64::new(0),
            anchor_state: MonotonicAnchorState::new(),
            verify_consistency_on_advance: false,
        })
    }

    /// Habilita ou desabilita a verificação automática de `MmrConsistencyProof`
    /// sempre que `tree_size` avançar entre chamadas `append`.
    pub fn with_consistency_verification(mut self, enabled: bool) -> Self {
        self.verify_consistency_on_advance = enabled;
        self
    }

    /// Retorna a política de confiança fixada do enclave.
    pub fn pinned_trust(&self) -> &PinnedEnclaveTrust {
        &self.pinned_trust
    }

    /// Retorna referência ao estado monotônico de âncora deste cliente.
    pub fn anchor_state(&self) -> &MonotonicAnchorState {
        &self.anchor_state
    }

    /// Retorna o total acumulado de conexões TCP + handshakes mTLS estabelecidos.
    pub fn connection_dials(&self) -> u64 {
        self.dial_count.load(Ordering::Relaxed)
    }

    /// Retorna o total acumulado de chamadas RPC atendidas em conexões reutilizadas do pool.
    pub fn connection_reuses(&self) -> u64 {
        self.reuse_count.load(Ordering::Relaxed)
    }

    async fn dial_connection(&self) -> Result<PooledTlsConn, EvidenceClientError> {
        let tcp = tokio::time::timeout(self.connect_timeout, TcpStream::connect(&self.endpoint))
            .await
            .map_err(|_| {
                EvidenceClientError::Timeout(format!(
                    "tempo limite ao conectar a `{}`",
                    self.endpoint
                ))
            })?
            .map_err(|e| {
                EvidenceClientError::Unavailable(format!(
                    "não foi possível conectar ao serviço evidencial `{}`: {e}",
                    self.endpoint
                ))
            })?;
        let _ = tcp.set_nodelay(true);

        let tls_stream = tokio::time::timeout(
            self.connect_timeout,
            self.connector.connect(self.server_name.clone(), tcp),
        )
        .await
        .map_err(|_| {
            EvidenceClientError::Timeout(format!(
                "tempo limite no handshake mTLS com `{}`",
                self.endpoint
            ))
        })?
        .map_err(map_tls_handshake_error)?;

        self.dial_count.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        Ok(PooledTlsConn {
            stream: TokioBufReader::new(tls_stream),
            created_at: now,
            last_used: now,
        })
    }

    fn is_conn_expired(&self, conn: &PooledTlsConn, now: Instant) -> bool {
        now.saturating_duration_since(conn.last_used) >= self.pool_config.idle_timeout
            || now.saturating_duration_since(conn.created_at) >= self.pool_config.max_connection_age
    }

    async fn acquire_permit(&self) -> Result<OwnedSemaphorePermit, EvidenceClientError> {
        tokio::time::timeout(
            self.connect_timeout,
            Arc::clone(&self.pool_permits).acquire_owned(),
        )
        .await
        .map_err(|_| {
            EvidenceClientError::Timeout(format!(
                "tempo limite aguardando conexão disponível no pool mTLS para `{}`",
                self.endpoint
            ))
        })?
        .map_err(|_| {
            EvidenceClientError::Unavailable(
                "pool mTLS do cliente evidencial encerrado".to_string(),
            )
        })
    }

    async fn checkout_idle(&self) -> Option<PooledTlsConn> {
        let now = Instant::now();
        let mut guard = self.idle_conns.lock().await;
        while let Some(conn) = guard.pop_back() {
            if !self.is_conn_expired(&conn, now) {
                return Some(conn);
            }
        }
        None
    }

    async fn return_conn(&self, mut conn: PooledTlsConn) {
        let now = Instant::now();
        if self.pool_config.idle_timeout.is_zero()
            || self.pool_config.max_connection_age.is_zero()
            || now.saturating_duration_since(conn.created_at) >= self.pool_config.max_connection_age
        {
            return;
        }
        conn.last_used = now;
        let mut guard = self.idle_conns.lock().await;
        if guard.len() < self.pool_config.max_pool_size {
            guard.push_back(conn);
        }
    }

    async fn exchange_on_conn(
        &self,
        conn: &mut PooledTlsConn,
        payload: &[u8],
    ) -> Result<DaemonResponse, EvidenceClientError> {
        let max_line_bytes = self.pool_config.max_line_bytes;
        let rpc_fut = async {
            conn.stream
                .write_all(payload)
                .await
                .map_err(|e| EvidenceClientError::Unavailable(e.to_string()))?;
            conn.stream
                .flush()
                .await
                .map_err(|e| EvidenceClientError::Unavailable(e.to_string()))?;

            let mut buf = Vec::new();
            match read_bounded_line(&mut conn.stream, &mut buf, max_line_bytes)
                .await
                .map_err(|e| EvidenceClientError::Unavailable(e.to_string()))?
            {
                BoundedLineRead::Eof => Err(EvidenceClientError::Unavailable(
                    "serviço evidencial encerrou a conexão sem resposta".to_string(),
                )),
                BoundedLineRead::TooLong => Err(EvidenceClientError::Serialization(
                    "resposta NDJSON do serviço evidencial excedeu o limite máximo de bytes"
                        .to_string(),
                )),
                BoundedLineRead::Line => {
                    let line = std::str::from_utf8(&buf)
                        .map_err(|e| EvidenceClientError::Serialization(e.to_string()))?;
                    serde_json::from_str::<DaemonResponse>(line.trim())
                        .map_err(|e| EvidenceClientError::Serialization(e.to_string()))
                }
            }
        };

        tokio::time::timeout(self.rpc_timeout, rpc_fut)
            .await
            .map_err(|_| {
                EvidenceClientError::Timeout(format!(
                    "tempo limite excedido aguardando resposta RPC de `{}`",
                    self.endpoint
                ))
            })?
    }

    async fn rpc(&self, req: DaemonRequest) -> Result<DaemonResponse, EvidenceClientError> {
        let idempotent = is_idempotent_request(&req);
        let mut payload = serde_json::to_string(&req)
            .map_err(|e| EvidenceClientError::Serialization(e.to_string()))?;
        payload.push('\n');

        let _permit = self.acquire_permit().await?;

        let (mut conn, reused) = match self.checkout_idle().await {
            Some(c) => {
                self.reuse_count.fetch_add(1, Ordering::Relaxed);
                (c, true)
            }
            None => (self.dial_connection().await?, false),
        };

        match self.exchange_on_conn(&mut conn, payload.as_bytes()).await {
            Ok(resp) => {
                self.return_conn(conn).await;
                Ok(resp)
            }
            Err(err) => {
                // Descarta a conexão com erro em vez de devolvê-la ao pool.
                drop(conn);
                let retryable = reused
                    && idempotent
                    && matches!(
                        err,
                        EvidenceClientError::Unavailable(_) | EvidenceClientError::Io(_)
                    );
                if retryable {
                    let mut fresh = self.dial_connection().await?;
                    match self.exchange_on_conn(&mut fresh, payload.as_bytes()).await {
                        Ok(resp) => {
                            self.return_conn(fresh).await;
                            Ok(resp)
                        }
                        Err(retry_err) => {
                            drop(fresh);
                            Err(retry_err)
                        }
                    }
                } else {
                    Err(err)
                }
            }
        }
    }
}

fn is_idempotent_request(req: &DaemonRequest) -> bool {
    !matches!(req, DaemonRequest::Append { .. })
}

fn map_tls_handshake_error(err: std::io::Error) -> EvidenceClientError {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(&err);
    while let Some(e) = cur {
        if let Some(verify_err) = e.downcast_ref::<EvidenceVerifyError>() {
            if matches!(verify_err, EvidenceVerifyError::SpiffeIdentityMismatch(_)) {
                return EvidenceClientError::SpiffeIdentityMismatch(verify_err.to_string());
            }
        }
        if let Some(rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other))) =
            e.downcast_ref::<rustls::Error>()
        {
            if let Some(verify_err) = other.0.downcast_ref::<EvidenceVerifyError>() {
                if matches!(verify_err, EvidenceVerifyError::SpiffeIdentityMismatch(_)) {
                    return EvidenceClientError::SpiffeIdentityMismatch(verify_err.to_string());
                }
            }
        }
        cur = e.source();
    }
    EvidenceClientError::Unavailable(format!("falha no handshake mTLS: {err}"))
}

#[async_trait]
impl EvidentialClient for MtlsEvidentialClient {
    async fn append(&self, payload: Vec<u8>) -> Result<VerifiedReceipt, EvidenceClientError> {
        let snapshot = self.anchor_state.snapshot();
        match self
            .rpc(DaemonRequest::Append {
                payload: payload.clone(),
            })
            .await?
        {
            DaemonResponse::Receipt(receipt) => {
                let verified = VerifiedReceipt::verify(*receipt, &payload, &self.pinned_trust)?;
                let consistency_proof = if self.verify_consistency_on_advance
                    && snapshot.tree_size > 0
                    && verified.checkpoint.tree_size > snapshot.tree_size
                {
                    Some(
                        self.consistency_proof(snapshot.tree_size, verified.checkpoint.tree_size)
                            .await?,
                    )
                } else {
                    None
                };
                self.anchor_state.observe_receipt(
                    snapshot,
                    &verified,
                    consistency_proof.as_ref(),
                )?;
                Ok(verified)
            }
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "resposta inesperada para Append".to_string(),
            )),
        }
    }

    async fn len(&self) -> Result<usize, EvidenceClientError> {
        match self.rpc(DaemonRequest::Len).await? {
            DaemonResponse::Len(n) => Ok(n),
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "resposta inesperada para Len".to_string(),
            )),
        }
    }

    async fn record_at(&self, index: u64) -> Result<Option<EvidenceRecord>, EvidenceClientError> {
        match self.rpc(DaemonRequest::RecordAt { index }).await? {
            DaemonResponse::Record(r) => Ok(r),
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "resposta inesperada para RecordAt".to_string(),
            )),
        }
    }

    async fn all_records(&self) -> Result<Vec<EvidenceRecord>, EvidenceClientError> {
        match self.rpc(DaemonRequest::AllRecords).await? {
            DaemonResponse::Records(r) => Ok(r),
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "resposta inesperada para AllRecords".to_string(),
            )),
        }
    }

    async fn latest_hash(&self) -> Result<ArkheHash, EvidenceClientError> {
        match self.rpc(DaemonRequest::LatestHash).await? {
            DaemonResponse::Hash(h) => decode_32(&h),
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "resposta inesperada para LatestHash".to_string(),
            )),
        }
    }

    async fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidenceClientError> {
        let snapshot = self.anchor_state.snapshot();
        match self.rpc(DaemonRequest::LatestCheckpoint).await? {
            DaemonResponse::Checkpoint(Some(cp)) => {
                cp.verify_pinned(&self.pinned_trust)?;
                self.anchor_state
                    .observe_readonly_checkpoint_with_snapshot(snapshot, &cp)?;
                Ok(Some(cp))
            }
            DaemonResponse::Checkpoint(None) => Ok(None),
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "resposta inesperada para LatestCheckpoint".to_string(),
            )),
        }
    }

    async fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<MmrConsistencyProof, EvidenceClientError> {
        match self
            .rpc(DaemonRequest::ConsistencyProof {
                first_size,
                second_size,
            })
            .await?
        {
            DaemonResponse::ConsistencyProof(p) => Ok(p),
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "resposta inesperada para ConsistencyProof".to_string(),
            )),
        }
    }

    async fn public_key_hex(&self) -> Result<String, EvidenceClientError> {
        match self.rpc(DaemonRequest::PublicKeyHex).await? {
            DaemonResponse::PublicKeyHex(pk) => {
                if pk != self.pinned_trust.pinned_public_key_hex {
                    return Err(EvidenceClientError::Crypto(
                        "chave pública remota diverge da chave fixada do enclave".to_string(),
                    ));
                }
                Ok(pk)
            }
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "resposta inesperada para PublicKeyHex".to_string(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simulator::LocalDevSimulatorClient;
    use crate::types::EvidentialReceipt;

    async fn sample_receipt() -> (Vec<u8>, EvidentialReceipt, PinnedEnclaveTrust) {
        let sim = LocalDevSimulatorClient::new();
        let _ = sim.append(b"first-entry".to_vec()).await.expect("append 1");
        let payload = b"second-entry-payload".to_vec();
        let verified = sim.append(payload.clone()).await.expect("append 2");
        (payload, verified.into_inner(), sim.pinned_trust().clone())
    }

    #[tokio::test]
    async fn accepts_valid_append_receipt() {
        let (payload, receipt, trust) = sample_receipt().await;
        assert!(VerifiedReceipt::verify(receipt, &payload, &trust).is_ok());
    }

    #[tokio::test]
    async fn rejects_tampered_payload() {
        let (_payload, receipt, trust) = sample_receipt().await;
        assert!(matches!(
            VerifiedReceipt::verify(receipt, b"different-submitted-payload", &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));
    }

    #[tokio::test]
    async fn rejects_mutated_record_hashes() {
        let (payload, mut receipt, trust) = sample_receipt().await;
        receipt.record.hash[0] ^= 0xFF;
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::Chain(_))
        ));

        let (payload, mut receipt, trust) = sample_receipt().await;
        receipt.record.record_hash[0] ^= 0xFF;
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::Chain(_))
        ));
    }

    #[tokio::test]
    async fn rejects_mismatched_checkpoint_metadata() {
        let (payload, mut receipt, trust) = sample_receipt().await;
        receipt.tree_size += 1;
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));

        let (payload, mut receipt, trust) = sample_receipt().await;
        receipt.mmr_root_hex = "00".repeat(32);
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));

        let (payload, mut receipt, trust) = sample_receipt().await;
        receipt.inclusion_proof.leaf_index = 0;
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));

        let (payload, mut receipt, trust) = sample_receipt().await;
        receipt.inclusion_proof.total_leaves += 1;
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));

        let (payload, mut receipt, trust) = sample_receipt().await;
        receipt.leaf_digest_hex = "ff".repeat(32);
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));

        let (payload, mut receipt, trust) = sample_receipt().await;
        receipt.mmr_profile = "AKG-MMR-v1".to_string();
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));
    }

    #[tokio::test]
    async fn rejects_invalid_inclusion_proof() {
        let (payload, mut receipt, trust) = sample_receipt().await;
        assert!(!receipt.inclusion_proof.hashes.is_empty());
        receipt.inclusion_proof.hashes[0][0] ^= 0x01;
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));
    }
}
