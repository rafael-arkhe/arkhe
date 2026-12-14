//! Contratos Protobuf, conversões sem perda e transporte gRPC HTTP/2 sobre mTLS + SPIFFE.

use std::io::Cursor;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use arkhe_evidence_verify::{
    extract_spiffe_id_from_cert_der, EvidenceVerifyError, InclusionProof, MmrConsistencyProof,
    SpiffeIdentity, SpiffeServerCertVerifier,
};
use hyper_util::rt::TokioIo;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tonic::transport::{Channel, Endpoint, Uri};
use tonic::{Code, Status};
use tower::service_fn;

use crate::types::{
    DaemonRequest, DaemonResponse, EvidenceClientError, EvidenceRecord, EvidentialReceipt,
    SignedCheckpoint, TeeAttestationEvidence, TeePlatform, WitnessCosignature,
};

/// Código Protobuf e gRPC gerado a partir de `proto/arkhe/evidence/v1/evidence.proto`.
#[allow(missing_docs, clippy::all)]
pub mod pb {
    tonic::include_proto!("arkhe.evidence.v1");
}

/// Limite máximo padrão de mensagem gRPC (64 MiB) para comportar consultas de log extensas.
pub const DEFAULT_GRPC_MAX_MESSAGE_SIZE: usize = 64 * 1024 * 1024;

/// Intervalo padrão de pings HTTP/2 keep-alive.
pub const DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Tempo limite padrão aguardando ACK de ping HTTP/2 keep-alive.
pub const DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Tempo limite padrão de inatividade antes de reciclar um canal HTTP/2 ocioso.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Idade máxima padrão de uma conexão mTLS HTTP/2 para limitar o tempo de vida do SVID.
pub const DEFAULT_MAX_CONNECTION_AGE: Duration = Duration::from_secs(1800);

/// Configuração de ciclo de vida e keep-alive HTTP/2 para transporte gRPC sobre mTLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrpcTransportConfig {
    /// Intervalo entre pings HTTP/2 keep-alive.
    pub http2_keep_alive_interval: Duration,
    /// Tempo limite de resposta para pings HTTP/2 keep-alive.
    pub http2_keep_alive_timeout: Duration,
    /// Tempo limite opcional de ociosidade antes de reciclar/encerrar uma conexão HTTP/2.
    pub idle_timeout: Option<Duration>,
    /// Idade máxima opcional de uma conexão mTLS para forçar renovação periódica de SVID.
    pub max_connection_age: Option<Duration>,
}

impl Default for GrpcTransportConfig {
    fn default() -> Self {
        Self {
            http2_keep_alive_interval: DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL,
            http2_keep_alive_timeout: DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT,
            idle_timeout: Some(DEFAULT_IDLE_TIMEOUT),
            max_connection_age: Some(DEFAULT_MAX_CONNECTION_AGE),
        }
    }
}

/// Erro interno propagado pelo conector mTLS customizado para preservar o mapeamento exato
/// em [`EvidenceClientError`] através do transporte `tonic`/`hyper`.
#[derive(Debug, thiserror::Error)]
pub enum TransportConnectError {
    /// Tempo limite excedido na discagem TCP ou handshake mTLS.
    #[error("{0}")]
    Timeout(String),
    /// Identidade SPIFFE divergente ou ausente no certificado do par.
    #[error("{0}")]
    SpiffeIdentityMismatch(String),
    /// Falha de conectividade ou handshake TLS genérica.
    #[error("{0}")]
    Unavailable(String),
}

/// Constrói `rustls::ClientConfig` com mTLS, ALPN `h2` e verificação SPIFFE via
/// [`SpiffeServerCertVerifier`] executada durante o handshake TLS.
pub fn build_spiffe_tls_client_config(
    ca_bundle_pem: &[u8],
    client_cert_pem: &[u8],
    client_key_pem: &[u8],
    workload_spiffe_id: &SpiffeIdentity,
    expected_server_spiffe_id: SpiffeIdentity,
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

    let local_spiffe_id = extract_spiffe_id_from_cert_der(client_certs[0].as_ref())?;
    if local_spiffe_id != *workload_spiffe_id {
        return Err(EvidenceClientError::SpiffeIdentityMismatch(format!(
            "certificado local contém SPIFFE ID `{}` divergente do esperado `{}`",
            local_spiffe_id.as_str(),
            workload_spiffe_id.as_str()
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
    let webpki_verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(root_store), Arc::clone(&provider))
            .build()
            .map_err(|e| {
                EvidenceClientError::Crypto(format!("erro ao construir verificador WebPKI: {e}"))
            })?;
    let spiffe_verifier = Arc::new(SpiffeServerCertVerifier::new(
        webpki_verifier,
        expected_server_spiffe_id,
    ));

    let mut tls_config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| EvidenceClientError::Crypto(format!("erro TLS: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(spiffe_verifier)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| EvidenceClientError::Crypto(format!("erro mTLS cliente: {e}")))?;

    // Negocia HTTP/2 explicitamente via ALPN para multiplexação gRPC.
    tls_config.alpn_protocols = vec![b"h2".to_vec()];

    Ok(Arc::new(tls_config))
}

struct ManagedChannel {
    channel: Channel,
    created_at: Instant,
    last_used_offset_ms: AtomicU64,
}

impl ManagedChannel {
    fn new(channel: Channel) -> Self {
        Self {
            channel,
            created_at: Instant::now(),
            last_used_offset_ms: AtomicU64::new(0),
        }
    }

    fn is_expired(&self, cfg: &GrpcTransportConfig) -> bool {
        let now_offset_ms = self.created_at.elapsed().as_millis() as u64;
        if let Some(max_age) = cfg.max_connection_age {
            if self.created_at.elapsed() >= max_age {
                return true;
            }
        }
        if let Some(idle_timeout) = cfg.idle_timeout {
            let last_used = self.last_used_offset_ms.load(Ordering::Relaxed);
            if now_offset_ms.saturating_sub(last_used) >= idle_timeout.as_millis() as u64 {
                return true;
            }
        }
        false
    }

    fn touch(&self) {
        let now_offset_ms = self.created_at.elapsed().as_millis() as u64;
        self.last_used_offset_ms
            .store(now_offset_ms, Ordering::Relaxed);
    }
}

/// Gerenciador de canal persistente `tonic::transport::Channel` sobre mTLS + SPIFFE
/// com multiplexação HTTP/2, keep-alive e rotação por idade máxima/ociosidade.
pub struct SpiffeMtlsChannelManager {
    endpoint: String,
    server_name: ServerName<'static>,
    connector: TlsConnector,
    connect_timeout: Duration,
    rpc_timeout: Duration,
    transport_config: GrpcTransportConfig,
    state: RwLock<ManagedChannel>,
}

impl SpiffeMtlsChannelManager {
    /// Cria um gerenciador de canal HTTP/2 mTLS autenticado por SPIFFE.
    pub fn new(
        endpoint: String,
        server_name: ServerName<'static>,
        tls_config: Arc<ClientConfig>,
        connect_timeout: Duration,
        rpc_timeout: Duration,
        transport_config: GrpcTransportConfig,
    ) -> Result<Self, EvidenceClientError> {
        let connector = TlsConnector::from(tls_config);
        let channel = Self::build_lazy_channel(
            &endpoint,
            &server_name,
            &connector,
            connect_timeout,
            rpc_timeout,
            transport_config,
        )?;
        Ok(Self {
            endpoint,
            server_name,
            connector,
            connect_timeout,
            rpc_timeout,
            transport_config,
            state: RwLock::new(ManagedChannel::new(channel)),
        })
    }

    /// Retorna o canal HTTP/2 persistente compartilhado, rotacionando-o automaticamente
    /// caso `max_connection_age` ou `idle_timeout` tenha expirado.
    pub fn channel(&self) -> Result<Channel, EvidenceClientError> {
        {
            let guard = self.state.read().map_err(|_| {
                EvidenceClientError::Unavailable("estado do canal gRPC corrompido".to_string())
            })?;
            if !guard.is_expired(&self.transport_config) {
                guard.touch();
                return Ok(guard.channel.clone());
            }
        }

        let mut guard = self.state.write().map_err(|_| {
            EvidenceClientError::Unavailable("estado do canal gRPC corrompido".to_string())
        })?;
        if guard.is_expired(&self.transport_config) {
            let fresh = Self::build_lazy_channel(
                &self.endpoint,
                &self.server_name,
                &self.connector,
                self.connect_timeout,
                self.rpc_timeout,
                self.transport_config,
            )?;
            *guard = ManagedChannel::new(fresh);
        } else {
            guard.touch();
        }
        Ok(guard.channel.clone())
    }

    fn build_lazy_channel(
        endpoint: &str,
        server_name: &ServerName<'static>,
        connector: &TlsConnector,
        connect_timeout: Duration,
        rpc_timeout: Duration,
        transport_config: GrpcTransportConfig,
    ) -> Result<Channel, EvidenceClientError> {
        let dial_addr = endpoint
            .strip_prefix("https://")
            .or_else(|| endpoint.strip_prefix("http://"))
            .unwrap_or(endpoint)
            .to_string();
        // O esquema `http://` evita que o `tonic` tente ativar sua camada TLS embutida;
        // toda a criptografia mTLS + verificação SPIFFE é executada pelo conector `tokio-rustls` abaixo.
        let uri_str = format!("http://{dial_addr}");
        let ep = Endpoint::from_shared(uri_str)
            .map_err(|e| EvidenceClientError::Unavailable(format!("endpoint gRPC inválido: {e}")))?
            .connect_timeout(connect_timeout)
            .timeout(rpc_timeout)
            .http2_keep_alive_interval(transport_config.http2_keep_alive_interval)
            .keep_alive_timeout(transport_config.http2_keep_alive_timeout)
            .keep_alive_while_idle(true)
            .tcp_nodelay(true);
        let tls_connector = connector.clone();
        let tls_server_name = server_name.clone();

        let channel = ep.connect_with_connector_lazy(service_fn(move |_: Uri| {
            let addr = dial_addr.clone();
            let tls_connector = tls_connector.clone();
            let tls_server_name = tls_server_name.clone();
            async move {
                let tcp = tokio::time::timeout(connect_timeout, TcpStream::connect(&addr))
                    .await
                    .map_err(|_| {
                        TransportConnectError::Timeout(format!(
                            "tempo limite ao conectar a `{addr}`"
                        ))
                    })?
                    .map_err(|e| {
                        TransportConnectError::Unavailable(format!(
                            "não foi possível conectar ao endpoint `{addr}`: {e}"
                        ))
                    })?;
                let _ = tcp.set_nodelay(true);

                let tls_stream = tokio::time::timeout(
                    connect_timeout,
                    tls_connector.connect(tls_server_name, tcp),
                )
                .await
                .map_err(|_| {
                    TransportConnectError::Timeout(format!(
                        "tempo limite no handshake mTLS com `{addr}`"
                    ))
                })?
                .map_err(|e| classify_tls_io_error(e, &addr))?;

                Ok::<_, TransportConnectError>(TokioIo::new(tls_stream))
            }
        }));

        Ok(channel)
    }
}

fn classify_tls_io_error(err: std::io::Error, addr: &str) -> TransportConnectError {
    if let Some(inner) = err.get_ref() {
        if let Some(spiffe_msg) = find_spiffe_mismatch_in_chain(inner) {
            return TransportConnectError::SpiffeIdentityMismatch(spiffe_msg);
        }
    }
    if let Some(spiffe_msg) = find_spiffe_mismatch_in_chain(&err) {
        return TransportConnectError::SpiffeIdentityMismatch(spiffe_msg);
    }
    let rendered = err.to_string();
    if rendered.contains("SpiffeIdentityMismatch") || rendered.contains("SPIFFE ID") {
        return TransportConnectError::SpiffeIdentityMismatch(rendered);
    }
    TransportConnectError::Unavailable(format!("falha no handshake mTLS com `{addr}`: {rendered}"))
}

fn find_spiffe_mismatch_in_chain(err: &(dyn std::error::Error + 'static)) -> Option<String> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(EvidenceClientError::SpiffeIdentityMismatch(msg)) =
            e.downcast_ref::<EvidenceClientError>()
        {
            return Some(msg.clone());
        }
        if let Some(verify_err) = e.downcast_ref::<EvidenceVerifyError>() {
            if matches!(verify_err, EvidenceVerifyError::SpiffeIdentityMismatch(_)) {
                return Some(verify_err.to_string());
            }
        }
        if let Some(rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other))) =
            e.downcast_ref::<rustls::Error>()
        {
            if let Some(EvidenceClientError::SpiffeIdentityMismatch(msg)) =
                other.0.downcast_ref::<EvidenceClientError>()
            {
                return Some(msg.clone());
            }
            if let Some(verify_err) = other.0.downcast_ref::<EvidenceVerifyError>() {
                if matches!(verify_err, EvidenceVerifyError::SpiffeIdentityMismatch(_)) {
                    return Some(verify_err.to_string());
                }
            }
            let rendered = other.0.to_string();
            if rendered.contains("SPIFFE") {
                return Some(rendered);
            }
        }
        cur = e.source();
    }
    None
}

/// Mapeia um erro [`tonic::Status`] para [`EvidenceClientError`] preservando exatamente
/// erros de identidade SPIFFE, timeouts, rejeições de domínio e indisponibilidade.
pub fn map_tonic_status(status: Status, endpoint: &str) -> EvidenceClientError {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(&status);
    while let Some(e) = cur {
        if let Some(connect_err) = e.downcast_ref::<TransportConnectError>() {
            return match connect_err {
                TransportConnectError::Timeout(m) => EvidenceClientError::Timeout(m.clone()),
                TransportConnectError::SpiffeIdentityMismatch(m) => {
                    EvidenceClientError::SpiffeIdentityMismatch(m.clone())
                }
                TransportConnectError::Unavailable(m) => {
                    EvidenceClientError::Unavailable(m.clone())
                }
            };
        }
        if let Some(spiffe_msg) = find_spiffe_mismatch_in_chain(e) {
            return EvidenceClientError::SpiffeIdentityMismatch(spiffe_msg);
        }
        cur = e.source();
    }

    match status.code() {
        Code::FailedPrecondition | Code::InvalidArgument => {
            EvidenceClientError::Rejected(status.message().to_string())
        }
        Code::PermissionDenied | Code::Unauthenticated => {
            EvidenceClientError::SpiffeIdentityMismatch(status.message().to_string())
        }
        Code::DeadlineExceeded => EvidenceClientError::Timeout(format!(
            "tempo limite excedido aguardando resposta RPC de `{endpoint}`: {}",
            status.message()
        )),
        _ => {
            let msg = status.message();
            if msg.contains("tempo limite") || msg.to_ascii_lowercase().contains("timed out") {
                EvidenceClientError::Timeout(format!(
                    "tempo limite excedido na comunicação com `{endpoint}`: {msg}"
                ))
            } else {
                EvidenceClientError::Unavailable(format!(
                    "falha no transporte gRPC com `{endpoint}` ({}): {msg}",
                    status.code()
                ))
            }
        }
    }
}

// ============================================================================
// Conversões sem perda entre tipos de domínio e mensagens Protobuf
// ============================================================================

fn bytes_to_array_32(bytes: &[u8], field: &str) -> Result<[u8; 32], EvidenceClientError> {
    bytes.try_into().map_err(|_| {
        EvidenceClientError::Serialization(format!(
            "campo protobuf `{field}` esperava exatamente 32 bytes, obtido {}",
            bytes.len()
        ))
    })
}

impl From<TeePlatform> for pb::TeePlatform {
    fn from(value: TeePlatform) -> Self {
        match value {
            TeePlatform::AwsNitroEnclave => pb::TeePlatform::AwsNitroEnclave,
            TeePlatform::IntelTdx => pb::TeePlatform::IntelTdx,
            TeePlatform::AmdSevSnp => pb::TeePlatform::Unspecified,
            TeePlatform::HsmKms => pb::TeePlatform::HsmKms,
            TeePlatform::Simulated => pb::TeePlatform::Simulated,
        }
    }
}

/// Converte código inteiro protobuf de `TeePlatform` para o tipo de domínio [`TeePlatform`].
pub fn tee_platform_from_proto(value: i32) -> Result<TeePlatform, EvidenceClientError> {
    match pb::TeePlatform::try_from(value).map_err(|_| {
        EvidenceClientError::Serialization(format!(
            "valor de TeePlatform protobuf inválido: {value}"
        ))
    })? {
        pb::TeePlatform::AwsNitroEnclave => Ok(TeePlatform::AwsNitroEnclave),
        pb::TeePlatform::IntelTdx => Ok(TeePlatform::IntelTdx),
        pb::TeePlatform::HsmKms => Ok(TeePlatform::HsmKms),
        pb::TeePlatform::Simulated => Ok(TeePlatform::Simulated),
        pb::TeePlatform::Unspecified => Err(EvidenceClientError::Serialization(
            "TeePlatform protobuf não especificado".to_string(),
        )),
    }
}

impl From<&EvidenceRecord> for pb::EvidenceRecord {
    fn from(r: &EvidenceRecord) -> Self {
        Self {
            index: r.index,
            payload: r.payload.clone(),
            timestamp: r.timestamp,
            prev_hash: r.prev_hash.to_vec(),
            hash: r.hash.to_vec(),
            record_hash: r.record_hash.to_vec(),
        }
    }
}

impl From<EvidenceRecord> for pb::EvidenceRecord {
    fn from(r: EvidenceRecord) -> Self {
        Self {
            index: r.index,
            payload: r.payload,
            timestamp: r.timestamp,
            prev_hash: r.prev_hash.to_vec(),
            hash: r.hash.to_vec(),
            record_hash: r.record_hash.to_vec(),
        }
    }
}

impl TryFrom<pb::EvidenceRecord> for EvidenceRecord {
    type Error = EvidenceClientError;

    fn try_from(p: pb::EvidenceRecord) -> Result<Self, Self::Error> {
        Ok(Self {
            index: p.index,
            payload: p.payload,
            timestamp: p.timestamp,
            prev_hash: bytes_to_array_32(&p.prev_hash, "EvidenceRecord.prev_hash")?,
            hash: bytes_to_array_32(&p.hash, "EvidenceRecord.hash")?,
            record_hash: bytes_to_array_32(&p.record_hash, "EvidenceRecord.record_hash")?,
        })
    }
}

impl From<&TeeAttestationEvidence> for pb::TeeAttestationEvidence {
    fn from(a: &TeeAttestationEvidence) -> Self {
        Self {
            platform: pb::TeePlatform::from(a.platform) as i32,
            enclave_measurement_hex: a.enclave_measurement_hex.clone(),
            report_data_hex: a.report_data_hex.clone(),
            attestation_chain_sig_hex: a.attestation_chain_sig_hex.clone(),
        }
    }
}

impl From<TeeAttestationEvidence> for pb::TeeAttestationEvidence {
    fn from(a: TeeAttestationEvidence) -> Self {
        Self {
            platform: pb::TeePlatform::from(a.platform) as i32,
            enclave_measurement_hex: a.enclave_measurement_hex,
            report_data_hex: a.report_data_hex,
            attestation_chain_sig_hex: a.attestation_chain_sig_hex,
        }
    }
}

impl TryFrom<pb::TeeAttestationEvidence> for TeeAttestationEvidence {
    type Error = EvidenceClientError;

    fn try_from(p: pb::TeeAttestationEvidence) -> Result<Self, Self::Error> {
        Ok(Self {
            schema_version: arkhe_evidence_verify::TEE_ATTESTATION_SCHEMA_VERSION,
            platform: tee_platform_from_proto(p.platform)?,
            enclave_measurement_hex: p.enclave_measurement_hex,
            report_data_hex: p.report_data_hex,
            attestation_chain_sig_hex: p.attestation_chain_sig_hex,
            tdx_quote_bytes: None,
            hardware_quote: None,
            issued_at: None,
        })
    }
}

impl From<&WitnessCosignature> for pb::WitnessCosignature {
    fn from(c: &WitnessCosignature) -> Self {
        Self {
            witness_id: c.witness_id.clone(),
            public_key_hex: c.public_key_hex.clone(),
            signature_hex: c.signature_hex.clone(),
        }
    }
}

impl From<WitnessCosignature> for pb::WitnessCosignature {
    fn from(c: WitnessCosignature) -> Self {
        Self {
            witness_id: c.witness_id,
            public_key_hex: c.public_key_hex,
            signature_hex: c.signature_hex,
        }
    }
}

impl From<pb::WitnessCosignature> for WitnessCosignature {
    fn from(p: pb::WitnessCosignature) -> Self {
        Self {
            witness_id: p.witness_id,
            public_key_hex: p.public_key_hex,
            signature_hex: p.signature_hex,
        }
    }
}

impl From<&SignedCheckpoint> for pb::SignedCheckpoint {
    fn from(cp: &SignedCheckpoint) -> Self {
        Self {
            tree_size: cp.tree_size,
            mmr_root_hex: cp.mmr_root_hex.clone(),
            latest_record_hash_hex: cp.latest_record_hash_hex.clone(),
            timestamp: cp.timestamp,
            public_key_hex: cp.public_key_hex.clone(),
            signature_hex: cp.signature_hex.clone(),
            attestation: Some(pb::TeeAttestationEvidence::from(&cp.attestation)),
            witness_cosignatures: cp
                .witness_cosignatures
                .iter()
                .map(pb::WitnessCosignature::from)
                .collect(),
        }
    }
}

impl From<SignedCheckpoint> for pb::SignedCheckpoint {
    fn from(cp: SignedCheckpoint) -> Self {
        Self {
            tree_size: cp.tree_size,
            mmr_root_hex: cp.mmr_root_hex,
            latest_record_hash_hex: cp.latest_record_hash_hex,
            timestamp: cp.timestamp,
            public_key_hex: cp.public_key_hex,
            signature_hex: cp.signature_hex,
            attestation: Some(pb::TeeAttestationEvidence::from(cp.attestation)),
            witness_cosignatures: cp
                .witness_cosignatures
                .into_iter()
                .map(pb::WitnessCosignature::from)
                .collect(),
        }
    }
}

impl TryFrom<pb::SignedCheckpoint> for SignedCheckpoint {
    type Error = EvidenceClientError;

    fn try_from(p: pb::SignedCheckpoint) -> Result<Self, Self::Error> {
        let attestation = p
            .attestation
            .ok_or_else(|| {
                EvidenceClientError::Serialization(
                    "campo obrigatório SignedCheckpoint.attestation ausente".to_string(),
                )
            })?
            .try_into()?;
        Ok(Self {
            tree_size: p.tree_size,
            mmr_root_hex: p.mmr_root_hex,
            latest_record_hash_hex: p.latest_record_hash_hex,
            timestamp: p.timestamp,
            public_key_hex: p.public_key_hex,
            signature_hex: p.signature_hex,
            attestation,
            witness_cosignatures: p
                .witness_cosignatures
                .into_iter()
                .map(WitnessCosignature::from)
                .collect(),
        })
    }
}

impl From<&InclusionProof> for pb::InclusionProof {
    fn from(p: &InclusionProof) -> Self {
        Self {
            profile: p.profile.clone(),
            leaf_index: p.leaf_index,
            total_leaves: p.total_leaves,
            hashes: p.hashes.iter().map(|h| h.to_vec()).collect(),
            directions: p.directions.clone(),
        }
    }
}

impl From<InclusionProof> for pb::InclusionProof {
    fn from(p: InclusionProof) -> Self {
        Self {
            profile: p.profile,
            leaf_index: p.leaf_index,
            total_leaves: p.total_leaves,
            hashes: p.hashes.into_iter().map(|h| h.to_vec()).collect(),
            directions: p.directions,
        }
    }
}

impl TryFrom<pb::InclusionProof> for InclusionProof {
    type Error = EvidenceClientError;

    fn try_from(p: pb::InclusionProof) -> Result<Self, Self::Error> {
        let hashes = p
            .hashes
            .iter()
            .map(|h| bytes_to_array_32(h, "InclusionProof.hashes"))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            profile: p.profile,
            leaf_index: p.leaf_index,
            total_leaves: p.total_leaves,
            hashes,
            directions: p.directions,
        })
    }
}

impl From<&MmrConsistencyProof> for pb::ConsistencyProof {
    fn from(p: &MmrConsistencyProof) -> Self {
        Self {
            profile: p.profile.clone(),
            old_size: p.old_size,
            new_size: p.new_size,
            old_peaks: p.old_peaks.iter().map(|h| h.to_vec()).collect(),
            right_siblings: p.right_siblings.iter().map(|h| h.to_vec()).collect(),
            new_peaks: p.new_peaks.iter().map(|h| h.to_vec()).collect(),
        }
    }
}

impl From<MmrConsistencyProof> for pb::ConsistencyProof {
    fn from(p: MmrConsistencyProof) -> Self {
        Self {
            profile: p.profile,
            old_size: p.old_size,
            new_size: p.new_size,
            old_peaks: p.old_peaks.into_iter().map(|h| h.to_vec()).collect(),
            right_siblings: p.right_siblings.into_iter().map(|h| h.to_vec()).collect(),
            new_peaks: p.new_peaks.into_iter().map(|h| h.to_vec()).collect(),
        }
    }
}

impl TryFrom<pb::ConsistencyProof> for MmrConsistencyProof {
    type Error = EvidenceClientError;

    fn try_from(p: pb::ConsistencyProof) -> Result<Self, Self::Error> {
        let old_peaks = p
            .old_peaks
            .iter()
            .map(|h| bytes_to_array_32(h, "ConsistencyProof.old_peaks"))
            .collect::<Result<Vec<_>, _>>()?;
        let right_siblings = p
            .right_siblings
            .iter()
            .map(|h| bytes_to_array_32(h, "ConsistencyProof.right_siblings"))
            .collect::<Result<Vec<_>, _>>()?;
        let new_peaks = p
            .new_peaks
            .iter()
            .map(|h| bytes_to_array_32(h, "ConsistencyProof.new_peaks"))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            profile: p.profile,
            old_size: p.old_size,
            new_size: p.new_size,
            old_peaks,
            right_siblings,
            new_peaks,
        })
    }
}

impl From<&EvidentialReceipt> for pb::EvidentialReceipt {
    fn from(r: &EvidentialReceipt) -> Self {
        Self {
            record: Some(pb::EvidenceRecord::from(&r.record)),
            tree_size: r.tree_size,
            mmr_profile: r.mmr_profile.clone(),
            mmr_root_hex: r.mmr_root_hex.clone(),
            leaf_digest_hex: r.leaf_digest_hex.clone(),
            inclusion_proof: Some(pb::InclusionProof::from(&r.inclusion_proof)),
            checkpoint: Some(pb::SignedCheckpoint::from(&r.checkpoint)),
        }
    }
}

impl From<EvidentialReceipt> for pb::EvidentialReceipt {
    fn from(r: EvidentialReceipt) -> Self {
        Self {
            record: Some(pb::EvidenceRecord::from(r.record)),
            tree_size: r.tree_size,
            mmr_profile: r.mmr_profile,
            mmr_root_hex: r.mmr_root_hex,
            leaf_digest_hex: r.leaf_digest_hex,
            inclusion_proof: Some(pb::InclusionProof::from(r.inclusion_proof)),
            checkpoint: Some(pb::SignedCheckpoint::from(r.checkpoint)),
        }
    }
}

impl TryFrom<pb::EvidentialReceipt> for EvidentialReceipt {
    type Error = EvidenceClientError;

    fn try_from(p: pb::EvidentialReceipt) -> Result<Self, Self::Error> {
        let record = p
            .record
            .ok_or_else(|| {
                EvidenceClientError::Serialization(
                    "campo obrigatório EvidentialReceipt.record ausente".to_string(),
                )
            })?
            .try_into()?;
        let inclusion_proof = p
            .inclusion_proof
            .ok_or_else(|| {
                EvidenceClientError::Serialization(
                    "campo obrigatório EvidentialReceipt.inclusion_proof ausente".to_string(),
                )
            })?
            .try_into()?;
        let checkpoint = p
            .checkpoint
            .ok_or_else(|| {
                EvidenceClientError::Serialization(
                    "campo obrigatório EvidentialReceipt.checkpoint ausente".to_string(),
                )
            })?
            .try_into()?;
        Ok(Self {
            record,
            tree_size: p.tree_size,
            mmr_profile: p.mmr_profile,
            mmr_root_hex: p.mmr_root_hex,
            leaf_digest_hex: p.leaf_digest_hex,
            inclusion_proof,
            checkpoint,
        })
    }
}

impl From<DaemonRequest> for pb::DaemonRequestEnvelope {
    fn from(req: DaemonRequest) -> Self {
        let variant = match req {
            DaemonRequest::Append { payload } => {
                pb::daemon_request_envelope::Request::Append(pb::AppendRequest { payload })
            }
            DaemonRequest::Len => pb::daemon_request_envelope::Request::Len(pb::LenRequest {}),
            DaemonRequest::RecordAt { index } => {
                pb::daemon_request_envelope::Request::RecordAt(pb::RecordAtRequest { index })
            }
            DaemonRequest::AllRecords => {
                pb::daemon_request_envelope::Request::AllRecords(pb::AllRecordsRequest {})
            }
            DaemonRequest::LatestHash => {
                pb::daemon_request_envelope::Request::LatestHash(pb::LatestHashRequest {})
            }
            DaemonRequest::LatestCheckpoint => {
                pb::daemon_request_envelope::Request::LatestCheckpoint(
                    pb::LatestCheckpointRequest {},
                )
            }
            DaemonRequest::ConsistencyProof {
                first_size,
                second_size,
            } => pb::daemon_request_envelope::Request::ConsistencyProof(
                pb::ConsistencyProofRequest {
                    first_size,
                    second_size,
                },
            ),
            DaemonRequest::PublicKeyHex => {
                pb::daemon_request_envelope::Request::PublicKeyHex(pb::PublicKeyHexRequest {})
            }
        };
        Self {
            request: Some(variant),
        }
    }
}

impl TryFrom<pb::DaemonRequestEnvelope> for DaemonRequest {
    type Error = EvidenceClientError;

    fn try_from(env: pb::DaemonRequestEnvelope) -> Result<Self, Self::Error> {
        let req = env.request.ok_or_else(|| {
            EvidenceClientError::Serialization("DaemonRequestEnvelope vazio".to_string())
        })?;
        Ok(match req {
            pb::daemon_request_envelope::Request::Append(r) => {
                DaemonRequest::Append { payload: r.payload }
            }
            pb::daemon_request_envelope::Request::Len(_) => DaemonRequest::Len,
            pb::daemon_request_envelope::Request::RecordAt(r) => {
                DaemonRequest::RecordAt { index: r.index }
            }
            pb::daemon_request_envelope::Request::AllRecords(_) => DaemonRequest::AllRecords,
            pb::daemon_request_envelope::Request::LatestHash(_) => DaemonRequest::LatestHash,
            pb::daemon_request_envelope::Request::LatestCheckpoint(_) => {
                DaemonRequest::LatestCheckpoint
            }
            pb::daemon_request_envelope::Request::ConsistencyProof(r) => {
                DaemonRequest::ConsistencyProof {
                    first_size: r.first_size,
                    second_size: r.second_size,
                }
            }
            pb::daemon_request_envelope::Request::PublicKeyHex(_) => DaemonRequest::PublicKeyHex,
        })
    }
}

impl From<DaemonResponse> for pb::DaemonResponseEnvelope {
    fn from(resp: DaemonResponse) -> Self {
        let variant = match resp {
            DaemonResponse::Receipt(r) => {
                pb::daemon_response_envelope::Response::Receipt(pb::EvidentialReceipt::from(*r))
            }
            DaemonResponse::Len(n) => pb::daemon_response_envelope::Response::Len(n as u64),
            DaemonResponse::Record(opt) => {
                pb::daemon_response_envelope::Response::Record(pb::RecordAtResponse {
                    record: opt.map(pb::EvidenceRecord::from),
                })
            }
            DaemonResponse::Records(records) => {
                pb::daemon_response_envelope::Response::Records(pb::AllRecordsResponse {
                    records: records.into_iter().map(pb::EvidenceRecord::from).collect(),
                })
            }
            DaemonResponse::Hash(h) => pb::daemon_response_envelope::Response::HashHex(h),
            DaemonResponse::Checkpoint(opt) => {
                pb::daemon_response_envelope::Response::Checkpoint(pb::LatestCheckpointResponse {
                    checkpoint: opt.map(pb::SignedCheckpoint::from),
                })
            }
            DaemonResponse::ConsistencyProof(p) => {
                pb::daemon_response_envelope::Response::ConsistencyProof(
                    pb::ConsistencyProof::from(p),
                )
            }
            DaemonResponse::PublicKeyHex(pk) => {
                pb::daemon_response_envelope::Response::PublicKeyHex(pk)
            }
            DaemonResponse::Err(msg) => pb::daemon_response_envelope::Response::Error(msg),
        };
        Self {
            response: Some(variant),
        }
    }
}

impl TryFrom<pb::DaemonResponseEnvelope> for DaemonResponse {
    type Error = EvidenceClientError;

    fn try_from(env: pb::DaemonResponseEnvelope) -> Result<Self, Self::Error> {
        let resp = env.response.ok_or_else(|| {
            EvidenceClientError::Serialization("DaemonResponseEnvelope vazio".to_string())
        })?;
        Ok(match resp {
            pb::daemon_response_envelope::Response::Receipt(r) => {
                DaemonResponse::Receipt(Box::new(EvidentialReceipt::try_from(r)?))
            }
            pb::daemon_response_envelope::Response::Len(n) => DaemonResponse::Len(n as usize),
            pb::daemon_response_envelope::Response::Record(r) => {
                DaemonResponse::Record(r.record.map(EvidenceRecord::try_from).transpose()?)
            }
            pb::daemon_response_envelope::Response::Records(r) => DaemonResponse::Records(
                r.records
                    .into_iter()
                    .map(EvidenceRecord::try_from)
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            pb::daemon_response_envelope::Response::HashHex(h) => DaemonResponse::Hash(h),
            pb::daemon_response_envelope::Response::Checkpoint(c) => DaemonResponse::Checkpoint(
                c.checkpoint.map(SignedCheckpoint::try_from).transpose()?,
            ),
            pb::daemon_response_envelope::Response::ConsistencyProof(p) => {
                DaemonResponse::ConsistencyProof(MmrConsistencyProof::try_from(p)?)
            }
            pb::daemon_response_envelope::Response::PublicKeyHex(pk) => {
                DaemonResponse::PublicKeyHex(pk)
            }
            pb::daemon_response_envelope::Response::Error(msg) => DaemonResponse::Err(msg),
        })
    }
}

#[cfg(test)]
mod tests {
    use prost::Message;

    use super::*;
    use crate::client::EvidentialClient;
    use crate::simulator::LocalDevSimulatorClient;

    #[tokio::test]
    async fn daemon_request_and_response_variants_round_trip_losslessly_through_protobuf() {
        let sim = LocalDevSimulatorClient::new();
        let r1 = sim
            .append(b"payload-1".to_vec())
            .await
            .unwrap()
            .into_inner();
        let r2 = sim
            .append(b"payload-2".to_vec())
            .await
            .unwrap()
            .into_inner();
        let cons = sim.consistency_proof(1, 2).await.unwrap();

        let requests = vec![
            DaemonRequest::Append {
                payload: b"hello-world".to_vec(),
            },
            DaemonRequest::Len,
            DaemonRequest::RecordAt { index: 42 },
            DaemonRequest::AllRecords,
            DaemonRequest::LatestHash,
            DaemonRequest::LatestCheckpoint,
            DaemonRequest::ConsistencyProof {
                first_size: 1,
                second_size: 2,
            },
            DaemonRequest::PublicKeyHex,
        ];

        for req in requests {
            let expected_json = serde_json::to_string(&req).unwrap();
            let env = pb::DaemonRequestEnvelope::from(req);
            let encoded = env.encode_to_vec();
            let decoded_env = pb::DaemonRequestEnvelope::decode(encoded.as_slice()).unwrap();
            let round_tripped = DaemonRequest::try_from(decoded_env).unwrap();
            assert_eq!(
                serde_json::to_string(&round_tripped).unwrap(),
                expected_json
            );
        }

        let responses = vec![
            DaemonResponse::Receipt(Box::new(r1.clone())),
            DaemonResponse::Len(2),
            DaemonResponse::Record(Some(r1.record.clone())),
            DaemonResponse::Record(None),
            DaemonResponse::Records(vec![r1.record.clone(), r2.record.clone()]),
            DaemonResponse::Hash(hex::encode(r2.record.hash)),
            DaemonResponse::Checkpoint(Some(r2.checkpoint.clone())),
            DaemonResponse::Checkpoint(None),
            DaemonResponse::ConsistencyProof(cons),
            DaemonResponse::PublicKeyHex(r2.checkpoint.public_key_hex.clone()),
            DaemonResponse::Err("quórum insuficiente".to_string()),
        ];

        for resp in responses {
            let expected_json = serde_json::to_string(&resp).unwrap();
            let env = pb::DaemonResponseEnvelope::from(resp);
            let encoded = env.encode_to_vec();
            let decoded_env = pb::DaemonResponseEnvelope::decode(encoded.as_slice()).unwrap();
            let round_tripped = DaemonResponse::try_from(decoded_env).unwrap();
            assert_eq!(
                serde_json::to_string(&round_tripped).unwrap(),
                expected_json
            );
        }
    }
}
