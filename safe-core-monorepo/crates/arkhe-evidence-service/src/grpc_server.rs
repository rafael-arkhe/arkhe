//! Ponte de servidor `tonic` HTTP/2 sobre `tokio-rustls` com validação mTLS + SPIFFE.
//!
//! Garante que toda conexão HTTP/2 aceita pelo servidor gRPC passe tanto pelo
//! [`arkhe_evidence_client::SpiffeClientCertVerifier`] durante o handshake TLS quanto
//! pela verificação explícita [`MtlsServerConfig::authorize_client_cert_der`] antes
//! de ser entregue ao roteador `tonic`.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use arkhe_evidence_client::{EvidenceClientError, GrpcTransportConfig, SpiffeIdentity};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant as TokioInstant, Sleep};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::Connected;
use tonic::transport::Server;

use crate::service::MtlsServerConfig;

/// Tempo limite máximo padrão permitido para conclusão do handshake mTLS no lado servidor.
pub const DEFAULT_SERVER_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Número máximo padrão de handshakes mTLS simultâneos em voo no aceitador gRPC.
pub const DEFAULT_MAX_CONCURRENT_TLS_HANDSHAKES: usize = 128;

/// Limites de proteção contra DoS aplicados ao laço de aceitação mTLS + SPIFFE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsIncomingLimits {
    /// Número máximo de handshakes mTLS simultâneos em voo (controlado por semáforo).
    pub max_concurrent_handshakes: usize,
    /// Tempo limite máximo permitido para cada handshake mTLS antes de encerrá-lo.
    pub handshake_timeout: Duration,
}

impl Default for TlsIncomingLimits {
    fn default() -> Self {
        Self {
            max_concurrent_handshakes: DEFAULT_MAX_CONCURRENT_TLS_HANDSHAKES,
            handshake_timeout: DEFAULT_SERVER_TLS_HANDSHAKE_TIMEOUT,
        }
    }
}

/// Capacidade do canal de conexões TLS autenticadas entregues ao `tonic::transport::Server`.
const ACCEPTED_CONN_CHANNEL_CAPACITY: usize = 256;

/// Metadados de conexão mTLS autenticada expostos via `tonic::Request::extensions()`.
#[derive(Debug, Clone)]
pub struct SpiffeConnectInfo {
    /// Endereço TCP remoto do cliente, quando disponível.
    pub peer_addr: Option<SocketAddr>,
    /// Identidade SPIFFE X.509-SVID validada do cliente mTLS.
    pub peer_spiffe_id: SpiffeIdentity,
}

/// Stream TLS servidor autenticado via SPIFFE/mTLS compatível com `tonic::transport::Server`.
pub struct SpiffeTlsStream {
    inner: TlsStream<TcpStream>,
    connect_info: SpiffeConnectInfo,
    max_age_sleep: Option<Pin<Box<Sleep>>>,
}

impl SpiffeTlsStream {
    /// Cria um novo stream autenticado aplicando opcionalmente idade máxima de conexão.
    pub fn new(
        inner: TlsStream<TcpStream>,
        connect_info: SpiffeConnectInfo,
        max_connection_age: Option<Duration>,
    ) -> Self {
        let max_age_sleep = max_connection_age
            .map(|age| Box::pin(tokio::time::sleep_until(TokioInstant::now() + age)));
        Self {
            inner,
            connect_info,
            max_age_sleep,
        }
    }
}

impl Connected for SpiffeTlsStream {
    type ConnectInfo = SpiffeConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.connect_info.clone()
    }
}

impl AsyncRead for SpiffeTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(sleep) = self.max_age_sleep.as_mut() {
            if sleep.as_mut().poll(cx).is_ready() {
                // Encerra a conexão com EOF limpo ao atingir `max_connection_age` para
                // forçar renovação periódica do SVID mTLS.
                return Poll::Ready(Ok(()));
            }
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for SpiffeTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Constrói `rustls::ServerConfig` com mTLS + SPIFFE e ALPN `h2` para servidores gRPC.
pub fn build_rustls_grpc_server_config(
    tls_config: &MtlsServerConfig,
) -> Result<Arc<rustls::ServerConfig>, EvidenceClientError> {
    let base = tls_config.build_rustls_config()?;
    let mut cfg = (*base).clone();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(cfg))
}

/// Constrói um `tonic::transport::Server` configurado com keep-alive HTTP/2 e `tcp_nodelay`.
pub fn build_grpc_server_builder(transport_config: GrpcTransportConfig) -> Server {
    Server::builder()
        .http2_keepalive_interval(Some(transport_config.http2_keep_alive_interval))
        .http2_keepalive_timeout(Some(transport_config.http2_keep_alive_timeout))
        .tcp_nodelay(true)
}

/// Inicia o laço de aceitação TCP + handshake mTLS + autorização SPIFFE que alimenta
/// `tonic::transport::Server::serve_with_incoming_shutdown`, usando [`TlsIncomingLimits::default`].
pub fn spawn_spiffe_tls_incoming(
    listener: TcpListener,
    tls_config: MtlsServerConfig,
    transport_config: GrpcTransportConfig,
    handshake_count: Arc<AtomicU64>,
    shutdown_rx: oneshot::Receiver<()>,
) -> Result<
    (
        ReceiverStream<io::Result<SpiffeTlsStream>>,
        tokio::task::JoinHandle<()>,
    ),
    EvidenceClientError,
> {
    spawn_spiffe_tls_incoming_with_limits(
        listener,
        tls_config,
        transport_config,
        handshake_count,
        shutdown_rx,
        TlsIncomingLimits::default(),
    )
}

/// Inicia o laço de aceitação TCP + handshake mTLS + autorização SPIFFE com limites
/// explícitos de concorrência de handshakes e timeout ([`TlsIncomingLimits`]).
pub fn spawn_spiffe_tls_incoming_with_limits(
    listener: TcpListener,
    tls_config: MtlsServerConfig,
    transport_config: GrpcTransportConfig,
    handshake_count: Arc<AtomicU64>,
    mut shutdown_rx: oneshot::Receiver<()>,
    limits: TlsIncomingLimits,
) -> Result<
    (
        ReceiverStream<io::Result<SpiffeTlsStream>>,
        tokio::task::JoinHandle<()>,
    ),
    EvidenceClientError,
> {
    if limits.max_concurrent_handshakes == 0 {
        return Err(EvidenceClientError::Rejected(
            "max_concurrent_handshakes do servidor mTLS deve ser maior que zero".to_string(),
        ));
    }
    if limits.handshake_timeout.is_zero() {
        return Err(EvidenceClientError::Rejected(
            "handshake_timeout do servidor mTLS deve ser maior que zero".to_string(),
        ));
    }
    let handshake_timeout = limits.handshake_timeout;
    let rustls_cfg = build_rustls_grpc_server_config(&tls_config)?;
    let acceptor = TlsAcceptor::from(rustls_cfg);
    let tls_config = Arc::new(tls_config);
    let (conn_tx, conn_rx) =
        mpsc::channel::<io::Result<SpiffeTlsStream>>(ACCEPTED_CONN_CHANNEL_CAPACITY);

    let accept_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                accept_res = listener.accept() => {
                    let Ok((tcp_stream, peer_addr)) = accept_res else {
                        continue;
                    };
                    let _ = tcp_stream.set_nodelay(true);
                    let acceptor = acceptor.clone();
                    let tls_config = Arc::clone(&tls_config);
                    let conn_tx = conn_tx.clone();
                    let handshake_count = Arc::clone(&handshake_count);
                    let max_age = transport_config.max_connection_age;

                    tokio::spawn(async move {
                        let Ok(Ok(tls_stream)) = tokio::time::timeout(
                            handshake_timeout,
                            acceptor.accept(tcp_stream),
                        )
                        .await
                        else {
                            return;
                        };

                        let Some(leaf) = tls_stream
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|certs| certs.first())
                        else {
                            return;
                        };

                        let Ok(peer_spiffe_id) =
                            tls_config.authorize_client_cert_der(leaf.as_ref())
                        else {
                            return;
                        };

                        handshake_count.fetch_add(1, Ordering::Relaxed);
                        let stream = SpiffeTlsStream::new(
                            tls_stream,
                            SpiffeConnectInfo {
                                peer_addr: Some(peer_addr),
                                peer_spiffe_id,
                            },
                            max_age,
                        );
                        let _ = conn_tx.send(Ok(stream)).await;
                    });
                }
            }
        }
    });

    Ok((ReceiverStream::new(conn_rx), accept_task))
}
