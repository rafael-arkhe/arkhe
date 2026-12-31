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
use tokio::sync::{mpsc, oneshot, Semaphore};
use tokio::time::{Instant as TokioInstant, Sleep};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::Connected;
use tonic::transport::Server;

use crate::service::MtlsServerConfig;

/// Tempo limite máximo permitido para conclusão do handshake mTLS no lado servidor.
const SERVER_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Limite máximo de handshakes mTLS simultâneos em andamento no lado servidor.
pub const MAX_CONCURRENT_TLS_HANDSHAKES: usize = 64;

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
/// `tonic::transport::Server::serve_with_incoming_shutdown`.
pub fn spawn_spiffe_tls_incoming(
    listener: TcpListener,
    tls_config: MtlsServerConfig,
    transport_config: GrpcTransportConfig,
    handshake_count: Arc<AtomicU64>,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> Result<
    (
        ReceiverStream<io::Result<SpiffeTlsStream>>,
        tokio::task::JoinHandle<()>,
    ),
    EvidenceClientError,
> {
    let rustls_cfg = build_rustls_grpc_server_config(&tls_config)?;
    let acceptor = TlsAcceptor::from(rustls_cfg);
    let tls_config = Arc::new(tls_config);
    let (conn_tx, conn_rx) =
        mpsc::channel::<io::Result<SpiffeTlsStream>>(ACCEPTED_CONN_CHANNEL_CAPACITY);
    let handshake_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_TLS_HANDSHAKES));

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
                    let Ok(permit) = Arc::clone(&handshake_semaphore).try_acquire_owned() else {
                        drop(tcp_stream);
                        continue;
                    };
                    let _ = tcp_stream.set_nodelay(true);
                    let acceptor = acceptor.clone();
                    let tls_config = Arc::clone(&tls_config);
                    let conn_tx = conn_tx.clone();
                    let handshake_count = Arc::clone(&handshake_count);
                    let max_age = transport_config.max_connection_age;

                    tokio::spawn(async move {
                        let _permit = permit;
                        let Ok(Ok(tls_stream)) = tokio::time::timeout(
                            SERVER_TLS_HANDSHAKE_TIMEOUT,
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

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
    use tokio::io::AsyncReadExt;

    fn build_test_mtls_server_config() -> MtlsServerConfig {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Arkhe Grpc Server Test CA");
        let ca_key = KeyPair::generate().expect("ca key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
        let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

        let mut srv_params = CertificateParams::default();
        srv_params
            .distinguished_name
            .push(DnType::CommonName, "arkhe-grpc-test");
        srv_params.subject_alt_names = vec![
            SanType::DnsName("localhost".try_into().expect("dns")),
            SanType::URI(
                "spiffe://arkhe.local/ns/evidence/sa/server"
                    .try_into()
                    .expect("uri"),
            ),
        ];
        let srv_key = KeyPair::generate().expect("srv key");
        let srv_cert = srv_params
            .signed_by(&srv_key, &ca_issuer)
            .expect("sign srv");

        MtlsServerConfig {
            server_cert_chain_pem: srv_cert.pem().into_bytes(),
            server_private_key_pem: srv_key.serialize_pem().into_bytes(),
            client_ca_cert_pem: ca_cert.pem().into_bytes(),
            allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(
                "spiffe://arkhe.local/ns/evidence/sa/client",
            )
            .expect("client spiffe")],
        }
    }

    #[tokio::test]
    async fn spiffe_tls_incoming_bounds_concurrent_handshakes() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind tcp listener");
        let addr = listener.local_addr().expect("local addr");

        let tls_config = build_test_mtls_server_config();
        let handshake_count = Arc::new(AtomicU64::new(0));
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let (_incoming, accept_task) = spawn_spiffe_tls_incoming(
            listener,
            tls_config,
            GrpcTransportConfig::default(),
            Arc::clone(&handshake_count),
            shutdown_rx,
        )
        .expect("spawn spiffe tls incoming");

        // Abre exatamente MAX_CONCURRENT_TLS_HANDSHAKES conexões TCP ociosas (sem ClientHello)
        // para ocupar todos os permits do semáforo de handshakes mTLS.
        let mut idle_conns = Vec::with_capacity(MAX_CONCURRENT_TLS_HANDSHAKES);
        for _ in 0..MAX_CONCURRENT_TLS_HANDSHAKES {
            idle_conns.push(TcpStream::connect(addr).await.expect("connect idle tcp"));
        }
        tokio::time::sleep(Duration::from_millis(120)).await;

        // A conexão excedente (MAX_CONCURRENT_TLS_HANDSHAKES + 1) deve ser descartada
        // imediatamente pelo laço de aceitação (muito antes de SERVER_TLS_HANDSHAKE_TIMEOUT = 10s).
        let mut excess = TcpStream::connect(addr).await.expect("connect excess tcp");
        let mut buf = [0u8; 16];
        let excess_read = tokio::time::timeout(Duration::from_secs(2), excess.read(&mut buf))
            .await
            .expect("conexão excedente deve ser encerrada imediatamente pelo semáforo");
        match excess_read {
            Ok(0) => {}
            Err(_) => {}
            Ok(n) => panic!("esperado fechamento imediato da conexão excedente, lidos {n} bytes"),
        }
        assert_eq!(handshake_count.load(Ordering::Relaxed), 0);

        // Após liberar as conexões ociosas, os permits retornam ao semáforo e uma nova
        // conexão permanece aberta aguardando o handshake TLS.
        drop(idle_conns);
        tokio::time::sleep(Duration::from_millis(120)).await;

        let probe = TcpStream::connect(addr).await.expect("connect probe tcp");
        tokio::time::sleep(Duration::from_millis(60)).await;
        let mut probe_buf = [0u8; 16];
        let probe_res = probe.try_read(&mut probe_buf);
        assert!(
            matches!(probe_res, Err(ref e) if e.kind() == io::ErrorKind::WouldBlock),
            "após liberação dos permits, nova conexão deve aguardar handshake TLS (WouldBlock), obtido {probe_res:?}"
        );
        drop(probe);

        let _ = shutdown_tx.send(());
        accept_task.await.expect("accept task shutdown");
    }
}
