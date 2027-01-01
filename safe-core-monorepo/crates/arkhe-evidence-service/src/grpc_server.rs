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

/// Tempo limite máximo padrão permitido para conclusão do handshake mTLS no lado servidor.
pub const DEFAULT_SERVER_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Limite máximo padrão de handshakes mTLS simultâneos em andamento no lado servidor.
pub const MAX_CONCURRENT_TLS_HANDSHAKES: usize = 64;

/// Número máximo padrão de handshakes mTLS simultâneos em voo no aceitador gRPC.
pub const DEFAULT_MAX_CONCURRENT_TLS_HANDSHAKES: usize = MAX_CONCURRENT_TLS_HANDSHAKES;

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

/// Constrói `rustls::ServerConfig` com mTLS + SPIFFE, perfil PQC híbrido padrão
/// (`TLS 1.3` + `X25519MLKEM768`) e ALPN `h2` para servidores gRPC.
pub fn build_rustls_grpc_server_config(
    tls_config: &MtlsServerConfig,
) -> Result<Arc<rustls::ServerConfig>, EvidenceClientError> {
    build_rustls_grpc_server_config_with_profile(
        tls_config,
        &arkhe_evidence_client::PqcTlsProfile::default(),
    )
}

/// Constrói `rustls::ServerConfig` com mTLS + SPIFFE, perfil [`arkhe_evidence_client::PqcTlsProfile`]
/// explícito e ALPN `h2` para servidores gRPC.
pub fn build_rustls_grpc_server_config_with_profile(
    tls_config: &MtlsServerConfig,
    pqc_profile: &arkhe_evidence_client::PqcTlsProfile,
) -> Result<Arc<rustls::ServerConfig>, EvidenceClientError> {
    let base = tls_config.build_rustls_config_with_profile(pqc_profile)?;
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
    let handshake_semaphore = Arc::new(Semaphore::new(limits.max_concurrent_handshakes));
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
                        let Ok(Ok(tls_stream)) = tokio::time::timeout(
                            handshake_timeout,
                            acceptor.accept(tcp_stream),
                        )
                        .await
                        else {
                            drop(permit);
                            return;
                        };

                        let Some(leaf) = tls_stream
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|certs| certs.first())
                        else {
                            drop(permit);
                            return;
                        };

                        let Ok(peer_spiffe_id) =
                            tls_config.authorize_client_cert_der(leaf.as_ref())
                        else {
                            drop(permit);
                            return;
                        };

                        drop(permit);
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
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use rustls::{ClientConfig, RootCertStore};
    use std::io::Cursor;
    use tokio::io::AsyncReadExt;
    use tokio_rustls::TlsConnector;
    use tokio_stream::StreamExt;

    fn build_test_mtls_materials() -> (MtlsServerConfig, Arc<ClientConfig>) {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Arkhe gRPC DoS Test CA");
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

        let srv_spiffe = "spiffe://arkhe.local/ns/evidence/sa/grpc-srv";
        let cli_spiffe = "spiffe://arkhe.local/ns/evidence/sa/grpc-cli";
        let (srv_cert, srv_key) = sign_leaf("grpc-srv", srv_spiffe);
        let (cli_cert, cli_key) = sign_leaf("grpc-cli", cli_spiffe);
        let ca_pem = ca_cert.pem().into_bytes();

        let server_cfg = MtlsServerConfig {
            server_cert_chain_pem: srv_cert,
            server_private_key_pem: srv_key,
            client_ca_cert_pem: ca_pem.clone(),
            allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(cli_spiffe).expect("spiffe")],
        };

        let mut roots = RootCertStore::empty();
        let mut ca_cursor = Cursor::new(&ca_pem);
        for cert in rustls_pemfile::certs(&mut ca_cursor) {
            roots.add(cert.expect("ca der")).expect("add root cert");
        }
        let mut cli_cert_cursor = Cursor::new(&cli_cert);
        let cli_chain: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cli_cert_cursor)
            .collect::<Result<Vec<_>, _>>()
            .expect("client certs");
        let mut cli_key_cursor = Cursor::new(&cli_key);
        let cli_priv: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut cli_key_cursor)
            .expect("read client key")
            .expect("client key present");

        let pqc_profile = arkhe_evidence_client::PqcTlsProfile::default();
        let provider = pqc_profile.build_crypto_provider().expect("pqc provider");
        let mut client_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(pqc_profile.protocol_versions())
            .expect("tls versions")
            .with_root_certificates(roots)
            .with_client_auth_cert(cli_chain, cli_priv)
            .expect("client auth cert");
        client_cfg.alpn_protocols = vec![b"h2".to_vec()];

        (server_cfg, Arc::new(client_cfg))
    }

    #[tokio::test]
    async fn spiffe_tls_incoming_bounds_concurrent_handshakes() {
        let (server_cfg, client_cfg) = build_test_mtls_materials();
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind tcp listener");
        let addr = listener.local_addr().expect("local addr");
        let handshake_count = Arc::new(AtomicU64::new(0));
        let (shutdown_tx, shutdown_rx) = oneshot::channel();

        let (mut incoming, accept_task) = spawn_spiffe_tls_incoming_with_limits(
            listener,
            server_cfg,
            GrpcTransportConfig::default(),
            Arc::clone(&handshake_count),
            shutdown_rx,
            TlsIncomingLimits {
                max_concurrent_handshakes: 2,
                handshake_timeout: Duration::from_millis(400),
            },
        )
        .expect("spawn spiffe tls incoming");

        // 1. Dois clientes lentos ocupam todas as permissões de handshake simultâneo.
        let stall1 = TcpStream::connect(addr).await.expect("connect stall1");
        let stall2 = TcpStream::connect(addr).await.expect("connect stall2");
        tokio::time::sleep(Duration::from_millis(30)).await;

        // 2. Terceira conexão excedente deve ser descartada fail-closed imediatamente
        //    (bem antes do handshake_timeout de 400ms).
        let mut excess = TcpStream::connect(addr).await.expect("connect excess");
        let mut buf = [0u8; 16];
        let excess_res = tokio::time::timeout(Duration::from_millis(150), excess.read(&mut buf))
            .await
            .expect("conexão excedente deve encerrar imediatamente ao saturar o semáforo");
        assert!(
            matches!(excess_res, Ok(0) | Err(_)),
            "conexão excedente deve ser encerrada sem iniciar handshake, obtido {excess_res:?}"
        );

        // 3. Liberando as conexões lentas, um cliente mTLS legítimo completa o handshake.
        drop(stall1);
        drop(stall2);
        tokio::time::sleep(Duration::from_millis(50)).await;

        let tcp = TcpStream::connect(addr)
            .await
            .expect("connect valid client");
        let connector = TlsConnector::from(client_cfg);
        let server_name = ServerName::try_from("localhost").expect("server name");
        let client_tls_fut = connector.connect(server_name, tcp);
        let server_accept_fut = tokio::time::timeout(Duration::from_secs(2), incoming.next());
        let (client_res, server_res) = tokio::join!(client_tls_fut, server_accept_fut);
        client_res.expect("handshake mTLS legítimo deve concluir");
        let accepted = server_res
            .expect("servidor deve entregar stream autenticado")
            .expect("incoming ativo")
            .expect("stream SpiffeTlsStream válido");
        assert_eq!(
            accepted.connect_info().peer_spiffe_id.as_str(),
            "spiffe://arkhe.local/ns/evidence/sa/grpc-cli"
        );
        assert_eq!(handshake_count.load(Ordering::Relaxed), 1);

        let _ = shutdown_tx.send(());
        let _ = accept_task.await;
    }

    #[tokio::test]
    async fn spiffe_tls_incoming_default_limit_bounds_concurrent_handshakes() {
        let (tls_config, _) = build_test_mtls_materials();
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind tcp listener");
        let addr = listener.local_addr().expect("local addr");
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
        // imediatamente pelo laço de aceitação (muito antes de DEFAULT_SERVER_TLS_HANDSHAKE_TIMEOUT = 10s).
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
