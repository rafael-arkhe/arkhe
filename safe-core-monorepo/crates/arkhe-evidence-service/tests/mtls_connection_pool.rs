//! Testes de regressão, ciclo de vida e benchmark antes/depois para reutilização
//! de conexões mTLS NDJSON persistentes com pools limitados em:
//! - [`MtlsEvidentialClient`] <-> `spawn_mtls_service`
//! - [`RemoteMtlsWitness`] <-> `spawn_witness_mtls_server`
//! - [`KmsEnclaveSigner`] <-> servidor KMS/HSM (keep-alive e one-shot)

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arkhe_evidence_client::{
    read_bounded_line, BoundedLineRead, DaemonRequest, DaemonResponse, EvidenceClientError,
    EvidentialClient, MtlsClientConfig, MtlsEvidentialClient, MtlsPoolConfig, PinnedEnclaveTrust,
    SpiffeIdentity, TeeAttestationEvidence, TeePlatform, DEFAULT_MAX_NDJSON_LINE_BYTES,
};
use arkhe_evidence_service::{
    default_witness_pool_config, spawn_mtls_service_with_config,
    spawn_witness_mtls_server_with_config, EnclaveSigner, KmsEnclaveSigner, KmsSessionConfig,
    KmsSignRequest, KmsSignResponse, KmsSignerConfig, MtlsKeepAliveConfig, MtlsServerConfig,
    RemoteMtlsWitness, RemoteMtlsWitnessConfig, RemoteWitness, TeeEvidentialService,
    WitnessNodeService, WitnessQuorumAnchor,
};
use arkhe_pqc_core::generate_ml_dsa_65_keypair;
use arkhe_tee::derive_report_data;
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
use tempfile::TempDir;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

struct TestPki {
    ca_pem: Vec<u8>,
    ca_issuer: rcgen::Issuer<'static, KeyPair>,
}

impl TestPki {
    fn new() -> Self {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Arkhe Pool Test SPIRE CA");
        let ca_key = KeyPair::generate().expect("ca key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
        let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);
        Self {
            ca_pem: ca_cert.pem().into_bytes(),
            ca_issuer,
        }
    }

    fn issue_svid(&self, cn: &str, spiffe_uri: &str) -> (Vec<u8>, Vec<u8>) {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.subject_alt_names = vec![
            SanType::DnsName("localhost".try_into().expect("dns")),
            SanType::URI(spiffe_uri.try_into().expect("uri")),
        ];
        let key = KeyPair::generate().expect("leaf key");
        let cert = params
            .signed_by(&key, &self.ca_issuer)
            .expect("sign leaf");
        (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
    }
}

struct MockKmsHandle {
    addr: SocketAddr,
    handshakes: Arc<AtomicU64>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl MockKmsHandle {
    fn accepted_handshakes(&self) -> u64 {
        self.handshakes.load(Ordering::Relaxed)
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

async fn spawn_mock_kms(
    tls_config: MtlsServerConfig,
    expected_key_id: String,
    secret_key: Arc<arkhe_pqc_core::MlDsa65PrivateKey>,
    keep_alive: bool,
) -> MockKmsHandle {
    let rustls_cfg = tls_config.build_rustls_config().expect("kms rustls cfg");
    let acceptor = TlsAcceptor::from(rustls_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind kms");
    let addr = listener.local_addr().expect("kms local addr");
    let tls_config = Arc::new(tls_config);
    let handshakes = Arc::new(AtomicU64::new(0));
    let handshakes_loop = Arc::clone(&handshakes);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                res = listener.accept() => {
                    let Ok((tcp, _)) = res else { continue; };
                    let _ = tcp.set_nodelay(true);
                    let acceptor = acceptor.clone();
                    let tls_config = Arc::clone(&tls_config);
                    let expected_key_id = expected_key_id.clone();
                    let secret_key = Arc::clone(&secret_key);
                    let handshakes = Arc::clone(&handshakes_loop);
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else { return; };
                        handshakes.fetch_add(1, Ordering::Relaxed);
                        let spiffe_ok = tls
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|c| c.first())
                            .map(|leaf| tls_config.authorize_client_cert_der(leaf.as_ref()).is_ok())
                            .unwrap_or(false);
                        let (r, mut w) = tokio::io::split(tls);
                        if !spiffe_ok {
                            let resp = KmsSignResponse::Err("SPIFFE não autorizado".to_string());
                            let mut body = serde_json::to_string(&resp).unwrap();
                            body.push('\n');
                            let _ = w.write_all(body.as_bytes()).await;
                            let _ = w.flush().await;
                            return;
                        }
                        let mut reader = BufReader::new(r);
                        let mut buf = Vec::new();
                        while let Ok(BoundedLineRead::Line) =
                            read_bounded_line(&mut reader, &mut buf, DEFAULT_MAX_NDJSON_LINE_BYTES)
                                .await
                        {
                            let line = String::from_utf8_lossy(&buf);
                            let resp = match serde_json::from_str::<KmsSignRequest>(line.trim()) {
                                Ok(req) if req.key_id == expected_key_id => {
                                    let msg = hex::decode(&req.message_hex).unwrap_or_default();
                                    let ctx = hex::decode(&req.context_hex).unwrap_or_default();
                                    match secret_key.sign(&msg, &ctx) {
                                        Ok(sig) => KmsSignResponse::Signature {
                                            signature_hex: hex::encode(sig),
                                        },
                                        Err(e) => KmsSignResponse::Err(e.to_string()),
                                    }
                                }
                                Ok(req) => {
                                    KmsSignResponse::Err(format!("chave desconhecida: {}", req.key_id))
                                }
                                Err(e) => KmsSignResponse::Err(format!("requisição inválida: {e}")),
                            };
                            let mut out = serde_json::to_string(&resp).unwrap();
                            out.push('\n');
                            if w.write_all(out.as_bytes()).await.is_err() || w.flush().await.is_err()
                            {
                                break;
                            }
                            if !keep_alive {
                                break;
                            }
                        }
                        let _ = w.shutdown().await;
                    });
                }
            }
        }
    });

    MockKmsHandle {
        addr,
        handshakes,
        shutdown_tx: Some(shutdown_tx),
        task: Some(task),
    }
}

struct FullStack {
    _tmp: TempDir,
    client: Arc<MtlsEvidentialClient>,
    service_handle: arkhe_evidence_service::MtlsServerHandle,
    witness_handles: Vec<arkhe_evidence_service::WitnessNodeServerHandle>,
    witness_clients: Vec<Arc<RemoteMtlsWitness>>,
    kms_handle: MockKmsHandle,
    kms_signer: Arc<KmsEnclaveSigner>,
}

async fn build_full_stack(
    client_pool: MtlsPoolConfig,
    witness_pool: MtlsPoolConfig,
    kms_session: KmsSessionConfig,
    server_keepalive: MtlsKeepAliveConfig,
    kms_keepalive: bool,
) -> FullStack {
    let tmp = TempDir::new().expect("tempdir");
    let pki = TestPki::new();

    let service_spiffe = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let client_spiffe = "spiffe://arkhe.local/ns/ops/sa/arkhe-agi";
    let kms_spiffe = "spiffe://arkhe.local/ns/kms/sa/hsm-signer";

    let (srv_cert, srv_key) = pki.issue_svid("evidence-svc", service_spiffe);
    let (cli_cert, cli_key) = pki.issue_svid("agi-client", client_spiffe);
    let (kms_cert, kms_key) = pki.issue_svid("kms-hsm", kms_spiffe);

    let (kms_pk, kms_sk) = generate_ml_dsa_65_keypair().expect("ml-dsa-65 keygen");
    let kms_pk_bytes = kms_pk.to_bytes();
    let kms_pk_hex = hex::encode(kms_pk_bytes);
    let measurement = "hsm-kms-pool-test-v1".to_string();
    let report_data_hex = hex::encode(derive_report_data(&kms_pk_bytes));

    let att_root_sk = SigningKey::from_bytes(&[0x77u8; 32]);
    let att_root_pk_hex = hex::encode(att_root_sk.verifying_key().to_bytes());
    let att_msg =
        TeeAttestationEvidence::signing_bytes(TeePlatform::HsmKms, &measurement, &report_data_hex);
    let att_sig = att_root_sk.sign(&att_msg);
    let attestation = TeeAttestationEvidence {
        platform: TeePlatform::HsmKms,
        enclave_measurement_hex: measurement.clone(),
        report_data_hex,
        attestation_chain_sig_hex: hex::encode(att_sig.to_bytes()),
    };

    let kms_key_id = "kms-pool-key-01".to_string();
    let kms_handle = spawn_mock_kms(
        MtlsServerConfig {
            server_cert_chain_pem: kms_cert,
            server_private_key_pem: kms_key,
            client_ca_cert_pem: pki.ca_pem.clone(),
            allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(service_spiffe).unwrap()],
        },
        kms_key_id.clone(),
        Arc::new(kms_sk),
        kms_keepalive,
    )
    .await;

    let kms_signer = Arc::new(
        KmsEnclaveSigner::with_session_config(
            KmsSignerConfig {
                endpoint: kms_handle.addr.to_string(),
                server_name: "localhost".to_string(),
                workload_spiffe_id: SpiffeIdentity::parse(service_spiffe).unwrap(),
                expected_kms_spiffe_id: SpiffeIdentity::parse(kms_spiffe).unwrap(),
                client_cert_pem: srv_cert.clone(),
                client_key_pem: srv_key.clone(),
                ca_bundle_pem: pki.ca_pem.clone(),
                key_id: kms_key_id,
                public_key_hex: kms_pk_hex.clone(),
                attestation,
                attestation_root_public_key_hex: att_root_pk_hex.clone(),
                connect_timeout: Duration::from_secs(3),
                rpc_timeout: Duration::from_secs(5),
            },
            kms_session,
        )
        .expect("kms signer"),
    );

    let witness_enclave_trust = PinnedEnclaveTrust {
        expected_platform: TeePlatform::HsmKms,
        expected_measurement_hex: measurement,
        attestation_root_public_key_hex: att_root_pk_hex,
        pinned_public_key_hex: kms_pk_hex,
        trusted_witnesses: Vec::new(),
        witness_quorum_threshold: 2,
    };

    let mut witness_handles = Vec::new();
    let mut witness_clients = Vec::new();
    let mut witnesses_dyn: Vec<Arc<dyn RemoteWitness>> = Vec::new();
    let mut trusted_witnesses = Vec::new();

    for (wid, seed) in [("w-alpha", [0x11u8; 32]), ("w-beta", [0x22u8; 32])] {
        let w_spiffe = format!("spiffe://arkhe.local/ns/witness/sa/{wid}");
        let (w_cert, w_key) = pki.issue_svid(wid, &w_spiffe);
        let node = Arc::new(
            WitnessNodeService::open(
                wid,
                SigningKey::from_bytes(&seed),
                witness_enclave_trust.clone(),
                tmp.path().join(format!("{wid}.state.json")),
            )
            .expect("witness node"),
        );
        let w_pk_hex = node.public_key_hex();
        let w_handle = spawn_witness_mtls_server_with_config(
            "127.0.0.1:0".parse().unwrap(),
            MtlsServerConfig {
                server_cert_chain_pem: w_cert,
                server_private_key_pem: w_key,
                client_ca_cert_pem: pki.ca_pem.clone(),
                allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(service_spiffe).unwrap()],
            },
            node,
            server_keepalive,
        )
        .await
        .expect("spawn witness");

        let w_client = Arc::new(
            RemoteMtlsWitness::with_pool_config(
                RemoteMtlsWitnessConfig {
                    witness_id: wid.to_string(),
                    public_key_hex: w_pk_hex,
                    endpoint: w_handle.addr.to_string(),
                    server_name: "localhost".to_string(),
                    workload_spiffe_id: SpiffeIdentity::parse(service_spiffe).unwrap(),
                    expected_witness_spiffe_id: SpiffeIdentity::parse(&w_spiffe).unwrap(),
                    client_cert_pem: srv_cert.clone(),
                    client_key_pem: srv_key.clone(),
                    ca_bundle_pem: pki.ca_pem.clone(),
                    connect_timeout: Duration::from_secs(3),
                    rpc_timeout: Duration::from_secs(5),
                },
                witness_pool,
            )
            .expect("remote witness"),
        );

        trusted_witnesses.push(w_client.trusted_descriptor());
        witnesses_dyn.push(Arc::clone(&w_client) as Arc<dyn RemoteWitness>);
        witness_clients.push(w_client);
        witness_handles.push(w_handle);
    }

    let pinned_trust = kms_signer.pinned_trust(trusted_witnesses, 2);
    let quorum =
        Arc::new(WitnessQuorumAnchor::new(witnesses_dyn, 2, pinned_trust.clone()).expect("quorum"));
    let service = Arc::new(
        TeeEvidentialService::open(
            tmp.path().join("evidence.wal"),
            Arc::clone(&kms_signer) as Arc<dyn EnclaveSigner>,
            quorum,
        )
        .await
        .expect("open service"),
    );

    let service_handle = spawn_mtls_service_with_config(
        "127.0.0.1:0".parse().unwrap(),
        MtlsServerConfig {
            server_cert_chain_pem: srv_cert,
            server_private_key_pem: srv_key,
            client_ca_cert_pem: pki.ca_pem.clone(),
            allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(client_spiffe).unwrap()],
        },
        service,
        server_keepalive,
    )
    .await
    .expect("spawn service");

    let client = Arc::new(
        MtlsEvidentialClient::with_pool_config(
            MtlsClientConfig {
                endpoint: service_handle.addr.to_string(),
                server_name: "localhost".to_string(),
                workload_spiffe_id: SpiffeIdentity::parse(client_spiffe).unwrap(),
                expected_server_spiffe_id: SpiffeIdentity::parse(service_spiffe).unwrap(),
                client_cert_pem: cli_cert,
                client_key_pem: cli_key,
                ca_bundle_pem: pki.ca_pem,
                pinned_trust,
                connect_timeout: Duration::from_secs(3),
                rpc_timeout: Duration::from_secs(5),
            },
            client_pool,
        )
        .expect("mtls client")
        .with_consistency_verification(true),
    );

    FullStack {
        _tmp: tmp,
        client,
        service_handle,
        witness_handles,
        witness_clients,
        kms_handle,
        kms_signer,
    }
}

#[tokio::test]
async fn persistent_pools_reuse_connections_across_all_three_hops() {
    let client_pool = MtlsPoolConfig {
        max_pool_size: 4,
        ..MtlsPoolConfig::default()
    };
    let stack = build_full_stack(
        client_pool,
        default_witness_pool_config(),
        KmsSessionConfig::default(),
        MtlsKeepAliveConfig::default(),
        true,
    )
    .await;

    // 1. Fase sequencial: 8 appends (com verify_consistency_on_advance habilitado -> 7 consistency_proof extras)
    //    + 3 leituras = 18 RPCs no total sobre uma única conexão mTLS persistente.
    for i in 0..8u32 {
        let receipt = stack
            .client
            .append(format!("seq-record-{i}").into_bytes())
            .await
            .expect("append sequencial");
        assert_eq!(receipt.record.index, u64::from(i));
    }
    assert_eq!(stack.client.len().await.expect("len"), 8);
    assert!(stack
        .client
        .latest_checkpoint()
        .await
        .expect("checkpoint")
        .is_some());
    assert!(!stack.client.public_key_hex().await.expect("pk").is_empty());

    assert_eq!(
        stack.service_handle.accepted_handshakes(),
        1,
        "servidor evidencial deve reutilizar uma única conexão mTLS em carga sequencial"
    );
    assert_eq!(stack.client.connection_dials(), 1);
    assert_eq!(stack.client.connection_reuses(), 17);

    assert_eq!(
        stack.kms_handle.accepted_handshakes(),
        1,
        "KMS keep-alive deve aceitar apenas 1 handshake mTLS em carga sequencial"
    );
    assert_eq!(stack.kms_signer.connection_dials(), 1);
    assert_eq!(stack.kms_signer.connection_reuses(), 7);

    for (wh, wc) in stack
        .witness_handles
        .iter()
        .zip(stack.witness_clients.iter())
    {
        assert_eq!(
            wh.accepted_handshakes(),
            1,
            "testemunha '{}' deve aceitar apenas 1 handshake mTLS",
            wc.witness_id()
        );
        assert_eq!(wc.connection_dials(), 1);
        assert_eq!(wc.connection_reuses(), 7);
    }

    // 2. Fase concorrente: 8 appends simultâneos com pool limitado a max_pool_size = 4.
    let mut join_set = tokio::task::JoinSet::new();
    for i in 0..8u32 {
        let c = Arc::clone(&stack.client);
        join_set.spawn(async move {
            c.append(format!("conc-record-{i}").into_bytes())
                .await
                .expect("append concorrente")
        });
    }
    while let Some(res) = join_set.join_next().await {
        res.expect("task join");
    }

    assert_eq!(stack.client.len().await.expect("len final"), 16);
    assert!(
        stack.service_handle.accepted_handshakes() <= 4,
        "pool limitado a 4 deve realizar no máximo 4 handshakes mTLS (obtido {})",
        stack.service_handle.accepted_handshakes()
    );
    assert_eq!(
        stack.kms_handle.accepted_handshakes(),
        1,
        "KMS continua reutilizando a mesma sessão mTLS entre lotes"
    );
    for wh in &stack.witness_handles {
        assert_eq!(
            wh.accepted_handshakes(),
            1,
            "testemunha continua reutilizando a mesma conexão mTLS entre lotes"
        );
    }

    stack.service_handle.shutdown().await;
    for wh in stack.witness_handles {
        wh.shutdown().await;
    }
    stack.kms_handle.shutdown().await;
}

#[tokio::test]
async fn idle_timeout_max_age_and_server_close_reconnect_and_never_retry_append() {
    // 1. Testa expiração por ociosidade e tempo máximo de vida no pool do cliente.
    let short_pool = MtlsPoolConfig {
        max_pool_size: 2,
        idle_timeout: Duration::from_millis(80),
        max_connection_age: Duration::from_millis(160),
        max_line_bytes: DEFAULT_MAX_NDJSON_LINE_BYTES,
    };
    let stack = build_full_stack(
        short_pool,
        default_witness_pool_config(),
        KmsSessionConfig::default(),
        MtlsKeepAliveConfig::default(),
        true,
    )
    .await;

    assert_eq!(stack.client.len().await.expect("len 1"), 0);
    assert_eq!(stack.client.connection_dials(), 1);

    // Reutiliza dentro da janela de ociosidade.
    assert_eq!(stack.client.len().await.expect("len 2"), 0);
    assert_eq!(stack.client.connection_dials(), 1);
    assert_eq!(stack.client.connection_reuses(), 1);

    // Excede idle_timeout (80ms) -> descarta socket ocioso e realiza novo handshake.
    tokio::time::sleep(Duration::from_millis(110)).await;
    assert_eq!(stack.client.len().await.expect("len 3"), 0);
    assert_eq!(stack.client.connection_dials(), 2);

    // Mantém conexão ativa em intervalos curtos (50ms) até ultrapassar max_connection_age (160ms).
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(stack.client.len().await.expect("len keepalive"), 0);
    }
    assert!(
        stack.client.connection_dials() >= 3,
        "max_connection_age deve forçar reconexão limpa mesmo sem ociosidade"
    );

    stack.service_handle.shutdown().await;
    for wh in stack.witness_handles {
        wh.shutdown().await;
    }
    stack.kms_handle.shutdown().await;

    // 2. Testa servidor que fecha conexão após 1 RPC:
    //    - RPC idempotente (Len) tenta novamente uma vez em conexão nova e tem sucesso;
    //    - RPC não idempotente (Append) falha fechado sem auto-retry após escrever no socket reutilizado.
    let pki = TestPki::new();
    let srv_spiffe = "spiffe://arkhe.local/ns/evidence/sa/mock-drop";
    let cli_spiffe = "spiffe://arkhe.local/ns/ops/sa/mock-cli";
    let (srv_cert, srv_key) = pki.issue_svid("mock-drop", srv_spiffe);
    let (cli_cert, cli_key) = pki.issue_svid("mock-cli", cli_spiffe);

    let srv_tls = MtlsServerConfig {
        server_cert_chain_pem: srv_cert,
        server_private_key_pem: srv_key,
        client_ca_cert_pem: pki.ca_pem.clone(),
        allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(cli_spiffe).unwrap()],
    };
    let acceptor = TlsAcceptor::from(srv_tls.build_rustls_config().unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    let seen_appends = Arc::new(AtomicU64::new(0));
    let seen_appends_loop = Arc::clone(&seen_appends);
    let (mock_stop_tx, mut mock_stop_rx) = oneshot::channel::<()>();

    let mock_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut mock_stop_rx => break,
                res = listener.accept() => {
                    let Ok((tcp, _)) = res else { continue; };
                    let acceptor = acceptor.clone();
                    let seen_appends = Arc::clone(&seen_appends_loop);
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else { return; };
                        let (r, mut w) = tokio::io::split(tls);
                        let mut reader = BufReader::new(r);
                        let mut buf = Vec::new();
                        // Responde apenas à primeira linha (Len) e fecha sem responder a segunda.
                        if let Ok(BoundedLineRead::Line) = read_bounded_line(&mut reader, &mut buf, 1024 * 1024).await {
                            let line = String::from_utf8_lossy(&buf);
                            if let Ok(req) = serde_json::from_str::<DaemonRequest>(line.trim()) {
                                if matches!(req, DaemonRequest::Append { .. }) {
                                    seen_appends.fetch_add(1, Ordering::Relaxed);
                                    return;
                                }
                                let mut out = serde_json::to_string(&DaemonResponse::Len(42)).unwrap();
                                out.push('\n');
                                let _ = w.write_all(out.as_bytes()).await;
                                let _ = w.flush().await;
                            }
                        }
                        // Aguarda a segunda linha chegar e fecha abruptamente sem responder.
                        if let Ok(BoundedLineRead::Line) = read_bounded_line(&mut reader, &mut buf, 1024 * 1024).await {
                            let line = String::from_utf8_lossy(&buf);
                            if let Ok(DaemonRequest::Append { .. }) = serde_json::from_str::<DaemonRequest>(line.trim()) {
                                seen_appends.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        let _ = w.shutdown().await;
                    });
                }
            }
        }
    });

    let dummy_trust = PinnedEnclaveTrust {
        expected_platform: TeePlatform::HsmKms,
        expected_measurement_hex: "00".repeat(32),
        attestation_root_public_key_hex: "00".repeat(32),
        pinned_public_key_hex: "00".repeat(32),
        trusted_witnesses: Vec::new(),
        witness_quorum_threshold: 1,
    };
    let client = MtlsEvidentialClient::with_pool_config(
        MtlsClientConfig {
            endpoint: mock_addr.to_string(),
            server_name: "localhost".to_string(),
            workload_spiffe_id: SpiffeIdentity::parse(cli_spiffe).unwrap(),
            expected_server_spiffe_id: SpiffeIdentity::parse(srv_spiffe).unwrap(),
            client_cert_pem: cli_cert,
            client_key_pem: cli_key,
            ca_bundle_pem: pki.ca_pem,
            pinned_trust: dummy_trust,
            connect_timeout: Duration::from_secs(3),
            rpc_timeout: Duration::from_secs(5),
        },
        MtlsPoolConfig::default(),
    )
    .expect("mock client");

    // 1a chamada Len abre a conexão 1.
    assert_eq!(client.len().await.expect("len 1"), 42);
    assert_eq!(client.connection_dials(), 1);

    // 2a chamada Len reutiliza a conexão 1 (que fecha sem responder) -> retry transparente abre conexão 2 e tem sucesso!
    assert_eq!(client.len().await.expect("len 2 com retry"), 42);
    assert_eq!(client.connection_dials(), 2);

    // 3a chamada é Append na conexão 2 reutilizada (que fecha sem responder) -> NÃO deve fazer retry automático!
    let append_err = client
        .append(b"nao-duplicar".to_vec())
        .await
        .expect_err("append em socket reutilizado quebrado deve falhar fechado sem retry");
    assert!(matches!(append_err, EvidenceClientError::Unavailable(_)));
    assert_eq!(
        client.connection_dials(),
        2,
        "Append não pode discar nova conexão automaticamente após envio em socket reutilizado"
    );
    assert_eq!(
        seen_appends.load(Ordering::Relaxed),
        1,
        "servidor deve ter recebido o Append exatamente uma vez (sem duplicação)"
    );

    let _ = mock_stop_tx.send(());
    let _ = mock_task.await;
}

#[tokio::test]
async fn kms_signer_works_against_keepalive_and_oneshot_servers() {
    let pki = TestPki::new();
    let svc_spiffe = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let kms_spiffe = "spiffe://arkhe.local/ns/kms/sa/hsm-signer";
    let (svc_cert, svc_key) = pki.issue_svid("evidence-svc", svc_spiffe);
    let (kms_cert, kms_key) = pki.issue_svid("kms-hsm", kms_spiffe);

    let (kms_pk, kms_sk) = generate_ml_dsa_65_keypair().expect("ml-dsa-65 keygen");
    let kms_sk = Arc::new(kms_sk);
    let kms_pk_bytes = kms_pk.to_bytes();
    let kms_pk_hex = hex::encode(kms_pk_bytes);
    let measurement = "kms-mode-test".to_string();
    let report_data_hex = hex::encode(derive_report_data(&kms_pk_bytes));
    let att_root_sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let att_root_pk_hex = hex::encode(att_root_sk.verifying_key().to_bytes());
    let att_msg =
        TeeAttestationEvidence::signing_bytes(TeePlatform::HsmKms, &measurement, &report_data_hex);
    let att_sig = att_root_sk.sign(&att_msg);
    let attestation = TeeAttestationEvidence {
        platform: TeePlatform::HsmKms,
        enclave_measurement_hex: measurement,
        report_data_hex,
        attestation_chain_sig_hex: hex::encode(att_sig.to_bytes()),
    };

    // Caso A: servidor KMS keep-alive -> 5 assinaturas sobre 1 único handshake mTLS.
    let ka_kms = spawn_mock_kms(
        MtlsServerConfig {
            server_cert_chain_pem: kms_cert.clone(),
            server_private_key_pem: kms_key.clone(),
            client_ca_cert_pem: pki.ca_pem.clone(),
            allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(svc_spiffe).unwrap()],
        },
        "key-ka".to_string(),
        Arc::clone(&kms_sk),
        true,
    )
    .await;

    let ka_signer = Arc::new(
        KmsEnclaveSigner::new(KmsSignerConfig {
            endpoint: ka_kms.addr.to_string(),
            server_name: "localhost".to_string(),
            workload_spiffe_id: SpiffeIdentity::parse(svc_spiffe).unwrap(),
            expected_kms_spiffe_id: SpiffeIdentity::parse(kms_spiffe).unwrap(),
            client_cert_pem: svc_cert.clone(),
            client_key_pem: svc_key.clone(),
            ca_bundle_pem: pki.ca_pem.clone(),
            key_id: "key-ka".to_string(),
            public_key_hex: kms_pk_hex.clone(),
            attestation: attestation.clone(),
            attestation_root_public_key_hex: att_root_pk_hex.clone(),
            connect_timeout: Duration::from_secs(3),
            rpc_timeout: Duration::from_secs(5),
        })
        .expect("ka signer"),
    );

    let signer_for_blocking = Arc::clone(&ka_signer);
    tokio::task::spawn_blocking(move || {
        for i in 0..5u8 {
            let sig = signer_for_blocking
                .sign_checkpoint_bytes(&[i; 32])
                .expect("sign keep-alive");
            assert!(!sig.is_empty());
        }
    })
    .await
    .expect("join ka");

    assert_eq!(ka_kms.accepted_handshakes(), 1);
    assert_eq!(ka_signer.connection_dials(), 1);
    assert_eq!(ka_signer.connection_reuses(), 4);
    ka_kms.shutdown().await;

    // Caso B: servidor KMS one-shot (fecha após 1 resposta) -> 4 assinaturas com reconexão transparente.
    let os_kms = spawn_mock_kms(
        MtlsServerConfig {
            server_cert_chain_pem: kms_cert,
            server_private_key_pem: kms_key,
            client_ca_cert_pem: pki.ca_pem.clone(),
            allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(svc_spiffe).unwrap()],
        },
        "key-os".to_string(),
        kms_sk,
        false,
    )
    .await;

    let os_signer = Arc::new(
        KmsEnclaveSigner::new(KmsSignerConfig {
            endpoint: os_kms.addr.to_string(),
            server_name: "localhost".to_string(),
            workload_spiffe_id: SpiffeIdentity::parse(svc_spiffe).unwrap(),
            expected_kms_spiffe_id: SpiffeIdentity::parse(kms_spiffe).unwrap(),
            client_cert_pem: svc_cert,
            client_key_pem: svc_key,
            ca_bundle_pem: pki.ca_pem,
            key_id: "key-os".to_string(),
            public_key_hex: kms_pk_hex,
            attestation,
            attestation_root_public_key_hex: att_root_pk_hex,
            connect_timeout: Duration::from_secs(3),
            rpc_timeout: Duration::from_secs(5),
        })
        .expect("os signer"),
    );

    let signer_for_blocking = Arc::clone(&os_signer);
    tokio::task::spawn_blocking(move || {
        for i in 0..4u8 {
            let sig = signer_for_blocking
                .sign_checkpoint_bytes(&[i + 10; 32])
                .expect("sign one-shot");
            assert!(!sig.is_empty());
        }
    })
    .await
    .expect("join os");

    assert_eq!(os_kms.accepted_handshakes(), 4);
    assert_eq!(os_signer.connection_dials(), 4);
    os_kms.shutdown().await;
}

#[tokio::test]
async fn benchmark_append_before_vs_after_connection_pooling() {
    const ITERATIONS: usize = 30;

    async fn run_bench(
        label: &str,
        client_pool: MtlsPoolConfig,
        witness_pool: MtlsPoolConfig,
        kms_session: KmsSessionConfig,
    ) -> (Duration, Duration, f64, u64) {
        let stack = build_full_stack(
            client_pool,
            witness_pool,
            kms_session,
            MtlsKeepAliveConfig::default(),
            true,
        )
        .await;

        // Aquecimento inicial (1 append).
        let _ = stack
            .client
            .append(b"warmup".to_vec())
            .await
            .expect("warmup append");

        let mut latencies = Vec::with_capacity(ITERATIONS);
        let wall_start = Instant::now();
        for i in 0..ITERATIONS {
            let t0 = Instant::now();
            let _ = stack
                .client
                .append(format!("bench-payload-{i}").into_bytes())
                .await
                .expect("bench append");
            latencies.push(t0.elapsed());
        }
        let wall = wall_start.elapsed();
        latencies.sort();

        let p50 = latencies[latencies.len() / 2];
        let p95_idx = ((latencies.len() * 95) / 100).min(latencies.len() - 1);
        let p95 = latencies[p95_idx];
        let ops_per_sec = ITERATIONS as f64 / wall.as_secs_f64();

        let total_handshakes = stack.service_handle.accepted_handshakes()
            + stack.kms_handle.accepted_handshakes()
            + stack
                .witness_handles
                .iter()
                .map(|w| w.accepted_handshakes())
                .sum::<u64>();

        eprintln!(
            "[BENCH {label}] N={ITERATIONS} throughput={ops_per_sec:.1} ops/s p50={:.2}ms p95={:.2}ms total_mtls_handshakes={total_handshakes}",
            p50.as_secs_f64() * 1000.0,
            p95.as_secs_f64() * 1000.0,
        );

        stack.service_handle.shutdown().await;
        for wh in stack.witness_handles {
            wh.shutdown().await;
        }
        stack.kms_handle.shutdown().await;

        (p50, p95, ops_per_sec, total_handshakes)
    }

    let no_reuse_pool = MtlsPoolConfig {
        max_pool_size: 4,
        idle_timeout: Duration::ZERO,
        max_connection_age: Duration::ZERO,
        max_line_bytes: DEFAULT_MAX_NDJSON_LINE_BYTES,
    };
    let no_reuse_kms = KmsSessionConfig {
        idle_timeout: Duration::ZERO,
        max_connection_age: Duration::ZERO,
    };

    let (before_p50, before_p95, before_ops, before_hs) = run_bench(
        "BEFORE(per-rpc)",
        no_reuse_pool,
        no_reuse_pool,
        no_reuse_kms,
    )
    .await;

    let (after_p50, after_p95, after_ops, after_hs) = run_bench(
        "AFTER(pooled)",
        MtlsPoolConfig::default(),
        default_witness_pool_config(),
        KmsSessionConfig::default(),
    )
    .await;

    eprintln!(
        "[BENCH DELTA] handshakes: {before_hs} -> {after_hs} | p50: {:.2}ms -> {:.2}ms | p95: {:.2}ms -> {:.2}ms | throughput: {:.1} -> {:.1} ops/s",
        before_p50.as_secs_f64() * 1000.0,
        after_p50.as_secs_f64() * 1000.0,
        before_p95.as_secs_f64() * 1000.0,
        after_p95.as_secs_f64() * 1000.0,
        before_ops,
        after_ops,
    );

    assert!(
        before_hs >= (ITERATIONS as u64) * 4,
        "baseline sem pool deve realizar handshakes por RPC (obtido {before_hs})"
    );
    assert_eq!(
        after_hs, 4,
        "com pool persistente devem ocorrer exatamente 4 handshakes (1 serviço + 1 KMS + 2 testemunhas)"
    );
    assert!(
        after_p50 < before_p50,
        "p50 com pool ({after_p50:?}) deve ser menor que sem pool ({before_p50:?})"
    );
}
