//! Testes ponta a ponta para `arkhe-evidence-service` com assinador KMS/HSM (`TeePlatform::HsmKms`)
//! e três processos independentes `arkhe-witness-node` sobre mTLS + SPIFFE.
//!
//! Valida:
//! 1. Recusa de inicialização quando credenciais KMS ou endpoints de testemunhas estão ausentes;
//! 2. Assinatura via KMS remoto sem exportar chave privada e ancoragem em 3 nós testemunha OS;
//! 3. Continuidade com 1 testemunha parada (quórum 2-de-3) e falha fechada ao parar 2 testemunhas;
//! 4. Persistência em disco do estado da testemunha entre reinícios e rejeição de equivocação;
//! 5. Falha fechada quando o endpoint KMS fica indisponível;
//! 6. Timeouts em `RemoteMtlsWitness` contra testemunha travada.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arkhe_evidence_client::{
    EvidentialClient, MtlsClientConfig, MtlsEvidentialClient, PinnedEnclaveTrust, SignedCheckpoint,
    SpiffeIdentity, TeeAttestationEvidence, TeePlatform, TrustedWitness,
};
use arkhe_evidence_service::{
    KmsSignRequest, KmsSignResponse, MtlsServerConfig, RemoteMtlsWitness, RemoteMtlsWitnessConfig,
    RemoteWitness, WitnessNodeService,
};
use arkhe_pqc_core::generate_ml_dsa_65_keypair;
use arkhe_tee::derive_report_data;
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Deserialize)]
struct WitnessReadyMeta {
    addr: String,
    witness_id: String,
    public_key_hex: String,
}

#[derive(Deserialize)]
struct ServiceReadyMeta {
    addr: String,
    pinned_trust: PinnedEnclaveTrust,
}

#[derive(Serialize)]
struct RemoteWitnessEntryJson {
    witness_id: String,
    public_key_hex: String,
    endpoint: String,
    server_name: String,
    expected_spiffe_id: String,
}

struct TestPki {
    ca_pem: Vec<u8>,
    ca_cert: rcgen::Certificate,
    ca_key: KeyPair,
}

impl TestPki {
    fn new() -> Self {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Arkhe Test SPIRE Root CA");
        let ca_key = KeyPair::generate().expect("ca key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
        Self {
            ca_pem: ca_cert.pem().into_bytes(),
            ca_cert,
            ca_key,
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
            .signed_by(&key, &self.ca_cert, &self.ca_key)
            .expect("sign leaf");
        (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
    }
}

struct MockKmsHandle {
    addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl MockKmsHandle {
    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

async fn spawn_mock_kms_server(
    tls_config: MtlsServerConfig,
    expected_key_id: String,
    secret_key: Arc<arkhe_pqc_core::MlDsa65PrivateKey>,
) -> MockKmsHandle {
    let rustls_cfg = tls_config.build_rustls_config().expect("kms rustls cfg");
    let acceptor = TlsAcceptor::from(rustls_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind kms");
    let addr = listener.local_addr().expect("kms local addr");
    let tls_config = Arc::new(tls_config);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                res = listener.accept() => {
                    let Ok((tcp, _)) = res else { continue; };
                    let acceptor = acceptor.clone();
                    let tls_config = Arc::clone(&tls_config);
                    let expected_key_id = expected_key_id.clone();
                    let secret_key = Arc::clone(&secret_key);
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else { return; };
                        let spiffe_ok = tls
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|c| c.first())
                            .map(|leaf| tls_config.authorize_client_cert_der(leaf.as_ref()).is_ok())
                            .unwrap_or(false);
                        let (r, mut w) = tokio::io::split(tls);
                        if !spiffe_ok {
                            let resp = KmsSignResponse::Err("SPIFFE não autorizado no KMS".to_string());
                            let mut body = serde_json::to_string(&resp).unwrap();
                            body.push('\n');
                            let _ = w.write_all(body.as_bytes()).await;
                            return;
                        }
                        let mut reader = BufReader::new(r);
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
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
                            Ok(req) => KmsSignResponse::Err(format!("chave desconhecida: {}", req.key_id)),
                            Err(e) => KmsSignResponse::Err(format!("requisição inválida: {e}")),
                        };
                        let mut out = serde_json::to_string(&resp).unwrap();
                        out.push('\n');
                        let _ = w.write_all(out.as_bytes()).await;
                        let _ = w.flush().await;
                    });
                }
            }
        }
    });

    MockKmsHandle {
        addr,
        shutdown_tx: Some(shutdown_tx),
        task: Some(task),
    }
}

fn write_secret_file(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).expect("escrever arquivo secreto");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .expect("definir permissão 0600 no arquivo secreto");
    }
}

fn wait_for_file(path: &Path, timeout: Duration) -> Vec<u8> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.is_file() {
            if let Ok(bytes) = std::fs::read(path) {
                if !bytes.is_empty() {
                    return bytes;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    panic!("tempo limite aguardando arquivo '{}'", path.display());
}

#[test]
fn evidence_service_binary_refuses_startup_without_kms_or_witnesses() {
    let bin = env!("CARGO_BIN_EXE_arkhe-evidence-service");
    let tmp = TempDir::new().expect("tempdir");
    let pki = TestPki::new();
    let (srv_cert, srv_key) = pki.issue_svid(
        "evidence-svc",
        "spiffe://arkhe.local/ns/evidence/sa/tee-log",
    );

    let ca_path = tmp.path().join("ca.pem");
    let cert_path = tmp.path().join("srv.pem");
    let key_path = tmp.path().join("srv.key");
    std::fs::write(&ca_path, &pki.ca_pem).unwrap();
    std::fs::write(&cert_path, &srv_cert).unwrap();
    std::fs::write(&key_path, &srv_key).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Tenta iniciar sem credenciais KMS nem lista de testemunhas: deve falhar fechado.
    let output = Command::new(bin)
        .env_clear()
        .env("ARKHE_EVIDENCE_BIND", "127.0.0.1:0")
        .env("ARKHE_EVIDENCE_WAL_PATH", tmp.path().join("wal.log"))
        .env("ARKHE_EVIDENCE_SERVER_CERT_PEM", &cert_path)
        .env("ARKHE_EVIDENCE_SERVER_KEY_PEM", &key_path)
        .env("ARKHE_EVIDENCE_CLIENT_CA_PEM", &ca_path)
        .env(
            "ARKHE_EVIDENCE_ALLOWED_SPIFFE_IDS",
            "spiffe://arkhe.local/ns/ops/sa/arkhe-agi-daemon",
        )
        .env(
            "ARKHE_EVIDENCE_WORKLOAD_SPIFFE_ID",
            "spiffe://arkhe.local/ns/evidence/sa/tee-log",
        )
        .output()
        .expect("executar arkhe-evidence-service");

    assert!(
        !output.status.success(),
        "arkhe-evidence-service deve recusar inicialização sem credenciais KMS e testemunhas"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("ARKHE_EVIDENCE_KMS_ENDPOINT"),
        "esperada mensagem indicando credencial KMS obrigatória ausente, obtido: {stderr}"
    );
}

#[tokio::test]
async fn end_to_end_kms_and_three_witness_processes_over_mtls() {
    let evidence_bin = env!("CARGO_BIN_EXE_arkhe-evidence-service");
    let witness_bin = env!("CARGO_BIN_EXE_arkhe-witness-node");
    let tmp = TempDir::new().expect("tempdir");

    let pki = TestPki::new();
    let ca_path = tmp.path().join("ca.pem");
    std::fs::write(&ca_path, &pki.ca_pem).unwrap();

    let service_spiffe = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let client_spiffe = "spiffe://arkhe.local/ns/ops/sa/arkhe-agi";
    let kms_spiffe = "spiffe://arkhe.local/ns/kms/sa/hsm-signer";

    let (srv_cert, srv_key) = pki.issue_svid("evidence-svc", service_spiffe);
    let (cli_cert, cli_key) = pki.issue_svid("agi-client", client_spiffe);
    let (kms_cert, kms_key) = pki.issue_svid("kms-hsm", kms_spiffe);

    let srv_cert_path = tmp.path().join("srv.pem");
    let srv_key_path = tmp.path().join("srv.key");
    std::fs::write(&srv_cert_path, &srv_cert).unwrap();
    std::fs::write(&srv_key_path, &srv_key).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&srv_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 1. Provisiona chave ML-DSA-65 dentro do KMS remoto (nunca entregue ao evidence-service)
    //    e gera o pacote de atestação TeePlatform::HsmKms.
    let (kms_pk, kms_sk) = generate_ml_dsa_65_keypair().expect("ml-dsa-65 keygen");
    let kms_pk_bytes = kms_pk.to_bytes();
    let kms_pk_hex = hex::encode(kms_pk_bytes);
    let measurement = "hsm-kms-arkhe-v1-measurement".to_string();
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
        tdx_quote_bytes: None,
    };
    let att_path = tmp.path().join("kms-attestation.json");
    std::fs::write(&att_path, serde_json::to_vec_pretty(&attestation).unwrap()).unwrap();

    let kms_key_id = "kms-key-arkhe-prod-01".to_string();
    let kms_handle = spawn_mock_kms_server(
        MtlsServerConfig {
            server_cert_chain_pem: kms_cert,
            server_private_key_pem: kms_key,
            client_ca_cert_pem: pki.ca_pem.clone(),
            allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(service_spiffe).unwrap()],
        },
        kms_key_id.clone(),
        Arc::new(kms_sk),
    )
    .await;

    // 2. Provisiona PinnedEnclaveTrust inicial para os nós testemunha (verificação de enclave).
    let witness_enclave_trust = PinnedEnclaveTrust {
        expected_platform: TeePlatform::HsmKms,
        expected_measurement_hex: measurement.clone(),
        attestation_root_public_key_hex: att_root_pk_hex.clone(),
        pinned_public_key_hex: kms_pk_hex.clone(),
        trusted_witnesses: Vec::new(),
        witness_quorum_threshold: 2,
        expected_rtmr_hex: None,
        tdx_pccs_url: None,
        tdx_collateral_cache_dir: None,
        tdx_collateral_ttl_secs: None,
        tdx_offline_cache_only: false,
        require_hardware_tdx_quote: false,
    };
    let witness_trust_path = tmp.path().join("witness-enclave-trust.json");
    std::fs::write(
        &witness_trust_path,
        serde_json::to_vec_pretty(&witness_enclave_trust).unwrap(),
    )
    .unwrap();

    // 3. Inicia 3 processos OS independentes `arkhe-witness-node` com chaves e estados em disco próprios.
    let witness_defs = [
        ("witness-alpha", [0x11u8; 32]),
        ("witness-beta", [0x22u8; 32]),
        ("witness-gamma", [0x33u8; 32]),
    ];
    let mut witness_guards: Vec<ChildGuard> = Vec::new();
    let mut witness_entries: Vec<RemoteWitnessEntryJson> = Vec::new();
    let mut witness_state_paths: Vec<PathBuf> = Vec::new();

    for (wid, seed) in witness_defs {
        let w_spiffe = format!("spiffe://arkhe.local/ns/witness/sa/{wid}");
        let (w_cert, w_key) = pki.issue_svid(wid, &w_spiffe);
        let w_cert_path = tmp.path().join(format!("{wid}.pem"));
        let w_key_path = tmp.path().join(format!("{wid}.key"));
        let w_seed_path = tmp.path().join(format!("{wid}.ed25519.hex"));
        let w_state_path = tmp.path().join(format!("{wid}.state.json"));
        let w_ready_path = tmp.path().join(format!("{wid}.ready.json"));

        std::fs::write(&w_cert_path, &w_cert).unwrap();
        std::fs::write(&w_key_path, &w_key).unwrap();
        std::fs::write(&w_seed_path, hex::encode(seed)).unwrap();

        let child = Command::new(witness_bin)
            .env("ARKHE_WITNESS_ID", wid)
            .env("ARKHE_WITNESS_BIND", "127.0.0.1:0")
            .env("ARKHE_WITNESS_STATE_PATH", &w_state_path)
            .env("ARKHE_WITNESS_SIGNING_KEY_PATH", &w_seed_path)
            .env("ARKHE_WITNESS_PINNED_TRUST_JSON", &witness_trust_path)
            .env("ARKHE_WITNESS_SERVER_CERT_PEM", &w_cert_path)
            .env("ARKHE_WITNESS_SERVER_KEY_PEM", &w_key_path)
            .env("ARKHE_WITNESS_CLIENT_CA_PEM", &ca_path)
            .env("ARKHE_WITNESS_ALLOWED_SPIFFE_IDS", service_spiffe)
            .env("ARKHE_WITNESS_READY_FILE", &w_ready_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn arkhe-witness-node");
        witness_guards.push(ChildGuard::new(child));
        witness_state_paths.push(w_state_path);

        let ready_bytes = wait_for_file(&w_ready_path, Duration::from_secs(10));
        let ready: WitnessReadyMeta =
            serde_json::from_slice(&ready_bytes).expect("parse witness ready");
        assert_eq!(ready.witness_id, wid);
        witness_entries.push(RemoteWitnessEntryJson {
            witness_id: ready.witness_id,
            public_key_hex: ready.public_key_hex,
            endpoint: ready.addr,
            server_name: "localhost".to_string(),
            expected_spiffe_id: w_spiffe,
        });
    }

    let witnesses_json_path = tmp.path().join("witnesses.json");
    std::fs::write(
        &witnesses_json_path,
        serde_json::to_vec_pretty(&witness_entries).unwrap(),
    )
    .unwrap();

    // 4. Inicia o processo OS `arkhe-evidence-service` apontando para o KMS mTLS e as 3 testemunhas.
    let wal_path = tmp.path().join("enclave.wal");
    let svc_ready_path = tmp.path().join("service-ready.json");
    let svc_child = Command::new(evidence_bin)
        .env("ARKHE_EVIDENCE_BIND", "127.0.0.1:0")
        .env("ARKHE_EVIDENCE_WAL_PATH", &wal_path)
        .env("ARKHE_EVIDENCE_SERVER_CERT_PEM", &srv_cert_path)
        .env("ARKHE_EVIDENCE_SERVER_KEY_PEM", &srv_key_path)
        .env("ARKHE_EVIDENCE_CLIENT_CA_PEM", &ca_path)
        .env("ARKHE_EVIDENCE_ALLOWED_SPIFFE_IDS", client_spiffe)
        .env("ARKHE_EVIDENCE_WORKLOAD_SPIFFE_ID", service_spiffe)
        .env("ARKHE_EVIDENCE_KMS_ENDPOINT", kms_handle.addr.to_string())
        .env("ARKHE_EVIDENCE_KMS_KEY_ID", &kms_key_id)
        .env("ARKHE_EVIDENCE_KMS_PUBLIC_KEY_HEX", &kms_pk_hex)
        .env("ARKHE_EVIDENCE_KMS_ATTESTATION_JSON", &att_path)
        .env(
            "ARKHE_EVIDENCE_ATTESTATION_ROOT_PUBKEY_HEX",
            &att_root_pk_hex,
        )
        .env("ARKHE_EVIDENCE_KMS_SPIFFE_ID", kms_spiffe)
        .env("ARKHE_EVIDENCE_WITNESSES_JSON", &witnesses_json_path)
        .env("ARKHE_EVIDENCE_QUORUM", "2")
        .env("ARKHE_EVIDENCE_WITNESS_CONNECT_TIMEOUT_MS", "1000")
        .env("ARKHE_EVIDENCE_WITNESS_RPC_TIMEOUT_MS", "2000")
        .env("ARKHE_EVIDENCE_READY_FILE", &svc_ready_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn arkhe-evidence-service");
    let _svc_guard = ChildGuard::new(svc_child);

    let svc_ready_bytes = wait_for_file(&svc_ready_path, Duration::from_secs(10));
    let svc_ready: ServiceReadyMeta =
        serde_json::from_slice(&svc_ready_bytes).expect("parse service ready");
    assert_eq!(
        svc_ready.pinned_trust.expected_platform,
        TeePlatform::HsmKms
    );
    assert_eq!(svc_ready.pinned_trust.trusted_witnesses.len(), 3);
    assert_eq!(svc_ready.pinned_trust.witness_quorum_threshold, 2);

    // 5. Conecta cliente mTLS + SPIFFE com PinnedEnclaveTrust (TeePlatform::HsmKms).
    let client = MtlsEvidentialClient::new(MtlsClientConfig {
        endpoint: svc_ready.addr,
        server_name: "localhost".to_string(),
        workload_spiffe_id: SpiffeIdentity::parse(client_spiffe).unwrap(),
        expected_server_spiffe_id: SpiffeIdentity::parse(service_spiffe).unwrap(),
        client_cert_pem: cli_cert,
        client_key_pem: cli_key,
        ca_bundle_pem: pki.ca_pem.clone(),
        pinned_trust: svc_ready.pinned_trust.clone(),
        connect_timeout: Duration::from_secs(5),
        rpc_timeout: Duration::from_secs(5),
    })
    .expect("mtls client");

    // Append 1 com 3/3 testemunhas online.
    let r1 = client
        .append(b"registro-kms-quorum-1".to_vec())
        .await
        .expect("append 1 com 3/3 testemunhas");
    assert_eq!(r1.tree_size, 1);
    assert_eq!(r1.checkpoint.attestation.platform, TeePlatform::HsmKms);
    assert!(
        r1.checkpoint.witness_cosignatures.len() >= svc_ready.pinned_trust.witness_quorum_threshold,
        "esperado ao menos {} coassinaturas, obtido {}",
        svc_ready.pinned_trust.witness_quorum_threshold,
        r1.checkpoint.witness_cosignatures.len()
    );
    r1.checkpoint
        .verify_pinned(&svc_ready.pinned_trust)
        .expect("verify_pinned 1");

    // Verifica que ao menos `quorum_threshold` testemunhas persistiram tree_size=1 em disco.
    let mut persisted_count = 0usize;
    for path in &witness_state_paths {
        if let Ok(raw) = std::fs::read_to_string(path) {
            if raw.contains("\"last_tree_size\": 1") {
                persisted_count += 1;
            }
        }
    }
    assert!(
        persisted_count >= svc_ready.pinned_trust.witness_quorum_threshold,
        "esperado ao menos {} testemunhas persistidas com last_tree_size=1, obtido {}",
        svc_ready.pinned_trust.witness_quorum_threshold,
        persisted_count
    );

    // 6. Para 1 testemunha: quórum 2-de-3 ainda deve ser atingido.
    witness_guards[0].stop();
    let r2 = client
        .append(b"registro-kms-quorum-2".to_vec())
        .await
        .expect("append 2 com 2/3 testemunhas");
    assert_eq!(r2.tree_size, 2);
    assert_eq!(r2.checkpoint.witness_cosignatures.len(), 2);
    r2.checkpoint
        .verify_pinned(&svc_ready.pinned_trust)
        .expect("verify_pinned 2");

    // 7. Para uma segunda testemunha (apenas 1/3 online): appends devem falhar fechado!
    witness_guards[1].stop();
    let wal_len_before_quorum_loss = std::fs::metadata(&wal_path).expect("wal meta").len();
    let err = client
        .append(b"registro-sem-quorum".to_vec())
        .await
        .expect_err("append com apenas 1/3 testemunhas deve falhar fechado");
    assert!(
        err.to_string().contains("quórum") || err.to_string().contains("rejeitou"),
        "erro inesperado ao perder quórum: {err}"
    );
    assert_eq!(client.len().await.expect("len"), 2);
    let wal_len_after_rollback = std::fs::metadata(&wal_path).expect("wal meta").len();
    assert_eq!(
        wal_len_after_rollback, wal_len_before_quorum_loss,
        "WAL deve sofrer rollback quando o quórum falha"
    );

    // 8. Verifica persistência e proteção anti-equivocação ao reabrir o estado em disco da testemunha 2.
    let reopened = WitnessNodeService::open(
        "witness-beta",
        SigningKey::from_bytes(&[0x22u8; 32]),
        witness_enclave_trust.clone(),
        &witness_state_paths[1],
    )
    .expect("reopen witness-beta");
    assert_eq!(reopened.current_state().await.last_tree_size, 2);

    // Tenta enviar checkpoint equivocado (mesmo tree_size=2, raiz diferente) para a testemunha reaberta.
    let fake_root = [0xEEu8; 32];
    let fake_hash = [0xDDu8; 32];
    let fake_msg =
        SignedCheckpoint::signing_bytes(2, &fake_root, &fake_hash, r2.checkpoint.timestamp + 1);
    let fake_cp = SignedCheckpoint {
        tree_size: 2,
        mmr_root_hex: hex::encode(fake_root),
        latest_record_hash_hex: hex::encode(fake_hash),
        timestamp: r2.checkpoint.timestamp + 1,
        public_key_hex: kms_pk_hex.clone(),
        signature_hex: {
            // Usa o KMS ainda ativo para assinar um checkpoint conflitante no mesmo tree_size=2
            // (simulando compromisso do enclave tentando equivocar).
            let signer = arkhe_evidence_service::KmsEnclaveSigner::new(
                arkhe_evidence_service::KmsSignerConfig {
                    endpoint: kms_handle.addr.to_string(),
                    server_name: "localhost".to_string(),
                    workload_spiffe_id: SpiffeIdentity::parse(service_spiffe).unwrap(),
                    expected_kms_spiffe_id: SpiffeIdentity::parse(kms_spiffe).unwrap(),
                    client_cert_pem: srv_cert.clone(),
                    client_key_pem: srv_key.clone(),
                    ca_bundle_pem: pki.ca_pem.clone(),
                    key_id: kms_key_id.clone(),
                    public_key_hex: kms_pk_hex.clone(),
                    attestation: attestation.clone(),
                    attestation_root_public_key_hex: att_root_pk_hex.clone(),
                    connect_timeout: Duration::from_secs(2),
                    rpc_timeout: Duration::from_secs(2),
                },
            )
            .expect("kms signer");
            let msg_owned = fake_msg.clone();
            tokio::task::spawn_blocking(move || {
                arkhe_evidence_service::EnclaveSigner::sign_checkpoint_bytes(&signer, &msg_owned)
            })
            .await
            .expect("join blocking kms sign")
            .expect("sign equivocating cp")
        },
        attestation: attestation.clone(),
        witness_cosignatures: Vec::new(),
    };
    let eq_err = reopened
        .cosign_checkpoint(&fake_cp)
        .await
        .expect_err("testemunha reaberta deve rejeitar equivocação no mesmo tree_size");
    assert!(
        eq_err.to_string().contains("equivocação"),
        "erro inesperado para equivocação: {eq_err}"
    );

    // 9. Derruba o KMS e confirma que o assinador KMS falha fechado.
    kms_handle.shutdown().await;
    let offline_kms =
        arkhe_evidence_service::KmsEnclaveSigner::new(arkhe_evidence_service::KmsSignerConfig {
            endpoint: "127.0.0.1:1".to_string(),
            server_name: "localhost".to_string(),
            workload_spiffe_id: SpiffeIdentity::parse(service_spiffe).unwrap(),
            expected_kms_spiffe_id: SpiffeIdentity::parse(kms_spiffe).unwrap(),
            client_cert_pem: srv_cert,
            client_key_pem: srv_key,
            ca_bundle_pem: pki.ca_pem,
            key_id: kms_key_id,
            public_key_hex: kms_pk_hex,
            attestation,
            attestation_root_public_key_hex: att_root_pk_hex,
            connect_timeout: Duration::from_millis(300),
            rpc_timeout: Duration::from_millis(300),
        })
        .expect("construct offline kms signer");
    let kms_err =
        arkhe_evidence_service::EnclaveSigner::sign_checkpoint_bytes(&offline_kms, b"test")
            .expect_err("KMS inacessível deve falhar fechado");
    assert!(
        kms_err.to_string().contains("inacessível") || kms_err.to_string().contains("tempo limite"),
        "erro inesperado de KMS offline: {kms_err}"
    );
}

#[tokio::test]
async fn remote_mtls_witness_enforces_rpc_timeout_against_stalled_peer() {
    let pki = TestPki::new();
    let client_spiffe = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let witness_spiffe = "spiffe://arkhe.local/ns/witness/sa/stalled";
    let (cli_cert, cli_key) = pki.issue_svid("evidence", client_spiffe);

    // Abre um listener TCP que aceita a conexão mas nunca responde ao handshake TLS (simula nó travado).
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let _stall_task = tokio::spawn(async move {
        if let Ok((_stream, _)) = listener.accept().await {
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });

    let sk = SigningKey::from_bytes(&[0x99u8; 32]);
    let witness = RemoteMtlsWitness::new(RemoteMtlsWitnessConfig {
        witness_id: "stalled-witness".to_string(),
        public_key_hex: hex::encode(sk.verifying_key().to_bytes()),
        endpoint: addr.to_string(),
        server_name: "localhost".to_string(),
        workload_spiffe_id: SpiffeIdentity::parse(client_spiffe).unwrap(),
        expected_witness_spiffe_id: SpiffeIdentity::parse(witness_spiffe).unwrap(),
        client_cert_pem: cli_cert,
        client_key_pem: cli_key,
        ca_bundle_pem: pki.ca_pem,
        connect_timeout: Duration::from_millis(200),
        rpc_timeout: Duration::from_millis(200),
    })
    .expect("remote witness");

    let dummy_cp = SignedCheckpoint {
        tree_size: 1,
        mmr_root_hex: hex::encode([0u8; 32]),
        latest_record_hash_hex: hex::encode([0u8; 32]),
        timestamp: 1,
        public_key_hex: hex::encode([0u8; 32]),
        signature_hex: hex::encode([0u8; 32]),
        attestation: TeeAttestationEvidence {
            platform: TeePlatform::HsmKms,
            enclave_measurement_hex: "m".to_string(),
            report_data_hex: hex::encode([0u8; 64]),
            attestation_chain_sig_hex: hex::encode([0u8; 64]),
            tdx_quote_bytes: None,
        },
        witness_cosignatures: Vec::new(),
    };
    let dummy_trust = PinnedEnclaveTrust {
        expected_platform: TeePlatform::HsmKms,
        expected_measurement_hex: "m".to_string(),
        attestation_root_public_key_hex: hex::encode(sk.verifying_key().to_bytes()),
        pinned_public_key_hex: hex::encode([0u8; 32]),
        trusted_witnesses: vec![TrustedWitness {
            witness_id: "stalled-witness".to_string(),
            public_key_hex: hex::encode(sk.verifying_key().to_bytes()),
        }],
        witness_quorum_threshold: 1,
        expected_rtmr_hex: None,
        tdx_pccs_url: None,
        tdx_collateral_cache_dir: None,
        tdx_collateral_ttl_secs: None,
        tdx_offline_cache_only: false,
        require_hardware_tdx_quote: false,
    };

    let start = Instant::now();
    let err = witness
        .cosign(&dummy_cp, &dummy_trust)
        .await
        .expect_err("testemunha travada deve falhar por timeout");
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "timeout não foi respeitado: levou {:?}",
        start.elapsed()
    );
    assert!(
        err.to_string().contains("tempo limite"),
        "esperado erro de timeout, obtido: {err}"
    );
}
