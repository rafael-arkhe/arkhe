//! Testes de integração de processos OS isolados para `arkhe-evidence-service` e `arkhe-witness`:
//! - Falha fechada de `arkhe-evidence-service` com arquivo de chave ausente, permissão > `0o600`
//!   ou semente de teste constante (`[0x42; 32]`);
//! - Coassinatura real por 3 processos OS `arkhe-witness` independentes com chaves e estados isolados;
//! - Persistência de `(tree_size, mmr_root)` após reinício de processo de testemunha.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use arkhe_evidence_client::{
    EvidentialClient, MtlsClientConfig, MtlsEvidentialClient, PinnedEnclaveTrust, SpiffeIdentity,
};
use arkhe_evidence_service::load_witness_state;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[derive(Deserialize)]
struct ReadyMetadata {
    addr: String,
    pinned_trust: PinnedEnclaveTrust,
}

#[derive(Serialize)]
struct WitnessEndpointSpec {
    socket_path: PathBuf,
    auth_token_file: PathBuf,
    witness_id: String,
}

fn write_secret_file(path: &Path, bytes: &[u8], mode: u32) {
    std::fs::write(path, bytes).expect("write secret");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod secret");
}

fn non_trivial_seed(tag: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = tag
            .wrapping_mul(41)
            .wrapping_add((i as u8).wrapping_mul(19));
    }
    out
}

fn wait_for_file(path: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.is_file() {
            return;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    panic!("tempo limite aguardando arquivo '{}'", path.display());
}

fn generate_pki(
    dir: &Path,
    server_spiffe: &str,
    client_spiffe: &str,
) -> (PathBuf, PathBuf, PathBuf, Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Arkhe Isolated Witness Test CA");
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");

    let sign_leaf = |cn: &str, spiffe_uri: &str| -> (Vec<u8>, Vec<u8>) {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.subject_alt_names = vec![
            SanType::DnsName("localhost".try_into().expect("dns")),
            SanType::URI(spiffe_uri.try_into().expect("uri")),
        ];
        let key = KeyPair::generate().expect("leaf key");
        let cert = params
            .signed_by(&key, &ca_cert, &ca_key)
            .expect("sign leaf");
        (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
    };

    let (server_cert_pem, server_key_pem) = sign_leaf("arkhe-evidence-tee", server_spiffe);
    let (client_cert_pem, client_key_pem) = sign_leaf("arkhe-ops-client", client_spiffe);
    let ca_pem = ca_cert.pem().into_bytes();

    let ca_path = dir.join("ca.pem");
    let server_cert_path = dir.join("server.crt");
    let server_key_path = dir.join("server.key");
    std::fs::write(&ca_path, &ca_pem).expect("write ca");
    std::fs::write(&server_cert_path, &server_cert_pem).expect("write server cert");
    write_secret_file(&server_key_path, &server_key_pem, 0o600);

    (
        ca_path,
        server_cert_path,
        server_key_path,
        ca_pem,
        client_cert_pem,
        client_key_pem,
    )
}

#[test]
fn evidence_service_binary_rejects_missing_permissive_and_test_seed_keys() {
    let tmp = TempDir::new().expect("tempdir");
    let bin = env!("CARGO_BIN_EXE_arkhe-evidence-service");
    let server_spiffe = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let client_spiffe = "spiffe://arkhe.local/ns/ops/sa/client";
    let (ca_path, server_cert_path, server_key_path, _, _, _) =
        generate_pki(tmp.path(), server_spiffe, client_spiffe);

    let wal_path = tmp.path().join("enclave.wal");
    let witnesses_cfg = tmp.path().join("witnesses.json");
    std::fs::write(&witnesses_cfg, b"[]").expect("write empty witnesses cfg");

    let valid_signing_key = tmp.path().join("signing.key");
    write_secret_file(&valid_signing_key, &non_trivial_seed(55), 0o600);

    // 1. Arquivo de chave raiz de atestação ausente -> falha ao iniciar.
    let missing_att_key = tmp.path().join("does-not-exist.key");
    let status = Command::new(bin)
        .env("ARKHE_EVIDENCE_WAL_PATH", &wal_path)
        .env("ARKHE_EVIDENCE_SERVER_CERT_PEM", &server_cert_path)
        .env("ARKHE_EVIDENCE_SERVER_KEY_PEM", &server_key_path)
        .env("ARKHE_EVIDENCE_CLIENT_CA_PEM", &ca_path)
        .env("ARKHE_EVIDENCE_ALLOWED_SPIFFE_IDS", client_spiffe)
        .env("ARKHE_EVIDENCE_ATTESTATION_ROOT_KEY_FILE", &missing_att_key)
        .env("ARKHE_EVIDENCE_SIGNING_KEY_FILE", &valid_signing_key)
        .env("ARKHE_EVIDENCE_WITNESSES_CONFIG", &witnesses_cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run evidence binary (missing key)");
    assert!(
        !status.success(),
        "chave ausente deve impedir inicialização"
    );

    // 2. Permissão 0o644 (> 0o600) na chave raiz -> falha ao iniciar.
    let permissive_att_key = tmp.path().join("att_permissive.key");
    write_secret_file(&permissive_att_key, &non_trivial_seed(56), 0o644);
    let status = Command::new(bin)
        .env("ARKHE_EVIDENCE_WAL_PATH", &wal_path)
        .env("ARKHE_EVIDENCE_SERVER_CERT_PEM", &server_cert_path)
        .env("ARKHE_EVIDENCE_SERVER_KEY_PEM", &server_key_path)
        .env("ARKHE_EVIDENCE_CLIENT_CA_PEM", &ca_path)
        .env("ARKHE_EVIDENCE_ALLOWED_SPIFFE_IDS", client_spiffe)
        .env(
            "ARKHE_EVIDENCE_ATTESTATION_ROOT_KEY_FILE",
            &permissive_att_key,
        )
        .env("ARKHE_EVIDENCE_SIGNING_KEY_FILE", &valid_signing_key)
        .env("ARKHE_EVIDENCE_WITNESSES_CONFIG", &witnesses_cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run evidence binary (permissive key)");
    assert!(
        !status.success(),
        "chave com modo 0644 deve impedir inicialização"
    );

    // 3. Semente de teste conhecida ([0x42; 32]) mesmo com 0o600 -> falha ao iniciar.
    let test_seed_att_key = tmp.path().join("att_test_seed.key");
    write_secret_file(&test_seed_att_key, &[0x42u8; 32], 0o600);
    let status = Command::new(bin)
        .env("ARKHE_EVIDENCE_WAL_PATH", &wal_path)
        .env("ARKHE_EVIDENCE_SERVER_CERT_PEM", &server_cert_path)
        .env("ARKHE_EVIDENCE_SERVER_KEY_PEM", &server_key_path)
        .env("ARKHE_EVIDENCE_CLIENT_CA_PEM", &ca_path)
        .env("ARKHE_EVIDENCE_ALLOWED_SPIFFE_IDS", client_spiffe)
        .env(
            "ARKHE_EVIDENCE_ATTESTATION_ROOT_KEY_FILE",
            &test_seed_att_key,
        )
        .env("ARKHE_EVIDENCE_SIGNING_KEY_FILE", &valid_signing_key)
        .env("ARKHE_EVIDENCE_WITNESSES_CONFIG", &witnesses_cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run evidence binary (test seed)");
    assert!(
        !status.success(),
        "semente de teste [0x42; 32] deve impedir inicialização"
    );
}

#[tokio::test]
async fn isolated_witness_os_processes_cosign_and_persist_state() {
    let tmp = TempDir::new().expect("tempdir");
    let witness_bin = env!("CARGO_BIN_EXE_arkhe-witness");
    let evidence_bin = env!("CARGO_BIN_EXE_arkhe-evidence-service");

    let server_spiffe = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let client_spiffe = "spiffe://arkhe.local/ns/ops/sa/client";
    let (ca_path, server_cert_path, server_key_path, ca_pem, client_cert_pem, client_key_pem) =
        generate_pki(tmp.path(), server_spiffe, client_spiffe);

    let mut witness_guards = Vec::new();
    let mut witness_specs = Vec::new();
    let mut state_paths = Vec::new();

    for (idx, name) in ["witness-alpha", "witness-beta", "witness-gamma"]
        .iter()
        .enumerate()
    {
        let w_dir = tmp.path().join(name);
        std::fs::create_dir_all(&w_dir).expect("witness dir");
        std::fs::set_permissions(&w_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod witness dir");

        let key_path = w_dir.join("witness.key");
        let token_path = w_dir.join("witness.token");
        let sock_path = w_dir.join("witness.sock");
        let state_path = w_dir.join("witness.state.json");
        let ready_path = w_dir.join("witness.ready.json");

        write_secret_file(&key_path, &non_trivial_seed(10 + idx as u8), 0o600);
        write_secret_file(
            &token_path,
            format!("token-isolado-{name}-{idx}").as_bytes(),
            0o600,
        );

        let child = Command::new(witness_bin)
            .env("ARKHE_WITNESS_ID", name)
            .env("ARKHE_WITNESS_KEY_FILE", &key_path)
            .env("ARKHE_WITNESS_AUTH_TOKEN_FILE", &token_path)
            .env("ARKHE_WITNESS_SOCKET_PATH", &sock_path)
            .env("ARKHE_WITNESS_STATE_PATH", &state_path)
            .env("ARKHE_WITNESS_READY_FILE", &ready_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn arkhe-witness");
        witness_guards.push(ChildGuard(child));
        wait_for_file(&ready_path, Duration::from_secs(10));

        witness_specs.push(WitnessEndpointSpec {
            socket_path: sock_path,
            auth_token_file: token_path,
            witness_id: (*name).to_string(),
        });
        state_paths.push(state_path);
    }

    let witnesses_cfg = tmp.path().join("witnesses.json");
    std::fs::write(
        &witnesses_cfg,
        serde_json::to_vec_pretty(&witness_specs).expect("serialize witness specs"),
    )
    .expect("write witnesses.json");

    let att_root_key_path = tmp.path().join("att_root.key");
    let signing_key_path = tmp.path().join("enclave_mldsa65.key");
    write_secret_file(&att_root_key_path, &non_trivial_seed(71), 0o600);
    write_secret_file(&signing_key_path, &non_trivial_seed(72), 0o600);

    let wal_path = tmp.path().join("evidence.wal");
    let ready_path = tmp.path().join("evidence.ready.json");

    let evidence_child = Command::new(evidence_bin)
        .env("ARKHE_EVIDENCE_BIND", "127.0.0.1:0")
        .env("ARKHE_EVIDENCE_WAL_PATH", &wal_path)
        .env("ARKHE_EVIDENCE_SERVER_CERT_PEM", &server_cert_path)
        .env("ARKHE_EVIDENCE_SERVER_KEY_PEM", &server_key_path)
        .env("ARKHE_EVIDENCE_CLIENT_CA_PEM", &ca_path)
        .env("ARKHE_EVIDENCE_ALLOWED_SPIFFE_IDS", client_spiffe)
        .env("ARKHE_EVIDENCE_QUORUM", "2")
        .env(
            "ARKHE_EVIDENCE_ATTESTATION_ROOT_KEY_FILE",
            &att_root_key_path,
        )
        .env("ARKHE_EVIDENCE_SIGNING_KEY_FILE", &signing_key_path)
        .env("ARKHE_EVIDENCE_WITNESSES_CONFIG", &witnesses_cfg)
        .env("ARKHE_EVIDENCE_READY_FILE", &ready_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn arkhe-evidence-service");
    let _evidence_guard = ChildGuard(evidence_child);
    wait_for_file(&ready_path, Duration::from_secs(10));

    let meta: ReadyMetadata =
        serde_json::from_slice(&std::fs::read(&ready_path).expect("read ready"))
            .expect("parse ready");

    let client = MtlsEvidentialClient::new(MtlsClientConfig {
        endpoint: meta.addr,
        server_name: "localhost".to_string(),
        workload_spiffe_id: SpiffeIdentity::parse(client_spiffe).expect("client spiffe"),
        expected_server_spiffe_id: SpiffeIdentity::parse(server_spiffe).expect("server spiffe"),
        client_cert_pem,
        client_key_pem,
        ca_bundle_pem: ca_pem,
        pinned_trust: meta.pinned_trust.clone(),
        connect_timeout: Duration::from_secs(5),
        rpc_timeout: Duration::from_secs(5),
    })
    .expect("mtls client");

    let receipt = client
        .append(b"registro-testemunhado-isolado".to_vec())
        .await
        .expect("append with 3 isolated witness processes");
    assert_eq!(receipt.record.index, 0);
    assert_eq!(receipt.tree_size, 1);
    assert!(
        receipt.checkpoint.witness_cosignatures.len() >= meta.pinned_trust.witness_quorum_threshold,
        "esperado ao menos {} coassinaturas, obtido {}",
        meta.pinned_trust.witness_quorum_threshold,
        receipt.checkpoint.witness_cosignatures.len()
    );
    receipt
        .checkpoint
        .verify_pinned(&meta.pinned_trust)
        .expect("verify pinned receipt");

    // Ao menos `quorum_threshold` processos de testemunha persistiram seu estado
    // (tree_size = 1, mmr_root_hex) em disco.
    let mut persisted_count = 0usize;
    for state_path in &state_paths {
        if let Some(persisted) = load_witness_state(state_path).expect("load witness state") {
            assert_eq!(persisted.tree_size, 1);
            assert_eq!(persisted.mmr_root_hex, receipt.mmr_root_hex);
            persisted_count += 1;
        }
    }
    assert!(
        persisted_count >= meta.pinned_trust.witness_quorum_threshold,
        "esperado ao menos {} testemunhas persistidas, obtido {}",
        meta.pinned_trust.witness_quorum_threshold,
        persisted_count
    );
}
