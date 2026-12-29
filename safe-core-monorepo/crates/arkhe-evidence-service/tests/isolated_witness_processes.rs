//! Testes de integração de processos OS isolados para `arkhe-evidence-service` e `arkhe-witness-node`:
//! - Falha fechada de `arkhe-evidence-service` com arquivo de chave ausente, permissão > `0o600`
//!   ou semente de teste constante (`[0x42; 32]`);
//! - Rejeição fail-closed de chaves privadas mTLS com permissão `0o644` (> `0o600`) em
//!   `arkhe-evidence-service` e `arkhe-witness-node`, além de rejeição F0.1 de campos desconhecidos
//!   em `RemoteWitnessEntry`;
//! - Rejeição fail-closed de certificados PEM, CAs e arquivos JSON acima dos tetos
//!   `MAX_PEM_CERT_BUNDLE_BYTES` e `MAX_CONFIG_JSON_BYTES`.

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use arkhe_evidence_client::{TeeAttestationEvidence, TeePlatform};
use arkhe_evidence_service::{MAX_CONFIG_JSON_BYTES, MAX_PEM_CERT_BUNDLE_BYTES};
use arkhe_pqc_core::generate_ml_dsa_65_keypair;
use arkhe_tee::derive_report_data;
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
use tempfile::TempDir;

fn write_file_with_mode(path: &Path, bytes: &[u8], mode: u32) {
    std::fs::write(path, bytes).expect("gravar arquivo fixture");
    #[cfg(unix)]
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .expect("aplicar permissões na fixture");
    #[cfg(not(unix))]
    let _ = mode;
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

fn generate_pki(dir: &Path, server_spiffe: &str) -> (PathBuf, PathBuf, PathBuf, Vec<u8>, Vec<u8>) {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Arkhe Isolated Custody Test CA");
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
    let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "arkhe-evidence-tee");
    params.subject_alt_names = vec![
        SanType::DnsName("localhost".try_into().expect("dns")),
        SanType::URI(server_spiffe.try_into().expect("uri")),
    ];
    let leaf_key = KeyPair::generate().expect("leaf key");
    let leaf_cert = params.signed_by(&leaf_key, &ca_issuer).expect("sign leaf");

    let ca_pem = ca_cert.pem().into_bytes();
    let server_cert_pem = leaf_cert.pem().into_bytes();
    let server_key_pem = leaf_key.serialize_pem().into_bytes();

    let ca_path = dir.join("ca.pem");
    let server_cert_path = dir.join("server.crt");
    let server_key_path = dir.join("server.key");
    std::fs::write(&ca_path, &ca_pem).expect("write ca");
    std::fs::write(&server_cert_path, &server_cert_pem).expect("write server cert");
    write_file_with_mode(&server_key_path, &server_key_pem, 0o600);

    (
        ca_path,
        server_cert_path,
        server_key_path,
        server_cert_pem,
        server_key_pem,
    )
}

fn build_valid_kms_attestation(dir: &Path) -> (String, String, PathBuf) {
    let (kms_pk, _kms_sk) = generate_ml_dsa_65_keypair().expect("ml-dsa-65 keygen");
    let kms_pk_bytes = kms_pk.to_bytes();
    let kms_pk_hex = hex::encode(kms_pk_bytes);
    let measurement = "hsm-kms-arkhe-v1-custody-test".to_string();
    let report_data_hex = hex::encode(derive_report_data(&kms_pk_bytes));

    let att_root_sk = SigningKey::from_bytes(&non_trivial_seed(77));
    let att_root_pk_hex = hex::encode(att_root_sk.verifying_key().to_bytes());
    let att_msg =
        TeeAttestationEvidence::signing_bytes(TeePlatform::HsmKms, &measurement, &report_data_hex);
    let att_sig = att_root_sk.sign(&att_msg);
    let attestation = TeeAttestationEvidence {
        platform: TeePlatform::HsmKms,
        enclave_measurement_hex: measurement,
        report_data_hex,
        attestation_chain_sig_hex: hex::encode(att_sig.to_bytes()),
        tdx_quote_bytes: None,
    };
    let att_path = dir.join("kms-attestation.json");
    std::fs::write(
        &att_path,
        serde_json::to_vec_pretty(&attestation).expect("serialize attestation"),
    )
    .expect("write attestation");
    (kms_pk_hex, att_root_pk_hex, att_path)
}

#[test]
fn evidence_service_binary_rejects_missing_permissive_and_test_seed_keys() {
    let tmp = TempDir::new().expect("tempdir");
    let bin = env!("CARGO_BIN_EXE_arkhe-evidence-service");
    let server_spiffe = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let client_spiffe = "spiffe://arkhe.local/ns/ops/sa/client";
    let (ca_path, server_cert_path, server_key_path, _, _) =
        generate_pki(tmp.path(), server_spiffe);

    let wal_path = tmp.path().join("enclave.wal");
    let witnesses_cfg = tmp.path().join("witnesses.json");
    std::fs::write(&witnesses_cfg, b"[]").expect("write empty witnesses cfg");

    let valid_signing_key = tmp.path().join("signing.key");
    write_file_with_mode(&valid_signing_key, &non_trivial_seed(55), 0o600);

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
    write_file_with_mode(&permissive_att_key, &non_trivial_seed(56), 0o644);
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
    write_file_with_mode(&test_seed_att_key, &[0x42u8; 32], 0o600);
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

#[test]
fn binaries_reject_permissive_mtls_keys_and_unknown_witness_entry_fields() {
    let tmp = TempDir::new().expect("tempdir");
    let evidence_bin = env!("CARGO_BIN_EXE_arkhe-evidence-service");
    let witness_bin = env!("CARGO_BIN_EXE_arkhe-witness-node");

    let server_spiffe = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let client_spiffe = "spiffe://arkhe.local/ns/ops/sa/client";
    let kms_spiffe = "spiffe://arkhe.local/ns/kms/sa/hsm-signer";
    let (ca_path, server_cert_path, server_key_path, _, server_key_bytes) =
        generate_pki(tmp.path(), server_spiffe);

    let wal_path = tmp.path().join("enclave.wal");

    // 1. Chave privada mTLS com permissão 0o644 em `arkhe-evidence-service` deve ser rejeitada
    //    explicitamente por `load_secret_bytes_strict` antes mesmo das variáveis de KMS.
    #[cfg(unix)]
    {
        let permissive_server_key = tmp.path().join("server_permissive.key");
        write_file_with_mode(&permissive_server_key, &server_key_bytes, 0o644);

        let out_svc_perm = Command::new(evidence_bin)
            .env_clear()
            .env("ARKHE_EVIDENCE_WAL_PATH", &wal_path)
            .env("ARKHE_EVIDENCE_SERVER_CERT_PEM", &server_cert_path)
            .env("ARKHE_EVIDENCE_SERVER_KEY_PEM", &permissive_server_key)
            .env("ARKHE_EVIDENCE_CLIENT_CA_PEM", &ca_path)
            .env("ARKHE_EVIDENCE_ALLOWED_SPIFFE_IDS", client_spiffe)
            .env("ARKHE_EVIDENCE_WORKLOAD_SPIFFE_ID", server_spiffe)
            .output()
            .expect("run arkhe-evidence-service with permissive server key");
        assert!(
            !out_svc_perm.status.success(),
            "arkhe-evidence-service deve rejeitar chave privada mTLS com modo 0644"
        );
        let stderr_svc_perm = String::from_utf8_lossy(&out_svc_perm.stderr);
        assert!(
            stderr_svc_perm.contains("0600"),
            "esperada rejeição explícita de permissão 0600 em arkhe-evidence-service, obtido: {stderr_svc_perm}"
        );

        // 2. Chave privada mTLS com permissão 0o644 em `arkhe-witness-node` deve ser rejeitada
        //    explicitamente por `load_secret_bytes_strict`.
        let witness_seed_path = tmp.path().join("witness.ed25519.hex");
        write_file_with_mode(
            &witness_seed_path,
            hex::encode(non_trivial_seed(91)).as_bytes(),
            0o600,
        );
        let witness_trust_path = tmp.path().join("witness-trust.json");
        std::fs::write(&witness_trust_path, b"{}").expect("write dummy trust");
        let witness_state_path = tmp.path().join("witness.state.json");

        let out_wit_perm = Command::new(witness_bin)
            .env_clear()
            .env("ARKHE_WITNESS_ID", "witness-perm-test")
            .env("ARKHE_WITNESS_STATE_PATH", &witness_state_path)
            .env("ARKHE_WITNESS_SIGNING_KEY_PATH", &witness_seed_path)
            .env("ARKHE_WITNESS_PINNED_TRUST_JSON", &witness_trust_path)
            .env("ARKHE_WITNESS_SERVER_CERT_PEM", &server_cert_path)
            .env("ARKHE_WITNESS_SERVER_KEY_PEM", &permissive_server_key)
            .env("ARKHE_WITNESS_CLIENT_CA_PEM", &ca_path)
            .env("ARKHE_WITNESS_ALLOWED_SPIFFE_IDS", server_spiffe)
            .output()
            .expect("run arkhe-witness-node with permissive server key");
        assert!(
            !out_wit_perm.status.success(),
            "arkhe-witness-node deve rejeitar chave privada mTLS com modo 0644"
        );
        let stderr_wit_perm = String::from_utf8_lossy(&out_wit_perm.stderr);
        assert!(
            stderr_wit_perm.contains("0600"),
            "esperada rejeição explícita de permissão 0600 em arkhe-witness-node, obtido: {stderr_wit_perm}"
        );
    }

    // 3. Campo desconhecido em `RemoteWitnessEntry` (`ARKHE_EVIDENCE_WITNESSES_JSON`) deve falhar
    //    fechado sob `#[serde(deny_unknown_fields)]`.
    let (kms_pk_hex, att_root_pk_hex, att_path) = build_valid_kms_attestation(tmp.path());

    let witnesses_unknown_path = tmp.path().join("witnesses-unknown-field.json");
    let witnesses_json = serde_json::json!([{
        "witness_id": "witness-alpha",
        "public_key_hex": hex::encode([0x11u8; 32]),
        "endpoint": "127.0.0.1:4444",
        "server_name": "localhost",
        "expected_spiffe_id": "spiffe://arkhe.local/ns/witness/sa/witness-alpha",
        "campo_desconhecido_f01": true
    }]);
    std::fs::write(
        &witnesses_unknown_path,
        serde_json::to_vec_pretty(&witnesses_json).expect("serialize witnesses json"),
    )
    .expect("write witnesses json");

    let out_unknown = Command::new(evidence_bin)
        .env_clear()
        .env("ARKHE_EVIDENCE_WAL_PATH", &wal_path)
        .env("ARKHE_EVIDENCE_SERVER_CERT_PEM", &server_cert_path)
        .env("ARKHE_EVIDENCE_SERVER_KEY_PEM", &server_key_path)
        .env("ARKHE_EVIDENCE_CLIENT_CA_PEM", &ca_path)
        .env("ARKHE_EVIDENCE_ALLOWED_SPIFFE_IDS", client_spiffe)
        .env("ARKHE_EVIDENCE_WORKLOAD_SPIFFE_ID", server_spiffe)
        .env("ARKHE_EVIDENCE_KMS_ENDPOINT", "127.0.0.1:1")
        .env("ARKHE_EVIDENCE_KMS_KEY_ID", "kms-key-test-01")
        .env("ARKHE_EVIDENCE_KMS_PUBLIC_KEY_HEX", &kms_pk_hex)
        .env("ARKHE_EVIDENCE_KMS_ATTESTATION_JSON", &att_path)
        .env(
            "ARKHE_EVIDENCE_ATTESTATION_ROOT_PUBKEY_HEX",
            &att_root_pk_hex,
        )
        .env("ARKHE_EVIDENCE_KMS_SPIFFE_ID", kms_spiffe)
        .env("ARKHE_EVIDENCE_WITNESSES_JSON", &witnesses_unknown_path)
        .output()
        .expect("run arkhe-evidence-service with unknown witness field");
    assert!(
        !out_unknown.status.success(),
        "campo desconhecido em RemoteWitnessEntry deve impedir inicialização"
    );
    let stderr_unknown = String::from_utf8_lossy(&out_unknown.stderr);
    assert!(
        stderr_unknown.contains("unknown field"),
        "esperado erro serde deny_unknown_fields para RemoteWitnessEntry, obtido: {stderr_unknown}"
    );
}

#[test]
fn evidence_service_binary_rejects_permissive_mtls_keys_and_oversized_inputs() {
    let tmp = TempDir::new().expect("tempdir");
    let bin = env!("CARGO_BIN_EXE_arkhe-evidence-service");
    let server_spiffe = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let client_spiffe = "spiffe://arkhe.local/ns/ops/sa/client";
    let kms_spiffe = "spiffe://arkhe.local/ns/kms/sa/hsm-signer";

    let (ca_path, server_cert_path, server_key_path, server_cert_pem, server_key_pem) =
        generate_pki(tmp.path(), server_spiffe);
    let (kms_pk_hex, att_root_pk_hex, valid_att_path) = build_valid_kms_attestation(tmp.path());
    let wal_path = tmp.path().join("enclave.wal");

    // 1. Chave privada mTLS do servidor com permissão 0o644 -> falha fechado mencionando 0600/0644.
    #[cfg(unix)]
    {
        let permissive_server_key = tmp.path().join("server-permissive.key");
        write_file_with_mode(&permissive_server_key, &server_key_pem, 0o644);
        let out = Command::new(bin)
            .env_clear()
            .env("ARKHE_EVIDENCE_BIND", "127.0.0.1:0")
            .env("ARKHE_EVIDENCE_WAL_PATH", &wal_path)
            .env("ARKHE_EVIDENCE_SERVER_CERT_PEM", &server_cert_path)
            .env("ARKHE_EVIDENCE_SERVER_KEY_PEM", &permissive_server_key)
            .env("ARKHE_EVIDENCE_CLIENT_CA_PEM", &ca_path)
            .env("ARKHE_EVIDENCE_ALLOWED_SPIFFE_IDS", client_spiffe)
            .env("ARKHE_EVIDENCE_WORKLOAD_SPIFFE_ID", server_spiffe)
            .output()
            .expect("executar arkhe-evidence-service (server key 0644)");
        assert!(
            !out.status.success(),
            "chave privada mTLS do servidor com 0644 deve impedir inicialização"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("0600") && stderr.contains("0644"),
            "esperada rejeição explícita de permissão 0644 > 0600, obtido: {stderr}"
        );

        // 2. Chave privada mTLS de saída com permissão 0o644 -> falha fechado mencionando 0600/0644.
        let permissive_outbound_key = tmp.path().join("outbound-permissive.key");
        write_file_with_mode(&permissive_outbound_key, &server_key_pem, 0o644);
        let out = Command::new(bin)
            .env_clear()
            .env("ARKHE_EVIDENCE_BIND", "127.0.0.1:0")
            .env("ARKHE_EVIDENCE_WAL_PATH", &wal_path)
            .env("ARKHE_EVIDENCE_SERVER_CERT_PEM", &server_cert_path)
            .env("ARKHE_EVIDENCE_SERVER_KEY_PEM", &server_key_path)
            .env("ARKHE_EVIDENCE_CLIENT_CA_PEM", &ca_path)
            .env("ARKHE_EVIDENCE_ALLOWED_SPIFFE_IDS", client_spiffe)
            .env("ARKHE_EVIDENCE_WORKLOAD_SPIFFE_ID", server_spiffe)
            .env("ARKHE_EVIDENCE_OUTBOUND_KEY_PEM", &permissive_outbound_key)
            .output()
            .expect("executar arkhe-evidence-service (outbound key 0644)");
        assert!(
            !out.status.success(),
            "chave privada mTLS de saída com 0644 deve impedir inicialização"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("0600") && stderr.contains("0644"),
            "esperada rejeição explícita de permissão 0644 > 0600 na chave de saída, obtido: {stderr}"
        );
    }

    // 3. Certificado PEM acima de MAX_PEM_CERT_BUNDLE_BYTES -> falha fechado por teto de leitura.
    let oversized_cert_path = tmp.path().join("server-oversized.crt");
    let mut oversized_cert = vec![b'\n'; MAX_PEM_CERT_BUNDLE_BYTES + 64];
    oversized_cert.extend_from_slice(&server_cert_pem);
    std::fs::write(&oversized_cert_path, &oversized_cert).expect("write oversized cert");
    let out = Command::new(bin)
        .env_clear()
        .env("ARKHE_EVIDENCE_BIND", "127.0.0.1:0")
        .env("ARKHE_EVIDENCE_WAL_PATH", &wal_path)
        .env("ARKHE_EVIDENCE_SERVER_CERT_PEM", &oversized_cert_path)
        .env("ARKHE_EVIDENCE_SERVER_KEY_PEM", &server_key_path)
        .env("ARKHE_EVIDENCE_CLIENT_CA_PEM", &ca_path)
        .env("ARKHE_EVIDENCE_ALLOWED_SPIFFE_IDS", client_spiffe)
        .env("ARKHE_EVIDENCE_WORKLOAD_SPIFFE_ID", server_spiffe)
        .output()
        .expect("executar arkhe-evidence-service (oversized cert)");
    assert!(
        !out.status.success(),
        "certificado acima de MAX_PEM_CERT_BUNDLE_BYTES deve impedir inicialização"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("limite máximo"),
        "esperada rejeição por limite máximo no certificado, obtido: {stderr}"
    );

    // 4. JSON de atestação KMS acima de MAX_CONFIG_JSON_BYTES -> falha fechado por teto de leitura.
    let oversized_att_path = tmp.path().join("kms-attestation-oversized.json");
    let mut oversized_att = vec![b' '; MAX_CONFIG_JSON_BYTES + 64];
    oversized_att.extend_from_slice(&std::fs::read(&valid_att_path).expect("read valid att"));
    std::fs::write(&oversized_att_path, &oversized_att).expect("write oversized att");
    let out = Command::new(bin)
        .env_clear()
        .env("ARKHE_EVIDENCE_BIND", "127.0.0.1:0")
        .env("ARKHE_EVIDENCE_WAL_PATH", &wal_path)
        .env("ARKHE_EVIDENCE_SERVER_CERT_PEM", &server_cert_path)
        .env("ARKHE_EVIDENCE_SERVER_KEY_PEM", &server_key_path)
        .env("ARKHE_EVIDENCE_CLIENT_CA_PEM", &ca_path)
        .env("ARKHE_EVIDENCE_ALLOWED_SPIFFE_IDS", client_spiffe)
        .env("ARKHE_EVIDENCE_WORKLOAD_SPIFFE_ID", server_spiffe)
        .env("ARKHE_EVIDENCE_KMS_ENDPOINT", "127.0.0.1:1")
        .env("ARKHE_EVIDENCE_KMS_KEY_ID", "kms-key-test")
        .env("ARKHE_EVIDENCE_KMS_PUBLIC_KEY_HEX", &kms_pk_hex)
        .env("ARKHE_EVIDENCE_KMS_ATTESTATION_JSON", &oversized_att_path)
        .env(
            "ARKHE_EVIDENCE_ATTESTATION_ROOT_PUBKEY_HEX",
            &att_root_pk_hex,
        )
        .env("ARKHE_EVIDENCE_KMS_SPIFFE_ID", kms_spiffe)
        .output()
        .expect("executar arkhe-evidence-service (oversized attestation)");
    assert!(
        !out.status.success(),
        "JSON de atestação acima de MAX_CONFIG_JSON_BYTES deve impedir inicialização"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("limite máximo"),
        "esperada rejeição por limite máximo na atestação KMS, obtido: {stderr}"
    );

    // 5. JSON de testemunhas acima de MAX_CONFIG_JSON_BYTES -> falha fechado por teto de leitura.
    let oversized_witnesses_path = tmp.path().join("witnesses-oversized.json");
    let mut oversized_witnesses = vec![b' '; MAX_CONFIG_JSON_BYTES + 64];
    oversized_witnesses.extend_from_slice(b"[]");
    std::fs::write(&oversized_witnesses_path, &oversized_witnesses)
        .expect("write oversized witnesses");
    let out = Command::new(bin)
        .env_clear()
        .env("ARKHE_EVIDENCE_BIND", "127.0.0.1:0")
        .env("ARKHE_EVIDENCE_WAL_PATH", &wal_path)
        .env("ARKHE_EVIDENCE_SERVER_CERT_PEM", &server_cert_path)
        .env("ARKHE_EVIDENCE_SERVER_KEY_PEM", &server_key_path)
        .env("ARKHE_EVIDENCE_CLIENT_CA_PEM", &ca_path)
        .env("ARKHE_EVIDENCE_ALLOWED_SPIFFE_IDS", client_spiffe)
        .env("ARKHE_EVIDENCE_WORKLOAD_SPIFFE_ID", server_spiffe)
        .env("ARKHE_EVIDENCE_KMS_ENDPOINT", "127.0.0.1:1")
        .env("ARKHE_EVIDENCE_KMS_KEY_ID", "kms-key-test")
        .env("ARKHE_EVIDENCE_KMS_PUBLIC_KEY_HEX", &kms_pk_hex)
        .env("ARKHE_EVIDENCE_KMS_ATTESTATION_JSON", &valid_att_path)
        .env(
            "ARKHE_EVIDENCE_ATTESTATION_ROOT_PUBKEY_HEX",
            &att_root_pk_hex,
        )
        .env("ARKHE_EVIDENCE_KMS_SPIFFE_ID", kms_spiffe)
        .env("ARKHE_EVIDENCE_WITNESSES_JSON", &oversized_witnesses_path)
        .output()
        .expect("executar arkhe-evidence-service (oversized witnesses)");
    assert!(
        !out.status.success(),
        "JSON de testemunhas acima de MAX_CONFIG_JSON_BYTES deve impedir inicialização"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("limite máximo"),
        "esperada rejeição por limite máximo na lista de testemunhas, obtido: {stderr}"
    );
}

#[test]
fn witness_node_binary_rejects_permissive_mtls_key_and_oversized_inputs() {
    let tmp = TempDir::new().expect("tempdir");
    let bin = env!("CARGO_BIN_EXE_arkhe-witness-node");
    let witness_spiffe = "spiffe://arkhe.local/ns/witness/sa/witness-alpha";
    let service_spiffe = "spiffe://arkhe.local/ns/evidence/sa/tee-log";

    let (ca_path, server_cert_path, server_key_path, server_cert_pem, server_key_pem) =
        generate_pki(tmp.path(), witness_spiffe);
    let state_path = tmp.path().join("witness.state.json");
    let signing_key_path = tmp.path().join("witness.ed25519.hex");
    write_file_with_mode(
        &signing_key_path,
        hex::encode(non_trivial_seed(92)).as_bytes(),
        0o600,
    );
    let trust_path = tmp.path().join("pinned-trust.json");
    std::fs::write(&trust_path, b"{}").expect("write placeholder trust");

    // 1. Chave privada mTLS da testemunha com permissão 0o644 -> falha fechado mencionando 0600/0644.
    #[cfg(unix)]
    {
        let permissive_key = tmp.path().join("witness-permissive.key");
        write_file_with_mode(&permissive_key, &server_key_pem, 0o644);
        let out = Command::new(bin)
            .env_clear()
            .env("ARKHE_WITNESS_ID", "witness-alpha")
            .env("ARKHE_WITNESS_BIND", "127.0.0.1:0")
            .env("ARKHE_WITNESS_STATE_PATH", &state_path)
            .env("ARKHE_WITNESS_SIGNING_KEY_PATH", &signing_key_path)
            .env("ARKHE_WITNESS_PINNED_TRUST_JSON", &trust_path)
            .env("ARKHE_WITNESS_SERVER_CERT_PEM", &server_cert_path)
            .env("ARKHE_WITNESS_SERVER_KEY_PEM", &permissive_key)
            .env("ARKHE_WITNESS_CLIENT_CA_PEM", &ca_path)
            .env("ARKHE_WITNESS_ALLOWED_SPIFFE_IDS", service_spiffe)
            .output()
            .expect("executar arkhe-witness-node (server key 0644)");
        assert!(
            !out.status.success(),
            "chave privada mTLS da testemunha com 0644 deve impedir inicialização"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("0600") && stderr.contains("0644"),
            "esperada rejeição explícita de permissão 0644 > 0600 na testemunha, obtido: {stderr}"
        );
    }

    // 2. Certificado PEM da testemunha acima de MAX_PEM_CERT_BUNDLE_BYTES -> falha fechado.
    let oversized_cert_path = tmp.path().join("witness-oversized.crt");
    let mut oversized_cert = vec![b'\n'; MAX_PEM_CERT_BUNDLE_BYTES + 64];
    oversized_cert.extend_from_slice(&server_cert_pem);
    std::fs::write(&oversized_cert_path, &oversized_cert).expect("write oversized cert");
    let out = Command::new(bin)
        .env_clear()
        .env("ARKHE_WITNESS_ID", "witness-alpha")
        .env("ARKHE_WITNESS_BIND", "127.0.0.1:0")
        .env("ARKHE_WITNESS_STATE_PATH", &state_path)
        .env("ARKHE_WITNESS_SIGNING_KEY_PATH", &signing_key_path)
        .env("ARKHE_WITNESS_PINNED_TRUST_JSON", &trust_path)
        .env("ARKHE_WITNESS_SERVER_CERT_PEM", &oversized_cert_path)
        .env("ARKHE_WITNESS_SERVER_KEY_PEM", &server_key_path)
        .env("ARKHE_WITNESS_CLIENT_CA_PEM", &ca_path)
        .env("ARKHE_WITNESS_ALLOWED_SPIFFE_IDS", service_spiffe)
        .output()
        .expect("executar arkhe-witness-node (oversized cert)");
    assert!(
        !out.status.success(),
        "certificado acima de MAX_PEM_CERT_BUNDLE_BYTES deve impedir inicialização da testemunha"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("limite máximo"),
        "esperada rejeição por limite máximo no certificado da testemunha, obtido: {stderr}"
    );

    // 3. JSON PinnedEnclaveTrust acima de MAX_CONFIG_JSON_BYTES -> falha fechado.
    let oversized_trust_path = tmp.path().join("pinned-trust-oversized.json");
    let mut oversized_trust = vec![b' '; MAX_CONFIG_JSON_BYTES + 64];
    oversized_trust.extend_from_slice(b"{}");
    std::fs::write(&oversized_trust_path, &oversized_trust).expect("write oversized trust");
    let out = Command::new(bin)
        .env_clear()
        .env("ARKHE_WITNESS_ID", "witness-alpha")
        .env("ARKHE_WITNESS_BIND", "127.0.0.1:0")
        .env("ARKHE_WITNESS_STATE_PATH", &state_path)
        .env("ARKHE_WITNESS_SIGNING_KEY_PATH", &signing_key_path)
        .env("ARKHE_WITNESS_PINNED_TRUST_JSON", &oversized_trust_path)
        .env("ARKHE_WITNESS_SERVER_CERT_PEM", &server_cert_path)
        .env("ARKHE_WITNESS_SERVER_KEY_PEM", &server_key_path)
        .env("ARKHE_WITNESS_CLIENT_CA_PEM", &ca_path)
        .env("ARKHE_WITNESS_ALLOWED_SPIFFE_IDS", service_spiffe)
        .output()
        .expect("executar arkhe-witness-node (oversized trust)");
    assert!(
        !out.status.success(),
        "PinnedEnclaveTrust acima de MAX_CONFIG_JSON_BYTES deve impedir inicialização da testemunha"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("limite máximo"),
        "esperada rejeição por limite máximo em PinnedEnclaveTrust, obtido: {stderr}"
    );
}

#[test]
fn arkhe_witness_ready_file_uses_atomic_synced_publish() {
    use std::time::{Duration, Instant};

    let tmp = TempDir::new().expect("tempdir");
    let bin = env!("CARGO_BIN_EXE_arkhe-witness");

    let key_file = tmp.path().join("witness.ed25519.key");
    let seed = non_trivial_seed(93);
    write_file_with_mode(&key_file, &seed, 0o600);

    let token_file = tmp.path().join("witness.token");
    write_file_with_mode(
        &token_file,
        b"arkhe-isolated-witness-bearer-token-93",
        0o600,
    );

    let socket_path = tmp.path().join("witness.sock");
    let state_path = tmp.path().join("witness.state.json");
    let ready_path = tmp.path().join("witness.ready.json");

    // Pré-cria um diretório colidente em `{ready_path}.tmp` para provar que a publicação
    // utiliza arquivo temporário único (e falha caso volte ao sufixo fixo `.tmp`).
    let colliding_fixed_tmp = PathBuf::from(format!("{}.tmp", ready_path.display()));
    std::fs::create_dir(&colliding_fixed_tmp).expect("criar diretório colidente .tmp");

    let mut child = Command::new(bin)
        .env_clear()
        .env("ARKHE_WITNESS_ID", "witness-atomic-ready-test")
        .env("ARKHE_WITNESS_KEY_FILE", &key_file)
        .env("ARKHE_WITNESS_AUTH_TOKEN_FILE", &token_file)
        .env("ARKHE_WITNESS_SOCKET_PATH", &socket_path)
        .env("ARKHE_WITNESS_STATE_PATH", &state_path)
        .env("ARKHE_WITNESS_READY_FILE", &ready_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("iniciar binário arkhe-witness");

    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready_path.exists() {
        if let Some(status) = child.try_wait().expect("consultar status do processo") {
            let output = child.wait_with_output().expect("ler saída do processo");
            let stderr = String::from_utf8_lossy(&output.stderr);
            panic!(
                "arkhe-witness encerrou prematuramente ({status}) antes de publicar ready_file: {stderr}"
            );
        }
        assert!(
            Instant::now() < deadline,
            "timeout aguardando publicação atômica de {}",
            ready_path.display()
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    let raw_ready = std::fs::read(&ready_path).expect("ler ready_file publicado");
    let ready_json: serde_json::Value =
        serde_json::from_slice(&raw_ready).expect("ready_file deve conter JSON válido");
    assert_eq!(
        ready_json.get("witness_id").and_then(|v| v.as_str()),
        Some("witness-atomic-ready-test")
    );
    assert_eq!(
        ready_json.get("socket_path").and_then(|v| v.as_str()),
        Some(socket_path.to_string_lossy().as_ref())
    );
    assert!(
        ready_json
            .get("public_key_hex")
            .and_then(|v| v.as_str())
            .is_some_and(|hex_pk| hex_pk.len() == 64),
        "ready_file deve conter public_key_hex Ed25519 válida: {ready_json}"
    );

    let pid = child.id();
    let _ = child.kill();
    let _ = child.wait();

    // Nenhum arquivo temporário específico do PID deve restar após o rename atômico.
    let pid_tmp = PathBuf::from(format!("{}.tmp.{pid}", ready_path.display()));
    assert!(
        !pid_tmp.exists(),
        "arquivo temporário órfão encontrado após rename atômico: {}",
        pid_tmp.display()
    );

    // Guarda de durabilidade: confirma uso explícito de sync_all() e sync_parent_dir em arkhe-witness.rs.
    let witness_src = include_str!("../src/bin/arkhe-witness.rs");
    assert!(
        witness_src.contains("sync_all()"),
        "arkhe-witness.rs deve chamar sync_all() antes do rename atômico do ready_file"
    );
    assert!(
        witness_src.contains("sync_parent_dir"),
        "arkhe-witness.rs deve chamar sync_parent_dir após o rename atômico do ready_file"
    );
}
