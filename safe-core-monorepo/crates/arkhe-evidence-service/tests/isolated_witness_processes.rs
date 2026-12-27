//! Testes de integração de processos OS isolados para `arkhe-evidence-service` e `arkhe-witness-node`:
//! - Falha fechada de `arkhe-evidence-service` com arquivo de chave ausente, permissão > `0o600`
//!   ou semente de teste constante (`[0x42; 32]`);
//! - Rejeição de chaves privadas mTLS com permissões > `0o600` em `arkhe-evidence-service` e
//!   `arkhe-witness-node`, além de rejeição F0.1 de campos desconhecidos em `RemoteWitnessEntry`.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use arkhe_evidence_client::{TeeAttestationEvidence, TeePlatform};
use arkhe_pqc_core::generate_ml_dsa_65_keypair;
use arkhe_tee::derive_report_data;
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
use tempfile::TempDir;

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

#[test]
fn binaries_reject_permissive_mtls_keys_and_unknown_witness_entry_fields() {
    let tmp = TempDir::new().expect("tempdir");
    let evidence_bin = env!("CARGO_BIN_EXE_arkhe-evidence-service");
    let witness_bin = env!("CARGO_BIN_EXE_arkhe-witness-node");

    let server_spiffe = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let client_spiffe = "spiffe://arkhe.local/ns/ops/sa/client";
    let kms_spiffe = "spiffe://arkhe.local/ns/kms/sa/hsm-signer";
    let (ca_path, server_cert_path, server_key_path, _, _, _) =
        generate_pki(tmp.path(), server_spiffe, client_spiffe);

    let wal_path = tmp.path().join("enclave.wal");

    // 1. Chave privada mTLS com permissão 0o644 em `arkhe-evidence-service` deve ser rejeitada
    //    explicitamente por `load_secret_bytes_strict` antes mesmo das variáveis de KMS.
    let permissive_server_key = tmp.path().join("server_permissive.key");
    let server_key_bytes = std::fs::read(&server_key_path).expect("read server key");
    write_secret_file(&permissive_server_key, &server_key_bytes, 0o644);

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
    write_secret_file(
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

    // 3. Campo desconhecido em `RemoteWitnessEntry` (`ARKHE_EVIDENCE_WITNESSES_JSON`) deve falhar
    //    fechado sob `#[serde(deny_unknown_fields)]`.
    let (kms_pk, _kms_sk) = generate_ml_dsa_65_keypair().expect("ml-dsa-65 keygen");
    let kms_pk_bytes = kms_pk.to_bytes();
    let kms_pk_hex = hex::encode(kms_pk_bytes);
    let measurement = "hsm-kms-arkhe-v1-measurement".to_string();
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
    let att_path = tmp.path().join("kms-attestation.json");
    std::fs::write(&att_path, serde_json::to_vec_pretty(&attestation).unwrap())
        .expect("write kms attestation");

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
        serde_json::to_vec_pretty(&witnesses_json).unwrap(),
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
