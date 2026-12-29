//! Testes de integração de produção para:
//! - [`TdxEnclaveSigner`] com geração de quote Intel TDX DCAP e selagem derivada de hardware;
//! - Rejeição fail-closed de medição `MRTD`/`RTMR` adulterada, `report_data` divergente e
//!   colateral PCCS expirado (`CollateralPolicy::FailClosedOnStale`);
//! - [`WitnessStateStore`] persistente monotônico (`0o600`), anti-regressão e anti-equivocação;
//! - [`WitnessNodeService`] + [`spawn_witness_mtls_server`] + [`RemoteMtlsWitness`] em mTLS + SPIFFE.

#![deny(unsafe_code)]

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkhe_evidence_client::{EvidenceClientError, SignedCheckpoint, SpiffeIdentity, TeePlatform};
use arkhe_evidence_service::{
    spawn_witness_mtls_server, EnclaveSigner, HardwareSealingKeyProvider, MtlsServerConfig,
    RemoteMtlsWitness, RemoteMtlsWitnessConfig, RemoteWitness, SealedEnclaveSigner,
    TdxEnclaveSigner, TdxQuoteProvider, WitnessNodeService,
};
use arkhe_tee::collateral_cache::{CachedCollateral, CollateralSource};
use arkhe_tee::quote_meta::TEE_TYPE_TDX;
use arkhe_tee::{parse_tdx_quote, REPORT_DATA_LEN};
use dcap_qvl::quote::{
    AuthData, AuthDataV4, CertificationData, Data, Header, QEReportCertificationData, Quote,
    Report, TDReport10,
};
use dcap_qvl::QuoteCollateralV3;
use ed25519_dalek::SigningKey;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
use scale::Encode;
use tempfile::TempDir;

fn synthetic_td10_quote(mr_td: [u8; 48], rtmrs: [[u8; 48]; 4], report_data: [u8; 64]) -> Vec<u8> {
    Quote {
        header: Header {
            version: 4,
            attestation_key_type: 2,
            tee_type: TEE_TYPE_TDX,
            qe_svn: 0,
            pce_svn: 0,
            qe_vendor_id: [0u8; 16],
            user_data: [0u8; 20],
        },
        report: Report::TD10(TDReport10 {
            tee_tcb_svn: [0u8; 16],
            mr_seam: [0u8; 48],
            mr_signer_seam: [0u8; 48],
            seam_attributes: [0u8; 8],
            td_attributes: [0u8; 8],
            xfam: [0u8; 8],
            mr_td,
            mr_config_id: [0x10u8; 48],
            mr_owner: [0x11u8; 48],
            mr_owner_config: [0x12u8; 48],
            rt_mr0: rtmrs[0],
            rt_mr1: rtmrs[1],
            rt_mr2: rtmrs[2],
            rt_mr3: rtmrs[3],
            report_data,
        }),
        auth_data: AuthData::V4(AuthDataV4 {
            ecdsa_signature: [0u8; 64],
            ecdsa_attestation_key: [0u8; 64],
            certification_data: CertificationData {
                cert_type: 5,
                body: Data::new(Vec::new()),
            },
            qe_report_data: QEReportCertificationData {
                qe_report: [0u8; 384],
                qe_report_signature: [0u8; 64],
                qe_auth_data: Data::new(Vec::new()),
                certification_data: CertificationData {
                    cert_type: 5,
                    body: Data::new(Vec::new()),
                },
            },
        }),
    }
    .encode()
}

fn sign_test_checkpoint(
    signer: &dyn EnclaveSigner,
    tree_size: u64,
    mmr_root: &[u8; 32],
    latest_record_hash: &[u8; 32],
) -> SignedCheckpoint {
    let timestamp = 1_700_000_000u64 + tree_size;
    let msg = SignedCheckpoint::signing_bytes(tree_size, mmr_root, latest_record_hash, timestamp);
    let sig_hex = signer
        .sign_checkpoint_bytes(&msg)
        .expect("assina checkpoint com ML-DSA-65");
    SignedCheckpoint {
        tree_size,
        mmr_root_hex: hex::encode(mmr_root),
        latest_record_hash_hex: hex::encode(latest_record_hash),
        timestamp,
        public_key_hex: signer.public_key_hex().to_string(),
        signature_hex: sig_hex,
        attestation: signer.attestation().clone(),
        witness_cosignatures: Vec::new(),
    }
}

struct MockTdxQuoteProvider {
    mr_td: [u8; 48],
    rtmrs: [[u8; 48]; 4],
}

impl TdxQuoteProvider for MockTdxQuoteProvider {
    fn get_tdx_quote(
        &self,
        report_data: &[u8; REPORT_DATA_LEN],
    ) -> Result<Vec<u8>, EvidenceClientError> {
        Ok(synthetic_td10_quote(self.mr_td, self.rtmrs, *report_data))
    }
}

struct FixedSealingKeyProvider([u8; 32]);

impl HardwareSealingKeyProvider for FixedSealingKeyProvider {
    fn derive_sealing_key(&self, context: &[u8]) -> Result<[u8; 32], EvidenceClientError> {
        let mut hasher = blake3::Hasher::new_keyed(&self.0);
        hasher.update(context);
        Ok(*hasher.finalize().as_bytes())
    }
}

fn dummy_collateral() -> QuoteCollateralV3 {
    QuoteCollateralV3 {
        tcb_info_issuer_chain: String::new(),
        tcb_info: "{}".to_string(),
        tcb_info_signature: Vec::new(),
        qe_identity_issuer_chain: String::new(),
        qe_identity: "{}".to_string(),
        qe_identity_signature: Vec::new(),
        pck_crl_issuer_chain: String::new(),
        root_ca_crl: Vec::new(),
        pck_crl: Vec::new(),
        pck_certificate_chain: None,
    }
}

struct WitnessTestPki {
    ca_pem: Vec<u8>,
    enclave_cert_pem: Vec<u8>,
    enclave_key_pem: Vec<u8>,
    rogue_cert_pem: Vec<u8>,
    rogue_key_pem: Vec<u8>,
    witness_certs: Vec<(String, Vec<u8>, Vec<u8>)>,
}

fn generate_witness_pki(
    enclave_spiffe: &str,
    rogue_spiffe: &str,
    witness_spiffes: &[&str],
) -> WitnessTestPki {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Arkhe Witness Test SPIRE CA");
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
    let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

    let sign_leaf = |cn: &str, spiffe_uri: &str| -> (Vec<u8>, Vec<u8>) {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.subject_alt_names = vec![
            SanType::DnsName("localhost".try_into().expect("dns")),
            SanType::URI(spiffe_uri.try_into().expect("uri")),
        ];
        let key = KeyPair::generate().expect("leaf key");
        let cert = params.signed_by(&key, &ca_issuer).expect("sign leaf");
        (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
    };

    let (enclave_cert_pem, enclave_key_pem) = sign_leaf("arkhe-enclave", enclave_spiffe);
    let (rogue_cert_pem, rogue_key_pem) = sign_leaf("rogue-client", rogue_spiffe);
    let witness_certs = witness_spiffes
        .iter()
        .enumerate()
        .map(|(i, uri)| {
            let (cert, key) = sign_leaf(&format!("witness-{i}"), uri);
            ((*uri).to_string(), cert, key)
        })
        .collect();

    WitnessTestPki {
        ca_pem: ca_cert.pem().into_bytes(),
        enclave_cert_pem,
        enclave_key_pem,
        rogue_cert_pem,
        rogue_key_pem,
        witness_certs,
    }
}

#[tokio::test]
async fn tdx_enclave_signer_binds_quote_enforces_mrtd_rtmr_and_rejects_stale_pccs_collateral() {
    let tmp = TempDir::new().expect("tempdir");
    let mr_td = [0xAAu8; 48];
    let rtmrs = [[0x11u8; 48], [0x22u8; 48], [0x33u8; 48], [0x44u8; 48]];
    let quote_provider = MockTdxQuoteProvider { mr_td, rtmrs };

    let signer = TdxEnclaveSigner::generate_with_provider(&quote_provider)
        .expect("gera TdxEnclaveSigner com quote TDX");

    let att = signer.attestation();
    assert_eq!(att.platform, TeePlatform::IntelTdx);
    assert_eq!(att.enclave_measurement_hex, hex::encode(mr_td));
    let raw_quote = att
        .tdx_quote_bytes
        .as_ref()
        .expect("quote TDX bruta deve estar presente");
    let meta = parse_tdx_quote(raw_quote).expect("parse quote TDX");
    assert_eq!(meta.mr_td_hex(), hex::encode(mr_td));
    let pk_bytes = hex::decode(signer.public_key_hex()).expect("decode pk hex");
    assert!(meta.report_data_matches(&pk_bytes));

    let cp = sign_test_checkpoint(&signer, 1, &[0x01u8; 32], &[0x02u8; 32]);
    assert_eq!(cp.tree_size, 1);

    // 1. MRTD adulterado deve falhar fechado imediatamente.
    let mut bad_mrtd_trust = signer.pinned_trust(Vec::new(), 0, None, None, None, true);
    bad_mrtd_trust.expected_measurement_hex = hex::encode([0xBBu8; 48]);
    let err = cp
        .verify_enclave_signature_pinned_async(&bad_mrtd_trust)
        .await
        .expect_err("MRTD adulterado deve ser rejeitado");
    assert!(
        matches!(
            err,
            arkhe_evidence_client::EvidenceVerifyError::AttestationFailed(_)
        ),
        "erro esperado AttestationFailed, obtido {err:?}"
    );

    // 2. RTMR0 divergente quando fixado deve falhar fechado.
    let mut bad_rtmr_trust = signer.pinned_trust(Vec::new(), 0, None, None, None, true);
    bad_rtmr_trust.expected_rtmr_hex = Some(vec![hex::encode([0xFFu8; 48])]);
    let err = cp
        .verify_enclave_signature_pinned_async(&bad_rtmr_trust)
        .await
        .expect_err("RTMR0 divergente deve ser rejeitado");
    assert!(
        err.to_string().contains("RTMR0"),
        "mensagem deve citar RTMR0: {err}"
    );

    // 3. report_data divergente (chave pública fixada diferente) deve falhar fechado.
    let mut bad_pk_trust = signer.pinned_trust(Vec::new(), 0, None, None, None, true);
    bad_pk_trust.pinned_public_key_hex = hex::encode([0x99u8; 32]);
    let err = cp
        .verify_enclave_signature_pinned_async(&bad_pk_trust)
        .await
        .expect_err("chave pública divergente deve ser rejeitada");
    assert!(matches!(
        err,
        arkhe_evidence_client::EvidenceVerifyError::AttestationFailed(_)
    ));

    // 4. Colateral PCCS expirado em cache offline deve falhar fechado (CollateralPolicy::FailClosedOnStale).
    let cache_dir = tmp.path().join("pccs-cache");
    std::fs::create_dir_all(&cache_dir).expect("create cache dir");
    let now_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("unix time")
        .as_micros() as u64;
    let stale_fetched_at_us = now_us.saturating_sub(7_200_000_000);
    let stale_entry = CachedCollateral::new(
        dummy_collateral(),
        stale_fetched_at_us,
        CollateralSource::Pccs {
            url: "http://127.0.0.1:1".to_string(),
        },
    );
    stale_entry.save(&cache_dir).expect("write stale cache");

    let stale_trust = signer.pinned_trust(
        Vec::new(),
        0,
        Some("http://127.0.0.1:1".to_string()),
        Some(cache_dir.to_string_lossy().into_owned()),
        Some(60),
        true,
    );

    let stale_err = cp
        .verify_enclave_signature_pinned_async(&stale_trust)
        .await
        .expect_err("colateral PCCS expirado deve falhar fechado sob FailClosedOnStale");
    assert!(
        stale_err.to_string().contains("FailClosedOnStale"),
        "erro deve indicar FailClosedOnStale: {stale_err}"
    );
}

#[test]
fn tdx_enclave_signer_hardware_sealed_key_persists_across_restart_and_detects_tampering() {
    let tmp = TempDir::new().expect("tempdir");
    let sealed_path = tmp.path().join("enclave.sealed");
    let mr_td = [0x33u8; 48];
    let rtmrs = [[0x01u8; 48]; 4];
    let quote_provider = MockTdxQuoteProvider { mr_td, rtmrs };
    let sealing_provider = FixedSealingKeyProvider([0x7Au8; 32]);

    // 1. Primeira inicialização: gera chave ML-DSA-65 e grava blob selado em 0o600.
    let signer1 =
        TdxEnclaveSigner::load_or_generate_sealed(&sealed_path, &quote_provider, &sealing_provider)
            .expect("gera e sela chave do enclave");
    let pk1 = signer1.public_key_hex().to_string();

    let mode = std::fs::metadata(&sealed_path)
        .expect("sealed file metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "arquivo selado deve ter permissão 0o600");

    // Confirma que a chave privada ML-DSA-65 nunca é gravada em claro no disco.
    let sealed_disk_bytes = std::fs::read(&sealed_path).expect("read sealed blob");
    assert!(
        sealed_disk_bytes.len() < 1024,
        "blob selado deve conter apenas a semente cifrada + MAC, nunca a chave privada ML-DSA-65 crua"
    );

    // 2. Reinício do processo: restaura exatamente o mesmo par de chaves ML-DSA-65.
    let signer2 =
        TdxEnclaveSigner::load_or_generate_sealed(&sealed_path, &quote_provider, &sealing_provider)
            .expect("carrega chave selada após reinício");
    assert_eq!(
        signer2.public_key_hex(),
        pk1.as_str(),
        "chave pública ML-DSA-65 deve permanecer idêntica após reinício"
    );

    // 3. Chave de selagem de hardware diferente (migração para outro host/MRTD) falha fechado.
    let wrong_hardware_key = FixedSealingKeyProvider([0x8Bu8; 32]);
    let wrong_key_err = TdxEnclaveSigner::load_or_generate_sealed(
        &sealed_path,
        &quote_provider,
        &wrong_hardware_key,
    );
    assert!(
        wrong_key_err.is_err(),
        "chave de selagem de hardware divergente deve falhar fechado"
    );

    // 4. Adulteração do blob selado em disco falha fechado (MAC inválido).
    let mut json_blob: serde_json::Value =
        serde_json::from_slice(&sealed_disk_bytes).expect("parse sealed json");
    let orig_ct = json_blob["ciphertext_hex"]
        .as_str()
        .expect("ciphertext_hex string")
        .to_string();
    let flipped = if let Some(rest) = orig_ct.strip_prefix('0') {
        format!("f{rest}")
    } else {
        format!("0{}", &orig_ct[1..])
    };
    json_blob["ciphertext_hex"] = serde_json::Value::String(flipped);
    std::fs::write(
        &sealed_path,
        serde_json::to_vec_pretty(&json_blob).expect("serialize tampered"),
    )
    .expect("write tampered blob");
    let tampered_err =
        TdxEnclaveSigner::load_or_generate_sealed(&sealed_path, &quote_provider, &sealing_provider);
    assert!(
        tampered_err.is_err(),
        "blob selado adulterado deve ser rejeitado"
    );
}

#[tokio::test]
async fn witness_state_store_persists_monotonically_and_rejects_regression_or_equivocation() {
    let tmp = TempDir::new().expect("tempdir");
    let state_path = tmp.path().join("witness-alpha.state.json");

    let att_root = SigningKey::from_bytes(&[0x33u8; 32]);
    let signer =
        SealedEnclaveSigner::generate(TeePlatform::Simulated, "meas-witness-state", &att_root)
            .expect("gera SealedEnclaveSigner");
    let witness_key = SigningKey::from_bytes(&[0x44u8; 32]);
    let trust = signer.pinned_trust(Vec::new(), 1);

    let cp1 = sign_test_checkpoint(&signer, 1, &[0xAAu8; 32], &[0x01u8; 32]);
    let cp2 = sign_test_checkpoint(&signer, 2, &[0xBBu8; 32], &[0x02u8; 32]);
    let cp2_equiv = sign_test_checkpoint(&signer, 2, &[0xCCu8; 32], &[0x03u8; 32]);

    {
        let svc = WitnessNodeService::open(
            "witness-alpha",
            witness_key.clone(),
            trust.clone(),
            &state_path,
        )
        .expect("open witness service");
        svc.cosign_checkpoint(&cp1).await.expect("advance to 1");
        svc.cosign_checkpoint(&cp2).await.expect("advance to 2");
        // Idempotência para mesmo (tree_size, mmr_root) é permitida.
        svc.cosign_checkpoint(&cp2)
            .await
            .expect("idempotent same root at 2");
        let st = svc.current_state().await;
        assert_eq!(st.last_tree_size, 2);
        assert_eq!(st.last_mmr_root_hex, cp2.mmr_root_hex);
    }

    // Verifica permissão 0o600 no arquivo persistido.
    let mode = std::fs::metadata(&state_path)
        .expect("state metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "estado da testemunha deve ter permissão 0o600");

    // Reabre após reinício e confirma proteção contra regressão e equivocação.
    let reopened = WitnessNodeService::open("witness-alpha", witness_key, trust, &state_path)
        .expect("reopen witness service");
    let reg_err = reopened
        .cosign_checkpoint(&cp1)
        .await
        .expect_err("regressão de tree_size após reinício deve ser rejeitada");
    assert!(matches!(reg_err, EvidenceClientError::AnchorMismatch(_)));

    let eq_err = reopened
        .cosign_checkpoint(&cp2_equiv)
        .await
        .expect_err("equivocação em tree_size 2 após reinício deve ser rejeitada");
    assert!(matches!(eq_err, EvidenceClientError::AnchorMismatch(_)));
}

#[tokio::test]
async fn remote_mtls_witness_enforces_spiffe_and_rejects_unverified_tdx_checkpoint() {
    let tmp = TempDir::new().expect("tempdir");
    let enclave_spiffe = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let rogue_spiffe = "spiffe://arkhe.local/ns/untrusted/sa/rogue";
    let witness_spiffe = "spiffe://arkhe.local/ns/witness/sa/witness-alpha";
    let pki = generate_witness_pki(enclave_spiffe, rogue_spiffe, &[witness_spiffe]);

    let mr_td = [0x55u8; 48];
    let rtmrs = [[0x10u8; 48]; 4];
    let quote_provider = MockTdxQuoteProvider { mr_td, rtmrs };
    let signer =
        TdxEnclaveSigner::generate_with_provider(&quote_provider).expect("gera TdxEnclaveSigner");

    let witness_key = SigningKey::from_bytes(&[0x21u8; 32]);
    let witness_pk_hex = hex::encode(witness_key.verifying_key().to_bytes());
    let state_path = tmp.path().join("witness-alpha.state.json");
    let pinned_trust = signer.pinned_trust(
        Vec::new(),
        0,
        Some("http://127.0.0.1:1".to_string()),
        None,
        None,
        true,
    );

    let witness_service = Arc::new(
        WitnessNodeService::open(
            "witness-alpha",
            witness_key,
            pinned_trust.clone(),
            &state_path,
        )
        .expect("witness service"),
    );

    let (_, w_cert, w_key) = &pki.witness_certs[0];
    let server_cfg = MtlsServerConfig {
        server_cert_chain_pem: w_cert.clone(),
        server_private_key_pem: w_key.clone(),
        client_ca_cert_pem: pki.ca_pem.clone(),
        allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(enclave_spiffe).unwrap()],
    };
    let handle =
        spawn_witness_mtls_server("127.0.0.1:0".parse().unwrap(), server_cfg, witness_service)
            .await
            .expect("spawn witness mtls server");
    let addr = handle.addr;

    let cp = sign_test_checkpoint(&signer, 1, &[0x0Au8; 32], &[0x0Bu8; 32]);

    // 1. Cliente RemoteMtlsWitness esperando SPIFFE ID errado rejeita a testemunha no handshake.
    let wrong_spiffe_witness = RemoteMtlsWitness::new(RemoteMtlsWitnessConfig {
        witness_id: "witness-alpha".to_string(),
        endpoint: addr.to_string(),
        server_name: "localhost".to_string(),
        expected_witness_spiffe_id: SpiffeIdentity::parse(
            "spiffe://arkhe.local/ns/witness/sa/witness-other",
        )
        .unwrap(),
        public_key_hex: witness_pk_hex.clone(),
        workload_spiffe_id: SpiffeIdentity::parse(enclave_spiffe).unwrap(),
        client_cert_pem: pki.enclave_cert_pem.clone(),
        client_key_pem: pki.enclave_key_pem.clone(),
        ca_bundle_pem: pki.ca_pem.clone(),
        connect_timeout: Duration::from_secs(5),
        rpc_timeout: Duration::from_secs(5),
    })
    .expect("build remote witness");

    let spiffe_err = wrong_spiffe_witness
        .cosign(&cp, &pinned_trust)
        .await
        .expect_err("SPIFFE ID divergente da testemunha deve ser rejeitado");
    assert!(
        matches!(spiffe_err, EvidenceClientError::SpiffeIdentityMismatch(_)),
        "erro esperado SpiffeIdentityMismatch, obtido {spiffe_err:?}"
    );

    // 2. Cliente com certificado rogue (SPIFFE não autorizado) é rejeitado pela testemunha.
    let rogue_client = RemoteMtlsWitness::new(RemoteMtlsWitnessConfig {
        witness_id: "witness-alpha".to_string(),
        endpoint: addr.to_string(),
        server_name: "localhost".to_string(),
        expected_witness_spiffe_id: SpiffeIdentity::parse(witness_spiffe).unwrap(),
        public_key_hex: witness_pk_hex.clone(),
        workload_spiffe_id: SpiffeIdentity::parse(rogue_spiffe).unwrap(),
        client_cert_pem: pki.rogue_cert_pem.clone(),
        client_key_pem: pki.rogue_key_pem.clone(),
        ca_bundle_pem: pki.ca_pem.clone(),
        connect_timeout: Duration::from_secs(5),
        rpc_timeout: Duration::from_secs(5),
    })
    .expect("build rogue witness client");

    let rogue_err = rogue_client
        .cosign(&cp, &pinned_trust)
        .await
        .expect_err("cliente enclave com SPIFFE não autorizado deve ser rejeitado");
    assert!(
        matches!(
            rogue_err,
            EvidenceClientError::Unavailable(_) | EvidenceClientError::Rejected(_)
        ),
        "erro inesperado para cliente rogue: {rogue_err:?}"
    );

    // 3. Cliente legítimo mTLS + SPIFFE envia checkpoint cuja quote sintética não possui
    //    colateral PCCS válido -> testemunha falha fechado e NÃO avança o estado persistido.
    let legitimate_witness = RemoteMtlsWitness::new(RemoteMtlsWitnessConfig {
        witness_id: "witness-alpha".to_string(),
        endpoint: addr.to_string(),
        server_name: "localhost".to_string(),
        expected_witness_spiffe_id: SpiffeIdentity::parse(witness_spiffe).unwrap(),
        public_key_hex: witness_pk_hex,
        workload_spiffe_id: SpiffeIdentity::parse(enclave_spiffe).unwrap(),
        client_cert_pem: pki.enclave_cert_pem,
        client_key_pem: pki.enclave_key_pem,
        ca_bundle_pem: pki.ca_pem,
        connect_timeout: Duration::from_secs(5),
        rpc_timeout: Duration::from_secs(5),
    })
    .expect("build legitimate remote witness");

    let dcap_err = legitimate_witness
        .cosign(&cp, &pinned_trust)
        .await
        .expect_err("testemunha deve rejeitar quote TDX sem colateral DCAP válido");
    assert!(
        matches!(dcap_err, EvidenceClientError::Rejected(_)),
        "erro esperado Rejected da testemunha, obtido {dcap_err:?}"
    );
    assert!(
        !state_path.exists(),
        "estado persistido da testemunha não pode avançar quando a verificação DCAP falha"
    );

    handle.shutdown().await;
}

#[test]
fn tdx_pinned_trust_rejects_missing_tdx_quote_bytes() {
    let mr_td = [0x44u8; 48];
    let rtmrs = [[0x02u8; 48]; 4];
    let quote_provider = MockTdxQuoteProvider { mr_td, rtmrs };
    let signer =
        TdxEnclaveSigner::generate_with_provider(&quote_provider).expect("gera TdxEnclaveSigner");
    let mut cp = sign_test_checkpoint(&signer, 1, &[0x01u8; 32], &[0x02u8; 32]);
    cp.attestation.tdx_quote_bytes = None;

    let trust = signer.pinned_trust(Vec::new(), 0, None, None, None, true);
    let err = cp
        .attestation
        .verify(&trust)
        .expect_err("IntelTdx sem tdx_quote_bytes deve falhar fechado");
    assert!(matches!(
        err,
        arkhe_evidence_client::EvidenceVerifyError::AttestationFailed(_)
    ));
}

#[cfg(feature = "local-dev-simulator")]
#[tokio::test]
async fn three_node_mtls_witness_quorum_cosigns_persists_and_fails_closed() {
    use arkhe_evidence_service::{SealedEnclaveSigner, WitnessQuorumAnchor};

    let tmp = TempDir::new().expect("tempdir");
    let enclave_spiffe = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let rogue_spiffe = "spiffe://arkhe.local/ns/untrusted/sa/rogue";
    let w_spiffes = [
        "spiffe://arkhe.local/ns/witness/sa/witness-alpha",
        "spiffe://arkhe.local/ns/witness/sa/witness-beta",
        "spiffe://arkhe.local/ns/witness/sa/witness-gamma",
    ];
    let pki = generate_witness_pki(enclave_spiffe, rogue_spiffe, &w_spiffes);

    let att_root_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let signer = SealedEnclaveSigner::generate(
        TeePlatform::Simulated,
        "simulated-mrtd-quorum-test",
        &att_root_key,
    )
    .expect("sealed signer");

    let witness_seeds = [
        ("witness-alpha", [0x11u8; 32]),
        ("witness-beta", [0x22u8; 32]),
        ("witness-gamma", [0x33u8; 32]),
    ];

    let trusted_witnesses: Vec<_> = witness_seeds
        .iter()
        .map(|(id, seed)| {
            let sk = SigningKey::from_bytes(seed);
            arkhe_evidence_client::TrustedWitness {
                witness_id: (*id).to_string(),
                public_key_hex: hex::encode(sk.verifying_key().to_bytes()),
            }
        })
        .collect();
    let pinned_trust = signer.pinned_trust(trusted_witnesses, 2);

    let mut handles = Vec::new();
    let mut remote_witnesses: Vec<Arc<dyn RemoteWitness>> = Vec::new();
    let mut state_paths = Vec::new();

    for (idx, (id, seed)) in witness_seeds.iter().enumerate() {
        let state_path = tmp.path().join(format!("{id}.state.json"));
        state_paths.push(state_path.clone());
        let sk = SigningKey::from_bytes(seed);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let svc = Arc::new(
            WitnessNodeService::open(*id, sk, pinned_trust.clone(), &state_path)
                .expect("open witness node"),
        );
        let (spiffe_uri, cert_pem, key_pem) = &pki.witness_certs[idx];
        let server_cfg = MtlsServerConfig {
            server_cert_chain_pem: cert_pem.clone(),
            server_private_key_pem: key_pem.clone(),
            client_ca_cert_pem: pki.ca_pem.clone(),
            allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(enclave_spiffe).unwrap()],
        };
        let handle = spawn_witness_mtls_server("127.0.0.1:0".parse().unwrap(), server_cfg, svc)
            .await
            .expect("spawn witness node");
        let remote = RemoteMtlsWitness::new(RemoteMtlsWitnessConfig {
            witness_id: (*id).to_string(),
            endpoint: handle.addr.to_string(),
            server_name: "localhost".to_string(),
            expected_witness_spiffe_id: SpiffeIdentity::parse(spiffe_uri).unwrap(),
            public_key_hex: pk_hex,
            workload_spiffe_id: SpiffeIdentity::parse(enclave_spiffe).unwrap(),
            client_cert_pem: pki.enclave_cert_pem.clone(),
            client_key_pem: pki.enclave_key_pem.clone(),
            ca_bundle_pem: pki.ca_pem.clone(),
            connect_timeout: Duration::from_secs(5),
            rpc_timeout: Duration::from_secs(5),
        })
        .expect("build remote witness");
        remote_witnesses.push(Arc::new(remote));
        handles.push(handle);
    }

    let quorum = WitnessQuorumAnchor::new(remote_witnesses, 2, pinned_trust.clone())
        .expect("witness quorum anchor");

    // 1. Com 3 de 3 testemunhas ativas e limiar 2, âncora obtém ao menos 2 coassinaturas mTLS válidas
    //    (encerra antecipadamente ao atingir `quorum_threshold`).
    let cp1 = signer
        .sign_checkpoint(1, &[0x01u8; 32], &[0xAAu8; 32], 1_700_000_001)
        .expect("sign cp1");
    let anchored1 = quorum.anchor(&cp1).await.expect("quorum 3/3 deve suceder");
    assert!(
        anchored1.witness_cosignatures.len() >= 2,
        "esperadas ao menos 2 coassinaturas válidas, obtidas {}",
        anchored1.witness_cosignatures.len()
    );
    anchored1
        .verify_pinned_async(&pinned_trust)
        .await
        .expect("checkpoint ancorado deve verificar com PinnedEnclaveTrust");
    let persisted_count = state_paths.iter().filter(|path| path.is_file()).count();
    assert!(
        persisted_count >= 2,
        "ao menos 2 testemunhas do quórum devem ter persistido estado em disco, obtido {persisted_count}"
    );

    // 2. Derruba 1 testemunha -> quórum 2 de 3 ainda sucede.
    handles.pop().unwrap().shutdown().await;
    let cp2 = signer
        .sign_checkpoint(2, &[0x02u8; 32], &[0xBBu8; 32], 1_700_000_002)
        .expect("sign cp2");
    let anchored2 = quorum.anchor(&cp2).await.expect("quorum 2/3 deve suceder");
    assert_eq!(anchored2.witness_cosignatures.len(), 2);
    anchored2
        .verify_pinned_async(&pinned_trust)
        .await
        .expect("checkpoint 2/3 deve verificar");

    // 3. Equivocação em tree_size = 2 com raiz MMR diferente é rejeitada por todas as testemunhas.
    let cp2_equiv = signer
        .sign_checkpoint(2, &[0x99u8; 32], &[0xBBu8; 32], 1_700_000_003)
        .expect("sign equiv cp2");
    let eq_err = quorum
        .anchor(&cp2_equiv)
        .await
        .expect_err("equivocação em tree_size=2 deve falhar no quórum");
    assert!(matches!(
        eq_err,
        EvidenceClientError::WitnessQuorumFailed(_)
    ));

    // 4. Derruba segunda testemunha -> apenas 1 ativa (< 2) -> quórum falha fechado.
    handles.pop().unwrap().shutdown().await;
    let cp3 = signer
        .sign_checkpoint(3, &[0x03u8; 32], &[0xCCu8; 32], 1_700_000_004)
        .expect("sign cp3");
    let fail_err = quorum
        .anchor(&cp3)
        .await
        .expect_err("quórum 1/3 abaixo do limiar 2 deve falhar fechado");
    assert!(matches!(
        fail_err,
        EvidenceClientError::WitnessQuorumFailed(_)
    ));

    for h in handles {
        h.shutdown().await;
    }
}
