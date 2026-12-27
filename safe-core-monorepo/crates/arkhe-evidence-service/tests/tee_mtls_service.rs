//! Testes de integração ponta a ponta para `arkhe-evidence-service` + `arkhe-evidence-client`:
//! - mTLS com autenticação SPIFFE/SPIRE bilateral;
//! - Enclave TEE com chave `ML-DSA-65` selada e atestação fixada (`PinnedEnclaveTrust`);
//! - Ancoragem distribuída em quórum 2-de-3 de testemunhas remotas (`WitnessQuorumAnchor`);
//! - Carimbos estritamente monotônicos emitidos pelo enclave;
//! - Rejeição de checkpoints com chave não fixada, atestação inválida ou sem quórum;
//! - Falha fechada (fail-closed) quando testemunhas ou serviço ficam indisponíveis.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arkhe_evidence_client::{
    verify_consistency_proof_checked, verify_inclusion_proof_checked,
    verify_records_against_anchor, ConsistencyProof, EvidenceClientError, EvidenceVerifyError,
    EvidentialClient, InclusionProof, MtlsClientConfig, MtlsEvidentialClient, PinnedEnclaveTrust,
    SpiffeIdentity, TeePlatform, PROFILE_ID,
};
use arkhe_evidence_service::{
    spawn_mtls_service, InMemoryWitness, MtlsServerConfig, RemoteWitness, SealedEnclaveSigner,
    TeeEvidentialService, WitnessQuorumAnchor,
};
use ed25519_dalek::SigningKey;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
use tempfile::TempDir;

struct TestPki {
    ca_pem: Vec<u8>,
    server_cert_pem: Vec<u8>,
    server_key_pem: Vec<u8>,
    client_cert_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
    rogue_cert_pem: Vec<u8>,
    rogue_key_pem: Vec<u8>,
}

fn generate_test_pki(server_spiffe: &str, client_spiffe: &str, rogue_spiffe: &str) -> TestPki {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Arkhe Test SPIRE Root CA");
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
    let (client_cert_pem, client_key_pem) = sign_leaf("arkhe-agi-workload", client_spiffe);
    let (rogue_cert_pem, rogue_key_pem) = sign_leaf("rogue-workload", rogue_spiffe);

    TestPki {
        ca_pem: ca_cert.pem().into_bytes(),
        server_cert_pem,
        server_key_pem,
        client_cert_pem,
        client_key_pem,
        rogue_cert_pem,
        rogue_key_pem,
    }
}

#[tokio::test]
async fn mtls_spiffe_tee_quorum_end_to_end_and_fail_closed() {
    let server_id = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let client_id = "spiffe://arkhe.local/ns/ops/sa/arkhe-agi";
    let rogue_id = "spiffe://arkhe.local/ns/untrusted/sa/rogue";
    let pki = generate_test_pki(server_id, client_id, rogue_id);

    let att_root_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let signer = Arc::new(
        SealedEnclaveSigner::generate(
            TeePlatform::IntelTdx,
            "tdx-mrtd-00112233445566778899aabbccddeeff",
            &att_root_key,
        )
        .expect("enclave signer"),
    );

    let w1 = Arc::new(InMemoryWitness::from_seed("witness-alpha", [1u8; 32]));
    let w2 = Arc::new(InMemoryWitness::from_seed("witness-beta", [2u8; 32]));
    let w3 = Arc::new(InMemoryWitness::from_seed("witness-gamma", [3u8; 32]));

    let trusted_witnesses = vec![
        w1.trusted_descriptor(),
        w2.trusted_descriptor(),
        w3.trusted_descriptor(),
    ];
    let trust: PinnedEnclaveTrust = signer.pinned_trust(trusted_witnesses, 2);

    let witnesses: Vec<Arc<dyn RemoteWitness>> = vec![w1.clone(), w2.clone(), w3.clone()];
    let quorum_anchor =
        Arc::new(WitnessQuorumAnchor::new(witnesses, 2, trust.clone()).expect("quorum anchor"));

    let tmp = TempDir::new().expect("tempdir");
    let wal_path = tmp.path().join("evidence.wal");
    let service = Arc::new(
        TeeEvidentialService::open(&wal_path, signer.clone(), quorum_anchor.clone())
            .await
            .expect("open service"),
    );

    let server_tls = MtlsServerConfig {
        server_cert_chain_pem: pki.server_cert_pem.clone(),
        server_private_key_pem: pki.server_key_pem.clone(),
        client_ca_cert_pem: pki.ca_pem.clone(),
        allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(client_id).expect("client spiffe")],
    };

    let bind_addr: SocketAddr = "127.0.0.1:0".parse().expect("addr");
    let handle = spawn_mtls_service(bind_addr, server_tls, service)
        .await
        .expect("spawn mtls");

    let client_cfg = MtlsClientConfig {
        endpoint: handle.addr.to_string(),
        server_name: "localhost".to_string(),
        workload_spiffe_id: SpiffeIdentity::parse(client_id).expect("client spiffe"),
        expected_server_spiffe_id: SpiffeIdentity::parse(server_id).expect("server spiffe"),
        client_cert_pem: pki.client_cert_pem.clone(),
        client_key_pem: pki.client_key_pem.clone(),
        ca_bundle_pem: pki.ca_pem.clone(),
        pinned_trust: trust.clone(),
        connect_timeout: Duration::from_secs(5),
        rpc_timeout: Duration::from_secs(5),
    };
    let client = MtlsEvidentialClient::new(client_cfg).expect("mtls client");

    // 1. Append bem-sucedido com 3/3 testemunhas disponíveis e carimbo monotônico do enclave.
    let r1 = client
        .append(b"decisao-governanca-1".to_vec())
        .await
        .expect("append 1");
    let r2 = client
        .append(b"decisao-governanca-2".to_vec())
        .await
        .expect("append 2");

    assert_eq!(r1.record.index, 0);
    assert_eq!(r2.record.index, 1);
    assert_eq!(r1.mmr_profile, PROFILE_ID);
    assert_eq!(r2.mmr_profile, PROFILE_ID);
    assert_eq!(r1.inclusion_proof.profile, PROFILE_ID);
    assert_eq!(r2.inclusion_proof.profile, PROFILE_ID);
    assert!(
        r2.record.timestamp > r1.record.timestamp,
        "carimbos do enclave devem ser estritamente monotônicos"
    );
    assert!(r2.checkpoint.witness_cosignatures.len() >= 2);
    r2.checkpoint.verify_pinned(&trust).expect("pinned verify");

    // 1b. Verifica provas de inclusão AKG-MMR-v2 após round-trip JSON.
    for receipt in [&r1, &r2] {
        let leaf: [u8; 32] = hex::decode(&receipt.leaf_digest_hex)
            .expect("leaf hex")
            .try_into()
            .expect("32-byte leaf");
        let root: [u8; 32] = hex::decode(&receipt.mmr_root_hex)
            .expect("root hex")
            .try_into()
            .expect("32-byte root");
        let proof_json = serde_json::to_string(&receipt.inclusion_proof).expect("serialize proof");
        let decoded_proof: InclusionProof =
            serde_json::from_str(&proof_json).expect("deserialize AKG-MMR-v2 inclusion proof");
        verify_inclusion_proof_checked(&leaf, &decoded_proof, &root)
            .expect("prova de inclusão do serviço TEE deve verificar como AKG-MMR-v2");
    }

    // 2. Verifica todos os registros e prova de consistência AKG-MMR-v2 contra checkpoint ancorado.
    let all = client.all_records().await.expect("all records");
    assert_eq!(all.len(), 2);
    let consistency = client
        .consistency_proof(r1.tree_size, r2.tree_size)
        .await
        .expect("consistency proof");
    assert_eq!(consistency.profile, PROFILE_ID);
    let old_root: [u8; 32] = hex::decode(&r1.mmr_root_hex)
        .expect("old root hex")
        .try_into()
        .expect("32-byte old root");
    let new_root: [u8; 32] = hex::decode(&r2.mmr_root_hex)
        .expect("new root hex")
        .try_into()
        .expect("32-byte new root");
    let cons_json = serde_json::to_string(&consistency).expect("serialize consistency");
    let decoded_cons: ConsistencyProof =
        serde_json::from_str(&cons_json).expect("deserialize AKG-MMR-v2 consistency proof");
    verify_consistency_proof_checked(&old_root, &new_root, &decoded_cons)
        .expect("prova de consistência do serviço TEE deve verificar como AKG-MMR-v2");

    verify_records_against_anchor(&all, &r1.checkpoint, &trust, Some(&consistency))
        .expect("anchor verify with consistency proof");
    verify_records_against_anchor(&all, &r2.checkpoint, &trust, None).expect("anchor verify");

    // 2b. Prova de consistência legada AKG-MMR-v1 deve ser rejeitada deterministicamente.
    let mut legacy_consistency = consistency.clone();
    legacy_consistency.profile = "AKG-MMR-v1".to_string();
    let legacy_err =
        verify_records_against_anchor(&all, &r1.checkpoint, &trust, Some(&legacy_consistency))
            .expect_err("prova de consistência AKG-MMR-v1 deve ser rejeitada");
    assert!(matches!(legacy_err, EvidenceClientError::AnchorMismatch(_)));

    // 3. Cliente com identidade SPIFFE não autorizada é rejeitado pelo servidor mTLS.
    let rogue_cfg = MtlsClientConfig {
        endpoint: handle.addr.to_string(),
        server_name: "localhost".to_string(),
        workload_spiffe_id: SpiffeIdentity::parse(rogue_id).expect("rogue spiffe"),
        expected_server_spiffe_id: SpiffeIdentity::parse(server_id).expect("server spiffe"),
        client_cert_pem: pki.rogue_cert_pem.clone(),
        client_key_pem: pki.rogue_key_pem.clone(),
        ca_bundle_pem: pki.ca_pem.clone(),
        pinned_trust: trust.clone(),
        connect_timeout: Duration::from_secs(5),
        rpc_timeout: Duration::from_secs(5),
    };
    let rogue_client = MtlsEvidentialClient::new(rogue_cfg).expect("rogue client");
    let rogue_err = rogue_client
        .append(b"tentativa-nao-autorizada".to_vec())
        .await
        .expect_err("rogue SPIFFE deve falhar");
    assert!(
        matches!(
            rogue_err,
            EvidenceClientError::Unavailable(_)
                | EvidenceClientError::SpiffeIdentityMismatch(_)
                | EvidenceClientError::Rejected(_)
        ),
        "esperada rejeição de handshake TLS ou autorização SPIFFE, obtido: {rogue_err:?}"
    );

    // 4. Checkpoint com chave não fixada ou sem quórum é rejeitado por verify_pinned.
    let mut forged_cp = r2.checkpoint.clone();
    forged_cp.witness_cosignatures.truncate(1);
    assert!(matches!(
        forged_cp.verify_pinned(&trust),
        Err(EvidenceVerifyError::WitnessQuorumFailed(_))
    ));

    let mut wrong_key_trust = trust.clone();
    wrong_key_trust.pinned_public_key_hex = "00".repeat(32);
    assert!(r2.checkpoint.verify_pinned(&wrong_key_trust).is_err());

    // 5. Falha de quórum (2 de 3 testemunhas offline -> apenas 1 disponível < 2 exigidas):
    //    append falha fechado e NÃO grava no WAL.
    w1.set_available(false);
    w2.set_available(false);
    let quorum_err = client
        .append(b"nao-deve-ser-confirmado".to_vec())
        .await
        .expect_err("sem quórum deve falhar fechado");
    assert!(matches!(quorum_err, EvidenceClientError::Rejected(_)));
    let records_after_quorum_loss = client.all_records().await.expect("all records");
    assert_eq!(
        records_after_quorum_loss.len(),
        2,
        "nenhum registro pode ser gravado no WAL quando o quórum falha"
    );

    // 6. Queda total do serviço remoto TEE -> cliente falha fechado.
    handle.shutdown().await;
    let outage_err = client
        .append(b"apos-queda".to_vec())
        .await
        .expect_err("serviço fora do ar deve falhar fechado");
    assert!(matches!(
        outage_err,
        EvidenceClientError::Unavailable(_) | EvidenceClientError::Timeout(_)
    ));

    // 7. Reescrita completa a partir de GENESIS_HASH por runtime comprometido
    //    é rejeitada contra o checkpoint ancorado no quórum de testemunhas.
    let forged_chain = arkhe_evidence_service::EvidenceChain::new();
    forged_chain
        .append(b"FORGED-0".to_vec(), r1.record.timestamp)
        .await;
    forged_chain
        .append(b"FORGED-1".to_vec(), r2.record.timestamp)
        .await;
    forged_chain
        .verify_chain()
        .await
        .expect("forged chain self-consistent");
    let forged_records = forged_chain.records().await;
    let rewrite_err = verify_records_against_anchor(&forged_records, &r2.checkpoint, &trust, None)
        .expect_err("cadeia reescrita a partir de GENESIS_HASH deve ser rejeitada");
    assert!(matches!(
        rewrite_err,
        EvidenceClientError::AnchorMismatch(_)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_32_appends_with_interleaved_reads_preserve_chain_and_amortize_fsyncs() {
    let server_id = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let client_id = "spiffe://arkhe.local/ns/ops/sa/arkhe-agi";
    let rogue_id = "spiffe://arkhe.local/ns/untrusted/sa/rogue";
    let pki = generate_test_pki(server_id, client_id, rogue_id);

    let att_root_key = SigningKey::from_bytes(&[0x77u8; 32]);
    let signer = Arc::new(
        SealedEnclaveSigner::generate(
            TeePlatform::IntelTdx,
            "tdx-mrtd-group-commit-test",
            &att_root_key,
        )
        .expect("enclave signer"),
    );

    let w1 = Arc::new(InMemoryWitness::from_seed("witness-1", [21u8; 32]));
    let w2 = Arc::new(InMemoryWitness::from_seed("witness-2", [22u8; 32]));
    let w3 = Arc::new(InMemoryWitness::from_seed("witness-3", [23u8; 32]));
    let trust: PinnedEnclaveTrust = signer.pinned_trust(
        vec![
            w1.trusted_descriptor(),
            w2.trusted_descriptor(),
            w3.trusted_descriptor(),
        ],
        2,
    );

    let witnesses: Vec<Arc<dyn RemoteWitness>> = vec![w1, w2, w3];
    let quorum_anchor =
        Arc::new(WitnessQuorumAnchor::new(witnesses, 2, trust.clone()).expect("quorum anchor"));

    let tmp = TempDir::new().expect("tempdir");
    let wal_path = tmp.path().join("concurrent_32.wal");
    let service = Arc::new(
        TeeEvidentialService::open(&wal_path, signer, quorum_anchor)
            .await
            .expect("open service"),
    );

    let server_tls = MtlsServerConfig {
        server_cert_chain_pem: pki.server_cert_pem,
        server_private_key_pem: pki.server_key_pem,
        client_ca_cert_pem: pki.ca_pem.clone(),
        allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(client_id).expect("client spiffe")],
    };
    let bind_addr: SocketAddr = "127.0.0.1:0".parse().expect("addr");
    let handle = spawn_mtls_service(bind_addr, server_tls, Arc::clone(&service))
        .await
        .expect("spawn mtls");

    let client_cfg = MtlsClientConfig {
        endpoint: handle.addr.to_string(),
        server_name: "localhost".to_string(),
        workload_spiffe_id: SpiffeIdentity::parse(client_id).expect("client spiffe"),
        expected_server_spiffe_id: SpiffeIdentity::parse(server_id).expect("server spiffe"),
        client_cert_pem: pki.client_cert_pem,
        client_key_pem: pki.client_key_pem,
        ca_bundle_pem: pki.ca_pem,
        pinned_trust: trust.clone(),
        connect_timeout: Duration::from_secs(5),
        rpc_timeout: Duration::from_secs(10),
    };
    let client = Arc::new(MtlsEvidentialClient::new(client_cfg).expect("mtls client"));

    // Dispara 32 appends concorrentes e leituras intercaladas (len + latest_checkpoint).
    let mut append_tasks = Vec::with_capacity(32);
    for i in 0..32usize {
        let c = Arc::clone(&client);
        append_tasks.push(tokio::spawn(async move {
            c.append(format!("concurrent-record-{i}").into_bytes())
                .await
                .expect("concurrent append")
        }));
    }

    let reader_client = Arc::clone(&client);
    let reader_task = tokio::spawn(async move {
        let mut max_len = 0usize;
        for _ in 0..16 {
            let n = reader_client.len().await.expect("interleaved len");
            assert!(n >= max_len, "len deve ser monotônico");
            max_len = n;
            let _ = reader_client
                .latest_checkpoint()
                .await
                .expect("interleaved latest_checkpoint");
        }
    });

    let mut receipts = Vec::with_capacity(32);
    for task in append_tasks {
        receipts.push(task.await.expect("append join"));
    }
    reader_task.await.expect("reader join");

    // Verifica provas de inclusão AKG-MMR-v2 e assinaturas fixadas de todos os recibos.
    for receipt in &receipts {
        receipt.checkpoint.verify_pinned(&trust).expect("pinned cp");
        let leaf: [u8; 32] = hex::decode(&receipt.leaf_digest_hex)
            .expect("leaf hex")
            .try_into()
            .expect("32-byte leaf");
        let root: [u8; 32] = hex::decode(&receipt.mmr_root_hex)
            .expect("root hex")
            .try_into()
            .expect("32-byte root");
        verify_inclusion_proof_checked(&leaf, &receipt.inclusion_proof, &root)
            .expect("inclusion proof AKG-MMR-v2");
    }

    let all = client.all_records().await.expect("all records");
    assert_eq!(all.len(), 32);
    arkhe_evidence_client::EvidenceRecord::verify_slice(&all).expect("hash chain integrity");

    let latest_cp = client
        .latest_checkpoint()
        .await
        .expect("latest cp")
        .expect("checkpoint present");
    assert_eq!(latest_cp.tree_size, 32);
    verify_records_against_anchor(&all, &latest_cp, &trust, None).expect("anchor verification");

    // Group-commit deve amortizar fsyncs no WAL em relação ao total de 32 anexações concorrentes.
    let fsyncs = service.wal_fsync_count();
    assert!(
        fsyncs > 0 && fsyncs < 32,
        "esperado group-commit amortizado (< 32 fsyncs), obtido {fsyncs}"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn mtls_client_append_fails_closed_on_tampered_mock_server_receipts() {
    use arkhe_evidence_client::grpc::pb;
    use arkhe_evidence_client::grpc::pb::evidence_service_server::{
        EvidenceService, EvidenceServiceServer,
    };
    use arkhe_evidence_client::EvidentialReceipt;
    use arkhe_evidence_service::grpc_server::{
        build_grpc_server_builder, spawn_spiffe_tls_incoming,
    };
    use arkhe_evidence_service::GrpcTransportConfig;
    use std::sync::atomic::AtomicU64;
    use tokio::net::TcpListener;

    struct TamperedEvidenceService {
        receipt: EvidentialReceipt,
    }

    #[tonic::async_trait]
    impl EvidenceService for TamperedEvidenceService {
        async fn append(
            &self,
            _request: tonic::Request<pb::AppendRequest>,
        ) -> Result<tonic::Response<pb::AppendResponse>, tonic::Status> {
            Ok(tonic::Response::new(pb::AppendResponse {
                receipt: Some(pb::EvidentialReceipt::from(self.receipt.clone())),
            }))
        }

        async fn len(
            &self,
            _request: tonic::Request<pb::LenRequest>,
        ) -> Result<tonic::Response<pb::LenResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("não usado no mock"))
        }

        async fn record_at(
            &self,
            _request: tonic::Request<pb::RecordAtRequest>,
        ) -> Result<tonic::Response<pb::RecordAtResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("não usado no mock"))
        }

        async fn all_records(
            &self,
            _request: tonic::Request<pb::AllRecordsRequest>,
        ) -> Result<tonic::Response<pb::AllRecordsResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("não usado no mock"))
        }

        async fn latest_hash(
            &self,
            _request: tonic::Request<pb::LatestHashRequest>,
        ) -> Result<tonic::Response<pb::LatestHashResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("não usado no mock"))
        }

        async fn latest_checkpoint(
            &self,
            _request: tonic::Request<pb::LatestCheckpointRequest>,
        ) -> Result<tonic::Response<pb::LatestCheckpointResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("não usado no mock"))
        }

        async fn consistency_proof(
            &self,
            _request: tonic::Request<pb::ConsistencyProofRequest>,
        ) -> Result<tonic::Response<pb::ConsistencyProofResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("não usado no mock"))
        }

        async fn public_key_hex(
            &self,
            _request: tonic::Request<pb::PublicKeyHexRequest>,
        ) -> Result<tonic::Response<pb::PublicKeyHexResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("não usado no mock"))
        }
    }

    let server_id = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let client_id = "spiffe://arkhe.local/ns/ops/sa/arkhe-agi";
    let rogue_id = "spiffe://arkhe.local/ns/untrusted/sa/rogue";
    let pki = generate_test_pki(server_id, client_id, rogue_id);

    // Gera recibo legítimo via serviço real para servir como base das mutações.
    let att_root_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let signer = Arc::new(
        SealedEnclaveSigner::generate(TeePlatform::IntelTdx, "tdx-mrtd-tamper-test", &att_root_key)
            .expect("enclave signer"),
    );
    let w1 = Arc::new(InMemoryWitness::from_seed("w-tamper-1", [11u8; 32]));
    let w2 = Arc::new(InMemoryWitness::from_seed("w-tamper-2", [12u8; 32]));
    let trust: PinnedEnclaveTrust =
        signer.pinned_trust(vec![w1.trusted_descriptor(), w2.trusted_descriptor()], 2);
    let quorum =
        Arc::new(WitnessQuorumAnchor::new(vec![w1, w2], 2, trust.clone()).expect("quorum"));
    let tmp = TempDir::new().expect("tempdir");
    let real_service = Arc::new(
        TeeEvidentialService::open(&tmp.path().join("wal.jsonl"), signer, quorum)
            .await
            .expect("open service"),
    );
    let server_tls = MtlsServerConfig {
        server_cert_chain_pem: pki.server_cert_pem.clone(),
        server_private_key_pem: pki.server_key_pem.clone(),
        client_ca_cert_pem: pki.ca_pem.clone(),
        allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(client_id).unwrap()],
    };
    let real_handle = spawn_mtls_service(
        "127.0.0.1:0".parse().unwrap(),
        server_tls.clone(),
        real_service,
    )
    .await
    .expect("spawn real service");

    let real_client = MtlsEvidentialClient::new(MtlsClientConfig {
        endpoint: real_handle.addr.to_string(),
        server_name: "localhost".to_string(),
        workload_spiffe_id: SpiffeIdentity::parse(client_id).unwrap(),
        expected_server_spiffe_id: SpiffeIdentity::parse(server_id).unwrap(),
        client_cert_pem: pki.client_cert_pem.clone(),
        client_key_pem: pki.client_key_pem.clone(),
        ca_bundle_pem: pki.ca_pem.clone(),
        pinned_trust: trust.clone(),
        connect_timeout: Duration::from_secs(5),
        rpc_timeout: Duration::from_secs(5),
    })
    .expect("real client");

    let payload = b"canonical-append-payload".to_vec();
    let valid_receipt = real_client
        .append(payload.clone())
        .await
        .expect("legitimate receipt")
        .into_inner();
    real_handle.shutdown().await;

    // Prepara 6 mutações distintas exigidas pelos critérios de aceitação.
    let mut mutated_payload = valid_receipt.clone();
    mutated_payload.record.payload = b"altered-by-rogue-server".to_vec();

    let mut mutated_hash = valid_receipt.clone();
    mutated_hash.record.hash[0] ^= 0xFF;

    let mut mutated_tree_size = valid_receipt.clone();
    mutated_tree_size.tree_size += 1;

    let mut mutated_root = valid_receipt.clone();
    mutated_root.mmr_root_hex = hex::encode([0x44u8; 32]);

    let mut mutated_leaf = valid_receipt.clone();
    mutated_leaf.leaf_digest_hex = hex::encode([0x33u8; 32]);

    let mut mutated_proof = valid_receipt.clone();
    mutated_proof.inclusion_proof.total_leaves += 1;

    let cases: Vec<(&str, EvidentialReceipt)> = vec![
        ("record.payload", mutated_payload),
        ("record.hash", mutated_hash),
        ("tree_size", mutated_tree_size),
        ("mmr_root_hex", mutated_root),
        ("leaf_digest_hex", mutated_leaf),
        ("inclusion_proof", mutated_proof),
    ];

    for (label, bad_receipt) in cases {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("mock addr");
        let transport_cfg = GrpcTransportConfig::default();
        let (accept_shutdown_tx, accept_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let (serve_shutdown_tx, serve_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let handshakes = Arc::new(AtomicU64::new(0));
        let (incoming, accept_task) = spawn_spiffe_tls_incoming(
            listener,
            server_tls.clone(),
            transport_cfg,
            handshakes,
            accept_shutdown_rx,
        )
        .expect("mock tls incoming");
        let mut server_builder = build_grpc_server_builder(transport_cfg);
        let mock_task = tokio::spawn(async move {
            let _ = server_builder
                .add_service(EvidenceServiceServer::new(TamperedEvidenceService {
                    receipt: bad_receipt,
                }))
                .serve_with_incoming_shutdown(incoming, async {
                    let _ = serve_shutdown_rx.await;
                })
                .await;
            accept_task.abort();
        });

        let client = MtlsEvidentialClient::new(MtlsClientConfig {
            endpoint: addr.to_string(),
            server_name: "localhost".to_string(),
            workload_spiffe_id: SpiffeIdentity::parse(client_id).unwrap(),
            expected_server_spiffe_id: SpiffeIdentity::parse(server_id).unwrap(),
            client_cert_pem: pki.client_cert_pem.clone(),
            client_key_pem: pki.client_key_pem.clone(),
            ca_bundle_pem: pki.ca_pem.clone(),
            pinned_trust: trust.clone(),
            connect_timeout: Duration::from_secs(5),
            rpc_timeout: Duration::from_secs(5),
        })
        .expect("mock client");

        let err = client
            .append(payload.clone())
            .await
            .expect_err(&format!("expected client to reject mutated {label}"));
        assert!(
            matches!(
                err,
                EvidenceClientError::Crypto(_)
                    | EvidenceClientError::AnchorMismatch(_)
                    | EvidenceClientError::Chain(_)
            ),
            "expected verification error for mutated {label}, got {err:?}"
        );
        let _ = accept_shutdown_tx.send(());
        let _ = serve_shutdown_tx.send(());
        mock_task.await.expect("mock server task");
    }
}

#[tokio::test]
async fn grpc_multiplexes_concurrent_rpcs_over_single_mtls_handshake() {
    let server_id = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let client_id = "spiffe://arkhe.local/ns/ops/sa/arkhe-agi";
    let rogue_id = "spiffe://arkhe.local/ns/untrusted/sa/rogue";
    let pki = generate_test_pki(server_id, client_id, rogue_id);

    let att_root_key = SigningKey::from_bytes(&[0x61u8; 32]);
    let signer = Arc::new(
        SealedEnclaveSigner::generate(TeePlatform::IntelTdx, "tdx-mrtd-mux", &att_root_key)
            .expect("enclave signer"),
    );
    let w1 = Arc::new(InMemoryWitness::from_seed("mux-w1", [21u8; 32]));
    let w2 = Arc::new(InMemoryWitness::from_seed("mux-w2", [22u8; 32]));
    let trust = signer.pinned_trust(vec![w1.trusted_descriptor(), w2.trusted_descriptor()], 2);
    let quorum =
        Arc::new(WitnessQuorumAnchor::new(vec![w1, w2], 2, trust.clone()).expect("quorum"));

    let tmp = TempDir::new().expect("tempdir");
    let service = Arc::new(
        TeeEvidentialService::open(&tmp.path().join("wal.jsonl"), signer, quorum)
            .await
            .expect("open service"),
    );
    let server_tls = MtlsServerConfig {
        server_cert_chain_pem: pki.server_cert_pem.clone(),
        server_private_key_pem: pki.server_key_pem.clone(),
        client_ca_cert_pem: pki.ca_pem.clone(),
        allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(client_id).unwrap()],
    };
    let handle = spawn_mtls_service("127.0.0.1:0".parse().unwrap(), server_tls, service)
        .await
        .expect("spawn service");

    let client = Arc::new(
        MtlsEvidentialClient::new(MtlsClientConfig {
            endpoint: handle.addr.to_string(),
            server_name: "localhost".to_string(),
            workload_spiffe_id: SpiffeIdentity::parse(client_id).unwrap(),
            expected_server_spiffe_id: SpiffeIdentity::parse(server_id).unwrap(),
            client_cert_pem: pki.client_cert_pem.clone(),
            client_key_pem: pki.client_key_pem.clone(),
            ca_bundle_pem: pki.ca_pem.clone(),
            pinned_trust: trust,
            connect_timeout: Duration::from_secs(5),
            rpc_timeout: Duration::from_secs(15),
        })
        .expect("client"),
    );

    // Aquece a conexão HTTP/2 persistente com 1 chamada inicial e dispara 32 RPCs concorrentes.
    client.append(b"warmup-mux".to_vec()).await.expect("warmup");
    let mut tasks = Vec::new();
    for i in 0..32usize {
        let c = Arc::clone(&client);
        tasks.push(tokio::spawn(async move {
            let _ = c
                .append(format!("mux-event-{i}").into_bytes())
                .await
                .expect("append");
            let _ = c.len().await.expect("len");
            let _ = c.latest_hash().await.expect("latest_hash");
        }));
    }
    for t in tasks {
        t.await.expect("join");
    }

    assert_eq!(
        handle.tls_handshake_count(),
        1,
        "todas as 97 RPCs concorrentes devem ser multiplexadas em exatamente 1 handshake mTLS"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn grpc_remote_mtls_witness_multiplexes_over_single_handshake_and_rejects_spiffe_mismatch() {
    use arkhe_evidence_service::{
        spawn_witness_mtls_server, RemoteMtlsWitness, RemoteMtlsWitnessConfig, WitnessNodeService,
    };

    let witness_spiffe = "spiffe://arkhe.local/ns/witness/sa/node-1";
    let service_spiffe = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let rogue_spiffe = "spiffe://arkhe.local/ns/untrusted/sa/rogue";
    let pki = generate_test_pki(witness_spiffe, service_spiffe, rogue_spiffe);

    let att_root_key = SigningKey::from_bytes(&[0x62u8; 32]);
    let signer =
        SealedEnclaveSigner::generate(TeePlatform::IntelTdx, "tdx-mrtd-witness-mux", &att_root_key)
            .expect("signer");
    let witness_key = SigningKey::from_bytes(&[0x44u8; 32]);
    let witness_pk_hex = hex::encode(witness_key.verifying_key().to_bytes());
    let enclave_trust = signer.pinned_trust(Vec::new(), 1);

    let tmp = TempDir::new().expect("tempdir");
    let node = Arc::new(
        WitnessNodeService::open(
            "witness-mux-1".to_string(),
            witness_key,
            enclave_trust.clone(),
            tmp.path().join("witness.state"),
        )
        .expect("witness node"),
    );

    let server_tls = MtlsServerConfig {
        server_cert_chain_pem: pki.server_cert_pem.clone(),
        server_private_key_pem: pki.server_key_pem.clone(),
        client_ca_cert_pem: pki.ca_pem.clone(),
        allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(service_spiffe).unwrap()],
    };
    let witness_handle =
        spawn_witness_mtls_server("127.0.0.1:0".parse().unwrap(), server_tls, node)
            .await
            .expect("spawn witness");

    let witness_client = RemoteMtlsWitness::new(RemoteMtlsWitnessConfig {
        witness_id: "witness-mux-1".to_string(),
        public_key_hex: witness_pk_hex.clone(),
        endpoint: witness_handle.addr.to_string(),
        server_name: "localhost".to_string(),
        workload_spiffe_id: SpiffeIdentity::parse(service_spiffe).unwrap(),
        expected_witness_spiffe_id: SpiffeIdentity::parse(witness_spiffe).unwrap(),
        client_cert_pem: pki.client_cert_pem.clone(),
        client_key_pem: pki.client_key_pem.clone(),
        ca_bundle_pem: pki.ca_pem.clone(),
        connect_timeout: Duration::from_secs(5),
        rpc_timeout: Duration::from_secs(5),
    })
    .expect("remote witness");

    // Executa 5 coassinaturas sequenciais monotônicas e verifica 1 único handshake mTLS.
    for size in 1u64..=5 {
        let root = [size as u8; 32];
        let leaf = [0xA0u8 + size as u8; 32];
        let cp = signer
            .sign_checkpoint(size, &root, &leaf, size * 1000)
            .expect("sign cp");
        let cosig = witness_client
            .cosign(&cp, &enclave_trust)
            .await
            .expect("cosign");
        assert_eq!(cosig.witness_id, "witness-mux-1");
    }
    assert_eq!(
        witness_handle.tls_handshake_count(),
        1,
        "múltiplas coassinaturas de testemunha devem reutilizar 1 único handshake mTLS HTTP/2"
    );

    // 1. Cliente esperando SPIFFE ID incorreto do servidor deve falhar com SpiffeIdentityMismatch.
    let wrong_expected = RemoteMtlsWitness::new(RemoteMtlsWitnessConfig {
        witness_id: "witness-mux-1".to_string(),
        public_key_hex: witness_pk_hex.clone(),
        endpoint: witness_handle.addr.to_string(),
        server_name: "localhost".to_string(),
        workload_spiffe_id: SpiffeIdentity::parse(service_spiffe).unwrap(),
        expected_witness_spiffe_id: SpiffeIdentity::parse(
            "spiffe://arkhe.local/ns/witness/sa/other-node",
        )
        .unwrap(),
        client_cert_pem: pki.client_cert_pem.clone(),
        client_key_pem: pki.client_key_pem.clone(),
        ca_bundle_pem: pki.ca_pem.clone(),
        connect_timeout: Duration::from_secs(5),
        rpc_timeout: Duration::from_secs(5),
    })
    .expect("wrong expected client");
    let cp6 = signer
        .sign_checkpoint(6, &[6u8; 32], &[0xA6u8; 32], 6000)
        .expect("cp6");
    let err_wrong_server = wrong_expected
        .cosign(&cp6, &enclave_trust)
        .await
        .expect_err("SPIFFE ID divergente do servidor deve ser rejeitado");
    assert!(
        matches!(
            err_wrong_server,
            EvidenceClientError::SpiffeIdentityMismatch(_)
        ),
        "esperado SpiffeIdentityMismatch, obtido {err_wrong_server:?}"
    );

    // 2. Cliente com SVID não autorizado pelo servidor deve ser rejeitado.
    let rogue_client = RemoteMtlsWitness::new(RemoteMtlsWitnessConfig {
        witness_id: "witness-mux-1".to_string(),
        public_key_hex: witness_pk_hex,
        endpoint: witness_handle.addr.to_string(),
        server_name: "localhost".to_string(),
        workload_spiffe_id: SpiffeIdentity::parse(rogue_spiffe).unwrap(),
        expected_witness_spiffe_id: SpiffeIdentity::parse(witness_spiffe).unwrap(),
        client_cert_pem: pki.rogue_cert_pem.clone(),
        client_key_pem: pki.rogue_key_pem.clone(),
        ca_bundle_pem: pki.ca_pem.clone(),
        connect_timeout: Duration::from_secs(5),
        rpc_timeout: Duration::from_secs(5),
    })
    .expect("rogue witness client");
    let err_rogue = rogue_client
        .cosign(&cp6, &enclave_trust)
        .await
        .expect_err("cliente testemunha não autorizado deve ser rejeitado");
    assert!(
        matches!(
            err_rogue,
            EvidenceClientError::Unavailable(_) | EvidenceClientError::SpiffeIdentityMismatch(_)
        ),
        "esperado erro de rejeição mTLS para cliente não autorizado, obtido {err_rogue:?}"
    );

    witness_handle.shutdown().await;
}

#[tokio::test]
async fn grpc_client_reconnects_after_peer_restart_and_max_connection_age() {
    use arkhe_evidence_service::{spawn_mtls_service_with_config, GrpcTransportConfig};

    let server_id = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let client_id = "spiffe://arkhe.local/ns/ops/sa/arkhe-agi";
    let rogue_id = "spiffe://arkhe.local/ns/untrusted/sa/rogue";
    let pki = generate_test_pki(server_id, client_id, rogue_id);

    let att_root_key = SigningKey::from_bytes(&[0x63u8; 32]);
    let signer = Arc::new(
        SealedEnclaveSigner::generate(TeePlatform::IntelTdx, "tdx-mrtd-reconnect", &att_root_key)
            .expect("enclave signer"),
    );
    let w1 = Arc::new(InMemoryWitness::from_seed("rec-w1", [31u8; 32]));
    let w2 = Arc::new(InMemoryWitness::from_seed("rec-w2", [32u8; 32]));
    let trust = signer.pinned_trust(vec![w1.trusted_descriptor(), w2.trusted_descriptor()], 2);
    let quorum =
        Arc::new(WitnessQuorumAnchor::new(vec![w1, w2], 2, trust.clone()).expect("quorum"));

    let tmp = TempDir::new().expect("tempdir");
    let wal_path = tmp.path().join("wal.jsonl");
    let signer_dyn: Arc<dyn arkhe_evidence_service::EnclaveSigner> = signer;
    let service1 = Arc::new(
        TeeEvidentialService::open(&wal_path, Arc::clone(&signer_dyn), Arc::clone(&quorum))
            .await
            .expect("open service 1"),
    );
    let server_tls = MtlsServerConfig {
        server_cert_chain_pem: pki.server_cert_pem.clone(),
        server_private_key_pem: pki.server_key_pem.clone(),
        client_ca_cert_pem: pki.ca_pem.clone(),
        allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(client_id).unwrap()],
    };

    // Parte A: rotação automática quando `max_connection_age` expira.
    let short_age_cfg = GrpcTransportConfig {
        max_connection_age: Some(Duration::from_millis(500)),
        ..GrpcTransportConfig::default()
    };
    let handle1 = spawn_mtls_service_with_config(
        "127.0.0.1:0".parse().unwrap(),
        server_tls.clone(),
        short_age_cfg,
        service1,
    )
    .await
    .expect("spawn service 1");
    let bound_addr = handle1.addr;

    let client = MtlsEvidentialClient::with_transport_config(
        MtlsClientConfig {
            endpoint: bound_addr.to_string(),
            server_name: "localhost".to_string(),
            workload_spiffe_id: SpiffeIdentity::parse(client_id).unwrap(),
            expected_server_spiffe_id: SpiffeIdentity::parse(server_id).unwrap(),
            client_cert_pem: pki.client_cert_pem.clone(),
            client_key_pem: pki.client_key_pem.clone(),
            ca_bundle_pem: pki.ca_pem.clone(),
            pinned_trust: trust,
            connect_timeout: Duration::from_secs(5),
            rpc_timeout: Duration::from_secs(5),
        },
        short_age_cfg,
    )
    .expect("client");

    let r1 = client
        .append(b"before-max-age".to_vec())
        .await
        .expect("append 1");
    assert_eq!(r1.tree_size, 1);
    assert_eq!(handle1.tls_handshake_count(), 1);

    tokio::time::sleep(Duration::from_millis(550)).await;

    let r2 = client
        .append(b"after-max-age".to_vec())
        .await
        .expect("append 2 após rotação de max_connection_age");
    assert_eq!(r2.tree_size, 2);
    assert!(
        handle1.tls_handshake_count() >= 2,
        "expiração de max_connection_age deve forçar novo handshake mTLS, obtido {}",
        handle1.tls_handshake_count()
    );

    // Parte B: reconexão transparente após reinício completo do servidor no mesmo endereço.
    handle1.shutdown().await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let service2 = Arc::new(
        TeeEvidentialService::open(&wal_path, signer_dyn, quorum)
            .await
            .expect("reabrir serviço a partir do WAL"),
    );
    let handle2 = spawn_mtls_service(bound_addr, server_tls, service2)
        .await
        .expect("reiniciar servidor no mesmo endereço");

    // Aguarda expiração do canal antigo (500ms) ou reconexão direta do tonic após EOF.
    tokio::time::sleep(Duration::from_millis(550)).await;
    let r3 = client
        .append(b"after-peer-restart".to_vec())
        .await
        .expect("append 3 após reinício do peer");
    assert_eq!(r3.tree_size, 3);
    assert_eq!(handle2.tls_handshake_count(), 1);

    handle2.shutdown().await;
}

#[test]
fn witness_state_and_rpc_reject_unknown_fields_and_oversized_files() {
    use arkhe_evidence_service::{
        load_ed25519_signing_key_from_path, load_secret_bytes_strict, HardwareSealingKeyProvider,
        LinuxTdxQuoteProvider, SealedKeyBlob, TdxEnclaveSigner, TdxHardwareSealingKeyProvider,
        WitnessDiskState, WitnessNodeService, WitnessRpcRequest, WitnessRpcResponse,
        MAX_SEALED_KEY_BLOB_BYTES, MAX_SECRET_FILE_BYTES, MAX_WITNESS_KEY_FILE_BYTES,
        MAX_WITNESS_STATE_BYTES,
    };
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    // 1. Contratos F0.1 em arkhe-evidence-service devem rejeitar campos desconhecidos.
    let state_err = serde_json::from_str::<WitnessDiskState>(
        r#"{"last_tree_size":1,"last_mmr_root_hex":"aa","unexpected_f01_field":true}"#,
    )
    .expect_err("WitnessDiskState deve rejeitar campo desconhecido");
    assert!(
        state_err.to_string().contains("unknown field"),
        "WitnessDiskState: esperado unknown field, obtido: {state_err}"
    );

    let blob_err = serde_json::from_str::<SealedKeyBlob>(
        r#"{"version":1,"nonce_hex":"aa","ciphertext_hex":"bb","tag_hex":"cc","unexpected_f01_field":true}"#,
    )
    .expect_err("SealedKeyBlob deve rejeitar campo desconhecido");
    assert!(
        blob_err.to_string().contains("unknown field"),
        "SealedKeyBlob: esperado unknown field, obtido: {blob_err}"
    );

    let req_err = serde_json::from_str::<WitnessRpcRequest>(
        r#"{"Cosign":{"unexpected_f01_field":true}}"#,
    )
    .expect_err("WitnessRpcRequest deve rejeitar campo desconhecido");
    assert!(
        req_err.to_string().contains("unknown field"),
        "WitnessRpcRequest: esperado unknown field, obtido: {req_err}"
    );

    let resp_err = serde_json::from_str::<WitnessRpcResponse>(
        r#"{"Cosignature":{"witness_id":"w1","public_key_hex":"11","signature_hex":"22","unexpected_f01_field":true}}"#,
    )
    .expect_err("WitnessRpcResponse deve rejeitar campo desconhecido");
    assert!(
        resp_err.to_string().contains("unknown field"),
        "WitnessRpcResponse: esperado unknown field, obtido: {resp_err}"
    );

    // 2. Leituras de arquivos acima dos limites configurados devem falhar fechado (fail-closed)
    //    mesmo quando o conteúdo preenchido com espaços em branco seria sintaticamente válido.
    let tmp = TempDir::new().expect("tempdir");

    // 2a. witness_node::load_ed25519_signing_key_from_path (> MAX_WITNESS_KEY_FILE_BYTES)
    let oversized_key_path = tmp.path().join("witness_oversized.key");
    let padded_key = format!(
        "{}{}\n",
        " ".repeat(MAX_WITNESS_KEY_FILE_BYTES + 64),
        hex::encode([0x19u8; 32])
    );
    std::fs::write(&oversized_key_path, padded_key).expect("write oversized witness key");
    let key_err = load_ed25519_signing_key_from_path(&oversized_key_path)
        .expect_err("chave Ed25519 acima de MAX_WITNESS_KEY_FILE_BYTES deve falhar fechado");
    assert!(
        matches!(key_err, EvidenceClientError::Rejected(_)),
        "esperado Rejected para chave testemunha excedente, obtido: {key_err:?}"
    );

    // 2b. witness_node::WitnessNodeService::open (> MAX_WITNESS_STATE_BYTES)
    let oversized_state_path = tmp.path().join("witness_oversized.state.json");
    let valid_state_json = serde_json::to_string(&WitnessDiskState {
        last_tree_size: 1,
        last_mmr_root_hex: "aa".repeat(32),
    })
    .expect("serialize WitnessDiskState");
    let padded_state = format!(
        "{}{}",
        " ".repeat(MAX_WITNESS_STATE_BYTES + 64),
        valid_state_json
    );
    std::fs::write(&oversized_state_path, padded_state).expect("write oversized witness state");

    let att_root_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let signer = SealedEnclaveSigner::generate(
        TeePlatform::IntelTdx,
        "tdx-mrtd-f01-test",
        &att_root_key,
    )
    .expect("enclave signer");
    let trust = signer.pinned_trust(vec![], 1);
    let witness_key = SigningKey::from_bytes(&[0x37u8; 32]);
    let state_open_err = match WitnessNodeService::open(
        "witness-oversized",
        witness_key,
        trust,
        &oversized_state_path,
    ) {
        Ok(_) => panic!(
            "estado persistido acima de MAX_WITNESS_STATE_BYTES deve falhar fechado"
        ),
        Err(err) => err,
    };
    assert!(
        matches!(state_open_err, EvidenceClientError::Rejected(_)),
        "esperado Rejected para estado testemunha excedente, obtido: {state_open_err:?}"
    );

    // 2c. enclave::TdxEnclaveSigner::load_or_generate_sealed (> MAX_SEALED_KEY_BLOB_BYTES)
    let oversized_blob_path = tmp.path().join("enclave_oversized.sealed.json");
    let sealing_provider = TdxHardwareSealingKeyProvider::from_raw_key([0x5Au8; 32]);
    let sealed_blob = SealedKeyBlob::seal(
        &sealing_provider
            .derive_sealing_key(b"arkhe-tdx-ml-dsa-65-enclave-key-v1")
            .expect("derive sealing key"),
        b"arkhe-tdx-ml-dsa-65-enclave-key-v1",
        &[0x7Bu8; 32],
    )
    .expect("seal blob");
    let padded_blob = format!(
        "{}{}",
        " ".repeat(MAX_SEALED_KEY_BLOB_BYTES + 64),
        serde_json::to_string(&sealed_blob).expect("serialize SealedKeyBlob")
    );
    std::fs::write(&oversized_blob_path, padded_blob).expect("write oversized sealed blob");
    let blob_open_err = match TdxEnclaveSigner::load_or_generate_sealed(
        &oversized_blob_path,
        &LinuxTdxQuoteProvider,
        &sealing_provider,
    ) {
        Ok(_) => panic!(
            "blob selado acima de MAX_SEALED_KEY_BLOB_BYTES deve falhar fechado"
        ),
        Err(err) => err,
    };
    assert!(
        matches!(blob_open_err, EvidenceClientError::Rejected(_)),
        "esperado Rejected para blob selado excedente, obtido: {blob_open_err:?}"
    );

    // 2d. keys::load_secret_bytes_strict (> MAX_SECRET_FILE_BYTES)
    let oversized_secret_path = tmp.path().join("secret_oversized.bin");
    std::fs::write(&oversized_secret_path, vec![0xA5u8; MAX_SECRET_FILE_BYTES + 1])
        .expect("write oversized secret");
    #[cfg(unix)]
    std::fs::set_permissions(
        &oversized_secret_path,
        std::fs::Permissions::from_mode(0o600),
    )
    .expect("chmod oversized secret");
    let secret_err = load_secret_bytes_strict(&oversized_secret_path)
        .expect_err("arquivo de segredo acima de MAX_SECRET_FILE_BYTES deve falhar fechado");
    assert!(
        matches!(secret_err, EvidenceClientError::Rejected(_)),
        "esperado Rejected para segredo excedente, obtido: {secret_err:?}"
    );
}

