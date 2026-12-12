//! Testes de integração mTLS para os serviços gRPC de cognição, verificação formal e ancoragem.

use arkhe_evidence_client::LocalDevSimulatorClient;
use arkhe_federation_proto::{
    connect_mtls_channel, sign_evidence, sign_receipt, sign_work_intent, verify_anchor_response,
    verify_proposal, verify_verdict, AgiVerdictCode, AnchorReceiptRequest, CognitionServiceClient,
    CognitionServiceServer, EvidenceAnchorServiceClient, EvidenceAnchorServiceServer,
    EvidenceEnvelope, ExecutionReceipt, FormalVerificationServiceClient,
    FormalVerificationServiceServer, MtlsMaterials, ProposeRequest, VerifyProposalRequest,
    WorkIntent, PROTOCOL_VERSION,
};
use arkhe_federation_services::{
    CognitionGrpcService, EvidenceAnchorGrpcService, FormalVerificationGrpcService,
    LeanVerifierBackend,
};
use ed25519_dalek::SigningKey;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, SanType,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;

struct TestPki {
    ca_pem: Vec<u8>,
    ca_cert: rcgen::Certificate,
    ca_key: KeyPair,
}

impl TestPki {
    fn new() -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "arkhe-federation-test-ca");
        params.distinguished_name = dn;
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem().into_bytes();
        Self {
            ca_pem,
            ca_cert,
            ca_key,
        }
    }

    fn issue(&self, dns_name: &str) -> MtlsMaterials {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, dns_name);
        params.distinguished_name = dn;
        params.subject_alt_names = vec![
            SanType::DnsName(dns_name.try_into().unwrap()),
            SanType::DnsName("localhost".try_into().unwrap()),
        ];
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.ca_cert, &self.ca_key).unwrap();
        MtlsMaterials {
            ca_cert_pem: self.ca_pem.clone(),
            cert_pem: cert.pem().into_bytes(),
            key_pem: key.serialize_pem().into_bytes(),
        }
    }
}

#[tokio::test]
async fn mtls_cognition_verifier_and_anchor_roundtrip() {
    let pki = TestPki::new();
    let cog_tls = pki.issue("cognition.arkhe.local");
    let ver_tls = pki.issue("verifier.arkhe.local");
    let anc_tls = pki.issue("anchor.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");
    let rogue_tls = pki.issue("rogue.arkhe.local");

    let gateway_key = SigningKey::from_bytes(&[10u8; 32]);
    let cog_key = SigningKey::from_bytes(&[11u8; 32]);
    let ver_key = SigningKey::from_bytes(&[12u8; 32]);
    let anc_key = SigningKey::from_bytes(&[13u8; 32]);
    let rt_key = SigningKey::from_bytes(&[14u8; 32]);

    // Start Cognition mTLS server
    let cog_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cog_addr = cog_listener.local_addr().unwrap();
    let cog_svc = CognitionGrpcService::new(
        cog_key.clone(),
        Some(gateway_key.verifying_key()),
        vec!["runtime.arkhe.local".into()],
    );
    tokio::spawn(async move {
        Server::builder()
            .tls_config(cog_tls.server_tls_config())
            .unwrap()
            .add_service(CognitionServiceServer::new(cog_svc))
            .serve_with_incoming(TcpListenerStream::new(cog_listener))
            .await
            .unwrap();
    });

    // Start Lean Verifier mTLS server
    let ver_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ver_addr = ver_listener.local_addr().unwrap();
    let ver_svc = FormalVerificationGrpcService::new(
        ver_key.clone(),
        Some(gateway_key.verifying_key()),
        Some(cog_key.verifying_key()),
        vec!["runtime.arkhe.local".into()],
        LeanVerifierBackend::ConstitutionalFixedPoint,
    );
    tokio::spawn(async move {
        Server::builder()
            .tls_config(ver_tls.server_tls_config())
            .unwrap()
            .add_service(FormalVerificationServiceServer::new(ver_svc))
            .serve_with_incoming(TcpListenerStream::new(ver_listener))
            .await
            .unwrap();
    });

    // Start Evidence Anchor mTLS server
    let anc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let anc_addr = anc_listener.local_addr().unwrap();
    let anc_svc = EvidenceAnchorGrpcService::new(
        anc_key.clone(),
        Some(rt_key.verifying_key()),
        vec!["runtime.arkhe.local".into()],
        Arc::new(LocalDevSimulatorClient::new()),
    );
    tokio::spawn(async move {
        Server::builder()
            .tls_config(anc_tls.server_tls_config())
            .unwrap()
            .add_service(EvidenceAnchorServiceServer::new(anc_svc))
            .serve_with_incoming(TcpListenerStream::new(anc_listener))
            .await
            .unwrap();
    });

    // Build signed WorkIntent
    let mut intent = WorkIntent {
        protocol_version: PROTOCOL_VERSION.into(),
        requested_by: "operator@arkhe".into(),
        intent_type: "Simulate".into(),
        target_digest: vec![1u8; 32],
        parameters_digest: vec![2u8; 32],
        context_refs: vec![],
        request_identity: vec![3u8; 32],
        claimed_created_at: 1_735_000_000,
        prompt: "Compute safe plan. Verify invariants.".into(),
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
    };
    let intent_digest = sign_work_intent(&mut intent, &gateway_key);

    // 1. Rogue peer identity is rejected fail-closed.
    let rogue_ch = connect_mtls_channel(
        &format!("https://{cog_addr}"),
        "cognition.arkhe.local",
        &rogue_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut rogue_client = CognitionServiceClient::new(rogue_ch);
    let err = rogue_client
        .propose(ProposeRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);

    // 2. Authorized runtime calls Cognition -> FormalVerifier -> EvidenceAnchor.
    let cog_ch = connect_mtls_channel(
        &format!("https://{cog_addr}"),
        "cognition.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut cog_client = CognitionServiceClient::new(cog_ch);
    let prop_resp = cog_client
        .propose(ProposeRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
        })
        .await
        .unwrap()
        .into_inner();
    let proposal = prop_resp.proposal.unwrap();
    let proposal_digest = verify_proposal(&proposal, Some(&cog_key.verifying_key())).unwrap();
    assert_eq!(proposal.intent_digest, intent_digest);
    assert_eq!(proposal.plan_steps.len(), 2);

    let ver_ch = connect_mtls_channel(
        &format!("https://{ver_addr}"),
        "verifier.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut ver_client = FormalVerificationServiceClient::new(ver_ch);
    let ver_resp = ver_client
        .verify_proposal(VerifyProposalRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
            proposal: Some(proposal.clone()),
        })
        .await
        .unwrap()
        .into_inner();
    let verdict = ver_resp.verdict.unwrap();
    let verdict_digest = verify_verdict(&verdict, Some(&ver_key.verifying_key())).unwrap();
    assert!(verdict.approved);
    assert_eq!(verdict.verdict_code, AgiVerdictCode::Ok as i32);

    // 3. Anchor receipt via EvidenceAnchorService (arkhe-evidence-client).
    let mut env = EvidenceEnvelope {
        protocol_version: PROTOCOL_VERSION.into(),
        record_hash: vec![0xaa; 32],
        kind: "work-authorization".into(),
        subject_digest: intent_digest.to_vec(),
        payload_digest: proposal_digest.to_vec(),
        policy_digest: vec![0xbb; 32],
        causal_parents: vec![verdict_digest.to_vec()],
        tenant_id: "tenant-test".into(),
        anchored_checkpoint_hash: vec![],
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
    };
    sign_evidence(&mut env, &rt_key);

    let mut rcpt = ExecutionReceipt {
        protocol_version: PROTOCOL_VERSION.into(),
        receipt_id: "rcpt-test-1".into(),
        intent_digest: intent_digest.to_vec(),
        proposal_digest: proposal_digest.to_vec(),
        verdict_digest: verdict_digest.to_vec(),
        evidence_record_hash: vec![0xaa; 32],
        policy_digest: vec![0xbb; 32],
        operation_id: vec![0xcc; 32],
        execution_output_digest: vec![0xdd; 32],
        evidence_anchor_digest: vec![],
        status: "EXECUTED".into(),
        executed_at_unix: 1_735_000_005,
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
    };
    sign_receipt(&mut rcpt, &rt_key);

    let anc_ch = connect_mtls_channel(
        &format!("https://{anc_addr}"),
        "anchor.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut anc_client = EvidenceAnchorServiceClient::new(anc_ch);
    let anc_resp = anc_client
        .anchor_receipt(AnchorReceiptRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            envelope: Some(env),
            receipt: Some(rcpt),
        })
        .await
        .unwrap()
        .into_inner();
    verify_anchor_response(&anc_resp, Some(&anc_key.verifying_key())).unwrap();
    assert_eq!(anc_resp.anchor_record_hash.len(), 32);
    assert_eq!(anc_resp.checkpoint_root.len(), 32);
}
