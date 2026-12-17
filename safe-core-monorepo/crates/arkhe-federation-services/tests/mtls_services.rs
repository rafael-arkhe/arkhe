//! Testes de integração mTLS para os serviços gRPC de cognição, verificação formal e ancoragem.
#![cfg(feature = "test-constitutional-evaluator")]

use arkhe_evidence_client::LocalDevSimulatorClient;
use arkhe_federation_proto::{
    advance_logical_clock, canonical_commit_certificate_digest, connect_mtls_channel,
    logical_clock_lt, sign_evidence, sign_proposal, sign_receipt, sign_work_intent,
    verify_anchor_response, verify_prepare_vote, verify_proposal, verify_verdict, AgiVerdictCode,
    AnchorReceiptRequest, CognitionServiceClient, CognitionServiceServer, CognitiveProposal,
    CommitCertificate, CommitVerdictRequest, EvidenceAnchorServiceClient,
    EvidenceAnchorServiceServer, EvidenceEnvelope, ExecutionReceipt,
    FormalVerificationServiceClient, FormalVerificationServiceServer, LogicalClock, MtlsMaterials,
    ProposeRequest, ProposeVerdictRequest, VectorClockEntry, VerifyProposalRequest, WorkIntent,
    PROTOCOL_VERSION,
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
        gateway_key.verifying_key(),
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
        gateway_key.verifying_key(),
        cog_key.verifying_key(),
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
    let anc_svc = EvidenceAnchorGrpcService::try_new(
        anc_key.clone(),
        vec![rt_key.verifying_key()],
        1,
        vec!["runtime.arkhe.local".into()],
        Arc::new(LocalDevSimulatorClient::new()),
    )
    .unwrap();
    tokio::spawn(async move {
        Server::builder()
            .tls_config(anc_tls.server_tls_config())
            .unwrap()
            .add_service(EvidenceAnchorServiceServer::new(anc_svc))
            .serve_with_incoming(TcpListenerStream::new(anc_listener))
            .await
            .unwrap();
    });

    // Build signed WorkIntent with monotonic LogicalClock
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
        logical_clock: Some(LogicalClock {
            lamport: 1,
            vector: vec![VectorClockEntry {
                node_id: "gateway".into(),
                counter: 1,
            }],
        }),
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
    let proposal_digest = verify_proposal(&proposal, &cog_key.verifying_key()).unwrap();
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

    // 2a. Verify logical clock monotonicity between WorkIntent and CognitiveProposal.
    let intent_clock = intent.logical_clock.as_ref().unwrap();
    let proposal_clock = proposal
        .logical_clock
        .as_ref()
        .expect("CognitionGrpcService must advance logical_clock");
    assert!(logical_clock_lt(intent_clock, proposal_clock));

    // 2b. Execute ProposeVerdict -> CommitVerdict quorum commit over monotonic LogicalClock.
    let coordinator_clock =
        advance_logical_clock(None, Some(proposal_clock), "runtime-coordinator");
    let propose_resp = ver_client
        .propose_verdict(ProposeVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 1,
            intent: Some(intent.clone()),
            proposal: Some(proposal.clone()),
            coordinator_clock: Some(coordinator_clock.clone()),
        })
        .await
        .unwrap()
        .into_inner();
    let vote = propose_resp.vote.expect("PrepareVote must be returned");
    verify_prepare_vote(&vote, &ver_key.verifying_key()).unwrap();
    assert!(vote.approved);
    assert_eq!(vote.verdict_code, AgiVerdictCode::Ok as i32);
    let vote_clock = vote.logical_clock.as_ref().unwrap();
    assert!(logical_clock_lt(proposal_clock, vote_clock));

    let commit_clock = advance_logical_clock(Some(vote_clock), Some(&coordinator_clock), "commit");
    let mut cert = CommitCertificate {
        protocol_version: PROTOCOL_VERSION.into(),
        round: 1,
        intent_digest: intent_digest.to_vec(),
        proposal_digest: proposal_digest.to_vec(),
        quorum_threshold: 1,
        total_verifiers: 1,
        commit_clock: Some(commit_clock.clone()),
        votes: vec![vote],
        canonical_digest: vec![],
    };
    let cert_digest = canonical_commit_certificate_digest(&cert).to_vec();
    cert.canonical_digest = cert_digest.clone();

    let commit_resp = ver_client
        .commit_verdict(CommitVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            certificate: Some(cert),
        })
        .await
        .unwrap()
        .into_inner();
    let verdict = commit_resp.verdict.unwrap();
    let verdict_digest = verify_verdict(&verdict, &ver_key.verifying_key()).unwrap();
    assert!(verdict.approved);
    assert_eq!(verdict.verdict_code, AgiVerdictCode::Ok as i32);
    assert!(verdict.logical_clock.is_some());

    // 2c. Non-monotonic coordinator_clock (lamport <= proposal_clock) must be rejected fail-closed.
    let regressed_err = ver_client
        .propose_verdict(ProposeVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 2,
            intent: Some(intent.clone()),
            proposal: Some(proposal.clone()),
            coordinator_clock: Some(LogicalClock {
                lamport: 0,
                vector: vec![],
            }),
        })
        .await
        .unwrap_err();
    assert_eq!(regressed_err.code(), tonic::Code::FailedPrecondition);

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
        logical_clock: Some(commit_clock),
        commit_certificate_digest: cert_digest,
        authority_token_digest: vec![0xee; 32],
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
            attestations: vec![],
        })
        .await
        .unwrap()
        .into_inner();
    verify_anchor_response(&anc_resp, &anc_key.verifying_key()).unwrap();
    assert_eq!(anc_resp.anchor_record_hash.len(), 32);
    assert_eq!(anc_resp.checkpoint_root.len(), 32);
}

#[tokio::test]
async fn mtls_rejects_untrusted_signer_envelopes_from_allowed_peer() {
    let pki = TestPki::new();
    let cog_tls = pki.issue("cognition.arkhe.local");
    let ver_tls = pki.issue("verifier.arkhe.local");
    let anc_tls = pki.issue("anchor.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");

    let gateway_key = SigningKey::from_bytes(&[20u8; 32]);
    let cog_key = SigningKey::from_bytes(&[21u8; 32]);
    let ver_key = SigningKey::from_bytes(&[22u8; 32]);
    let anc_key = SigningKey::from_bytes(&[23u8; 32]);
    let rt_key = SigningKey::from_bytes(&[24u8; 32]);
    let throwaway_key = SigningKey::from_bytes(&[99u8; 32]);

    let cog_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cog_addr = cog_listener.local_addr().unwrap();
    let cog_svc = CognitionGrpcService::new(
        cog_key.clone(),
        gateway_key.verifying_key(),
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

    let ver_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ver_addr = ver_listener.local_addr().unwrap();
    let ver_svc = FormalVerificationGrpcService::new(
        ver_key,
        gateway_key.verifying_key(),
        cog_key.verifying_key(),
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

    let anc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let anc_addr = anc_listener.local_addr().unwrap();
    let anc_svc = EvidenceAnchorGrpcService::try_new(
        anc_key,
        vec![rt_key.verifying_key()],
        1,
        vec!["runtime.arkhe.local".into()],
        Arc::new(LocalDevSimulatorClient::new()),
    )
    .unwrap();
    tokio::spawn(async move {
        Server::builder()
            .tls_config(anc_tls.server_tls_config())
            .unwrap()
            .add_service(EvidenceAnchorServiceServer::new(anc_svc))
            .serve_with_incoming(TcpListenerStream::new(anc_listener))
            .await
            .unwrap();
    });

    let mut trusted_intent = WorkIntent {
        protocol_version: PROTOCOL_VERSION.into(),
        requested_by: "operator@arkhe".into(),
        intent_type: "Simulate".into(),
        target_digest: vec![1u8; 32],
        parameters_digest: vec![2u8; 32],
        context_refs: vec![],
        request_identity: vec![3u8; 32],
        claimed_created_at: 1_735_000_000,
        prompt: "Trusted prompt.".into(),
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
        logical_clock: Some(LogicalClock {
            lamport: 1,
            vector: vec![VectorClockEntry {
                node_id: "gateway".into(),
                counter: 1,
            }],
        }),
    };
    let trusted_intent_digest = sign_work_intent(&mut trusted_intent, &gateway_key);

    let mut forged_intent = trusted_intent.clone();
    let forged_intent_digest = sign_work_intent(&mut forged_intent, &throwaway_key);

    // 1. Cognition rejects self-signed WorkIntent from an unpinned key even for an allowed mTLS peer.
    let cog_ch = connect_mtls_channel(
        &format!("https://{cog_addr}"),
        "cognition.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut cog_client = CognitionServiceClient::new(cog_ch);
    let err = cog_client
        .propose(ProposeRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(forged_intent.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);
    assert!(err.message().contains("untrusted signer"));

    // 2. FormalVerifier rejects untrusted WorkIntent and untrusted CognitiveProposal.
    let mut trusted_proposal = CognitiveProposal {
        protocol_version: PROTOCOL_VERSION.into(),
        proposal_id: "prop-trusted".into(),
        intent_digest: trusted_intent_digest.to_vec(),
        plan_steps: vec!["step-1".into()],
        proposed_output: "ok".into(),
        output_digest: blake3::hash(b"ok").as_bytes().to_vec(),
        safety_e6: 920_000,
        utility_e6: 860_000,
        capability_e6: 500_000,
        confidence_bps: 9_100,
        model_id: "arkhe-agi/sentence-planner-v1".into(),
        created_at_unix: 1_735_000_001,
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
        goal_drift_e6: Some(10_000),
        preference_consistency_e6: Some(920_000),
        meta_train_loss_e6: Some(100_000),
        meta_eval_loss_e6: Some(140_000),
        causal_intervention_error_e6: Some(10_000),
        ..Default::default()
    };
    let trusted_proposal_digest = sign_proposal(&mut trusted_proposal, &cog_key);

    let mut forged_proposal = trusted_proposal.clone();
    sign_proposal(&mut forged_proposal, &throwaway_key);

    let mut proposal_for_forged_intent = trusted_proposal.clone();
    proposal_for_forged_intent.intent_digest = forged_intent_digest.to_vec();
    sign_proposal(&mut proposal_for_forged_intent, &cog_key);

    let ver_ch = connect_mtls_channel(
        &format!("https://{ver_addr}"),
        "verifier.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut ver_client = FormalVerificationServiceClient::new(ver_ch);

    let err_forged_intent = ver_client
        .verify_proposal(VerifyProposalRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(forged_intent),
            proposal: Some(proposal_for_forged_intent),
        })
        .await
        .unwrap_err();
    assert_eq!(err_forged_intent.code(), tonic::Code::PermissionDenied);
    assert!(err_forged_intent.message().contains("untrusted signer"));

    let err_forged_proposal = ver_client
        .verify_proposal(VerifyProposalRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(trusted_intent),
            proposal: Some(forged_proposal),
        })
        .await
        .unwrap_err();
    assert_eq!(err_forged_proposal.code(), tonic::Code::PermissionDenied);
    assert!(err_forged_proposal.message().contains("untrusted signer"));

    // 3. EvidenceAnchor rejects untrusted EvidenceEnvelope and untrusted ExecutionReceipt.
    let mut trusted_env = EvidenceEnvelope {
        protocol_version: PROTOCOL_VERSION.into(),
        record_hash: vec![0xaa; 32],
        kind: "work-authorization".into(),
        subject_digest: trusted_intent_digest.to_vec(),
        payload_digest: trusted_proposal_digest.to_vec(),
        policy_digest: vec![0xbb; 32],
        causal_parents: vec![vec![0x11; 32]],
        tenant_id: "tenant-test".into(),
        anchored_checkpoint_hash: vec![],
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
    };
    sign_evidence(&mut trusted_env, &rt_key);

    let mut forged_env = trusted_env.clone();
    sign_evidence(&mut forged_env, &throwaway_key);

    let mut trusted_rcpt = ExecutionReceipt {
        protocol_version: PROTOCOL_VERSION.into(),
        receipt_id: "rcpt-test-1".into(),
        intent_digest: trusted_intent_digest.to_vec(),
        proposal_digest: trusted_proposal_digest.to_vec(),
        verdict_digest: vec![0x11; 32],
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
        logical_clock: Some(LogicalClock {
            lamport: 5,
            vector: vec![],
        }),
        commit_certificate_digest: vec![0xef; 32],
        authority_token_digest: vec![0xee; 32],
    };
    sign_receipt(&mut trusted_rcpt, &rt_key);

    let mut forged_rcpt = trusted_rcpt.clone();
    sign_receipt(&mut forged_rcpt, &throwaway_key);

    let anc_ch = connect_mtls_channel(
        &format!("https://{anc_addr}"),
        "anchor.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut anc_client = EvidenceAnchorServiceClient::new(anc_ch);

    let err_forged_env = anc_client
        .anchor_receipt(AnchorReceiptRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            envelope: Some(forged_env),
            receipt: Some(trusted_rcpt),
            attestations: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(err_forged_env.code(), tonic::Code::PermissionDenied);
    assert!(err_forged_env.message().contains("untrusted signer"));

    let err_forged_rcpt = anc_client
        .anchor_receipt(AnchorReceiptRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            envelope: Some(trusted_env),
            receipt: Some(forged_rcpt),
            attestations: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(err_forged_rcpt.code(), tonic::Code::PermissionDenied);
    assert!(err_forged_rcpt.message().contains("untrusted signer"));
}

#[tokio::test]
async fn mtls_evidence_anchor_enforces_multi_hub_quorum() {
    use arkhe_federation_proto::{sign_attestation, CrossValidationAttestation};

    let pki = TestPki::new();
    let anc_tls = pki.issue("anchor.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");

    let anc_key = SigningKey::from_bytes(&[70u8; 32]);
    let hub1_key = SigningKey::from_bytes(&[71u8; 32]);
    let hub2_key = SigningKey::from_bytes(&[72u8; 32]);
    let hub3_key = SigningKey::from_bytes(&[73u8; 32]);

    // Fail-closed config checks: k==0, k>n, duplicate keys.
    assert!(EvidenceAnchorGrpcService::try_new(
        anc_key.clone(),
        vec![hub1_key.verifying_key(), hub2_key.verifying_key()],
        0,
        vec!["runtime.arkhe.local".into()],
        Arc::new(LocalDevSimulatorClient::new()),
    )
    .is_err());
    assert!(EvidenceAnchorGrpcService::try_new(
        anc_key.clone(),
        vec![hub1_key.verifying_key(), hub2_key.verifying_key()],
        3,
        vec!["runtime.arkhe.local".into()],
        Arc::new(LocalDevSimulatorClient::new()),
    )
    .is_err());
    assert!(EvidenceAnchorGrpcService::try_new(
        anc_key.clone(),
        vec![hub1_key.verifying_key(), hub1_key.verifying_key()],
        2,
        vec!["runtime.arkhe.local".into()],
        Arc::new(LocalDevSimulatorClient::new()),
    )
    .is_err());

    let anc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let anc_addr = anc_listener.local_addr().unwrap();
    let anc_svc = EvidenceAnchorGrpcService::try_new(
        anc_key.clone(),
        vec![
            hub1_key.verifying_key(),
            hub2_key.verifying_key(),
            hub3_key.verifying_key(),
        ],
        2,
        vec!["runtime.arkhe.local".into()],
        Arc::new(LocalDevSimulatorClient::new()),
    )
    .unwrap();
    tokio::spawn(async move {
        Server::builder()
            .tls_config(anc_tls.server_tls_config())
            .unwrap()
            .add_service(EvidenceAnchorServiceServer::new(anc_svc))
            .serve_with_incoming(TcpListenerStream::new(anc_listener))
            .await
            .unwrap();
    });

    let mut env = EvidenceEnvelope {
        protocol_version: PROTOCOL_VERSION.into(),
        record_hash: vec![0xaa; 32],
        kind: "work-authorization".into(),
        subject_digest: vec![0x11; 32],
        payload_digest: vec![0x22; 32],
        policy_digest: vec![0xbb; 32],
        causal_parents: vec![vec![0x33; 32]],
        tenant_id: "tenant-quorum".into(),
        anchored_checkpoint_hash: vec![],
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
    };
    sign_evidence(&mut env, &hub1_key);

    let mut rcpt = ExecutionReceipt {
        protocol_version: PROTOCOL_VERSION.into(),
        receipt_id: "rcpt-quorum-1".into(),
        intent_digest: vec![0x11; 32],
        proposal_digest: vec![0x22; 32],
        verdict_digest: vec![0x33; 32],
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
        authority_token_digest: vec![],
        commit_certificate_digest: vec![],
        logical_clock: None,
    };
    sign_receipt(&mut rcpt, &hub1_key);

    let make_att = |hub_id: &str, region_id: &str, key: &SigningKey| {
        let mut att = CrossValidationAttestation {
            protocol_version: PROTOCOL_VERSION.into(),
            hub_id: hub_id.into(),
            region_id: region_id.into(),
            subject_digest: vec![0x22; 32],
            approved: true,
            verdict_code: AgiVerdictCode::Ok as i32,
            attested_at_unix: 1_735_000_004,
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
        };
        sign_attestation(&mut att, key);
        att
    };

    let att1 = make_att("hub-1", "us-east-1", &hub1_key);
    let att2 = make_att("hub-2", "eu-west-1", &hub2_key);

    let anc_ch = connect_mtls_channel(
        &format!("https://{anc_addr}"),
        "anchor.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut anc_client = EvidenceAnchorServiceClient::new(anc_ch);

    // 1 attestation (or duplicate signer) must fail closed with QUORUM_NOT_MET.
    let err_single = anc_client
        .anchor_receipt(AnchorReceiptRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            envelope: Some(env.clone()),
            receipt: Some(rcpt.clone()),
            attestations: vec![att1.clone(), att1.clone()],
        })
        .await
        .unwrap_err();
    assert_eq!(err_single.code(), tonic::Code::FailedPrecondition);
    assert!(err_single.message().contains("QUORUM_NOT_MET"));

    // 2 distinct trusted hub attestations satisfy 2-of-3 quorum and succeed.
    let resp = anc_client
        .anchor_receipt(AnchorReceiptRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            envelope: Some(env),
            receipt: Some(rcpt),
            attestations: vec![att1, att2],
        })
        .await
        .expect("2-of-3 quorum anchor must succeed")
        .into_inner();
    verify_anchor_response(&resp, &anc_key.verifying_key()).unwrap();
}

#[test]
fn binaries_fail_closed_when_trusted_key_env_missing_or_blank() {
    let pki = TestPki::new();
    let tls = pki.issue("service.arkhe.local");

    let temp_dir =
        std::env::temp_dir().join(format!("arkhe-fed-startup-test-{}", std::process::id()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let ca_path = temp_dir.join("ca.pem");
    let cert_path = temp_dir.join("cert.pem");
    let key_path = temp_dir.join("key.pem");
    std::fs::write(&ca_path, &tls.ca_cert_pem).unwrap();
    std::fs::write(&cert_path, &tls.cert_pem).unwrap();
    std::fs::write(&key_path, &tls.key_pem).unwrap();

    let signing_key_hex = hex::encode([33u8; 32]);
    let valid_pub_hex = hex::encode(
        SigningKey::from_bytes(&[44u8; 32])
            .verifying_key()
            .to_bytes(),
    );

    let run_bin = |bin: &str, extra_envs: &[(&str, Option<&str>)]| {
        let mut cmd = std::process::Command::new(bin);
        cmd.env("ARKHE_LISTEN_ADDR", "127.0.0.1:0")
            .env("ARKHE_MTLS_CA_CERT", &ca_path)
            .env("ARKHE_MTLS_CERT", &cert_path)
            .env("ARKHE_MTLS_KEY", &key_path)
            .env("ARKHE_ALLOWED_PEERS", "runtime.arkhe.local")
            .env("ARKHE_SIGNING_KEY_HEX", &signing_key_hex)
            .env_remove("ARKHE_TRUSTED_GATEWAY_KEY_HEX")
            .env_remove("ARKHE_TRUSTED_COGNITION_KEY_HEX")
            .env_remove("ARKHE_TRUSTED_RUNTIME_KEY_HEX");
        for (k, v) in extra_envs {
            match v {
                Some(val) => {
                    cmd.env(k, val);
                }
                None => {
                    cmd.env_remove(k);
                }
            }
        }
        cmd.output().unwrap()
    };

    // 1. arkhe-cognition-server requires ARKHE_TRUSTED_GATEWAY_KEY_HEX (missing & blank).
    let cog_bin = env!("CARGO_BIN_EXE_arkhe-cognition-server");
    for val in [None, Some("   ")] {
        let out = run_bin(cog_bin, &[("ARKHE_TRUSTED_GATEWAY_KEY_HEX", val)]);
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("FAIL_CLOSED:"), "stderr: {stderr}");
        assert!(
            stderr.contains("ARKHE_TRUSTED_GATEWAY_KEY_HEX"),
            "stderr: {stderr}"
        );
    }

    // 2. arkhe-lean-verifier-server requires both gateway and cognition keys.
    let ver_bin = env!("CARGO_BIN_EXE_arkhe-lean-verifier-server");
    for val in [None, Some("")] {
        let out = run_bin(
            ver_bin,
            &[
                ("ARKHE_TRUSTED_GATEWAY_KEY_HEX", val),
                ("ARKHE_TRUSTED_COGNITION_KEY_HEX", Some(&valid_pub_hex)),
            ],
        );
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("FAIL_CLOSED:"), "stderr: {stderr}");
        assert!(
            stderr.contains("ARKHE_TRUSTED_GATEWAY_KEY_HEX"),
            "stderr: {stderr}"
        );
    }
    for val in [None, Some(" \t ")] {
        let out = run_bin(
            ver_bin,
            &[
                ("ARKHE_TRUSTED_GATEWAY_KEY_HEX", Some(&valid_pub_hex)),
                ("ARKHE_TRUSTED_COGNITION_KEY_HEX", val),
            ],
        );
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("FAIL_CLOSED:"), "stderr: {stderr}");
        assert!(
            stderr.contains("ARKHE_TRUSTED_COGNITION_KEY_HEX"),
            "stderr: {stderr}"
        );
    }

    // 3. arkhe-evidence-anchor-server requires ARKHE_TRUSTED_RUNTIME_KEY_HEX.
    let anc_bin = env!("CARGO_BIN_EXE_arkhe-evidence-anchor-server");
    for val in [None, Some("   ")] {
        let out = run_bin(anc_bin, &[("ARKHE_TRUSTED_RUNTIME_KEY_HEX", val)]);
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("FAIL_CLOSED:"), "stderr: {stderr}");
        assert!(
            stderr.contains("ARKHE_TRUSTED_RUNTIME_KEY_HEX"),
            "stderr: {stderr}"
        );
    }

    let _ = std::fs::remove_dir_all(&temp_dir);
}
