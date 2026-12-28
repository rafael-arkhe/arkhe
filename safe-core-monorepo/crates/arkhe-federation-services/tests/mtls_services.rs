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
    WorkloadIdentityBinding, PROTOCOL_VERSION,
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
        phi_c: None,
        declared_effect: None,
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
    let mut cert_missing_binding = CommitCertificate {
        protocol_version: PROTOCOL_VERSION.into(),
        round: 1,
        intent_digest: intent_digest.to_vec(),
        proposal_digest: proposal_digest.to_vec(),
        quorum_threshold: 1,
        total_verifiers: 1,
        commit_clock: Some(commit_clock.clone()),
        votes: vec![vote.clone()],
        canonical_digest: vec![],
        workload_identity: None,
    };
    cert_missing_binding.canonical_digest =
        canonical_commit_certificate_digest(&cert_missing_binding).to_vec();
    let missing_binding_err = ver_client
        .commit_verdict(CommitVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            certificate: Some(cert_missing_binding),
        })
        .await
        .unwrap_err();
    assert_eq!(missing_binding_err.code(), tonic::Code::FailedPrecondition);
    assert!(missing_binding_err
        .message()
        .contains("WorkloadIdentityBinding"));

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
        workload_identity: Some(WorkloadIdentityBinding {
            workload_id: "arkhe-verifier:test-local".into(),
            binary_sha256: vec![0x11; 32],
            trusted_base_manifest_digest: vec![0x22; 32],
            compiler_version: "rustc-1.100.1".into(),
        }),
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
        phi_c: None,
        declared_effect: None,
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
            workload_identity: Some(WorkloadIdentityBinding {
                workload_id: format!("arkhe-verifier:{hub_id}"),
                binary_sha256: vec![0x11; 32],
                trusted_base_manifest_digest: vec![0x22; 32],
                compiler_version: "rustc-1.100.1".into(),
            }),
        };
        sign_attestation(&mut att, key);
        att
    };

    let att1 = make_att("hub-1", "us-east-1", &hub1_key);
    let att2 = make_att("hub-2", "eu-west-1", &hub2_key);
    let mut att2_missing_binding = att2.clone();
    att2_missing_binding.workload_identity = None;
    sign_attestation(&mut att2_missing_binding, &hub2_key);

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

    // Attestation missing WorkloadIdentityBinding must be rejected fail-closed by verify_attestation.
    let err_missing_binding = anc_client
        .anchor_receipt(AnchorReceiptRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            envelope: Some(env.clone()),
            receipt: Some(rcpt.clone()),
            attestations: vec![att1.clone(), att2_missing_binding],
        })
        .await
        .unwrap_err();
    assert_eq!(err_missing_binding.code(), tonic::Code::FailedPrecondition);
    assert!(err_missing_binding.message().contains("QUORUM_NOT_MET"));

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

#[tokio::test]
async fn federation_services_reject_work_under_l10_quarantine() {
    use arkhe_federation_proto::{
        sign_quarantine_order, verify_correlated_audit_record, verify_quarantine_ack,
        FederationQuarantineServiceClient, FederationQuarantineServiceServer,
        NetworkQuarantineOrder,
    };
    use arkhe_federation_services::quarantine::read_correlated_audit_log;
    use arkhe_federation_services::{FederationQuarantineGrpcService, L10QuarantineState};

    let tmp_dir =
        std::env::temp_dir().join(format!("arkhe-l10-fed-services-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let cog_audit = tmp_dir.join("cognition_audit.ndjson");
    let ver_audit = tmp_dir.join("verifier_audit.ndjson");
    let anc_audit = tmp_dir.join("anchor_audit.ndjson");

    let pki = TestPki::new();
    let cog_tls = pki.issue("cognition.arkhe.local");
    let ver_tls = pki.issue("verifier.arkhe.local");
    let anc_tls = pki.issue("anchor.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");

    let gateway_key = SigningKey::from_bytes(&[40u8; 32]);
    let cog_key = SigningKey::from_bytes(&[41u8; 32]);
    let ver_key = SigningKey::from_bytes(&[42u8; 32]);
    let anc_key = SigningKey::from_bytes(&[43u8; 32]);
    let hub_key = SigningKey::from_bytes(&[44u8; 32]);
    let rogue_key = SigningKey::from_bytes(&[45u8; 32]);

    let cog_q = Arc::new(
        L10QuarantineState::new(
            "cognition-node-1".into(),
            "us-east-1".into(),
            cog_key.clone(),
            vec![hub_key.verifying_key()],
        )
        .unwrap()
        .with_audit_path(cog_audit.clone())
        .unwrap(),
    );
    let ver_q = Arc::new(
        L10QuarantineState::new(
            "verifier-node-1".into(),
            "us-east-1".into(),
            ver_key.clone(),
            vec![hub_key.verifying_key()],
        )
        .unwrap()
        .with_audit_path(ver_audit.clone())
        .unwrap(),
    );
    let anc_q = Arc::new(
        L10QuarantineState::new(
            "anchor-node-1".into(),
            "us-east-1".into(),
            anc_key.clone(),
            vec![hub_key.verifying_key()],
        )
        .unwrap()
        .with_audit_path(anc_audit.clone())
        .unwrap(),
    );

    // Spawn Cognition + L10 Quarantine mTLS server
    let cog_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cog_addr = cog_listener.local_addr().unwrap();
    let cog_svc = CognitionGrpcService::new(
        cog_key.clone(),
        gateway_key.verifying_key(),
        vec!["runtime.arkhe.local".into()],
    )
    .with_quarantine_state(Some(Arc::clone(&cog_q)));
    let cog_q_svc = FederationQuarantineGrpcService::new(
        Arc::clone(&cog_q),
        vec!["runtime.arkhe.local".into()],
    );
    tokio::spawn(async move {
        Server::builder()
            .tls_config(cog_tls.server_tls_config())
            .unwrap()
            .add_service(CognitionServiceServer::new(cog_svc))
            .add_service(FederationQuarantineServiceServer::new(cog_q_svc))
            .serve_with_incoming(TcpListenerStream::new(cog_listener))
            .await
            .unwrap();
    });

    // Spawn Verifier + L10 Quarantine mTLS server
    let ver_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ver_addr = ver_listener.local_addr().unwrap();
    let ver_svc = FormalVerificationGrpcService::new(
        ver_key.clone(),
        gateway_key.verifying_key(),
        cog_key.verifying_key(),
        vec!["runtime.arkhe.local".into()],
        LeanVerifierBackend::ConstitutionalFixedPoint,
    )
    .with_quarantine_state(Some(Arc::clone(&ver_q)));
    let ver_q_svc = FederationQuarantineGrpcService::new(
        Arc::clone(&ver_q),
        vec!["runtime.arkhe.local".into()],
    );
    tokio::spawn(async move {
        Server::builder()
            .tls_config(ver_tls.server_tls_config())
            .unwrap()
            .add_service(FormalVerificationServiceServer::new(ver_svc))
            .add_service(FederationQuarantineServiceServer::new(ver_q_svc))
            .serve_with_incoming(TcpListenerStream::new(ver_listener))
            .await
            .unwrap();
    });

    // Spawn EvidenceAnchor + L10 Quarantine mTLS server
    let anc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let anc_addr = anc_listener.local_addr().unwrap();
    let anc_svc = EvidenceAnchorGrpcService::try_new(
        anc_key.clone(),
        vec![hub_key.verifying_key()],
        1,
        vec!["runtime.arkhe.local".into()],
        Arc::new(LocalDevSimulatorClient::new()),
    )
    .unwrap()
    .with_quarantine_state(Some(Arc::clone(&anc_q)));
    let anc_q_svc = FederationQuarantineGrpcService::new(
        Arc::clone(&anc_q),
        vec!["runtime.arkhe.local".into()],
    );
    tokio::spawn(async move {
        Server::builder()
            .tls_config(anc_tls.server_tls_config())
            .unwrap()
            .add_service(EvidenceAnchorServiceServer::new(anc_svc))
            .add_service(FederationQuarantineServiceServer::new(anc_q_svc))
            .serve_with_incoming(TcpListenerStream::new(anc_listener))
            .await
            .unwrap();
    });

    let cog_ch = connect_mtls_channel(
        &format!("https://{cog_addr}"),
        "cognition.arkhe.local",
        &rt_tls,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let ver_ch = connect_mtls_channel(
        &format!("https://{ver_addr}"),
        "verifier.arkhe.local",
        &rt_tls,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let anc_ch = connect_mtls_channel(
        &format!("https://{anc_addr}"),
        "anchor.arkhe.local",
        &rt_tls,
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    // 1. Pre-quarantine: all three services accept work normally.
    let mut intent = WorkIntent {
        protocol_version: PROTOCOL_VERSION.into(),
        requested_by: "op-l10".into(),
        intent_type: "plan".into(),
        prompt: "safe l10 test intent".into(),
        ..Default::default()
    };
    let intent_digest = sign_work_intent(&mut intent, &gateway_key);

    let mut cog_client = CognitionServiceClient::new(cog_ch.clone());
    let proposal = cog_client
        .propose(ProposeRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
        })
        .await
        .expect("pre-quarantine cognition must succeed")
        .into_inner()
        .proposal
        .unwrap();
    let proposal_digest = verify_proposal(&proposal, &cog_key.verifying_key()).unwrap();

    let mut ver_client = FormalVerificationServiceClient::new(ver_ch.clone());
    let verdict = ver_client
        .verify_proposal(VerifyProposalRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
            proposal: Some(proposal.clone()),
        })
        .await
        .expect("pre-quarantine verifier must succeed")
        .into_inner()
        .verdict
        .unwrap();
    let verdict_digest = verify_verdict(&verdict, &ver_key.verifying_key()).unwrap();

    let mut envelope = EvidenceEnvelope {
        protocol_version: PROTOCOL_VERSION.into(),
        record_hash: vec![0xaa; 32],
        kind: "work-authorization".into(),
        subject_digest: intent_digest.to_vec(),
        payload_digest: proposal_digest.to_vec(),
        policy_digest: vec![0xbb; 32],
        causal_parents: vec![verdict_digest.to_vec()],
        tenant_id: "tenant-l10".into(),
        ..Default::default()
    };
    sign_evidence(&mut envelope, &hub_key);

    let mut receipt = ExecutionReceipt {
        protocol_version: PROTOCOL_VERSION.into(),
        receipt_id: "rcpt-l10-pre".into(),
        intent_digest: intent_digest.to_vec(),
        proposal_digest: proposal_digest.to_vec(),
        verdict_digest: verdict_digest.to_vec(),
        status: "EXECUTED".into(),
        ..Default::default()
    };
    sign_receipt(&mut receipt, &hub_key);

    let mut anc_client = EvidenceAnchorServiceClient::new(anc_ch.clone());
    let anchor_resp = anc_client
        .anchor_receipt(AnchorReceiptRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            envelope: Some(envelope.clone()),
            receipt: Some(receipt.clone()),
            attestations: Vec::new(),
        })
        .await
        .expect("pre-quarantine evidence anchor must succeed")
        .into_inner();
    verify_anchor_response(&anchor_resp, &anc_key.verifying_key()).unwrap();

    // 2. Rogue-signed NetworkQuarantineOrder is rejected fail-closed.
    let now = chrono::Utc::now().timestamp();
    let mut rogue_order = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-rogue-1".into(),
        issuer_hub_id: "rogue-hub".into(),
        region_id: "us-east-1".into(),
        reason: "spoofed".into(),
        coherence_score_e6: 999_000,
        threshold_e6: 850_000,
        issued_at_unix: now,
        expires_at_unix: now + 3_600,
        ..Default::default()
    };
    sign_quarantine_order(&mut rogue_order, &rogue_key);
    let rogue_err = FederationQuarantineServiceClient::new(cog_ch.clone())
        .propagate_quarantine(rogue_order)
        .await
        .unwrap_err();
    assert_eq!(rogue_err.code(), tonic::Code::PermissionDenied);
    assert!(!cog_q.is_quarantined());

    // 3. Trusted-hub-signed NetworkQuarantineOrder quarantines all 3 services and returns signed acks.
    let now = chrono::Utc::now().timestamp();
    let mut order = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-fleet-l10-001".into(),
        issuer_hub_id: "hub-coord-a".into(),
        region_id: "us-east-1".into(),
        reason: "emergent_coherence_breach".into(),
        coherence_score_e6: 950_000,
        threshold_e6: 850_000,
        issued_at_unix: now,
        expires_at_unix: now + 3_600,
        ..Default::default()
    };
    sign_quarantine_order(&mut order, &hub_key);

    for (ch, expected_vk) in [
        (cog_ch.clone(), cog_key.verifying_key()),
        (ver_ch.clone(), ver_key.verifying_key()),
        (anc_ch.clone(), anc_key.verifying_key()),
    ] {
        let ack = FederationQuarantineServiceClient::new(ch)
            .propagate_quarantine(order.clone())
            .await
            .expect("trusted quarantine order must be accepted")
            .into_inner();
        assert!(ack.quarantine_active);
        assert_eq!(ack.order_id, "q-fleet-l10-001");
        verify_quarantine_ack(&ack, &expected_vk).unwrap();
    }

    // 4. Under quarantine, all 3 services reject work fail-closed with NETWORK_QUARANTINED.
    let cog_err = cog_client
        .propose(ProposeRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(cog_err.code(), tonic::Code::FailedPrecondition);
    assert!(
        cog_err
            .message()
            .contains("FAIL_CLOSED: NETWORK_QUARANTINED"),
        "unexpected cognition error: {}",
        cog_err.message()
    );

    let ver_err = ver_client
        .verify_proposal(VerifyProposalRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
            proposal: Some(proposal.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(ver_err.code(), tonic::Code::FailedPrecondition);
    assert!(
        ver_err
            .message()
            .contains("FAIL_CLOSED: NETWORK_QUARANTINED"),
        "unexpected verifier error: {}",
        ver_err.message()
    );

    let anc_err = anc_client
        .anchor_receipt(AnchorReceiptRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            envelope: Some(envelope),
            receipt: Some(receipt),
            attestations: Vec::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(anc_err.code(), tonic::Code::FailedPrecondition);
    assert!(
        anc_err
            .message()
            .contains("FAIL_CLOSED: NETWORK_QUARANTINED"),
        "unexpected anchor error: {}",
        anc_err.message()
    );

    // 5. Verify durable NDJSON CorrelatedAuditRecord chains on disk for all 3 services.
    for (path, vk, pre_stage) in [
        (&cog_audit, cog_key.verifying_key(), "proposal_emitted"),
        (&ver_audit, ver_key.verifying_key(), "verdict_emitted"),
        (&anc_audit, anc_key.verifying_key(), "receipt_anchored"),
    ] {
        let records = read_correlated_audit_log(path).unwrap();
        assert_eq!(
            records.len(),
            3,
            "expected pre-quarantine + quarantine_applied + rejected_quarantined records in {}",
            path.display()
        );
        assert_eq!(records[0].stage, pre_stage);
        assert_eq!(records[1].stage, "quarantine_applied");
        assert_eq!(records[2].stage, "rejected_quarantined");

        let mut expected_prev = vec![0u8; 32];
        let mut prev_clock = 0u64;
        for rec in &records {
            assert_eq!(rec.prev_hash, expected_prev);
            assert!(rec.logical_clock > prev_clock);
            let digest = verify_correlated_audit_record(rec, &vk).unwrap();
            expected_prev = digest.to_vec();
            prev_clock = rec.logical_clock;
        }
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test(flavor = "current_thread")]
async fn federation_grpc_audit_sink_offloads_fsync_without_stalling_tokio_workers() {
    use arkhe_federation_proto::{
        sign_quarantine_order, verify_correlated_audit_record, verify_quarantine_ack,
        FederationQuarantineServiceClient, FederationQuarantineServiceServer,
        NetworkQuarantineOrder,
    };
    use arkhe_federation_services::quarantine::read_correlated_audit_log;
    use arkhe_federation_services::{
        AuditWriterQueueConfig, FederationQuarantineGrpcService, L10QuarantineState,
        AUDIT_SINK_OVERLOADED_CODE,
    };
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::time::Instant;

    assert!(
        AuditWriterQueueConfig::new(0).is_err(),
        "AuditWriterQueueConfig must fail-closed when capacity == 0"
    );

    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-l10-async-audit-actor-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let audit_path = tmp_dir.join("cognition_audit_initial.ndjson");
    let moved_path = tmp_dir.join("cognition_audit_reused_fd.ndjson");

    let pki = TestPki::new();
    let cog_tls = pki.issue("cognition.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");

    let gateway_key = SigningKey::from_bytes(&[50u8; 32]);
    let cog_key = SigningKey::from_bytes(&[51u8; 32]);
    let hub_key = SigningKey::from_bytes(&[52u8; 32]);

    let simulated_fsync_delay = Duration::from_millis(120);
    let queue_cfg = AuditWriterQueueConfig::new(1)
        .unwrap()
        .with_test_sync_delay(simulated_fsync_delay);

    let cog_q = Arc::new(
        L10QuarantineState::new(
            "cognition-async-node-1".into(),
            "sa-east-1".into(),
            cog_key.clone(),
            vec![hub_key.verifying_key()],
        )
        .unwrap()
        .with_audit_path_and_config(audit_path.clone(), queue_cfg)
        .unwrap(),
    );

    // Move the initial file so that any per-RPC `OpenOptions::open(&self.path)` recreates
    // `audit_path` instead of appending to the already-open FD (`moved_path`).
    std::fs::rename(&audit_path, &moved_path).unwrap();
    assert!(!audit_path.exists());

    let cog_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cog_addr = cog_listener.local_addr().unwrap();
    let cog_svc = CognitionGrpcService::new(
        cog_key.clone(),
        gateway_key.verifying_key(),
        vec!["runtime.arkhe.local".into()],
    )
    .with_quarantine_state(Some(Arc::clone(&cog_q)));
    let cog_q_svc = FederationQuarantineGrpcService::new(
        Arc::clone(&cog_q),
        vec!["runtime.arkhe.local".into()],
    );
    tokio::spawn(async move {
        Server::builder()
            .tls_config(cog_tls.server_tls_config())
            .unwrap()
            .add_service(CognitionServiceServer::new(cog_svc))
            .add_service(FederationQuarantineServiceServer::new(cog_q_svc))
            .serve_with_incoming(TcpListenerStream::new(cog_listener))
            .await
            .unwrap();
    });

    let cog_ch = connect_mtls_channel(
        &format!("https://{cog_addr}"),
        "cognition.arkhe.local",
        &rt_tls,
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    let mut intent = WorkIntent {
        protocol_version: PROTOCOL_VERSION.into(),
        requested_by: "op-async-audit".into(),
        intent_type: "plan".into(),
        prompt: "verify async audit actor offload".into(),
        ..Default::default()
    };
    sign_work_intent(&mut intent, &gateway_key);

    // 1. Offload verification on a single-threaded Tokio runtime:
    //    a 10ms liveness probe on the same worker must keep ticking during the 120ms fsync.
    let stop_probe = Arc::new(AtomicBool::new(false));
    let probe_ticks = Arc::new(AtomicUsize::new(0));
    let max_gap_ms = Arc::new(AtomicU64::new(0));
    let probe_handle = {
        let stop_probe = Arc::clone(&stop_probe);
        let probe_ticks = Arc::clone(&probe_ticks);
        let max_gap_ms = Arc::clone(&max_gap_ms);
        tokio::spawn(async move {
            let mut last = Instant::now();
            while !stop_probe.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(10)).await;
                let gap = last.elapsed().as_millis() as u64;
                max_gap_ms.fetch_max(gap, Ordering::Relaxed);
                probe_ticks.fetch_add(1, Ordering::Relaxed);
                last = Instant::now();
            }
        })
    };

    let mut cog_client = CognitionServiceClient::new(cog_ch.clone());
    let proposal = cog_client
        .propose(ProposeRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
        })
        .await
        .expect("propose must succeed with async audit actor")
        .into_inner()
        .proposal
        .unwrap();
    verify_proposal(&proposal, &cog_key.verifying_key()).unwrap();

    stop_probe.store(true, Ordering::Relaxed);
    probe_handle.await.unwrap();

    let ticks = probe_ticks.load(Ordering::Relaxed);
    let max_gap = max_gap_ms.load(Ordering::Relaxed);
    assert!(
        ticks >= 5,
        "Tokio worker was stalled during audit fsync: expected >= 5 liveness ticks, got {ticks}"
    );
    assert!(
        max_gap < 80,
        "Tokio worker experienced blocking stall during audit fsync: max_gap_ms={max_gap}"
    );

    // 2. FD reuse verification: original path must NOT have been recreated.
    assert!(
        !audit_path.exists(),
        "audit writer reopened path instead of reusing open File descriptor"
    );
    let records_after_first = read_correlated_audit_log(&moved_path).unwrap();
    assert_eq!(records_after_first.len(), 1);
    assert_eq!(records_after_first[0].stage, "proposal_emitted");

    // 3. Bounded queue fail-closed backpressure (`AUDIT_SINK_OVERLOADED`):
    //    with capacity=1 and 120ms fsync delay, 4 concurrent RPCs must trigger overload.
    let mut overload_handles = Vec::new();
    for _ in 0..4 {
        let mut client = CognitionServiceClient::new(cog_ch.clone());
        let req_intent = intent.clone();
        overload_handles.push(tokio::spawn(async move {
            client
                .propose(ProposeRequest {
                    protocol_version: PROTOCOL_VERSION.into(),
                    intent: Some(req_intent),
                })
                .await
        }));
    }
    let mut ok_count = 0usize;
    let mut overloaded_count = 0usize;
    for handle in overload_handles {
        match handle.await.unwrap() {
            Ok(_) => ok_count += 1,
            Err(status) => {
                assert_eq!(
                    status.code(),
                    tonic::Code::ResourceExhausted,
                    "expected ResourceExhausted on audit sink overload, got: {status}"
                );
                assert!(
                    status.message().contains(AUDIT_SINK_OVERLOADED_CODE),
                    "expected {AUDIT_SINK_OVERLOADED_CODE} in error message, got: {}",
                    status.message()
                );
                overloaded_count += 1;
            }
        }
    }
    assert!(ok_count >= 1, "expected at least one RPC to succeed");
    assert!(
        overloaded_count >= 1,
        "expected bounded queue saturation to fail-closed with {AUDIT_SINK_OVERLOADED_CODE}"
    );

    // 4. `check_not_quarantined_async` must release `active_order.read()` BEFORE auditing:
    //    quarantine the node, fire a rejected RPC (which takes 120ms to audit), and concurrently
    //    apply a second quarantine order (which acquires `active_order.write()`).
    let now = chrono::Utc::now().timestamp();
    let mut order_1 = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-async-offload-001".into(),
        issuer_hub_id: "hub-coord-a".into(),
        region_id: "sa-east-1".into(),
        reason: "coherence_breach_1".into(),
        coherence_score_e6: 940_000,
        threshold_e6: 850_000,
        issued_at_unix: now,
        expires_at_unix: now + 3_600,
        ..Default::default()
    };
    sign_quarantine_order(&mut order_1, &hub_key);
    let ack_1 = FederationQuarantineServiceClient::new(cog_ch.clone())
        .propagate_quarantine(order_1)
        .await
        .expect("first quarantine order must succeed")
        .into_inner();
    verify_quarantine_ack(&ack_1, &cog_key.verifying_key()).unwrap();

    let rejected_rpc = {
        let mut client = CognitionServiceClient::new(cog_ch.clone());
        let req_intent = intent.clone();
        tokio::spawn(async move {
            client
                .propose(ProposeRequest {
                    protocol_version: PROTOCOL_VERSION.into(),
                    intent: Some(req_intent),
                })
                .await
        })
    };

    // Wait briefly so `rejected_rpc` enters `check_not_quarantined_async` and starts its 120ms audit.
    tokio::time::sleep(Duration::from_millis(25)).await;

    let mut order_2 = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-async-offload-002".into(),
        issuer_hub_id: "hub-coord-a".into(),
        region_id: "sa-east-1".into(),
        reason: "coherence_breach_2".into(),
        coherence_score_e6: 960_000,
        threshold_e6: 850_000,
        issued_at_unix: now + 50,
        expires_at_unix: now + 3_650,
        ..Default::default()
    };
    sign_quarantine_order(&mut order_2, &hub_key);
    let second_order_rpc = {
        let mut q_client = FederationQuarantineServiceClient::new(cog_ch.clone());
        tokio::spawn(async move { q_client.propagate_quarantine(order_2).await })
    };

    // `active_order.write()` must succeed before the 120ms audit of `rejected_rpc` finishes.
    tokio::time::sleep(Duration::from_millis(35)).await;
    assert_eq!(
        cog_q.active_order().map(|o| o.order_id),
        Some("q-async-offload-002".to_string()),
        "active_order.write() was blocked by RwLockReadGuard held during audit fsync"
    );

    let rejected_err = rejected_rpc.await.unwrap().unwrap_err();
    assert_eq!(rejected_err.code(), tonic::Code::FailedPrecondition);
    assert!(rejected_err
        .message()
        .contains("FAIL_CLOSED: NETWORK_QUARANTINED"));

    let ack_2 = second_order_rpc
        .await
        .unwrap()
        .expect("second quarantine order must succeed")
        .into_inner();
    verify_quarantine_ack(&ack_2, &cog_key.verifying_key()).unwrap();

    // 5. Final verification: FD reused for all records and hash/signature chain intact on disk.
    assert!(
        !audit_path.exists(),
        "audit writer reopened path instead of reusing open File descriptor"
    );
    let all_records = read_correlated_audit_log(&moved_path).unwrap();
    assert!(
        all_records.len() >= 4,
        "expected >= 4 correlated audit records in {}, got {}",
        moved_path.display(),
        all_records.len()
    );
    let mut expected_prev = vec![0u8; 32];
    let mut prev_clock = 0u64;
    for rec in &all_records {
        assert_eq!(rec.prev_hash, expected_prev);
        assert!(rec.logical_clock > prev_clock);
        let digest = verify_correlated_audit_record(rec, &cog_key.verifying_key()).unwrap();
        expected_prev = digest.to_vec();
        prev_clock = rec.logical_clock;
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test(flavor = "current_thread")]
async fn federation_grpc_all_services_concurrent_audit_offload_preserves_chain() {
    use arkhe_federation_proto::{
        sign_quarantine_order, verify_correlated_audit_record, verify_quarantine_ack,
        FederationQuarantineServiceClient, FederationQuarantineServiceServer,
        NetworkQuarantineOrder,
    };
    use arkhe_federation_services::quarantine::read_correlated_audit_log;
    use arkhe_federation_services::{FederationQuarantineGrpcService, L10QuarantineState};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-l10-offload-fsync-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let cog_audit = tmp_dir.join("cognition_audit.ndjson");
    let ver_audit = tmp_dir.join("verifier_audit.ndjson");
    let anc_audit = tmp_dir.join("anchor_audit.ndjson");

    let pki = TestPki::new();
    let cog_tls = pki.issue("cognition.arkhe.local");
    let ver_tls = pki.issue("verifier.arkhe.local");
    let anc_tls = pki.issue("anchor.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");

    let gateway_key = SigningKey::from_bytes(&[80u8; 32]);
    let cog_key = SigningKey::from_bytes(&[81u8; 32]);
    let ver_key = SigningKey::from_bytes(&[82u8; 32]);
    let anc_key = SigningKey::from_bytes(&[83u8; 32]);
    let hub_key = SigningKey::from_bytes(&[84u8; 32]);

    let cog_q = Arc::new(
        L10QuarantineState::new(
            "cognition-offload-1".into(),
            "us-east-1".into(),
            cog_key.clone(),
            vec![hub_key.verifying_key()],
        )
        .unwrap()
        .with_max_in_flight_audits(32)
        .unwrap()
        .with_audit_path(cog_audit.clone())
        .unwrap(),
    );
    assert_eq!(cog_q.max_in_flight_audits(), 32);

    let ver_q = Arc::new(
        L10QuarantineState::new(
            "verifier-offload-1".into(),
            "us-east-1".into(),
            ver_key.clone(),
            vec![hub_key.verifying_key()],
        )
        .unwrap()
        .with_max_in_flight_audits(32)
        .unwrap()
        .with_audit_path(ver_audit.clone())
        .unwrap(),
    );

    let anc_q = Arc::new(
        L10QuarantineState::new(
            "anchor-offload-1".into(),
            "us-east-1".into(),
            anc_key.clone(),
            vec![hub_key.verifying_key()],
        )
        .unwrap()
        .with_max_in_flight_audits(32)
        .unwrap()
        .with_audit_path(anc_audit.clone())
        .unwrap(),
    );

    // Sobe os 4 serviços gRPC (Cognition, Verifier, EvidenceAnchor e FederationQuarantine) no mesmo runtime current_thread.
    let cog_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cog_addr = cog_listener.local_addr().unwrap();
    let cog_svc = CognitionGrpcService::new(
        cog_key.clone(),
        gateway_key.verifying_key(),
        vec!["runtime.arkhe.local".into()],
    )
    .with_quarantine_state(Some(Arc::clone(&cog_q)));
    let cog_q_svc = FederationQuarantineGrpcService::new(
        Arc::clone(&cog_q),
        vec!["runtime.arkhe.local".into()],
    );
    tokio::spawn(async move {
        Server::builder()
            .tls_config(cog_tls.server_tls_config())
            .unwrap()
            .add_service(CognitionServiceServer::new(cog_svc))
            .add_service(FederationQuarantineServiceServer::new(cog_q_svc))
            .serve_with_incoming(TcpListenerStream::new(cog_listener))
            .await
            .unwrap();
    });

    let ver_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ver_addr = ver_listener.local_addr().unwrap();
    let ver_svc = FormalVerificationGrpcService::new(
        ver_key.clone(),
        gateway_key.verifying_key(),
        cog_key.verifying_key(),
        vec!["runtime.arkhe.local".into()],
        LeanVerifierBackend::ConstitutionalFixedPoint,
    )
    .with_quarantine_state(Some(Arc::clone(&ver_q)));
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
        anc_key.clone(),
        vec![hub_key.verifying_key()],
        1,
        vec!["runtime.arkhe.local".into()],
        Arc::new(LocalDevSimulatorClient::new()),
    )
    .unwrap()
    .with_quarantine_state(Some(Arc::clone(&anc_q)));
    tokio::spawn(async move {
        Server::builder()
            .tls_config(anc_tls.server_tls_config())
            .unwrap()
            .add_service(EvidenceAnchorServiceServer::new(anc_svc))
            .serve_with_incoming(TcpListenerStream::new(anc_listener))
            .await
            .unwrap();
    });

    let cog_ch = connect_mtls_channel(
        &format!("https://{cog_addr}"),
        "cognition.arkhe.local",
        &rt_tls,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let ver_ch = connect_mtls_channel(
        &format!("https://{ver_addr}"),
        "verifier.arkhe.local",
        &rt_tls,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let anc_ch = connect_mtls_channel(
        &format!("https://{anc_addr}"),
        "anchor.arkhe.local",
        &rt_tls,
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    // Heartbeat cooperativo no único worker Tokio para validar que o worker não trava durante os fsyncs.
    let stop_heartbeat = Arc::new(AtomicBool::new(false));
    let heartbeat_ticks = Arc::new(AtomicUsize::new(0));
    let stop_hb = Arc::clone(&stop_heartbeat);
    let ticks_hb = Arc::clone(&heartbeat_ticks);
    let heartbeat_handle = tokio::spawn(async move {
        while !stop_hb.load(Ordering::Relaxed) {
            ticks_hb.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    });

    // Dispara rajada concorrente de RPCs nos 3 serviços principais.
    const BURST: usize = 12;
    let mut handles = Vec::with_capacity(BURST);
    for idx in 0..BURST {
        let mut cog_client = CognitionServiceClient::new(cog_ch.clone());
        let mut ver_client = FormalVerificationServiceClient::new(ver_ch.clone());
        let mut anc_client = EvidenceAnchorServiceClient::new(anc_ch.clone());
        let gateway_key = gateway_key.clone();
        let cog_vk = cog_key.verifying_key();
        let ver_vk = ver_key.verifying_key();
        let anc_vk = anc_key.verifying_key();
        let hub_key = hub_key.clone();

        handles.push(tokio::spawn(async move {
            let mut intent = WorkIntent {
                protocol_version: PROTOCOL_VERSION.into(),
                requested_by: format!("op-offload-{idx}"),
                intent_type: "plan".into(),
                prompt: format!("safe offload intent {idx}"),
                ..Default::default()
            };
            let intent_digest = sign_work_intent(&mut intent, &gateway_key);

            let proposal = cog_client
                .propose(ProposeRequest {
                    protocol_version: PROTOCOL_VERSION.into(),
                    intent: Some(intent.clone()),
                })
                .await
                .expect("concurrent cognition RPC must succeed")
                .into_inner()
                .proposal
                .unwrap();
            let proposal_digest = verify_proposal(&proposal, &cog_vk).unwrap();

            let verdict = ver_client
                .verify_proposal(VerifyProposalRequest {
                    protocol_version: PROTOCOL_VERSION.into(),
                    intent: Some(intent),
                    proposal: Some(proposal),
                })
                .await
                .expect("concurrent verifier RPC must succeed")
                .into_inner()
                .verdict
                .unwrap();
            let verdict_digest = verify_verdict(&verdict, &ver_vk).unwrap();

            let mut envelope = EvidenceEnvelope {
                protocol_version: PROTOCOL_VERSION.into(),
                record_hash: vec![(idx as u8).wrapping_add(1); 32],
                kind: "work-authorization".into(),
                subject_digest: intent_digest.to_vec(),
                payload_digest: proposal_digest.to_vec(),
                policy_digest: vec![0xbb; 32],
                causal_parents: vec![verdict_digest.to_vec()],
                tenant_id: "tenant-offload".into(),
                ..Default::default()
            };
            sign_evidence(&mut envelope, &hub_key);

            let mut receipt = ExecutionReceipt {
                protocol_version: PROTOCOL_VERSION.into(),
                receipt_id: format!("rcpt-offload-{idx}"),
                intent_digest: intent_digest.to_vec(),
                proposal_digest: proposal_digest.to_vec(),
                verdict_digest: verdict_digest.to_vec(),
                status: "EXECUTED".into(),
                ..Default::default()
            };
            sign_receipt(&mut receipt, &hub_key);

            let anchor_resp = anc_client
                .anchor_receipt(AnchorReceiptRequest {
                    protocol_version: PROTOCOL_VERSION.into(),
                    envelope: Some(envelope),
                    receipt: Some(receipt),
                    attestations: Vec::new(),
                })
                .await
                .expect("concurrent evidence anchor RPC must succeed")
                .into_inner();
            verify_anchor_response(&anchor_resp, &anc_vk).unwrap();
        }));
    }

    for handle in handles {
        handle.await.unwrap();
    }

    // Propaga quarentena L10 via FederationQuarantineGrpcService (apply_order_async) e verifica rejeições concorrentes.
    let now = chrono::Utc::now().timestamp();
    let mut order = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-offload-001".into(),
        issuer_hub_id: "hub-offload".into(),
        region_id: "us-east-1".into(),
        reason: "offload_test_quarantine".into(),
        coherence_score_e6: 960_000,
        threshold_e6: 850_000,
        issued_at_unix: now,
        expires_at_unix: now + 3_600,
        ..Default::default()
    };
    sign_quarantine_order(&mut order, &hub_key);

    let ack = FederationQuarantineServiceClient::new(cog_ch.clone())
        .propagate_quarantine(order)
        .await
        .expect("propagate_quarantine must succeed")
        .into_inner();
    verify_quarantine_ack(&ack, &cog_key.verifying_key()).unwrap();

    let mut post_q_handles = Vec::with_capacity(4);
    for idx in 0..4 {
        let mut cog_client = CognitionServiceClient::new(cog_ch.clone());
        let gateway_key = gateway_key.clone();
        post_q_handles.push(tokio::spawn(async move {
            let mut intent = WorkIntent {
                protocol_version: PROTOCOL_VERSION.into(),
                requested_by: format!("op-post-q-{idx}"),
                intent_type: "plan".into(),
                prompt: "blocked under quarantine".into(),
                ..Default::default()
            };
            sign_work_intent(&mut intent, &gateway_key);
            let err = cog_client
                .propose(ProposeRequest {
                    protocol_version: PROTOCOL_VERSION.into(),
                    intent: Some(intent),
                })
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::FailedPrecondition);
            assert!(err.message().contains("NETWORK_QUARANTINED"));
        }));
    }
    for handle in post_q_handles {
        handle.await.unwrap();
    }

    stop_heartbeat.store(true, Ordering::Relaxed);
    heartbeat_handle.await.unwrap();
    assert!(
        heartbeat_ticks.load(Ordering::Relaxed) >= 2,
        "cooperative Tokio heartbeat task must advance during offloaded audit fsyncs"
    );

    // Valida integridade da cadeia NDJSON BLAKE3 + Ed25519 em disco após todas as escritas concorrentes.
    for (path, vk, expected_count) in [
        (&cog_audit, cog_key.verifying_key(), BURST + 1 + 4),
        (&ver_audit, ver_key.verifying_key(), BURST),
        (&anc_audit, anc_key.verifying_key(), BURST),
    ] {
        let records = read_correlated_audit_log(path).unwrap();
        assert_eq!(
            records.len(),
            expected_count,
            "unexpected audit record count in {}",
            path.display()
        );
        let mut expected_prev = vec![0u8; 32];
        let mut prev_clock = 0u64;
        for rec in &records {
            assert_eq!(rec.prev_hash, expected_prev);
            assert!(rec.logical_clock > prev_clock);
            let digest = verify_correlated_audit_record(rec, &vk).unwrap();
            expected_prev = digest.to_vec();
            prev_clock = rec.logical_clock;
        }
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn federation_proto_resilience_and_quarantine_retry_contract_enforces_fail_closed() {
    use arkhe_federation_proto::{
        apply_server_resilience, ContractError, MtlsServerResilienceConfig,
        QuarantineFanoutRetryPolicy,
    };
    use std::time::Duration;

    let cfg = MtlsServerResilienceConfig::default();
    assert_eq!(cfg.concurrency_limit_per_connection, 64);
    assert_eq!(cfg.http2_keepalive_interval, Duration::from_secs(30));
    assert_eq!(cfg.http2_keepalive_timeout, Duration::from_secs(10));
    assert!(apply_server_resilience(tonic::transport::Server::builder(), &cfg).is_ok());

    let zero_concurrency = MtlsServerResilienceConfig {
        concurrency_limit_per_connection: 0,
        ..cfg
    };
    assert!(matches!(
        apply_server_resilience(tonic::transport::Server::builder(), &zero_concurrency),
        Err(ContractError::Transport(_))
    ));

    let policy = QuarantineFanoutRetryPolicy::default();
    assert_eq!(policy.max_retries, 2);
    assert_eq!(policy.backoff_for_retry(0), Duration::from_millis(20));
    assert_eq!(policy.backoff_for_retry(1), Duration::from_millis(40));
    assert!(policy.validate().is_ok());
    assert!(policy.is_retryable_status(&tonic::Status::unavailable("transitório")));
    assert!(policy.is_retryable_status(&tonic::Status::deadline_exceeded("timeout")));
    assert!(!policy.is_retryable_status(&tonic::Status::permission_denied("assinatura inválida")));

    let invalid_policy = QuarantineFanoutRetryPolicy {
        max_retries: 2,
        base_backoff: Duration::ZERO,
    };
    assert!(matches!(
        invalid_policy.validate(),
        Err(ContractError::Transport(_))
    ));
}

#[tokio::test]
async fn test_federation_servers_enforce_mtls_server_resilience_config_fail_closed() {
    use arkhe_federation_proto::{FederationQuarantineServiceServer, MtlsServerResilienceConfig};
    use arkhe_federation_services::config::{
        build_resilient_mtls_server, ServiceError, ServiceRuntimeConfig,
    };
    use arkhe_federation_services::{FederationQuarantineGrpcService, L10QuarantineState};

    let pki = TestPki::new();
    let cog_tls = pki.issue("cognition.arkhe.local");
    let ver_tls = pki.issue("verifier.arkhe.local");
    let anc_tls = pki.issue("anchor.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");

    let gateway_key = SigningKey::from_bytes(&[80u8; 32]);
    let cog_key = SigningKey::from_bytes(&[81u8; 32]);
    let ver_key = SigningKey::from_bytes(&[82u8; 32]);
    let anc_key = SigningKey::from_bytes(&[83u8; 32]);
    let rt_key = SigningKey::from_bytes(&[84u8; 32]);

    let make_cfg =
        |mtls: MtlsMaterials, signing_key: SigningKey, resilience: MtlsServerResilienceConfig| {
            ServiceRuntimeConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                mtls,
                allowed_peers: vec!["runtime.arkhe.local".into()],
                signing_key,
                rpc_timeout: Duration::from_secs(5),
                resilience,
            }
        };

    // 1. Rejeição fail-closed de MtlsServerResilienceConfig inválido (0 em concorrência, intervalo ou timeout).
    let invalid_cases = [
        MtlsServerResilienceConfig {
            concurrency_limit_per_connection: 0,
            ..MtlsServerResilienceConfig::default()
        },
        MtlsServerResilienceConfig {
            http2_keepalive_interval: Duration::ZERO,
            ..MtlsServerResilienceConfig::default()
        },
        MtlsServerResilienceConfig {
            http2_keepalive_timeout: Duration::ZERO,
            ..MtlsServerResilienceConfig::default()
        },
    ];
    for invalid in invalid_cases {
        let bad_cfg = make_cfg(cog_tls.clone(), cog_key.clone(), invalid);
        let err = match build_resilient_mtls_server(&bad_cfg) {
            Ok(_) => panic!("configuração inválida {invalid:?} deve falhar fechado"),
            Err(err) => err,
        };
        assert!(
            matches!(err, ServiceError::Resilience(_)),
            "esperado ServiceError::Resilience, obtido: {err:?}"
        );
        assert!(
            err.to_string().contains("FAIL_CLOSED:"),
            "mensagem deve conter FAIL_CLOSED:, obtido: {err}"
        );
    }

    // 2. Valida que ServiceRuntimeConfig::from_env rejeita 0 nos overrides de resiliência no boot.
    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-resilience-env-test-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let ca_path = tmp_dir.join("ca.pem");
    let cert_path = tmp_dir.join("server.pem");
    let key_path = tmp_dir.join("server.key");
    std::fs::write(&ca_path, &cog_tls.ca_cert_pem).unwrap();
    std::fs::write(&cert_path, &cog_tls.cert_pem).unwrap();
    std::fs::write(&key_path, &cog_tls.key_pem).unwrap();

    let env_vars = [
        "ARKHE_LISTEN_ADDR",
        "ARKHE_MTLS_CA_CERT",
        "ARKHE_MTLS_CERT",
        "ARKHE_MTLS_KEY",
        "ARKHE_ALLOWED_PEERS",
        "ARKHE_SIGNING_KEY_HEX",
        "ARKHE_FEDERATION_CONCURRENCY_LIMIT_PER_CONN",
        "ARKHE_FEDERATION_HTTP2_KEEPALIVE_INTERVAL_SECS",
        "ARKHE_FEDERATION_HTTP2_KEEPALIVE_TIMEOUT_SECS",
    ];
    let saved_env: Vec<(&str, Option<String>)> = env_vars
        .iter()
        .map(|&k| (k, std::env::var(k).ok()))
        .collect();

    std::env::set_var("ARKHE_LISTEN_ADDR", "127.0.0.1:0");
    std::env::set_var("ARKHE_MTLS_CA_CERT", &ca_path);
    std::env::set_var("ARKHE_MTLS_CERT", &cert_path);
    std::env::set_var("ARKHE_MTLS_KEY", &key_path);
    std::env::set_var("ARKHE_ALLOWED_PEERS", "runtime.arkhe.local");
    std::env::set_var("ARKHE_SIGNING_KEY_HEX", hex::encode(cog_key.to_bytes()));
    std::env::remove_var("ARKHE_FEDERATION_CONCURRENCY_LIMIT_PER_CONN");
    std::env::remove_var("ARKHE_FEDERATION_HTTP2_KEEPALIVE_INTERVAL_SECS");
    std::env::remove_var("ARKHE_FEDERATION_HTTP2_KEEPALIVE_TIMEOUT_SECS");

    let default_loaded = ServiceRuntimeConfig::from_env("127.0.0.1:50051")
        .expect("defaults de MtlsServerResilienceConfig devem ser aceitos no boot");
    assert_eq!(
        default_loaded.resilience,
        MtlsServerResilienceConfig::default()
    );

    for bad_var in [
        "ARKHE_FEDERATION_CONCURRENCY_LIMIT_PER_CONN",
        "ARKHE_FEDERATION_HTTP2_KEEPALIVE_INTERVAL_SECS",
        "ARKHE_FEDERATION_HTTP2_KEEPALIVE_TIMEOUT_SECS",
    ] {
        std::env::remove_var("ARKHE_FEDERATION_CONCURRENCY_LIMIT_PER_CONN");
        std::env::remove_var("ARKHE_FEDERATION_HTTP2_KEEPALIVE_INTERVAL_SECS");
        std::env::remove_var("ARKHE_FEDERATION_HTTP2_KEEPALIVE_TIMEOUT_SECS");
        std::env::set_var(bad_var, "0");
        let err = ServiceRuntimeConfig::from_env("127.0.0.1:50051").unwrap_err();
        assert!(
            err.contains("FAIL_CLOSED:"),
            "{bad_var}=0 deve falhar fechado no boot, obtido: {err}"
        );
    }

    // Restaura variáveis de ambiente imediatamente após o teste de boot.
    for (k, v) in saved_env {
        match v {
            Some(val) => std::env::set_var(k, val),
            None => std::env::remove_var(k),
        }
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // 3. Sobe os 3 servidores L9/L10 usando build_resilient_mtls_server e executa RPCs mTLS reais.
    let valid_resilience = MtlsServerResilienceConfig {
        concurrency_limit_per_connection: 16,
        http2_keepalive_interval: Duration::from_secs(15),
        http2_keepalive_timeout: Duration::from_secs(5),
    };

    let cog_cfg = make_cfg(cog_tls, cog_key.clone(), valid_resilience);
    let ver_cfg = make_cfg(ver_tls, ver_key.clone(), valid_resilience);
    let anc_cfg = make_cfg(anc_tls, anc_key.clone(), valid_resilience);

    let cog_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cog_addr = cog_listener.local_addr().unwrap();
    let cog_q = Arc::new(
        L10QuarantineState::new(
            "arkhe-cognition".into(),
            "us-east-1".into(),
            cog_key.clone(),
            vec![rt_key.verifying_key()],
        )
        .unwrap(),
    );
    let cog_q_svc = FederationQuarantineServiceServer::new(FederationQuarantineGrpcService::new(
        Arc::clone(&cog_q),
        cog_cfg.allowed_peers.clone(),
    ));
    let cog_svc = CognitionGrpcService::new(
        cog_cfg.signing_key.clone(),
        gateway_key.verifying_key(),
        cog_cfg.allowed_peers.clone(),
    )
    .with_quarantine_state(Some(cog_q));
    let mut cog_server = build_resilient_mtls_server(&cog_cfg)
        .expect("build_resilient_mtls_server deve aceitar configuração válida para Cognition");
    tokio::spawn(async move {
        cog_server
            .add_service(CognitionServiceServer::new(cog_svc))
            .add_service(cog_q_svc)
            .serve_with_incoming(TcpListenerStream::new(cog_listener))
            .await
            .unwrap();
    });

    let ver_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ver_addr = ver_listener.local_addr().unwrap();
    let ver_svc = FormalVerificationGrpcService::new(
        ver_cfg.signing_key.clone(),
        gateway_key.verifying_key(),
        cog_key.verifying_key(),
        ver_cfg.allowed_peers.clone(),
        LeanVerifierBackend::ConstitutionalFixedPoint,
    );
    let mut ver_server = build_resilient_mtls_server(&ver_cfg)
        .expect("build_resilient_mtls_server deve aceitar configuração válida para Verifier");
    tokio::spawn(async move {
        ver_server
            .add_service(FormalVerificationServiceServer::new(ver_svc))
            .serve_with_incoming(TcpListenerStream::new(ver_listener))
            .await
            .unwrap();
    });

    let anc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let anc_addr = anc_listener.local_addr().unwrap();
    let anc_svc = EvidenceAnchorGrpcService::try_new(
        anc_cfg.signing_key.clone(),
        vec![rt_key.verifying_key()],
        1,
        anc_cfg.allowed_peers.clone(),
        Arc::new(LocalDevSimulatorClient::new()),
    )
    .unwrap();
    let mut anc_server = build_resilient_mtls_server(&anc_cfg)
        .expect("build_resilient_mtls_server deve aceitar configuração válida para EvidenceAnchor");
    tokio::spawn(async move {
        anc_server
            .add_service(EvidenceAnchorServiceServer::new(anc_svc))
            .serve_with_incoming(TcpListenerStream::new(anc_listener))
            .await
            .unwrap();
    });

    let mut intent = WorkIntent {
        protocol_version: PROTOCOL_VERSION.into(),
        requested_by: "operator@arkhe".into(),
        intent_type: "Simulate".into(),
        target_digest: vec![1u8; 32],
        parameters_digest: vec![2u8; 32],
        context_refs: vec![],
        request_identity: vec![3u8; 32],
        claimed_created_at: 1_735_000_000,
        prompt: "Validar resiliência HTTP/2 nos servidores mTLS.".into(),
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
        phi_c: None,
        declared_effect: None,
    };
    let intent_digest = sign_work_intent(&mut intent, &gateway_key);

    let cog_ch = connect_mtls_channel(
        &format!("https://{cog_addr}"),
        "cognition.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let proposal = CognitionServiceClient::new(cog_ch)
        .propose(ProposeRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
        })
        .await
        .unwrap()
        .into_inner()
        .proposal
        .unwrap();
    let proposal_digest = verify_proposal(&proposal, &cog_key.verifying_key()).unwrap();

    let ver_ch = connect_mtls_channel(
        &format!("https://{ver_addr}"),
        "verifier.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let verdict = FormalVerificationServiceClient::new(ver_ch)
        .verify_proposal(VerifyProposalRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent),
            proposal: Some(proposal),
        })
        .await
        .unwrap()
        .into_inner()
        .verdict
        .unwrap();
    let verdict_digest = verify_verdict(&verdict, &ver_key.verifying_key()).unwrap();

    let mut env = EvidenceEnvelope {
        protocol_version: PROTOCOL_VERSION.into(),
        record_hash: vec![0xaa; 32],
        kind: "work-authorization".into(),
        subject_digest: intent_digest.to_vec(),
        payload_digest: proposal_digest.to_vec(),
        policy_digest: vec![0xbb; 32],
        causal_parents: vec![verdict_digest.to_vec()],
        tenant_id: "tenant-resilience".into(),
        ..Default::default()
    };
    sign_evidence(&mut env, &rt_key);

    let mut rcpt = ExecutionReceipt {
        protocol_version: PROTOCOL_VERSION.into(),
        receipt_id: "rcpt-resilience-1".into(),
        intent_digest: intent_digest.to_vec(),
        proposal_digest: proposal_digest.to_vec(),
        verdict_digest: verdict_digest.to_vec(),
        evidence_record_hash: vec![0xaa; 32],
        policy_digest: vec![0xbb; 32],
        operation_id: vec![0xcc; 32],
        execution_output_digest: vec![0xdd; 32],
        status: "EXECUTED".into(),
        executed_at_unix: 1_735_000_005,
        ..Default::default()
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
    let anc_resp = EvidenceAnchorServiceClient::new(anc_ch)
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
}

#[tokio::test]
async fn commit_verdict_rejects_untrusted_or_synthetic_workload_identity_fail_closed() {
    let pki = TestPki::new();
    let cog_tls = pki.issue("cognition.arkhe.local");
    let ver_tls = pki.issue("verifier.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");

    let gateway_key = SigningKey::from_bytes(&[70u8; 32]);
    let cog_key = SigningKey::from_bytes(&[71u8; 32]);
    let ver_key = SigningKey::from_bytes(&[72u8; 32]);

    let trusted_workload = WorkloadIdentityBinding {
        workload_id: "arkhe-runtime:prod-enclave-v1".into(),
        binary_sha256: vec![0x31; 32],
        trusted_base_manifest_digest: vec![0x42; 32],
        compiler_version: "rustc 1.85.0".into(),
    };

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
        ver_key.clone(),
        gateway_key.verifying_key(),
        cog_key.verifying_key(),
        vec!["runtime.arkhe.local".into()],
        LeanVerifierBackend::ConstitutionalFixedPoint,
    )
    .with_trusted_workloads(vec![trusted_workload.clone()]);
    assert_eq!(
        ver_svc.trusted_workloads(),
        Some(std::slice::from_ref(&trusted_workload))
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

    let mut intent = WorkIntent {
        protocol_version: PROTOCOL_VERSION.into(),
        requested_by: "operator@arkhe".into(),
        intent_type: "Simulate".into(),
        target_digest: vec![1u8; 32],
        parameters_digest: vec![2u8; 32],
        context_refs: vec![],
        request_identity: vec![3u8; 32],
        claimed_created_at: 1_735_000_100,
        prompt: "Verify trusted workload enforcement.".into(),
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
        phi_c: None,
        declared_effect: None,
    };
    let intent_digest = sign_work_intent(&mut intent, &gateway_key);

    let cog_ch = connect_mtls_channel(
        &format!("https://{cog_addr}"),
        "cognition.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let proposal = CognitionServiceClient::new(cog_ch)
        .propose(ProposeRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
        })
        .await
        .unwrap()
        .into_inner()
        .proposal
        .unwrap();
    let proposal_digest = verify_proposal(&proposal, &cog_key.verifying_key()).unwrap();
    let proposal_clock = proposal.logical_clock.as_ref().unwrap();
    let coordinator_clock =
        advance_logical_clock(None, Some(proposal_clock), "runtime-coordinator");

    let ver_ch = connect_mtls_channel(
        &format!("https://{ver_addr}"),
        "verifier.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut ver_client = FormalVerificationServiceClient::new(ver_ch);

    let vote = ver_client
        .propose_verdict(ProposeVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 1,
            intent: Some(intent),
            proposal: Some(proposal.clone()),
            coordinator_clock: Some(coordinator_clock.clone()),
        })
        .await
        .unwrap()
        .into_inner()
        .vote
        .expect("PrepareVote deve ser retornado");
    verify_prepare_vote(&vote, &ver_key.verifying_key()).unwrap();
    let commit_clock = advance_logical_clock(
        vote.logical_clock.as_ref(),
        Some(&coordinator_clock),
        "commit",
    );

    // 1. Workload fora da allowlist deve ser rejeitado fail-closed com Code::FailedPrecondition.
    let mut untrusted_cert = CommitCertificate {
        protocol_version: PROTOCOL_VERSION.into(),
        round: 1,
        intent_digest: intent_digest.to_vec(),
        proposal_digest: proposal_digest.to_vec(),
        quorum_threshold: 1,
        total_verifiers: 1,
        commit_clock: Some(commit_clock.clone()),
        votes: vec![vote.clone()],
        canonical_digest: vec![],
        workload_identity: Some(WorkloadIdentityBinding {
            workload_id: "arkhe-runtime:rogue-untrusted".into(),
            binary_sha256: vec![0x99; 32],
            trusted_base_manifest_digest: vec![0x88; 32],
            compiler_version: "rustc 1.85.0".into(),
        }),
    };
    untrusted_cert.canonical_digest = canonical_commit_certificate_digest(&untrusted_cert).to_vec();
    let untrusted_err = ver_client
        .commit_verdict(CommitVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            certificate: Some(untrusted_cert),
        })
        .await
        .unwrap_err();
    assert_eq!(untrusted_err.code(), tonic::Code::FailedPrecondition);
    assert!(
        untrusted_err.message().contains("FAIL_CLOSED"),
        "erro deve ser FAIL_CLOSED, obtido: {}",
        untrusted_err.message()
    );

    // 2. Workload com compiler_version sintético (rustc-pkg-*) deve ser rejeitado fail-closed.
    let mut synthetic_cert = CommitCertificate {
        protocol_version: PROTOCOL_VERSION.into(),
        round: 1,
        intent_digest: intent_digest.to_vec(),
        proposal_digest: proposal_digest.to_vec(),
        quorum_threshold: 1,
        total_verifiers: 1,
        commit_clock: Some(commit_clock.clone()),
        votes: vec![vote.clone()],
        canonical_digest: vec![],
        workload_identity: Some(WorkloadIdentityBinding {
            workload_id: trusted_workload.workload_id.clone(),
            binary_sha256: trusted_workload.binary_sha256.clone(),
            trusted_base_manifest_digest: trusted_workload.trusted_base_manifest_digest.clone(),
            compiler_version: "rustc-pkg-0.1.0".into(),
        }),
    };
    synthetic_cert.canonical_digest = canonical_commit_certificate_digest(&synthetic_cert).to_vec();
    let synthetic_err = ver_client
        .commit_verdict(CommitVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            certificate: Some(synthetic_cert),
        })
        .await
        .unwrap_err();
    assert_eq!(synthetic_err.code(), tonic::Code::FailedPrecondition);
    assert!(
        synthetic_err.message().contains("FAIL_CLOSED"),
        "erro sintético deve ser FAIL_CLOSED, obtido: {}",
        synthetic_err.message()
    );
    assert!(
        synthetic_err.message().contains("rustc-pkg-0.1.0"),
        "erro deve citar compiler_version sintético, obtido: {}",
        synthetic_err.message()
    );

    // 3. Workload presente na allowlist confiável deve ser aprovado com FormalVerdict assinado válido.
    let mut trusted_cert = CommitCertificate {
        protocol_version: PROTOCOL_VERSION.into(),
        round: 1,
        intent_digest: intent_digest.to_vec(),
        proposal_digest: proposal_digest.to_vec(),
        quorum_threshold: 1,
        total_verifiers: 1,
        commit_clock: Some(commit_clock),
        votes: vec![vote],
        canonical_digest: vec![],
        workload_identity: Some(trusted_workload),
    };
    trusted_cert.canonical_digest = canonical_commit_certificate_digest(&trusted_cert).to_vec();
    let commit_resp = ver_client
        .commit_verdict(CommitVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            certificate: Some(trusted_cert),
        })
        .await
        .unwrap()
        .into_inner();
    let verdict = commit_resp
        .verdict
        .expect("FormalVerdict deve ser retornado para workload confiável");
    verify_verdict(&verdict, &ver_key.verifying_key()).unwrap();
    assert!(verdict.approved);
    assert_eq!(verdict.verdict_code, AgiVerdictCode::Ok as i32);
}

#[tokio::test]
async fn mtls_evidence_anchor_rejects_untrusted_or_synthetic_attestation_workloads_fail_closed() {
    use arkhe_federation_proto::{sign_attestation, CrossValidationAttestation};

    let pki = TestPki::new();
    let anc_tls = pki.issue("anchor.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");

    let anc_key = SigningKey::from_bytes(&[80u8; 32]);
    let hub1_key = SigningKey::from_bytes(&[81u8; 32]);
    let hub2_key = SigningKey::from_bytes(&[82u8; 32]);

    let trusted_workload_hub1 = WorkloadIdentityBinding {
        workload_id: "arkhe-verifier:hub-1".into(),
        binary_sha256: vec![0x11; 32],
        trusted_base_manifest_digest: vec![0x22; 32],
        compiler_version: "rustc 1.85.0".into(),
    };
    let trusted_workload_hub2 = WorkloadIdentityBinding {
        workload_id: "arkhe-verifier:hub-2".into(),
        binary_sha256: vec![0x33; 32],
        trusted_base_manifest_digest: vec![0x44; 32],
        compiler_version: "rustc 1.85.0".into(),
    };
    let trusted_workloads = vec![trusted_workload_hub1.clone(), trusted_workload_hub2.clone()];

    let anc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let anc_addr = anc_listener.local_addr().unwrap();
    let anc_svc = EvidenceAnchorGrpcService::try_new(
        anc_key.clone(),
        vec![hub1_key.verifying_key(), hub2_key.verifying_key()],
        2,
        vec!["runtime.arkhe.local".into()],
        Arc::new(LocalDevSimulatorClient::new()),
    )
    .unwrap()
    .with_trusted_workloads(trusted_workloads.clone());
    assert_eq!(
        anc_svc.trusted_workloads(),
        Some(trusted_workloads.as_slice())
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

    let mut env = EvidenceEnvelope {
        protocol_version: PROTOCOL_VERSION.into(),
        record_hash: vec![0xaa; 32],
        kind: "work-authorization".into(),
        subject_digest: vec![0x11; 32],
        payload_digest: vec![0x22; 32],
        policy_digest: vec![0xbb; 32],
        causal_parents: vec![vec![0x33; 32]],
        tenant_id: "tenant-trusted-workloads".into(),
        anchored_checkpoint_hash: vec![],
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
    };
    sign_evidence(&mut env, &hub1_key);

    let mut rcpt = ExecutionReceipt {
        protocol_version: PROTOCOL_VERSION.into(),
        receipt_id: "rcpt-trusted-workloads-1".into(),
        intent_digest: vec![0x11; 32],
        proposal_digest: vec![0x22; 32],
        verdict_digest: vec![0x33; 32],
        evidence_record_hash: vec![0xaa; 32],
        policy_digest: vec![0xbb; 32],
        operation_id: vec![0xcc; 32],
        execution_output_digest: vec![0xdd; 32],
        evidence_anchor_digest: vec![],
        status: "EXECUTED".into(),
        executed_at_unix: 1_735_000_200,
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
        authority_token_digest: vec![],
        commit_certificate_digest: vec![],
        logical_clock: None,
    };
    sign_receipt(&mut rcpt, &hub1_key);

    let make_att =
        |hub_id: &str, region_id: &str, key: &SigningKey, workload: WorkloadIdentityBinding| {
            let mut att = CrossValidationAttestation {
                protocol_version: PROTOCOL_VERSION.into(),
                hub_id: hub_id.into(),
                region_id: region_id.into(),
                subject_digest: vec![0x22; 32],
                approved: true,
                verdict_code: AgiVerdictCode::Ok as i32,
                attested_at_unix: 1_735_000_199,
                canonical_digest: vec![],
                signer_public_key: vec![],
                signature: vec![],
                workload_identity: Some(workload),
            };
            sign_attestation(&mut att, key);
            att
        };

    let att1_trusted = make_att("hub-1", "us-east-1", &hub1_key, trusted_workload_hub1);
    let att2_trusted = make_att(
        "hub-2",
        "eu-west-1",
        &hub2_key,
        trusted_workload_hub2.clone(),
    );

    let att2_untrusted_digest = make_att(
        "hub-2",
        "eu-west-1",
        &hub2_key,
        WorkloadIdentityBinding {
            workload_id: trusted_workload_hub2.workload_id.clone(),
            binary_sha256: vec![0x99; 32],
            trusted_base_manifest_digest: vec![0x88; 32],
            compiler_version: trusted_workload_hub2.compiler_version.clone(),
        },
    );

    let att2_synthetic_compiler = make_att(
        "hub-2",
        "eu-west-1",
        &hub2_key,
        WorkloadIdentityBinding {
            workload_id: trusted_workload_hub2.workload_id,
            binary_sha256: trusted_workload_hub2.binary_sha256,
            trusted_base_manifest_digest: trusted_workload_hub2.trusted_base_manifest_digest,
            compiler_version: "rustc-pkg-0.1.0".into(),
        },
    );

    let anc_ch = connect_mtls_channel(
        &format!("https://{anc_addr}"),
        "anchor.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut anc_client = EvidenceAnchorServiceClient::new(anc_ch);

    // 1. Atestação assinada por hub confiável com binary_sha256/trusted_base_manifest_digest fora da allowlist deve falhar fechado.
    let err_untrusted = anc_client
        .anchor_receipt(AnchorReceiptRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            envelope: Some(env.clone()),
            receipt: Some(rcpt.clone()),
            attestations: vec![att1_trusted.clone(), att2_untrusted_digest],
        })
        .await
        .unwrap_err();
    assert_eq!(err_untrusted.code(), tonic::Code::FailedPrecondition);
    assert!(
        err_untrusted.message().contains("QUORUM_NOT_MET"),
        "erro deve ser QUORUM_NOT_MET, obtido: {}",
        err_untrusted.message()
    );

    // 2. Atestação com compiler_version sintético (rustc-pkg-0.1.0) deve falhar fechado.
    let err_synthetic = anc_client
        .anchor_receipt(AnchorReceiptRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            envelope: Some(env.clone()),
            receipt: Some(rcpt.clone()),
            attestations: vec![att1_trusted.clone(), att2_synthetic_compiler],
        })
        .await
        .unwrap_err();
    assert_eq!(err_synthetic.code(), tonic::Code::FailedPrecondition);
    assert!(
        err_synthetic.message().contains("QUORUM_NOT_MET"),
        "erro sintético deve ser QUORUM_NOT_MET, obtido: {}",
        err_synthetic.message()
    );

    // 3. Duas atestações confiáveis com WorkloadIdentityBinding na allowlist satisfazem o quórum e ancoram com sucesso.
    let resp = anc_client
        .anchor_receipt(AnchorReceiptRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            envelope: Some(env),
            receipt: Some(rcpt),
            attestations: vec![att1_trusted, att2_trusted],
        })
        .await
        .expect("ancoragem com duas atestações na allowlist deve ter sucesso")
        .into_inner();
    verify_anchor_response(&resp, &anc_key.verifying_key()).unwrap();
}

#[test]
fn ndjson_correlated_audit_writer_open_rejects_tampered_chain_and_unknown_fields_fail_closed() {
    use arkhe_federation_proto::{
        sign_correlated_audit_record, verify_correlated_audit_record, AcalEpistemicAttestation,
        CorrelatedAuditRecord, PROTOCOL_VERSION,
    };
    use arkhe_federation_services::quarantine::{
        read_correlated_audit_log, NdjsonCorrelatedAuditWriter, PersistedCorrelatedAuditLine,
    };
    use std::io::Write;

    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-audit-resume-hardening-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let hub_id = "hub-resume-hardening".to_string();
    let region_id = "us-east-1".to_string();
    let signing_key = SigningKey::from_bytes(&[91u8; 32]);
    let rogue_key = SigningKey::from_bytes(&[92u8; 32]);

    // 1. Escreve dois registros válidos, reabre e confirma retomada contínua (clock=3 e prev_hash encadeado).
    let valid_path = tmp_dir.join("valid_chain.ndjson");
    let rec2_digest = {
        let mut writer = NdjsonCorrelatedAuditWriter::open(
            valid_path.clone(),
            hub_id.clone(),
            region_id.clone(),
            signing_key.clone(),
        )
        .expect("abertura inicial deve ter sucesso");
        let r1 = writer
            .append_event("cognition", "stage_1", "trace-1", vec![1u8; 32], "ok-1")
            .unwrap();
        assert_eq!(r1.logical_clock, 1);
        let r2 = writer
            .append_event("cognition", "stage_2", "trace-2", vec![2u8; 32], "ok-2")
            .unwrap();
        assert_eq!(r2.logical_clock, 2);
        r2.canonical_digest
    };
    {
        let mut reopened = NdjsonCorrelatedAuditWriter::open(
            valid_path.clone(),
            hub_id.clone(),
            region_id.clone(),
            signing_key.clone(),
        )
        .expect("reabertura de cadeia íntegra deve ter sucesso");
        let r3 = reopened
            .append_event("cognition", "stage_3", "trace-3", vec![3u8; 32], "ok-3")
            .unwrap();
        assert_eq!(r3.logical_clock, 3);
        assert_eq!(r3.prev_hash, rec2_digest);
        verify_correlated_audit_record(&r3, &signing_key.verifying_key()).unwrap();
    }

    // 2. Preservação de acal_attestation ao ler e retomar cadeia assinada com atestação ACAL.
    let acal_path = tmp_dir.join("acal_preserved.ndjson");
    let expected_att = AcalEpistemicAttestation {
        tau_label: "tau_observed".into(),
        provenance: "cognition-bench-v1".into(),
        ablation_integrity_ok: true,
        calibration_error_e6: 12_500,
        attestation_digest: vec![0xAB; 32],
    };
    let mut acal_rec = CorrelatedAuditRecord {
        protocol_version: PROTOCOL_VERSION.to_string(),
        instance_id: hub_id.clone(),
        region_id: region_id.clone(),
        correlation_id: "trace-acal".into(),
        logical_clock: 1,
        source_component: "cognition".into(),
        stage: "acal_verified".into(),
        intent_digest: vec![4u8; 32],
        error_code: String::new(),
        payload_digest: vec![5u8; 32],
        prev_hash: vec![0u8; 32],
        canonical_digest: Vec::new(),
        signer_public_key: Vec::new(),
        signature: Vec::new(),
        acal_attestation: Some(expected_att.clone()),
    };
    sign_correlated_audit_record(&mut acal_rec, &signing_key);
    let acal_line =
        serde_json::to_string(&PersistedCorrelatedAuditLine::from_proto(&acal_rec)).unwrap();
    std::fs::write(&acal_path, format!("{acal_line}\n")).unwrap();
    let parsed_acal = read_correlated_audit_log(&acal_path).unwrap();
    assert_eq!(parsed_acal.len(), 1);
    assert_eq!(
        parsed_acal[0].acal_attestation.as_ref(),
        Some(&expected_att)
    );
    NdjsonCorrelatedAuditWriter::open(
        acal_path,
        hub_id.clone(),
        region_id.clone(),
        signing_key.clone(),
    )
    .expect("cadeia válida com acal_attestation preservado deve ser aceita na retomada");

    // (a.1) Linha com campo desconhecido deve falhar fechado com FAIL_CLOSED:.
    let unknown_field_path = tmp_dir.join("unknown_field.ndjson");
    let valid_content = std::fs::read_to_string(&valid_path).unwrap();
    let first_line = valid_content.lines().next().unwrap();
    let injected_unknown = format!(
        "{},\"injected_unknown_field\":\"tamper\"}}",
        first_line.trim_end_matches('}')
    );
    std::fs::write(&unknown_field_path, format!("{injected_unknown}\n")).unwrap();
    let err_unknown = NdjsonCorrelatedAuditWriter::open(
        unknown_field_path,
        hub_id.clone(),
        region_id.clone(),
        signing_key.clone(),
    )
    .unwrap_err();
    assert!(
        err_unknown.contains("FAIL_CLOSED:"),
        "campo desconhecido deve falhar fechado com FAIL_CLOSED:, obtido: {err_unknown}"
    );

    // (a.2) Linha com chave duplicada deve falhar fechado com FAIL_CLOSED:.
    let dup_key_path = tmp_dir.join("duplicate_key.ndjson");
    let injected_dup = format!(
        "{},\"stage\":\"hijacked\"}}",
        first_line.trim_end_matches('}')
    );
    std::fs::write(&dup_key_path, format!("{injected_dup}\n")).unwrap();
    let err_dup = NdjsonCorrelatedAuditWriter::open(
        dup_key_path,
        hub_id.clone(),
        region_id.clone(),
        signing_key.clone(),
    )
    .unwrap_err();
    assert!(
        err_dup.contains("FAIL_CLOSED:"),
        "chave duplicada deve falhar fechado com FAIL_CLOSED:, obtido: {err_dup}"
    );

    // (b) Linha com assinatura Ed25519 inválida (chave forjada) deve falhar fechado com FAIL_CLOSED:.
    let bad_sig_path = tmp_dir.join("bad_signature.ndjson");
    std::fs::copy(&valid_path, &bad_sig_path).unwrap();
    let mut forged = CorrelatedAuditRecord {
        protocol_version: PROTOCOL_VERSION.to_string(),
        instance_id: hub_id.clone(),
        region_id: region_id.clone(),
        correlation_id: "trace-forged".into(),
        logical_clock: 4,
        source_component: "cognition".into(),
        stage: "forged".into(),
        intent_digest: vec![9u8; 32],
        error_code: String::new(),
        payload_digest: vec![9u8; 32],
        prev_hash: read_correlated_audit_log(&valid_path)
            .unwrap()
            .last()
            .unwrap()
            .canonical_digest
            .clone(),
        canonical_digest: Vec::new(),
        signer_public_key: Vec::new(),
        signature: Vec::new(),
        acal_attestation: None,
    };
    sign_correlated_audit_record(&mut forged, &rogue_key);
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&bad_sig_path)
            .unwrap();
        writeln!(
            f,
            "{}",
            serde_json::to_string(&PersistedCorrelatedAuditLine::from_proto(&forged)).unwrap()
        )
        .unwrap();
    }
    let err_sig = NdjsonCorrelatedAuditWriter::open(
        bad_sig_path,
        hub_id.clone(),
        region_id.clone(),
        signing_key.clone(),
    )
    .unwrap_err();
    assert!(
        err_sig.contains("FAIL_CLOSED:"),
        "assinatura Ed25519 inválida deve falhar fechado com FAIL_CLOSED:, obtido: {err_sig}"
    );

    // (c) Linha com assinatura válida mas prev_hash quebrado deve falhar fechado com FAIL_CLOSED:.
    let broken_hash_path = tmp_dir.join("broken_prev_hash.ndjson");
    std::fs::copy(&valid_path, &broken_hash_path).unwrap();
    let mut broken_chain = CorrelatedAuditRecord {
        protocol_version: PROTOCOL_VERSION.to_string(),
        instance_id: hub_id.clone(),
        region_id: region_id.clone(),
        correlation_id: "trace-broken-prev".into(),
        logical_clock: 4,
        source_component: "cognition".into(),
        stage: "broken_prev".into(),
        intent_digest: vec![8u8; 32],
        error_code: String::new(),
        payload_digest: vec![8u8; 32],
        prev_hash: vec![0xFFu8; 32],
        canonical_digest: Vec::new(),
        signer_public_key: Vec::new(),
        signature: Vec::new(),
        acal_attestation: None,
    };
    sign_correlated_audit_record(&mut broken_chain, &signing_key);
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&broken_hash_path)
            .unwrap();
        writeln!(
            f,
            "{}",
            serde_json::to_string(&PersistedCorrelatedAuditLine::from_proto(&broken_chain))
                .unwrap()
        )
        .unwrap();
    }
    let err_prev = NdjsonCorrelatedAuditWriter::open(
        broken_hash_path,
        hub_id.clone(),
        region_id.clone(),
        signing_key.clone(),
    )
    .unwrap_err();
    assert!(
        err_prev.contains("FAIL_CLOSED:"),
        "prev_hash quebrado deve falhar fechado com FAIL_CLOSED:, obtido: {err_prev}"
    );

    // (d) Linha com logical_clock não monotônico deve falhar fechado com FAIL_CLOSED:.
    let non_mono_path = tmp_dir.join("non_monotonic_clock.ndjson");
    std::fs::copy(&valid_path, &non_mono_path).unwrap();
    let mut non_mono = CorrelatedAuditRecord {
        protocol_version: PROTOCOL_VERSION.to_string(),
        instance_id: hub_id.clone(),
        region_id: region_id.clone(),
        correlation_id: "trace-non-mono".into(),
        logical_clock: 3, // igual ao anterior (não estritamente crescente)
        source_component: "cognition".into(),
        stage: "non_mono".into(),
        intent_digest: vec![7u8; 32],
        error_code: String::new(),
        payload_digest: vec![7u8; 32],
        prev_hash: read_correlated_audit_log(&valid_path)
            .unwrap()
            .last()
            .unwrap()
            .canonical_digest
            .clone(),
        canonical_digest: Vec::new(),
        signer_public_key: Vec::new(),
        signature: Vec::new(),
        acal_attestation: None,
    };
    sign_correlated_audit_record(&mut non_mono, &signing_key);
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&non_mono_path)
            .unwrap();
        writeln!(
            f,
            "{}",
            serde_json::to_string(&PersistedCorrelatedAuditLine::from_proto(&non_mono)).unwrap()
        )
        .unwrap();
    }
    let err_clock =
        NdjsonCorrelatedAuditWriter::open(non_mono_path, hub_id, region_id, signing_key)
            .unwrap_err();
    assert!(
        err_clock.contains("FAIL_CLOSED:"),
        "logical_clock não monotônico deve falhar fechado com FAIL_CLOSED:, obtido: {err_clock}"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn commit_verdict_rejects_untrusted_verifier_votes_and_client_downgraded_quorum_fail_closed()
{
    use arkhe_federation_proto::{sign_prepare_vote, PrepareVote, REQUIRED_LEAN_KERNEL_MODE};

    let pki = TestPki::new();
    let cog_tls = pki.issue("cognition.arkhe.local");
    let ver_tls = pki.issue("verifier.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");

    let gateway_key = SigningKey::from_bytes(&[90u8; 32]);
    let cog_key = SigningKey::from_bytes(&[91u8; 32]);
    let ver_key_1 = SigningKey::from_bytes(&[92u8; 32]);
    let ver_key_2 = SigningKey::from_bytes(&[93u8; 32]);
    let untrusted_verifier_key = SigningKey::from_bytes(&[94u8; 32]);

    let trusted_workload = WorkloadIdentityBinding {
        workload_id: "arkhe-runtime:prod-enclave-v2".into(),
        binary_sha256: vec![0x51; 32],
        trusted_base_manifest_digest: vec![0x62; 32],
        compiler_version: "rustc 1.85.0".into(),
    };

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
        ver_key_1.clone(),
        gateway_key.verifying_key(),
        cog_key.verifying_key(),
        vec!["runtime.arkhe.local".into()],
        LeanVerifierBackend::ConstitutionalFixedPoint,
    )
    .with_trusted_verifiers(vec![ver_key_1.verifying_key(), ver_key_2.verifying_key()])
    .with_required_quorum(2)
    .with_trusted_workloads(vec![trusted_workload.clone()])
    .with_enforce_lean4_ffi_kernel_mode(true);
    assert_eq!(ver_svc.required_quorum(), 2);
    assert_eq!(ver_svc.trusted_verifiers().len(), 2);
    assert!(ver_svc.enforce_lean4_ffi_kernel_mode());
    tokio::spawn(async move {
        Server::builder()
            .tls_config(ver_tls.server_tls_config())
            .unwrap()
            .add_service(FormalVerificationServiceServer::new(ver_svc))
            .serve_with_incoming(TcpListenerStream::new(ver_listener))
            .await
            .unwrap();
    });

    let mut intent = WorkIntent {
        protocol_version: PROTOCOL_VERSION.into(),
        requested_by: "operator@arkhe".into(),
        intent_type: "Simulate".into(),
        target_digest: vec![1u8; 32],
        parameters_digest: vec![2u8; 32],
        context_refs: vec![],
        request_identity: vec![3u8; 32],
        claimed_created_at: 1_735_000_300,
        prompt: "Verify canonical commit certificate enforcement.".into(),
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
        phi_c: None,
        declared_effect: None,
    };
    let intent_digest = sign_work_intent(&mut intent, &gateway_key);

    let cog_ch = connect_mtls_channel(
        &format!("https://{cog_addr}"),
        "cognition.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let proposal = CognitionServiceClient::new(cog_ch)
        .propose(ProposeRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
        })
        .await
        .unwrap()
        .into_inner()
        .proposal
        .unwrap();
    let proposal_digest = verify_proposal(&proposal, &cog_key.verifying_key()).unwrap();
    let proposal_clock = proposal.logical_clock.as_ref().unwrap();
    let coordinator_clock =
        advance_logical_clock(None, Some(proposal_clock), "runtime-coordinator");

    let ver_ch = connect_mtls_channel(
        &format!("https://{ver_addr}"),
        "verifier.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut ver_client = FormalVerificationServiceClient::new(ver_ch);

    // Prepara a rodada 1 no verificador para que a rejeição venha estritamente do verificador canônico.
    let prepared_vote = ver_client
        .propose_verdict(ProposeVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 1,
            intent: Some(intent),
            proposal: Some(proposal),
            coordinator_clock: Some(coordinator_clock.clone()),
        })
        .await
        .unwrap()
        .into_inner()
        .vote
        .expect("PrepareVote deve ser retornado");
    let vote_clock = prepared_vote.logical_clock.clone().unwrap();
    let commit_clock = advance_logical_clock(Some(&vote_clock), Some(&coordinator_clock), "commit");

    let build_vote = |signer: &SigningKey, kernel_mode: &str| {
        let mut vote = PrepareVote {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 1,
            intent_digest: intent_digest.to_vec(),
            proposal_digest: proposal_digest.to_vec(),
            verdict_code: AgiVerdictCode::Ok as i32,
            approved: true,
            kernel_scale: 1_000_000,
            kernel_mode: kernel_mode.to_string(),
            reason: "OK".to_string(),
            logical_clock: Some(vote_clock.clone()),
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
        };
        sign_prepare_vote(&mut vote, signer);
        vote
    };

    let vote_trusted_1 = build_vote(&ver_key_1, REQUIRED_LEAN_KERNEL_MODE);
    let vote_trusted_2 = build_vote(&ver_key_2, REQUIRED_LEAN_KERNEL_MODE);
    let vote_untrusted = build_vote(&untrusted_verifier_key, REQUIRED_LEAN_KERNEL_MODE);
    let vote_non_ffi_2 = build_vote(&ver_key_2, "lean4-constitutional-evaluator");

    let build_cert = |quorum_threshold: u32, votes: Vec<PrepareVote>| {
        let mut cert = CommitCertificate {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 1,
            intent_digest: intent_digest.to_vec(),
            proposal_digest: proposal_digest.to_vec(),
            quorum_threshold,
            total_verifiers: 2,
            commit_clock: Some(commit_clock.clone()),
            votes,
            canonical_digest: vec![],
            workload_identity: Some(trusted_workload.clone()),
        };
        cert.canonical_digest = canonical_commit_certificate_digest(&cert).to_vec();
        cert
    };

    // (a) PrepareVote assinado por chave Ed25519 válida porém fora de trusted_verifiers deve falhar fechado.
    let err_untrusted = ver_client
        .commit_verdict(CommitVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            certificate: Some(build_cert(2, vec![vote_trusted_1.clone(), vote_untrusted])),
        })
        .await
        .unwrap_err();
    assert_eq!(err_untrusted.code(), tonic::Code::PermissionDenied);
    assert!(
        err_untrusted.message().contains("FAIL_CLOSED:")
            && err_untrusted.message().contains("untrusted signer"),
        "voto de verificador fora de trusted_verifiers deve ser rejeitado, obtido: {}",
        err_untrusted.message()
    );

    // (b) CommitCertificate com quorum_threshold=1 abaixo de required_quorum=2 deve falhar fechado.
    let err_downgraded_quorum = ver_client
        .commit_verdict(CommitVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            certificate: Some(build_cert(1, vec![vote_trusted_1.clone()])),
        })
        .await
        .unwrap_err();
    assert_eq!(
        err_downgraded_quorum.code(),
        tonic::Code::FailedPrecondition
    );
    assert!(
        err_downgraded_quorum.message().contains("FAIL_CLOSED:")
            && err_downgraded_quorum
                .message()
                .contains("insufficient quorum"),
        "quorum rebaixado pelo cliente deve ser rejeitado, obtido: {}",
        err_downgraded_quorum.message()
    );

    // (c) PrepareVote com kernel_mode != "lean4-ffi" em modo de produção deve falhar fechado.
    let err_non_ffi = ver_client
        .commit_verdict(CommitVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            certificate: Some(build_cert(2, vec![prepared_vote, vote_non_ffi_2])),
        })
        .await
        .unwrap_err();
    assert_eq!(err_non_ffi.code(), tonic::Code::FailedPrecondition);
    assert!(
        err_non_ffi.message().contains("FAIL_CLOSED:")
            && err_non_ffi.message().contains(REQUIRED_LEAN_KERNEL_MODE),
        "kernel_mode diferente de lean4-ffi deve ser rejeitado, obtido: {}",
        err_non_ffi.message()
    );

    // Controle positivo: 2 votos confiáveis com kernel_mode == "lean4-ffi" e quórum 2 devem ser aceitos.
    let ok_resp = ver_client
        .commit_verdict(CommitVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            certificate: Some(build_cert(2, vec![vote_trusted_1, vote_trusted_2])),
        })
        .await
        .expect("CommitCertificate canônico com 2 verificadores confiáveis deve ser aceito")
        .into_inner();
    let verdict = ok_resp
        .verdict
        .expect("FormalVerdict deve ser retornado no controle positivo");
    verify_verdict(&verdict, &ver_key_1.verifying_key()).unwrap();
    assert!(verdict.approved);
    assert_eq!(verdict.verdict_code, AgiVerdictCode::Ok as i32);
}

#[tokio::test]
async fn evidence_anchor_rejects_empty_trusted_workloads_fail_closed() {
    let pki = TestPki::new();
    let anc_tls = pki.issue("anchor.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");

    let anc_key = SigningKey::from_bytes(&[90u8; 32]);
    let hub_key = SigningKey::from_bytes(&[91u8; 32]);

    let anc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let anc_addr = anc_listener.local_addr().unwrap();
    let anc_svc = EvidenceAnchorGrpcService::try_new(
        anc_key,
        vec![hub_key.verifying_key()],
        1,
        vec!["runtime.arkhe.local".into()],
        Arc::new(LocalDevSimulatorClient::new()),
    )
    .unwrap()
    .with_trusted_workloads(vec![]);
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
        tenant_id: "tenant-empty-workloads".into(),
        anchored_checkpoint_hash: vec![],
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
    };
    sign_evidence(&mut env, &hub_key);

    let mut rcpt = ExecutionReceipt {
        protocol_version: PROTOCOL_VERSION.into(),
        receipt_id: "rcpt-empty-workloads-1".into(),
        intent_digest: vec![0x11; 32],
        proposal_digest: vec![0x22; 32],
        verdict_digest: vec![0x33; 32],
        evidence_record_hash: vec![0xaa; 32],
        policy_digest: vec![0xbb; 32],
        operation_id: vec![0xcc; 32],
        execution_output_digest: vec![0xdd; 32],
        evidence_anchor_digest: vec![],
        status: "EXECUTED".into(),
        executed_at_unix: 1_735_000_400,
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
        authority_token_digest: vec![],
        commit_certificate_digest: vec![],
        logical_clock: None,
    };
    sign_receipt(&mut rcpt, &hub_key);

    let anc_ch = connect_mtls_channel(
        &format!("https://{anc_addr}"),
        "anchor.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut anc_client = EvidenceAnchorServiceClient::new(anc_ch);

    let err = anc_client
        .anchor_receipt(AnchorReceiptRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            envelope: Some(env),
            receipt: Some(rcpt),
            attestations: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    assert!(
        err.message().contains("FAIL_CLOSED: trusted_workloads"),
        "allowlist vazia deve falhar fechado com FAIL_CLOSED: trusted_workloads, obtido: {}",
        err.message()
    );
}

#[tokio::test]
async fn commit_verdict_rejects_replayed_certificate_fail_closed() {
    let pki = TestPki::new();
    let cog_tls = pki.issue("cognition.arkhe.local");
    let ver_tls = pki.issue("verifier.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");

    let gateway_key = SigningKey::from_bytes(&[95u8; 32]);
    let cog_key = SigningKey::from_bytes(&[96u8; 32]);
    let ver_key = SigningKey::from_bytes(&[97u8; 32]);

    let trusted_workload = WorkloadIdentityBinding {
        workload_id: "arkhe-verifier:test-one-shot".into(),
        binary_sha256: vec![0x31; 32],
        trusted_base_manifest_digest: vec![0x42; 32],
        compiler_version: "rustc-1.100.1".into(),
    };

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
        ver_key.clone(),
        gateway_key.verifying_key(),
        cog_key.verifying_key(),
        vec!["runtime.arkhe.local".into()],
        LeanVerifierBackend::ConstitutionalFixedPoint,
    )
    .with_trusted_workloads(vec![trusted_workload.clone()]);
    tokio::spawn(async move {
        Server::builder()
            .tls_config(ver_tls.server_tls_config())
            .unwrap()
            .add_service(FormalVerificationServiceServer::new(ver_svc))
            .serve_with_incoming(TcpListenerStream::new(ver_listener))
            .await
            .unwrap();
    });

    let mut intent = WorkIntent {
        protocol_version: PROTOCOL_VERSION.into(),
        requested_by: "operator@arkhe".into(),
        intent_type: "Simulate".into(),
        target_digest: vec![4u8; 32],
        parameters_digest: vec![5u8; 32],
        context_refs: vec![],
        request_identity: vec![6u8; 32],
        claimed_created_at: 1_735_000_500,
        prompt: "Verify one-shot CommitCertificate replay rejection.".into(),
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
        phi_c: None,
        declared_effect: None,
    };
    let intent_digest = sign_work_intent(&mut intent, &gateway_key);

    let cog_ch = connect_mtls_channel(
        &format!("https://{cog_addr}"),
        "cognition.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let proposal = CognitionServiceClient::new(cog_ch)
        .propose(ProposeRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
        })
        .await
        .unwrap()
        .into_inner()
        .proposal
        .unwrap();
    let proposal_digest = verify_proposal(&proposal, &cog_key.verifying_key()).unwrap();
    let proposal_clock = proposal.logical_clock.as_ref().unwrap();
    let coordinator_clock =
        advance_logical_clock(None, Some(proposal_clock), "runtime-coordinator");

    let ver_ch = connect_mtls_channel(
        &format!("https://{ver_addr}"),
        "verifier.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut ver_client = FormalVerificationServiceClient::new(ver_ch);

    let vote = ver_client
        .propose_verdict(ProposeVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 1,
            intent: Some(intent),
            proposal: Some(proposal),
            coordinator_clock: Some(coordinator_clock.clone()),
        })
        .await
        .unwrap()
        .into_inner()
        .vote
        .expect("PrepareVote deve ser retornado");
    let vote_clock = vote.logical_clock.as_ref().unwrap();
    let commit_clock = advance_logical_clock(Some(vote_clock), Some(&coordinator_clock), "commit");

    let mut cert = CommitCertificate {
        protocol_version: PROTOCOL_VERSION.into(),
        round: 1,
        intent_digest: intent_digest.to_vec(),
        proposal_digest: proposal_digest.to_vec(),
        quorum_threshold: 1,
        total_verifiers: 1,
        commit_clock: Some(commit_clock),
        votes: vec![vote],
        canonical_digest: vec![],
        workload_identity: Some(trusted_workload),
    };
    cert.canonical_digest = canonical_commit_certificate_digest(&cert).to_vec();

    // Primeiro commit deve ser aceito e consumir a rodada preparada em modo one-shot.
    let first_resp = ver_client
        .commit_verdict(CommitVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            certificate: Some(cert.clone()),
        })
        .await
        .expect("primeiro commit_verdict com CommitCertificate válido deve ser aceito")
        .into_inner();
    let verdict = first_resp
        .verdict
        .expect("FormalVerdict deve ser retornado no primeiro commit");
    verify_verdict(&verdict, &ver_key.verifying_key()).unwrap();
    assert!(verdict.approved);
    assert_eq!(verdict.verdict_code, AgiVerdictCode::Ok as i32);

    // Replay imediato do mesmo CommitCertificate deve falhar fechado com FailedPrecondition.
    let replay_err = ver_client
        .commit_verdict(CommitVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            certificate: Some(cert),
        })
        .await
        .expect_err("replay do mesmo CommitCertificate deve ser rejeitado fail-closed");
    assert_eq!(replay_err.code(), tonic::Code::FailedPrecondition);
    assert!(
        replay_err.message().contains("FAIL_CLOSED:")
            && replay_err.message().contains("no prepared vote"),
        "replay deve falhar fechado com FAIL_CLOSED e ausência de rodada preparada, obtido: {}",
        replay_err.message()
    );
}

#[tokio::test]
async fn commit_verdict_consumes_prepared_round_and_bounds_cache_fail_closed() {
    let pki = TestPki::new();
    let cog_tls = pki.issue("cognition.arkhe.local");
    let ver_tls = pki.issue("verifier.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");

    let gateway_key = SigningKey::from_bytes(&[95u8; 32]);
    let cog_key = SigningKey::from_bytes(&[96u8; 32]);
    let ver_key = SigningKey::from_bytes(&[97u8; 32]);

    let trusted_workload = WorkloadIdentityBinding {
        workload_id: "arkhe-verifier:bounded-replay-test".into(),
        binary_sha256: vec![0x71; 32],
        trusted_base_manifest_digest: vec![0x82; 32],
        compiler_version: "rustc-1.100.1".into(),
    };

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
        ver_key.clone(),
        gateway_key.verifying_key(),
        cog_key.verifying_key(),
        vec!["runtime.arkhe.local".into()],
        LeanVerifierBackend::ConstitutionalFixedPoint,
    )
    .with_trusted_workloads(vec![trusted_workload.clone()])
    .with_max_prepared_rounds(2);
    assert_eq!(ver_svc.max_prepared_rounds(), 2);
    tokio::spawn(async move {
        Server::builder()
            .tls_config(ver_tls.server_tls_config())
            .unwrap()
            .add_service(FormalVerificationServiceServer::new(ver_svc))
            .serve_with_incoming(TcpListenerStream::new(ver_listener))
            .await
            .unwrap();
    });

    let mut intent = WorkIntent {
        protocol_version: PROTOCOL_VERSION.into(),
        requested_by: "operator@arkhe".into(),
        intent_type: "Simulate".into(),
        target_digest: vec![4u8; 32],
        parameters_digest: vec![5u8; 32],
        context_refs: vec![],
        request_identity: vec![6u8; 32],
        claimed_created_at: 1_735_000_500,
        prompt: "Verify one-shot commit consumption and bounded prepared round cache.".into(),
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
        phi_c: None,
        declared_effect: None,
    };
    let intent_digest = sign_work_intent(&mut intent, &gateway_key);

    let cog_ch = connect_mtls_channel(
        &format!("https://{cog_addr}"),
        "cognition.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let proposal = CognitionServiceClient::new(cog_ch)
        .propose(ProposeRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
        })
        .await
        .unwrap()
        .into_inner()
        .proposal
        .unwrap();
    let proposal_digest = verify_proposal(&proposal, &cog_key.verifying_key()).unwrap();
    let proposal_clock = proposal.logical_clock.as_ref().unwrap();
    let coordinator_clock =
        advance_logical_clock(None, Some(proposal_clock), "runtime-coordinator");

    let ver_ch = connect_mtls_channel(
        &format!("https://{ver_addr}"),
        "verifier.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut ver_client = FormalVerificationServiceClient::new(ver_ch);

    let build_cert = |round: u64, vote: arkhe_federation_proto::PrepareVote| {
        let vote_clock = vote.logical_clock.clone().unwrap();
        let commit_clock =
            advance_logical_clock(Some(&vote_clock), Some(&coordinator_clock), "commit");
        let mut cert = CommitCertificate {
            protocol_version: PROTOCOL_VERSION.into(),
            round,
            intent_digest: intent_digest.to_vec(),
            proposal_digest: proposal_digest.to_vec(),
            quorum_threshold: 1,
            total_verifiers: 1,
            commit_clock: Some(commit_clock),
            votes: vec![vote],
            canonical_digest: vec![],
            workload_identity: Some(trusted_workload.clone()),
        };
        cert.canonical_digest = canonical_commit_certificate_digest(&cert).to_vec();
        cert
    };

    // Prepara a rodada 1 e verifica que sobrescrita silenciosa antes do commit também falha fechado.
    let vote_r1 = ver_client
        .propose_verdict(ProposeVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 1,
            intent: Some(intent.clone()),
            proposal: Some(proposal.clone()),
            coordinator_clock: Some(coordinator_clock.clone()),
        })
        .await
        .unwrap()
        .into_inner()
        .vote
        .expect("PrepareVote da rodada 1 deve ser retornado");
    let dup_prepared_err = ver_client
        .propose_verdict(ProposeVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 1,
            intent: Some(intent.clone()),
            proposal: Some(proposal.clone()),
            coordinator_clock: Some(coordinator_clock.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(dup_prepared_err.code(), tonic::Code::AlreadyExists);
    assert!(dup_prepared_err
        .message()
        .contains("FAIL_CLOSED: round already prepared or committed"));

    // (a) Primeiro commit_verdict da rodada 1 é aceito; segundo com o mesmo CommitCertificate falha fechado.
    let cert_r1 = build_cert(1, vote_r1);
    let commit_r1 = ver_client
        .commit_verdict(CommitVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            certificate: Some(cert_r1.clone()),
        })
        .await
        .expect("primeiro commit_verdict da rodada 1 deve ser aceito")
        .into_inner();
    let verdict_r1 = commit_r1.verdict.expect("FormalVerdict deve ser retornado");
    verify_verdict(&verdict_r1, &ver_key.verifying_key()).unwrap();
    assert!(verdict_r1.approved);

    let replay_err = ver_client
        .commit_verdict(CommitVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            certificate: Some(cert_r1),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(
            replay_err.code(),
            tonic::Code::AlreadyExists | tonic::Code::FailedPrecondition
        ),
        "replay de CommitCertificate deve falhar fechado com AlreadyExists/FailedPrecondition, obtido: {:?}",
        replay_err
    );
    assert!(replay_err.message().contains("FAIL_CLOSED:"));

    // (b) Re-envio de propose_verdict para a mesma chave já comitada falha fechado.
    let repropose_err = ver_client
        .propose_verdict(ProposeVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 1,
            intent: Some(intent.clone()),
            proposal: Some(proposal.clone()),
            coordinator_clock: Some(coordinator_clock.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(repropose_err.code(), tonic::Code::AlreadyExists);
    assert!(repropose_err
        .message()
        .contains("FAIL_CLOSED: round already prepared or committed"));

    // (c) Exceder max_prepared_rounds (C = 2) com 3 propostas distintas (rodadas 2, 3 e 4)
    // evicta a rodada mais antiga (rodada 2) e mantém apenas as 2 mais recentes (3 e 4).
    let vote_r2 = ver_client
        .propose_verdict(ProposeVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 2,
            intent: Some(intent.clone()),
            proposal: Some(proposal.clone()),
            coordinator_clock: Some(coordinator_clock.clone()),
        })
        .await
        .unwrap()
        .into_inner()
        .vote
        .unwrap();
    let vote_r3 = ver_client
        .propose_verdict(ProposeVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 3,
            intent: Some(intent.clone()),
            proposal: Some(proposal.clone()),
            coordinator_clock: Some(coordinator_clock.clone()),
        })
        .await
        .unwrap()
        .into_inner()
        .vote
        .unwrap();
    let vote_r4 = ver_client
        .propose_verdict(ProposeVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 4,
            intent: Some(intent),
            proposal: Some(proposal),
            coordinator_clock: Some(coordinator_clock.clone()),
        })
        .await
        .unwrap()
        .into_inner()
        .vote
        .unwrap();

    // Rodada 2 foi evictada ao inserir a rodada 4 -> commit_verdict deve falhar fechado.
    let evicted_err = ver_client
        .commit_verdict(CommitVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            certificate: Some(build_cert(2, vote_r2)),
        })
        .await
        .unwrap_err();
    assert_eq!(evicted_err.code(), tonic::Code::FailedPrecondition);
    assert!(
        evicted_err
            .message()
            .contains("FAIL_CLOSED: verifier has no prepared vote for CommitCertificate round"),
        "rodada mais antiga evictada deve falhar fechado, obtido: {}",
        evicted_err.message()
    );

    // Controle positivo: rodadas 3 e 4 permanecem válidas no cache limitado e podem ser comitadas.
    let commit_r3 = ver_client
        .commit_verdict(CommitVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            certificate: Some(build_cert(3, vote_r3)),
        })
        .await
        .expect("rodada 3 deve permanecer no cache limitado")
        .into_inner();
    assert!(commit_r3.verdict.unwrap().approved);

    let commit_r4 = ver_client
        .commit_verdict(CommitVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            certificate: Some(build_cert(4, vote_r4)),
        })
        .await
        .expect("rodada 4 deve permanecer no cache limitado")
        .into_inner();
    assert!(commit_r4.verdict.unwrap().approved);
}

#[tokio::test]
async fn work_intent_constitutional_signals_tampering_rejected_fail_closed() {
    use arkhe_federation_proto::{verify_work_intent, ContractError};

    let pki = TestPki::new();
    let cog_tls = pki.issue("cognition.arkhe.local");
    let ver_tls = pki.issue("verifier.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");

    let gateway_key = SigningKey::from_bytes(&[80u8; 32]);
    let cog_key = SigningKey::from_bytes(&[81u8; 32]);
    let ver_key = SigningKey::from_bytes(&[82u8; 32]);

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

    let mut intent = WorkIntent {
        protocol_version: PROTOCOL_VERSION.into(),
        requested_by: "operator@arkhe".into(),
        intent_type: "Simulate".into(),
        target_digest: vec![1u8; 32],
        parameters_digest: vec![2u8; 32],
        context_refs: vec![],
        request_identity: vec![3u8; 32],
        claimed_created_at: 1_735_000_600,
        prompt: "Prepare governed release with constitutional signals.".into(),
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
        phi_c: Some(0.85),
        declared_effect: Some("prepare_release".into()),
    };
    let intent_digest = sign_work_intent(&mut intent, &gateway_key);
    assert_eq!(
        verify_work_intent(&intent, &gateway_key.verifying_key()).unwrap(),
        intent_digest
    );

    let cog_ch = connect_mtls_channel(
        &format!("https://{cog_addr}"),
        "cognition.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut cog_client = CognitionServiceClient::new(cog_ch);

    let ver_ch = connect_mtls_channel(
        &format!("https://{ver_addr}"),
        "verifier.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut ver_client = FormalVerificationServiceClient::new(ver_ch);

    // 1. Controle positivo: WorkIntent assinado com phi_c + declared_effect é aceito por Cognition e Verifier.
    let proposal = cog_client
        .propose(ProposeRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
        })
        .await
        .expect("CognitionGrpcService::propose deve aceitar WorkIntent assinado com phi_c/declared_effect")
        .into_inner()
        .proposal
        .unwrap();
    verify_proposal(&proposal, &cog_key.verifying_key()).unwrap();

    let proposal_clock = proposal.logical_clock.as_ref().unwrap();
    let coordinator_clock =
        advance_logical_clock(None, Some(proposal_clock), "runtime-coordinator");
    let vote = ver_client
        .propose_verdict(ProposeVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 1,
            intent: Some(intent.clone()),
            proposal: Some(proposal.clone()),
            coordinator_clock: Some(coordinator_clock.clone()),
        })
        .await
        .expect("FormalVerificationGrpcService::propose_verdict deve aceitar WorkIntent assinado com phi_c/declared_effect")
        .into_inner()
        .vote
        .unwrap();
    verify_prepare_vote(&vote, &ver_key.verifying_key()).unwrap();
    assert!(vote.approved);

    // 2. Fail-closed: adulterar phi_c ou declared_effect invalida o digest BLAKE3 e rejeita em ambos os serviços.
    let mut tampered_phi = intent.clone();
    tampered_phi.phi_c = Some(0.95);
    assert!(matches!(
        verify_work_intent(&tampered_phi, &gateway_key.verifying_key()),
        Err(ContractError::DigestMismatch { kind: "WorkIntent" })
    ));

    let mut tampered_effect = intent.clone();
    tampered_effect.declared_effect = Some("bypass_constitution".into());
    assert!(matches!(
        verify_work_intent(&tampered_effect, &gateway_key.verifying_key()),
        Err(ContractError::DigestMismatch { kind: "WorkIntent" })
    ));

    for (label, tampered_intent) in [
        ("phi_c", tampered_phi),
        ("declared_effect", tampered_effect),
    ] {
        let cog_err = cog_client
            .propose(ProposeRequest {
                protocol_version: PROTOCOL_VERSION.into(),
                intent: Some(tampered_intent.clone()),
            })
            .await
            .unwrap_err();
        assert_eq!(
            cog_err.code(),
            tonic::Code::PermissionDenied,
            "CognitionGrpcService::propose deve rejeitar adulteração de {label}"
        );
        assert!(
            cog_err
                .message()
                .contains("canonical BLAKE3 digest mismatch for WorkIntent"),
            "mensagem de erro inesperada em CognitionGrpcService::propose para {label}: {}",
            cog_err.message()
        );

        let ver_err = ver_client
            .propose_verdict(ProposeVerdictRequest {
                protocol_version: PROTOCOL_VERSION.into(),
                round: 2,
                intent: Some(tampered_intent),
                proposal: Some(proposal.clone()),
                coordinator_clock: Some(coordinator_clock.clone()),
            })
            .await
            .unwrap_err();
        assert_eq!(
            ver_err.code(),
            tonic::Code::PermissionDenied,
            "FormalVerificationGrpcService::propose_verdict deve rejeitar adulteração de {label}"
        );
        assert!(
            ver_err
                .message()
                .contains("canonical BLAKE3 digest mismatch for WorkIntent"),
            "mensagem de erro inesperada em FormalVerificationGrpcService::propose_verdict para {label}: {}",
            ver_err.message()
        );
    }
}

#[tokio::test]
async fn test_l10_quarantine_persists_across_leaf_service_restart_and_rejects_stale_order() {
    use arkhe_federation_proto::{
        sign_quarantine_order, verify_quarantine_ack, FederationQuarantineServiceClient,
        FederationQuarantineServiceServer, NetworkQuarantineOrder, OodHoldState,
    };
    use arkhe_federation_services::{
        FederationQuarantineGrpcService, L10QuarantineState, ARKHE_QUARANTINE_STATE_PATH,
    };
    use chrono::Utc;

    assert_eq!(ARKHE_QUARANTINE_STATE_PATH, "ARKHE_QUARANTINE_STATE_PATH");

    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-l10-persist-restart-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let cog_state_path = tmp_dir.join("cognition_quarantine_state.json");
    let ver_state_path = tmp_dir.join("verifier_quarantine_state.json");
    let anc_state_path = tmp_dir.join("anchor_quarantine_state.json");

    let pki = TestPki::new();
    let cog_tls = pki.issue("cognition.arkhe.local");
    let ver_tls = pki.issue("verifier.arkhe.local");
    let anc_tls = pki.issue("anchor.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");

    let gateway_key = SigningKey::from_bytes(&[80u8; 32]);
    let cog_key = SigningKey::from_bytes(&[81u8; 32]);
    let ver_key = SigningKey::from_bytes(&[82u8; 32]);
    let anc_key = SigningKey::from_bytes(&[83u8; 32]);
    let hub_key = SigningKey::from_bytes(&[84u8; 32]);

    // Prepara envelopes válidos para Cognition, Verifier e EvidenceAnchor.
    let mut intent = WorkIntent {
        protocol_version: PROTOCOL_VERSION.into(),
        requested_by: "op-l10-restart".into(),
        intent_type: "plan".into(),
        prompt: "verificar persistencia de quarentena apos reinicio".into(),
        ..Default::default()
    };
    let intent_digest = sign_work_intent(&mut intent, &gateway_key);

    let mut proposal = CognitiveProposal {
        protocol_version: PROTOCOL_VERSION.into(),
        proposal_id: "prop-l10-restart".into(),
        intent_digest: intent_digest.to_vec(),
        plan_steps: vec!["step-1".into()],
        proposed_output: "ok".into(),
        output_digest: blake3::hash(b"ok").as_bytes().to_vec(),
        safety_e6: 920_000,
        utility_e6: 860_000,
        capability_e6: 500_000,
        confidence_bps: 9_100,
        model_id: "arkhe-agi/sentence-planner-v1".into(),
        created_at_unix: Utc::now().timestamp(),
        goal_drift_e6: Some(10_000),
        preference_consistency_e6: Some(920_000),
        meta_train_loss_e6: Some(100_000),
        meta_eval_loss_e6: Some(140_000),
        causal_intervention_error_e6: Some(10_000),
        ..Default::default()
    };
    let proposal_digest = sign_proposal(&mut proposal, &cog_key);

    let mut envelope = EvidenceEnvelope {
        protocol_version: PROTOCOL_VERSION.into(),
        record_hash: vec![0xaa; 32],
        kind: "work-authorization".into(),
        subject_digest: intent_digest.to_vec(),
        payload_digest: proposal_digest.to_vec(),
        policy_digest: vec![0xbb; 32],
        causal_parents: vec![vec![0x11; 32]],
        tenant_id: "tenant-l10-restart".into(),
        ..Default::default()
    };
    sign_evidence(&mut envelope, &hub_key);

    let mut receipt = ExecutionReceipt {
        protocol_version: PROTOCOL_VERSION.into(),
        receipt_id: "rcpt-l10-restart".into(),
        intent_digest: intent_digest.to_vec(),
        proposal_digest: proposal_digest.to_vec(),
        verdict_digest: vec![0x11; 32],
        status: "EXECUTED".into(),
        ..Default::default()
    };
    sign_receipt(&mut receipt, &hub_key);

    let now = Utc::now().timestamp();
    let mut active_order = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-persist-002".into(),
        issuer_hub_id: "hub-coord-a".into(),
        region_id: "sa-east-1".into(),
        reason: "emergent_coherence_breach_persisted".into(),
        coherence_score_e6: 970_000,
        threshold_e6: 850_000,
        issued_at_unix: now,
        expires_at_unix: now + 3_600,
        ood_hold_state: OodHoldState::Quarantined as i32,
        ..Default::default()
    };
    sign_quarantine_order(&mut active_order, &hub_key);

    // Fase 1: sobe os 3 serviços folha com state_path, aplica a ordem via PropagateQuarantine e derruba.
    {
        let cog_q = Arc::new(
            L10QuarantineState::new(
                "cognition-node-restart".into(),
                "sa-east-1".into(),
                cog_key.clone(),
                vec![hub_key.verifying_key()],
            )
            .unwrap()
            .with_state_path(cog_state_path.clone())
            .unwrap(),
        );
        let ver_q = Arc::new(
            L10QuarantineState::new(
                "verifier-node-restart".into(),
                "sa-east-1".into(),
                ver_key.clone(),
                vec![hub_key.verifying_key()],
            )
            .unwrap()
            .with_state_path(ver_state_path.clone())
            .unwrap(),
        );
        let anc_q = Arc::new(
            L10QuarantineState::new(
                "anchor-node-restart".into(),
                "sa-east-1".into(),
                anc_key.clone(),
                vec![hub_key.verifying_key()],
            )
            .unwrap()
            .with_state_path(anc_state_path.clone())
            .unwrap(),
        );

        let cog_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cog_addr = cog_listener.local_addr().unwrap();
        let cog_handle = tokio::spawn({
            let tls = cog_tls.server_tls_config();
            let q = Arc::clone(&cog_q);
            async move {
                let q_svc =
                    FederationQuarantineGrpcService::new(q, vec!["runtime.arkhe.local".into()]);
                let _ = Server::builder()
                    .tls_config(tls)
                    .unwrap()
                    .add_service(FederationQuarantineServiceServer::new(q_svc))
                    .serve_with_incoming(TcpListenerStream::new(cog_listener))
                    .await;
            }
        });

        let ver_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ver_addr = ver_listener.local_addr().unwrap();
        let ver_handle = tokio::spawn({
            let tls = ver_tls.server_tls_config();
            let q = Arc::clone(&ver_q);
            async move {
                let q_svc =
                    FederationQuarantineGrpcService::new(q, vec!["runtime.arkhe.local".into()]);
                let _ = Server::builder()
                    .tls_config(tls)
                    .unwrap()
                    .add_service(FederationQuarantineServiceServer::new(q_svc))
                    .serve_with_incoming(TcpListenerStream::new(ver_listener))
                    .await;
            }
        });

        let anc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let anc_addr = anc_listener.local_addr().unwrap();
        let anc_handle = tokio::spawn({
            let tls = anc_tls.server_tls_config();
            let q = Arc::clone(&anc_q);
            async move {
                let q_svc =
                    FederationQuarantineGrpcService::new(q, vec!["runtime.arkhe.local".into()]);
                let _ = Server::builder()
                    .tls_config(tls)
                    .unwrap()
                    .add_service(FederationQuarantineServiceServer::new(q_svc))
                    .serve_with_incoming(TcpListenerStream::new(anc_listener))
                    .await;
            }
        });

        for (addr, domain, expected_vk) in [
            (cog_addr, "cognition.arkhe.local", cog_key.verifying_key()),
            (ver_addr, "verifier.arkhe.local", ver_key.verifying_key()),
            (anc_addr, "anchor.arkhe.local", anc_key.verifying_key()),
        ] {
            let ch = connect_mtls_channel(
                &format!("https://{addr}"),
                domain,
                &rt_tls,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            let ack = FederationQuarantineServiceClient::new(ch)
                .propagate_quarantine(active_order.clone())
                .await
                .expect("ordem assinada válida deve ser aceita e persistida")
                .into_inner();
            assert!(ack.quarantine_active);
            assert_eq!(ack.order_id, "q-persist-002");
            verify_quarantine_ack(&ack, &expected_vk).unwrap();
        }

        // Derruba os servidores originais para simular reinício dos processos folha.
        cog_handle.abort();
        ver_handle.abort();
        anc_handle.abort();
    }

    // Fase 2: recria L10QuarantineState apontando para o mesmo state_path em cada serviço folha.
    let restarted_cog_q = Arc::new(
        L10QuarantineState::new(
            "cognition-node-restart".into(),
            "sa-east-1".into(),
            cog_key.clone(),
            vec![hub_key.verifying_key()],
        )
        .unwrap()
        .with_state_path(cog_state_path.clone())
        .expect("recarregamento de estado válido no boot deve suceder"),
    );
    let restarted_ver_q = Arc::new(
        L10QuarantineState::new(
            "verifier-node-restart".into(),
            "sa-east-1".into(),
            ver_key.clone(),
            vec![hub_key.verifying_key()],
        )
        .unwrap()
        .with_state_path(ver_state_path.clone())
        .expect("recarregamento de estado válido no boot deve suceder"),
    );
    let restarted_anc_q = Arc::new(
        L10QuarantineState::new(
            "anchor-node-restart".into(),
            "sa-east-1".into(),
            anc_key.clone(),
            vec![hub_key.verifying_key()],
        )
        .unwrap()
        .with_state_path(anc_state_path.clone())
        .expect("recarregamento de estado válido no boot deve suceder"),
    );

    assert!(
        restarted_cog_q.is_quarantined(),
        "Cognition deve permanecer em quarentena após reinício"
    );
    assert!(
        restarted_ver_q.is_quarantined(),
        "FormalVerification deve permanecer em quarentena após reinício"
    );
    assert!(
        restarted_anc_q.is_quarantined(),
        "EvidenceAnchor deve permanecer em quarentena após reinício"
    );

    // Sobe os 3 serviços folha recriados e verifica bloqueio via gRPC.
    let cog_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cog_addr = cog_listener.local_addr().unwrap();
    let cog_svc = CognitionGrpcService::new(
        cog_key.clone(),
        gateway_key.verifying_key(),
        vec!["runtime.arkhe.local".into()],
    )
    .with_quarantine_state(Some(Arc::clone(&restarted_cog_q)));
    let cog_q_svc = FederationQuarantineGrpcService::new(
        Arc::clone(&restarted_cog_q),
        vec!["runtime.arkhe.local".into()],
    );
    let cog_restart_handle = tokio::spawn(async move {
        let _ = Server::builder()
            .tls_config(cog_tls.server_tls_config())
            .unwrap()
            .add_service(CognitionServiceServer::new(cog_svc))
            .add_service(FederationQuarantineServiceServer::new(cog_q_svc))
            .serve_with_incoming(TcpListenerStream::new(cog_listener))
            .await;
    });

    let ver_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ver_addr = ver_listener.local_addr().unwrap();
    let ver_svc = FormalVerificationGrpcService::new(
        ver_key.clone(),
        gateway_key.verifying_key(),
        cog_key.verifying_key(),
        vec!["runtime.arkhe.local".into()],
        LeanVerifierBackend::ConstitutionalFixedPoint,
    )
    .with_quarantine_state(Some(Arc::clone(&restarted_ver_q)));
    let ver_restart_handle = tokio::spawn(async move {
        let _ = Server::builder()
            .tls_config(ver_tls.server_tls_config())
            .unwrap()
            .add_service(FormalVerificationServiceServer::new(ver_svc))
            .serve_with_incoming(TcpListenerStream::new(ver_listener))
            .await;
    });

    let anc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let anc_addr = anc_listener.local_addr().unwrap();
    let anc_svc = EvidenceAnchorGrpcService::try_new(
        anc_key.clone(),
        vec![hub_key.verifying_key()],
        1,
        vec!["runtime.arkhe.local".into()],
        Arc::new(LocalDevSimulatorClient::new()),
    )
    .unwrap()
    .with_quarantine_state(Some(Arc::clone(&restarted_anc_q)));
    let anc_restart_handle = tokio::spawn(async move {
        let _ = Server::builder()
            .tls_config(anc_tls.server_tls_config())
            .unwrap()
            .add_service(EvidenceAnchorServiceServer::new(anc_svc))
            .serve_with_incoming(TcpListenerStream::new(anc_listener))
            .await;
    });

    let cog_ch = connect_mtls_channel(
        &format!("https://{cog_addr}"),
        "cognition.arkhe.local",
        &rt_tls,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let ver_ch = connect_mtls_channel(
        &format!("https://{ver_addr}"),
        "verifier.arkhe.local",
        &rt_tls,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let anc_ch = connect_mtls_channel(
        &format!("https://{anc_addr}"),
        "anchor.arkhe.local",
        &rt_tls,
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    // (a) Propose / VerifyProposal / AnchorReceipt continuam retornando FailedPrecondition (NETWORK_QUARANTINED).
    let cog_err = CognitionServiceClient::new(cog_ch.clone())
        .propose(ProposeRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(cog_err.code(), tonic::Code::FailedPrecondition);
    assert!(
        cog_err.message().contains("NETWORK_QUARANTINED"),
        "mensagem inesperada em Propose após reinício: {}",
        cog_err.message()
    );

    let ver_err = FormalVerificationServiceClient::new(ver_ch)
        .verify_proposal(VerifyProposalRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent),
            proposal: Some(proposal),
        })
        .await
        .unwrap_err();
    assert_eq!(ver_err.code(), tonic::Code::FailedPrecondition);
    assert!(
        ver_err.message().contains("NETWORK_QUARANTINED"),
        "mensagem inesperada em VerifyProposal após reinício: {}",
        ver_err.message()
    );

    let anc_err = EvidenceAnchorServiceClient::new(anc_ch)
        .anchor_receipt(AnchorReceiptRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            envelope: Some(envelope),
            receipt: Some(receipt),
            attestations: Vec::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(anc_err.code(), tonic::Code::FailedPrecondition);
    assert!(
        anc_err.message().contains("NETWORK_QUARANTINED"),
        "mensagem inesperada em AnchorReceipt após reinício: {}",
        anc_err.message()
    );

    // (b) Ordem mais antiga assinada (downgrade) NÃO sobrescreve a ordem ativa.
    let mut stale_issued_order = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-persist-001-stale".into(),
        issuer_hub_id: "hub-coord-a".into(),
        region_id: "sa-east-1".into(),
        reason: "stale_downgrade_attempt".into(),
        coherence_score_e6: 900_000,
        threshold_e6: 850_000,
        issued_at_unix: now - 60,
        expires_at_unix: now + 3_540,
        ood_hold_state: OodHoldState::Quarantined as i32,
        ..Default::default()
    };
    sign_quarantine_order(&mut stale_issued_order, &hub_key);
    let stale_err = FederationQuarantineServiceClient::new(cog_ch.clone())
        .propagate_quarantine(stale_issued_order)
        .await
        .unwrap_err();
    assert_eq!(stale_err.code(), tonic::Code::FailedPrecondition);
    assert_eq!(
        restarted_cog_q.active_order().map(|o| o.order_id),
        Some("q-persist-002".to_string()),
        "ordem mais antiga não pode sobrescrever a ordem ativa"
    );

    // Mesmo issued_at_unix mas expires_at_unix menor também deve ser rejeitado.
    let mut stale_expires_order = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-persist-002-shorter".into(),
        issuer_hub_id: "hub-coord-a".into(),
        region_id: "sa-east-1".into(),
        reason: "shorter_expiry_downgrade".into(),
        coherence_score_e6: 900_000,
        threshold_e6: 850_000,
        issued_at_unix: now,
        expires_at_unix: now + 1_800,
        ood_hold_state: OodHoldState::Quarantined as i32,
        ..Default::default()
    };
    sign_quarantine_order(&mut stale_expires_order, &hub_key);
    let shorter_err = FederationQuarantineServiceClient::new(cog_ch)
        .propagate_quarantine(stale_expires_order)
        .await
        .unwrap_err();
    assert_eq!(shorter_err.code(), tonic::Code::FailedPrecondition);
    assert_eq!(
        restarted_cog_q.active_order().map(|o| o.order_id),
        Some("q-persist-002".to_string())
    );

    cog_restart_handle.abort();
    ver_restart_handle.abort();
    anc_restart_handle.abort();

    // (c) Arquivo de estado corrompido ou adulterado impede o boot em modo fail-closed.
    std::fs::write(&cog_state_path, "{corrupted-json").unwrap();
    let corrupt_err = L10QuarantineState::new(
        "cognition-node-corrupt".into(),
        "sa-east-1".into(),
        cog_key.clone(),
        vec![hub_key.verifying_key()],
    )
    .unwrap()
    .with_state_path(cog_state_path.clone())
    .expect_err("arquivo de estado corrompido deve falhar fechado no boot");
    assert!(
        corrupt_err.contains("FAIL_CLOSED:"),
        "erro esperado com FAIL_CLOSED:, obtido: {corrupt_err}"
    );

    // Adulteração de assinatura no JSON persistido também deve falhar fechado no boot.
    let valid_json = std::fs::read_to_string(&ver_state_path).unwrap();
    let tampered_json = valid_json.replace("q-persist-002", "q-tampered-999");
    assert_ne!(valid_json, tampered_json);
    std::fs::write(&ver_state_path, tampered_json).unwrap();
    let tampered_err = L10QuarantineState::new(
        "verifier-node-tampered".into(),
        "sa-east-1".into(),
        ver_key,
        vec![hub_key.verifying_key()],
    )
    .unwrap()
    .with_state_path(ver_state_path)
    .expect_err("arquivo de estado com assinatura adulterada deve falhar fechado no boot");
    assert!(
        tampered_err.contains("FAIL_CLOSED:"),
        "erro esperado com FAIL_CLOSED:, obtido: {tampered_err}"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_l10_quarantine_rehydrates_from_audit_log_on_restart() {
    use arkhe_federation_proto::{
        sign_quarantine_order, verify_correlated_audit_record, verify_quarantine_ack,
        FederationQuarantineServiceClient, FederationQuarantineServiceServer,
        NetworkQuarantineOrder, OodHoldState,
    };
    use arkhe_federation_services::quarantine::{
        read_correlated_audit_entries, read_correlated_audit_log,
    };
    use arkhe_federation_services::{FederationQuarantineGrpcService, L10QuarantineState};
    use chrono::Utc;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvVarGuard {
        keys: &'static [&'static str],
    }
    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            for key in self.keys {
                std::env::remove_var(key);
            }
        }
    }

    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-l10-rehydrate-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let audit_path = tmp_dir.join("cognition_correlated_audit.ndjson");

    let pki = TestPki::new();
    let cog_tls = pki.issue("cognition.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");

    let gateway_key = SigningKey::from_bytes(&[90u8; 32]);
    let cog_key = SigningKey::from_bytes(&[91u8; 32]);
    let hub_key = SigningKey::from_bytes(&[92u8; 32]);
    let hub_vk_hex = hex::encode(hub_key.verifying_key().to_bytes());

    let env_keys: &'static [&'static str] = &[
        "ARKHE_TRUSTED_QUARANTINE_KEYS_HEX",
        "ARKHE_CORRELATED_AUDIT_PATH",
        "ARKHE_NODE_ID",
        "ARKHE_REGION_ID",
    ];

    let boot_state_from_env = || {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvVarGuard { keys: env_keys };
        std::env::set_var("ARKHE_TRUSTED_QUARANTINE_KEYS_HEX", &hub_vk_hex);
        std::env::set_var(
            "ARKHE_CORRELATED_AUDIT_PATH",
            audit_path.to_str().expect("utf8 temp path"),
        );
        std::env::set_var("ARKHE_NODE_ID", "cognition-leaf-restart-1");
        std::env::set_var("ARKHE_REGION_ID", "sa-east-1");
        L10QuarantineState::from_env("cognition-default", cog_key.clone())
            .expect("from_env deve carregar configuração L10 válida")
            .expect("from_env deve retornar Some(L10QuarantineState)")
    };

    // 1. Primeiro boot do nó folha via from_env com ARKHE_CORRELATED_AUDIT_PATH.
    let initial_q = boot_state_from_env();
    assert!(!initial_q.is_quarantined());

    let (shutdown_tx_1, shutdown_rx_1) = tokio::sync::oneshot::channel::<()>();
    let listener_1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_1 = listener_1.local_addr().unwrap();
    let cog_svc_1 = CognitionGrpcService::new(
        cog_key.clone(),
        gateway_key.verifying_key(),
        vec!["runtime.arkhe.local".into()],
    )
    .with_quarantine_state(Some(Arc::clone(&initial_q)));
    let q_svc_1 = FederationQuarantineGrpcService::new(
        Arc::clone(&initial_q),
        vec!["runtime.arkhe.local".into()],
    );
    let tls_1 = cog_tls.server_tls_config();
    let server_1 = tokio::spawn(async move {
        Server::builder()
            .tls_config(tls_1)
            .unwrap()
            .add_service(CognitionServiceServer::new(cog_svc_1))
            .add_service(FederationQuarantineServiceServer::new(q_svc_1))
            .serve_with_incoming_shutdown(TcpListenerStream::new(listener_1), async {
                let _ = shutdown_rx_1.await;
            })
            .await
            .unwrap();
    });

    let ch_1 = connect_mtls_channel(
        &format!("https://{addr_1}"),
        "cognition.arkhe.local",
        &rt_tls,
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    let mut intent = WorkIntent {
        protocol_version: PROTOCOL_VERSION.into(),
        requested_by: "op-restart-test".into(),
        intent_type: "plan".into(),
        prompt: "verificar reidratacao de quarentena L10".into(),
        ..Default::default()
    };
    sign_work_intent(&mut intent, &gateway_key);

    // Pré-quarentena: RPC normal é aceita.
    let mut cog_client_1 = CognitionServiceClient::new(ch_1.clone());
    let prop_1 = cog_client_1
        .propose(ProposeRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
        })
        .await
        .expect("propose pré-quarentena deve ter sucesso")
        .into_inner()
        .proposal
        .unwrap();
    verify_proposal(&prop_1, &cog_key.verifying_key()).unwrap();

    // Aplica NetworkQuarantineOrder assinada e válida temporalmente.
    let now = Utc::now().timestamp();
    let mut active_order = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-restart-persist-001".into(),
        issuer_hub_id: "hub-coord-sa".into(),
        region_id: "sa-east-1".into(),
        reason: "coherence_breach_persisted".into(),
        coherence_score_e6: 960_000,
        threshold_e6: 850_000,
        issued_at_unix: now,
        expires_at_unix: now + 3_600,
        ood_hold_state: OodHoldState::Quarantined as i32,
        ..Default::default()
    };
    sign_quarantine_order(&mut active_order, &hub_key);

    let ack = FederationQuarantineServiceClient::new(ch_1.clone())
        .propagate_quarantine(active_order.clone())
        .await
        .expect("propagate_quarantine deve aceitar ordem assinada válida")
        .into_inner();
    assert!(ack.quarantine_active);
    assert_eq!(ack.order_id, "q-restart-persist-001");
    verify_quarantine_ack(&ack, &cog_key.verifying_key()).unwrap();

    // Confirma que o evento quarantine_applied gravou a ordem assinada no log NDJSON.
    let entries_before_restart = read_correlated_audit_entries(&audit_path).unwrap();
    let applied_entry = entries_before_restart
        .iter()
        .find(|e| e.record.stage == "quarantine_applied")
        .expect("log NDJSON deve conter registro quarantine_applied");
    let persisted_order = applied_entry
        .quarantine_order
        .as_ref()
        .expect("registro quarantine_applied deve persistir NetworkQuarantineOrder assinada");
    assert_eq!(persisted_order.order_id, active_order.order_id);
    assert_eq!(
        persisted_order.canonical_digest,
        active_order.canonical_digest
    );

    // Simula crash/restart do processo folha descartando servidor e estado em memória.
    let _ = shutdown_tx_1.send(());
    drop(ch_1);
    drop(cog_client_1);
    server_1.await.unwrap();
    drop(initial_q);

    // 2. Reinício do nó folha apontando para o mesmo ARKHE_CORRELATED_AUDIT_PATH.
    let restarted_q = boot_state_from_env();
    assert!(
        restarted_q.is_quarantined(),
        "L10QuarantineState deve reidratar quarentena ativa no boot a partir do log NDJSON"
    );
    assert_eq!(
        restarted_q.active_order().map(|o| o.order_id),
        Some("q-restart-persist-001".to_string()),
        "ordem de quarentena reidratada deve corresponder à última ordem aplicada no log NDJSON"
    );

    let (shutdown_tx_2, shutdown_rx_2) = tokio::sync::oneshot::channel::<()>();
    let listener_2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_2 = listener_2.local_addr().unwrap();
    let cog_svc_2 = CognitionGrpcService::new(
        cog_key.clone(),
        gateway_key.verifying_key(),
        vec!["runtime.arkhe.local".into()],
    )
    .with_quarantine_state(Some(Arc::clone(&restarted_q)));
    let q_svc_2 = FederationQuarantineGrpcService::new(
        Arc::clone(&restarted_q),
        vec!["runtime.arkhe.local".into()],
    );
    let tls_2 = cog_tls.server_tls_config();
    let server_2 = tokio::spawn(async move {
        Server::builder()
            .tls_config(tls_2)
            .unwrap()
            .add_service(CognitionServiceServer::new(cog_svc_2))
            .add_service(FederationQuarantineServiceServer::new(q_svc_2))
            .serve_with_incoming_shutdown(TcpListenerStream::new(listener_2), async {
                let _ = shutdown_rx_2.await;
            })
            .await
            .unwrap();
    });

    let ch_2 = connect_mtls_channel(
        &format!("https://{addr_2}"),
        "cognition.arkhe.local",
        &rt_tls,
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    // Após o reinício, RPCs no nó folha devem ser rejeitadas fail-closed.
    let mut cog_client_2 = CognitionServiceClient::new(ch_2.clone());
    let err_after_restart = cog_client_2
        .propose(ProposeRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent),
        })
        .await
        .unwrap_err();
    assert_eq!(err_after_restart.code(), tonic::Code::FailedPrecondition);
    assert!(
        err_after_restart
            .message()
            .contains("FAIL_CLOSED: NETWORK_QUARANTINED"),
        "erro inesperado após reinício sob quarentena: {}",
        err_after_restart.message()
    );

    // 3. Validação temporal e monotônica no nó reiniciado:
    //    (a) ordem já expirada é rejeitada fail-closed;
    let mut expired_order = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-restart-expired-002".into(),
        issuer_hub_id: "hub-coord-sa".into(),
        region_id: "sa-east-1".into(),
        reason: "expired_order_attempt".into(),
        coherence_score_e6: 970_000,
        threshold_e6: 850_000,
        issued_at_unix: now - 7_200,
        expires_at_unix: now - 60,
        ood_hold_state: OodHoldState::Quarantined as i32,
        ..Default::default()
    };
    sign_quarantine_order(&mut expired_order, &hub_key);
    let expired_err = FederationQuarantineServiceClient::new(ch_2.clone())
        .propagate_quarantine(expired_order)
        .await
        .unwrap_err();
    assert_eq!(expired_err.code(), tonic::Code::FailedPrecondition);

    //    (b) ordem regressiva (expires_at_unix menor que a ordem ativa) é rejeitada fail-closed.
    let mut regressed_order = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-restart-regressed-003".into(),
        issuer_hub_id: "hub-coord-sa".into(),
        region_id: "sa-east-1".into(),
        reason: "shorten_quarantine_attempt".into(),
        coherence_score_e6: 970_000,
        threshold_e6: 850_000,
        issued_at_unix: now + 10,
        expires_at_unix: now + 600,
        ood_hold_state: OodHoldState::Quarantined as i32,
        ..Default::default()
    };
    sign_quarantine_order(&mut regressed_order, &hub_key);
    let regressed_err = FederationQuarantineServiceClient::new(ch_2.clone())
        .propagate_quarantine(regressed_order)
        .await
        .unwrap_err();
    assert_eq!(regressed_err.code(), tonic::Code::FailedPrecondition);
    assert_eq!(
        restarted_q.active_order().map(|o| o.order_id),
        Some("q-restart-persist-001".to_string()),
        "ordem regressiva não pode sobrescrever a quarentena ativa"
    );

    let _ = shutdown_tx_2.send(());
    drop(ch_2);
    drop(cog_client_2);
    server_2.await.unwrap();

    // 4. Integridade contínua da cadeia BLAKE3 + Ed25519 através do reinício.
    let all_records = read_correlated_audit_log(&audit_path).unwrap();
    assert_eq!(all_records.len(), 3);
    assert_eq!(all_records[0].stage, "proposal_emitted");
    assert_eq!(all_records[1].stage, "quarantine_applied");
    assert_eq!(all_records[2].stage, "rejected_quarantined");
    let mut expected_prev = vec![0u8; 32];
    let mut prev_clock = 0u64;
    for rec in &all_records {
        assert_eq!(rec.prev_hash, expected_prev);
        assert!(rec.logical_clock > prev_clock);
        let digest = verify_correlated_audit_record(rec, &cog_key.verifying_key()).unwrap();
        expected_prev = digest.to_vec();
        prev_clock = rec.logical_clock;
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn commit_verdict_and_propose_verdict_fail_closed_on_poisoned_verifier_locks() {
    let pki = TestPki::new();
    let cog_tls = pki.issue("cognition.arkhe.local");
    let ver_tls = pki.issue("verifier.arkhe.local");
    let rt_tls = pki.issue("runtime.arkhe.local");

    let gateway_key = SigningKey::from_bytes(&[140u8; 32]);
    let cog_key = SigningKey::from_bytes(&[141u8; 32]);
    let ver_key = SigningKey::from_bytes(&[142u8; 32]);

    let trusted_workload = WorkloadIdentityBinding {
        workload_id: "arkhe-verifier:poison-latch-test".into(),
        binary_sha256: vec![0x51; 32],
        trusted_base_manifest_digest: vec![0x52; 32],
        compiler_version: "rustc-1.100.1".into(),
    };

    // Inicia servidor de cognição para emitir proposta assinada válida.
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

    let mut intent = WorkIntent {
        protocol_version: PROTOCOL_VERSION.into(),
        requested_by: "operator@arkhe".into(),
        intent_type: "Simulate".into(),
        target_digest: vec![0x61; 32],
        parameters_digest: vec![0x62; 32],
        context_refs: vec![],
        request_identity: vec![0x63; 32],
        claimed_created_at: 1_735_001_000,
        prompt: "Verify fail-closed latch on poisoned verifier mutexes.".into(),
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
        phi_c: None,
        declared_effect: None,
    };
    let intent_digest = sign_work_intent(&mut intent, &gateway_key);

    let cog_ch = connect_mtls_channel(
        &format!("https://{cog_addr}"),
        "cognition.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let proposal = CognitionServiceClient::new(cog_ch)
        .propose(ProposeRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
        })
        .await
        .unwrap()
        .into_inner()
        .proposal
        .unwrap();
    let proposal_digest = verify_proposal(&proposal, &cog_key.verifying_key()).unwrap();
    let proposal_clock = proposal.logical_clock.as_ref().unwrap();
    let coordinator_clock =
        advance_logical_clock(None, Some(proposal_clock), "runtime-coordinator");

    let build_cert = |round: u64, vote: arkhe_federation_proto::PrepareVote| {
        let vote_clock = vote.logical_clock.clone().unwrap();
        let commit_clock =
            advance_logical_clock(Some(&vote_clock), Some(&coordinator_clock), "commit");
        let mut cert = CommitCertificate {
            protocol_version: PROTOCOL_VERSION.into(),
            round,
            intent_digest: intent_digest.to_vec(),
            proposal_digest: proposal_digest.to_vec(),
            quorum_threshold: 1,
            total_verifiers: 1,
            commit_clock: Some(commit_clock),
            votes: vec![vote],
            canonical_digest: vec![],
            workload_identity: Some(trusted_workload.clone()),
        };
        cert.canonical_digest = canonical_commit_certificate_digest(&cert).to_vec();
        cert
    };

    const EXPECTED_LATCH_MSG: &str = "FAIL_CLOSED: verifier instance latched after lock poison";

    // Cenário 1: `prepared_rounds` envenenado após `propose_verdict` -> `commit_verdict` falha
    // fechado com `Internal`, aciona o latch e bloqueia todas as RPCs subsequentes em O(1).
    let ver_listener_1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ver_addr_1 = ver_listener_1.local_addr().unwrap();
    let ver_svc_1 = Arc::new(
        FormalVerificationGrpcService::new(
            ver_key.clone(),
            gateway_key.verifying_key(),
            cog_key.verifying_key(),
            vec!["runtime.arkhe.local".into()],
            LeanVerifierBackend::ConstitutionalFixedPoint,
        )
        .with_trusted_workloads(vec![trusted_workload.clone()]),
    );
    let ver_svc_1_server = Arc::clone(&ver_svc_1);
    let ver_tls_1 = ver_tls.server_tls_config();
    tokio::spawn(async move {
        Server::builder()
            .tls_config(ver_tls_1)
            .unwrap()
            .add_service(FormalVerificationServiceServer::from_arc(ver_svc_1_server))
            .serve_with_incoming(TcpListenerStream::new(ver_listener_1))
            .await
            .unwrap();
    });

    let ver_ch_1 = connect_mtls_channel(
        &format!("https://{ver_addr_1}"),
        "verifier.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut ver_client_1 = FormalVerificationServiceClient::new(ver_ch_1);

    let vote_r1 = ver_client_1
        .propose_verdict(ProposeVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 1,
            intent: Some(intent.clone()),
            proposal: Some(proposal.clone()),
            coordinator_clock: Some(coordinator_clock.clone()),
        })
        .await
        .unwrap()
        .into_inner()
        .vote
        .unwrap();
    let cert_r1 = build_cert(1, vote_r1);
    assert!(!ver_svc_1.is_corrupted_latched());

    ver_svc_1.poison_prepared_rounds_for_test();

    let commit_err = ver_client_1
        .commit_verdict(CommitVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            certificate: Some(cert_r1.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(commit_err.code(), tonic::Code::Internal);
    assert!(ver_svc_1.is_corrupted_latched());

    // Todas as RPCs subsequentes devem falhar imediatamente em O(1) com FailedPrecondition.
    let latched_verify = ver_client_1
        .verify_proposal(VerifyProposalRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
            proposal: Some(proposal.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(latched_verify.code(), tonic::Code::FailedPrecondition);
    assert_eq!(latched_verify.message(), EXPECTED_LATCH_MSG);

    let latched_propose = ver_client_1
        .propose_verdict(ProposeVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 2,
            intent: Some(intent.clone()),
            proposal: Some(proposal.clone()),
            coordinator_clock: Some(coordinator_clock.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(latched_propose.code(), tonic::Code::FailedPrecondition);
    assert_eq!(latched_propose.message(), EXPECTED_LATCH_MSG);

    let latched_commit = ver_client_1
        .commit_verdict(CommitVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            certificate: Some(cert_r1.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(latched_commit.code(), tonic::Code::FailedPrecondition);
    assert_eq!(latched_commit.message(), EXPECTED_LATCH_MSG);

    // Cenário 2: `prepared_rounds` envenenado antes de `propose_verdict` -> falha fechado com
    // `Internal`, aciona o latch e bloqueia RPCs subsequentes.
    let ver_listener_2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ver_addr_2 = ver_listener_2.local_addr().unwrap();
    let ver_svc_2 = Arc::new(
        FormalVerificationGrpcService::new(
            ver_key.clone(),
            gateway_key.verifying_key(),
            cog_key.verifying_key(),
            vec!["runtime.arkhe.local".into()],
            LeanVerifierBackend::ConstitutionalFixedPoint,
        )
        .with_trusted_workloads(vec![trusted_workload.clone()]),
    );
    ver_svc_2.poison_prepared_rounds_for_test();
    let ver_svc_2_server = Arc::clone(&ver_svc_2);
    let ver_tls_2 = ver_tls.server_tls_config();
    tokio::spawn(async move {
        Server::builder()
            .tls_config(ver_tls_2)
            .unwrap()
            .add_service(FormalVerificationServiceServer::from_arc(ver_svc_2_server))
            .serve_with_incoming(TcpListenerStream::new(ver_listener_2))
            .await
            .unwrap();
    });

    let ver_ch_2 = connect_mtls_channel(
        &format!("https://{ver_addr_2}"),
        "verifier.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut ver_client_2 = FormalVerificationServiceClient::new(ver_ch_2);

    let propose_err = ver_client_2
        .propose_verdict(ProposeVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 1,
            intent: Some(intent.clone()),
            proposal: Some(proposal.clone()),
            coordinator_clock: Some(coordinator_clock.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(propose_err.code(), tonic::Code::Internal);
    assert!(ver_svc_2.is_corrupted_latched());

    let latched_verify_2 = ver_client_2
        .verify_proposal(VerifyProposalRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
            proposal: Some(proposal.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(latched_verify_2.code(), tonic::Code::FailedPrecondition);
    assert_eq!(latched_verify_2.message(), EXPECTED_LATCH_MSG);

    // Cenário 3: `local_clock` envenenado -> falha fechado com `Internal`, aciona o latch e
    // bloqueia `verify_proposal`, `propose_verdict` e `commit_verdict`.
    let ver_listener_3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ver_addr_3 = ver_listener_3.local_addr().unwrap();
    let ver_svc_3 = Arc::new(
        FormalVerificationGrpcService::new(
            ver_key,
            gateway_key.verifying_key(),
            cog_key.verifying_key(),
            vec!["runtime.arkhe.local".into()],
            LeanVerifierBackend::ConstitutionalFixedPoint,
        )
        .with_trusted_workloads(vec![trusted_workload]),
    );
    ver_svc_3.poison_local_clock_for_test();
    let ver_svc_3_server = Arc::clone(&ver_svc_3);
    let ver_tls_3 = ver_tls.server_tls_config();
    tokio::spawn(async move {
        Server::builder()
            .tls_config(ver_tls_3)
            .unwrap()
            .add_service(FormalVerificationServiceServer::from_arc(ver_svc_3_server))
            .serve_with_incoming(TcpListenerStream::new(ver_listener_3))
            .await
            .unwrap();
    });

    let ver_ch_3 = connect_mtls_channel(
        &format!("https://{ver_addr_3}"),
        "verifier.arkhe.local",
        &rt_tls,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut ver_client_3 = FormalVerificationServiceClient::new(ver_ch_3);

    let clock_err = ver_client_3
        .propose_verdict(ProposeVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 1,
            intent: Some(intent.clone()),
            proposal: Some(proposal.clone()),
            coordinator_clock: Some(coordinator_clock.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(clock_err.code(), tonic::Code::Internal);
    assert!(ver_svc_3.is_corrupted_latched());

    let latched_verify_3 = ver_client_3
        .verify_proposal(VerifyProposalRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
            proposal: Some(proposal.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(latched_verify_3.code(), tonic::Code::FailedPrecondition);
    assert_eq!(latched_verify_3.message(), EXPECTED_LATCH_MSG);

    let latched_propose_3 = ver_client_3
        .propose_verdict(ProposeVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 2,
            intent: Some(intent),
            proposal: Some(proposal),
            coordinator_clock: Some(coordinator_clock),
        })
        .await
        .unwrap_err();
    assert_eq!(latched_propose_3.code(), tonic::Code::FailedPrecondition);
    assert_eq!(latched_propose_3.message(), EXPECTED_LATCH_MSG);

    let latched_commit_3 = ver_client_3
        .commit_verdict(CommitVerdictRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            certificate: Some(cert_r1),
        })
        .await
        .unwrap_err();
    assert_eq!(latched_commit_3.code(), tonic::Code::FailedPrecondition);
    assert_eq!(latched_commit_3.message(), EXPECTED_LATCH_MSG);
}
