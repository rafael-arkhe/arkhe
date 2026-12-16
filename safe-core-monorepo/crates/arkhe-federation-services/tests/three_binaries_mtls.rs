//! Teste de integração real exercitando os 3 binários mTLS gRPC em `src/bin/`
//! (`arkhe-cognition-server`, `arkhe-lean-verifier-server`, `arkhe-evidence-anchor-server`)
//! e o cliente `RuntimeGrpcClient` apontando para `arkhe-runtime`.

use arkhe_federation_proto::{
    connect_mtls_channel, sign_work_intent, verify_proposal, verify_verdict,
    AnchorReceiptRequest, CognitionServiceClient, EvidenceAnchorServiceClient,
    EvidenceQueryService, EvidenceQueryServiceServer, ExecutionReceipt,
    FormalVerificationServiceClient, GetEvidenceRequest, GetEvidenceResponse, GetObjectRequest,
    GetObjectResponse, MtlsMaterials, ObjectKind, ProposeRequest, SubmitCognitionHandoffRequest,
    SubmitCognitionHandoffResponse, SubmitFederatedWorkRequest, SubmitFederatedWorkResponse,
    SubmitWorkRequest, SubmitWorkResponse, VerifyProposalRequest, WorkIntent,
    WorkSubmissionService, WorkSubmissionServiceServer, PROTOCOL_VERSION,
};
use arkhe_federation_services::{RuntimeGrpcClient, RuntimeGrpcClientConfig};
use ed25519_dalek::SigningKey;
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tokio::net::TcpListener as TokioTcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

struct ChildGuard(Vec<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn wait_for_tcp(addr: SocketAddr, timeout: Duration) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("servidor em {addr} não ficou pronto dentro de {:?}", timeout);
}

fn generate_mtls_pki() -> (Vec<u8>, MtlsMaterials, MtlsMaterials) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "arkhe-test-ca");
    ca_params.distinguished_name = ca_dn;
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem().into_bytes();

    let issue_leaf = |cn: &str, san: &str| -> MtlsMaterials {
        let leaf_key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![san.to_string(), "localhost".to_string()])
            .unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
        let cert = params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
        MtlsMaterials {
            ca_cert_pem: ca_pem.clone(),
            cert_pem: cert.pem().into_bytes(),
            key_pem: leaf_key.serialize_pem().into_bytes(),
        }
    };

    let server_mtls = issue_leaf("arkhe-services.local", "localhost");
    let client_mtls = issue_leaf("arkhe-runtime.local", "arkhe-runtime.local");
    (ca_pem, server_mtls, client_mtls)
}

fn write_pem(dir: &PathBuf, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).expect("write pem");
    path
}

#[tokio::test]
async fn three_binaries_real_mtls_mesh_roundtrip() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-three-bins-mtls-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let (_ca_pem, server_mtls, client_mtls) = generate_mtls_pki();
    let ca_path = write_pem(&tmp_dir, "ca.pem", &server_mtls.ca_cert_pem);
    let srv_cert_path = write_pem(&tmp_dir, "srv.pem", &server_mtls.cert_pem);
    let srv_key_path = write_pem(&tmp_dir, "srv.key", &server_mtls.key_pem);

    let gateway_key = SigningKey::from_bytes(&[11u8; 32]);
    let cognition_key = SigningKey::from_bytes(&[22u8; 32]);
    let verifier_key = SigningKey::from_bytes(&[33u8; 32]);
    let anchor_key = SigningKey::from_bytes(&[44u8; 32]);

    let gateway_pub_hex = hex::encode(gateway_key.verifying_key().to_bytes());
    let cognition_pub_hex = hex::encode(cognition_key.verifying_key().to_bytes());

    let cog_port = free_port();
    let ver_port = free_port();
    let anc_port = free_port();

    let mut guard = ChildGuard(Vec::new());

    // 1. Spawn arkhe-cognition-server
    let cog_child = Command::new(env!("CARGO_BIN_EXE_arkhe-cognition-server"))
        .env("ARKHE_LISTEN_ADDR", format!("127.0.0.1:{cog_port}"))
        .env("ARKHE_MTLS_CA_CERT", &ca_path)
        .env("ARKHE_MTLS_CERT", &srv_cert_path)
        .env("ARKHE_MTLS_KEY", &srv_key_path)
        .env("ARKHE_ALLOWED_PEERS", "arkhe-runtime.local")
        .env("ARKHE_SIGNING_KEY_HEX", hex::encode(cognition_key.to_bytes()))
        .env("ARKHE_TRUSTED_GATEWAY_KEY_HEX", &gateway_pub_hex)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn arkhe-cognition-server");
    guard.0.push(cog_child);

    // 2. Spawn arkhe-lean-verifier-server
    let ver_child = Command::new(env!("CARGO_BIN_EXE_arkhe-lean-verifier-server"))
        .env("ARKHE_LISTEN_ADDR", format!("127.0.0.1:{ver_port}"))
        .env("ARKHE_MTLS_CA_CERT", &ca_path)
        .env("ARKHE_MTLS_CERT", &srv_cert_path)
        .env("ARKHE_MTLS_KEY", &srv_key_path)
        .env("ARKHE_ALLOWED_PEERS", "arkhe-runtime.local")
        .env("ARKHE_SIGNING_KEY_HEX", hex::encode(verifier_key.to_bytes()))
        .env("ARKHE_TRUSTED_GATEWAY_KEY_HEX", &gateway_pub_hex)
        .env("ARKHE_TRUSTED_COGNITION_KEY_HEX", &cognition_pub_hex)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn arkhe-lean-verifier-server");
    guard.0.push(ver_child);

    // 3. Spawn arkhe-evidence-anchor-server
    let anc_child = Command::new(env!("CARGO_BIN_EXE_arkhe-evidence-anchor-server"))
        .env("ARKHE_LISTEN_ADDR", format!("127.0.0.1:{anc_port}"))
        .env("ARKHE_MTLS_CA_CERT", &ca_path)
        .env("ARKHE_MTLS_CERT", &srv_cert_path)
        .env("ARKHE_MTLS_KEY", &srv_key_path)
        .env("ARKHE_ALLOWED_PEERS", "arkhe-runtime.local")
        .env("ARKHE_SIGNING_KEY_HEX", hex::encode(anchor_key.to_bytes()))
        .env("ARKHE_TRUSTED_RUNTIME_KEY_HEX", &gateway_pub_hex)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn arkhe-evidence-anchor-server");
    guard.0.push(anc_child);

    wait_for_tcp(
        format!("127.0.0.1:{cog_port}").parse().unwrap(),
        Duration::from_secs(10),
    );
    wait_for_tcp(
        format!("127.0.0.1:{ver_port}").parse().unwrap(),
        Duration::from_secs(10),
    );
    wait_for_tcp(
        format!("127.0.0.1:{anc_port}").parse().unwrap(),
        Duration::from_secs(10),
    );

    // Build signed WorkIntent
    let mut intent = WorkIntent {
        protocol_version: PROTOCOL_VERSION.to_string(),
        requested_by: "arkhe-runtime.local".to_string(),
        intent_type: "Simulate".to_string(),
        target_digest: vec![1u8; 32],
        parameters_digest: vec![2u8; 32],
        context_refs: vec![],
        request_identity: vec![3u8; 16],
        claimed_created_at: 1_700_000_000,
        prompt: "verificar integridade da malha mTLS gRPC".to_string(),
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
    };
    sign_work_intent(&mut intent, &gateway_key);

    // Step 1: Call arkhe-cognition-server over mTLS
    let cog_ch = connect_mtls_channel(
        &format!("https://127.0.0.1:{cog_port}"),
        "localhost",
        &client_mtls,
        Duration::from_secs(5),
    )
    .await
    .expect("connect cognition mTLS");
    let mut cog_client = CognitionServiceClient::new(cog_ch);
    let prop_resp = cog_client
        .propose(ProposeRequest {
            protocol_version: PROTOCOL_VERSION.to_string(),
            intent: Some(intent.clone()),
        })
        .await
        .expect("cognition propose")
        .into_inner();
    let proposal = prop_resp.proposal.expect("proposal present");
    verify_proposal(&proposal, &cognition_key.verifying_key())
        .expect("cognition proposal signature valid");

    // Step 2: Call arkhe-lean-verifier-server over mTLS
    let ver_ch = connect_mtls_channel(
        &format!("https://127.0.0.1:{ver_port}"),
        "localhost",
        &client_mtls,
        Duration::from_secs(5),
    )
    .await
    .expect("connect verifier mTLS");
    let mut ver_client = FormalVerificationServiceClient::new(ver_ch);
    let ver_resp = ver_client
        .verify_proposal(VerifyProposalRequest {
            protocol_version: PROTOCOL_VERSION.to_string(),
            intent: Some(intent.clone()),
            proposal: Some(proposal.clone()),
        })
        .await
        .expect("verifier verify_proposal")
        .into_inner();
    let verdict = ver_resp.verdict.expect("verdict present");
    verify_verdict(&verdict, &verifier_key.verifying_key())
        .expect("formal verdict signature valid");

    // Step 3: Call arkhe-evidence-anchor-server over mTLS (fail-closed without envelope/receipt)
    let anc_ch = connect_mtls_channel(
        &format!("https://127.0.0.1:{anc_port}"),
        "localhost",
        &client_mtls,
        Duration::from_secs(5),
    )
    .await
    .expect("connect anchor mTLS");
    let mut anc_client = EvidenceAnchorServiceClient::new(anc_ch);
    let anchor_err = anc_client
        .anchor_receipt(AnchorReceiptRequest {
            protocol_version: PROTOCOL_VERSION.to_string(),
            envelope: None,
            receipt: None,
        })
        .await
        .expect_err("anchor without receipt must fail closed");
    assert_eq!(anchor_err.code(), tonic::Code::InvalidArgument);

    drop(guard);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[derive(Default)]
struct MockRuntimeServer;

#[tonic::async_trait]
impl WorkSubmissionService for MockRuntimeServer {
    async fn submit_work(
        &self,
        request: Request<SubmitWorkRequest>,
    ) -> Result<Response<SubmitWorkResponse>, Status> {
        let req = request.into_inner();
        let intent = req
            .intent
            .ok_or_else(|| Status::invalid_argument("intent ausente"))?;
        let _telemetry = req
            .telemetry_attestation
            .ok_or_else(|| Status::invalid_argument("telemetry_attestation ausente"))?;
        Ok(Response::new(SubmitWorkResponse {
            protocol_version: PROTOCOL_VERSION.to_string(),
            receipt: Some(ExecutionReceipt {
                protocol_version: PROTOCOL_VERSION.to_string(),
                receipt_id: "rcpt-mtls-001".to_string(),
                intent_digest: intent.canonical_digest,
                status: "COMMITTED".to_string(),
                ..Default::default()
            }),
            evidence: None,
            verdict: None,
            authenticated_actor: "arkhe-runtime.local".to_string(),
        }))
    }

    async fn submit_federated_work(
        &self,
        _request: Request<SubmitFederatedWorkRequest>,
    ) -> Result<Response<SubmitFederatedWorkResponse>, Status> {
        Ok(Response::new(SubmitFederatedWorkResponse {
            protocol_version: PROTOCOL_VERSION.to_string(),
            authenticated_actor: "arkhe-runtime.local".to_string(),
            ..Default::default()
        }))
    }

    async fn submit_cognition_handoff(
        &self,
        _request: Request<SubmitCognitionHandoffRequest>,
    ) -> Result<Response<SubmitCognitionHandoffResponse>, Status> {
        Ok(Response::new(SubmitCognitionHandoffResponse {
            protocol_version: PROTOCOL_VERSION.to_string(),
            status: "ACCEPTED".to_string(),
            authenticated_actor: "arkhe-runtime.local".to_string(),
            ..Default::default()
        }))
    }
}

#[tonic::async_trait]
impl EvidenceQueryService for MockRuntimeServer {
    async fn get_evidence(
        &self,
        _request: Request<GetEvidenceRequest>,
    ) -> Result<Response<GetEvidenceResponse>, Status> {
        Ok(Response::new(GetEvidenceResponse {
            protocol_version: PROTOCOL_VERSION.to_string(),
            found: true,
            envelope: None,
        }))
    }

    async fn get_object(
        &self,
        request: Request<GetObjectRequest>,
    ) -> Result<Response<GetObjectResponse>, Status> {
        let req = request.into_inner();
        let payload = b"canonical-work-intent-bytes".to_vec();
        Ok(Response::new(GetObjectResponse {
            protocol_version: PROTOCOL_VERSION.to_string(),
            found: true,
            kind: req.kind,
            digest: req.digest,
            payload,
        }))
    }
}

#[tokio::test]
async fn runtime_grpc_client_submits_work_and_fetches_object_over_mtls() {
    let (_ca_pem, server_mtls, client_mtls) = generate_mtls_pki();
    let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = TcpListenerStream::new(listener);

    let srv_tls = server_mtls.server_tls_config();
    let server_task = tokio::spawn(async move {
        Server::builder()
            .tls_config(srv_tls)
            .unwrap()
            .add_service(WorkSubmissionServiceServer::new(MockRuntimeServer))
            .add_service(EvidenceQueryServiceServer::new(MockRuntimeServer))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });

    let client = RuntimeGrpcClient::connect(RuntimeGrpcClientConfig {
        endpoint: format!("https://{addr}"),
        server_domain: "localhost".to_string(),
        mtls: client_mtls,
        signing_key: SigningKey::from_bytes(&[55u8; 32]),
        rpc_timeout: Duration::from_secs(5),
    })
    .await
    .expect("connect RuntimeGrpcClient");

    let intent = client.build_signed_intent("arkhe-cli", "Simulate", "test prompt", b"{}");
    let telemetry = client.build_signed_telemetry(intent.canonical_digest.clone(), r#"{"cpu":12}"#);
    let submit_resp = client
        .submit_work(intent, telemetry, "compute", "tenant-1")
        .await
        .expect("submit_work");
    assert_eq!(
        submit_resp.receipt.as_ref().unwrap().receipt_id,
        "rcpt-mtls-001"
    );
    assert_eq!(submit_resp.authenticated_actor, "arkhe-runtime.local");

    let obj_resp = client
        .get_object(vec![42u8; 32], ObjectKind::WorkIntent, "tenant-1")
        .await
        .expect("get_object");
    assert!(obj_resp.found);
    assert_eq!(obj_resp.payload, b"canonical-work-intent-bytes");

    server_task.abort();
}
