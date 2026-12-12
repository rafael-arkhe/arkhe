//! End-to-end gRPC security and functional tests for `arkhe-recurrency-daemon`.
//!
//! Spins the tonic server on an ephemeral loopback port with `AuthInterceptor`
//! (both bearer-token and mTLS modes) and verifies authorized, unauthenticated,
//! and permission-denied paths over real HTTP/2 (and TLS/mTLS).

use arkhe_recurrency::{
    ArousalRegime, GlobalWorkspace, PerceptionLoop, RecurrencyEngine, StateDaemon,
};
use arkhe_recurrency_daemon::proto::recurrency_service_client::RecurrencyServiceClient;
use arkhe_recurrency_daemon::proto::{
    ArousalRegime as ProtoRegime, ProcessRequest, RegimeRequest, WatchRequest,
};
use arkhe_recurrency_daemon::{
    connect_client, AuthPolicy, ClientSecurityConfig, PrincipalRole, RecurrencyGrpcService,
};
use tonic::transport::{Certificate, Identity, ServerTlsConfig};

const SAFE_CORE_TOKEN: &str = "test-safe-core-token";
const STIMULUS_TOKEN: &str = "test-stimulus-token";
const OBSERVABILITY_TOKEN: &str = "test-observability-token";

fn bearer_policy() -> AuthPolicy {
    AuthPolicy::new()
        .with_bearer_token(PrincipalRole::SafeCore, SAFE_CORE_TOKEN)
        .unwrap()
        .with_bearer_token(PrincipalRole::Stimulus, STIMULUS_TOKEN)
        .unwrap()
        .with_bearer_token(PrincipalRole::Observability, OBSERVABILITY_TOKEN)
        .unwrap()
}

async fn spawn_server(auth_policy: AuthPolicy) -> String {
    let engine = RecurrencyEngine::new(
        PerceptionLoop::default(),
        StateDaemon::new(ArousalRegime::Alert),
        GlobalWorkspace::new(0.3),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("ephemeral bind");
    let addr = listener.local_addr().expect("bound address");
    let mut server = tonic::transport::Server::builder();
    let router = server.add_service(RecurrencyGrpcService::new(engine).into_server(auth_policy));
    tokio::spawn(async move {
        router
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .expect("server must serve");
    });
    format!("http://{addr}")
}

fn embedding() -> Vec<f64> {
    (0..8).map(|i| 0.5 + (i as f64) * 0.1).collect()
}

fn bearer_client_config(token: &str) -> ClientSecurityConfig {
    ClientSecurityConfig {
        bearer_token: Some(token.to_string()),
        ..Default::default()
    }
}

#[tokio::test]
async fn unauthenticated_requests_fail_with_unauthenticated() {
    let endpoint = spawn_server(bearer_policy()).await;
    let mut client = RecurrencyServiceClient::connect(endpoint)
        .await
        .expect("connect");

    let err = client
        .process_stimulus(ProcessRequest {
            stimulus_id: "unauth".into(),
            embedding: embedding(),
            regime: ProtoRegime::ArousalUnspecified.into(),
        })
        .await
        .expect_err("unauthenticated ProcessStimulus must fail");
    assert_eq!(err.code(), tonic::Code::Unauthenticated);

    let err = client
        .set_regime(RegimeRequest {
            regime: ProtoRegime::ArousalDeepSleep.into(),
        })
        .await
        .expect_err("unauthenticated SetRegime must fail");
    assert_eq!(err.code(), tonic::Code::Unauthenticated);

    let err = client
        .watch_tickets(WatchRequest { since_tick: 0 })
        .await
        .expect_err("unauthenticated WatchTickets must fail");
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

#[tokio::test]
async fn stimulus_role_can_process_but_cannot_override_regime_or_watch() {
    let endpoint = spawn_server(bearer_policy()).await;
    let mut client = connect_client(endpoint, &bearer_client_config(STIMULUS_TOKEN))
        .await
        .expect("connect");

    let resp = client
        .process_stimulus(ProcessRequest {
            stimulus_id: "http2_s0".into(),
            embedding: embedding(),
            regime: ProtoRegime::ArousalUnspecified.into(),
        })
        .await
        .expect("stimulus rpc must succeed")
        .into_inner();
    assert_eq!(resp.stimulus_id, "http2_s0");
    assert!(resp.local_loop_closed);
    assert!(resp.access_granted);
    assert_eq!(resp.tick, 1);

    // Non-zero regime override from stimulus role must return PermissionDenied.
    let err = client
        .process_stimulus(ProcessRequest {
            stimulus_id: "http2_override".into(),
            embedding: embedding(),
            regime: ProtoRegime::ArousalDeepSleep.into(),
        })
        .await
        .expect_err("stimulus regime override must be denied");
    assert_eq!(err.code(), tonic::Code::PermissionDenied);

    // SetRegime from stimulus role must return PermissionDenied.
    let err = client
        .set_regime(RegimeRequest {
            regime: ProtoRegime::ArousalDeepSleep.into(),
        })
        .await
        .expect_err("stimulus SetRegime must be denied");
    assert_eq!(err.code(), tonic::Code::PermissionDenied);

    // WatchTickets from stimulus role must return PermissionDenied.
    let err = client
        .watch_tickets(WatchRequest { since_tick: 0 })
        .await
        .expect_err("stimulus WatchTickets must be denied");
    assert_eq!(err.code(), tonic::Code::PermissionDenied);
}

#[tokio::test]
async fn observability_role_can_watch_tickets_but_cannot_mutate() {
    let endpoint = spawn_server(bearer_policy()).await;
    let mut obs_client =
        connect_client(endpoint.clone(), &bearer_client_config(OBSERVABILITY_TOKEN))
            .await
            .expect("observability connect");
    let mut stim_client = connect_client(endpoint, &bearer_client_config(STIMULUS_TOKEN))
        .await
        .expect("stimulus connect");

    let mut stream = obs_client
        .watch_tickets(WatchRequest { since_tick: 0 })
        .await
        .expect("observability WatchTickets must succeed")
        .into_inner();

    stim_client
        .process_stimulus(ProcessRequest {
            stimulus_id: "obs_frame".into(),
            embedding: embedding(),
            regime: ProtoRegime::ArousalUnspecified.into(),
        })
        .await
        .expect("stimulus rpc");

    let ticket = stream
        .message()
        .await
        .expect("stream recv")
        .expect("ticket payload");
    assert_eq!(ticket.stimulus_id, "obs_frame");

    let err = obs_client
        .set_regime(RegimeRequest {
            regime: ProtoRegime::ArousalComa.into(),
        })
        .await
        .expect_err("observability SetRegime must be denied");
    assert_eq!(err.code(), tonic::Code::PermissionDenied);

    let err = obs_client
        .process_stimulus(ProcessRequest {
            stimulus_id: "obs_write".into(),
            embedding: embedding(),
            regime: ProtoRegime::ArousalUnspecified.into(),
        })
        .await
        .expect_err("observability ProcessStimulus must be denied");
    assert_eq!(err.code(), tonic::Code::PermissionDenied);
}

#[tokio::test]
async fn safe_core_can_set_regime_and_suppress_broadcast() {
    let endpoint = spawn_server(bearer_policy()).await;
    let mut safe_core = connect_client(endpoint.clone(), &bearer_client_config(SAFE_CORE_TOKEN))
        .await
        .expect("safe-core connect");
    let mut stimulus = connect_client(endpoint, &bearer_client_config(STIMULUS_TOKEN))
        .await
        .expect("stimulus connect");

    let set = safe_core
        .set_regime(RegimeRequest {
            regime: ProtoRegime::ArousalDeepSleep.into(),
        })
        .await
        .expect("safe-core SetRegime must succeed")
        .into_inner();
    assert_eq!(set.previous, ProtoRegime::ArousalAlert as i32);
    assert_eq!(set.current, ProtoRegime::ArousalDeepSleep as i32);

    // After the override, frames are still processed but never broadcast.
    let resp = stimulus
        .process_stimulus(ProcessRequest {
            stimulus_id: "http2_s1".into(),
            embedding: embedding(),
            regime: ProtoRegime::ArousalUnspecified.into(),
        })
        .await
        .expect("stimulus rpc must succeed")
        .into_inner();
    assert!(resp.local_loop_closed, "content must still be processed");
    assert!(!resp.access_granted, "DeepSleep must suppress broadcast");
}

struct TestPki {
    ca_pem: Vec<u8>,
    server_cert_pem: Vec<u8>,
    server_key_pem: Vec<u8>,
    safe_core_cert_pem: Vec<u8>,
    safe_core_key_pem: Vec<u8>,
    stimulus_cert_pem: Vec<u8>,
    stimulus_key_pem: Vec<u8>,
}

fn generate_test_pki() -> TestPki {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, KeyPair, KeyUsagePurpose,
    };

    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "arkhe-test-ca");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut server_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let mut server_dn = DistinguishedName::new();
    server_dn.push(DnType::CommonName, "localhost");
    server_params.distinguished_name = server_dn;
    let server_key = KeyPair::generate().unwrap();
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .unwrap();

    let sign_client = |cn: &str| -> (Vec<u8>, Vec<u8>) {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &ca_cert, &ca_key).unwrap();
        (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
    };

    let (safe_core_cert_pem, safe_core_key_pem) = sign_client("safe-core");
    let (stimulus_cert_pem, stimulus_key_pem) = sign_client("lobo-frontal");

    TestPki {
        ca_pem: ca_cert.pem().into_bytes(),
        server_cert_pem: server_cert.pem().into_bytes(),
        server_key_pem: server_key.serialize_pem().into_bytes(),
        safe_core_cert_pem,
        safe_core_key_pem,
        stimulus_cert_pem,
        stimulus_key_pem,
    }
}

#[tokio::test]
async fn mtls_authenticates_client_certificates_and_enforces_rbac() {
    let pki = generate_test_pki();

    let engine = RecurrencyEngine::new(
        PerceptionLoop::default(),
        StateDaemon::new(ArousalRegime::Alert),
        GlobalWorkspace::new(0.3),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("ephemeral bind");
    let addr = listener.local_addr().expect("bound address");

    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(
            &pki.server_cert_pem,
            &pki.server_key_pem,
        ))
        .client_ca_root(Certificate::from_pem(&pki.ca_pem));

    let router = tonic::transport::Server::builder()
        .tls_config(tls)
        .expect("valid server TLS config")
        .add_service(
            RecurrencyGrpcService::new(engine)
                .into_server(AuthPolicy::with_default_mtls_mappings()),
        );

    tokio::spawn(async move {
        router
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .expect("mTLS server must serve");
    });

    let endpoint = format!("https://{addr}");

    // Safe-Core client authenticates solely via mTLS certificate (no bearer token).
    let mut safe_core = connect_client(
        endpoint.clone(),
        &ClientSecurityConfig {
            tls_ca_pem: Some(pki.ca_pem.clone()),
            tls_domain: Some("localhost".to_string()),
            tls_client_cert_pem: Some(pki.safe_core_cert_pem),
            tls_client_key_pem: Some(pki.safe_core_key_pem),
            bearer_token: None,
        },
    )
    .await
    .expect("safe-core mTLS connect");

    let set = safe_core
        .set_regime(RegimeRequest {
            regime: ProtoRegime::ArousalDeepSleep.into(),
        })
        .await
        .expect("safe-core mTLS SetRegime must succeed")
        .into_inner();
    assert_eq!(set.current, ProtoRegime::ArousalDeepSleep as i32);

    // Stimulus client (`lobo-frontal` CN) authenticates via mTLS, can process
    // stimuli, but is denied SetRegime.
    let mut stimulus = connect_client(
        endpoint.clone(),
        &ClientSecurityConfig {
            tls_ca_pem: Some(pki.ca_pem.clone()),
            tls_domain: Some("localhost".to_string()),
            tls_client_cert_pem: Some(pki.stimulus_cert_pem),
            tls_client_key_pem: Some(pki.stimulus_key_pem),
            bearer_token: None,
        },
    )
    .await
    .expect("stimulus mTLS connect");

    let resp = stimulus
        .process_stimulus(ProcessRequest {
            stimulus_id: "mtls_s0".into(),
            embedding: embedding(),
            regime: ProtoRegime::ArousalUnspecified.into(),
        })
        .await
        .expect("stimulus mTLS ProcessStimulus must succeed")
        .into_inner();
    assert!(!resp.access_granted, "DeepSleep must hold over mTLS");

    let err = stimulus
        .set_regime(RegimeRequest {
            regime: ProtoRegime::ArousalAlert.into(),
        })
        .await
        .expect_err("stimulus mTLS SetRegime must be denied");
    assert_eq!(err.code(), tonic::Code::PermissionDenied);

    // Client without a client certificate fails the mTLS handshake.
    let no_cert_result = connect_client(
        endpoint,
        &ClientSecurityConfig {
            tls_ca_pem: Some(pki.ca_pem),
            tls_domain: Some("localhost".to_string()),
            tls_client_cert_pem: None,
            tls_client_key_pem: None,
            bearer_token: None,
        },
    )
    .await;
    if let Ok(mut client) = no_cert_result {
        assert!(
            client
                .set_regime(RegimeRequest {
                    regime: ProtoRegime::ArousalAlert.into(),
                })
                .await
                .is_err(),
            "client without mTLS certificate must be rejected"
        );
    }
}

#[tokio::test]
async fn daemon_binary_fails_closed_non_loopback_and_rejects_unauthenticated_set_regime() {
    let bin = env!("CARGO_BIN_EXE_arkhe-recurrency-daemon");

    // Non-loopback bind without TLS/auth must exit non-zero at startup.
    let output = std::process::Command::new(bin)
        .env("RECURRENCY_GRPC_ADDR", "0.0.0.0:50051")
        .env_remove("RECURRENCY_TLS_CERT_PATH")
        .env_remove("RECURRENCY_TLS_KEY_PATH")
        .env_remove("RECURRENCY_TLS_CLIENT_CA_PATH")
        .env_remove("RECURRENCY_ALLOW_INSECURE_LOCAL_DEV")
        .output()
        .expect("spawn daemon binary for fail-closed check");
    assert!(
        !output.status.success(),
        "non-loopback startup without TLS/auth must fail closed"
    );

    // Reserve a free loopback port, then spawn the real daemon binary on it.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve loopback port");
    let addr = probe.local_addr().expect("reserved addr");
    drop(probe);

    let mut child = std::process::Command::new(bin)
        .env("RECURRENCY_GRPC_ADDR", addr.to_string())
        .env_remove("RECURRENCY_TLS_CERT_PATH")
        .env_remove("RECURRENCY_TLS_KEY_PATH")
        .env_remove("RECURRENCY_TLS_CLIENT_CA_PATH")
        .env_remove("RECURRENCY_SAFE_CORE_TOKEN")
        .env_remove("RECURRENCY_STIMULUS_TOKEN")
        .env_remove("RECURRENCY_OBSERVABILITY_TOKEN")
        .spawn()
        .expect("spawn daemon binary");

    let endpoint = format!("http://{addr}");
    let mut connected = None;
    for _ in 0..40 {
        if let Ok(client) = RecurrencyServiceClient::connect(endpoint.clone()).await {
            connected = Some(client);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    let mut client = connected.expect("daemon binary should listen on loopback");
    let err = client
        .set_regime(RegimeRequest {
            regime: ProtoRegime::ArousalDeepSleep.into(),
        })
        .await
        .expect_err("unauthenticated SetRegime against running binary must fail");

    let _ = child.kill();
    let _ = child.wait();

    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}
