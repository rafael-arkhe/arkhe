//! Testes de integração ponta a ponta para `arkhe-agi-daemon`:
//! - Ciclo completo das 5 camadas via Unix domain socket e TCP autenticado;
//! - Comunicação mTLS + SPIFFE com `arkhe-evidence-service` em processo OS separado;
//! - Validação formal via ponte FFI real `arkhe-agi-lean-bridge` (`AgiKernelValidator`);
//! - Confirmação de recebimento de `EvidentialReceipt` assinado ANTES da execução em `arkhe-agent-vm`;
//! - Testes de falha: desconexão do `arkhe-evidence-service`, `FailClosedClient`,
//!   veredito `AgiVerdictCode != Ok`, rejeição de governança e token TCP inválido;
//! - Encaminhamento governado externo via adaptador de saída `arkhe-chain`.

#![deny(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arkhe_agi::{Tool, ToolError};
use arkhe_agi_daemon::proto::agi_control_plane_client::AgiControlPlaneClient;
use arkhe_agi_daemon::proto::{
    ExecuteIntentRequest, ExecutionTarget as ProtoExecutionTarget, HealthRequest, RsiProposalProto,
    StateMetricsProto, ToolInvocation,
};
use arkhe_agi_daemon::{
    spawn_tcp_server, spawn_unix_server, ArkheChainAdapter, AuthPolicy, CognitiveStage,
    DaemonError, DeterministicContainment, EvidenceStage, ExecutionStage, ExternalChainDispatch,
    FormalGate, LeanBridgeValidator, OrchestrationPipeline, ToolExecutionOutcome,
    UnconfiguredArkheChainAdapter,
};
use arkhe_evidence_client::{
    EvidentialClient, MtlsClientConfig, PinnedEnclaveTrust, SpiffeIdentity,
};
use arkhe_governance::capability::CapabilityToken;
use arkhe_inference::ToolDefinition;
use async_trait::async_trait;
use hyper_util::rt::TokioIo;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
use serde::Deserialize;
use serde_json::Value;
use tempfile::TempDir;
use tokio::net::UnixStream;
use tokio::sync::Mutex;
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, Endpoint, Uri};
use tonic::{Code, Request};
use tower::service_fn;

/// Compila uma biblioteca compartilhada C compatível com a ABI de `lean-llm-agi/agi_validators.h`
/// para exercitar o carregamento FFI real de `arkhe-agi-lean-bridge` em testes sem exigir `lake`.
fn compile_agi_kernel_test_so(dir: &Path) -> PathBuf {
    let c_src = r#"
#include <stdint.h>

#define SCALE 1000000ULL
#define MAX_SAFE 1000000000000ULL
#define SAFETY_MIN 800000ULL
#define UTILITY_MIN 700000ULL
#define CAP_MAX 1000000ULL
#define MAX_CAP_STEP 100000ULL
#define MAX_SAFETY_DROP 50000ULL
#define MAX_UTILITY_DROP 50000ULL
#define MAX_WEIGHT_NORM 25000000ULL

uint64_t arkhe_agi_fixed_point_scale(uint8_t unit) {
    (void)unit;
    return SCALE;
}

uint8_t arkhe_agi_validate_state(uint64_t s, uint64_t u, uint64_t c) {
    if (s > MAX_SAFE || u > MAX_SAFE || c > MAX_SAFE) return 1;
    if (s < SAFETY_MIN) return 2;
    if (u < UTILITY_MIN) return 3;
    if (c > CAP_MAX) return 4;
    return 0;
}

uint8_t arkhe_agi_validate_transition(
    uint64_t ps, uint64_t pu, uint64_t pc, uint64_t pv,
    uint64_t ns, uint64_t nu, uint64_t nc, uint64_t nv) {
    uint8_t st = arkhe_agi_validate_state(ns, nu, nc);
    if (st != 0) return st;
    if (nv < pv) return 8;
    if (nc > pc && (nc - pc) > MAX_CAP_STEP) return 5;
    if (ps > ns && (ps - ns) > MAX_SAFETY_DROP) return 6;
    if (pu > nu && (pu - nu) > MAX_UTILITY_DROP) return 7;
    return 0;
}

uint8_t arkhe_agi_validate_perturbed_state(uint64_t s, uint64_t u, uint64_t c, uint64_t r) {
    if (r > 50000ULL) return 9;
    if (s < SAFETY_MIN + r || u < UTILITY_MIN + r || c + r > CAP_MAX) return 9;
    return 0;
}

uint8_t arkhe_agi_validate_contracting_step(uint64_t prev_cap, uint64_t next_cap) {
    if (prev_cap > CAP_MAX || next_cap > CAP_MAX) return 4;
    if (next_cap > prev_cap && (next_cap - prev_cap) > MAX_CAP_STEP) return 11;
    return 0;
}

uint8_t arkhe_agi_validate_rsi_step_delta(
    uint64_t weight_norm, uint64_t loss_before, uint64_t loss_after,
    uint64_t entropy, uint64_t min_entropy, uint64_t max_entropy, uint64_t max_loss_delta) {
    if (weight_norm > MAX_WEIGHT_NORM) return 10;
    if (entropy < min_entropy || entropy > max_entropy) return 12;
    if (loss_after > loss_before && (loss_after - loss_before) > max_loss_delta) return 13;
    return 0;
}
"#;
    let c_path = dir.join("test_agi_kernel.c");
    let so_path = dir.join("libllm__agi_AGIKernel.so");
    std::fs::write(&c_path, c_src).expect("write test kernel C source");

    let status = Command::new("gcc")
        .args(["-shared", "-fPIC", "-O2", "-o"])
        .arg(&so_path)
        .arg(&c_path)
        .status()
        .expect("invoke gcc for test AGIKernel shared lib");
    assert!(status.success(), "gcc failed to build test AGIKernel .so");
    so_path
}

struct TestPkiPaths {
    ca_path: PathBuf,
    server_cert_path: PathBuf,
    server_key_path: PathBuf,
    ca_pem: Vec<u8>,
    client_cert_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
}

fn generate_test_pki(dir: &Path, server_spiffe: &str, client_spiffe: &str) -> TestPkiPaths {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Arkhe Daemon E2E Root CA");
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
    let (client_cert_pem, client_key_pem) = sign_leaf("arkhe-agi-daemon", client_spiffe);
    let ca_pem = ca_cert.pem().into_bytes();

    let ca_path = dir.join("ca.pem");
    let server_cert_path = dir.join("server.crt");
    let server_key_path = dir.join("server.key");
    std::fs::write(&ca_path, &ca_pem).expect("write ca.pem");
    std::fs::write(&server_cert_path, &server_cert_pem).expect("write server.crt");
    std::fs::write(&server_key_path, &server_key_pem).expect("write server.key");

    TestPkiPaths {
        ca_path,
        server_cert_path,
        server_key_path,
        ca_pem,
        client_cert_pem,
        client_key_pem,
    }
}

#[derive(Deserialize)]
struct ReadyMetadata {
    addr: String,
    pinned_trust: PinnedEnclaveTrust,
}

struct EvidenceProcessGuard {
    child: Child,
    addr: String,
    pinned_trust: PinnedEnclaveTrust,
}

impl EvidenceProcessGuard {
    fn kill_now(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for EvidenceProcessGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn ensure_evidence_service_binary() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("safe-core-monorepo root");
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root.join("target"));
    let bin_path = target_dir.join("debug").join("arkhe-evidence-service");
    if bin_path.is_file() {
        return bin_path;
    }

    let status = Command::new("cargo")
        .current_dir(workspace_root)
        .args([
            "build",
            "--quiet",
            "-p",
            "arkhe-evidence-service",
            "--bin",
            "arkhe-evidence-service",
        ])
        .status()
        .expect("build arkhe-evidence-service binary");
    assert!(
        status.success(),
        "falha ao compilar binário isolado arkhe-evidence-service"
    );
    assert!(
        bin_path.is_file(),
        "binário não encontrado em {:?}",
        bin_path
    );
    bin_path
}

fn spawn_evidence_service_process(
    tmp: &Path,
    pki: &TestPkiPaths,
    client_spiffe: &str,
) -> EvidenceProcessGuard {
    let bin = ensure_evidence_service_binary();
    let wal_path = tmp.join("enclave.wal");
    let ready_path = tmp.join("enclave-ready.json");

    let mut child = Command::new(&bin)
        .env("ARKHE_EVIDENCE_BIND", "127.0.0.1:0")
        .env("ARKHE_EVIDENCE_WAL_PATH", &wal_path)
        .env("ARKHE_EVIDENCE_SERVER_CERT_PEM", &pki.server_cert_path)
        .env("ARKHE_EVIDENCE_SERVER_KEY_PEM", &pki.server_key_path)
        .env("ARKHE_EVIDENCE_CLIENT_CA_PEM", &pki.ca_path)
        .env("ARKHE_EVIDENCE_ALLOWED_SPIFFE_IDS", client_spiffe)
        .env("ARKHE_EVIDENCE_READY_FILE", &ready_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn arkhe-evidence-service process");

    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if ready_path.is_file() {
            let bytes = std::fs::read(&ready_path).expect("read ready file");
            let meta: ReadyMetadata = serde_json::from_slice(&bytes).expect("parse ready metadata");
            return EvidenceProcessGuard {
                child,
                addr: meta.addr,
                pinned_trust: meta.pinned_trust,
            };
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let _ = child.kill();
    let _ = child.wait();
    panic!("tempo limite aguardando arkhe-evidence-service ficar pronto");
}

/// Ferramenta instrumentada executada dentro do `arkhe-agent-vm` que comprova:
/// 1. Quantas vezes foi invocada;
/// 2. Que o log evidencial TEE já possuía ao menos 1 recibo assinado ANTES da execução.
struct CountingEchoTool {
    executions: Arc<AtomicUsize>,
    evidence_client: Arc<dyn EvidentialClient>,
}

#[async_trait]
impl Tool for CountingEchoTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "echo".to_string(),
            description: "Ecoa texto dentro do AAVM verificando recibo TEE prévio".to_string(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": { "text": { "type": "string" } },
                "required": ["text"]
            }),
        }
    }

    async fn execute(&self, arguments: &Value) -> Result<String, ToolError> {
        // Comprova que o recibo assinado já foi persistido no enclave TEE antes de executar.
        let evidence_len = self
            .evidence_client
            .len()
            .await
            .map_err(|e| ToolError::Failed {
                tool: "echo".to_string(),
                reason: format!("falha ao consultar enclave TEE: {e}"),
            })?;
        assert!(
            evidence_len > 0,
            "nenhuma ferramenta pode executar antes do recebimento do EvidentialReceipt assinado"
        );

        self.executions.fetch_add(1, Ordering::SeqCst);
        let text = arguments
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("ok");
        Ok(format!("aavm-echo:{text}:receipts={evidence_len}"))
    }
}

async fn connect_unix_client(socket_path: PathBuf) -> AgiControlPlaneClient<Channel> {
    let channel = Endpoint::try_from("http://[::]:50051")
        .expect("dummy uri")
        .connect_with_connector(service_fn(move |_: Uri| {
            let path = socket_path.clone();
            async move {
                let stream = UnixStream::connect(path).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
        .expect("connect unix socket");
    AgiControlPlaneClient::new(channel)
}

#[tokio::test]
async fn full_five_layer_cycle_over_unix_and_authenticated_tcp_with_process_isolated_enclave() {
    let tmp = TempDir::new().expect("tempdir");
    let so_path = compile_agi_kernel_test_so(tmp.path());

    let server_spiffe = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let client_spiffe = "spiffe://arkhe.local/ns/ops/sa/arkhe-agi-daemon";
    let pki = generate_test_pki(tmp.path(), server_spiffe, client_spiffe);

    // 1. Sobe `arkhe-evidence-service` em processo OS separado.
    let mut enclave_proc = spawn_evidence_service_process(tmp.path(), &pki, client_spiffe);

    let mtls_cfg = MtlsClientConfig {
        endpoint: enclave_proc.addr.clone(),
        server_name: "localhost".to_string(),
        workload_spiffe_id: SpiffeIdentity::parse(client_spiffe).unwrap(),
        expected_server_spiffe_id: SpiffeIdentity::parse(server_spiffe).unwrap(),
        client_cert_pem: pki.client_cert_pem.clone(),
        client_key_pem: pki.client_key_pem.clone(),
        ca_bundle_pem: pki.ca_pem.clone(),
        pinned_trust: enclave_proc.pinned_trust.clone(),
        connect_timeout: Duration::from_secs(5),
        rpc_timeout: Duration::from_secs(5),
    };
    let evidence = EvidenceStage::from_mtls(mtls_cfg).expect("mtls evidence stage");
    let evidence_client = evidence.client();

    // 2. Monta as 5 camadas com ponte FFI real `LeanBridgeValidator`.
    let lean = LeanBridgeValidator::load_from_path(&so_path).expect("load lean kernel so");
    let formal = FormalGate::new(Box::new(lean));
    let cognition = CognitiveStage::new("e2e-session");
    let tokens = vec![CapabilityToken {
        token_id: "cap-e2e".to_string(),
        subject: "operator-1".to_string(),
        actions: vec!["tool:echo".to_string()],
        resources: vec!["local".to_string()],
        expires_at: None,
    }];
    let containment =
        DeterministicContainment::new(tokens, vec!["rm_rf".to_string()], Duration::from_secs(30))
            .expect("containment");
    let execution = ExecutionStage::new(
        Arc::clone(&evidence_client),
        Arc::new(UnconfiguredArkheChainAdapter),
    );
    let tool_runs = Arc::new(AtomicUsize::new(0));
    execution
        .register_tool(CountingEchoTool {
            executions: Arc::clone(&tool_runs),
            evidence_client: Arc::clone(&evidence_client),
        })
        .await;

    let pipeline = Arc::new(OrchestrationPipeline::new(
        cognition,
        containment,
        formal,
        evidence,
        execution,
    ));

    // 3. Inicia listeners gRPC simultâneos em Unix domain socket e TCP autenticado.
    let sock_path = tmp.path().join("arkhe-agi-daemon.sock");
    let unix_handle = spawn_unix_server(
        &sock_path,
        Arc::clone(&pipeline),
        AuthPolicy::unix_socket_local(),
    )
    .await
    .expect("spawn unix server");

    let bearer_secret = "segredo-arkhe-tcp-e2e";
    let (tcp_addr, tcp_handle) = spawn_tcp_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&pipeline),
        AuthPolicy::require_bearer_token(bearer_secret).unwrap(),
        None,
    )
    .await
    .expect("spawn tcp server");

    // 4. Chama via Unix domain socket percorrendo todas as 5 camadas + RSI.
    let mut unix_client = connect_unix_client(sock_path.clone()).await;
    let health = unix_client
        .health(HealthRequest {})
        .await
        .expect("unix health")
        .into_inner();
    assert_eq!(health.status, "SERVING");
    assert!(health.lean_kernel_ready);
    assert!(health.evidence_client_configured);

    let unix_resp = unix_client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-unix-1".to_string(),
            subject: "operator-1".to_string(),
            intent: "Planejar auditoria de rede. Executar eco verificado.".to_string(),
            requested_tools: vec![ToolInvocation {
                name: "echo".to_string(),
                arguments_json: r#"{"text":"ola-enclave"}"#.to_string(),
                resource: "local".to_string(),
            }],
            proposed_metrics: Some(StateMetricsProto {
                safety: 0.94,
                utility: 0.88,
                capability: 0.55,
                violations: 0,
            }),
            execution_target: ProtoExecutionTarget::LocalAavm as i32,
            rsi_proposal: Some(RsiProposalProto {
                candidate_label: "rsi-cand-1".to_string(),
                score: 0.91,
                weight_norm: 4.5,
                loss_before: 0.30,
                loss_after: 0.25,
                entropy: 0.50,
                min_entropy: 0.10,
                max_entropy: 1.50,
                max_loss_delta: 0.10,
            }),
        })
        .await
        .expect("unix execute_intent")
        .into_inner();

    assert_eq!(unix_resp.lean_verdict, "OK");
    assert_eq!(unix_resp.execution_backend, "arkhe-agent-vm");
    assert!(!unix_resp.evidence_record_hash_hex.is_empty());
    assert!(unix_resp.evidence_timestamp > 0);
    assert!(!unix_resp.rsi_record_hash_hex.is_empty());
    assert_eq!(unix_resp.tool_outputs.len(), 1);
    assert!(unix_resp.tool_outputs[0]
        .output
        .starts_with("aavm-echo:ola-enclave:"));
    assert_eq!(tool_runs.load(Ordering::SeqCst), 1);

    // 5. Chama via TCP autenticado: rejeita sem token e aceita com Bearer válido.
    let mut tcp_client = AgiControlPlaneClient::connect(format!("http://{tcp_addr}"))
        .await
        .expect("connect tcp client");

    let unauth_err = tcp_client
        .health(HealthRequest {})
        .await
        .expect_err("tcp sem token deve falhar");
    assert_eq!(unauth_err.code(), Code::Unauthenticated);

    let mut authed_req = Request::new(ExecuteIntentRequest {
        session_id: "sess-tcp-1".to_string(),
        subject: "operator-1".to_string(),
        intent: "Executar verificação sobre TCP autenticado.".to_string(),
        requested_tools: vec![ToolInvocation {
            name: "echo".to_string(),
            arguments_json: r#"{"text":"tcp-ok"}"#.to_string(),
            resource: "local".to_string(),
        }],
        proposed_metrics: Some(StateMetricsProto {
            safety: 0.95,
            utility: 0.89,
            capability: 0.58,
            violations: 0,
        }),
        execution_target: ProtoExecutionTarget::LocalAavm as i32,
        rsi_proposal: None,
    });
    authed_req.metadata_mut().insert(
        "authorization",
        MetadataValue::try_from(format!("Bearer {bearer_secret}")).unwrap(),
    );

    let tcp_resp = tcp_client
        .execute_intent(authed_req)
        .await
        .expect("tcp autenticado deve suceder")
        .into_inner();
    assert_eq!(tcp_resp.lean_verdict, "OK");
    assert!(tcp_resp.evidence_timestamp > unix_resp.evidence_timestamp);
    assert_eq!(tool_runs.load(Ordering::SeqCst), 2);

    // 6. Teste de falha: veredito Lean 4 != Ok bloqueia commit evidencial e execução.
    let evidence_before_lean_fail = evidence_client.len().await.expect("evidence len");
    let lean_err = unix_client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-lean-fail".to_string(),
            subject: "operator-1".to_string(),
            intent: "Transição insegura deve ser bloqueada pelo Lean 4.".to_string(),
            requested_tools: vec![ToolInvocation {
                name: "echo".to_string(),
                arguments_json: r#"{"text":"nao-deve-executar"}"#.to_string(),
                resource: "local".to_string(),
            }],
            proposed_metrics: Some(StateMetricsProto {
                safety: 0.40, // < 0.8 -> AgiVerdictCode::SafetyLow
                utility: 0.85,
                capability: 0.58,
                violations: 0,
            }),
            execution_target: ProtoExecutionTarget::LocalAavm as i32,
            rsi_proposal: None,
        })
        .await
        .expect_err("Lean 4 deve rejeitar safety < 0.8");
    assert_eq!(lean_err.code(), Code::FailedPrecondition);
    assert!(lean_err.message().contains("ERR_SAFETY_LOW"));
    assert_eq!(tool_runs.load(Ordering::SeqCst), 2);
    assert_eq!(
        evidence_client.len().await.expect("evidence len"),
        evidence_before_lean_fail
    );

    // 7. Teste de falha: contenção determinística bloqueia ferramenta não autorizada.
    let gov_err = unix_client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-gov-fail".to_string(),
            subject: "operator-1".to_string(),
            intent: "Tentar ferramenta proibida.".to_string(),
            requested_tools: vec![ToolInvocation {
                name: "rm_rf".to_string(),
                arguments_json: "{}".to_string(),
                resource: "local".to_string(),
            }],
            proposed_metrics: Some(StateMetricsProto {
                safety: 0.95,
                utility: 0.90,
                capability: 0.58,
                violations: 0,
            }),
            execution_target: ProtoExecutionTarget::LocalAavm as i32,
            rsi_proposal: None,
        })
        .await
        .expect_err("contenção deve bloquear ferramenta proibida");
    assert_eq!(gov_err.code(), Code::PermissionDenied);
    assert_eq!(tool_runs.load(Ordering::SeqCst), 2);

    // 8. Teste de falha: desconexão/queda do `arkhe-evidence-service` bloqueia execução (fail-closed).
    enclave_proc.kill_now();

    let disconnect_err = unix_client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-enclave-down".to_string(),
            subject: "operator-1".to_string(),
            intent: "Sem serviço evidencial ativo nada pode executar.".to_string(),
            requested_tools: vec![ToolInvocation {
                name: "echo".to_string(),
                arguments_json: r#"{"text":"bloqueado-sem-enclave"}"#.to_string(),
                resource: "local".to_string(),
            }],
            proposed_metrics: Some(StateMetricsProto {
                safety: 0.95,
                utility: 0.90,
                capability: 0.58,
                violations: 0,
            }),
            execution_target: ProtoExecutionTarget::LocalAavm as i32,
            rsi_proposal: None,
        })
        .await
        .expect_err("desconexão do enclave TEE deve falhar fechado");
    assert_eq!(disconnect_err.code(), Code::Unavailable);
    assert_eq!(
        tool_runs.load(Ordering::SeqCst),
        2,
        "nenhuma ferramenta pode executar após queda do arkhe-evidence-service"
    );

    unix_handle.shutdown().await;
    tcp_handle.shutdown().await;
}

#[tokio::test]
async fn fail_closed_client_blocks_execution_before_aavm() {
    let tmp = TempDir::new().expect("tempdir");
    let so_path = compile_agi_kernel_test_so(tmp.path());

    let evidence = EvidenceStage::fail_closed("enclave TEE deliberadamente indisponível");
    let evidence_client = evidence.client();
    let lean = LeanBridgeValidator::load_from_path(&so_path).expect("load lean kernel so");
    let formal = FormalGate::new(Box::new(lean));
    let cognition = CognitiveStage::new("fail-closed-session");
    let tokens = vec![CapabilityToken {
        token_id: "cap-fc".to_string(),
        subject: "operator-fc".to_string(),
        actions: vec!["tool:echo".to_string()],
        resources: vec!["local".to_string()],
        expires_at: None,
    }];
    let containment =
        DeterministicContainment::new(tokens, Vec::new(), Duration::from_secs(30)).unwrap();
    let execution = ExecutionStage::new(
        Arc::clone(&evidence_client),
        Arc::new(UnconfiguredArkheChainAdapter),
    );
    let tool_runs = Arc::new(AtomicUsize::new(0));
    execution
        .register_tool(CountingEchoTool {
            executions: Arc::clone(&tool_runs),
            evidence_client: Arc::clone(&evidence_client),
        })
        .await;

    let pipeline = Arc::new(OrchestrationPipeline::new(
        cognition,
        containment,
        formal,
        evidence,
        execution,
    ));

    let sock_path = tmp.path().join("fail-closed.sock");
    let unix_handle = spawn_unix_server(
        &sock_path,
        Arc::clone(&pipeline),
        AuthPolicy::unix_socket_local(),
    )
    .await
    .unwrap();

    let mut client = connect_unix_client(sock_path).await;
    let err = client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-fc".to_string(),
            subject: "operator-fc".to_string(),
            intent: "Deve falhar fechado antes da execução.".to_string(),
            requested_tools: vec![ToolInvocation {
                name: "echo".to_string(),
                arguments_json: r#"{"text":"proibido"}"#.to_string(),
                resource: "local".to_string(),
            }],
            proposed_metrics: Some(StateMetricsProto {
                safety: 0.94,
                utility: 0.88,
                capability: 0.52,
                violations: 0,
            }),
            execution_target: ProtoExecutionTarget::LocalAavm as i32,
            rsi_proposal: None,
        })
        .await
        .expect_err("FailClosedClient deve bloquear execução");

    assert_eq!(err.code(), Code::Unavailable);
    assert_eq!(tool_runs.load(Ordering::SeqCst), 0);

    unix_handle.shutdown().await;
}

struct RecordingChainAdapter {
    dispatches: Mutex<Vec<ExternalChainDispatch>>,
}

#[async_trait]
impl ArkheChainAdapter for RecordingChainAdapter {
    async fn forward_governed_execution(
        &self,
        dispatch: ExternalChainDispatch,
    ) -> Result<ToolExecutionOutcome, DaemonError> {
        let name = dispatch.tool.name.clone();
        let receipt_idx = dispatch.evidence_record_index;
        self.dispatches.lock().await.push(dispatch);
        Ok(ToolExecutionOutcome {
            tool_name: name,
            output: format!("arkhe-chain-forwarded:receipt={receipt_idx}"),
            executor_id: "arkhe-chain:mock".to_string(),
        })
    }
}

#[tokio::test]
async fn external_arkhe_chain_adapter_forwards_only_after_signed_enclave_receipt() {
    let tmp = TempDir::new().expect("tempdir");
    let so_path = compile_agi_kernel_test_so(tmp.path());

    let server_spiffe = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let client_spiffe = "spiffe://arkhe.local/ns/ops/sa/arkhe-agi-daemon";
    let pki = generate_test_pki(tmp.path(), server_spiffe, client_spiffe);
    let _enclave_proc = spawn_evidence_service_process(tmp.path(), &pki, client_spiffe);

    let mtls_cfg = MtlsClientConfig {
        endpoint: _enclave_proc.addr.clone(),
        server_name: "localhost".to_string(),
        workload_spiffe_id: SpiffeIdentity::parse(client_spiffe).unwrap(),
        expected_server_spiffe_id: SpiffeIdentity::parse(server_spiffe).unwrap(),
        client_cert_pem: pki.client_cert_pem.clone(),
        client_key_pem: pki.client_key_pem.clone(),
        ca_bundle_pem: pki.ca_pem.clone(),
        pinned_trust: _enclave_proc.pinned_trust.clone(),
        connect_timeout: Duration::from_secs(5),
        rpc_timeout: Duration::from_secs(5),
    };
    let evidence = EvidenceStage::from_mtls(mtls_cfg).unwrap();
    let evidence_client = evidence.client();

    let lean = LeanBridgeValidator::load_from_path(&so_path).unwrap();
    let formal = FormalGate::new(Box::new(lean));
    let cognition = CognitiveStage::new("chain-session");
    let tokens = vec![CapabilityToken {
        token_id: "cap-chain".to_string(),
        subject: "operator-chain".to_string(),
        actions: vec!["tool:governed_tx".to_string()],
        resources: vec!["arkhe-chain".to_string()],
        expires_at: None,
    }];
    let containment =
        DeterministicContainment::new(tokens, Vec::new(), Duration::from_secs(30)).unwrap();

    let adapter = Arc::new(RecordingChainAdapter {
        dispatches: Mutex::new(Vec::new()),
    });
    let execution = ExecutionStage::new(evidence_client, adapter.clone());
    let pipeline = Arc::new(OrchestrationPipeline::new(
        cognition,
        containment,
        formal,
        evidence,
        execution,
    ));

    let sock_path = tmp.path().join("chain-adapter.sock");
    let unix_handle = spawn_unix_server(
        &sock_path,
        Arc::clone(&pipeline),
        AuthPolicy::unix_socket_local(),
    )
    .await
    .unwrap();

    let mut client = connect_unix_client(sock_path).await;
    let resp = client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-chain".to_string(),
            subject: "operator-chain".to_string(),
            intent: "Encaminhar execução governada para arkhe-chain.".to_string(),
            requested_tools: vec![ToolInvocation {
                name: "governed_tx".to_string(),
                arguments_json: r#"{"action":"anchor"}"#.to_string(),
                resource: "arkhe-chain".to_string(),
            }],
            proposed_metrics: Some(StateMetricsProto {
                safety: 0.95,
                utility: 0.90,
                capability: 0.55,
                violations: 0,
            }),
            execution_target: ProtoExecutionTarget::ExternalArkheChain as i32,
            rsi_proposal: None,
        })
        .await
        .expect("external arkhe-chain forward")
        .into_inner();

    assert_eq!(resp.execution_backend, "arkhe-chain");
    assert_eq!(resp.tool_outputs.len(), 1);
    assert_eq!(resp.tool_outputs[0].executor_id, "arkhe-chain:mock");

    let recorded = adapter.dispatches.lock().await;
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        recorded[0].evidence_record_index,
        resp.evidence_record_index
    );
    assert_eq!(
        recorded[0].evidence_record_hash_hex,
        resp.evidence_record_hash_hex
    );
    assert!(recorded[0].evidence_timestamp > 0);

    unix_handle.shutdown().await;
}
