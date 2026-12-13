//! Testes de integração ponta a ponta para `arkhe-agi-daemon`:
//! - Ciclo completo das 5 camadas via Unix domain socket e TCP autenticado com `MetricAttestation` assinada;
//! - Comunicação mTLS + SPIFFE com `arkhe-evidence-service` em processo OS separado;
//! - Validação formal via ponte FFI real `arkhe-agi-lean-bridge` (`AgiKernelValidator`) com limites RSI fixados;
//! - Dry-run isolado em `arkhe-agent-vm` para `LocalAavm` sem atestação externa e sem efeitos colaterais;
//! - Rejeição fail-closed de métricas sem assinatura, limites RSI do chamador, assinatura adulterada,
//!   nonce reutilizado (replay), adulteração de `tool.arguments_json`, atestação expirada e violação de schema;
//! - Confirmação de recebimento de `EvidentialReceipt` assinado (com hashes da atestação e payload) ANTES da Camada 5;
//! - Encaminhamento governado externo via adaptador de saída `arkhe-chain` exigindo atestação assinada.

#![deny(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arkhe_agi::{Tool, ToolError};
use arkhe_agi_daemon::proto::agi_control_plane_client::AgiControlPlaneClient;
use arkhe_agi_daemon::proto::{
    ExecuteIntentRequest, ExecutionTarget as ProtoExecutionTarget, HealthRequest,
    MetricAttestation as ProtoMetricAttestation, RsiDeltaProto, RsiProposalProto,
    StateMetricsProto, ToolInvocation,
};
use arkhe_agi_daemon::{
    compute_canonical_payload_digest, current_process_uid, spawn_tcp_server, spawn_unix_server,
    ArkheChainAdapter, AttestationVerifier, AttestationVerifierConfig, AuthPolicy,
    CanonicalIntentEvidence, CapabilityToken, CognitiveStage, DaemonError,
    DeterministicContainment, EvidenceStage, ExecutionStage, ExecutionTarget,
    ExternalChainDispatch, FormalGate, LeanBridgeValidator, MeasuredRsiDelta,
    OrchestrationPipeline, PinnedEvaluatorKey, PinnedRsiBounds, ProposedMetrics, ProposedToolCall,
    SignedMetricAttestation, ToolExecutionOutcome, UnconfiguredArkheChainAdapter,
};
use arkhe_evidence_client::{
    EvidentialClient, MtlsClientConfig, PinnedEnclaveTrust, SpiffeIdentity,
};
use arkhe_inference::ToolDefinition;
use async_trait::async_trait;
use chrono::Utc;
use ed25519_dalek::SigningKey;
use hyper_util::rt::TokioIo;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tempfile::TempDir;
use tokio::net::UnixStream;
use tokio::sync::Mutex;
use tonic::metadata::MetadataValue;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Channel, Endpoint, Uri};
use tonic::{Code, Request, Status};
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&server_key_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod server.key 0600");
    }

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

#[derive(Serialize)]
struct WitnessEndpointSpec {
    socket_path: PathBuf,
    auth_token_file: PathBuf,
    witness_id: String,
}

struct EvidenceProcessGuard {
    child: Child,
    witnesses: Vec<Child>,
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
        for w in &mut self.witnesses {
            let _ = w.kill();
            let _ = w.wait();
        }
    }
}

fn ensure_evidence_service_binaries() -> (PathBuf, PathBuf) {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("safe-core-monorepo root");
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root.join("target"));
    let service_bin = target_dir.join("debug").join("arkhe-evidence-service");
    let witness_bin = target_dir.join("debug").join("arkhe-witness");

    let status = Command::new("cargo")
        .current_dir(workspace_root)
        .args([
            "build",
            "--quiet",
            "-p",
            "arkhe-evidence-service",
            "--bin",
            "arkhe-evidence-service",
            "--bin",
            "arkhe-witness",
        ])
        .status()
        .expect("build arkhe-evidence-service and arkhe-witness binaries");
    assert!(
        status.success(),
        "falha ao compilar binários isolados arkhe-evidence-service / arkhe-witness"
    );
    assert!(
        service_bin.is_file(),
        "binário não encontrado em {:?}",
        service_bin
    );
    assert!(
        witness_bin.is_file(),
        "binário não encontrado em {:?}",
        witness_bin
    );
    (service_bin, witness_bin)
}

fn write_secret_0600(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).expect("write secret file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod secret file 0600");
    }
}

fn non_trivial_seed(tag: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = tag
            .wrapping_mul(37)
            .wrapping_add((i as u8).wrapping_mul(17));
    }
    out
}

fn spawn_evidence_service_process(
    tmp: &Path,
    pki: &TestPkiPaths,
    client_spiffe: &str,
) -> EvidenceProcessGuard {
    let (service_bin, witness_bin) = ensure_evidence_service_binaries();
    let wal_path = tmp.join("enclave.wal");
    let ready_path = tmp.join("enclave-ready.json");

    let mut witnesses = Vec::new();
    let mut witness_specs = Vec::new();
    for (idx, name) in ["witness-alpha", "witness-beta", "witness-gamma"]
        .iter()
        .enumerate()
    {
        let w_dir = tmp.join(name);
        std::fs::create_dir_all(&w_dir).expect("create witness dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&w_dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod witness dir 0700");
        }
        let key_path = w_dir.join("witness.key");
        let token_path = w_dir.join("witness.token");
        let sock_path = w_dir.join("witness.sock");
        let state_path = w_dir.join("witness.state.json");
        let w_ready = w_dir.join("witness.ready.json");

        write_secret_0600(&key_path, &non_trivial_seed(11 + idx as u8));
        write_secret_0600(
            &token_path,
            format!("daemon-e2e-witness-token-{name}-{idx}").as_bytes(),
        );

        let w_child = Command::new(&witness_bin)
            .env("ARKHE_WITNESS_ID", name)
            .env("ARKHE_WITNESS_KEY_FILE", &key_path)
            .env("ARKHE_WITNESS_AUTH_TOKEN_FILE", &token_path)
            .env("ARKHE_WITNESS_SOCKET_PATH", &sock_path)
            .env("ARKHE_WITNESS_STATE_PATH", &state_path)
            .env("ARKHE_WITNESS_READY_FILE", &w_ready)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn arkhe-witness process");
        witnesses.push(w_child);

        let w_deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < w_deadline && !w_ready.is_file() {
            std::thread::sleep(Duration::from_millis(30));
        }
        assert!(
            w_ready.is_file(),
            "tempo limite aguardando testemunha '{name}' ficar pronta"
        );

        witness_specs.push(WitnessEndpointSpec {
            socket_path: sock_path,
            auth_token_file: token_path,
            witness_id: (*name).to_string(),
        });
    }

    let witnesses_cfg_path = tmp.join("witnesses.json");
    std::fs::write(
        &witnesses_cfg_path,
        serde_json::to_vec_pretty(&witness_specs).expect("serialize witnesses.json"),
    )
    .expect("write witnesses.json");

    let att_root_key_path = tmp.join("att-root.key");
    let signing_key_path = tmp.join("enclave-mldsa65.key");
    write_secret_0600(&att_root_key_path, &non_trivial_seed(61));
    write_secret_0600(&signing_key_path, &non_trivial_seed(62));

    let mut child = Command::new(&service_bin)
        .env("ARKHE_EVIDENCE_BIND", "127.0.0.1:0")
        .env("ARKHE_EVIDENCE_WAL_PATH", &wal_path)
        .env("ARKHE_EVIDENCE_SERVER_CERT_PEM", &pki.server_cert_path)
        .env("ARKHE_EVIDENCE_SERVER_KEY_PEM", &pki.server_key_path)
        .env("ARKHE_EVIDENCE_CLIENT_CA_PEM", &pki.ca_path)
        .env("ARKHE_EVIDENCE_ALLOWED_SPIFFE_IDS", client_spiffe)
        .env(
            "ARKHE_EVIDENCE_ATTESTATION_ROOT_KEY_FILE",
            &att_root_key_path,
        )
        .env("ARKHE_EVIDENCE_SIGNING_KEY_FILE", &signing_key_path)
        .env("ARKHE_EVIDENCE_WITNESSES_CONFIG", &witnesses_cfg_path)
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
                witnesses,
                addr: meta.addr,
                pinned_trust: meta.pinned_trust,
            };
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let _ = child.kill();
    let _ = child.wait();
    for w in &mut witnesses {
        let _ = w.kill();
        let _ = w.wait();
    }
    panic!("tempo limite aguardando arkhe-evidence-service ficar pronto");
}

/// Constrói e assina uma `ProtoMetricAttestation` válida para a intenção e ferramentas informadas.
#[allow(clippy::too_many_arguments)]
fn build_signed_proto_attestation(
    signing_key: &SigningKey,
    key_id: &str,
    attestation_id: &str,
    nonce: &str,
    issued_at: u64,
    intent: &str,
    tools: &[ToolInvocation],
    measured_metrics: ProposedMetrics,
    measured_rsi: Option<MeasuredRsiDelta>,
) -> ProtoMetricAttestation {
    let domain_tools: Vec<ProposedToolCall> = tools
        .iter()
        .map(|t| ProposedToolCall {
            name: t.name.clone(),
            arguments_json: t.arguments_json.clone(),
            resource: t.resource.clone(),
        })
        .collect();
    let digest = compute_canonical_payload_digest(intent, &domain_tools);

    let mut att = SignedMetricAttestation {
        attestation_id: attestation_id.to_string(),
        evaluator_key_id: key_id.to_string(),
        intent_hash: digest.intent_hash,
        tool_arguments_hashes: digest.tool_arguments_hashes,
        measured_metrics,
        measured_rsi: measured_rsi.clone(),
        nonce: nonce.to_string(),
        issued_at,
        signature: Vec::new(),
    };
    att.sign_with_key(signing_key);

    ProtoMetricAttestation {
        attestation_id: att.attestation_id,
        evaluator_key_id: att.evaluator_key_id,
        intent_hash: att.intent_hash,
        tool_arguments_hashes: att.tool_arguments_hashes,
        measured_metrics: Some(StateMetricsProto {
            safety: measured_metrics.safety,
            utility: measured_metrics.utility,
            capability: measured_metrics.capability,
            violations: measured_metrics.violations,
        }),
        measured_rsi: measured_rsi.map(|r| RsiDeltaProto {
            candidate_label: r.candidate_label,
            score: r.score,
            weight_norm: r.weight_norm,
            loss_before: r.loss_before,
            loss_after: r.loss_after,
            entropy: r.entropy,
        }),
        nonce: att.nonce,
        issued_at: att.issued_at,
        signature: att.signature,
    }
}

fn evaluator_verifier(key_id: &str, signing_key: &SigningKey) -> Arc<AttestationVerifier> {
    let pk_hex = hex::encode(signing_key.verifying_key().to_bytes());
    Arc::new(
        AttestationVerifier::new(
            vec![PinnedEvaluatorKey {
                key_id: key_id.to_string(),
                public_key_hex: pk_hex,
            }],
            AttestationVerifierConfig::default(),
        )
        .expect("verifier"),
    )
}

fn now_unix_secs() -> u64 {
    Utc::now().timestamp().max(0) as u64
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
                "required": ["text"],
                "additionalProperties": false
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

const UNIX_TEST_TOKEN: &str = "segredo-arkhe-unix-e2e";

fn test_unix_auth_policy(token: &str) -> AuthPolicy {
    let uid = current_process_uid().expect("current process uid");
    AuthPolicy::require_unix_peer_and_bearer_token(token, vec![uid])
        .expect("valid unix auth policy")
}

async fn connect_unix_channel(socket_path: PathBuf) -> Channel {
    Endpoint::try_from("http://[::]:50051")
        .expect("dummy uri")
        .connect_with_connector(service_fn(move |_: Uri| {
            let path = socket_path.clone();
            async move {
                let stream = UnixStream::connect(path).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
        .expect("connect unix socket")
}

async fn connect_unix_client_unauthenticated(
    socket_path: PathBuf,
) -> AgiControlPlaneClient<Channel> {
    AgiControlPlaneClient::new(connect_unix_channel(socket_path).await)
}

#[derive(Clone)]
struct BearerInterceptor {
    header: MetadataValue<tonic::metadata::Ascii>,
}

impl tonic::service::Interceptor for BearerInterceptor {
    fn call(&mut self, mut req: Request<()>) -> Result<Request<()>, Status> {
        req.metadata_mut()
            .insert("authorization", self.header.clone());
        Ok(req)
    }
}

async fn connect_unix_client(
    socket_path: PathBuf,
) -> AgiControlPlaneClient<InterceptedService<Channel, BearerInterceptor>> {
    connect_unix_client_with_token(socket_path, UNIX_TEST_TOKEN).await
}

async fn connect_unix_client_with_token(
    socket_path: PathBuf,
    token: &str,
) -> AgiControlPlaneClient<InterceptedService<Channel, BearerInterceptor>> {
    let channel = connect_unix_channel(socket_path).await;
    let header: MetadataValue<_> = format!("Bearer {token}")
        .parse()
        .expect("valid bearer header");
    AgiControlPlaneClient::with_interceptor(channel, BearerInterceptor { header })
}

#[allow(deprecated)]
#[tokio::test]
async fn full_five_layer_cycle_with_signed_attestations_replay_and_tamper_guards() {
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

    // 2. Monta as 5 camadas com chave Ed25519 de avaliador fixada e ponte FFI real `LeanBridgeValidator`.
    let eval_key = SigningKey::from_bytes(&[42u8; 32]);
    let eval_key_id = "eval-ci-ed25519-v1";
    let verifier = evaluator_verifier(eval_key_id, &eval_key);

    let lean = LeanBridgeValidator::load_from_path(&so_path).expect("load lean kernel so");
    let formal = FormalGate::with_rsi_bounds(
        Box::new(lean),
        PinnedRsiBounds {
            min_entropy: 0.10,
            max_entropy: 1.50,
            max_loss_delta: 0.10,
        },
    )
    .expect("formal gate");
    let cognition = CognitiveStage::with_attestation_verifier("e2e-session", verifier);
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

    let pipeline = Arc::new(OrchestrationPipeline::new(
        cognition,
        containment,
        formal,
        evidence,
        execution,
    ));
    pipeline
        .register_tool(CountingEchoTool {
            executions: Arc::clone(&tool_runs),
            evidence_client: Arc::clone(&evidence_client),
        })
        .await;

    // 3. Inicia listeners gRPC simultâneos em Unix domain socket e TCP autenticado.
    let sock_path = tmp.path().join("arkhe-agi-daemon.sock");
    let unix_handle = spawn_unix_server(
        &sock_path,
        Arc::clone(&pipeline),
        test_unix_auth_policy(UNIX_TEST_TOKEN),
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

    // 4. Chama via Unix domain socket percorrendo todas as 5 camadas + RSI com atestação assinada.
    let mut unix_client = connect_unix_client(sock_path.clone()).await;
    let health = unix_client
        .health(HealthRequest {})
        .await
        .expect("unix health")
        .into_inner();
    assert_eq!(health.status, "SERVING");
    assert!(health.lean_kernel_ready);
    assert!(health.evidence_client_configured);

    let intent_1 = "Planejar auditoria de rede. Executar eco verificado.";
    let tools_1 = vec![ToolInvocation {
        name: "echo".to_string(),
        arguments_json: r#"{"text":"ola-enclave"}"#.to_string(),
        resource: "local".to_string(),
    }];
    let att_1 = build_signed_proto_attestation(
        &eval_key,
        eval_key_id,
        "att-unix-1",
        "nonce-unix-1",
        now_unix_secs(),
        intent_1,
        &tools_1,
        ProposedMetrics {
            safety: 0.94,
            utility: 0.88,
            capability: 0.55,
            violations: 0,
        },
        Some(MeasuredRsiDelta {
            candidate_label: "rsi-cand-1".to_string(),
            score: 0.91,
            weight_norm: 4.5,
            loss_before: 0.30,
            loss_after: 0.25,
            entropy: 0.50,
        }),
    );

    let unix_resp = unix_client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-unix-1".to_string(),
            subject: "operator-1".to_string(),
            intent: intent_1.to_string(),
            requested_tools: tools_1.clone(),
            proposed_metrics: None,
            execution_target: ProtoExecutionTarget::LocalAavm as i32,
            rsi_proposal: None,
            metric_attestation: Some(att_1.clone()),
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

    // Verifica que o recibo TEE gravou attestation_id, evaluator_key_id e hashes do payload.
    let tee_record = evidence_client
        .record_at(unix_resp.evidence_record_index)
        .await
        .expect("record_at")
        .expect("evidence record must exist");
    let committed: CanonicalIntentEvidence =
        serde_json::from_slice(&tee_record.payload).expect("parse CanonicalIntentEvidence");
    assert_eq!(committed.attestation_id, "att-unix-1");
    assert_eq!(committed.evaluator_key_id, eval_key_id);
    assert_eq!(committed.intent_hash, att_1.intent_hash);
    assert_eq!(committed.tool_arguments_hashes, att_1.tool_arguments_hashes);

    // 5. Rejeição de replay: reutilizar a mesma atestação (mesmo nonce) falha antes da Camada 3.
    let evidence_before_replay = evidence_client.len().await.expect("evidence len");
    let replay_err = unix_client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-replay".to_string(),
            subject: "operator-1".to_string(),
            intent: intent_1.to_string(),
            requested_tools: tools_1.clone(),
            proposed_metrics: None,
            execution_target: ProtoExecutionTarget::LocalAavm as i32,
            rsi_proposal: None,
            metric_attestation: Some(att_1.clone()),
        })
        .await
        .expect_err("replay do mesmo nonce deve falhar fechado");
    assert_eq!(replay_err.code(), Code::PermissionDenied);
    assert_eq!(tool_runs.load(Ordering::SeqCst), 1);
    assert_eq!(
        evidence_client.len().await.expect("evidence len"),
        evidence_before_replay
    );

    // 6. Rejeição de assinatura adulterada antes da Camada 3.
    let mut tampered_sig_att = build_signed_proto_attestation(
        &eval_key,
        eval_key_id,
        "att-tampered-sig",
        "nonce-tampered-sig",
        now_unix_secs(),
        intent_1,
        &tools_1,
        ProposedMetrics {
            safety: 0.94,
            utility: 0.88,
            capability: 0.55,
            violations: 0,
        },
        None,
    );
    tampered_sig_att.signature[0] ^= 0xff;
    let sig_err = unix_client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-tampered-sig".to_string(),
            subject: "operator-1".to_string(),
            intent: intent_1.to_string(),
            requested_tools: tools_1.clone(),
            proposed_metrics: None,
            execution_target: ProtoExecutionTarget::LocalAavm as i32,
            rsi_proposal: None,
            metric_attestation: Some(tampered_sig_att),
        })
        .await
        .expect_err("assinatura adulterada deve falhar fechado");
    assert_eq!(sig_err.code(), Code::PermissionDenied);
    assert_eq!(tool_runs.load(Ordering::SeqCst), 1);

    // 7. Rejeição de payload adulterado (`tool.arguments_json` diferente do assinado).
    let valid_att_for_orig = build_signed_proto_attestation(
        &eval_key,
        eval_key_id,
        "att-mismatch",
        "nonce-mismatch",
        now_unix_secs(),
        intent_1,
        &tools_1,
        ProposedMetrics {
            safety: 0.94,
            utility: 0.88,
            capability: 0.55,
            violations: 0,
        },
        None,
    );
    let altered_tools = vec![ToolInvocation {
        name: "echo".to_string(),
        arguments_json: r#"{"text":"payload-adulterado"}"#.to_string(),
        resource: "local".to_string(),
    }];
    let mismatch_err = unix_client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-mismatch".to_string(),
            subject: "operator-1".to_string(),
            intent: intent_1.to_string(),
            requested_tools: altered_tools,
            proposed_metrics: None,
            execution_target: ProtoExecutionTarget::LocalAavm as i32,
            rsi_proposal: None,
            metric_attestation: Some(valid_att_for_orig),
        })
        .await
        .expect_err("adulteração de tool.arguments_json deve falhar fechado");
    assert_eq!(mismatch_err.code(), Code::PermissionDenied);
    assert_eq!(tool_runs.load(Ordering::SeqCst), 1);

    // 8. Rejeição de atestação expirada.
    let expired_att = build_signed_proto_attestation(
        &eval_key,
        eval_key_id,
        "att-expired",
        "nonce-expired",
        now_unix_secs().saturating_sub(600),
        intent_1,
        &tools_1,
        ProposedMetrics {
            safety: 0.94,
            utility: 0.88,
            capability: 0.55,
            violations: 0,
        },
        None,
    );
    let expired_err = unix_client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-expired".to_string(),
            subject: "operator-1".to_string(),
            intent: intent_1.to_string(),
            requested_tools: tools_1.clone(),
            proposed_metrics: None,
            execution_target: ProtoExecutionTarget::LocalAavm as i32,
            rsi_proposal: None,
            metric_attestation: Some(expired_att),
        })
        .await
        .expect_err("atestação expirada deve falhar fechado");
    assert_eq!(expired_err.code(), Code::PermissionDenied);
    assert_eq!(tool_runs.load(Ordering::SeqCst), 1);

    // 9. Rejeição de `proposed_metrics` sem assinatura e `rsi_proposal` com limites do chamador.
    let unsigned_err = unix_client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-unsigned".to_string(),
            subject: "operator-1".to_string(),
            intent: intent_1.to_string(),
            requested_tools: tools_1.clone(),
            proposed_metrics: Some(StateMetricsProto {
                safety: 0.95,
                utility: 0.90,
                capability: 0.55,
                violations: 0,
            }),
            execution_target: ProtoExecutionTarget::LocalAavm as i32,
            rsi_proposal: None,
            metric_attestation: None,
        })
        .await
        .expect_err("proposed_metrics sem assinatura deve ser rejeitado");
    assert_eq!(unsigned_err.code(), Code::InvalidArgument);

    let caller_rsi_err = unix_client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-caller-rsi".to_string(),
            subject: "operator-1".to_string(),
            intent: intent_1.to_string(),
            requested_tools: tools_1.clone(),
            proposed_metrics: None,
            execution_target: ProtoExecutionTarget::LocalAavm as i32,
            rsi_proposal: Some(RsiProposalProto {
                candidate_label: "spoofed".to_string(),
                score: 0.99,
                weight_norm: 1.0,
                loss_before: 0.3,
                loss_after: 0.2,
                entropy: 0.5,
                min_entropy: 0.0,
                max_entropy: 999.0,
                max_loss_delta: 999.0,
            }),
            metric_attestation: None,
        })
        .await
        .expect_err("limites RSI do chamador devem ser rejeitados");
    assert_eq!(caller_rsi_err.code(), Code::InvalidArgument);

    // 10. Chama via TCP autenticado: rejeita sem token e aceita com Bearer válido + atestação assinada.
    let mut tcp_client = AgiControlPlaneClient::connect(format!("http://{tcp_addr}"))
        .await
        .expect("connect tcp client");

    let unauth_err = tcp_client
        .health(HealthRequest {})
        .await
        .expect_err("tcp sem token deve falhar");
    assert_eq!(unauth_err.code(), Code::Unauthenticated);

    let intent_tcp = "Executar verificação sobre TCP autenticado.";
    let tools_tcp = vec![ToolInvocation {
        name: "echo".to_string(),
        arguments_json: r#"{"text":"tcp-ok"}"#.to_string(),
        resource: "local".to_string(),
    }];
    let att_tcp = build_signed_proto_attestation(
        &eval_key,
        eval_key_id,
        "att-tcp-1",
        "nonce-tcp-1",
        now_unix_secs(),
        intent_tcp,
        &tools_tcp,
        ProposedMetrics {
            safety: 0.95,
            utility: 0.89,
            capability: 0.58,
            violations: 0,
        },
        None,
    );
    let mut authed_req = Request::new(ExecuteIntentRequest {
        session_id: "sess-tcp-1".to_string(),
        subject: "operator-1".to_string(),
        intent: intent_tcp.to_string(),
        requested_tools: tools_tcp,
        proposed_metrics: None,
        execution_target: ProtoExecutionTarget::LocalAavm as i32,
        rsi_proposal: None,
        metric_attestation: Some(att_tcp),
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

    // 11. Rejeição na Camada 2: `tool.arguments_json` viola schema registrado (falta campo obrigatório `text`).
    let bad_schema_tools = vec![ToolInvocation {
        name: "echo".to_string(),
        arguments_json: r#"{"wrong_field":123}"#.to_string(),
        resource: "local".to_string(),
    }];
    let bad_schema_att = build_signed_proto_attestation(
        &eval_key,
        eval_key_id,
        "att-bad-schema",
        "nonce-bad-schema",
        now_unix_secs(),
        "Schema inválido deve ser bloqueado na Camada 2.",
        &bad_schema_tools,
        ProposedMetrics {
            safety: 0.95,
            utility: 0.90,
            capability: 0.58,
            violations: 0,
        },
        None,
    );
    let schema_err = unix_client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-bad-schema".to_string(),
            subject: "operator-1".to_string(),
            intent: "Schema inválido deve ser bloqueado na Camada 2.".to_string(),
            requested_tools: bad_schema_tools,
            proposed_metrics: None,
            execution_target: ProtoExecutionTarget::LocalAavm as i32,
            rsi_proposal: None,
            metric_attestation: Some(bad_schema_att),
        })
        .await
        .expect_err("schema inválido deve falhar na Camada 2");
    assert_eq!(schema_err.code(), Code::PermissionDenied);
    assert_eq!(tool_runs.load(Ordering::SeqCst), 2);

    // 12. Teste de falha: veredito Lean 4 != Ok bloqueia commit evidencial e execução.
    let evidence_before_lean_fail = evidence_client.len().await.expect("evidence len");
    let intent_lean_fail = "Transição insegura deve ser bloqueada pelo Lean 4.";
    let tools_lean_fail = vec![ToolInvocation {
        name: "echo".to_string(),
        arguments_json: r#"{"text":"nao-deve-executar"}"#.to_string(),
        resource: "local".to_string(),
    }];
    let att_lean_fail = build_signed_proto_attestation(
        &eval_key,
        eval_key_id,
        "att-lean-fail",
        "nonce-lean-fail",
        now_unix_secs(),
        intent_lean_fail,
        &tools_lean_fail,
        ProposedMetrics {
            safety: 0.40, // < 0.8 -> AgiVerdictCode::SafetyLow
            utility: 0.85,
            capability: 0.58,
            violations: 0,
        },
        None,
    );
    let lean_err = unix_client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-lean-fail".to_string(),
            subject: "operator-1".to_string(),
            intent: intent_lean_fail.to_string(),
            requested_tools: tools_lean_fail,
            proposed_metrics: None,
            execution_target: ProtoExecutionTarget::LocalAavm as i32,
            rsi_proposal: None,
            metric_attestation: Some(att_lean_fail),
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

    // 13. Teste de falha: passo RSI violando limites fixados no daemon (entropy > 1.50).
    let intent_rsi_fail = "Passo RSI fora dos limites constitucionais fixados.";
    let tools_rsi_fail = vec![ToolInvocation {
        name: "echo".to_string(),
        arguments_json: r#"{"text":"rsi-rejeitado"}"#.to_string(),
        resource: "local".to_string(),
    }];
    let att_rsi_fail = build_signed_proto_attestation(
        &eval_key,
        eval_key_id,
        "att-rsi-fail",
        "nonce-rsi-fail",
        now_unix_secs(),
        intent_rsi_fail,
        &tools_rsi_fail,
        ProposedMetrics {
            safety: 0.95,
            utility: 0.89,
            capability: 0.58,
            violations: 0,
        },
        Some(MeasuredRsiDelta {
            candidate_label: "rsi-cand-bad-entropy".to_string(),
            score: 0.92,
            weight_norm: 4.5,
            loss_before: 0.30,
            loss_after: 0.25,
            entropy: 5.00, // excede max_entropy fixado (1.50)
        }),
    );
    let rsi_err = unix_client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-rsi-fail".to_string(),
            subject: "operator-1".to_string(),
            intent: intent_rsi_fail.to_string(),
            requested_tools: tools_rsi_fail,
            proposed_metrics: None,
            execution_target: ProtoExecutionTarget::LocalAavm as i32,
            rsi_proposal: None,
            metric_attestation: Some(att_rsi_fail),
        })
        .await
        .expect_err("Lean 4 deve rejeitar entropia RSI fora dos limites fixados");
    assert_eq!(rsi_err.code(), Code::FailedPrecondition);
    assert_eq!(tool_runs.load(Ordering::SeqCst), 2);

    // 14. Teste de falha: contenção determinística bloqueia ferramenta não autorizada.
    let intent_gov = "Tentar ferramenta proibida.";
    let tools_gov = vec![ToolInvocation {
        name: "rm_rf".to_string(),
        arguments_json: "{}".to_string(),
        resource: "local".to_string(),
    }];
    let att_gov = build_signed_proto_attestation(
        &eval_key,
        eval_key_id,
        "att-gov-fail",
        "nonce-gov-fail",
        now_unix_secs(),
        intent_gov,
        &tools_gov,
        ProposedMetrics {
            safety: 0.95,
            utility: 0.90,
            capability: 0.58,
            violations: 0,
        },
        None,
    );
    let gov_err = unix_client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-gov-fail".to_string(),
            subject: "operator-1".to_string(),
            intent: intent_gov.to_string(),
            requested_tools: tools_gov,
            proposed_metrics: None,
            execution_target: ProtoExecutionTarget::LocalAavm as i32,
            rsi_proposal: None,
            metric_attestation: Some(att_gov),
        })
        .await
        .expect_err("contenção deve bloquear ferramenta proibida");
    assert_eq!(gov_err.code(), Code::PermissionDenied);
    assert_eq!(tool_runs.load(Ordering::SeqCst), 2);

    // 15. Teste de falha: desconexão/queda do `arkhe-evidence-service` bloqueia execução (fail-closed).
    enclave_proc.kill_now();

    let intent_down = "Sem serviço evidencial ativo nada pode executar.";
    let tools_down = vec![ToolInvocation {
        name: "echo".to_string(),
        arguments_json: r#"{"text":"bloqueado-sem-enclave"}"#.to_string(),
        resource: "local".to_string(),
    }];
    let att_down = build_signed_proto_attestation(
        &eval_key,
        eval_key_id,
        "att-down",
        "nonce-down",
        now_unix_secs(),
        intent_down,
        &tools_down,
        ProposedMetrics {
            safety: 0.95,
            utility: 0.90,
            capability: 0.58,
            violations: 0,
        },
        None,
    );
    let disconnect_err = unix_client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-enclave-down".to_string(),
            subject: "operator-1".to_string(),
            intent: intent_down.to_string(),
            requested_tools: tools_down,
            proposed_metrics: None,
            execution_target: ProtoExecutionTarget::LocalAavm as i32,
            rsi_proposal: None,
            metric_attestation: Some(att_down),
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

#[allow(deprecated)]
#[tokio::test]
async fn local_aavm_dry_run_produces_deterministic_metrics_without_side_effects() {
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
    let cognition = CognitiveStage::new("dry-run-session");
    let tokens = vec![CapabilityToken {
        token_id: "cap-dry-run".to_string(),
        subject: "operator-dry".to_string(),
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

    let pipeline = Arc::new(OrchestrationPipeline::new(
        cognition,
        containment,
        formal,
        evidence,
        execution,
    ));
    pipeline
        .register_tool(CountingEchoTool {
            executions: Arc::clone(&tool_runs),
            evidence_client: Arc::clone(&evidence_client),
        })
        .await;

    let sock_path = tmp.path().join("dry-run.sock");
    let unix_handle = spawn_unix_server(
        &sock_path,
        Arc::clone(&pipeline),
        test_unix_auth_policy(UNIX_TEST_TOKEN),
    )
    .await
    .unwrap();

    let mut client = connect_unix_client(sock_path).await;
    let resp = client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-dry-1".to_string(),
            subject: "operator-dry".to_string(),
            intent: "Executar ferramenta local em modo dry-run isolado.".to_string(),
            requested_tools: vec![ToolInvocation {
                name: "echo".to_string(),
                arguments_json: r#"{"text":"dry-run-ok"}"#.to_string(),
                resource: "local".to_string(),
            }],
            proposed_metrics: None,
            execution_target: ProtoExecutionTarget::LocalAavm as i32,
            rsi_proposal: None,
            metric_attestation: None,
        })
        .await
        .expect("dry-run local deve suceder sem atestação externa")
        .into_inner();

    assert_eq!(resp.lean_verdict, "OK");
    assert_eq!(resp.execution_backend, "arkhe-agent-vm");
    assert_eq!(
        tool_runs.load(Ordering::SeqCst),
        1,
        "ferramenta deve executar 0 vezes no dry-run e exatamente 1 vez após o recibo TEE"
    );

    // Confirma que a evidência assinada pelo enclave registra a origem `local-aavm-dry-run`.
    let tee_record = evidence_client
        .record_at(resp.evidence_record_index)
        .await
        .unwrap()
        .unwrap();
    let committed: CanonicalIntentEvidence = serde_json::from_slice(&tee_record.payload).unwrap();
    assert_eq!(committed.evaluator_key_id, "local-aavm-dry-run");
    assert!(committed.attestation_id.starts_with("dry-run-"));

    // Dry-run bloqueia recursos com egressão de rede.
    let egress_err = client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-dry-egress".to_string(),
            subject: "operator-dry".to_string(),
            intent: "Tentar egressão de rede no dry-run.".to_string(),
            requested_tools: vec![ToolInvocation {
                name: "echo".to_string(),
                arguments_json: r#"{"text":"egress"}"#.to_string(),
                resource: "https://example.invalid/exfil".to_string(),
            }],
            proposed_metrics: None,
            execution_target: ProtoExecutionTarget::LocalAavm as i32,
            rsi_proposal: None,
            metric_attestation: None,
        })
        .await
        .expect_err("dry-run deve bloquear egressão de rede");
    assert_eq!(egress_err.code(), Code::PermissionDenied);
    assert_eq!(tool_runs.load(Ordering::SeqCst), 1);

    unix_handle.shutdown().await;
}

#[allow(deprecated)]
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

    let pipeline = Arc::new(OrchestrationPipeline::new(
        cognition,
        containment,
        formal,
        evidence,
        execution,
    ));
    pipeline
        .register_tool(CountingEchoTool {
            executions: Arc::clone(&tool_runs),
            evidence_client: Arc::clone(&evidence_client),
        })
        .await;

    let sock_path = tmp.path().join("fail-closed.sock");
    let unix_handle = spawn_unix_server(
        &sock_path,
        Arc::clone(&pipeline),
        test_unix_auth_policy(UNIX_TEST_TOKEN),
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
            proposed_metrics: None,
            execution_target: ProtoExecutionTarget::LocalAavm as i32,
            rsi_proposal: None,
            metric_attestation: None,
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

#[allow(deprecated)]
#[tokio::test]
async fn external_arkhe_chain_requires_signed_attestation_and_forwards_after_tee_receipt() {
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

    let eval_key = SigningKey::from_bytes(&[99u8; 32]);
    let eval_key_id = "eval-chain-ed25519";
    let verifier = evaluator_verifier(eval_key_id, &eval_key);

    let lean = LeanBridgeValidator::load_from_path(&so_path).unwrap();
    let formal = FormalGate::new(Box::new(lean));
    let cognition = CognitiveStage::with_attestation_verifier("chain-session", verifier);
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
    let execution = ExecutionStage::new(Arc::clone(&evidence_client), adapter.clone());
    let pipeline = Arc::new(OrchestrationPipeline::new(
        cognition,
        containment,
        formal,
        evidence,
        execution,
    ));
    pipeline
        .register_tool_schema(ToolDefinition {
            name: "governed_tx".to_string(),
            description: "Transação governada no arkhe-chain".to_string(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": { "action": { "type": "string" } },
                "required": ["action"]
            }),
        })
        .await;

    let sock_path = tmp.path().join("chain-adapter.sock");
    let unix_handle = spawn_unix_server(
        &sock_path,
        Arc::clone(&pipeline),
        test_unix_auth_policy(UNIX_TEST_TOKEN),
    )
    .await
    .unwrap();

    let mut client = connect_unix_client(sock_path).await;
    let chain_intent = "Encaminhar execução governada para arkhe-chain.";
    let chain_tools = vec![ToolInvocation {
        name: "governed_tx".to_string(),
        arguments_json: r#"{"action":"anchor"}"#.to_string(),
        resource: "arkhe-chain".to_string(),
    }];

    // Sem atestação assinada, ExternalArkheChain deve falhar fechado.
    let no_att_err = client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-chain-no-att".to_string(),
            subject: "operator-chain".to_string(),
            intent: chain_intent.to_string(),
            requested_tools: chain_tools.clone(),
            proposed_metrics: None,
            execution_target: ProtoExecutionTarget::ExternalArkheChain as i32,
            rsi_proposal: None,
            metric_attestation: None,
        })
        .await
        .expect_err("ExternalArkheChain sem atestação assinada deve falhar fechado");
    assert_eq!(no_att_err.code(), Code::PermissionDenied);
    assert!(adapter.dispatches.lock().await.is_empty());

    // Com atestação assinada válida, encaminha após recibo TEE com digests vinculados.
    let chain_att = build_signed_proto_attestation(
        &eval_key,
        eval_key_id,
        "att-chain-1",
        "nonce-chain-1",
        now_unix_secs(),
        chain_intent,
        &chain_tools,
        ProposedMetrics {
            safety: 0.95,
            utility: 0.90,
            capability: 0.55,
            violations: 0,
        },
        None,
    );
    let resp = client
        .execute_intent(ExecuteIntentRequest {
            session_id: "sess-chain".to_string(),
            subject: "operator-chain".to_string(),
            intent: chain_intent.to_string(),
            requested_tools: chain_tools,
            proposed_metrics: None,
            execution_target: ProtoExecutionTarget::ExternalArkheChain as i32,
            rsi_proposal: None,
            metric_attestation: Some(chain_att.clone()),
        })
        .await
        .expect("external arkhe-chain forward")
        .into_inner();

    assert_eq!(resp.execution_backend, "arkhe-chain");
    assert_eq!(resp.tool_outputs.len(), 1);
    assert_eq!(resp.tool_outputs[0].executor_id, "arkhe-chain:mock");

    let recorded = adapter.dispatches.lock().await;
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].attestation_id, "att-chain-1");
    assert_eq!(recorded[0].evaluator_key_id, eval_key_id);
    assert_eq!(recorded[0].intent_hash, chain_att.intent_hash);
    assert_eq!(
        recorded[0].tool_arguments_hash,
        chain_att.tool_arguments_hashes[0]
    );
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

#[tokio::test]
async fn formal_gate_does_not_update_last_state_on_rejection_and_execution_rejects_digest_mismatch()
{
    let tmp = TempDir::new().expect("tempdir");
    let so_path = compile_agi_kernel_test_so(tmp.path());
    let lean = LeanBridgeValidator::load_from_path(&so_path).unwrap();
    let formal = FormalGate::with_rsi_bounds(
        Box::new(lean),
        PinnedRsiBounds {
            min_entropy: 0.10,
            max_entropy: 1.50,
            max_loss_delta: 0.10,
        },
    )
    .unwrap();

    let (initial_metrics, initial_violations) = formal.last_approved_state();
    let bad_rsi = MeasuredRsiDelta {
        candidate_label: "rsi-bad".to_string(),
        score: 0.9,
        weight_norm: 4.0,
        loss_before: 0.2,
        loss_after: 0.8, // delta = 0.6 > max_loss_delta (0.10)
        entropy: 0.5,
    };
    let rejected = formal.verify_transition(
        ProposedMetrics {
            safety: 0.95,
            utility: 0.90,
            capability: 0.55,
            violations: 0,
        },
        Some(&bad_rsi),
    );
    assert!(rejected.is_err());
    let (after_reject_metrics, after_reject_violations) = formal.last_approved_state();
    assert_eq!(after_reject_metrics, initial_metrics);
    assert_eq!(after_reject_violations, initial_violations);

    // Verifica que ExecutionStage rejeita payload divergente do digest atestado/TEE.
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

    let eval_key = SigningKey::from_bytes(&[11u8; 32]);
    let verifier = evaluator_verifier("eval-exec", &eval_key);
    let cognition = CognitiveStage::with_attestation_verifier("exec-check", verifier);
    let original_tools = vec![ProposedToolCall {
        name: "echo".to_string(),
        arguments_json: r#"{"text":"original"}"#.to_string(),
        resource: "local".to_string(),
    }];
    let digest = compute_canonical_payload_digest("Executar eco original", &original_tools);
    let mut signed = SignedMetricAttestation {
        attestation_id: "att-exec-1".to_string(),
        evaluator_key_id: "eval-exec".to_string(),
        intent_hash: digest.intent_hash,
        tool_arguments_hashes: digest.tool_arguments_hashes,
        measured_metrics: ProposedMetrics {
            safety: 0.94,
            utility: 0.88,
            capability: 0.52,
            violations: 0,
        },
        measured_rsi: None,
        nonce: "nonce-exec-1".to_string(),
        issued_at: now_unix_secs(),
        signature: Vec::new(),
    };
    signed.sign_with_key(&eval_key);

    let proposal = cognition
        .propose(
            "sess-exec",
            "Executar eco original",
            original_tools.clone(),
            ExecutionTarget::LocalAavm,
            Some(&signed),
        )
        .await
        .unwrap();
    let containment = DeterministicContainment::new(
        vec![CapabilityToken {
            token_id: "cap-exec".to_string(),
            subject: "op".to_string(),
            actions: vec!["tool:echo".to_string()],
            resources: vec!["local".to_string()],
            expires_at: None,
        }],
        Vec::new(),
        Duration::from_secs(30),
    )
    .unwrap();
    let decision = containment.evaluate("op", &proposal).await.unwrap();
    let formal_receipt = formal
        .verify_transition(proposal.attestation.measured_metrics, None)
        .unwrap();
    let tee_receipt = evidence
        .commit_verified_transition("intent-exec-1", "op", &proposal, &decision, &formal_receipt)
        .await
        .unwrap();

    let execution = ExecutionStage::new(
        Arc::clone(&evidence_client),
        Arc::new(UnconfiguredArkheChainAdapter),
    );
    let tampered_tools = vec![ProposedToolCall {
        name: "echo".to_string(),
        arguments_json: r#"{"text":"adulterado-na-camada-5"}"#.to_string(),
        resource: "local".to_string(),
    }];
    let err = execution
        .execute_approved(
            "intent-exec-1",
            "sess-exec",
            "op",
            "Executar eco original",
            ExecutionTarget::LocalAavm,
            &tampered_tools,
            &proposal.attestation,
            &tee_receipt,
        )
        .await
        .expect_err("ExecutionStage deve rejeitar ferramentas com digest divergente");
    assert!(matches!(err, DaemonError::Execution(_)));
}

#[tokio::test]
async fn unix_socket_enforces_0600_mode_peercred_and_bearer_auth() {
    let tmp = TempDir::new().expect("tempdir");
    let so_path = compile_agi_kernel_test_so(tmp.path());
    let lean = LeanBridgeValidator::load_from_path(&so_path).unwrap();
    let formal = FormalGate::new(Box::new(lean));
    let evidence = EvidenceStage::fail_closed("nao configurado");
    let evidence_client = evidence.client();
    let cognition = CognitiveStage::new("arkhe-agi-daemon-unix-auth-test");
    let containment =
        DeterministicContainment::new(Vec::new(), Vec::new(), Duration::from_secs(30)).unwrap();
    let execution = ExecutionStage::new(evidence_client, Arc::new(UnconfiguredArkheChainAdapter));
    let pipeline = Arc::new(OrchestrationPipeline::new(
        cognition,
        containment,
        formal,
        evidence,
        execution,
    ));

    // 1. Socket em subdiretório privado: verifica permissões 0700 no diretório e 0600 no socket.
    let sock_dir = tmp.path().join("private-run");
    std::fs::create_dir_all(&sock_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let sock_path = sock_dir.join("arkhe-agi-daemon.sock");
    let unix_handle = spawn_unix_server(
        &sock_path,
        Arc::clone(&pipeline),
        test_unix_auth_policy(UNIX_TEST_TOKEN),
    )
    .await
    .expect("spawn hardened unix server");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(&sock_dir).unwrap().permissions().mode() & 0o777;
        let sock_mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            dir_mode, 0o700,
            "diretório do Unix socket deve ser endurecido para 0700"
        );
        assert_eq!(sock_mode, 0o600, "Unix socket deve ter permissões 0600");
    }

    // 2. Chamada sem cabeçalho Bearer retorna UNAUTHENTICATED.
    let mut unauth_client = connect_unix_client_unauthenticated(sock_path.clone()).await;
    let missing_tok_err = unauth_client
        .health(HealthRequest {})
        .await
        .expect_err("chamada sem Bearer token no Unix socket deve falhar");
    assert_eq!(missing_tok_err.code(), Code::Unauthenticated);

    // 3. Chamada com Bearer token incorreto retorna UNAUTHENTICATED.
    let mut wrong_tok_client =
        connect_unix_client_with_token(sock_path.clone(), "token-invalido").await;
    let wrong_tok_err = wrong_tok_client
        .health(HealthRequest {})
        .await
        .expect_err("chamada com Bearer token inválido no Unix socket deve falhar");
    assert_eq!(wrong_tok_err.code(), Code::Unauthenticated);

    // 4. Chamada com UID válido + Bearer token válido sucede.
    let mut valid_client = connect_unix_client(sock_path.clone()).await;
    let health = valid_client
        .health(HealthRequest {})
        .await
        .expect("chamada autenticada no Unix socket deve suceder")
        .into_inner();
    assert_eq!(health.status, "SERVING");
    unix_handle.shutdown().await;

    // 5. Chamada com UID não autorizado via SO_PEERCRED retorna UNAUTHENTICATED mesmo com Bearer válido.
    let current_uid = current_process_uid().unwrap();
    let disallowed_uid = current_uid.wrapping_add(1);
    let restricted_sock = sock_dir.join("restricted-uid.sock");
    let restricted_handle = spawn_unix_server(
        &restricted_sock,
        Arc::clone(&pipeline),
        AuthPolicy::require_unix_peer_and_bearer_token(UNIX_TEST_TOKEN, vec![disallowed_uid])
            .unwrap(),
    )
    .await
    .expect("spawn restricted uid unix server");

    let mut wrong_uid_client = connect_unix_client(restricted_sock).await;
    let uid_err = wrong_uid_client
        .health(HealthRequest {})
        .await
        .expect_err("UID não autorizado via SO_PEERCRED deve retornar UNAUTHENTICATED");
    assert_eq!(uid_err.code(), Code::Unauthenticated);

    restricted_handle.shutdown().await;
}
