//! Ponto de entrada executável do `arkhe-agi-daemon`.
//!
//! Inicializa o pipeline canônico de cinco camadas e expõe o plano de controle
//! gRPC simultaneamente sobre TCP autenticado e Unix domain socket.

#![deny(unsafe_code)]
#![warn(missing_docs)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arkhe_agi_daemon::{
    default_rsi_registry_path, default_unix_socket_path, parse_json_no_duplicate_keys,
    spawn_tcp_server, spawn_unix_server, ArkheChainAdapter, AttestationVerifier,
    AttestationVerifierConfig, AuthPolicy, CapabilityToken, CognitiveStage,
    DeterministicContainment, EvidenceStage, ExecutionStage, FormalGate, HttpArkheChainAdapter,
    InferenceEngineConfig, LeanBridgeValidator, OrchestrationPipeline, PinnedEvaluatorKey,
    RsiPolicyBounds, UnconfiguredArkheChainAdapter,
};
use arkhe_evidence_client::{MtlsClientConfig, PinnedEnclaveTrust, SpiffeIdentity};
use clap::Parser;
use tonic::transport::{Identity, ServerTlsConfig};

/// Opções de linha de comando do `arkhe-agi-daemon`.
#[derive(Debug, Parser)]
#[command(
    name = "arkhe-agi-daemon",
    about = "Daemon orquestrador canônico da AGI em safe-core-monorepo (gRPC TCP autenticado + Unix socket)"
)]
struct Cli {
    /// Endereço TCP para o plano de controle gRPC (requer `--auth-token`).
    #[arg(long, env = "ARKHE_DAEMON_TCP_ADDR", default_value = "127.0.0.1:50061")]
    tcp_addr: SocketAddr,

    /// Token Bearer obrigatório para autenticar chamadas no plano de controle gRPC (Unix e TCP).
    #[arg(long, env = "ARKHE_DAEMON_AUTH_TOKEN")]
    auth_token: Option<String>,

    /// Caminho do Unix domain socket para o plano de controle local
    /// (padrão: `$XDG_RUNTIME_DIR/arkhe-agi-daemon/arkhe-agi-daemon.sock` ou
    /// `/run/arkhe-agi-daemon/arkhe-agi-daemon.sock`).
    #[arg(long, env = "ARKHE_DAEMON_UNIX_SOCKET")]
    unix_socket: Option<PathBuf>,

    /// Lista separada por vírgulas de UIDs Unix autorizados via `SO_PEERCRED`
    /// (padrão: apenas o UID efetivo do próprio daemon).
    #[arg(long, env = "ARKHE_DAEMON_ALLOWED_UNIX_UIDS")]
    allowed_unix_uids: Option<String>,

    /// Desabilita o listener TCP (escuta apenas no Unix domain socket).
    #[arg(long, default_value_t = false)]
    unix_only: bool,

    /// Caminho opcional para certificado PEM TLS do listener TCP.
    #[arg(long, env = "ARKHE_DAEMON_TLS_CERT_PEM")]
    tls_cert_pem: Option<PathBuf>,

    /// Caminho opcional para chave privada PEM TLS do listener TCP.
    #[arg(long, env = "ARKHE_DAEMON_TLS_KEY_PEM")]
    tls_key_pem: Option<PathBuf>,

    /// Caminho opcional para a biblioteca compartilhada Lean 4 (`libllm__agi_AGIKernel.so`).
    #[arg(long, env = "ARKHE_AGI_KERNEL_LIB")]
    lean_kernel_lib: Option<PathBuf>,

    /// Endereço `host:porta` do serviço evidencial remoto `arkhe-evidence-service` (mTLS).
    #[arg(long, env = "ARKHE_EVIDENCE_ENDPOINT")]
    evidence_endpoint: Option<String>,

    /// Nome DNS/SNI TLS do serviço evidencial remoto.
    #[arg(long, env = "ARKHE_EVIDENCE_SERVER_NAME", default_value = "localhost")]
    evidence_server_name: String,

    /// SPIFFE ID desta carga de trabalho (`arkhe-agi-daemon`).
    #[arg(
        long,
        env = "ARKHE_EVIDENCE_WORKLOAD_SPIFFE",
        default_value = "spiffe://arkhe.local/ns/ops/sa/arkhe-agi-daemon"
    )]
    evidence_workload_spiffe: String,

    /// SPIFFE ID esperado do enclave `arkhe-evidence-service`.
    #[arg(
        long,
        env = "ARKHE_EVIDENCE_SERVER_SPIFFE",
        default_value = "spiffe://arkhe.local/ns/evidence/sa/tee-log"
    )]
    evidence_server_spiffe: String,

    /// Caminho do certificado cliente PEM mTLS.
    #[arg(long, env = "ARKHE_EVIDENCE_CLIENT_CERT_PEM")]
    evidence_client_cert_pem: Option<PathBuf>,

    /// Caminho da chave privada cliente PEM mTLS.
    #[arg(long, env = "ARKHE_EVIDENCE_CLIENT_KEY_PEM")]
    evidence_client_key_pem: Option<PathBuf>,

    /// Caminho do bundle CA PEM SPIRE.
    #[arg(long, env = "ARKHE_EVIDENCE_CA_BUNDLE_PEM")]
    evidence_ca_bundle_pem: Option<PathBuf>,

    /// Caminho do arquivo JSON com `PinnedEnclaveTrust` fixado.
    #[arg(long, env = "ARKHE_EVIDENCE_PINNED_TRUST_JSON")]
    evidence_pinned_trust_json: Option<PathBuf>,

    /// Endpoint HTTP opcional para encaminhamento governado externo a `arkhe-chain`.
    #[arg(long, env = "ARKHE_CHAIN_ENDPOINT")]
    arkhe_chain_endpoint: Option<String>,

    /// Caminho do arquivo JSON com chaves públicas Ed25519 de avaliadores fixadas no daemon.
    #[arg(long, env = "ARKHE_EVALUATOR_KEYS_JSON")]
    evaluator_keys_json: Option<PathBuf>,

    /// Idade máxima aceita para uma `MetricAttestation` assinada em segundos.
    #[arg(long, env = "ARKHE_ATTESTATION_MAX_AGE_SECS", default_value_t = 300)]
    attestation_max_age_secs: u64,

    /// Entropia mínima constitucional fixada no daemon para passos RSI.
    #[arg(long, env = "ARKHE_RSI_MIN_ENTROPY", default_value_t = 0.10)]
    rsi_min_entropy: f64,

    /// Entropia máxima constitucional fixada no daemon para passos RSI.
    #[arg(long, env = "ARKHE_RSI_MAX_ENTROPY", default_value_t = 1.50)]
    rsi_max_entropy: f64,

    /// Delta máximo de perda constitucional fixado no daemon para passos RSI.
    #[arg(long, env = "ARKHE_RSI_MAX_LOSS_DELTA", default_value_t = 0.10)]
    rsi_max_loss_delta: f64,

    /// Caminho persistente do banco `sled` utilizado pelo registro RSI do estágio cognitivo
    /// (padrão: `$XDG_STATE_HOME/arkhe-agi-daemon/rsi-registry`,
    /// `$XDG_RUNTIME_DIR/arkhe-agi-daemon/rsi-registry` ou
    /// `/var/lib/arkhe-agi-daemon/rsi-registry`).
    #[arg(long, env = "ARKHE_RSI_REGISTRY_PATH")]
    rsi_registry_path: Option<PathBuf>,

    /// Caminho opcional dos pesos do modelo para o motor de inferência real
    /// (`MistralRsEngine`, compilado com `--features mistralrs-backend`).
    #[arg(long, env = "ARKHE_INFERENCE_MODEL_PATH")]
    inference_model_path: Option<PathBuf>,

    /// Caminho obrigatório do manifesto JSON/TOML do `ModelRegistry` contendo
    /// `OpenWeightBundleSpec` validado para o motor de inferência real.
    #[arg(long, env = "ARKHE_INFERENCE_REGISTRY_MANIFEST")]
    inference_registry_manifest: Option<PathBuf>,

    /// Identificador opcional do modelo de inferência no formato `familia/nome`
    /// (padrão: `arkhe/daemon-planner`).
    #[arg(long, env = "ARKHE_INFERENCE_MODEL_ID")]
    inference_model_id: Option<String>,

    /// Proveniência imutável do bundle open-weight (URI, commit ou referência assinada).
    #[arg(long, env = "ARKHE_INFERENCE_BUNDLE_PROVENANCE")]
    inference_bundle_provenance: Option<String>,

    /// Digest SHA-256 hexadecimal (64 caracteres minúsculos) dos pesos do bundle open-weight.
    #[arg(long, env = "ARKHE_INFERENCE_BUNDLE_SHA256")]
    inference_bundle_sha256: Option<String>,

    /// Interface máxima permitida para o bundle open-weight (`advisory_only`, `read_only_query`
    /// ou `executable_with_tee`; padrão: `advisory_only`).
    #[arg(long, env = "ARKHE_INFERENCE_ALLOWED_INTERFACE")]
    inference_allowed_interface: Option<String>,
}

fn build_inference_engine_config(cli: &Cli) -> Result<InferenceEngineConfig, String> {
    let model_id = match &cli.inference_model_id {
        Some(raw) if !raw.trim().is_empty() => {
            InferenceEngineConfig::parse_model_id(raw).map_err(|e| e.to_string())?
        }
        _ => InferenceEngineConfig::default_model_id(),
    };
    let open_weight_bundle = InferenceEngineConfig::build_open_weight_bundle(
        cli.inference_bundle_provenance.as_deref(),
        cli.inference_bundle_sha256.as_deref(),
        cli.inference_allowed_interface.as_deref(),
    )
    .map_err(|e| e.to_string())?;
    Ok(InferenceEngineConfig {
        model_id,
        model_path: cli.inference_model_path.clone(),
        registry_manifest_path: cli.inference_registry_manifest.clone(),
        open_weight_bundle,
    })
}

fn build_attestation_verifier(cli: &Cli) -> Result<Arc<AttestationVerifier>, String> {
    let config = AttestationVerifierConfig {
        max_age_secs: cli.attestation_max_age_secs,
        ..AttestationVerifierConfig::default()
    };

    let Some(keys_path) = &cli.evaluator_keys_json else {
        tracing::warn!(
            "ARKHE_EVALUATOR_KEYS_JSON não configurado — atestações externas serão rejeitadas (fail-closed); apenas dry-run local em LocalAavm habilitado"
        );
        return Ok(Arc::new(
            AttestationVerifier::new(Vec::new(), config).map_err(|e| e.to_string())?,
        ));
    };

    let raw = std::fs::read(keys_path)
        .map_err(|e| format!("falha ao ler arquivo JSON de chaves de avaliadores: {e}"))?;
    let keys_value = parse_json_no_duplicate_keys(&raw)
        .map_err(|e| format!("JSON de chaves de avaliadores inválido (F0.1): {e}"))?;
    let keys: Vec<PinnedEvaluatorKey> = serde_json::from_value(keys_value)
        .map_err(|e| format!("JSON de chaves de avaliadores inválido: {e}"))?;

    let verifier = AttestationVerifier::new(keys, config).map_err(|e| e.to_string())?;
    tracing::info!(
        pinned_keys = verifier.pinned_key_count(),
        max_age_secs = cli.attestation_max_age_secs,
        "chaves públicas de avaliadores fixadas no daemon"
    );
    Ok(Arc::new(verifier))
}

fn build_evidence_stage(cli: &Cli) -> Result<EvidenceStage, String> {
    let Some(endpoint) = &cli.evidence_endpoint else {
        tracing::warn!(
            "ARKHE_EVIDENCE_ENDPOINT não configurado — operando em modo FailClosedClient"
        );
        return Ok(EvidenceStage::fail_closed(
            "serviço evidencial TEE não configurado (modo fail-closed)",
        ));
    };

    let cert_path = cli.evidence_client_cert_pem.as_ref().ok_or(
        "ARKHE_EVIDENCE_CLIENT_CERT_PEM obrigatório quando ARKHE_EVIDENCE_ENDPOINT é informado",
    )?;
    let key_path = cli.evidence_client_key_pem.as_ref().ok_or(
        "ARKHE_EVIDENCE_CLIENT_KEY_PEM obrigatório quando ARKHE_EVIDENCE_ENDPOINT é informado",
    )?;
    let ca_path = cli.evidence_ca_bundle_pem.as_ref().ok_or(
        "ARKHE_EVIDENCE_CA_BUNDLE_PEM obrigatório quando ARKHE_EVIDENCE_ENDPOINT é informado",
    )?;
    let trust_path = cli.evidence_pinned_trust_json.as_ref().ok_or(
        "ARKHE_EVIDENCE_PINNED_TRUST_JSON obrigatório quando ARKHE_EVIDENCE_ENDPOINT é informado",
    )?;

    let client_cert_pem = std::fs::read(cert_path)
        .map_err(|e| format!("falha ao ler certificado cliente mTLS: {e}"))?;
    let client_key_pem = std::fs::read(key_path)
        .map_err(|e| format!("falha ao ler chave privada cliente mTLS: {e}"))?;
    let ca_bundle_pem =
        std::fs::read(ca_path).map_err(|e| format!("falha ao ler CA bundle mTLS: {e}"))?;
    let trust_bytes = std::fs::read(trust_path)
        .map_err(|e| format!("falha ao ler PinnedEnclaveTrust JSON: {e}"))?;
    let trust_value = parse_json_no_duplicate_keys(&trust_bytes)
        .map_err(|e| format!("JSON de PinnedEnclaveTrust inválido (F0.1): {e}"))?;
    let pinned_trust: PinnedEnclaveTrust = serde_json::from_value(trust_value)
        .map_err(|e| format!("JSON de PinnedEnclaveTrust inválido: {e}"))?;

    let workload_spiffe_id = SpiffeIdentity::parse(&cli.evidence_workload_spiffe)
        .map_err(|e| format!("SPIFFE ID da carga de trabalho inválido: {e}"))?;
    let expected_server_spiffe_id = SpiffeIdentity::parse(&cli.evidence_server_spiffe)
        .map_err(|e| format!("SPIFFE ID esperado do enclave inválido: {e}"))?;

    let cfg = MtlsClientConfig {
        endpoint: endpoint.clone(),
        server_name: cli.evidence_server_name.clone(),
        workload_spiffe_id,
        expected_server_spiffe_id,
        client_cert_pem,
        client_key_pem,
        ca_bundle_pem,
        pinned_trust,
        connect_timeout: Duration::from_secs(5),
        rpc_timeout: Duration::from_secs(10),
    };

    EvidenceStage::from_mtls(cfg).map_err(|e| e.to_string())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    let lean_validator = match &cli.lean_kernel_lib {
        Some(path) => LeanBridgeValidator::load_from_path(path)?,
        None => LeanBridgeValidator::load_default()?,
    };
    let rsi_bounds = RsiPolicyBounds {
        min_entropy: cli.rsi_min_entropy,
        max_entropy: cli.rsi_max_entropy,
        max_loss_delta: cli.rsi_max_loss_delta,
    };
    let formal = FormalGate::with_rsi_bounds(Box::new(lean_validator), rsi_bounds)?;

    let evidence = build_evidence_stage(&cli)?;
    let evidence_client = evidence.client();

    let attestation_verifier = build_attestation_verifier(&cli)?;
    let inference_config = build_inference_engine_config(&cli)?;
    let rsi_registry_path = cli
        .rsi_registry_path
        .clone()
        .unwrap_or_else(default_rsi_registry_path);
    let cognition = CognitiveStage::with_config(
        "arkhe-agi-daemon",
        attestation_verifier,
        &rsi_registry_path,
        &inference_config,
    )?;
    tracing::info!(
        rsi_registry_path = %rsi_registry_path.display(),
        inference_model_id = %inference_config.model_id,
        "registro RSI persistente aberto com SledRegistryBackend e motor de inferência real resolvido"
    );
    let default_tokens = vec![CapabilityToken {
        token_id: "cap-operator-default".to_string(),
        subject: "operator".to_string(),
        actions: vec!["tool:echo".to_string()],
        resources: vec!["local".to_string()],
        expires_at: None,
    }];
    let containment =
        DeterministicContainment::new(default_tokens, Vec::new(), Duration::from_secs(30))?;

    let chain_adapter: Arc<dyn ArkheChainAdapter> = match &cli.arkhe_chain_endpoint {
        Some(ep) => Arc::new(HttpArkheChainAdapter::new(ep.clone())?),
        None => Arc::new(UnconfiguredArkheChainAdapter),
    };
    let execution = match evidence.pinned_trust().cloned() {
        Some(pinned_trust) => ExecutionStage::new(evidence_client, chain_adapter, pinned_trust),
        None => ExecutionStage::fail_closed(evidence_client, chain_adapter),
    };

    let pipeline = Arc::new(OrchestrationPipeline::new(
        cognition,
        containment,
        formal,
        evidence,
        execution,
    ));

    let token = cli.auth_token.clone().ok_or(
        "ARKHE_DAEMON_AUTH_TOKEN ou --auth-token é obrigatório para autenticar os listeners Unix e TCP",
    )?;
    let mut unix_auth = AuthPolicy::require_bearer_token(token.clone())?;
    if let Some(raw_uids) = &cli.allowed_unix_uids {
        let mut uids = Vec::new();
        for entry in raw_uids.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let uid: u32 = entry.parse().map_err(|e| {
                format!("UID Unix inválido em ARKHE_DAEMON_ALLOWED_UNIX_UIDS ('{entry}'): {e}")
            })?;
            uids.push(uid);
        }
        unix_auth = unix_auth.with_allowed_unix_uids(uids)?;
    }

    let unix_socket_path = cli
        .unix_socket
        .clone()
        .unwrap_or_else(default_unix_socket_path);
    let unix_handle =
        spawn_unix_server(&unix_socket_path, Arc::clone(&pipeline), unix_auth).await?;
    tracing::info!(
        unix_socket = %unix_socket_path.display(),
        "arkhe-agi-daemon escutando em Unix domain socket endurecido (0o600 + SO_PEERCRED + Bearer)"
    );

    let tcp_handle = if cli.unix_only {
        None
    } else {
        let auth = AuthPolicy::require_bearer_token(token)?;
        let tls_config = match (&cli.tls_cert_pem, &cli.tls_key_pem) {
            (Some(cert_path), Some(key_path)) => {
                let cert = std::fs::read(cert_path)?;
                let key = std::fs::read(key_path)?;
                Some(ServerTlsConfig::new().identity(Identity::from_pem(cert, key)))
            }
            (None, None) => None,
            _ => {
                return Err(
                    "informe ambos --tls-cert-pem e --tls-key-pem para habilitar TLS no TCP".into(),
                )
            }
        };
        let (addr, handle) =
            spawn_tcp_server(cli.tcp_addr, Arc::clone(&pipeline), auth, tls_config).await?;
        tracing::info!(tcp_addr = %addr, "arkhe-agi-daemon escutando em TCP autenticado");
        Some(handle)
    };

    tokio::signal::ctrl_c().await?;
    tracing::info!("sinal de encerramento recebido; finalizando arkhe-agi-daemon");

    unix_handle.shutdown().await;
    if let Some(handle) = tcp_handle {
        handle.shutdown().await;
    }
    let _ = std::fs::remove_file(&unix_socket_path);
    Ok(())
}
