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
    spawn_tcp_server, spawn_unix_server, ArkheChainAdapter, AuthPolicy, CognitiveStage,
    DeterministicContainment, EvidenceStage, ExecutionStage, FormalGate, HttpArkheChainAdapter,
    LeanBridgeValidator, OrchestrationPipeline, UnconfiguredArkheChainAdapter,
};
use arkhe_evidence_client::{MtlsClientConfig, PinnedEnclaveTrust, SpiffeIdentity};
use arkhe_governance::capability::CapabilityToken;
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

    /// Token Bearer obrigatório para autenticar chamadas no listener TCP.
    #[arg(long, env = "ARKHE_DAEMON_AUTH_TOKEN")]
    auth_token: Option<String>,

    /// Caminho do Unix domain socket para o plano de controle local.
    #[arg(
        long,
        env = "ARKHE_DAEMON_UNIX_SOCKET",
        default_value = "/tmp/arkhe-agi-daemon.sock"
    )]
    unix_socket: PathBuf,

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
    let pinned_trust: PinnedEnclaveTrust = serde_json::from_slice(&trust_bytes)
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
    let formal = FormalGate::new(Box::new(lean_validator));

    let evidence = build_evidence_stage(&cli)?;
    let evidence_client = evidence.client();

    let cognition = CognitiveStage::new("arkhe-agi-daemon");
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
        Some(ep) => Arc::new(HttpArkheChainAdapter::new(ep.clone())),
        None => Arc::new(UnconfiguredArkheChainAdapter),
    };
    let execution = ExecutionStage::new(evidence_client, chain_adapter);

    let pipeline = Arc::new(OrchestrationPipeline::new(
        cognition,
        containment,
        formal,
        evidence,
        execution,
    ));

    let unix_handle = spawn_unix_server(
        &cli.unix_socket,
        Arc::clone(&pipeline),
        AuthPolicy::unix_socket_local(),
    )
    .await?;
    tracing::info!(
        unix_socket = %cli.unix_socket.display(),
        "arkhe-agi-daemon escutando em Unix domain socket"
    );

    let tcp_handle = if cli.unix_only {
        None
    } else {
        let token = cli.auth_token.clone().ok_or(
            "ARKHE_DAEMON_AUTH_TOKEN ou --auth-token é obrigatório para habilitar o listener TCP autenticado",
        )?;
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
    let _ = std::fs::remove_file(&cli.unix_socket);
    Ok(())
}
