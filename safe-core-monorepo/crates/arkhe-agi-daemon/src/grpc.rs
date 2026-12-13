//! Plano de controle gRPC sobre TCP autenticado (Bearer + TLS opcional) e Unix domain socket
//! endurecido com diretório `0o700`, modo de socket `0o600`, verificação `SO_PEERCRED` e
//! autenticação Bearer obrigatória.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use subtle::ConstantTimeEq;
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::oneshot;
use tokio_stream::wrappers::TcpListenerStream;
use tokio_stream::Stream;
use tonic::transport::{Server, ServerTlsConfig};
use tonic::{Request, Response, Status};

use crate::attestation::{MeasuredRsiDelta, SignedMetricAttestation};
use crate::cognition::{MeasuredMetrics, ProposedToolCall};
use crate::error::DaemonError;
use crate::execution::ExecutionTarget;
use crate::pipeline::{IntentRequest, SharedPipeline};
use crate::proto::agi_control_plane_server::{AgiControlPlane, AgiControlPlaneServer};
use crate::proto::{
    ExecuteIntentRequest, ExecuteIntentResponse, ExecutedToolOutput,
    ExecutionTarget as ProtoExecutionTarget, HealthRequest, HealthResponse,
};

/// Retorna o caminho padrão seguro do Unix domain socket fora de `/tmp`,
/// utilizando `$XDG_RUNTIME_DIR/arkhe-agi-daemon/arkhe-agi-daemon.sock` quando definido
/// ou `/run/arkhe-agi-daemon/arkhe-agi-daemon.sock` como fallback.
pub fn default_unix_socket_path() -> PathBuf {
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        if !runtime_dir.is_empty() {
            return PathBuf::from(runtime_dir)
                .join("arkhe-agi-daemon")
                .join("arkhe-agi-daemon.sock");
        }
    }
    PathBuf::from("/run/arkhe-agi-daemon/arkhe-agi-daemon.sock")
}

/// Obtém o UID efetivo do processo atual sem código `unsafe`.
#[cfg(unix)]
pub fn current_effective_uid() -> Result<u32, DaemonError> {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut parts = rest.split_whitespace();
                let _real = parts.next();
                if let Some(effective) = parts.next() {
                    if let Ok(uid) = effective.parse::<u32>() {
                        return Ok(uid);
                    }
                }
            }
        }
    }
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata("/proc/self").map_err(|e| {
        DaemonError::Unauthorized(format!("falha ao determinar UID efetivo do processo: {e}"))
    })?;
    Ok(meta.uid())
}

/// Obtém o UID efetivo do processo atual em plataformas não-Unix.
#[cfg(not(unix))]
pub fn current_effective_uid() -> Result<u32, DaemonError> {
    Ok(0)
}

/// Política de autenticação do plano de controle gRPC (TCP e Unix domain socket).
///
/// Exige sempre token Bearer em tempo constante e, para conexões Unix domain socket,
/// restringe chamadores via `SO_PEERCRED` à lista de UIDs autorizados.
#[derive(Debug, Clone)]
pub struct AuthPolicy {
    bearer_token: String,
    allowed_unix_uids: Option<Vec<u32>>,
}

impl AuthPolicy {
    /// Exige cabeçalho `authorization: Bearer <token>` em tempo constante
    /// (usado tanto em TCP quanto em Unix domain socket).
    pub fn require_bearer_token(token: impl Into<String>) -> Result<Self, DaemonError> {
        let token = token.into();
        if token.trim().is_empty() {
            return Err(DaemonError::Unauthorized(
                "token Bearer para o plano de controle gRPC não pode ser vazio".to_string(),
            ));
        }
        Ok(Self {
            bearer_token: token,
            allowed_unix_uids: None,
        })
    }

    /// Define explicitamente a lista de UIDs Unix autorizados via `SO_PEERCRED`.
    /// Falha fechado caso a lista seja vazia.
    pub fn with_allowed_unix_uids(mut self, uids: Vec<u32>) -> Result<Self, DaemonError> {
        if uids.is_empty() {
            return Err(DaemonError::Unauthorized(
                "lista de UIDs Unix autorizados não pode ser vazia".to_string(),
            ));
        }
        self.allowed_unix_uids = Some(uids);
        Ok(self)
    }

    /// Retorna a lista explícita de UIDs Unix autorizados, se configurada.
    pub fn allowed_unix_uids(&self) -> Option<&[u32]> {
        self.allowed_unix_uids.as_deref()
    }

    /// Valida o cabeçalho `authorization: Bearer <token>` em tempo constante
    /// antes de despachar a requisição ao pipeline.
    #[allow(clippy::result_large_err)]
    fn authorize<T>(&self, req: &Request<T>) -> Result<(), Status> {
        let header = req
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                Status::unauthenticated(
                    "cabeçalho `authorization: Bearer <token>` obrigatório no plano de controle gRPC",
                )
            })?;
        let provided = header.strip_prefix("Bearer ").ok_or_else(|| {
            Status::unauthenticated("formato de autenticação inválido; esperado `Bearer <token>`")
        })?;
        let eq = provided.as_bytes().ct_eq(self.bearer_token.as_bytes());
        if !bool::from(eq) {
            return Err(Status::unauthenticated("token Bearer inválido"));
        }
        Ok(())
    }
}

/// Serviço gRPC [`AgiControlPlane`] respaldado pelo [`crate::pipeline::OrchestrationPipeline`].
pub struct AgiControlPlaneService {
    pipeline: SharedPipeline,
    auth: AuthPolicy,
}

impl AgiControlPlaneService {
    /// Cria o serviço gRPC vinculado ao pipeline e à política de autenticação especificada.
    pub fn new(pipeline: SharedPipeline, auth: AuthPolicy) -> Self {
        Self { pipeline, auth }
    }

    /// Converte este serviço em um [`AgiControlPlaneServer`] pronto para o `tonic::transport::Server`.
    pub fn into_server(self) -> AgiControlPlaneServer<Self> {
        AgiControlPlaneServer::new(self)
    }
}

#[tonic::async_trait]
impl AgiControlPlane for AgiControlPlaneService {
    #[allow(deprecated)]
    async fn execute_intent(
        &self,
        request: Request<ExecuteIntentRequest>,
    ) -> Result<Response<ExecuteIntentResponse>, Status> {
        self.auth.authorize(&request)?;
        let inner = request.into_inner();

        if inner.proposed_metrics.is_some() {
            return Err(Status::invalid_argument(
                "campo obsoleto `proposed_metrics` sem assinatura é rejeitado; envie `metric_attestation` assinada ou use dry-run em LocalAavm",
            ));
        }

        if let Some(rsi) = &inner.rsi_proposal {
            let has_caller_bounds = rsi.min_entropy != 0.0
                || rsi.max_entropy != 0.0
                || rsi.max_loss_delta != 0.0
                || !rsi.min_entropy.is_finite()
                || !rsi.max_entropy.is_finite()
                || !rsi.max_loss_delta.is_finite();
            if has_caller_bounds {
                return Err(Status::invalid_argument(
                    "limites RSI fornecidos pelo chamador em `rsi_proposal` são rejeitados; use limites constitucionais fixados no daemon via `metric_attestation.measured_rsi`",
                ));
            }
            return Err(Status::invalid_argument(
                "campo obsoleto `rsi_proposal` sem assinatura é rejeitado; forneça deltas RSI em `metric_attestation.measured_rsi`",
            ));
        }

        let requested_tools: Vec<ProposedToolCall> = inner
            .requested_tools
            .into_iter()
            .map(|t| ProposedToolCall {
                name: t.name,
                arguments_json: t.arguments_json,
                resource: t.resource,
            })
            .collect();

        let execution_target = match ProtoExecutionTarget::try_from(inner.execution_target) {
            Ok(ProtoExecutionTarget::ExternalArkheChain) => ExecutionTarget::ExternalArkheChain,
            _ => ExecutionTarget::LocalAavm,
        };

        let metric_attestation = match inner.metric_attestation {
            Some(att) => {
                let measured = att.measured_metrics.ok_or_else(|| {
                    Status::invalid_argument(
                        "campo `measured_metrics` obrigatório em `metric_attestation`",
                    )
                })?;
                let measured_rsi = att.measured_rsi.map(|r| MeasuredRsiDelta {
                    candidate_label: r.candidate_label,
                    score: r.score,
                    weight_norm: r.weight_norm,
                    loss_before: r.loss_before,
                    loss_after: r.loss_after,
                    entropy: r.entropy,
                });
                Some(SignedMetricAttestation {
                    attestation_id: att.attestation_id,
                    evaluator_key_id: att.evaluator_key_id,
                    intent_hash: att.intent_hash,
                    tool_arguments_hashes: att.tool_arguments_hashes,
                    measured_metrics: MeasuredMetrics {
                        safety: measured.safety,
                        utility: measured.utility,
                        capability: measured.capability,
                        violations: measured.violations,
                    },
                    measured_rsi,
                    nonce: att.nonce,
                    issued_at: att.issued_at,
                    signature: att.signature,
                })
            }
            None => None,
        };

        let outcome = self
            .pipeline
            .execute_intent(IntentRequest {
                session_id: inner.session_id,
                subject: inner.subject,
                intent: inner.intent,
                requested_tools,
                execution_target,
                metric_attestation,
            })
            .await?;

        Ok(Response::new(ExecuteIntentResponse {
            intent_id: outcome.intent_id,
            cognitive_plan_summary: outcome.cognitive_plan_summary,
            containment_block_hash_hex: outcome.containment_block_hash_hex,
            lean_verdict: outcome.lean_verdict,
            evidence_record_index: outcome.evidence_record_index,
            evidence_record_hash_hex: outcome.evidence_record_hash_hex,
            evidence_timestamp: outcome.evidence_timestamp,
            execution_backend: outcome.execution_backend,
            tool_outputs: outcome
                .tool_outputs
                .into_iter()
                .map(|o| ExecutedToolOutput {
                    tool_name: o.tool_name,
                    output: o.output,
                    executor_id: o.executor_id,
                })
                .collect(),
            rsi_record_hash_hex: outcome.rsi_record_hash_hex.unwrap_or_default(),
        }))
    }

    async fn health(
        &self,
        request: Request<HealthRequest>,
    ) -> Result<Response<HealthResponse>, Status> {
        self.auth.authorize(&request)?;
        let h = self.pipeline.health().await;
        Ok(Response::new(HealthResponse {
            status: "SERVING".to_string(),
            lean_kernel_ready: h.lean_kernel_ready,
            evidence_client_configured: h.evidence_client_configured,
            active_aavm_count: h.active_aavm_count,
            containment_chain_height: h.containment_chain_height,
        }))
    }
}

/// Handle de controle para desligamento gracioso de um listener gRPC ativo.
pub struct ServerHandle {
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
}

impl ServerHandle {
    /// Encerra graciosamente o servidor gRPC e aguarda a finalização da tarefa.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.join.await;
    }
}

/// Stream de conexões Unix domain socket que valida `SO_PEERCRED` antes de entregar
/// qualquer conexão ao servidor gRPC.
struct PeerCredUnixIncoming {
    listener: UnixListener,
    allowed_uids: Arc<Vec<u32>>,
}

impl Stream for PeerCredUnixIncoming {
    type Item = Result<UnixStream, std::io::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            match self.listener.poll_accept(cx) {
                Poll::Ready(Ok((stream, _addr))) => match stream.peer_cred() {
                    Ok(cred) if self.allowed_uids.contains(&cred.uid()) => {
                        return Poll::Ready(Some(Ok(stream)));
                    }
                    Ok(cred) => {
                        tracing::warn!(
                            peer_uid = cred.uid(),
                            peer_gid = cred.gid(),
                            peer_pid = ?cred.pid(),
                            "conexão Unix socket rejeitada: UID não autorizado em SO_PEERCRED"
                        );
                        drop(stream);
                    }
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            "conexão Unix socket rejeitada: falha ao consultar SO_PEERCRED"
                        );
                        drop(stream);
                    }
                },
                Poll::Ready(Err(e)) => return Poll::Ready(Some(Err(e))),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Inicia o servidor gRPC sobre TCP autenticado (Bearer token obrigatório + TLS opcional).
pub async fn spawn_tcp_server(
    bind_addr: SocketAddr,
    pipeline: SharedPipeline,
    auth: AuthPolicy,
    tls_config: Option<ServerTlsConfig>,
) -> Result<(SocketAddr, ServerHandle), DaemonError> {
    let listener = TcpListener::bind(bind_addr).await.map_err(|e| {
        DaemonError::Execution(format!(
            "falha ao abrir socket TCP gRPC em '{bind_addr}': {e}"
        ))
    })?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| DaemonError::Execution(format!("falha ao obter endereço local TCP: {e}")))?;
    let incoming = TcpListenerStream::new(listener);

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let svc = AgiControlPlaneService::new(Arc::clone(&pipeline), auth).into_server();

    let mut builder = Server::builder();
    if let Some(tls) = tls_config {
        builder = builder.tls_config(tls).map_err(|e| {
            DaemonError::Execution(format!("falha ao configurar TLS do servidor gRPC: {e}"))
        })?;
    }

    let join = tokio::spawn(async move {
        builder
            .add_service(svc)
            .serve_with_incoming_shutdown(incoming, async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    Ok((
        local_addr,
        ServerHandle {
            shutdown_tx: Some(shutdown_tx),
            join,
        },
    ))
}

/// Inicia o servidor gRPC sobre Unix domain socket endurecido:
/// - cria o diretório pai com modo `0o700` e valida que permissões não excedem `0o700`;
/// - vincula o socket e aplica permissões `0o600`;
/// - verifica `SO_PEERCRED` contra a lista de UIDs autorizados em cada conexão;
/// - exige token Bearer em tempo constante em todas as chamadas RPC.
pub async fn spawn_unix_server(
    socket_path: impl AsRef<Path>,
    pipeline: SharedPipeline,
    auth: AuthPolicy,
) -> Result<ServerHandle, DaemonError> {
    let path = socket_path.as_ref();
    let allowed_uids = match auth.allowed_unix_uids() {
        Some(uids) if !uids.is_empty() => uids.to_vec(),
        Some(_) => {
            return Err(DaemonError::Unauthorized(
                "lista de UIDs Unix autorizados não pode ser vazia".to_string(),
            ));
        }
        None => vec![current_effective_uid()?],
    };

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
                let mut builder = std::fs::DirBuilder::new();
                builder.recursive(true).mode(0o700);
                builder.create(parent).map_err(|e| {
                    DaemonError::Execution(format!(
                        "falha ao criar diretório privado do Unix socket '{}': {e}",
                        parent.display()
                    ))
                })?;
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).map_err(
                    |e| {
                        DaemonError::Execution(format!(
                            "falha ao aplicar permissão 0o700 no diretório '{}': {e}",
                            parent.display()
                        ))
                    },
                )?;
                let verified = std::fs::metadata(parent)
                    .map_err(|e| {
                        DaemonError::Execution(format!(
                            "falha ao validar permissões do diretório '{}': {e}",
                            parent.display()
                        ))
                    })?
                    .permissions()
                    .mode()
                    & 0o777;
                if (verified & 0o077) != 0 {
                    return Err(DaemonError::Execution(format!(
                        "diretório do Unix socket '{}' permanece com permissões inseguras {:04o} (esperado 0700)",
                        parent.display(),
                        verified
                    )));
                }
            }
            #[cfg(not(unix))]
            {
                std::fs::create_dir_all(parent).map_err(|e| {
                    DaemonError::Execution(format!(
                        "falha ao criar diretório do Unix socket '{}': {e}",
                        parent.display()
                    ))
                })?;
            }
        }
    }

    if path.exists() {
        let _ = std::fs::remove_file(path);
    }

    let listener = UnixListener::bind(path).map_err(|e| {
        DaemonError::Execution(format!(
            "falha ao abrir Unix domain socket '{}': {e}",
            path.display()
        ))
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
            DaemonError::Execution(format!(
                "falha ao aplicar permissão 0o600 no Unix socket '{}': {e}",
                path.display()
            ))
        })?;
    }

    let incoming = PeerCredUnixIncoming {
        listener,
        allowed_uids: Arc::new(allowed_uids),
    };

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let svc = AgiControlPlaneService::new(Arc::clone(&pipeline), auth).into_server();

    let join = tokio::spawn(async move {
        Server::builder()
            .add_service(svc)
            .serve_with_incoming_shutdown(incoming, async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    Ok(ServerHandle {
        shutdown_tx: Some(shutdown_tx),
        join,
    })
}
