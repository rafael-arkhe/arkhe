//! Plano de controle gRPC sobre TCP autenticado (Bearer + TLS opcional) e Unix domain socket
//! endurecido com diretório `0o700`, modo de socket `0o600`, verificação `SO_PEERCRED` e
//! autenticação Bearer obrigatória.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use arkhe_safety_transport::{
    HardenedConnectionGuard, HardenedUnixListener, HardenedUnixListenerConfig, TransportError,
};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::transport::server::{Connected, UdsConnectInfo};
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

    /// Valida `SO_PEERCRED` (quando exigido) e o cabeçalho `authorization: Bearer <token>`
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

/// Conexão Unix domain socket já autenticada via `SO_PEERCRED` pelo [`HardenedUnixListener`]
/// que mantém o [`HardenedConnectionGuard`] (permit do semáforo) vivo até o encerramento.
struct GuardedUnixStream {
    stream: UnixStream,
    _guard: HardenedConnectionGuard,
}

impl Connected for GuardedUnixStream {
    type ConnectInfo = UdsConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.stream.connect_info()
    }
}

impl AsyncRead for GuardedUnixStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for GuardedUnixStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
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
/// - cria o diretório pai com modo `0o700`;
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

    let listener_config = HardenedUnixListenerConfig {
        allowed_peer_uids: allowed_uids,
        ..HardenedUnixListenerConfig::default()
    };
    let listener = HardenedUnixListener::bind(path, listener_config).map_err(|e| match e {
        TransportError::EmptyUidPolicy | TransportError::UnauthorizedPeerUid { .. } => {
            DaemonError::Unauthorized(e.to_string())
        }
        other => DaemonError::Execution(format!(
            "falha ao abrir Unix domain socket endurecido '{}': {other}",
            path.display()
        )),
    })?;

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let (accept_shutdown_tx, mut accept_shutdown_rx) = oneshot::channel::<()>();
    let (conn_tx, conn_rx) = mpsc::channel::<Result<GuardedUnixStream, std::io::Error>>(16);
    let incoming = ReceiverStream::new(conn_rx);
    let svc = AgiControlPlaneService::new(Arc::clone(&pipeline), auth).into_server();

    let join = tokio::spawn(async move {
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut accept_shutdown_rx => break,
                    accepted = listener.accept() => match accepted {
                        Ok(conn) => {
                            match conn.into_std().and_then(|(std_stream, guard)| {
                                UnixStream::from_std(std_stream).map(|stream| GuardedUnixStream {
                                    stream,
                                    _guard: guard,
                                })
                            }) {
                                Ok(guarded) => {
                                    if conn_tx.send(Ok(guarded)).await.is_err() {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    tracing::warn!(
                                        error = %e,
                                        "conexão Unix socket descartada ao converter stream endurecido"
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            let _ = conn_tx
                                .send(Err(std::io::Error::other(e.to_string())))
                                .await;
                            break;
                        }
                    }
                }
            }
        });

        let serve_res = Server::builder()
            .add_service(svc)
            .serve_with_incoming_shutdown(incoming, async move {
                let _ = shutdown_rx.await;
                let _ = accept_shutdown_tx.send(());
            })
            .await;
        let _ = accept_task.await;
        serve_res
    });

    Ok(ServerHandle {
        shutdown_tx: Some(shutdown_tx),
        join,
    })
}

#[cfg(test)]
mod proto_contract_roundtrip {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use prost::Message;

    use crate::proto::{
        ExecuteIntentRequest, ExecuteIntentResponse, ExecutedToolOutput, ExecutionTarget,
        HealthRequest, HealthResponse, MetricAttestation, RsiDeltaProto, RsiProposalProto,
        StateMetricsProto, ToolInvocation,
    };

    fn push_varint(out: &mut Vec<u8>, mut value: u64) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                break;
            }
            out.push(byte | 0x80);
        }
    }

    fn push_key(out: &mut Vec<u8>, tag: u32, wire_type: u8) {
        push_varint(out, ((tag as u64) << 3) | (wire_type as u64));
    }

    fn push_varint_field(out: &mut Vec<u8>, tag: u32, value: u64) {
        push_key(out, tag, 0);
        push_varint(out, value);
    }

    fn push_f64_field(out: &mut Vec<u8>, tag: u32, value: f64) {
        push_key(out, tag, 1);
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn push_bytes_field(out: &mut Vec<u8>, tag: u32, bytes: &[u8]) {
        push_key(out, tag, 2);
        push_varint(out, bytes.len() as u64);
        out.extend_from_slice(bytes);
    }

    fn push_string_field(out: &mut Vec<u8>, tag: u32, value: &str) {
        push_bytes_field(out, tag, value.as_bytes());
    }

    fn assert_wire_roundtrip<M>(msg: &M, expected_wire: &[u8])
    where
        M: Message + Default + PartialEq + std::fmt::Debug,
    {
        let encoded = msg.encode_to_vec();
        assert_eq!(
            hex::encode(&encoded),
            hex::encode(expected_wire),
            "wire-format diverge do vetor congelado (possível renumeração de tag ou mudança de tipo)"
        );
        let decoded =
            M::decode(expected_wire).expect("decodificação do vetor congelado deve passar");
        assert_eq!(
            &decoded, msg,
            "round-trip prost a partir do vetor congelado divergiu"
        );
    }

    #[test]
    fn agi_daemon_messages_match_frozen_wire_tags() {
        let tool = ToolInvocation {
            name: "read_file".to_string(),
            arguments_json: r#"{"path":"README.md"}"#.to_string(),
            resource: "fs://workspace/README.md".to_string(),
        };
        let mut tool_wire = Vec::new();
        push_string_field(&mut tool_wire, 1, "read_file");
        push_string_field(&mut tool_wire, 2, r#"{"path":"README.md"}"#);
        push_string_field(&mut tool_wire, 3, "fs://workspace/README.md");
        assert_wire_roundtrip(&tool, &tool_wire);

        let metrics = StateMetricsProto {
            safety: 0.99,
            utility: 0.85,
            capability: 0.75,
            violations: 2,
        };
        let mut metrics_wire = Vec::new();
        push_f64_field(&mut metrics_wire, 1, 0.99);
        push_f64_field(&mut metrics_wire, 2, 0.85);
        push_f64_field(&mut metrics_wire, 3, 0.75);
        push_varint_field(&mut metrics_wire, 4, 2);
        assert_wire_roundtrip(&metrics, &metrics_wire);

        let rsi_delta = RsiDeltaProto {
            candidate_label: "cand-v1".to_string(),
            score: 0.91,
            weight_norm: 1.25,
            loss_before: 0.50,
            loss_after: 0.42,
            entropy: 0.33,
        };
        let mut rsi_delta_wire = Vec::new();
        push_string_field(&mut rsi_delta_wire, 1, "cand-v1");
        push_f64_field(&mut rsi_delta_wire, 2, 0.91);
        push_f64_field(&mut rsi_delta_wire, 3, 1.25);
        push_f64_field(&mut rsi_delta_wire, 4, 0.50);
        push_f64_field(&mut rsi_delta_wire, 5, 0.42);
        push_f64_field(&mut rsi_delta_wire, 6, 0.33);
        assert_wire_roundtrip(&rsi_delta, &rsi_delta_wire);

        #[allow(deprecated)]
        let rsi_proposal = RsiProposalProto {
            candidate_label: "prop-v1".to_string(),
            score: 0.88,
            weight_norm: 1.1,
            loss_before: 0.6,
            loss_after: 0.5,
            entropy: 0.4,
            min_entropy: 0.1,
            max_entropy: 0.9,
            max_loss_delta: 0.2,
        };
        let mut rsi_prop_wire = Vec::new();
        push_string_field(&mut rsi_prop_wire, 1, "prop-v1");
        push_f64_field(&mut rsi_prop_wire, 2, 0.88);
        push_f64_field(&mut rsi_prop_wire, 3, 1.1);
        push_f64_field(&mut rsi_prop_wire, 4, 0.6);
        push_f64_field(&mut rsi_prop_wire, 5, 0.5);
        push_f64_field(&mut rsi_prop_wire, 6, 0.4);
        push_f64_field(&mut rsi_prop_wire, 7, 0.1);
        push_f64_field(&mut rsi_prop_wire, 8, 0.9);
        push_f64_field(&mut rsi_prop_wire, 9, 0.2);
        assert_wire_roundtrip(&rsi_proposal, &rsi_prop_wire);

        let attestation = MetricAttestation {
            attestation_id: "att-01".to_string(),
            evaluator_key_id: "eval-key-1".to_string(),
            intent_hash: "aa11".to_string(),
            tool_arguments_hashes: vec!["bb22".to_string(), "cc33".to_string()],
            measured_metrics: Some(metrics),
            measured_rsi: Some(rsi_delta),
            nonce: "nonce-7".to_string(),
            issued_at: 1_735_000_000,
            signature: vec![0xde, 0xad, 0xbe, 0xef],
        };
        let mut att_wire = Vec::new();
        push_string_field(&mut att_wire, 1, "att-01");
        push_string_field(&mut att_wire, 2, "eval-key-1");
        push_string_field(&mut att_wire, 3, "aa11");
        push_string_field(&mut att_wire, 4, "bb22");
        push_string_field(&mut att_wire, 4, "cc33");
        push_bytes_field(&mut att_wire, 5, &metrics_wire);
        push_bytes_field(&mut att_wire, 6, &rsi_delta_wire);
        push_string_field(&mut att_wire, 7, "nonce-7");
        push_varint_field(&mut att_wire, 8, 1_735_000_000);
        push_bytes_field(&mut att_wire, 9, &[0xde, 0xad, 0xbe, 0xef]);
        assert_wire_roundtrip(&attestation, &att_wire);

        assert_eq!(ExecutionTarget::LocalAavm as i32, 0);
        assert_eq!(ExecutionTarget::ExternalArkheChain as i32, 1);

        #[allow(deprecated)]
        let req = ExecuteIntentRequest {
            session_id: "sess-1".to_string(),
            subject: "spiffe://arkhe/agent".to_string(),
            intent: "verificar invariantes".to_string(),
            requested_tools: vec![tool],
            proposed_metrics: Some(metrics),
            execution_target: ExecutionTarget::ExternalArkheChain as i32,
            rsi_proposal: Some(rsi_proposal),
            metric_attestation: Some(attestation),
        };
        let mut req_wire = Vec::new();
        push_string_field(&mut req_wire, 1, "sess-1");
        push_string_field(&mut req_wire, 2, "spiffe://arkhe/agent");
        push_string_field(&mut req_wire, 3, "verificar invariantes");
        push_bytes_field(&mut req_wire, 4, &tool_wire);
        push_bytes_field(&mut req_wire, 5, &metrics_wire);
        push_varint_field(&mut req_wire, 6, 1);
        push_bytes_field(&mut req_wire, 7, &rsi_prop_wire);
        push_bytes_field(&mut req_wire, 8, &att_wire);
        assert_wire_roundtrip(&req, &req_wire);

        let output = ExecutedToolOutput {
            tool_name: "read_file".to_string(),
            output: "ok".to_string(),
            executor_id: "aavm-01".to_string(),
        };
        let mut output_wire = Vec::new();
        push_string_field(&mut output_wire, 1, "read_file");
        push_string_field(&mut output_wire, 2, "ok");
        push_string_field(&mut output_wire, 3, "aavm-01");
        assert_wire_roundtrip(&output, &output_wire);

        let resp = ExecuteIntentResponse {
            intent_id: "int-1".to_string(),
            cognitive_plan_summary: "plano seguro".to_string(),
            containment_block_hash_hex: "1122".to_string(),
            lean_verdict: "OK".to_string(),
            evidence_record_index: 9,
            evidence_record_hash_hex: "3344".to_string(),
            evidence_timestamp: 1_735_000_005,
            execution_backend: "local-aavm".to_string(),
            tool_outputs: vec![output],
            rsi_record_hash_hex: "5566".to_string(),
        };
        let mut resp_wire = Vec::new();
        push_string_field(&mut resp_wire, 1, "int-1");
        push_string_field(&mut resp_wire, 2, "plano seguro");
        push_string_field(&mut resp_wire, 3, "1122");
        push_string_field(&mut resp_wire, 4, "OK");
        push_varint_field(&mut resp_wire, 5, 9);
        push_string_field(&mut resp_wire, 6, "3344");
        push_varint_field(&mut resp_wire, 7, 1_735_000_005);
        push_string_field(&mut resp_wire, 8, "local-aavm");
        push_bytes_field(&mut resp_wire, 9, &output_wire);
        push_string_field(&mut resp_wire, 10, "5566");
        assert_wire_roundtrip(&resp, &resp_wire);

        assert_wire_roundtrip(&HealthRequest {}, &[]);

        let health = HealthResponse {
            status: "SERVING".to_string(),
            lean_kernel_ready: true,
            evidence_client_configured: true,
            active_aavm_count: 3,
            containment_chain_height: 42,
        };
        let mut health_wire = Vec::new();
        push_string_field(&mut health_wire, 1, "SERVING");
        push_varint_field(&mut health_wire, 2, 1);
        push_varint_field(&mut health_wire, 3, 1);
        push_varint_field(&mut health_wire, 4, 3);
        push_varint_field(&mut health_wire, 5, 42);
        assert_wire_roundtrip(&health, &health_wire);
    }

    fn parse_proto_descriptor(proto_src: &str) -> serde_json::Value {
        let mut package = String::new();
        let mut services: BTreeMap<String, BTreeMap<String, serde_json::Value>> = BTreeMap::new();
        let mut enums: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let mut messages: BTreeMap<String, BTreeMap<String, serde_json::Value>> = BTreeMap::new();
        let mut scopes: Vec<(String, String)> = Vec::new();

        for raw in proto_src.lines() {
            let line = raw.split("//").next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut normalized = Vec::new();
            let mut buf = String::new();
            for ch in line.chars() {
                if ch == '{' {
                    buf.push('{');
                    normalized.push(buf.trim().to_string());
                    buf.clear();
                } else if ch == '}' {
                    if !buf.trim().is_empty() {
                        normalized.push(buf.trim().to_string());
                        buf.clear();
                    }
                    normalized.push("}".to_string());
                } else {
                    buf.push(ch);
                }
            }
            if !buf.trim().is_empty() {
                normalized.push(buf.trim().to_string());
            }

            for stmt in normalized {
                if stmt == "}" {
                    scopes.pop();
                    continue;
                }
                if scopes.is_empty() {
                    if let Some(rest) = stmt.strip_prefix("package ") {
                        package = rest.trim_end_matches(';').trim().to_string();
                        continue;
                    }
                }
                if let Some(header) = stmt.strip_suffix('{') {
                    let parts: Vec<&str> = header.split_whitespace().collect();
                    if parts.len() == 2 {
                        let (kind, name) = (parts[0], parts[1].to_string());
                        match kind {
                            "message" => {
                                messages.entry(name.clone()).or_default();
                                scopes.push(("message".to_string(), name));
                                continue;
                            }
                            "enum" => {
                                enums.entry(name.clone()).or_default();
                                scopes.push(("enum".to_string(), name));
                                continue;
                            }
                            "service" => {
                                services.entry(name.clone()).or_default();
                                scopes.push(("service".to_string(), name));
                                continue;
                            }
                            "oneof" => {
                                scopes.push(("oneof".to_string(), name));
                                continue;
                            }
                            _ => {}
                        }
                    }
                }
                let Some((scope_kind, scope_name)) = scopes.last().cloned() else {
                    continue;
                };
                match scope_kind.as_str() {
                    "enum" => {
                        let clean = stmt.split('[').next().unwrap_or(&stmt);
                        let clean = clean.trim().trim_end_matches(';');
                        if let Some((vname, num)) = clean.split_once('=') {
                            enums
                                .entry(scope_name)
                                .or_default()
                                .insert(num.trim().to_string(), vname.trim().to_string());
                        }
                    }
                    "service" => {
                        if let Some(rest) = stmt.strip_prefix("rpc ") {
                            let (rpc_name, after_name) = rest.split_once('(').unwrap();
                            let (req_part, after_req) = after_name.split_once(')').unwrap();
                            let (_, after_ret) = after_req.split_once("returns").unwrap();
                            let (_, after_open) = after_ret.split_once('(').unwrap();
                            let (resp_part, _) = after_open.split_once(')').unwrap();
                            let req_tokens: Vec<&str> = req_part.split_whitespace().collect();
                            let resp_tokens: Vec<&str> = resp_part.split_whitespace().collect();
                            services.entry(scope_name).or_default().insert(
                                rpc_name.trim().to_string(),
                                serde_json::json!({
                                    "request": *req_tokens.last().unwrap(),
                                    "response": *resp_tokens.last().unwrap(),
                                    "client_streaming": req_tokens.first() == Some(&"stream"),
                                    "server_streaming": resp_tokens.first() == Some(&"stream"),
                                }),
                            );
                        }
                    }
                    "message" | "oneof" => {
                        let msg_name = scopes
                            .iter()
                            .rev()
                            .find(|(k, _)| k == "message")
                            .map(|(_, n)| n.clone())
                            .unwrap();
                        let oneof_label = if scope_kind == "oneof" {
                            Some(format!("oneof:{scope_name}"))
                        } else {
                            None
                        };
                        let clean = stmt.split('[').next().unwrap_or(&stmt);
                        let clean = clean.trim().trim_end_matches(';');
                        if let Some((lhs, num)) = clean.split_once('=') {
                            let tokens: Vec<&str> = lhs.split_whitespace().collect();
                            let (label, ty, fname) = if tokens.len() == 3 {
                                (tokens[0].to_string(), tokens[1], tokens[2])
                            } else if tokens.len() == 2 {
                                (String::new(), tokens[0], tokens[1])
                            } else {
                                continue;
                            };
                            let final_label = oneof_label.unwrap_or(label);
                            messages.entry(msg_name).or_default().insert(
                                num.trim().to_string(),
                                serde_json::json!({
                                    "name": fname,
                                    "type": ty,
                                    "label": final_label,
                                }),
                            );
                        }
                    }
                    _ => {}
                }
            }
        }

        serde_json::json!({
            "module_root": "crates/arkhe-agi-daemon/proto",
            "package": package,
            "services": services,
            "enums": enums,
            "messages": messages,
        })
    }

    #[test]
    fn agi_daemon_proto_matches_golden_descriptor_and_buf_yaml() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let safe_core_dir = manifest_dir.parent().unwrap().parent().unwrap();
        let buf_yaml = std::fs::read_to_string(safe_core_dir.join("buf.yaml"))
            .expect("safe-core-monorepo/buf.yaml deve existir");
        assert!(buf_yaml.contains("version: v2"));
        assert!(buf_yaml.contains("crates/arkhe-agi-daemon/proto"));
        assert!(buf_yaml.contains("WIRE_JSON"));

        let golden: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(safe_core_dir.join("proto-contract-golden.json"))
                .expect("safe-core-monorepo/proto-contract-golden.json deve existir"),
        )
        .expect("proto-contract-golden.json deve ser JSON válido");

        let proto_src = std::fs::read_to_string(manifest_dir.join("proto/agi_daemon.proto"))
            .expect("agi_daemon.proto deve existir");
        let actual = parse_proto_descriptor(&proto_src);
        let expected = &golden["modules"]["crates/arkhe-agi-daemon/proto/agi_daemon.proto"];
        assert_eq!(
            &actual, expected,
            "agi_daemon.proto divergiu do contrato congelado em proto-contract-golden.json"
        );
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::symlink;
    use std::sync::Arc;
    use std::time::Duration;

    use arkhe_agi_lean_bridge::{
        AgiCausalInterventionMetrics, AgiCausalTrajectoryStep, AgiCoupledAlignmentStep,
        AgiMetaGeneralizationMetrics, AgiMetaRegretStep, AgiPreferenceConsistencyMetrics,
        AgiRsiStepDeltaBounds, AgiRsiStepDeltaMetrics, AgiStateMetrics, AgiTransitionMetrics,
        AgiVerdictCode,
    };
    use tempfile::TempDir;

    use super::{current_effective_uid, spawn_unix_server, AuthPolicy};
    use crate::cognition::CognitiveStage;
    use crate::containment::DeterministicContainment;
    use crate::execution::{ExecutionStage, UnconfiguredArkheChainAdapter};
    use crate::formal::{FormalGate, FormalTransitionValidator};
    use crate::pipeline::OrchestrationPipeline;
    use crate::provenance::EvidenceStage;

    struct AlwaysOkValidator;

    impl FormalTransitionValidator for AlwaysOkValidator {
        fn validate_state(&self, _metrics: &AgiStateMetrics) -> AgiVerdictCode {
            AgiVerdictCode::Ok
        }

        fn validate_transition(&self, _transition: &AgiTransitionMetrics) -> AgiVerdictCode {
            AgiVerdictCode::Ok
        }

        fn validate_contracting_step(
            &self,
            _prev_cap_e6: u64,
            _next_cap_e6: u64,
        ) -> AgiVerdictCode {
            AgiVerdictCode::Ok
        }

        fn validate_rsi_step_delta(
            &self,
            _rsi: &AgiRsiStepDeltaMetrics,
            _bounds: &AgiRsiStepDeltaBounds,
        ) -> AgiVerdictCode {
            AgiVerdictCode::Ok
        }

        fn validate_goal_drift(&self, _goal_drift_e6: u64) -> AgiVerdictCode {
            AgiVerdictCode::Ok
        }

        fn validate_preference_consistency(
            &self,
            _metrics: &AgiPreferenceConsistencyMetrics,
        ) -> AgiVerdictCode {
            AgiVerdictCode::Ok
        }

        fn validate_meta_generalization(
            &self,
            _metrics: &AgiMetaGeneralizationMetrics,
        ) -> AgiVerdictCode {
            AgiVerdictCode::Ok
        }

        fn validate_causal_intervention(
            &self,
            _metrics: &AgiCausalInterventionMetrics,
        ) -> AgiVerdictCode {
            AgiVerdictCode::Ok
        }

        fn validate_coupled_alignment_trajectory(
            &self,
            _steps: &[AgiCoupledAlignmentStep],
        ) -> AgiVerdictCode {
            AgiVerdictCode::Ok
        }

        fn validate_meta_regret_trajectory(
            &self,
            _steps: &[AgiMetaRegretStep],
            _regret_budget_e6: u64,
        ) -> AgiVerdictCode {
            AgiVerdictCode::Ok
        }

        fn validate_causal_trajectory(&self, _steps: &[AgiCausalTrajectoryStep]) -> AgiVerdictCode {
            AgiVerdictCode::Ok
        }
    }

    fn build_minimal_pipeline() -> Arc<OrchestrationPipeline> {
        let evidence = EvidenceStage::fail_closed("teste unitário UDS anti-symlink");
        let evidence_client = evidence.client();
        let cognition = CognitiveStage::new("grpc-uds-anti-symlink");
        let containment =
            DeterministicContainment::new(Vec::new(), Vec::new(), Duration::from_secs(30))
                .expect("containment");
        let formal = FormalGate::new(Box::new(AlwaysOkValidator));
        let execution =
            ExecutionStage::fail_closed(evidence_client, Arc::new(UnconfiguredArkheChainAdapter));

        Arc::new(OrchestrationPipeline::new(
            cognition,
            containment,
            formal,
            evidence,
            execution,
        ))
    }

    #[tokio::test]
    async fn agi_daemon_unix_bind_rejects_symlink_and_regular_file() {
        let tmp = TempDir::new().expect("tempdir");
        let uid = current_effective_uid().expect("current uid");
        let pipeline = build_minimal_pipeline();
        let policy = AuthPolicy::require_bearer_token("segredo-anti-symlink-01")
            .and_then(|p| p.with_allowed_unix_uids(vec![uid]))
            .expect("valid unix policy");

        // 1. Arquivo regular pré-existente no caminho do socket deve ser rejeitado fail-closed
        //    sem ser removido ou sobrescrito.
        let regular_sock_path = tmp.path().join("regular-dir").join("daemon.sock");
        std::fs::create_dir_all(regular_sock_path.parent().unwrap()).expect("create regular dir");
        std::fs::write(&regular_sock_path, b"sentinel-daemon-regular")
            .expect("write regular sentinel");
        let regular_res =
            spawn_unix_server(&regular_sock_path, Arc::clone(&pipeline), policy.clone()).await;
        assert!(
            regular_res.is_err(),
            "spawn_unix_server deve rejeitar fail-closed arquivo regular pré-existente no socket_path"
        );
        let preserved_regular = std::fs::read(&regular_sock_path)
            .expect("arquivo regular pré-existente não pode ser removido por spawn_unix_server");
        assert_eq!(preserved_regular, b"sentinel-daemon-regular");

        // 2. Symlink pré-existente no caminho do socket deve ser rejeitado fail-closed
        //    sem remover o symlink nem o alvo.
        let symlink_dir = tmp.path().join("symlink-dir");
        std::fs::create_dir_all(&symlink_dir).expect("create symlink dir");
        let symlink_target = tmp.path().join("daemon-symlink-target.txt");
        std::fs::write(&symlink_target, b"sentinel-daemon-target").expect("write symlink target");
        let symlink_sock_path = symlink_dir.join("daemon.sock");
        symlink(&symlink_target, &symlink_sock_path).expect("create socket symlink");
        let symlink_res =
            spawn_unix_server(&symlink_sock_path, Arc::clone(&pipeline), policy.clone()).await;
        assert!(
            symlink_res.is_err(),
            "spawn_unix_server deve rejeitar fail-closed symlink pré-existente no socket_path"
        );
        let link_meta = std::fs::symlink_metadata(&symlink_sock_path)
            .expect("symlink pré-existente não pode ser removido por spawn_unix_server");
        assert!(link_meta.file_type().is_symlink());
        assert_eq!(
            std::fs::read(&symlink_target).expect("alvo do symlink intacto"),
            b"sentinel-daemon-target"
        );

        // 3. Diretório pai sendo symlink também deve ser rejeitado fail-closed.
        let real_parent = tmp.path().join("real-parent");
        std::fs::create_dir(&real_parent).expect("create real parent");
        let symlink_parent = tmp.path().join("symlink-parent");
        symlink(&real_parent, &symlink_parent).expect("create parent symlink");
        let parent_res = spawn_unix_server(
            symlink_parent.join("daemon.sock"),
            Arc::clone(&pipeline),
            policy,
        )
        .await;
        assert!(
            parent_res.is_err(),
            "spawn_unix_server deve rejeitar fail-closed diretório pai que seja symlink"
        );
    }
}
