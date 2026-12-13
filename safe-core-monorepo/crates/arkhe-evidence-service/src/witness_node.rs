//! Nó testemunha independente (`arkhe-witness-node`) com persistência durável em disco,
//! verificação de assinatura/atestação do enclave, proteção anti-equivocação e servidor mTLS.

use std::fs::OpenOptions;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use arkhe_evidence_client::grpc::pb;
use arkhe_evidence_client::grpc::pb::witness_service_server::{
    WitnessService, WitnessServiceServer,
};
use arkhe_evidence_client::{
    decode_32, EvidenceClientError, GrpcTransportConfig, PinnedEnclaveTrust, SignedCheckpoint,
    TrustedWitness, WitnessCosignature, DEFAULT_GRPC_MAX_MESSAGE_SIZE,
};
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Mutex};
use tonic::{Request, Response, Status};

use crate::grpc_server::{build_grpc_server_builder, spawn_spiffe_tls_incoming};
use crate::service::MtlsServerConfig;
use crate::witness::{WitnessRpcRequest, WitnessRpcResponse};

/// Estado durável persistido em disco por cada nó `arkhe-witness-node`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessDiskState {
    /// Último `tree_size` coassinado por esta testemunha (`0` quando ainda não coassinou).
    pub last_tree_size: u64,
    /// Raiz MMR BLAKE3 em hexadecimal correspondente a `last_tree_size`.
    pub last_mmr_root_hex: String,
}

/// Carrega uma chave privada Ed25519 provisionada (32 bytes em hexadecimal, 64 caracteres)
/// a partir de um arquivo em disco.
pub fn load_ed25519_signing_key_from_path(
    path: impl AsRef<Path>,
) -> Result<SigningKey, EvidenceClientError> {
    let raw = std::fs::read_to_string(path.as_ref()).map_err(|e| {
        EvidenceClientError::Io(format!(
            "falha ao ler chave privada Ed25519 da testemunha '{}': {e}",
            path.as_ref().display()
        ))
    })?;
    let trimmed = raw.trim();
    let seed = decode_32(trimmed)?;
    Ok(SigningKey::from_bytes(&seed))
}

fn load_disk_state(path: &Path) -> Result<WitnessDiskState, EvidenceClientError> {
    if !path.exists() {
        return Ok(WitnessDiskState::default());
    }
    let bytes = std::fs::read(path).map_err(|e| {
        EvidenceClientError::Io(format!(
            "falha ao ler estado persistido da testemunha '{}': {e}",
            path.display()
        ))
    })?;
    serde_json::from_slice(&bytes).map_err(|e| {
        EvidenceClientError::Serialization(format!(
            "estado persistido da testemunha '{}' inválido: {e}",
            path.display()
        ))
    })
}

fn persist_disk_state_atomic(
    path: &Path,
    state: &WitnessDiskState,
) -> Result<(), EvidenceClientError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| EvidenceClientError::Io(e.to_string()))?;
        }
    }
    let payload = serde_json::to_vec_pretty(state)
        .map_err(|e| EvidenceClientError::Serialization(e.to_string()))?;
    let tmp_path = path.with_extension("tmp");

    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| EvidenceClientError::Io(format!("falha ao criar arquivo temporário: {e}")))?;
    file.write_all(&payload)
        .and_then(|()| file.flush())
        .and_then(|()| file.sync_all())
        .map_err(|e| {
            EvidenceClientError::Io(format!("falha ao sincronizar estado em disco: {e}"))
        })?;
    drop(file);

    std::fs::rename(&tmp_path, path)
        .map_err(|e| EvidenceClientError::Io(format!("falha ao promover estado atômico: {e}")))?;
    Ok(())
}

/// Serviço lógico de um nó testemunha independente com armazenamento em disco.
pub struct WitnessNodeService {
    witness_id: String,
    signing_key: SigningKey,
    enclave_trust: PinnedEnclaveTrust,
    state_path: PathBuf,
    state: Mutex<WitnessDiskState>,
}

impl WitnessNodeService {
    /// Abre ou inicializa o serviço de testemunha carregando o último estado persistido em disco.
    pub fn open(
        witness_id: impl Into<String>,
        signing_key: SigningKey,
        enclave_trust: PinnedEnclaveTrust,
        state_path: impl Into<PathBuf>,
    ) -> Result<Self, EvidenceClientError> {
        let witness_id = witness_id.into();
        if witness_id.trim().is_empty() {
            return Err(EvidenceClientError::Crypto(
                "witness_id não pode ser vazio".to_string(),
            ));
        }
        let state_path = state_path.into();
        let disk_state = load_disk_state(&state_path)?;
        Ok(Self {
            witness_id,
            signing_key,
            enclave_trust,
            state_path,
            state: Mutex::new(disk_state),
        })
    }

    /// Identificador único desta testemunha.
    pub fn witness_id(&self) -> &str {
        &self.witness_id
    }

    /// Chave pública Ed25519 desta testemunha em hexadecimal.
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }

    /// Descritor público fixável desta testemunha.
    pub fn trusted_descriptor(&self) -> TrustedWitness {
        TrustedWitness {
            witness_id: self.witness_id.clone(),
            public_key_hex: self.public_key_hex(),
        }
    }

    /// Retorna o último estado persistido em disco.
    pub async fn current_state(&self) -> WitnessDiskState {
        self.state.lock().await.clone()
    }

    /// Processa uma requisição RPC autenticada de coassinatura.
    pub async fn handle_request(&self, req: WitnessRpcRequest) -> WitnessRpcResponse {
        match req {
            WitnessRpcRequest::Cosign { checkpoint } => {
                match self.cosign_checkpoint(&checkpoint).await {
                    Ok(cosig) => WitnessRpcResponse::Cosignature(cosig),
                    Err(e) => WitnessRpcResponse::Err(e.to_string()),
                }
            }
        }
    }

    /// Verifica atestação + assinatura ML-DSA-65 do enclave, rejeita regressão/equivocação,
    /// persiste o novo `(tree_size, mmr_root_hex)` em disco e emite a coassinatura Ed25519.
    pub async fn cosign_checkpoint(
        &self,
        checkpoint: &SignedCheckpoint,
    ) -> Result<WitnessCosignature, EvidenceClientError> {
        let cp_clone = checkpoint.clone();
        let trust_clone = self.enclave_trust.clone();
        let cp_bytes = tokio::task::spawn_blocking(move || {
            cp_clone.verify_enclave_signature_pinned(&trust_clone)
        })
        .await
        .map_err(|e| {
            EvidenceClientError::Unavailable(format!(
                "falha na tarefa bloqueante de verificação da testemunha: {e}"
            ))
        })??;

        let mut state_guard = self.state.lock().await;
        if state_guard.last_tree_size > 0 {
            if checkpoint.tree_size < state_guard.last_tree_size {
                return Err(EvidenceClientError::AnchorMismatch(format!(
                    "testemunha '{}' detectou regressão de tree_size: {} < {}",
                    self.witness_id, checkpoint.tree_size, state_guard.last_tree_size
                )));
            }
            if checkpoint.tree_size == state_guard.last_tree_size
                && checkpoint.mmr_root_hex != state_guard.last_mmr_root_hex
            {
                return Err(EvidenceClientError::AnchorMismatch(format!(
                    "testemunha '{}' detectou equivocação em tree_size {}",
                    self.witness_id, checkpoint.tree_size
                )));
            }
        }

        let next_state = WitnessDiskState {
            last_tree_size: checkpoint.tree_size,
            last_mmr_root_hex: checkpoint.mmr_root_hex.clone(),
        };
        let state_path = self.state_path.clone();
        let next_state_for_disk = next_state.clone();
        tokio::task::spawn_blocking(move || {
            persist_disk_state_atomic(&state_path, &next_state_for_disk)
        })
        .await
        .map_err(|e| {
            EvidenceClientError::Io(format!(
                "falha na tarefa bloqueante de persistência da testemunha: {e}"
            ))
        })??;

        *state_guard = next_state;

        let att_digest = checkpoint.attestation.digest();
        let witness_msg = WitnessCosignature::signing_bytes(&cp_bytes, &att_digest);
        let sig = self.signing_key.sign(&witness_msg);

        Ok(WitnessCosignature {
            witness_id: self.witness_id.clone(),
            public_key_hex: self.public_key_hex(),
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }
}

struct WitnessGrpcService {
    node: Arc<WitnessNodeService>,
}

#[tonic::async_trait]
impl WitnessService for WitnessGrpcService {
    async fn cosign(
        &self,
        request: Request<pb::CosignRequest>,
    ) -> Result<Response<pb::CosignResponse>, Status> {
        let pb_cp = request
            .into_inner()
            .checkpoint
            .ok_or_else(|| Status::invalid_argument("campo obrigatório checkpoint ausente"))?;
        let checkpoint = SignedCheckpoint::try_from(pb_cp)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        match self
            .node
            .handle_request(WitnessRpcRequest::Cosign { checkpoint })
            .await
        {
            WitnessRpcResponse::Cosignature(cosig) => Ok(Response::new(pb::CosignResponse {
                cosignature: Some(pb::WitnessCosignature::from(cosig)),
            })),
            WitnessRpcResponse::Err(msg) => Err(Status::failed_precondition(msg)),
        }
    }
}

/// Handle de controle do servidor gRPC mTLS de um nó testemunha em execução.
pub struct WitnessNodeServerHandle {
    /// Endereço TCP local onde o nó testemunha está escutando.
    pub addr: SocketAddr,
    handshake_count: Arc<AtomicU64>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl WitnessNodeServerHandle {
    /// Retorna o número total de handshakes mTLS SPIFFE autorizados desde o início da testemunha.
    pub fn tls_handshake_count(&self) -> u64 {
        self.handshake_count.load(Ordering::Relaxed)
    }

    /// Encerra graciosamente o servidor gRPC mTLS do nó testemunha, abortando conexões
    /// persistentes remanescentes após prazo curto de drenagem.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(mut task) = self.task.take() {
            if tokio::time::timeout(std::time::Duration::from_secs(2), &mut task)
                .await
                .is_err()
            {
                task.abort();
                let _ = task.await;
            }
        }
    }
}

impl Drop for WitnessNodeServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Inicia o servidor gRPC mTLS + SPIFFE do nó testemunha em `bind_addr` usando a
/// configuração padrão de transporte HTTP/2 ([`GrpcTransportConfig::default`]).
pub async fn spawn_witness_mtls_server(
    bind_addr: SocketAddr,
    tls_config: MtlsServerConfig,
    node: Arc<WitnessNodeService>,
) -> Result<WitnessNodeServerHandle, EvidenceClientError> {
    spawn_witness_mtls_server_with_config(
        bind_addr,
        tls_config,
        GrpcTransportConfig::default(),
        node,
    )
    .await
}

/// Inicia o servidor gRPC mTLS + SPIFFE do nó testemunha em `bind_addr` com
/// parâmetros explícitos de keep-alive HTTP/2 e idade máxima de conexão.
pub async fn spawn_witness_mtls_server_with_config(
    bind_addr: SocketAddr,
    tls_config: MtlsServerConfig,
    transport_config: GrpcTransportConfig,
    node: Arc<WitnessNodeService>,
) -> Result<WitnessNodeServerHandle, EvidenceClientError> {
    let listener = TcpListener::bind(bind_addr).await.map_err(|e| {
        EvidenceClientError::Io(format!("falha ao abrir porta TCP da testemunha: {e}"))
    })?;
    let addr = listener
        .local_addr()
        .map_err(|e| EvidenceClientError::Io(format!("falha ao obter endereço local: {e}")))?;

    let handshake_count = Arc::new(AtomicU64::new(0));
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let (accept_shutdown_tx, accept_shutdown_rx) = oneshot::channel::<()>();
    let (grpc_shutdown_tx, grpc_shutdown_rx) = oneshot::channel::<()>();

    let (incoming, accept_task) = spawn_spiffe_tls_incoming(
        listener,
        tls_config,
        transport_config,
        Arc::clone(&handshake_count),
        accept_shutdown_rx,
    )?;

    let grpc_service = WitnessServiceServer::new(WitnessGrpcService { node })
        .max_decoding_message_size(DEFAULT_GRPC_MAX_MESSAGE_SIZE)
        .max_encoding_message_size(DEFAULT_GRPC_MAX_MESSAGE_SIZE);

    let mut server_builder = build_grpc_server_builder(transport_config);

    let task = tokio::spawn(async move {
        let forwarder = tokio::spawn(async move {
            let _ = shutdown_rx.await;
            let _ = accept_shutdown_tx.send(());
            let _ = grpc_shutdown_tx.send(());
        });

        let _ = server_builder
            .add_service(grpc_service)
            .serve_with_incoming_shutdown(incoming, async move {
                let _ = grpc_shutdown_rx.await;
            })
            .await;

        let _ = accept_task.await;
        forwarder.abort();
    });

    Ok(WitnessNodeServerHandle {
        addr,
        handshake_count,
        shutdown_tx: Some(shutdown_tx),
        task: Some(task),
    })
}
