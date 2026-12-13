//! Nó testemunha independente (`arkhe-witness-node`) com persistência durável em disco,
//! verificação de assinatura/atestação do enclave, proteção anti-equivocação e servidor mTLS.

use std::fs::OpenOptions;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arkhe_evidence_client::{
    decode_32, EvidenceClientError, PinnedEnclaveTrust, SignedCheckpoint, TrustedWitness,
    WitnessCosignature,
};
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Mutex};
use tokio_rustls::TlsAcceptor;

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

/// Handle de controle do servidor mTLS de um nó testemunha em execução.
pub struct WitnessNodeServerHandle {
    /// Endereço TCP local onde o nó testemunha está escutando.
    pub addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl WitnessNodeServerHandle {
    /// Encerra graciosamente o servidor mTLS do nó testemunha.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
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

/// Inicia o servidor mTLS + SPIFFE do nó testemunha em `bind_addr`.
pub async fn spawn_witness_mtls_server(
    bind_addr: SocketAddr,
    tls_config: MtlsServerConfig,
    node: Arc<WitnessNodeService>,
) -> Result<WitnessNodeServerHandle, EvidenceClientError> {
    let rustls_cfg = tls_config.build_rustls_config()?;
    let acceptor = TlsAcceptor::from(rustls_cfg);
    let listener = TcpListener::bind(bind_addr).await.map_err(|e| {
        EvidenceClientError::Io(format!("falha ao abrir porta TCP da testemunha: {e}"))
    })?;
    let addr = listener
        .local_addr()
        .map_err(|e| EvidenceClientError::Io(format!("falha ao obter endereço local: {e}")))?;

    let tls_config = Arc::new(tls_config);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                accept_res = listener.accept() => {
                    let Ok((tcp_stream, _peer)) = accept_res else {
                        continue;
                    };
                    let acceptor = acceptor.clone();
                    let node = Arc::clone(&node);
                    let tls_config = Arc::clone(&tls_config);

                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(tcp_stream).await else {
                            return;
                        };

                        let spiffe_ok = tls_stream
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|certs| certs.first())
                            .map(|leaf| tls_config.authorize_client_cert_der(leaf.as_ref()).is_ok())
                            .unwrap_or(false);

                        let (reader_half, mut writer_half) = tokio::io::split(tls_stream);
                        if !spiffe_ok {
                            let err = WitnessRpcResponse::Err(
                                "identidade SPIFFE do cliente não autorizada na testemunha"
                                    .to_string(),
                            );
                            if let Ok(mut body) = serde_json::to_string(&err) {
                                body.push('\n');
                                let _ = writer_half.write_all(body.as_bytes()).await;
                                let _ = writer_half.flush().await;
                            }
                            return;
                        }

                        let mut reader = BufReader::new(reader_half);
                        let mut line = String::new();
                        let Ok(n) = reader.read_line(&mut line).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }

                        let response = match serde_json::from_str::<WitnessRpcRequest>(line.trim())
                        {
                            Ok(req) => node.handle_request(req).await,
                            Err(e) => {
                                WitnessRpcResponse::Err(format!("requisição JSON inválida: {e}"))
                            }
                        };

                        if let Ok(mut encoded) = serde_json::to_string(&response) {
                            encoded.push('\n');
                            let _ = writer_half.write_all(encoded.as_bytes()).await;
                            let _ = writer_half.flush().await;
                        }
                    });
                }
            }
        }
    });

    Ok(WitnessNodeServerHandle {
        addr,
        shutdown_tx: Some(shutdown_tx),
        task: Some(task),
    })
}
