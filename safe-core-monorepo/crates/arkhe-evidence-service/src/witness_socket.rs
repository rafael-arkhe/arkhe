//! Testemunha remota isolada sobre Unix domain socket autenticado com estado persistente.
//!
//! Cada testemunha executa em processo OS independente com:
//! - Chave privada Ed25519 carregada de arquivo `0o600` (sem compartilhamento de memória com o enclave);
//! - Estado persistente `(tree_size, mmr_root_hex)` gravado atomicamente em disco (`sync_all` + rename)
//!   para impedir regressão de altura ou equivocação entre reinicializações;
//! - Autenticação de clientes via `SO_PEERCRED` (UIDs permitidos) + token Bearer em tempo constante.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arkhe_evidence_client::{
    decode_32, EvidenceClientError, PinnedEnclaveTrust, SignedCheckpoint, TrustedWitness,
    WitnessCosignature,
};
use async_trait::async_trait;
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{oneshot, Mutex, Semaphore};
use zeroize::Zeroizing;

use crate::witness::RemoteWitness;

/// Tempo limite padrão de E/S para chamadas RPC à testemunha via socket local.
pub const DEFAULT_WITNESS_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Tempo limite padrão de leitura/escrita por conexão aceita no servidor Unix da testemunha.
pub const DEFAULT_WITNESS_READ_TIMEOUT: Duration = DEFAULT_WITNESS_IO_TIMEOUT;

/// Número máximo padrão de conexões UDS atendidas simultaneamente pelo servidor da testemunha.
pub const DEFAULT_MAX_CONCURRENT_WITNESS_CONNECTIONS: usize = 64;

/// Alias compatível para o número máximo padrão de conexões simultâneas atendidas pelo servidor Unix da testemunha.
pub const DEFAULT_WITNESS_MAX_CONCURRENT_CONNECTIONS: usize =
    DEFAULT_MAX_CONCURRENT_WITNESS_CONNECTIONS;

/// Tamanho máximo (em bytes) aceito para um frame RPC NDJSON da testemunha via socket local.
pub const MAX_WITNESS_RPC_LINE_BYTES: usize = 256 * 1024;

/// Tamanho máximo (em bytes) aceito ao carregar o arquivo de estado persistido da testemunha.
pub const MAX_WITNESS_STATE_BYTES: usize = 64 * 1024;

/// Estado persistido em disco por uma testemunha independente para detecção de
/// regressão de `tree_size` e equivocação entre reinicializações.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WitnessPersistedState {
    /// Último `tree_size` coassinado com sucesso pela testemunha.
    pub tree_size: u64,
    /// Raiz MMR em hexadecimal correspondente ao `tree_size` acima.
    pub mmr_root_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum WitnessRpcRequest {
    Describe {
        auth_token: String,
    },
    Cosign {
        auth_token: String,
        checkpoint: Box<SignedCheckpoint>,
        trust: Box<PinnedEnclaveTrust>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum WitnessRpcResponse {
    Descriptor {
        descriptor: TrustedWitness,
    },
    Cosignature {
        cosignature: WitnessCosignature,
    },
    Error {
        kind: WitnessErrorKind,
        message: String,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum WitnessErrorKind {
    Rejected,
    AnchorMismatch,
    Unavailable,
    Io,
}

/// Retorna o UID efetivo do processo atual sem `unsafe` (via `/proc/self` em Linux/Unix).
#[cfg(unix)]
pub fn current_process_uid() -> Result<u32, EvidenceClientError> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata("/proc/self").map_err(|e| {
        EvidenceClientError::Io(format!("falha ao consultar UID do processo atual: {e}"))
    })?;
    Ok(meta.uid())
}

/// Retorna o UID efetivo do processo atual (fallback não-Unix).
#[cfg(not(unix))]
pub fn current_process_uid() -> Result<u32, EvidenceClientError> {
    Ok(0)
}

/// Limites de proteção contra DoS aplicados ao servidor Unix da testemunha.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessServerLimits {
    /// Limite máximo de conexões simultâneas atendidas (controlado por semáforo).
    pub max_concurrent_connections: usize,
    /// Tempo limite máximo de leitura/escrita por conexão antes de encerrá-la (fail-closed).
    pub read_timeout: Duration,
}

impl Default for WitnessServerLimits {
    fn default() -> Self {
        Self {
            max_concurrent_connections: DEFAULT_WITNESS_MAX_CONCURRENT_CONNECTIONS,
            read_timeout: DEFAULT_WITNESS_READ_TIMEOUT,
        }
    }
}

/// Configuração do servidor de testemunha independente sobre Unix domain socket.
pub struct WitnessServerConfig {
    /// Identificador único da testemunha.
    pub witness_id: String,
    /// Chave privada Ed25519 exclusiva desta testemunha.
    pub signing_key: SigningKey,
    /// Token Bearer exigido em cada requisição (comparação em tempo constante).
    pub auth_token: Zeroizing<String>,
    /// Caminho do Unix domain socket de escuta.
    pub socket_path: PathBuf,
    /// Caminho do arquivo de estado persistente `(tree_size, mmr_root_hex)`.
    pub state_path: PathBuf,
    /// Lista de UIDs autorizados via `SO_PEERCRED` (padrão: UID atual).
    pub allowed_peer_uids: Vec<u32>,
    /// Permissões POSIX aplicadas ao arquivo do socket (padrão: `0o600`; aceita `0o660` para grupo dedicado).
    pub socket_mode: u32,
    /// Número máximo de conexões UDS atendidas simultaneamente (padrão: `64`).
    pub max_concurrent_connections: usize,
    /// Tempo limite máximo de leitura de uma requisição RPC no lado servidor (padrão: `5s`).
    pub read_timeout: Duration,
}

/// Handle de controle de um servidor de testemunha em execução.
pub struct WitnessServerHandle {
    /// Descritor público da testemunha (`witness_id` + `public_key_hex`).
    pub descriptor: TrustedWitness,
    /// Caminho do Unix domain socket ativo.
    pub socket_path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl WitnessServerHandle {
    /// Encerra graciosamente o servidor da testemunha e remove o arquivo de socket.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

struct WitnessRuntime {
    witness_id: String,
    signing_key: SigningKey,
    auth_token: Zeroizing<String>,
    state_path: PathBuf,
    state: Mutex<Option<WitnessPersistedState>>,
}

impl WitnessRuntime {
    fn descriptor(&self) -> TrustedWitness {
        TrustedWitness {
            witness_id: self.witness_id.clone(),
            public_key_hex: hex::encode(self.signing_key.verifying_key().to_bytes()),
        }
    }

    fn verify_token(&self, provided: &str) -> bool {
        bool::from(provided.as_bytes().ct_eq(self.auth_token.as_bytes()))
    }

    async fn handle_request(&self, req: WitnessRpcRequest) -> WitnessRpcResponse {
        match req {
            WitnessRpcRequest::Describe { auth_token } => {
                if !self.verify_token(&auth_token) {
                    return WitnessRpcResponse::Error {
                        kind: WitnessErrorKind::Rejected,
                        message: "token de autenticação da testemunha inválido".to_string(),
                    };
                }
                WitnessRpcResponse::Descriptor {
                    descriptor: self.descriptor(),
                }
            }
            WitnessRpcRequest::Cosign {
                auth_token,
                checkpoint,
                trust,
            } => {
                if !self.verify_token(&auth_token) {
                    return WitnessRpcResponse::Error {
                        kind: WitnessErrorKind::Rejected,
                        message: "token de autenticação da testemunha inválido".to_string(),
                    };
                }

                // Verifica atestação de hardware + assinatura ML-DSA-65 fixada fora da thread Tokio.
                let cp_clone = checkpoint.clone();
                let trust_clone = trust.clone();
                let verify_res = tokio::task::spawn_blocking(move || {
                    cp_clone.verify_enclave_signature_pinned(&trust_clone)
                })
                .await;
                match verify_res {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => {
                        return WitnessRpcResponse::Error {
                            kind: WitnessErrorKind::Rejected,
                            message: e.to_string(),
                        };
                    }
                    Err(e) => {
                        return WitnessRpcResponse::Error {
                            kind: WitnessErrorKind::Unavailable,
                            message: format!(
                                "falha na tarefa bloqueante de verificação da testemunha: {e}"
                            ),
                        };
                    }
                }

                let mmr_root = match decode_32(&checkpoint.mmr_root_hex) {
                    Ok(r) => r,
                    Err(e) => {
                        return WitnessRpcResponse::Error {
                            kind: WitnessErrorKind::Rejected,
                            message: e.to_string(),
                        };
                    }
                };
                let latest_hash = match decode_32(&checkpoint.latest_record_hash_hex) {
                    Ok(h) => h,
                    Err(e) => {
                        return WitnessRpcResponse::Error {
                            kind: WitnessErrorKind::Rejected,
                            message: e.to_string(),
                        };
                    }
                };

                let mut state_guard = self.state.lock().await;
                if let Some(prev) = state_guard.as_ref() {
                    if checkpoint.tree_size < prev.tree_size {
                        return WitnessRpcResponse::Error {
                            kind: WitnessErrorKind::AnchorMismatch,
                            message: format!(
                                "testemunha '{}' detectou regressão de tree_size: {} < {}",
                                self.witness_id, checkpoint.tree_size, prev.tree_size
                            ),
                        };
                    }
                    if checkpoint.tree_size == prev.tree_size
                        && checkpoint.mmr_root_hex != prev.mmr_root_hex
                    {
                        return WitnessRpcResponse::Error {
                            kind: WitnessErrorKind::AnchorMismatch,
                            message: format!(
                                "testemunha '{}' detectou equivocação em tree_size {}: raiz divergente",
                                self.witness_id, checkpoint.tree_size
                            ),
                        };
                    }
                }

                let new_state = WitnessPersistedState {
                    tree_size: checkpoint.tree_size,
                    mmr_root_hex: checkpoint.mmr_root_hex.clone(),
                };

                // Persiste o novo estado em disco ANTES de emitir a coassinatura.
                let state_path = self.state_path.clone();
                let state_to_save = new_state.clone();
                let save_res = tokio::task::spawn_blocking(move || {
                    save_witness_state_atomic(&state_path, &state_to_save)
                })
                .await;
                match save_res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        return WitnessRpcResponse::Error {
                            kind: WitnessErrorKind::Io,
                            message: format!("falha ao persistir estado da testemunha: {e}"),
                        };
                    }
                    Err(e) => {
                        return WitnessRpcResponse::Error {
                            kind: WitnessErrorKind::Unavailable,
                            message: format!("falha na tarefa de persistência da testemunha: {e}"),
                        };
                    }
                }

                let cp_bytes = SignedCheckpoint::signing_bytes(
                    checkpoint.tree_size,
                    &mmr_root,
                    &latest_hash,
                    checkpoint.timestamp,
                );
                let att_digest = checkpoint.attestation.digest();
                let witness_msg = WitnessCosignature::signing_bytes(&cp_bytes, &att_digest);
                let sig = self.signing_key.sign(&witness_msg);

                *state_guard = Some(new_state);

                WitnessRpcResponse::Cosignature {
                    cosignature: WitnessCosignature {
                        witness_id: self.witness_id.clone(),
                        public_key_hex: hex::encode(self.signing_key.verifying_key().to_bytes()),
                        signature_hex: hex::encode(sig.to_bytes()),
                    },
                }
            }
        }
    }
}

/// Carrega o estado persistido da testemunha a partir de `path`, se existir.
pub fn load_witness_state(
    path: &Path,
) -> Result<Option<WitnessPersistedState>, EvidenceClientError> {
    use std::io::Read;
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(EvidenceClientError::Io(format!(
                "falha ao abrir estado persistido da testemunha '{}': {e}",
                path.display()
            )));
        }
    };
    let mut bytes = Vec::new();
    file.take((MAX_WITNESS_STATE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            EvidenceClientError::Io(format!(
                "falha ao ler estado persistido da testemunha '{}': {e}",
                path.display()
            ))
        })?;
    if bytes.len() > MAX_WITNESS_STATE_BYTES {
        return Err(EvidenceClientError::Serialization(format!(
            "estado persistido da testemunha '{}' excede o limite máximo de {MAX_WITNESS_STATE_BYTES} bytes",
            path.display()
        )));
    }
    let state: WitnessPersistedState = crate::decode_strict_json(&bytes).map_err(|e| {
        EvidenceClientError::Serialization(format!(
            "estado persistido da testemunha '{}' corrompido: {e}",
            path.display()
        ))
    })?;
    Ok(Some(state))
}

fn save_witness_state_atomic(
    path: &Path,
    state: &WitnessPersistedState,
) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let payload = serde_json::to_vec_pretty(state)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let tmp_path = path.with_extension("state.tmp");
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(&payload)?;
        file.flush()?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Inicia um servidor de testemunha independente sobre Unix domain socket autenticado
/// com `SO_PEERCRED`, permissões restritas (`0o600` por padrão), limites padrão de DoS
/// e estado persistido em disco.
pub async fn spawn_witness_unix_server(
    config: WitnessServerConfig,
) -> Result<WitnessServerHandle, EvidenceClientError> {
    let limits = WitnessServerLimits {
        max_concurrent_connections: config.max_concurrent_connections,
        read_timeout: config.read_timeout,
    };
    spawn_witness_unix_server_with_limits(config, limits).await
}

/// Inicia um servidor de testemunha independente sobre Unix domain socket com limites
/// explícitos de concorrência e `read_timeout` ([`WitnessServerLimits`]).
pub async fn spawn_witness_unix_server_with_limits(
    config: WitnessServerConfig,
    limits: WitnessServerLimits,
) -> Result<WitnessServerHandle, EvidenceClientError> {
    if limits.max_concurrent_connections == 0 {
        return Err(EvidenceClientError::Rejected(
            "max_concurrent_connections da testemunha deve ser maior que zero".to_string(),
        ));
    }
    if limits.read_timeout.is_zero() {
        return Err(EvidenceClientError::Rejected(
            "read_timeout da testemunha deve ser maior que zero".to_string(),
        ));
    }
    if config.witness_id.trim().is_empty() {
        return Err(EvidenceClientError::Rejected(
            "witness_id não pode ser vazio".to_string(),
        ));
    }
    if config.auth_token.trim().is_empty() {
        return Err(EvidenceClientError::Rejected(
            "token de autenticação da testemunha não pode ser vazio".to_string(),
        ));
    }
    if config.allowed_peer_uids.is_empty() {
        return Err(EvidenceClientError::Rejected(
            "lista de UIDs autorizados (SO_PEERCRED) não pode ser vazia".to_string(),
        ));
    }

    // Rejeita modos de socket que permitam acesso a "outros" (world-readable/writable).
    if (config.socket_mode & 0o007) != 0 {
        return Err(EvidenceClientError::Rejected(format!(
            "modo do socket da testemunha {:04o} permite acesso a outros usuários",
            config.socket_mode
        )));
    }

    let initial_state = load_witness_state(&config.state_path)?;

    #[cfg(unix)]
    let listener = {
        let std_listener =
            arkhe_core::bind_hardened_unix_listener(&config.socket_path, config.socket_mode)
                .map_err(|e| match e {
                    arkhe_core::HardenedUnixBindError::Io { .. } => EvidenceClientError::Io(
                        format!("falha ao abrir Unix socket endurecido da testemunha: {e}"),
                    ),
                    other => EvidenceClientError::Rejected(format!(
                        "abertura do Unix socket da testemunha rejeitada (fail-closed): {other}"
                    )),
                })?;
        std_listener.set_nonblocking(true).map_err(|e| {
            EvidenceClientError::Io(format!(
                "falha ao configurar modo não-bloqueante no socket '{}': {e}",
                config.socket_path.display()
            ))
        })?;
        UnixListener::from_std(std_listener).map_err(|e| {
            EvidenceClientError::Io(format!(
                "falha ao registrar Unix socket da testemunha '{}' no runtime Tokio: {e}",
                config.socket_path.display()
            ))
        })?
    };

    #[cfg(not(unix))]
    let listener = {
        return Err(EvidenceClientError::Rejected(
            "Unix domain socket endurecido da testemunha requer plataforma Unix".to_string(),
        ));
    };

    let runtime = Arc::new(WitnessRuntime {
        witness_id: config.witness_id,
        signing_key: config.signing_key,
        auth_token: config.auth_token,
        state_path: config.state_path,
        state: Mutex::new(initial_state),
    });
    let descriptor = runtime.descriptor();
    let allowed_uids = Arc::new(config.allowed_peer_uids);
    let socket_path = config.socket_path;
    let connection_semaphore = Arc::new(Semaphore::new(limits.max_concurrent_connections));
    let read_timeout = limits.read_timeout;

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        continue;
                    };
                    let Ok(permit) = Arc::clone(&connection_semaphore).try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let runtime = Arc::clone(&runtime);
                    let allowed_uids = Arc::clone(&allowed_uids);
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_witness_connection(stream, runtime, allowed_uids, read_timeout).await;
                    });
                }
            }
        }
    });

    Ok(WitnessServerHandle {
        descriptor,
        socket_path,
        shutdown_tx: Some(shutdown_tx),
        task: Some(task),
    })
}

async fn handle_witness_connection(
    mut stream: UnixStream,
    runtime: Arc<WitnessRuntime>,
    allowed_uids: Arc<Vec<u32>>,
    read_timeout: Duration,
) {
    #[cfg(unix)]
    {
        let cred = match stream.peer_cred() {
            Ok(c) => c,
            Err(_) => {
                let resp = WitnessRpcResponse::Error {
                    kind: WitnessErrorKind::Rejected,
                    message: "falha ao verificar credenciais SO_PEERCRED do cliente".to_string(),
                };
                let _ =
                    tokio::time::timeout(read_timeout, write_witness_response(&mut stream, &resp))
                        .await;
                return;
            }
        };
        if !allowed_uids.contains(&cred.uid()) {
            let resp = WitnessRpcResponse::Error {
                kind: WitnessErrorKind::Rejected,
                message: format!("UID {} não autorizado via SO_PEERCRED", cred.uid()),
            };
            let _ = tokio::time::timeout(read_timeout, write_witness_response(&mut stream, &resp))
                .await;
            return;
        }
    }

    let (reader_half, mut writer_half) = stream.split();
    let mut reader = BufReader::new(reader_half);
    let line = match tokio::time::timeout(
        read_timeout,
        read_bounded_line_async(&mut reader, MAX_WITNESS_RPC_LINE_BYTES),
    )
    .await
    {
        Ok(Ok(Some(line))) => line,
        Ok(Ok(None)) => return,
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::InvalidData => {
            let resp = WitnessRpcResponse::Error {
                kind: WitnessErrorKind::Rejected,
                message: format!("requisição da testemunha rejeitada: {e}"),
            };
            let _ = tokio::time::timeout(
                read_timeout,
                write_witness_response(&mut writer_half, &resp),
            )
            .await;
            return;
        }
        Ok(Err(_)) | Err(_) => return,
    };

    let resp = match crate::decode_strict_json::<WitnessRpcRequest>(line.trim().as_bytes()) {
        Ok(req) => runtime.handle_request(req).await,
        Err(e) => WitnessRpcResponse::Error {
            kind: WitnessErrorKind::Rejected,
            message: format!("requisição JSON inválida para testemunha: {e}"),
        },
    };

    let _ = tokio::time::timeout(
        read_timeout,
        write_witness_response(&mut writer_half, &resp),
    )
    .await;
}

async fn read_bounded_line_async<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    let mut limited = reader.take((max_bytes + 1) as u64);
    let mut buf = Vec::new();
    let n = limited.read_until(b'\n', &mut buf).await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("frame RPC da testemunha excede o limite máximo de {max_bytes} bytes"),
        ));
    }
    let line = String::from_utf8(buf).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("frame RPC da testemunha contém UTF-8 inválido: {e}"),
        )
    })?;
    Ok(Some(line))
}

async fn write_witness_response<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    resp: &WitnessRpcResponse,
) -> std::io::Result<()> {
    let mut payload = serde_json::to_vec(resp)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    payload.push(b'\n');
    writer.write_all(&payload).await?;
    writer.flush().await
}

/// Cliente [`RemoteWitness`] que comunica com um processo de testemunha isolado
/// sobre Unix domain socket local autenticado.
pub struct RemoteSocketWitness {
    descriptor: TrustedWitness,
    socket_path: PathBuf,
    auth_token: Zeroizing<String>,
    io_timeout: Duration,
}

impl RemoteSocketWitness {
    /// Constrói um cliente de testemunha remota com descritor fixado explicitamente.
    pub fn new(
        descriptor: TrustedWitness,
        socket_path: impl Into<PathBuf>,
        auth_token: Zeroizing<String>,
        io_timeout: Duration,
    ) -> Self {
        Self {
            descriptor,
            socket_path: socket_path.into(),
            auth_token,
            io_timeout,
        }
    }

    /// Conecta à testemunha isolada no socket especificado para obter e validar seu
    /// [`TrustedWitness`] (identificador + chave pública Ed25519).
    pub async fn connect_and_describe(
        socket_path: impl Into<PathBuf>,
        auth_token: Zeroizing<String>,
        io_timeout: Duration,
        expected_witness_id: Option<&str>,
        expected_public_key_hex: Option<&str>,
    ) -> Result<Self, EvidenceClientError> {
        let socket_path = socket_path.into();
        let req = WitnessRpcRequest::Describe {
            auth_token: (*auth_token).clone(),
        };
        let resp = send_witness_rpc(&socket_path, &req, io_timeout).await?;
        let descriptor = match resp {
            WitnessRpcResponse::Descriptor { descriptor } => descriptor,
            WitnessRpcResponse::Error { kind, message } => {
                return Err(map_witness_error(kind, message));
            }
            WitnessRpcResponse::Cosignature { .. } => {
                return Err(EvidenceClientError::Rejected(
                    "resposta inesperada da testemunha ao consultar descritor".to_string(),
                ));
            }
        };

        if let Some(expected_id) = expected_witness_id {
            if descriptor.witness_id != expected_id {
                return Err(EvidenceClientError::Rejected(format!(
                    "witness_id divergente no socket '{}': esperado '{}', recebido '{}'",
                    socket_path.display(),
                    expected_id,
                    descriptor.witness_id
                )));
            }
        }
        if let Some(expected_pk) = expected_public_key_hex {
            if descriptor.public_key_hex != expected_pk {
                return Err(EvidenceClientError::Rejected(format!(
                    "chave pública divergente na testemunha '{}'",
                    descriptor.witness_id
                )));
            }
        }

        Ok(Self {
            descriptor,
            socket_path,
            auth_token,
            io_timeout,
        })
    }
}

#[async_trait]
impl RemoteWitness for RemoteSocketWitness {
    fn witness_id(&self) -> &str {
        &self.descriptor.witness_id
    }

    fn trusted_descriptor(&self) -> TrustedWitness {
        self.descriptor.clone()
    }

    async fn cosign(
        &self,
        checkpoint: &SignedCheckpoint,
        trust: &PinnedEnclaveTrust,
    ) -> Result<WitnessCosignature, EvidenceClientError> {
        let req = WitnessRpcRequest::Cosign {
            auth_token: (*self.auth_token).clone(),
            checkpoint: Box::new(checkpoint.clone()),
            trust: Box::new(trust.clone()),
        };
        let resp = send_witness_rpc(&self.socket_path, &req, self.io_timeout).await?;
        match resp {
            WitnessRpcResponse::Cosignature { cosignature } => {
                if cosignature.witness_id != self.descriptor.witness_id
                    || cosignature.public_key_hex != self.descriptor.public_key_hex
                {
                    return Err(EvidenceClientError::Rejected(format!(
                        "coassinatura retornada pela testemunha '{}' não corresponde ao descritor fixado",
                        self.descriptor.witness_id
                    )));
                }
                Ok(cosignature)
            }
            WitnessRpcResponse::Error { kind, message } => Err(map_witness_error(kind, message)),
            WitnessRpcResponse::Descriptor { .. } => Err(EvidenceClientError::Rejected(
                "resposta inesperada da testemunha durante coassinatura".to_string(),
            )),
        }
    }
}

fn map_witness_error(kind: WitnessErrorKind, message: String) -> EvidenceClientError {
    match kind {
        WitnessErrorKind::Rejected => EvidenceClientError::Rejected(message),
        WitnessErrorKind::AnchorMismatch => EvidenceClientError::AnchorMismatch(message),
        WitnessErrorKind::Unavailable => EvidenceClientError::Unavailable(message),
        WitnessErrorKind::Io => EvidenceClientError::Io(message),
    }
}

async fn send_witness_rpc(
    socket_path: &Path,
    req: &WitnessRpcRequest,
    io_timeout: Duration,
) -> Result<WitnessRpcResponse, EvidenceClientError> {
    let fut = async {
        let mut stream = UnixStream::connect(socket_path).await.map_err(|e| {
            EvidenceClientError::Unavailable(format!(
                "falha ao conectar ao socket da testemunha '{}': {e}",
                socket_path.display()
            ))
        })?;

        let mut payload = serde_json::to_vec(req)
            .map_err(|e| EvidenceClientError::Serialization(e.to_string()))?;
        payload.push(b'\n');
        stream.write_all(&payload).await.map_err(|e| {
            EvidenceClientError::Unavailable(format!(
                "falha ao enviar requisição para testemunha '{}': {e}",
                socket_path.display()
            ))
        })?;
        stream.flush().await.map_err(|e| {
            EvidenceClientError::Unavailable(format!(
                "falha ao descarregar requisição para testemunha '{}': {e}",
                socket_path.display()
            ))
        })?;

        let mut reader = BufReader::new(stream);
        let line = match read_bounded_line_async(&mut reader, MAX_WITNESS_RPC_LINE_BYTES).await {
            Ok(Some(line)) => line,
            Ok(None) => {
                return Err(EvidenceClientError::Unavailable(format!(
                    "testemunha '{}' encerrou conexão sem resposta",
                    socket_path.display()
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                return Err(EvidenceClientError::Rejected(format!(
                    "resposta da testemunha '{}' rejeitada: {e}",
                    socket_path.display()
                )));
            }
            Err(e) => {
                return Err(EvidenceClientError::Unavailable(format!(
                    "falha ao ler resposta da testemunha '{}': {e}",
                    socket_path.display()
                )));
            }
        };

        crate::decode_strict_json::<WitnessRpcResponse>(line.trim().as_bytes()).map_err(|e| {
            EvidenceClientError::Serialization(format!(
                "resposta JSON inválida da testemunha '{}': {e}",
                socket_path.display()
            ))
        })
    };

    tokio::time::timeout(io_timeout, fut).await.map_err(|_| {
        EvidenceClientError::Unavailable(format!(
            "tempo limite excedido ao comunicar com testemunha '{}'",
            socket_path.display()
        ))
    })?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enclave::SealedEnclaveSigner;
    use arkhe_evidence_client::TeePlatform;
    use arkhe_pqc_core::keygen_ml_dsa_65_from_seed;
    use tempfile::TempDir;

    fn non_trivial_seed(tag: u8) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = tag
                .wrapping_mul(37)
                .wrapping_add((i as u8).wrapping_mul(13));
        }
        out
    }

    #[tokio::test]
    async fn witness_socket_persists_state_across_restarts_and_rejects_equivocation() {
        let dir = TempDir::new().expect("tempdir");
        let sock_path = dir.path().join("w1.sock");
        let state_path = dir.path().join("w1.state.json");
        let uid = current_process_uid().expect("uid");
        let token = Zeroizing::new("witness-secret-token-1".to_string());

        let att_root = SigningKey::from_bytes(&non_trivial_seed(1));
        let (_pk, sk) = keygen_ml_dsa_65_from_seed(&non_trivial_seed(2));
        let signer = SealedEnclaveSigner::from_provisioned_keys(
            TeePlatform::IntelTdx,
            "tdx-mrtd-socket-test",
            sk,
            &att_root,
        )
        .expect("signer");

        let witness_key = SigningKey::from_bytes(&non_trivial_seed(3));

        // 1. Primeira execução da testemunha.
        let handle = spawn_witness_unix_server(WitnessServerConfig {
            witness_id: "witness-sock-1".to_string(),
            signing_key: witness_key.clone(),
            auth_token: token.clone(),
            socket_path: sock_path.clone(),
            state_path: state_path.clone(),
            allowed_peer_uids: vec![uid],
            socket_mode: 0o600,
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_WITNESS_CONNECTIONS,
            read_timeout: DEFAULT_WITNESS_IO_TIMEOUT,
        })
        .await
        .expect("spawn witness");

        // Verifica permissões 0600 do socket.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&sock_path)
                .expect("sock meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Token inválido deve ser rejeitado.
        let bad_client = RemoteSocketWitness::connect_and_describe(
            &sock_path,
            Zeroizing::new("wrong-token".to_string()),
            DEFAULT_WITNESS_IO_TIMEOUT,
            None,
            None,
        )
        .await;
        assert!(matches!(bad_client, Err(EvidenceClientError::Rejected(_))));

        // Cliente válido obtém descritor e coassina checkpoint tree_size = 2.
        let client = RemoteSocketWitness::connect_and_describe(
            &sock_path,
            token.clone(),
            DEFAULT_WITNESS_IO_TIMEOUT,
            Some("witness-sock-1"),
            None,
        )
        .await
        .expect("connect witness");
        let trust = signer.pinned_trust(vec![client.trusted_descriptor()], 1);

        let cp2 = signer
            .sign_checkpoint(2, &[0xaa; 32], &[0x11; 32], 100)
            .expect("sign cp2");
        let cosig = client.cosign(&cp2, &trust).await.expect("cosign cp2");
        assert_eq!(cosig.witness_id, "witness-sock-1");

        // Encerra e reinicia a testemunha com o mesmo state_path.
        handle.shutdown().await;
        let persisted = load_witness_state(&state_path)
            .expect("load state")
            .expect("state exists");
        assert_eq!(persisted.tree_size, 2);
        assert_eq!(persisted.mmr_root_hex, hex::encode([0xaa; 32]));

        let handle2 = spawn_witness_unix_server(WitnessServerConfig {
            witness_id: "witness-sock-1".to_string(),
            signing_key: witness_key,
            auth_token: token.clone(),
            socket_path: sock_path.clone(),
            state_path: state_path.clone(),
            allowed_peer_uids: vec![uid],
            socket_mode: 0o600,
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_WITNESS_CONNECTIONS,
            read_timeout: DEFAULT_WITNESS_IO_TIMEOUT,
        })
        .await
        .expect("respawn witness");

        // Após reinício, equivocação em tree_size = 2 com raiz diferente é rejeitada.
        let cp2_equiv = signer
            .sign_checkpoint(2, &[0xbb; 32], &[0x12; 32], 101)
            .expect("sign equiv");
        let eq_err = client
            .cosign(&cp2_equiv, &trust)
            .await
            .expect_err("equivocation must fail after restart");
        assert!(matches!(eq_err, EvidenceClientError::AnchorMismatch(_)));

        // Regressão para tree_size = 1 é rejeitada.
        let cp1_reg = signer
            .sign_checkpoint(1, &[0xcc; 32], &[0x13; 32], 102)
            .expect("sign reg");
        let reg_err = client
            .cosign(&cp1_reg, &trust)
            .await
            .expect_err("regression must fail after restart");
        assert!(matches!(reg_err, EvidenceClientError::AnchorMismatch(_)));

        // Avanço monotônico para tree_size = 3 é aceito.
        let cp3 = signer
            .sign_checkpoint(3, &[0xdd; 32], &[0x14; 32], 103)
            .expect("sign cp3");
        client
            .cosign(&cp3, &trust)
            .await
            .expect("cosign cp3 after restart");

        handle2.shutdown().await;
    }

    #[tokio::test]
    async fn witness_socket_rejects_disallowed_peer_uid() {
        let dir = TempDir::new().expect("tempdir");
        let sock_path = dir.path().join("w-uid.sock");
        let state_path = dir.path().join("w-uid.state.json");
        let current_uid = current_process_uid().expect("uid");
        let disallowed_uid = current_uid.wrapping_add(1);
        let token = Zeroizing::new("witness-secret-token-uid".to_string());

        let handle = spawn_witness_unix_server(WitnessServerConfig {
            witness_id: "witness-uid-check".to_string(),
            signing_key: SigningKey::from_bytes(&non_trivial_seed(9)),
            auth_token: token.clone(),
            socket_path: sock_path.clone(),
            state_path,
            allowed_peer_uids: vec![disallowed_uid],
            socket_mode: 0o600,
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_WITNESS_CONNECTIONS,
            read_timeout: DEFAULT_WITNESS_IO_TIMEOUT,
        })
        .await
        .expect("spawn witness");

        let err = RemoteSocketWitness::connect_and_describe(
            &sock_path,
            token,
            DEFAULT_WITNESS_IO_TIMEOUT,
            None,
            None,
        )
        .await;
        assert!(matches!(err, Err(EvidenceClientError::Rejected(_))));

        handle.shutdown().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn witness_socket_rejects_symlink_and_regular_file_at_socket_path() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = TempDir::new().expect("tempdir");
        let uid = current_process_uid().expect("uid");
        let token = Zeroizing::new("witness-secret-token-hardened".to_string());

        let make_config = |socket_path: PathBuf, state_path: PathBuf| WitnessServerConfig {
            witness_id: "witness-hardened-bind".to_string(),
            signing_key: SigningKey::from_bytes(&non_trivial_seed(17)),
            auth_token: token.clone(),
            socket_path,
            state_path,
            allowed_peer_uids: vec![uid],
            socket_mode: 0o600,
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_WITNESS_CONNECTIONS,
            read_timeout: DEFAULT_WITNESS_IO_TIMEOUT,
        };

        // 1. Symlink em socket_path deve ser rejeitado fail-closed sem remover o symlink nem o alvo.
        let target_file = dir.path().join("protected-target.txt");
        std::fs::write(&target_file, b"segredo-intacto").expect("gravar alvo");
        let symlink_sock = dir.path().join("witness-link.sock");
        symlink(&target_file, &symlink_sock).expect("criar symlink");

        let err_symlink = spawn_witness_unix_server(make_config(
            symlink_sock.clone(),
            dir.path().join("state-link.json"),
        ))
        .await
        .err()
        .expect("symlink em socket_path deve ser rejeitado");
        assert!(
            matches!(err_symlink, EvidenceClientError::Rejected(_)),
            "esperado Rejected para symlink, obtido {err_symlink:?}"
        );
        assert!(std::fs::symlink_metadata(&symlink_sock)
            .expect("symlink preservado")
            .file_type()
            .is_symlink());
        assert_eq!(
            std::fs::read(&target_file).expect("alvo preservado"),
            b"segredo-intacto"
        );

        // 2. Arquivo regular em socket_path deve ser rejeitado fail-closed sem ser apagado.
        let regular_sock = dir.path().join("witness-regular.sock");
        std::fs::write(&regular_sock, b"arquivo-existente").expect("gravar arquivo regular");

        let err_regular = spawn_witness_unix_server(make_config(
            regular_sock.clone(),
            dir.path().join("state-regular.json"),
        ))
        .await
        .err()
        .expect("arquivo regular em socket_path deve ser rejeitado");
        assert!(
            matches!(err_regular, EvidenceClientError::Rejected(_)),
            "esperado Rejected para arquivo regular, obtido {err_regular:?}"
        );
        assert_eq!(
            std::fs::read(&regular_sock).expect("arquivo regular preservado"),
            b"arquivo-existente"
        );

        // 3. Diretório pai gravável por outros (0o777) deve ser rejeitado fail-closed.
        let loose_parent = dir.path().join("loose-parent");
        std::fs::create_dir(&loose_parent).expect("criar diretório pai permissivo");
        std::fs::set_permissions(&loose_parent, std::fs::Permissions::from_mode(0o777))
            .expect("definir 0o777");
        let err_parent_mode = spawn_witness_unix_server(make_config(
            loose_parent.join("witness.sock"),
            dir.path().join("state-loose.json"),
        ))
        .await
        .err()
        .expect("diretório pai com permissão 0o777 deve ser rejeitado");
        assert!(
            matches!(err_parent_mode, EvidenceClientError::Rejected(_)),
            "esperado Rejected para diretório pai permissivo, obtido {err_parent_mode:?}"
        );

        // 4. Diretório pai como symlink deve ser rejeitado fail-closed.
        let real_parent = dir.path().join("real-parent");
        std::fs::create_dir(&real_parent).expect("criar real-parent");
        std::fs::set_permissions(&real_parent, std::fs::Permissions::from_mode(0o700))
            .expect("definir 0o700");
        let link_parent = dir.path().join("link-parent");
        symlink(&real_parent, &link_parent).expect("criar symlink de diretório pai");
        let err_parent_link = spawn_witness_unix_server(make_config(
            link_parent.join("witness.sock"),
            dir.path().join("state-link-parent.json"),
        ))
        .await
        .err()
        .expect("diretório pai symlink deve ser rejeitado");
        assert!(
            matches!(err_parent_link, EvidenceClientError::Rejected(_)),
            "esperado Rejected para diretório pai symlink, obtido {err_parent_link:?}"
        );
    }

    #[tokio::test]
    async fn witness_socket_rejects_oversized_frame_and_unknown_fields_fail_closed() {
        let dir = TempDir::new().expect("tempdir");
        let sock_path = dir.path().join("w-bounds.sock");
        let state_path = dir.path().join("w-bounds.state.json");
        let uid = current_process_uid().expect("uid");
        let token = Zeroizing::new("witness-secret-token-bounds".to_string());

        // 1. Campos desconhecidos devem ser rejeitados nos 3 contratos JSON da testemunha.
        let unknown_state_path = dir.path().join("unknown-field.state.json");
        let unknown_state_json = format!(
            "{{\"tree_size\":1,\"mmr_root_hex\":\"{}\",\"unexpected\":true}}",
            hex::encode([0x11; 32])
        );
        std::fs::write(&unknown_state_path, &unknown_state_json).expect("write unknown state");
        let err_state = load_witness_state(&unknown_state_path)
            .expect_err("WitnessPersistedState deve rejeitar campo desconhecido");
        assert!(matches!(err_state, EvidenceClientError::Serialization(_)));

        let unknown_req_json = format!(
            "{{\"op\":\"describe\",\"auth_token\":\"{}\",\"extra_field\":123}}",
            *token
        );
        assert!(
            serde_json::from_str::<WitnessRpcRequest>(&unknown_req_json).is_err(),
            "WitnessRpcRequest deve rejeitar campo desconhecido"
        );

        let unknown_resp_json =
            "{\"status\":\"error\",\"kind\":\"rejected\",\"message\":\"x\",\"extra_field\":true}";
        assert!(
            serde_json::from_str::<WitnessRpcResponse>(unknown_resp_json).is_err(),
            "WitnessRpcResponse deve rejeitar campo desconhecido"
        );

        // 2. Arquivo de estado acima de MAX_WITNESS_STATE_BYTES (JSON válido com padding) deve falhar fechado.
        let oversized_state_path = dir.path().join("oversized.state.json");
        let state_prefix = format!(
            "{{\"tree_size\":1,\"mmr_root_hex\":\"{}\"",
            hex::encode([0x22; 32])
        );
        let pad_len = (MAX_WITNESS_STATE_BYTES + 64).saturating_sub(state_prefix.len() + 1);
        let oversized_state_json = format!("{state_prefix}{}}}", " ".repeat(pad_len));
        assert!(oversized_state_json.len() > MAX_WITNESS_STATE_BYTES);
        std::fs::write(&oversized_state_path, &oversized_state_json).expect("write big state");
        let err_big_state = load_witness_state(&oversized_state_path).expect_err(
            "load_witness_state deve rejeitar arquivo acima de MAX_WITNESS_STATE_BYTES",
        );
        assert!(matches!(
            err_big_state,
            EvidenceClientError::Serialization(_)
        ));

        // 3. Servidor da testemunha deve rejeitar requisição com campo desconhecido e frame acima do limite.
        let handle = spawn_witness_unix_server(WitnessServerConfig {
            witness_id: "witness-bounds-check".to_string(),
            signing_key: SigningKey::from_bytes(&non_trivial_seed(11)),
            auth_token: token.clone(),
            socket_path: sock_path.clone(),
            state_path,
            allowed_peer_uids: vec![uid],
            socket_mode: 0o600,
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_WITNESS_CONNECTIONS,
            read_timeout: DEFAULT_WITNESS_IO_TIMEOUT,
        })
        .await
        .expect("spawn witness");

        // 3a. Requisição com campo desconhecido no socket real -> WitnessRpcResponse::Error(Rejected).
        {
            let mut stream = UnixStream::connect(&sock_path).await.expect("connect");
            let mut payload = unknown_req_json.into_bytes();
            payload.push(b'\n');
            stream.write_all(&payload).await.expect("write unknown req");
            stream.flush().await.expect("flush unknown req");

            let mut reader = BufReader::new(stream);
            let mut resp_line = String::new();
            reader.read_line(&mut resp_line).await.expect("read resp");
            let resp: WitnessRpcResponse =
                serde_json::from_str(resp_line.trim()).expect("parse resp");
            assert!(matches!(
                resp,
                WitnessRpcResponse::Error {
                    kind: WitnessErrorKind::Rejected,
                    ..
                }
            ));
        }

        // 3b. Frame RPC válido com padding acima de MAX_WITNESS_RPC_LINE_BYTES -> rejeitado fail-closed.
        {
            let mut stream = UnixStream::connect(&sock_path).await.expect("connect");
            let req_prefix = format!("{{\"op\":\"describe\",\"auth_token\":\"{}\"", *token);
            let req_suffix = "}\n";
            let req_pad = (MAX_WITNESS_RPC_LINE_BYTES + 1)
                .saturating_sub(req_prefix.len() + req_suffix.len());
            let oversized_req = format!("{req_prefix}{}{req_suffix}", " ".repeat(req_pad));
            assert!(oversized_req.len() > MAX_WITNESS_RPC_LINE_BYTES);
            let _ = stream.write_all(oversized_req.as_bytes()).await;
            let _ = stream.flush().await;

            let mut reader = BufReader::new(stream);
            let mut resp_line = String::new();
            let n = reader.read_line(&mut resp_line).await.unwrap_or(0);
            if n > 0 {
                let resp: WitnessRpcResponse =
                    serde_json::from_str(resp_line.trim()).expect("parse resp");
                assert!(
                    matches!(
                        resp,
                        WitnessRpcResponse::Error {
                            kind: WitnessErrorKind::Rejected,
                            ..
                        }
                    ),
                    "servidor deve rejeitar frame RPC acima de MAX_WITNESS_RPC_LINE_BYTES, obtido {resp:?}"
                );
            }
        }

        handle.shutdown().await;

        // 4. Cliente RemoteSocketWitness deve rejeitar resposta RPC acima de MAX_WITNESS_RPC_LINE_BYTES.
        let mock_sock = dir.path().join("w-oversized-resp.sock");
        let mock_listener = UnixListener::bind(&mock_sock).expect("bind mock witness");
        let mock_server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = mock_listener.accept().await {
                let (r, mut w) = stream.split();
                let mut reader = BufReader::new(r);
                let mut req_line = String::new();
                let _ = reader.read_line(&mut req_line).await;

                let resp_prefix = format!(
                    "{{\"status\":\"descriptor\",\"descriptor\":{{\"witness_id\":\"mock\",\"public_key_hex\":\"{}\"}}",
                    hex::encode([0x33; 32])
                );
                let resp_suffix = "}\n";
                let resp_pad = (MAX_WITNESS_RPC_LINE_BYTES + 64)
                    .saturating_sub(resp_prefix.len() + resp_suffix.len());
                let oversized_resp = format!("{resp_prefix}{}{resp_suffix}", " ".repeat(resp_pad));
                let _ = w.write_all(oversized_resp.as_bytes()).await;
                let _ = w.flush().await;
            }
        });

        let client_err = RemoteSocketWitness::connect_and_describe(
            &mock_sock,
            token,
            DEFAULT_WITNESS_IO_TIMEOUT,
            None,
            None,
        )
        .await;
        assert!(
            matches!(client_err, Err(EvidenceClientError::Rejected(_))),
            "cliente da testemunha deve rejeitar resposta acima de MAX_WITNESS_RPC_LINE_BYTES"
        );
        let _ = mock_server.await;
    }

    #[tokio::test]
    async fn witness_server_times_out_idle_client() {
        let dir = TempDir::new().expect("tempdir");
        let sock_path = dir.path().join("w-idle.sock");
        let state_path = dir.path().join("w-idle.state.json");
        let uid = current_process_uid().expect("uid");
        let token = Zeroizing::new("witness-secret-token-idle".to_string());

        let handle = spawn_witness_unix_server_with_limits(
            WitnessServerConfig {
                witness_id: "witness-idle-check".to_string(),
                signing_key: SigningKey::from_bytes(&non_trivial_seed(15)),
                auth_token: token.clone(),
                socket_path: sock_path.clone(),
                state_path,
                allowed_peer_uids: vec![uid],
                socket_mode: 0o600,
                max_concurrent_connections: DEFAULT_MAX_CONCURRENT_WITNESS_CONNECTIONS,
                read_timeout: DEFAULT_WITNESS_READ_TIMEOUT,
            },
            WitnessServerLimits {
                max_concurrent_connections: 1,
                read_timeout: Duration::from_millis(120),
            },
        )
        .await
        .expect("spawn witness with limits");

        // 1. Cliente ocioso ocupa a única permissão sem enviar bytes.
        let mut idle_stream = UnixStream::connect(&sock_path)
            .await
            .expect("connect idle client");
        tokio::time::sleep(Duration::from_millis(25)).await;

        // 2. Enquanto o semáforo está saturado, nova conexão excedente é descartada fail-closed.
        let mut excess_stream = UnixStream::connect(&sock_path)
            .await
            .expect("connect excess client");
        let mut excess_buf = [0u8; 16];
        let excess_read = tokio::time::timeout(
            Duration::from_millis(60),
            excess_stream.read(&mut excess_buf),
        )
        .await
        .expect("conexão excedente deve encerrar rapidamente sem travar");
        assert!(
            matches!(excess_read, Ok(0) | Err(_)),
            "conexão excedente deve ser encerrada ao saturar o semáforo, obtido {excess_read:?}"
        );

        // 3. Cliente ocioso deve receber EOF assim que `read_timeout` expirar.
        let mut idle_buf = [0u8; 16];
        let idle_read =
            tokio::time::timeout(Duration::from_secs(2), idle_stream.read(&mut idle_buf))
                .await
                .expect("servidor deve encerrar cliente ocioso dentro do prazo")
                .expect("leitura no socket ocioso");
        assert_eq!(
            idle_read, 0,
            "servidor deve encerrar conexão ociosa com EOF após read_timeout"
        );

        // 4. Após liberação da permissão, cliente legítimo volta a ser atendido normalmente.
        let client = RemoteSocketWitness::connect_and_describe(
            &sock_path,
            token,
            DEFAULT_WITNESS_IO_TIMEOUT,
            Some("witness-idle-check"),
            None,
        )
        .await
        .expect("cliente legítimo deve conectar após timeout do cliente ocioso");
        assert_eq!(client.witness_id(), "witness-idle-check");

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn witness_server_enforces_concurrency_limit_read_timeout_and_strict_json_f01() {
        use arkhe_core::strict_json::{from_slice_strict, DEFAULT_MAX_JSON_DEPTH};

        let dir = TempDir::new().expect("tempdir");
        let sock_path = dir.path().join("w-harden.sock");
        let state_path = dir.path().join("w-harden.state.json");
        let uid = current_process_uid().expect("uid");
        let token = Zeroizing::new("witness-secret-token-harden".to_string());

        let handle = spawn_witness_unix_server(WitnessServerConfig {
            witness_id: "witness-harden-1".to_string(),
            signing_key: SigningKey::from_bytes(&non_trivial_seed(21)),
            auth_token: token.clone(),
            socket_path: sock_path.clone(),
            state_path,
            allowed_peer_uids: vec![uid],
            socket_mode: 0o600,
            max_concurrent_connections: 2,
            read_timeout: Duration::from_millis(180),
        })
        .await
        .expect("spawn hardened witness");

        // 1a. Rejeição F0.1 de chave duplicada em WitnessRpcRequest sobre UDS real.
        {
            let mut stream = UnixStream::connect(&sock_path).await.expect("connect dup");
            let dup_req = format!(
                "{{\"op\":\"describe\",\"auth_token\":\"{}\",\"auth_token\":\"{}\"}}\n",
                *token, *token
            );
            stream.write_all(dup_req.as_bytes()).await.expect("write");
            stream.flush().await.expect("flush");

            let mut reader = BufReader::new(stream);
            let mut resp_line = String::new();
            reader.read_line(&mut resp_line).await.expect("read resp");
            let resp: WitnessRpcResponse =
                from_slice_strict(resp_line.trim().as_bytes(), DEFAULT_MAX_JSON_DEPTH)
                    .expect("parse resp");
            assert!(
                matches!(
                    resp,
                    WitnessRpcResponse::Error {
                        kind: WitnessErrorKind::Rejected,
                        ..
                    }
                ),
                "chave duplicada deve ser rejeitada sob F0.1, obtido {resp:?}"
            );
        }

        // 1b. Rejeição F0.1 de colisão Unicode NFC em WitnessRpcRequest sobre UDS real.
        {
            let mut stream = UnixStream::connect(&sock_path).await.expect("connect nfc");
            let nfc_req = format!(
                "{{\"op\":\"describe\",\"auth_token\":\"{}\",\"caf\\u00e9\":1,\"cafe\\u0301\":2}}\n",
                *token
            );
            stream.write_all(nfc_req.as_bytes()).await.expect("write");
            stream.flush().await.expect("flush");

            let mut reader = BufReader::new(stream);
            let mut resp_line = String::new();
            reader.read_line(&mut resp_line).await.expect("read resp");
            let resp: WitnessRpcResponse =
                from_slice_strict(resp_line.trim().as_bytes(), DEFAULT_MAX_JSON_DEPTH)
                    .expect("parse resp");
            assert!(
                matches!(
                    resp,
                    WitnessRpcResponse::Error {
                        kind: WitnessErrorKind::Rejected,
                        ..
                    }
                ),
                "colisão NFC deve ser rejeitada sob F0.1, obtido {resp:?}"
            );
        }

        // 2. Conexão UDS ociosa deve ser encerrada pelo servidor após read_timeout.
        {
            let mut idle = UnixStream::connect(&sock_path).await.expect("connect idle");
            let mut buf = [0u8; 16];
            let read_res = tokio::time::timeout(Duration::from_secs(2), idle.read(&mut buf))
                .await
                .expect("servidor deve encerrar conexão ociosa dentro de read_timeout");
            assert_eq!(
                read_res.expect("read eof"),
                0,
                "conexão UDS ociosa deve receber EOF após read_timeout"
            );
        }

        handle.shutdown().await;

        // 3. Limite de concorrência (max_concurrent_connections = 2):
        //    2 conexões ociosas saturam o semáforo e a 3ª é rejeitada imediatamente.
        let conc_sock = dir.path().join("w-harden-conc.sock");
        let conc_state = dir.path().join("w-harden-conc.state.json");
        let conc_handle = spawn_witness_unix_server(WitnessServerConfig {
            witness_id: "witness-harden-conc".to_string(),
            signing_key: SigningKey::from_bytes(&non_trivial_seed(22)),
            auth_token: token.clone(),
            socket_path: conc_sock.clone(),
            state_path: conc_state,
            allowed_peer_uids: vec![uid],
            socket_mode: 0o600,
            max_concurrent_connections: 2,
            read_timeout: Duration::from_secs(2),
        })
        .await
        .expect("spawn conc witness");

        let idle1 = UnixStream::connect(&conc_sock).await.expect("idle1");
        let idle2 = UnixStream::connect(&conc_sock).await.expect("idle2");
        tokio::time::sleep(Duration::from_millis(60)).await;

        let excess_res = RemoteSocketWitness::connect_and_describe(
            &conc_sock,
            token.clone(),
            Duration::from_millis(500),
            None,
            None,
        )
        .await;
        assert!(
            matches!(excess_res, Err(EvidenceClientError::Unavailable(_))),
            "3ª conexão simultânea deve ser rejeitada por backpressure com Unavailable"
        );

        // Após encerrar as 2 conexões ociosas, os permits são liberados e novas requisições passam.
        drop(idle1);
        drop(idle2);
        tokio::time::sleep(Duration::from_millis(60)).await;

        let recovered = RemoteSocketWitness::connect_and_describe(
            &conc_sock,
            token.clone(),
            DEFAULT_WITNESS_IO_TIMEOUT,
            Some("witness-harden-conc"),
            None,
        )
        .await
        .expect("servidor deve aceitar novas conexões após liberação de permits");
        assert_eq!(recovered.witness_id(), "witness-harden-conc");

        conc_handle.shutdown().await;

        // 4. Cliente RemoteSocketWitness deve rejeitar WitnessRpcResponse com chave duplicada (F0.1).
        let dup_resp_sock = dir.path().join("w-dup-resp.sock");
        let dup_listener = UnixListener::bind(&dup_resp_sock).expect("bind dup resp");
        let dup_server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = dup_listener.accept().await {
                let (r, mut w) = stream.split();
                let mut reader = BufReader::new(r);
                let mut req_line = String::new();
                let _ = reader.read_line(&mut req_line).await;
                let dup_resp = format!(
                    "{{\"status\":\"descriptor\",\"descriptor\":{{\"witness_id\":\"mock\",\"witness_id\":\"mock\",\"public_key_hex\":\"{}\"}}}}\n",
                    hex::encode([0x44; 32])
                );
                let _ = w.write_all(dup_resp.as_bytes()).await;
                let _ = w.flush().await;
            }
        });

        let dup_resp_res = RemoteSocketWitness::connect_and_describe(
            &dup_resp_sock,
            token,
            DEFAULT_WITNESS_IO_TIMEOUT,
            None,
            None,
        )
        .await;
        assert!(
            matches!(dup_resp_res, Err(EvidenceClientError::Serialization(_))),
            "resposta RPC com chave duplicada deve falhar sob F0.1 com Serialization"
        );
        let _ = dup_server.await;
    }
}
