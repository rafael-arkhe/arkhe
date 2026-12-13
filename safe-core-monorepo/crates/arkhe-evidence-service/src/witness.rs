//! Ancoragem em quórum distribuído de testemunhas remotas (`t`-de-`n`) sobre mTLS + SPIFFE.
//!
//! Substitui completamente âncoras baseadas em arquivos locais (`FileWitnessAnchor`):
//! nenhum registro é confirmado ao chamador antes de obter coassinaturas válidas
//! de pelo menos `quorum_threshold` testemunhas externas independentes que validam
//! a quote Intel TDX DCAP via `arkhe-tee` e persistem estado monotônico `(tree_size, mmr_root)`.

use std::collections::HashSet;
use std::io::{Cursor, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
#[cfg(any(test, feature = "local-dev-simulator"))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arkhe_evidence_client::{
    decode_32, extract_spiffe_ids_from_cert_der, EvidenceClientError, PinnedEnclaveTrust,
    SignedCheckpoint, SpiffeIdentity, TrustedWitness, WitnessCosignature,
};
use async_trait::async_trait;
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, RwLock};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::service::MtlsServerConfig;

/// Testemunha remota independente que verifica atestação + assinatura do enclave
/// e emite uma coassinatura Ed25519 sobre o checkpoint.
#[async_trait]
pub trait RemoteWitness: Send + Sync {
    /// Identificador único da testemunha.
    fn witness_id(&self) -> &str;

    /// Descritor público fixável desta testemunha.
    fn trusted_descriptor(&self) -> TrustedWitness;

    /// Verifica o checkpoint assinado pelo enclave contra `trust` e retorna sua coassinatura.
    async fn cosign(
        &self,
        checkpoint: &SignedCheckpoint,
        trust: &PinnedEnclaveTrust,
    ) -> Result<WitnessCosignature, EvidenceClientError>;
}

/// Requisição RPC enviada pelo enclave a um nó `arkhe-witness-node` via mTLS + SPIFFE.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WitnessCosignRequest {
    /// Checkpoint assinado pelo enclave TEE contendo a evidência de atestação TDX.
    pub checkpoint: SignedCheckpoint,
}

/// Resposta RPC emitida por um nó `arkhe-witness-node`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WitnessCosignResponse {
    /// Coassinatura Ed25519 válida após verificação de atestação TDX e persistência monotônica.
    Cosignature(WitnessCosignature),
    /// Rejeição fail-closed (atestação inválida, colateral expirado, regressão ou equivocação).
    Err(String),
}

/// Estado monotônico persistido em disco por um nó testemunha.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedWitnessState {
    tree_size: u64,
    mmr_root_hex: String,
}

/// Armazenamento persistente e atômico de estado monotônico `(tree_size, mmr_root)`
/// para nós `arkhe-witness-node`.
///
/// Garante que:
/// - Regressões (`tree_size < ultimo`) sejam rejeitadas com [`EvidenceClientError::AnchorMismatch`].
/// - Equivocações (`tree_size == ultimo && mmr_root != ultimo_root`) sejam rejeitadas.
/// - Cada avanço seja gravado com `sync_all()` + `rename` atômico (`0o600`) antes de assinar.
pub struct WitnessStateStore {
    state_path: PathBuf,
    current: RwLock<Option<PersistedWitnessState>>,
}

impl WitnessStateStore {
    /// Abre ou inicializa o estado monotônico da testemunha a partir de `state_path`.
    pub fn open(state_path: impl AsRef<Path>) -> Result<Self, EvidenceClientError> {
        let state_path = state_path.as_ref().to_path_buf();
        let current = if state_path.exists() {
            let bytes = std::fs::read(&state_path).map_err(|e| {
                EvidenceClientError::Io(format!(
                    "falha ao ler estado da testemunha '{}': {e}",
                    state_path.display()
                ))
            })?;
            let parsed: PersistedWitnessState = serde_json::from_slice(&bytes).map_err(|e| {
                EvidenceClientError::Serialization(format!(
                    "estado da testemunha corrompido em '{}': {e}",
                    state_path.display()
                ))
            })?;
            Some(parsed)
        } else {
            None
        };

        Ok(Self {
            state_path,
            current: RwLock::new(current),
        })
    }

    /// Retorna o último par `(tree_size, mmr_root_hex)` persistido pela testemunha.
    pub async fn latest(&self) -> Option<(u64, String)> {
        self.current
            .read()
            .await
            .as_ref()
            .map(|s| (s.tree_size, s.mmr_root_hex.clone()))
    }

    /// Verifica monotonicidade e ausência de equivocação e persiste `(tree_size, mmr_root_hex)`
    /// atomicamente em disco antes de autorizar a coassinatura.
    pub async fn check_and_advance(
        &self,
        witness_id: &str,
        tree_size: u64,
        mmr_root_hex: &str,
    ) -> Result<(), EvidenceClientError> {
        let mut guard = self.current.write().await;
        if let Some(prev) = guard.as_ref() {
            if tree_size < prev.tree_size {
                return Err(EvidenceClientError::AnchorMismatch(format!(
                    "testemunha '{witness_id}' detectou regressão de tree_size: {tree_size} < {}",
                    prev.tree_size
                )));
            }
            if tree_size == prev.tree_size && mmr_root_hex != prev.mmr_root_hex {
                return Err(EvidenceClientError::AnchorMismatch(format!(
                    "testemunha '{witness_id}' detectou equivocação em tree_size {tree_size}: raiz divergente"
                )));
            }
            if tree_size == prev.tree_size && mmr_root_hex == prev.mmr_root_hex {
                return Ok(());
            }
        }

        let next = PersistedWitnessState {
            tree_size,
            mmr_root_hex: mmr_root_hex.to_string(),
        };
        let state_path = self.state_path.clone();
        let next_for_io = next.clone();
        tokio::task::spawn_blocking(move || persist_witness_state_sync(&state_path, &next_for_io))
            .await
            .map_err(|e| {
                EvidenceClientError::Io(format!(
                    "falha na tarefa de persistência da testemunha: {e}"
                ))
            })??;

        *guard = Some(next);
        Ok(())
    }
}

fn persist_witness_state_sync(
    path: &Path,
    state: &PersistedWitnessState,
) -> Result<(), EvidenceClientError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| EvidenceClientError::Io(e.to_string()))?;
        }
    }
    let payload = serde_json::to_vec_pretty(state)
        .map_err(|e| EvidenceClientError::Serialization(e.to_string()))?;
    let tmp_path = path.with_extension("state.tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| EvidenceClientError::Io(e.to_string()))?;
    file.write_all(&payload)
        .and_then(|()| file.sync_all())
        .map_err(|e| EvidenceClientError::Io(e.to_string()))?;
    std::fs::rename(&tmp_path, path).map_err(|e| EvidenceClientError::Io(e.to_string()))?;
    Ok(())
}

/// Serviço de nó testemunha independente (`arkhe-witness-node`) que verifica quotes
/// Intel TDX DCAP via `arkhe-tee`, persiste estado monotônico `(tree_size, mmr_root)`
/// e emite coassinaturas Ed25519.
pub struct WitnessNodeService {
    witness_id: String,
    signing_key: SigningKey,
    pinned_trust: PinnedEnclaveTrust,
    store: WitnessStateStore,
}

impl WitnessNodeService {
    /// Cria um novo serviço de nó testemunha vinculado à política `pinned_trust`
    /// e ao armazenamento monotônico persistente em `state_path`.
    pub fn open(
        witness_id: impl Into<String>,
        signing_key: SigningKey,
        pinned_trust: PinnedEnclaveTrust,
        state_path: impl AsRef<Path>,
    ) -> Result<Self, EvidenceClientError> {
        let store = WitnessStateStore::open(state_path)?;
        Ok(Self {
            witness_id: witness_id.into(),
            signing_key,
            pinned_trust,
            store,
        })
    }

    /// Identificador único desta testemunha.
    pub fn witness_id(&self) -> &str {
        &self.witness_id
    }

    /// Descritor público fixável desta testemunha.
    pub fn trusted_descriptor(&self) -> TrustedWitness {
        TrustedWitness {
            witness_id: self.witness_id.clone(),
            public_key_hex: hex::encode(self.signing_key.verifying_key().to_bytes()),
        }
    }

    /// Retorna o último estado `(tree_size, mmr_root_hex)` persistido.
    pub async fn latest_state(&self) -> Option<(u64, String)> {
        self.store.latest().await
    }

    /// Processa uma requisição de coassinatura:
    /// 1. Verifica a quote Intel TDX DCAP (`arkhe_tee::TdxVerifier` com `CollateralPolicy::FailClosedOnStale`),
    ///    `MRTD`/`RTMR`, `report_data` e assinatura `ML-DSA-65` contra `pinned_trust`.
    /// 2. Valida monotonicidade / anti-equivocação e persiste `(tree_size, mmr_root_hex)` em disco.
    /// 3. Emite a coassinatura Ed25519 vinculando checkpoint + digest da atestação.
    pub async fn handle_cosign(
        &self,
        req: WitnessCosignRequest,
    ) -> Result<WitnessCosignature, EvidenceClientError> {
        let checkpoint = &req.checkpoint;
        let (_msg, tdx_ver) = checkpoint
            .verify_enclave_signature_pinned_async(&self.pinned_trust)
            .await?;

        if let Some(ver) = tdx_ver {
            if ver.degraded {
                eprintln!(
                    "aviso: testemunha '{}' verificou quote TDX usando cache local degradado ({:?}, {:?})",
                    self.witness_id, ver.collateral_source, ver.collateral_validity
                );
            }
        }

        let mmr_root = decode_32(&checkpoint.mmr_root_hex)?;
        let latest_hash = decode_32(&checkpoint.latest_record_hash_hex)?;

        self.store
            .check_and_advance(
                &self.witness_id,
                checkpoint.tree_size,
                &checkpoint.mmr_root_hex,
            )
            .await?;

        let cp_bytes = SignedCheckpoint::signing_bytes(
            checkpoint.tree_size,
            &mmr_root,
            &latest_hash,
            checkpoint.timestamp,
        );
        let att_digest = checkpoint.attestation.digest();
        let witness_msg = WitnessCosignature::signing_bytes(&cp_bytes, &att_digest);
        let sig = self.signing_key.sign(&witness_msg);

        Ok(WitnessCosignature {
            witness_id: self.witness_id.clone(),
            public_key_hex: hex::encode(self.signing_key.verifying_key().to_bytes()),
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }
}

/// Handle de controle de um servidor mTLS `arkhe-witness-node` em execução.
pub struct WitnessServerHandle {
    /// Endereço TCP local onde o nó testemunha está escutando.
    pub addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl WitnessServerHandle {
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

/// Inicia o servidor mTLS + SPIFFE de um nó `arkhe-witness-node`.
pub async fn spawn_witness_mtls_server(
    bind_addr: SocketAddr,
    tls_cfg: MtlsServerConfig,
    witness: Arc<WitnessNodeService>,
) -> Result<WitnessServerHandle, EvidenceClientError> {
    let rustls_cfg = tls_cfg.build_rustls_config()?;
    let acceptor = TlsAcceptor::from(rustls_cfg);
    let listener = TcpListener::bind(bind_addr).await.map_err(|e| {
        EvidenceClientError::Io(format!("falha ao abrir socket da testemunha: {e}"))
    })?;
    let addr = listener
        .local_addr()
        .map_err(|e| EvidenceClientError::Io(e.to_string()))?;

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
    let tls_cfg = Arc::new(tls_cfg);

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else {
                        break;
                    };
                    let acceptor = acceptor.clone();
                    let tls_cfg = Arc::clone(&tls_cfg);
                    let witness = Arc::clone(&witness);
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(stream).await else {
                            return;
                        };
                        let authorized = {
                            let (_, conn) = tls_stream.get_ref();
                            conn.peer_certificates()
                                .and_then(|certs| certs.first())
                                .map(|leaf| tls_cfg.authorize_client_cert_der(leaf.as_ref()).is_ok())
                                .unwrap_or(false)
                        };
                        let (read_half, mut write_half) = tokio::io::split(tls_stream);
                        if !authorized {
                            let err_resp = WitnessCosignResponse::Err(
                                "identidade SPIFFE não autorizada na testemunha".to_string(),
                            );
                            if let Ok(mut s) = serde_json::to_string(&err_resp) {
                                s.push('\n');
                                let _ = write_half.write_all(s.as_bytes()).await;
                                let _ = write_half.flush().await;
                            }
                            return;
                        }
                        let mut reader = BufReader::new(read_half);
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let response = match serde_json::from_str::<WitnessCosignRequest>(line.trim()) {
                            Ok(req) => match witness.handle_cosign(req).await {
                                Ok(cosig) => WitnessCosignResponse::Cosignature(cosig),
                                Err(e) => WitnessCosignResponse::Err(e.to_string()),
                            },
                            Err(e) => WitnessCosignResponse::Err(format!(
                                "requisição de testemunha inválida: {e}"
                            )),
                        };
                        if let Ok(mut out) = serde_json::to_string(&response) {
                            out.push('\n');
                            let _ = write_half.write_all(out.as_bytes()).await;
                            let _ = write_half.flush().await;
                        }
                    });
                }
            }
        }
    });

    Ok(WitnessServerHandle {
        addr,
        shutdown_tx: Some(shutdown_tx),
        task: Some(task),
    })
}

/// Configuração mTLS + SPIFFE para conectar a um nó remoto `arkhe-witness-node`.
#[derive(Debug, Clone)]
pub struct RemoteMtlsWitnessConfig {
    /// Identificador único da testemunha remota.
    pub witness_id: String,
    /// Chave pública Ed25519 fixada da testemunha em hexadecimal.
    pub public_key_hex: String,
    /// Endereço `host:porta` do nó `arkhe-witness-node`.
    pub endpoint: String,
    /// Nome DNS/SNI TLS do nó testemunha.
    pub server_name: String,
    /// SPIFFE ID do enclave que solicita a coassinatura.
    pub workload_spiffe_id: SpiffeIdentity,
    /// SPIFFE ID esperado no certificado X.509 do nó testemunha.
    pub expected_witness_spiffe_id: SpiffeIdentity,
    /// Certificado cliente PEM do enclave.
    pub client_cert_pem: Vec<u8>,
    /// Chave privada cliente PEM do enclave.
    pub client_key_pem: Vec<u8>,
    /// Bundle CA PEM da raiz SPIRE confiável.
    pub ca_bundle_pem: Vec<u8>,
    /// Tempo limite de conexão TCP e handshake mTLS.
    pub connect_timeout: Duration,
    /// Tempo limite para resposta RPC de coassinatura.
    pub rpc_timeout: Duration,
}

/// Cliente remoto de testemunha (`RemoteWitness`) que se comunica com um processo
/// independente `arkhe-witness-node` sobre mTLS + SPIFFE.
pub struct RemoteMtlsWitness {
    witness_id: String,
    public_key_hex: String,
    endpoint: String,
    server_name: ServerName<'static>,
    expected_witness_spiffe_id: SpiffeIdentity,
    connector: TlsConnector,
    connect_timeout: Duration,
    rpc_timeout: Duration,
}

impl RemoteMtlsWitness {
    /// Constrói um cliente mTLS + SPIFFE para uma testemunha remota.
    pub fn new(cfg: RemoteMtlsWitnessConfig) -> Result<Self, EvidenceClientError> {
        // Valida que a chave pública fixada da testemunha é hexadecimal válida de 32 bytes.
        let _ = decode_32(&cfg.public_key_hex)?;

        let mut root_store = RootCertStore::empty();
        let mut ca_cursor = Cursor::new(&cfg.ca_bundle_pem);
        let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_cursor)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                EvidenceClientError::Crypto(format!("CA PEM de testemunha inválida: {e}"))
            })?;
        if ca_certs.is_empty() {
            return Err(EvidenceClientError::Crypto(
                "pacote CA PEM de testemunha sem certificados".to_string(),
            ));
        }
        for cert in ca_certs {
            root_store
                .add(cert)
                .map_err(|e| EvidenceClientError::Crypto(format!("erro ao adicionar CA: {e}")))?;
        }

        let mut cert_cursor = Cursor::new(&cfg.client_cert_pem);
        let client_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_cursor)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                EvidenceClientError::Crypto(format!("certificado cliente PEM inválido: {e}"))
            })?;
        if client_certs.is_empty() {
            return Err(EvidenceClientError::Crypto(
                "certificado cliente PEM vazio".to_string(),
            ));
        }
        let local_spiffe_ids = extract_spiffe_ids_from_cert_der(client_certs[0].as_ref());
        if !local_spiffe_ids
            .iter()
            .any(|id| id == cfg.workload_spiffe_id.as_str())
        {
            return Err(EvidenceClientError::SpiffeIdentityMismatch(format!(
                "certificado do enclave não contém SPIFFE ID `{}`",
                cfg.workload_spiffe_id.as_str()
            )));
        }

        let mut key_cursor = Cursor::new(&cfg.client_key_pem);
        let client_key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_cursor)
            .map_err(|e| {
                EvidenceClientError::Crypto(format!("chave privada cliente PEM inválida: {e}"))
            })?
            .ok_or_else(|| {
                EvidenceClientError::Crypto("chave privada cliente ausente no PEM".to_string())
            })?;

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| EvidenceClientError::Crypto(format!("erro TLS testemunha: {e}")))?
            .with_root_certificates(root_store)
            .with_client_auth_cert(client_certs, client_key)
            .map_err(|e| EvidenceClientError::Crypto(format!("erro mTLS testemunha: {e}")))?;

        let server_name = ServerName::try_from(cfg.server_name)
            .map_err(|e| EvidenceClientError::Crypto(format!("SNI de testemunha inválido: {e}")))?;

        Ok(Self {
            witness_id: cfg.witness_id,
            public_key_hex: cfg.public_key_hex,
            endpoint: cfg.endpoint,
            server_name,
            expected_witness_spiffe_id: cfg.expected_witness_spiffe_id,
            connector: TlsConnector::from(Arc::new(tls_config)),
            connect_timeout: cfg.connect_timeout,
            rpc_timeout: cfg.rpc_timeout,
        })
    }
}

#[async_trait]
impl RemoteWitness for RemoteMtlsWitness {
    fn witness_id(&self) -> &str {
        &self.witness_id
    }

    fn trusted_descriptor(&self) -> TrustedWitness {
        TrustedWitness {
            witness_id: self.witness_id.clone(),
            public_key_hex: self.public_key_hex.clone(),
        }
    }

    async fn cosign(
        &self,
        checkpoint: &SignedCheckpoint,
        _trust: &PinnedEnclaveTrust,
    ) -> Result<WitnessCosignature, EvidenceClientError> {
        let tcp = tokio::time::timeout(self.connect_timeout, TcpStream::connect(&self.endpoint))
            .await
            .map_err(|_| {
                EvidenceClientError::Timeout(format!(
                    "tempo limite ao conectar à testemunha '{}' ({})",
                    self.witness_id, self.endpoint
                ))
            })?
            .map_err(|e| {
                EvidenceClientError::Unavailable(format!(
                    "falha ao conectar à testemunha '{}' ({}): {e}",
                    self.witness_id, self.endpoint
                ))
            })?;

        let tls_stream = tokio::time::timeout(
            self.connect_timeout,
            self.connector.connect(self.server_name.clone(), tcp),
        )
        .await
        .map_err(|_| {
            EvidenceClientError::Timeout(format!(
                "tempo limite no handshake mTLS com testemunha '{}'",
                self.witness_id
            ))
        })?
        .map_err(|e| {
            EvidenceClientError::Unavailable(format!(
                "falha no handshake mTLS com testemunha '{}': {e}",
                self.witness_id
            ))
        })?;

        let (_, conn) = tls_stream.get_ref();
        let peer_certs = conn.peer_certificates().ok_or_else(|| {
            EvidenceClientError::SpiffeIdentityMismatch(format!(
                "testemunha '{}' não apresentou certificado TLS",
                self.witness_id
            ))
        })?;
        let leaf = peer_certs.first().ok_or_else(|| {
            EvidenceClientError::SpiffeIdentityMismatch(format!(
                "cadeia de certificados da testemunha '{}' vazia",
                self.witness_id
            ))
        })?;
        let peer_spiffe_ids = extract_spiffe_ids_from_cert_der(leaf.as_ref());
        if !peer_spiffe_ids
            .iter()
            .any(|id| id == self.expected_witness_spiffe_id.as_str())
        {
            return Err(EvidenceClientError::SpiffeIdentityMismatch(format!(
                "SPIFFE ID da testemunha '{}' divergente: esperado `{}`, obtido {:?}",
                self.witness_id,
                self.expected_witness_spiffe_id.as_str(),
                peer_spiffe_ids
            )));
        }

        let req = WitnessCosignRequest {
            checkpoint: checkpoint.clone(),
        };
        let mut payload = serde_json::to_string(&req)
            .map_err(|e| EvidenceClientError::Serialization(e.to_string()))?;
        payload.push('\n');

        let (read_half, mut write_half) = tokio::io::split(tls_stream);
        let rpc_fut = async {
            write_half
                .write_all(payload.as_bytes())
                .await
                .map_err(|e| EvidenceClientError::Unavailable(e.to_string()))?;
            write_half
                .flush()
                .await
                .map_err(|e| EvidenceClientError::Unavailable(e.to_string()))?;

            let mut reader = BufReader::new(read_half);
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .await
                .map_err(|e| EvidenceClientError::Unavailable(e.to_string()))?;
            if n == 0 {
                return Err(EvidenceClientError::Unavailable(format!(
                    "testemunha '{}' encerrou a conexão sem resposta",
                    self.witness_id
                )));
            }
            serde_json::from_str::<WitnessCosignResponse>(line.trim())
                .map_err(|e| EvidenceClientError::Serialization(e.to_string()))
        };

        let resp = tokio::time::timeout(self.rpc_timeout, rpc_fut)
            .await
            .map_err(|_| {
                EvidenceClientError::Timeout(format!(
                    "tempo limite aguardando coassinatura da testemunha '{}'",
                    self.witness_id
                ))
            })??;

        match resp {
            WitnessCosignResponse::Cosignature(cosig) => {
                if cosig.witness_id != self.witness_id
                    || cosig.public_key_hex != self.public_key_hex
                {
                    return Err(EvidenceClientError::WitnessQuorumFailed(format!(
                        "testemunha '{}' retornou identidade ou chave divergente",
                        self.witness_id
                    )));
                }
                Ok(cosig)
            }
            WitnessCosignResponse::Err(msg) => Err(EvidenceClientError::Rejected(format!(
                "testemunha '{}' rejeitou checkpoint: {msg}",
                self.witness_id
            ))),
        }
    }
}

/// Testemunha em memória com chave Ed25519 independente exclusiva para testes e
/// desenvolvimento local (`feature = "local-dev-simulator"`).
///
/// Proibida em builds de produção (`release`).
#[cfg(any(test, feature = "local-dev-simulator"))]
pub struct InMemoryWitness {
    witness_id: String,
    signing_key: SigningKey,
    available: AtomicBool,
    last_seen: RwLock<Option<(u64, String)>>,
}

#[cfg(any(test, feature = "local-dev-simulator"))]
impl InMemoryWitness {
    /// Cria uma testemunha a partir de uma chave Ed25519 fornecida.
    pub fn new(witness_id: impl Into<String>, signing_key: SigningKey) -> Self {
        Self {
            witness_id: witness_id.into(),
            signing_key,
            available: AtomicBool::new(true),
            last_seen: RwLock::new(None),
        }
    }

    /// Cria uma testemunha determinística a partir de uma semente de 32 bytes.
    pub fn from_seed(witness_id: impl Into<String>, seed: [u8; 32]) -> Self {
        Self::new(witness_id, SigningKey::from_bytes(&seed))
    }

    /// Alterna a disponibilidade desta testemunha (para testes de quórum fail-closed).
    pub fn set_available(&self, available: bool) {
        self.available.store(available, Ordering::SeqCst);
    }
}

#[cfg(any(test, feature = "local-dev-simulator"))]
#[async_trait]
impl RemoteWitness for InMemoryWitness {
    fn witness_id(&self) -> &str {
        &self.witness_id
    }

    fn trusted_descriptor(&self) -> TrustedWitness {
        TrustedWitness {
            witness_id: self.witness_id.clone(),
            public_key_hex: hex::encode(self.signing_key.verifying_key().to_bytes()),
        }
    }

    async fn cosign(
        &self,
        checkpoint: &SignedCheckpoint,
        trust: &PinnedEnclaveTrust,
    ) -> Result<WitnessCosignature, EvidenceClientError> {
        if !self.available.load(Ordering::SeqCst) {
            return Err(EvidenceClientError::Unavailable(format!(
                "testemunha '{}' indisponível",
                self.witness_id
            )));
        }

        // Verifica atestação de hardware + assinatura ML-DSA-65 fixada antes de coassinar.
        let _ = checkpoint
            .verify_enclave_signature_pinned_async(trust)
            .await?;

        let mut last = self.last_seen.write().await;
        if let Some((prev_size, ref prev_root)) = *last {
            if checkpoint.tree_size < prev_size {
                return Err(EvidenceClientError::AnchorMismatch(format!(
                    "testemunha '{}' detectou regressão de tree_size: {} < {}",
                    self.witness_id, checkpoint.tree_size, prev_size
                )));
            }
            if checkpoint.tree_size == prev_size && checkpoint.mmr_root_hex != *prev_root {
                return Err(EvidenceClientError::AnchorMismatch(format!(
                    "testemunha '{}' detectou equivocação em tree_size {}",
                    self.witness_id, checkpoint.tree_size
                )));
            }
        }

        let mmr_root = decode_32(&checkpoint.mmr_root_hex)?;
        let latest_hash = decode_32(&checkpoint.latest_record_hash_hex)?;
        let cp_bytes = SignedCheckpoint::signing_bytes(
            checkpoint.tree_size,
            &mmr_root,
            &latest_hash,
            checkpoint.timestamp,
        );
        let att_digest = checkpoint.attestation.digest();
        let witness_msg = WitnessCosignature::signing_bytes(&cp_bytes, &att_digest);
        let sig = self.signing_key.sign(&witness_msg);

        *last = Some((checkpoint.tree_size, checkpoint.mmr_root_hex.clone()));

        Ok(WitnessCosignature {
            witness_id: self.witness_id.clone(),
            public_key_hex: hex::encode(self.signing_key.verifying_key().to_bytes()),
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }
}

/// Âncora de quórum remoto (`t`-de-`n`) que coleta coassinaturas independentes
/// e valida a política completa [`PinnedEnclaveTrust`] antes de confirmar o checkpoint.
pub struct WitnessQuorumAnchor {
    witnesses: Vec<Arc<dyn RemoteWitness>>,
    quorum_threshold: usize,
    trust: PinnedEnclaveTrust,
    latest: RwLock<Option<SignedCheckpoint>>,
}

impl WitnessQuorumAnchor {
    /// Cria uma âncora de quórum exigindo ao menos `quorum_threshold` testemunhas distintas.
    pub fn new(
        witnesses: Vec<Arc<dyn RemoteWitness>>,
        quorum_threshold: usize,
        trust: PinnedEnclaveTrust,
    ) -> Result<Self, EvidenceClientError> {
        if quorum_threshold == 0 || quorum_threshold > witnesses.len() {
            return Err(EvidenceClientError::WitnessQuorumFailed(format!(
                "limiar de quórum inválido: {} para {} testemunhas",
                quorum_threshold,
                witnesses.len()
            )));
        }
        Ok(Self {
            witnesses,
            quorum_threshold,
            trust,
            latest: RwLock::new(None),
        })
    }

    /// Política de confiança fixada aplicada por esta âncora.
    pub fn trust(&self) -> &PinnedEnclaveTrust {
        &self.trust
    }

    /// Ancora o checkpoint junto ao quórum remoto, anexando as coassinaturas válidas.
    ///
    /// Falha fechado (`WitnessQuorumFailed`) se menos de `quorum_threshold`
    /// testemunhas distintas responderem com coassinaturas válidas.
    pub async fn anchor(
        &self,
        checkpoint: &SignedCheckpoint,
    ) -> Result<SignedCheckpoint, EvidenceClientError> {
        let mut cosigs = Vec::new();
        let mut seen = HashSet::new();

        for witness in &self.witnesses {
            if let Ok(cosig) = witness.cosign(checkpoint, &self.trust).await {
                if seen.insert(cosig.witness_id.clone()) {
                    cosigs.push(cosig);
                }
            }
        }

        if cosigs.len() < self.quorum_threshold {
            return Err(EvidenceClientError::WitnessQuorumFailed(format!(
                "quórum de testemunhas não atingido: {} de {} necessárias",
                cosigs.len(),
                self.quorum_threshold
            )));
        }

        let mut anchored = checkpoint.clone();
        anchored.witness_cosignatures = cosigs;
        let _ = anchored.verify_pinned_async(&self.trust).await?;

        *self.latest.write().await = Some(anchored.clone());
        Ok(anchored)
    }

    /// Retorna o último checkpoint ancorado pelo quórum.
    pub async fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidenceClientError> {
        Ok(self.latest.read().await.clone())
    }
}
