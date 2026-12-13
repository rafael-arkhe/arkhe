//! Servidor remoto mTLS + SPIFFE/SPIRE do serviço evidencial em enclave TEE.
//!
//! Executa fora do espaço de endereçamento dos crates operacionais, emite carimbos
//! monotônicos internos do enclave, assina checkpoints via [`EnclaveSigner`]
//! não exportável e exige ancoragem em [`WitnessQuorumAnchor`] antes de confirmar
//! qualquer registro no WAL ou ao cliente.

use std::fs::{File, OpenOptions as StdOpenOptions};
use std::io::{Cursor, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use arkhe_evidence_client::{
    extract_spiffe_id_from_cert_der, record_leaf_digest, Blake3Mmr, DaemonRequest, DaemonResponse,
    EvidenceClientError, EvidenceRecord, EvidentialReceipt, InclusionProof, SignedCheckpoint,
    SpiffeClientCertVerifier, SpiffeIdentity, GENESIS_HASH, PROFILE_ID,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, Mutex, RwLock};
use tokio_rustls::TlsAcceptor;

use crate::enclave::{EnclaveSigner, MonotonicEnclaveClock};
use crate::witness::WitnessQuorumAnchor;

/// Capacidade padrão da fila limitada de comandos de persistência.
pub const DEFAULT_PERSIST_QUEUE_CAPACITY: usize = 256;

/// Tamanho máximo padrão de lote para group-commit no worker de persistência.
pub const DEFAULT_MAX_BATCH_SIZE: usize = 64;

/// Configuração do pipeline de persistência com group-commit de [`TeeEvidentialService`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistWorkerConfig {
    /// Capacidade do canal limitado `mpsc` entre handlers RPC e o worker de persistência.
    pub queue_capacity: usize,
    /// Número máximo de anexações drenadas e confirmadas em um único lote (`write_all` + `sync_all`).
    pub max_batch_size: usize,
}

impl Default for PersistWorkerConfig {
    fn default() -> Self {
        Self {
            queue_capacity: DEFAULT_PERSIST_QUEUE_CAPACITY,
            max_batch_size: DEFAULT_MAX_BATCH_SIZE,
        }
    }
}

/// Configuração mTLS + lista de identidades SPIFFE/SPIRE autorizadas para o servidor.
#[derive(Debug, Clone)]
pub struct MtlsServerConfig {
    /// Cadeia de certificados PEM do servidor (contendo URI SAN SPIFFE).
    pub server_cert_chain_pem: Vec<u8>,
    /// Chave privada PEM do servidor.
    pub server_private_key_pem: Vec<u8>,
    /// Certificados CA raiz PEM confiáveis para autenticar clientes mTLS.
    pub client_ca_cert_pem: Vec<u8>,
    /// Identidades SPIFFE autorizadas a chamar o serviço evidencial.
    pub allowed_client_spiffe_ids: Vec<SpiffeIdentity>,
}

impl MtlsServerConfig {
    /// Constrói `rustls::ServerConfig` exigindo certificado de cliente mTLS.
    pub fn build_rustls_config(&self) -> Result<Arc<ServerConfig>, EvidenceClientError> {
        let mut root_store = RootCertStore::empty();
        let mut ca_reader = Cursor::new(&self.client_ca_cert_pem);
        let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| EvidenceClientError::Crypto(format!("CA cliente PEM inválida: {e}")))?;
        if ca_certs.is_empty() {
            return Err(EvidenceClientError::Crypto(
                "nenhum certificado CA cliente encontrado no PEM".to_string(),
            ));
        }
        for cert in ca_certs {
            root_store
                .add(cert)
                .map_err(|e| EvidenceClientError::Crypto(format!("erro ao adicionar CA: {e}")))?;
        }

        let mut cert_reader = Cursor::new(&self.server_cert_chain_pem);
        let server_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                EvidenceClientError::Crypto(format!("certificado do servidor PEM inválido: {e}"))
            })?;
        if server_certs.is_empty() {
            return Err(EvidenceClientError::Crypto(
                "cadeia de certificados do servidor vazia".to_string(),
            ));
        }

        let mut key_reader = Cursor::new(&self.server_private_key_pem);
        let server_key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
            .map_err(|e| {
                EvidenceClientError::Crypto(format!("chave privada do servidor PEM inválida: {e}"))
            })?
            .ok_or_else(|| {
                EvidenceClientError::Crypto(
                    "nenhuma chave privada encontrada no PEM do servidor".to_string(),
                )
            })?;

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let webpki_verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider.clone())
                .build()
                .map_err(|e| {
                    EvidenceClientError::Crypto(format!(
                        "falha ao construir verificador mTLS de clientes: {e}"
                    ))
                })?;
        let client_verifier = Arc::new(SpiffeClientCertVerifier::new(
            webpki_verifier,
            self.allowed_client_spiffe_ids.clone(),
        ));

        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| EvidenceClientError::Crypto(format!("versão TLS inválida: {e}")))?
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(server_certs, server_key)
            .map_err(|e| {
                EvidenceClientError::Crypto(format!("falha ao configurar TLS do servidor: {e}"))
            })?;

        Ok(Arc::new(config))
    }

    /// Verifica se o certificado de cliente apresentado contém exatamente uma URI SAN SPIFFE autorizada.
    pub fn authorize_client_cert_der(
        &self,
        cert_der: &[u8],
    ) -> Result<SpiffeIdentity, EvidenceClientError> {
        let id = extract_spiffe_id_from_cert_der(cert_der)?;
        if self.allowed_client_spiffe_ids.contains(&id) {
            return Ok(id);
        }
        Err(EvidenceClientError::SpiffeIdentityMismatch(
            "certificado mTLS do cliente não apresenta identidade SPIFFE autorizada".to_string(),
        ))
    }
}

struct ReadState {
    records: Vec<EvidenceRecord>,
    mmr: Blake3Mmr,
    latest_checkpoint: Option<SignedCheckpoint>,
}

struct PendingAppend {
    payload: Vec<u8>,
    reply_tx: oneshot::Sender<DaemonResponse>,
}

enum PersistCommand {
    Append(PendingAppend),
    #[cfg(test)]
    InspectWorkerMmr(oneshot::Sender<Blake3Mmr>),
}

struct PreparedBatch {
    built_records: Vec<EvidenceRecord>,
    leaf_digests: Vec<[u8; 32]>,
    inclusion_proofs: Vec<InclusionProof>,
    mmr_root_hex: String,
    tree_size: u64,
    anchored_checkpoint: SignedCheckpoint,
}

struct AnchorBatchRequest {
    checkpoint: SignedCheckpoint,
    done_tx: oneshot::Sender<Result<SignedCheckpoint, EvidenceClientError>>,
}

struct PersistenceWorker {
    wal_path: PathBuf,
    wal_file: Option<File>,
    signer: Arc<dyn EnclaveSigner>,
    clock: MonotonicEnclaveClock,
    records: Vec<EvidenceRecord>,
    mmr: Blake3Mmr,
    latest_checkpoint: Option<SignedCheckpoint>,
    read_state: Arc<RwLock<ReadState>>,
    cmd_rx: mpsc::Receiver<PersistCommand>,
    anchor_req_tx: mpsc::UnboundedSender<AnchorBatchRequest>,
    max_batch_size: usize,
    wal_fsync_count: Arc<AtomicU64>,
    wal_batch_count: Arc<AtomicU64>,
    #[cfg(test)]
    fail_next_wal_write: Arc<AtomicBool>,
}

impl PersistenceWorker {
    fn run(mut self) {
        while let Some(first) = self.cmd_rx.blocking_recv() {
            let mut batch = Vec::with_capacity(self.max_batch_size);
            #[cfg(test)]
            let mut inspect_waiters = Vec::new();
            match first {
                PersistCommand::Append(item) => batch.push(item),
                #[cfg(test)]
                PersistCommand::InspectWorkerMmr(reply_tx) => {
                    let _ = reply_tx.send(self.mmr.clone());
                    continue;
                }
            }

            while batch.len() < self.max_batch_size {
                match self.cmd_rx.try_recv() {
                    Ok(PersistCommand::Append(item)) => batch.push(item),
                    #[cfg(test)]
                    Ok(PersistCommand::InspectWorkerMmr(reply_tx)) => {
                        inspect_waiters.push(reply_tx);
                    }
                    Err(mpsc::error::TryRecvError::Empty)
                    | Err(mpsc::error::TryRecvError::Disconnected) => break,
                }
            }

            self.process_batch(batch);

            #[cfg(test)]
            for reply_tx in inspect_waiters {
                let _ = reply_tx.send(self.mmr.clone());
            }
        }
    }

    fn process_batch(&mut self, batch: Vec<PendingAppend>) {
        if batch.is_empty() {
            return;
        }

        let mmr_checkpoint = self.mmr.checkpoint();
        let mut payloads = Vec::with_capacity(batch.len());
        let mut reply_senders = Vec::with_capacity(batch.len());
        for item in batch {
            payloads.push(item.payload);
            reply_senders.push(item.reply_tx);
        }

        let prepared = match self.prepare_and_anchor_batch(payloads) {
            Ok(prepared) => prepared,
            Err(msg) => {
                self.mmr.rollback(mmr_checkpoint);
                reply_err_all(reply_senders, &msg);
                return;
            }
        };

        // 5. Confirma em memória e publica atualização incremental O(B) em ReadState
        //    apenas após WAL sync_all + quórum.
        self.records.extend(prepared.built_records.iter().cloned());
        self.latest_checkpoint = Some(prepared.anchored_checkpoint.clone());

        {
            let mut guard = self.read_state.blocking_write();
            guard.records.extend(prepared.built_records.iter().cloned());
            for &digest in &prepared.leaf_digests {
                guard.mmr.push_leaf(digest);
            }
            guard.latest_checkpoint = Some(prepared.anchored_checkpoint.clone());
        }

        // 6. Entrega recibos individuais verificáveis a todos os chamadores do lote.
        for (((record, leaf_digest), inclusion_proof), reply_tx) in prepared
            .built_records
            .into_iter()
            .zip(prepared.leaf_digests)
            .zip(prepared.inclusion_proofs)
            .zip(reply_senders)
        {
            let receipt = EvidentialReceipt {
                record,
                tree_size: prepared.tree_size,
                mmr_profile: PROFILE_ID.to_string(),
                mmr_root_hex: prepared.mmr_root_hex.clone(),
                leaf_digest_hex: hex::encode(leaf_digest),
                inclusion_proof,
                checkpoint: prepared.anchored_checkpoint.clone(),
            };
            let _ = reply_tx.send(DaemonResponse::Receipt(Box::new(receipt)));
        }
    }

    fn prepare_and_anchor_batch(
        &mut self,
        payloads: Vec<Vec<u8>>,
    ) -> Result<PreparedBatch, String> {
        // 1. Constrói todos os registros do lote em ordem estrita de cadeia de hashes
        //    e carimbos monotônicos internos do enclave, atualizando `self.mmr` diretamente
        //    (protegido pelo ponto de restauração O(log N) capturado pelo chamador).
        let mut prev_hash = self.records.last().map(|r| r.hash).unwrap_or(GENESIS_HASH);
        let base_index = self.records.len() as u64;

        let mut built_records = Vec::with_capacity(payloads.len());
        let mut leaf_digests = Vec::with_capacity(payloads.len());

        for (offset, payload) in payloads.into_iter().enumerate() {
            let enclave_ts = self.clock.next_timestamp();
            let index = base_index + offset as u64;
            let record = EvidenceRecord::build(index, payload, enclave_ts, prev_hash);
            prev_hash = record.hash;

            let leaf_digest = record_leaf_digest(&record.mmr_leaf_bytes());
            self.mmr.push_leaf(leaf_digest);

            built_records.push(record);
            leaf_digests.push(leaf_digest);
        }

        let mmr_root = self.mmr.root();
        let tree_size = self.mmr.len();
        let mmr_root_hex = hex::encode(mmr_root);

        let mut inclusion_proofs = Vec::with_capacity(built_records.len());
        for record in &built_records {
            let proof = self
                .mmr
                .inclusion_proof(record.index)
                .map_err(|e| format!("erro ao gerar prova de inclusão AKG-MMR-v2: {e}"))?;
            inclusion_proofs.push(proof);
        }

        // 2. Assina o checkpoint do lote com ML-DSA-65 fora do executor Tokio.
        let last_record = built_records
            .last()
            .ok_or_else(|| "lote evidencial vazio".to_string())?;
        let signing_msg = SignedCheckpoint::signing_bytes(
            tree_size,
            &mmr_root,
            &last_record.hash,
            last_record.timestamp,
        );
        let signature_hex = self
            .signer
            .sign_checkpoint_bytes(&signing_msg)
            .map_err(|e| e.to_string())?;

        let pre_quorum_checkpoint = SignedCheckpoint {
            tree_size,
            mmr_root_hex: mmr_root_hex.clone(),
            latest_record_hash_hex: hex::encode(last_record.hash),
            timestamp: last_record.timestamp,
            public_key_hex: self.signer.public_key_hex().to_string(),
            signature_hex,
            attestation: self.signer.attestation(),
            witness_cosignatures: Vec::new(),
        };

        // 3. Serializa o lote inteiro em um único buffer contíguo e realiza uma única
        //    escrita + fsync no handle WAL aberto (group-commit), guardando o tamanho
        //    anterior para rollback atômico caso o quórum falhe.
        let mut wal_buf = Vec::with_capacity(built_records.len() * 256);
        for record in &built_records {
            serde_json::to_writer(&mut wal_buf, record)
                .map_err(|e| EvidenceClientError::Serialization(e.to_string()).to_string())?;
            wal_buf.push(b'\n');
        }

        let pre_batch_wal_len = self.write_wal_batch(&wal_buf).map_err(|e| e.to_string())?;

        // 4. Ancora no quórum distribuído de testemunhas ANTES de confirmar em memória
        //    ou publicar em ReadState. Em caso de falha, desfaz o lote no WAL (fail-closed).
        let (done_tx, done_rx) = oneshot::channel();
        if self
            .anchor_req_tx
            .send(AnchorBatchRequest {
                checkpoint: pre_quorum_checkpoint,
                done_tx,
            })
            .is_err()
        {
            self.rollback_wal(pre_batch_wal_len);
            return Err(EvidenceClientError::Unavailable(
                "coordenador de ancoragem do serviço evidencial encerrado".to_string(),
            )
            .to_string());
        }

        let anchored_checkpoint = match done_rx.blocking_recv() {
            Ok(Ok(cp)) => cp,
            Ok(Err(e)) => {
                self.rollback_wal(pre_batch_wal_len);
                return Err(e.to_string());
            }
            Err(_) => {
                self.rollback_wal(pre_batch_wal_len);
                return Err(EvidenceClientError::Unavailable(
                    "coordenador de ancoragem encerrou antes de confirmar o lote".to_string(),
                )
                .to_string());
            }
        };

        Ok(PreparedBatch {
            built_records,
            leaf_digests,
            inclusion_proofs,
            mmr_root_hex,
            tree_size,
            anchored_checkpoint,
        })
    }

    fn ensure_wal_open(&mut self) -> Result<&mut File, EvidenceClientError> {
        if self.wal_file.is_none() {
            if let Some(parent) = self.wal_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| EvidenceClientError::Io(e.to_string()))?;
                }
            }
            let file = open_wal_append_file(&self.wal_path)
                .map_err(|e| EvidenceClientError::Io(e.to_string()))?;
            self.wal_file = Some(file);
        }
        self.wal_file
            .as_mut()
            .ok_or_else(|| EvidenceClientError::Io("handle WAL indisponível".to_string()))
    }

    fn write_wal_batch(&mut self, buf: &[u8]) -> Result<u64, EvidenceClientError> {
        #[cfg(test)]
        if self.fail_next_wal_write.swap(false, Ordering::SeqCst) {
            return Err(EvidenceClientError::Io(
                "falha injetada de escrita no WAL".to_string(),
            ));
        }

        let file = self.ensure_wal_open()?;
        let pre_batch_len = file
            .metadata()
            .map_err(|e| EvidenceClientError::Io(e.to_string()))?
            .len();

        let write_res = file
            .write_all(buf)
            .and_then(|()| file.flush())
            .and_then(|()| file.sync_all());

        if let Err(e) = write_res {
            let _ = file.set_len(pre_batch_len);
            let _ = file.sync_all();
            return Err(EvidenceClientError::Io(e.to_string()));
        }

        self.wal_fsync_count.fetch_add(1, Ordering::Relaxed);
        self.wal_batch_count.fetch_add(1, Ordering::Relaxed);
        Ok(pre_batch_len)
    }

    fn rollback_wal(&mut self, pre_batch_len: u64) {
        if let Some(file) = self.wal_file.as_mut() {
            let _ = file.set_len(pre_batch_len);
            let _ = file.sync_all();
        }
    }
}

fn reply_err_all(senders: Vec<oneshot::Sender<DaemonResponse>>, msg: &str) {
    for tx in senders {
        let _ = tx.send(DaemonResponse::Err(msg.to_string()));
    }
}

fn open_wal_append_file(path: &Path) -> std::io::Result<File> {
    let mut opts = StdOpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn load_wal_records_sync(
    wal_path: &Path,
) -> Result<(Vec<EvidenceRecord>, Blake3Mmr, u64), EvidenceClientError> {
    let mut records = Vec::new();
    let mut mmr = Blake3Mmr::new();
    let mut max_ts: u64 = 0;

    if wal_path.exists() {
        let content = std::fs::read_to_string(wal_path)
            .map_err(|e| EvidenceClientError::Io(e.to_string()))?;
        for line in content.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let rec: EvidenceRecord = serde_json::from_str(line)
                .map_err(|e| EvidenceClientError::Serialization(e.to_string()))?;
            max_ts = max_ts.max(rec.timestamp);
            mmr.push(&rec.mmr_leaf_bytes());
            records.push(rec);
        }
        EvidenceRecord::verify_slice(&records)?;
    }

    Ok((records, mmr, max_ts))
}

async fn run_anchor_worker(
    mut rx: mpsc::UnboundedReceiver<AnchorBatchRequest>,
    quorum_anchor: Arc<WitnessQuorumAnchor>,
) {
    while let Some(req) = rx.recv().await {
        let res = quorum_anchor.anchor(&req.checkpoint).await;
        let _ = req.done_tx.send(res);
    }
}

/// Serviço evidencial append-only executado dentro do enclave TEE.
///
/// Mantém o WAL privado via worker dedicado de persistência com group-commit,
/// o relógio monotônico do enclave, o [`EnclaveSigner`] não exportável,
/// snapshot de leitura em `RwLock` sem contenção com E/S em disco e a âncora
/// distribuída [`WitnessQuorumAnchor`].
pub struct TeeEvidentialService {
    signer: Arc<dyn EnclaveSigner>,
    read_state: Arc<RwLock<ReadState>>,
    cmd_tx: std::sync::Mutex<Option<mpsc::Sender<PersistCommand>>>,
    quorum_anchor: Arc<WitnessQuorumAnchor>,
    anchor_req_rx: std::sync::Mutex<Option<mpsc::UnboundedReceiver<AnchorBatchRequest>>>,
    anchor_worker_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
    worker_join: std::sync::Mutex<Option<std::thread::JoinHandle<()>>>,
    wal_fsync_count: Arc<AtomicU64>,
    wal_batch_count: Arc<AtomicU64>,
    #[cfg(test)]
    fail_next_wal_write: Arc<AtomicBool>,
}

impl TeeEvidentialService {
    /// Abre ou inicializa o serviço evidencial sobre o WAL privado informado
    /// usando a configuração padrão de group-commit ([`PersistWorkerConfig::default`]).
    pub async fn open(
        wal_path: impl AsRef<Path>,
        signer: Arc<dyn EnclaveSigner>,
        quorum_anchor: Arc<WitnessQuorumAnchor>,
    ) -> Result<Self, EvidenceClientError> {
        Self::open_with_config(
            wal_path,
            signer,
            quorum_anchor,
            PersistWorkerConfig::default(),
        )
        .await
    }

    /// Abre ou inicializa o serviço evidencial com configuração explícita do worker
    /// de persistência (`queue_capacity`, `max_batch_size`).
    pub async fn open_with_config(
        wal_path: impl AsRef<Path>,
        signer: Arc<dyn EnclaveSigner>,
        quorum_anchor: Arc<WitnessQuorumAnchor>,
        config: PersistWorkerConfig,
    ) -> Result<Self, EvidenceClientError> {
        let wal_path = wal_path.as_ref().to_path_buf();
        let wal_path_for_load = wal_path.clone();
        let (records, mmr, max_ts) =
            tokio::task::spawn_blocking(move || load_wal_records_sync(&wal_path_for_load))
                .await
                .map_err(|e| {
                    EvidenceClientError::Io(format!(
                        "falha na tarefa bloqueante de leitura do WAL: {e}"
                    ))
                })??;

        let latest_checkpoint = quorum_anchor.latest_checkpoint().await?;
        let clock = if max_ts > 0 {
            MonotonicEnclaveClock::with_initial(max_ts)
        } else {
            MonotonicEnclaveClock::new()
        };

        let read_state = Arc::new(RwLock::new(ReadState {
            records: records.clone(),
            mmr: mmr.clone(),
            latest_checkpoint: latest_checkpoint.clone(),
        }));

        let queue_capacity = config.queue_capacity.max(1);
        let max_batch_size = config.max_batch_size.max(1);
        let (cmd_tx, cmd_rx) = mpsc::channel(queue_capacity);
        let (anchor_req_tx, anchor_req_rx) = mpsc::unbounded_channel();

        let wal_fsync_count = Arc::new(AtomicU64::new(0));
        let wal_batch_count = Arc::new(AtomicU64::new(0));
        #[cfg(test)]
        let fail_next_wal_write = Arc::new(AtomicBool::new(false));

        let worker = PersistenceWorker {
            wal_path,
            wal_file: None,
            signer: Arc::clone(&signer),
            clock,
            records,
            mmr,
            latest_checkpoint,
            read_state: Arc::clone(&read_state),
            cmd_rx,
            anchor_req_tx,
            max_batch_size,
            wal_fsync_count: Arc::clone(&wal_fsync_count),
            wal_batch_count: Arc::clone(&wal_batch_count),
            #[cfg(test)]
            fail_next_wal_write: Arc::clone(&fail_next_wal_write),
        };

        let worker_join = std::thread::Builder::new()
            .name("arkhe-evidence-persist".to_string())
            .spawn(move || worker.run())
            .map_err(|e| {
                EvidenceClientError::Io(format!(
                    "falha ao iniciar thread do worker de persistência: {e}"
                ))
            })?;

        Ok(Self {
            signer,
            read_state,
            cmd_tx: std::sync::Mutex::new(Some(cmd_tx)),
            quorum_anchor,
            anchor_req_rx: std::sync::Mutex::new(Some(anchor_req_rx)),
            anchor_worker_handle: Mutex::new(None),
            worker_join: std::sync::Mutex::new(Some(worker_join)),
            wal_fsync_count,
            wal_batch_count,
            #[cfg(test)]
            fail_next_wal_write,
        })
    }

    /// Retorna o total acumulado de chamadas `sync_all()` no WAL executadas pelo worker.
    pub fn wal_fsync_count(&self) -> u64 {
        self.wal_fsync_count.load(Ordering::Relaxed)
    }

    /// Retorna o total acumulado de lotes confirmados em group-commit no WAL.
    pub fn wal_batch_count(&self) -> u64 {
        self.wal_batch_count.load(Ordering::Relaxed)
    }

    async fn ensure_anchor_worker_started(&self) {
        let mut handle_guard = self.anchor_worker_handle.lock().await;
        if handle_guard.is_some() {
            return;
        }
        let rx_opt = self
            .anchor_req_rx
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some(rx) = rx_opt {
            let quorum = Arc::clone(&self.quorum_anchor);
            *handle_guard = Some(tokio::spawn(run_anchor_worker(rx, quorum)));
        }
    }

    /// Encerra graciosamente o pipeline de persistência: fecha o canal de comandos,
    /// drena lotes em voo, aguarda o coordenador de ancoragem e junta a thread do worker.
    pub async fn shutdown_pipeline(&self) {
        // Fecha o canal de comandos para que o worker drene a fila e finalize.
        if let Ok(mut tx_guard) = self.cmd_tx.lock() {
            tx_guard.take();
        }
        // Descarta o receptor caso o coordenador nunca tenha sido iniciado.
        if let Ok(mut rx_guard) = self.anchor_req_rx.lock() {
            rx_guard.take();
        }

        // Aguarda o worker de persistência encerrar e soltar `anchor_req_tx`.
        let join_handle = self
            .worker_join
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some(handle) = join_handle {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = handle.join();
            })
            .await;
        }

        // Aguarda o coordenador de ancoragem finalizar.
        let anchor_handle = self.anchor_worker_handle.lock().await.take();
        if let Some(handle) = anchor_handle {
            let _ = handle.await;
        }
    }

    /// Processa uma requisição RPC autenticada via mTLS/SPIFFE.
    pub async fn handle_request(&self, req: DaemonRequest) -> DaemonResponse {
        match req {
            DaemonRequest::Append { payload } => self.append_internal(payload).await,
            DaemonRequest::Len => {
                let guard = self.read_state.read().await;
                DaemonResponse::Len(guard.records.len())
            }
            DaemonRequest::RecordAt { index } => {
                let guard = self.read_state.read().await;
                DaemonResponse::Record(guard.records.get(index as usize).cloned())
            }
            DaemonRequest::AllRecords => {
                let guard = self.read_state.read().await;
                DaemonResponse::Records(guard.records.clone())
            }
            DaemonRequest::LatestHash => {
                let guard = self.read_state.read().await;
                let latest = guard.records.last().map(|r| r.hash).unwrap_or(GENESIS_HASH);
                DaemonResponse::Hash(hex::encode(latest))
            }
            DaemonRequest::LatestCheckpoint => {
                let guard = self.read_state.read().await;
                DaemonResponse::Checkpoint(guard.latest_checkpoint.clone())
            }
            DaemonRequest::ConsistencyProof {
                first_size,
                second_size,
            } => {
                let guard = self.read_state.read().await;
                match guard.mmr.consistency_proof(first_size, second_size) {
                    Ok(proof) => DaemonResponse::ConsistencyProof(proof),
                    Err(e) => DaemonResponse::Err(format!(
                        "prova de consistência indisponível para ({first_size}, {second_size}): {e}"
                    )),
                }
            }
            DaemonRequest::PublicKeyHex => {
                DaemonResponse::PublicKeyHex(self.signer.public_key_hex().to_string())
            }
        }
    }

    async fn append_internal(&self, payload: Vec<u8>) -> DaemonResponse {
        self.ensure_anchor_worker_started().await;

        let tx = {
            let guard = match self.cmd_tx.lock() {
                Ok(g) => g,
                Err(_) => {
                    return DaemonResponse::Err(
                        "fila do worker de persistência indisponível".to_string(),
                    );
                }
            };
            match guard.as_ref() {
                Some(tx) => tx.clone(),
                None => {
                    return DaemonResponse::Err(
                        EvidenceClientError::Unavailable(
                            "serviço evidencial em encerramento".to_string(),
                        )
                        .to_string(),
                    );
                }
            }
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        if tx
            .send(PersistCommand::Append(PendingAppend { payload, reply_tx }))
            .await
            .is_err()
        {
            return DaemonResponse::Err(
                EvidenceClientError::Unavailable("worker de persistência desconectado".to_string())
                    .to_string(),
            );
        }

        match reply_rx.await {
            Ok(resp) => resp,
            Err(_) => DaemonResponse::Err(
                EvidenceClientError::Unavailable(
                    "worker de persistência encerrou antes de responder".to_string(),
                )
                .to_string(),
            ),
        }
    }

    #[cfg(test)]
    async fn inspect_worker_mmr(&self) -> Blake3Mmr {
        let tx = self
            .cmd_tx
            .lock()
            .expect("cmd_tx lock")
            .as_ref()
            .expect("cmd_tx active")
            .clone();
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(PersistCommand::InspectWorkerMmr(reply_tx))
            .await
            .expect("send inspect");
        reply_rx.await.expect("recv worker mmr")
    }
}

impl Drop for TeeEvidentialService {
    fn drop(&mut self) {
        if let Ok(mut tx_guard) = self.cmd_tx.lock() {
            tx_guard.take();
        }
        if let Ok(mut rx_guard) = self.anchor_req_rx.lock() {
            rx_guard.take();
        }
        if let Ok(mut join_guard) = self.worker_join.lock() {
            if let Some(handle) = join_guard.take() {
                let _ = handle.join();
            }
        }
    }
}

/// Handle de controle do servidor mTLS remoto em execução.
pub struct MtlsServerHandle {
    /// Endereço TCP local onde o servidor mTLS está escutando.
    pub addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl MtlsServerHandle {
    /// Encerra graciosamente o servidor mTLS.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for MtlsServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Inicia o servidor mTLS/SPIFFE do [`TeeEvidentialService`] escutando em `bind_addr`.
pub async fn spawn_mtls_service(
    bind_addr: SocketAddr,
    tls_config: MtlsServerConfig,
    service: Arc<TeeEvidentialService>,
) -> Result<MtlsServerHandle, EvidenceClientError> {
    let rustls_cfg = tls_config.build_rustls_config()?;
    let acceptor = TlsAcceptor::from(rustls_cfg);
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| EvidenceClientError::Io(format!("falha ao abrir porta TCP: {e}")))?;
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
                    let service = Arc::clone(&service);
                    let tls_config = Arc::clone(&tls_config);

                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(tcp_stream).await else {
                            return;
                        };

                        // Extrai o certificado folha apresentado pelo cliente e valida URI SAN SPIFFE.
                        let spiffe_ok = tls_stream
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|certs| certs.first())
                            .map(|leaf| tls_config.authorize_client_cert_der(leaf.as_ref()).is_ok())
                            .unwrap_or(false);

                        let (reader_half, mut writer_half) = tokio::io::split(tls_stream);
                        if !spiffe_ok {
                            let err = DaemonResponse::Err(
                                "identidade SPIFFE do cliente não autorizada".to_string(),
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

                        let response = match serde_json::from_str::<DaemonRequest>(line.trim()) {
                            Ok(req) => service.handle_request(req).await,
                            Err(e) => DaemonResponse::Err(format!("requisição JSON inválida: {e}")),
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
        service.shutdown_pipeline().await;
    });

    Ok(MtlsServerHandle {
        addr,
        shutdown_tx: Some(shutdown_tx),
        task: Some(task),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enclave::SealedEnclaveSigner;
    use crate::witness::{InMemoryWitness, RemoteWitness};
    use arkhe_evidence_client::TeePlatform;
    use ed25519_dalek::SigningKey;
    use tempfile::TempDir;

    async fn build_test_service(wal_path: &Path) -> Arc<TeeEvidentialService> {
        let att_root_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let signer = Arc::new(
            SealedEnclaveSigner::generate(
                TeePlatform::Simulated,
                "sim-mrtd-unit-test",
                &att_root_key,
            )
            .expect("signer"),
        );
        let w1 = Arc::new(InMemoryWitness::from_seed("w1", [11u8; 32]));
        let w2 = Arc::new(InMemoryWitness::from_seed("w2", [12u8; 32]));
        let trust = signer.pinned_trust(vec![w1.trusted_descriptor(), w2.trusted_descriptor()], 2);
        let witnesses: Vec<Arc<dyn RemoteWitness>> = vec![w1, w2];
        let quorum =
            Arc::new(WitnessQuorumAnchor::new(witnesses, 2, trust).expect("quorum anchor"));
        Arc::new(
            TeeEvidentialService::open(wal_path, signer, quorum)
                .await
                .expect("open service"),
        )
    }

    #[tokio::test]
    async fn wal_write_failure_in_batch_does_not_mutate_read_state_and_errors_all_callers() {
        let tmp = TempDir::new().expect("tempdir");
        let wal_path = tmp.path().join("fault.wal");
        let service = build_test_service(&wal_path).await;

        // Injeta falha de escrita no próximo lote do WAL.
        service.fail_next_wal_write.store(true, Ordering::SeqCst);

        let mut handles = Vec::new();
        for i in 0..8usize {
            let svc = Arc::clone(&service);
            handles.push(tokio::spawn(async move {
                svc.handle_request(DaemonRequest::Append {
                    payload: format!("fault-payload-{i}").into_bytes(),
                })
                .await
            }));
        }

        let mut err_count = 0usize;
        let mut ok_count = 0usize;
        for h in handles {
            match h.await.expect("join") {
                DaemonResponse::Err(_) => err_count += 1,
                DaemonResponse::Receipt(_) => ok_count += 1,
                other => panic!("resposta inesperada: {other:?}"),
            }
        }
        assert!(
            err_count >= 1,
            "ao menos um lote deve falhar com erro de WAL"
        );

        // O estado de leitura (ReadState) deve refletir exatamente os registros confirmados.
        let len_resp = service.handle_request(DaemonRequest::Len).await;
        assert!(matches!(len_resp, DaemonResponse::Len(n) if n == ok_count));

        // Após a falha transitória, novas anexações devem funcionar normalmente.
        let rec_resp = service
            .handle_request(DaemonRequest::Append {
                payload: b"recovery-payload".to_vec(),
            })
            .await;
        assert!(matches!(rec_resp, DaemonResponse::Receipt(_)));

        let len_after = service.handle_request(DaemonRequest::Len).await;
        assert!(matches!(len_after, DaemonResponse::Len(n) if n == ok_count + 1));

        service.shutdown_pipeline().await;
    }

    #[tokio::test]
    async fn shutdown_pipeline_drains_and_joins_cleanly() {
        let tmp = TempDir::new().expect("tempdir");
        let wal_path = tmp.path().join("shutdown.wal");
        let service = build_test_service(&wal_path).await;

        let mut handles = Vec::new();
        for i in 0..12usize {
            let svc = Arc::clone(&service);
            handles.push(tokio::spawn(async move {
                svc.handle_request(DaemonRequest::Append {
                    payload: format!("inflight-{i}").into_bytes(),
                })
                .await
            }));
        }

        // Aguarda um instante para que anexações entrem na fila e encerra o pipeline.
        tokio::task::yield_now().await;
        service.shutdown_pipeline().await;

        for h in handles {
            let resp = h.await.expect("join inflight");
            assert!(matches!(
                resp,
                DaemonResponse::Receipt(_) | DaemonResponse::Err(_)
            ));
        }

        // Após shutdown_pipeline, novas anexações devem falhar fechado.
        let after = service
            .handle_request(DaemonRequest::Append {
                payload: b"post-shutdown".to_vec(),
            })
            .await;
        assert!(matches!(after, DaemonResponse::Err(_)));
    }

    async fn build_test_service_with_witnesses(
        wal_path: &Path,
    ) -> (
        Arc<TeeEvidentialService>,
        Arc<InMemoryWitness>,
        Arc<InMemoryWitness>,
        arkhe_evidence_client::PinnedEnclaveTrust,
    ) {
        let att_root_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let signer = Arc::new(
            SealedEnclaveSigner::generate(
                TeePlatform::Simulated,
                "sim-mrtd-rollback-test",
                &att_root_key,
            )
            .expect("signer"),
        );
        let w1 = Arc::new(InMemoryWitness::from_seed("w1", [11u8; 32]));
        let w2 = Arc::new(InMemoryWitness::from_seed("w2", [12u8; 32]));
        let trust = signer.pinned_trust(vec![w1.trusted_descriptor(), w2.trusted_descriptor()], 2);
        let witnesses: Vec<Arc<dyn RemoteWitness>> = vec![
            Arc::clone(&w1) as Arc<dyn RemoteWitness>,
            Arc::clone(&w2) as Arc<dyn RemoteWitness>,
        ];
        let quorum =
            Arc::new(WitnessQuorumAnchor::new(witnesses, 2, trust.clone()).expect("quorum anchor"));
        let service = Arc::new(
            TeeEvidentialService::open(wal_path, signer, quorum)
                .await
                .expect("open service"),
        );
        (service, w1, w2, trust)
    }

    #[tokio::test]
    async fn witness_quorum_failure_rolls_back_mmr_and_wal_and_recovers() {
        use arkhe_evidence_client::VerifiedReceipt;

        let tmp = TempDir::new().expect("tempdir");
        let wal_path = tmp.path().join("quorum_rollback.wal");
        let (service, w1, w2, trust) = build_test_service_with_witnesses(&wal_path).await;

        // Commit initial records so the MMR is non-empty.
        let mut initial_roots = Vec::new();
        for i in 0..3usize {
            let payload = format!("initial-{i}").into_bytes();
            let resp = service
                .handle_request(DaemonRequest::Append {
                    payload: payload.clone(),
                })
                .await;
            let DaemonResponse::Receipt(receipt) = resp else {
                panic!("esperado recibo inicial, obtido {resp:?}");
            };
            let verified = VerifiedReceipt::verify(*receipt, &payload, &trust)
                .expect("recibo inicial deve verificar");
            initial_roots.push(verified.receipt().mmr_root_hex.clone());
        }

        let wal_len_before = std::fs::metadata(&wal_path).expect("wal meta").len();
        let mmr_before = service.read_state.read().await.mmr.clone();

        // Derruba ambas as testemunhas para forçar falha de quórum.
        w1.set_available(false);
        w2.set_available(false);

        let failed_resp = service
            .handle_request(DaemonRequest::Append {
                payload: b"quorum-outage-payload".to_vec(),
            })
            .await;
        assert!(
            matches!(failed_resp, DaemonResponse::Err(_)),
            "anexação sem quórum deve falhar fechado"
        );

        // WAL, ReadState e self.mmr do worker devem permanecer idênticos ao estado anterior.
        let wal_len_after_fail = std::fs::metadata(&wal_path).expect("wal meta").len();
        assert_eq!(wal_len_after_fail, wal_len_before);
        assert_eq!(service.read_state.read().await.mmr, mmr_before);
        assert_eq!(service.inspect_worker_mmr().await, mmr_before);
        assert!(matches!(
            service.handle_request(DaemonRequest::Len).await,
            DaemonResponse::Len(3)
        ));

        // Restaura testemunhas e valida recuperação limpa com recibo verificável.
        w1.set_available(true);
        w2.set_available(true);

        let rec_payload = b"post-quorum-recovery".to_vec();
        let rec_resp = service
            .handle_request(DaemonRequest::Append {
                payload: rec_payload.clone(),
            })
            .await;
        let DaemonResponse::Receipt(receipt) = rec_resp else {
            panic!("esperado recibo após recuperação do quórum, obtido {rec_resp:?}");
        };
        assert_eq!(receipt.record.index, 3);
        assert_eq!(receipt.tree_size, 4);
        VerifiedReceipt::verify(*receipt, &rec_payload, &trust)
            .expect("recibo pós-recuperação deve verificar");

        assert_eq!(
            service.inspect_worker_mmr().await,
            service.read_state.read().await.mmr
        );
        service.shutdown_pipeline().await;
    }

    #[tokio::test]
    async fn anchor_channel_disconnect_rolls_back_mmr_and_wal_fail_closed() {
        use arkhe_evidence_client::VerifiedReceipt;

        let tmp = TempDir::new().expect("tempdir");
        let wal_path = tmp.path().join("anchor_disconnect.wal");
        let (service, _w1, _w2, trust) = build_test_service_with_witnesses(&wal_path).await;

        let first_payload = b"before-disconnect".to_vec();
        let first = service
            .handle_request(DaemonRequest::Append {
                payload: first_payload.clone(),
            })
            .await;
        let DaemonResponse::Receipt(r0) = first else {
            panic!("esperado recibo inicial, obtido {first:?}");
        };
        VerifiedReceipt::verify(*r0, &first_payload, &trust).expect("recibo inicial válido");

        let wal_len_before = std::fs::metadata(&wal_path).expect("wal meta").len();
        let mmr_before = service.read_state.read().await.mmr.clone();

        // Encerra o coordenador de ancoragem para simular desconexão do canal.
        if let Some(handle) = service.anchor_worker_handle.lock().await.take() {
            handle.abort();
            let _ = handle.await;
        }

        let failed = service
            .handle_request(DaemonRequest::Append {
                payload: b"after-disconnect".to_vec(),
            })
            .await;
        assert!(
            matches!(failed, DaemonResponse::Err(ref msg) if msg.contains("coordenador de ancoragem")),
            "esperado erro de coordenador de ancoragem, obtido {failed:?}"
        );

        // Tanto o WAL quanto `self.mmr` e `ReadState.mmr` devem permanecer intactos.
        let wal_len_after = std::fs::metadata(&wal_path).expect("wal meta").len();
        assert_eq!(wal_len_after, wal_len_before);
        assert_eq!(service.read_state.read().await.mmr, mmr_before);
        assert_eq!(service.inspect_worker_mmr().await, mmr_before);
        assert!(matches!(
            service.handle_request(DaemonRequest::Len).await,
            DaemonResponse::Len(1)
        ));

        service.shutdown_pipeline().await;
    }

    #[tokio::test]
    async fn worker_and_read_state_mmr_stay_identical_across_mixed_committed_and_failed_batches() {
        use arkhe_evidence_client::{decode_32, verify_mmr_consistency, VerifiedReceipt};

        let tmp = TempDir::new().expect("tempdir");
        let wal_path = tmp.path().join("mixed_batches.wal");
        let (service, w1, w2, trust) = build_test_service_with_witnesses(&wal_path).await;

        let mut committed_checkpoints: Vec<(u64, [u8; 32])> = Vec::new();

        // Lote 1: commit válido (4 registros).
        for i in 0..4usize {
            let payload = format!("batch1-{i}").into_bytes();
            let resp = service
                .handle_request(DaemonRequest::Append {
                    payload: payload.clone(),
                })
                .await;
            let DaemonResponse::Receipt(r) = resp else {
                panic!("lote 1 falhou: {resp:?}");
            };
            let verified = VerifiedReceipt::verify(*r, &payload, &trust).expect("recibo lote 1");
            committed_checkpoints.push((
                verified.receipt().tree_size,
                decode_32(&verified.receipt().mmr_root_hex).unwrap(),
            ));
        }
        assert_eq!(
            service.inspect_worker_mmr().await,
            service.read_state.read().await.mmr
        );

        // Lote 2: falha de escrita no WAL.
        service.fail_next_wal_write.store(true, Ordering::SeqCst);
        let wal_fail = service
            .handle_request(DaemonRequest::Append {
                payload: b"batch2-wal-fail".to_vec(),
            })
            .await;
        assert!(matches!(wal_fail, DaemonResponse::Err(_)));
        assert_eq!(
            service.inspect_worker_mmr().await,
            service.read_state.read().await.mmr
        );

        // Lote 3: commit válido (3 registros).
        for i in 0..3usize {
            let payload = format!("batch3-{i}").into_bytes();
            let resp = service
                .handle_request(DaemonRequest::Append {
                    payload: payload.clone(),
                })
                .await;
            let DaemonResponse::Receipt(r) = resp else {
                panic!("lote 3 falhou: {resp:?}");
            };
            let verified = VerifiedReceipt::verify(*r, &payload, &trust).expect("recibo lote 3");
            committed_checkpoints.push((
                verified.receipt().tree_size,
                decode_32(&verified.receipt().mmr_root_hex).unwrap(),
            ));
        }
        assert_eq!(
            service.inspect_worker_mmr().await,
            service.read_state.read().await.mmr
        );

        // Lote 4: falha de quórum de testemunhas.
        w1.set_available(false);
        w2.set_available(false);
        let quorum_fail = service
            .handle_request(DaemonRequest::Append {
                payload: b"batch4-quorum-fail".to_vec(),
            })
            .await;
        assert!(matches!(quorum_fail, DaemonResponse::Err(_)));
        assert_eq!(
            service.inspect_worker_mmr().await,
            service.read_state.read().await.mmr
        );

        // Lote 5: recuperação e commit válido (5 registros atravessando fronteira 8 -> 12).
        w1.set_available(true);
        w2.set_available(true);
        for i in 0..5usize {
            let payload = format!("batch5-{i}").into_bytes();
            let resp = service
                .handle_request(DaemonRequest::Append {
                    payload: payload.clone(),
                })
                .await;
            let DaemonResponse::Receipt(r) = resp else {
                panic!("lote 5 falhou: {resp:?}");
            };
            let verified = VerifiedReceipt::verify(*r, &payload, &trust).expect("recibo lote 5");
            committed_checkpoints.push((
                verified.receipt().tree_size,
                decode_32(&verified.receipt().mmr_root_hex).unwrap(),
            ));
        }

        // Invariante principal: worker.mmr == read_state.mmr.
        let worker_mmr = service.inspect_worker_mmr().await;
        let read_mmr = service.read_state.read().await.mmr.clone();
        assert_eq!(worker_mmr, read_mmr);
        assert_eq!(read_mmr.len(), 12);

        // Provas de consistência via RPC entre todos os pares de checkpoints confirmados devem verificar.
        for i in 0..committed_checkpoints.len() {
            let (old_size, old_root) = committed_checkpoints[i];
            for &(new_size, new_root) in &committed_checkpoints[i..] {
                let resp = service
                    .handle_request(DaemonRequest::ConsistencyProof {
                        first_size: old_size,
                        second_size: new_size,
                    })
                    .await;
                let DaemonResponse::ConsistencyProof(proof) = resp else {
                    panic!(
                        "esperada prova de consistência ({old_size}, {new_size}), obtido {resp:?}"
                    );
                };
                assert!(
                    verify_mmr_consistency(&old_root, &new_root, &proof),
                    "prova de consistência falhou para ({old_size}, {new_size})"
                );
            }
        }

        service.shutdown_pipeline().await;
    }

    fn write_prepopulated_wal(wal_path: &Path, count: usize) {
        let mut file = open_wal_append_file(wal_path).expect("open wal");
        let mut buf = Vec::with_capacity(count * 256);
        let mut prev_hash = GENESIS_HASH;
        for i in 0..count {
            let rec = EvidenceRecord::build(
                i as u64,
                format!("seed-record-{i}").into_bytes(),
                (i as u64) + 1,
                prev_hash,
            );
            prev_hash = rec.hash;
            serde_json::to_writer(&mut buf, &rec).expect("serialize record");
            buf.push(b'\n');
        }
        file.write_all(&buf).expect("write wal");
        file.sync_all().expect("sync wal");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn bench_process_batch_and_concurrent_reads() {
        use std::time::Instant;

        for &initial_n in &[10_000usize, 50_000usize] {
            let tmp = TempDir::new().expect("tempdir");
            let wal_path = tmp.path().join(format!("bench_{initial_n}.wal"));
            write_prepopulated_wal(&wal_path, initial_n);

            let att_root_key = SigningKey::from_bytes(&[0x55u8; 32]);
            let signer = Arc::new(
                SealedEnclaveSigner::generate(
                    TeePlatform::Simulated,
                    "sim-mrtd-bench",
                    &att_root_key,
                )
                .expect("signer"),
            );
            let w1 = Arc::new(InMemoryWitness::from_seed("w1", [11u8; 32]));
            let w2 = Arc::new(InMemoryWitness::from_seed("w2", [12u8; 32]));
            let trust =
                signer.pinned_trust(vec![w1.trusted_descriptor(), w2.trusted_descriptor()], 2);
            let witnesses: Vec<Arc<dyn RemoteWitness>> = vec![w1, w2];
            let quorum =
                Arc::new(WitnessQuorumAnchor::new(witnesses, 2, trust).expect("quorum anchor"));
            let service = Arc::new(
                TeeEvidentialService::open_with_config(
                    &wal_path,
                    signer,
                    quorum,
                    PersistWorkerConfig {
                        queue_capacity: 256,
                        max_batch_size: 64,
                    },
                )
                .await
                .expect("open service"),
            );

            // Warm up anchor worker.
            let warm = service
                .handle_request(DaemonRequest::Append {
                    payload: b"warmup".to_vec(),
                })
                .await;
            assert!(matches!(warm, DaemonResponse::Receipt(_)));

            let stop_reads = Arc::new(AtomicBool::new(false));
            let stop_flag = Arc::clone(&stop_reads);
            let svc_reader = Arc::clone(&service);
            let reader_handle = tokio::spawn(async move {
                let mut read_latencies_us = Vec::with_capacity(4096);
                let mut toggle = false;
                while !stop_flag.load(Ordering::Relaxed) {
                    let t0 = Instant::now();
                    let req = if toggle {
                        DaemonRequest::Len
                    } else {
                        DaemonRequest::LatestCheckpoint
                    };
                    toggle = !toggle;
                    let _ = svc_reader.handle_request(req).await;
                    read_latencies_us.push(t0.elapsed().as_micros() as u64);
                }
                read_latencies_us
            });

            let num_batches = 20usize;
            let batch_size = 64usize;
            let mut batch_latencies_us = Vec::with_capacity(num_batches);

            for b in 0..num_batches {
                let t0 = Instant::now();
                let mut handles = Vec::with_capacity(batch_size);
                for j in 0..batch_size {
                    let svc = Arc::clone(&service);
                    handles.push(tokio::spawn(async move {
                        svc.handle_request(DaemonRequest::Append {
                            payload: format!("bench-b{b}-j{j}").into_bytes(),
                        })
                        .await
                    }));
                }
                for h in handles {
                    let resp = h.await.expect("join append");
                    assert!(matches!(resp, DaemonResponse::Receipt(_)));
                }
                batch_latencies_us.push(t0.elapsed().as_micros() as u64);
            }

            stop_reads.store(true, Ordering::Relaxed);
            let mut read_latencies_us = reader_handle.await.expect("join reader");

            batch_latencies_us.sort_unstable();
            read_latencies_us.sort_unstable();

            let batch_avg =
                batch_latencies_us.iter().sum::<u64>() / batch_latencies_us.len() as u64;
            let batch_p50 = batch_latencies_us[batch_latencies_us.len() / 2];
            let batch_p95 = batch_latencies_us[(batch_latencies_us.len() * 95) / 100];

            let read_count = read_latencies_us.len();
            let read_p50 = read_latencies_us[read_count / 2];
            let read_p95 = read_latencies_us[(read_count * 95) / 100];
            let read_p99 = read_latencies_us[(read_count * 99) / 100];
            let read_max = *read_latencies_us.last().unwrap_or(&0);

            eprintln!(
                "BENCH N={initial_n} B={batch_size} batches={num_batches} wal_batches={} | \
                 batch_us: avg={batch_avg} p50={batch_p50} p95={batch_p95} | \
                 read_rpc_us (n={read_count}): p50={read_p50} p95={read_p95} p99={read_p99} max={read_max}",
                service.wal_batch_count()
            );

            service.shutdown_pipeline().await;
        }
    }
}
