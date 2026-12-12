//! Servidor remoto mTLS + SPIFFE/SPIRE do serviço evidencial em enclave TEE.
//!
//! Executa fora do espaço de endereçamento dos crates operacionais, emite carimbos
//! monotônicos internos do enclave, assina checkpoints via [`EnclaveSigner`]
//! não exportável e exige ancoragem em [`WitnessQuorumAnchor`] antes de confirmar
//! qualquer registro no WAL ou ao cliente.

use std::io::Cursor;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arkhe_evidence_client::{
    extract_spiffe_ids_from_cert_der, record_leaf_digest, Blake3Mmr, DaemonRequest, DaemonResponse,
    EvidenceClientError, EvidenceRecord, EvidentialReceipt, SignedCheckpoint, SpiffeIdentity,
    GENESIS_HASH, PROFILE_ID,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use tokio::fs::{self, OpenOptions};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Mutex};
use tokio_rustls::TlsAcceptor;

use crate::enclave::{EnclaveSigner, MonotonicEnclaveClock};
use crate::witness::WitnessQuorumAnchor;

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
        let client_verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider.clone())
                .build()
                .map_err(|e| {
                    EvidenceClientError::Crypto(format!(
                        "falha ao construir verificador mTLS de clientes: {e}"
                    ))
                })?;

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

    /// Verifica se o certificado de cliente apresentado contém uma URI SAN SPIFFE autorizada.
    pub fn authorize_client_cert_der(
        &self,
        cert_der: &[u8],
    ) -> Result<SpiffeIdentity, EvidenceClientError> {
        let spiffe_uris = extract_spiffe_ids_from_cert_der(cert_der);
        for uri in spiffe_uris {
            if let Ok(id) = SpiffeIdentity::parse(&uri) {
                if self.allowed_client_spiffe_ids.contains(&id) {
                    return Ok(id);
                }
            }
        }
        Err(EvidenceClientError::SpiffeIdentityMismatch(
            "certificado mTLS do cliente não apresenta identidade SPIFFE autorizada".to_string(),
        ))
    }
}

struct ServiceState {
    records: Vec<EvidenceRecord>,
    mmr: Blake3Mmr,
    latest_checkpoint: Option<SignedCheckpoint>,
}

/// Serviço evidencial append-only executado dentro do enclave TEE.
///
/// Mantém o WAL privado, o relógio monotônico do enclave, o [`EnclaveSigner`]
/// não exportável e a âncora distribuída [`WitnessQuorumAnchor`].
pub struct TeeEvidentialService {
    wal_path: PathBuf,
    signer: Arc<dyn EnclaveSigner>,
    clock: MonotonicEnclaveClock,
    quorum_anchor: Arc<WitnessQuorumAnchor>,
    state: Mutex<ServiceState>,
}

impl TeeEvidentialService {
    /// Abre ou inicializa o serviço evidencial sobre o WAL privado informado.
    pub async fn open(
        wal_path: impl AsRef<Path>,
        signer: Arc<dyn EnclaveSigner>,
        quorum_anchor: Arc<WitnessQuorumAnchor>,
    ) -> Result<Self, EvidenceClientError> {
        let wal_path = wal_path.as_ref().to_path_buf();
        let mut records = Vec::new();
        let mut mmr = Blake3Mmr::new();
        let mut max_ts: u64 = 0;

        if wal_path.exists() {
            let content = fs::read_to_string(&wal_path)
                .await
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

        let latest_checkpoint = quorum_anchor.latest_checkpoint().await?;
        let clock = if max_ts > 0 {
            MonotonicEnclaveClock::with_initial(max_ts)
        } else {
            MonotonicEnclaveClock::new()
        };

        Ok(Self {
            wal_path,
            signer,
            clock,
            quorum_anchor,
            state: Mutex::new(ServiceState {
                records,
                mmr,
                latest_checkpoint,
            }),
        })
    }

    /// Processa uma requisição RPC autenticada via mTLS/SPIFFE.
    pub async fn handle_request(&self, req: DaemonRequest) -> DaemonResponse {
        match req {
            DaemonRequest::Append { payload } => match self.append_internal(payload).await {
                Ok(receipt) => DaemonResponse::Receipt(Box::new(receipt)),
                Err(e) => DaemonResponse::Err(e.to_string()),
            },
            DaemonRequest::Len => {
                let guard = self.state.lock().await;
                DaemonResponse::Len(guard.records.len())
            }
            DaemonRequest::RecordAt { index } => {
                let guard = self.state.lock().await;
                DaemonResponse::Record(guard.records.get(index as usize).cloned())
            }
            DaemonRequest::AllRecords => {
                let guard = self.state.lock().await;
                DaemonResponse::Records(guard.records.clone())
            }
            DaemonRequest::LatestHash => {
                let guard = self.state.lock().await;
                let latest = guard.records.last().map(|r| r.hash).unwrap_or(GENESIS_HASH);
                DaemonResponse::Hash(hex::encode(latest))
            }
            DaemonRequest::LatestCheckpoint => {
                let guard = self.state.lock().await;
                DaemonResponse::Checkpoint(guard.latest_checkpoint.clone())
            }
            DaemonRequest::ConsistencyProof {
                first_size,
                second_size,
            } => {
                let guard = self.state.lock().await;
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

    async fn append_internal(
        &self,
        payload: Vec<u8>,
    ) -> Result<EvidentialReceipt, EvidenceClientError> {
        let mut guard = self.state.lock().await;

        // 1. Emite carimbo estritamente monotônico interno do enclave TEE.
        let enclave_ts = self.clock.next_timestamp();
        let index = guard.records.len() as u64;
        let prev_hash = guard.records.last().map(|r| r.hash).unwrap_or(GENESIS_HASH);
        let record = EvidenceRecord::build(index, payload, enclave_ts, prev_hash);

        // 2. Atualiza cópia especulativa do MMR para gerar checkpoint antes de confirmar.
        let mut speculative_mmr = guard.mmr.clone();
        let leaf_digest = record_leaf_digest(&record.mmr_leaf_bytes());
        speculative_mmr.push_leaf(leaf_digest);
        let mmr_root = speculative_mmr.root();
        let tree_size = speculative_mmr.len();
        let inclusion_proof = speculative_mmr.inclusion_proof(index).map_err(|e| {
            EvidenceClientError::Crypto(format!("erro ao gerar prova de inclusão AKG-MMR-v2: {e}"))
        })?;

        // 3. Assina o checkpoint com a chave ML-DSA-65 selada dentro do enclave.
        let msg = SignedCheckpoint::signing_bytes(tree_size, &mmr_root, &record.hash, enclave_ts);
        let signature_hex = self.signer.sign_checkpoint_bytes(&msg)?;
        let pre_quorum_checkpoint = SignedCheckpoint {
            tree_size,
            mmr_root_hex: hex::encode(mmr_root),
            latest_record_hash_hex: hex::encode(record.hash),
            timestamp: enclave_ts,
            public_key_hex: self.signer.public_key_hex().to_string(),
            signature_hex,
            attestation: self.signer.attestation(),
            witness_cosignatures: Vec::new(),
        };

        // 4. Ancora no quórum distribuído de testemunhas ANTES de gravar no WAL ou confirmar.
        //    Se o quórum falhar, nada é persistido no WAL nem no estado em memória (fail-closed).
        let anchored_checkpoint = self.quorum_anchor.anchor(&pre_quorum_checkpoint).await?;

        // 5. Persiste no WAL append-only com flush + sync_all.
        if let Some(parent) = self.wal_path.parent() {
            fs::create_dir_all(parent)
                .await
                .map_err(|e| EvidenceClientError::Io(e.to_string()))?;
        }
        let mut line = serde_json::to_string(&record)
            .map_err(|e| EvidenceClientError::Serialization(e.to_string()))?;
        line.push('\n');
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.wal_path)
            .await
            .map_err(|e| EvidenceClientError::Io(e.to_string()))?;
        file.write_all(line.as_bytes())
            .await
            .map_err(|e| EvidenceClientError::Io(e.to_string()))?;
        file.flush()
            .await
            .map_err(|e| EvidenceClientError::Io(e.to_string()))?;
        file.sync_all()
            .await
            .map_err(|e| EvidenceClientError::Io(e.to_string()))?;

        // 6. Confirma em memória apenas após quórum + persistência durável.
        guard.records.push(record.clone());
        guard.mmr = speculative_mmr;
        guard.latest_checkpoint = Some(anchored_checkpoint.clone());

        Ok(EvidentialReceipt {
            record,
            tree_size,
            mmr_profile: PROFILE_ID.to_string(),
            mmr_root_hex: hex::encode(mmr_root),
            leaf_digest_hex: hex::encode(leaf_digest),
            inclusion_proof,
            checkpoint: anchored_checkpoint,
        })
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
    });

    Ok(MtlsServerHandle {
        addr,
        shutdown_tx: Some(shutdown_tx),
        task: Some(task),
    })
}
