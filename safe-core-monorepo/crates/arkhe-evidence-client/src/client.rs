//! Cliente remoto assíncrono mTLS + SPIFFE/SPIRE para [`EvidentialClient`].

use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;

use arkhe_core::ArkheHash;
use async_trait::async_trait;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::mmr::{
    record_leaf_digest, verify_inclusion_proof_checked, MmrConsistencyProof, PROFILE_ID,
};
use crate::spiffe::{extract_spiffe_ids_from_cert_der, SpiffeIdentity};
use crate::types::{
    decode_32, DaemonRequest, DaemonResponse, EvidenceClientError, EvidenceRecord,
    EvidentialReceipt, PinnedEnclaveTrust, SignedCheckpoint,
};

/// Interface append-only usada pelos runtimes operacionais (`AgiCoordinator`,
/// `EvidenceBus`, verificadores de grafo).
///
/// Nenhum carimbo de tempo do host operacional é aceito: o enclave evidencial
/// atribui carimbos estritamente monotônicos no momento do recebimento.
#[async_trait]
pub trait EvidentialClient: Send + Sync {
    /// Anexa `payload` ao log evidencial remoto e retorna o recibo verificado.
    async fn append(&self, payload: Vec<u8>) -> Result<EvidentialReceipt, EvidenceClientError>;
    /// Retorna a quantidade de registros no log.
    async fn len(&self) -> Result<usize, EvidenceClientError>;
    /// Retorna `true` quando não há registros.
    async fn is_empty(&self) -> Result<bool, EvidenceClientError> {
        Ok(self.len().await? == 0)
    }
    /// Retorna o registro no índice especificado.
    async fn record_at(&self, index: u64) -> Result<Option<EvidenceRecord>, EvidenceClientError>;
    /// Retorna todos os registros do log.
    async fn all_records(&self) -> Result<Vec<EvidenceRecord>, EvidenceClientError>;
    /// Retorna o hash do último registro da cadeia.
    async fn latest_hash(&self) -> Result<ArkheHash, EvidenceClientError>;
    /// Retorna o último checkpoint assinado e coassinado.
    async fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidenceClientError>;
    /// Retorna uma prova de consistência MMR entre `first_size` e `second_size`.
    async fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<MmrConsistencyProof, EvidenceClientError>;
    /// Retorna a chave pública `ML-DSA-65` do enclave.
    async fn public_key_hex(&self) -> Result<String, EvidenceClientError>;
}

/// Cliente auxiliar que sempre falha fechado com [`EvidenceClientError::Unavailable`].
#[derive(Debug, Clone)]
pub struct FailClosedClient {
    reason: String,
}

impl FailClosedClient {
    /// Cria um cliente que sempre falha fechado com `reason`.
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

#[async_trait]
impl EvidentialClient for FailClosedClient {
    async fn append(&self, _payload: Vec<u8>) -> Result<EvidentialReceipt, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
    async fn len(&self) -> Result<usize, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
    async fn record_at(&self, _index: u64) -> Result<Option<EvidenceRecord>, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
    async fn all_records(&self) -> Result<Vec<EvidenceRecord>, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
    async fn latest_hash(&self) -> Result<ArkheHash, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
    async fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
    async fn consistency_proof(
        &self,
        _first_size: u64,
        _second_size: u64,
    ) -> Result<MmrConsistencyProof, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
    async fn public_key_hex(&self) -> Result<String, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
}

/// Configuração mTLS + SPIFFE/SPIRE e confiança fixada para [`MtlsEvidentialClient`].
#[derive(Debug, Clone)]
pub struct MtlsClientConfig {
    /// Endereço `host:porta` do serviço evidencial remoto.
    pub endpoint: String,
    /// Nome DNS/SNI TLS do servidor remoto.
    pub server_name: String,
    /// Identidade SPIFFE desta carga de trabalho operacional.
    pub workload_spiffe_id: SpiffeIdentity,
    /// Identidade SPIFFE esperada do serviço evidencial no enclave TEE.
    pub expected_server_spiffe_id: SpiffeIdentity,
    /// Certificado PEM da carga de trabalho (SVID X.509 emitido pelo SPIRE).
    pub client_cert_pem: Vec<u8>,
    /// Chave privada PEM da carga de trabalho.
    pub client_key_pem: Vec<u8>,
    /// Pacote CA PEM da raiz de confiança SPIRE.
    pub ca_bundle_pem: Vec<u8>,
    /// Política de confiança fixada (atestação TEE + chave `ML-DSA-65` + quórum de testemunhas).
    pub pinned_trust: PinnedEnclaveTrust,
    /// Limite máximo de tempo para conexão e handshake TLS.
    pub connect_timeout: Duration,
    /// Limite máximo de tempo para cada requisição RPC.
    pub rpc_timeout: Duration,
}

/// Cliente remoto mTLS autenticado por certificados SPIFFE/SPIRE.
///
/// Verifica cada [`SignedCheckpoint`] contra [`PinnedEnclaveTrust`] antes de
/// aceitar recibos ou checkpoints.
pub struct MtlsEvidentialClient {
    endpoint: String,
    server_name: ServerName<'static>,
    expected_server_spiffe_id: SpiffeIdentity,
    pinned_trust: PinnedEnclaveTrust,
    connector: TlsConnector,
    connect_timeout: Duration,
    rpc_timeout: Duration,
}

impl MtlsEvidentialClient {
    /// Constrói um cliente mTLS validando o certificado SVID SPIFFE local e a
    /// raiz CA configurada.
    pub fn new(cfg: MtlsClientConfig) -> Result<Self, EvidenceClientError> {
        let mut root_store = RootCertStore::empty();
        let mut ca_cursor = Cursor::new(&cfg.ca_bundle_pem);
        let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_cursor)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| EvidenceClientError::Crypto(format!("pacote CA PEM inválido: {e}")))?;
        if ca_certs.is_empty() {
            return Err(EvidenceClientError::Crypto(
                "pacote CA PEM sem certificados".to_string(),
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
                "certificado local não contém SPIFFE ID `{}` (encontrado {:?})",
                cfg.workload_spiffe_id.as_str(),
                local_spiffe_ids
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
            .map_err(|e| EvidenceClientError::Crypto(format!("erro TLS: {e}")))?
            .with_root_certificates(root_store)
            .with_client_auth_cert(client_certs, client_key)
            .map_err(|e| EvidenceClientError::Crypto(format!("erro mTLS cliente: {e}")))?;

        let server_name = ServerName::try_from(cfg.server_name.clone())
            .map_err(|e| EvidenceClientError::Crypto(format!("SNI inválido: {e}")))?;

        Ok(Self {
            endpoint: cfg.endpoint,
            server_name,
            expected_server_spiffe_id: cfg.expected_server_spiffe_id,
            pinned_trust: cfg.pinned_trust,
            connector: TlsConnector::from(Arc::new(tls_config)),
            connect_timeout: cfg.connect_timeout,
            rpc_timeout: cfg.rpc_timeout,
        })
    }

    /// Retorna a política de confiança fixada do enclave.
    pub fn pinned_trust(&self) -> &PinnedEnclaveTrust {
        &self.pinned_trust
    }

    async fn rpc(&self, req: DaemonRequest) -> Result<DaemonResponse, EvidenceClientError> {
        let tcp = tokio::time::timeout(self.connect_timeout, TcpStream::connect(&self.endpoint))
            .await
            .map_err(|_| {
                EvidenceClientError::Timeout(format!(
                    "tempo limite ao conectar a `{}`",
                    self.endpoint
                ))
            })?
            .map_err(|e| {
                EvidenceClientError::Unavailable(format!(
                    "não foi possível conectar ao serviço evidencial `{}`: {e}",
                    self.endpoint
                ))
            })?;

        let tls_stream = tokio::time::timeout(
            self.connect_timeout,
            self.connector.connect(self.server_name.clone(), tcp),
        )
        .await
        .map_err(|_| {
            EvidenceClientError::Timeout(format!(
                "tempo limite no handshake mTLS com `{}`",
                self.endpoint
            ))
        })?
        .map_err(|e| EvidenceClientError::Unavailable(format!("falha no handshake mTLS: {e}")))?;

        let (_, conn) = tls_stream.get_ref();
        let peer_certs = conn.peer_certificates().ok_or_else(|| {
            EvidenceClientError::SpiffeIdentityMismatch(
                "serviço evidencial remoto não apresentou certificado TLS".to_string(),
            )
        })?;
        let leaf = peer_certs.first().ok_or_else(|| {
            EvidenceClientError::SpiffeIdentityMismatch(
                "cadeia de certificados do servidor vazia".to_string(),
            )
        })?;
        let peer_spiffe_ids = extract_spiffe_ids_from_cert_der(leaf.as_ref());
        if !peer_spiffe_ids
            .iter()
            .any(|id| id == self.expected_server_spiffe_id.as_str())
        {
            return Err(EvidenceClientError::SpiffeIdentityMismatch(format!(
                "SPIFFE ID do servidor divergente: esperado `{}`, obtido {:?}",
                self.expected_server_spiffe_id.as_str(),
                peer_spiffe_ids
            )));
        }

        let (read_half, mut write_half) = tokio::io::split(tls_stream);
        let mut payload = serde_json::to_string(&req)
            .map_err(|e| EvidenceClientError::Serialization(e.to_string()))?;
        payload.push('\n');

        let rpc_fut = async {
            write_half
                .write_all(payload.as_bytes())
                .await
                .map_err(|e| EvidenceClientError::Unavailable(e.to_string()))?;
            write_half
                .flush()
                .await
                .map_err(|e| EvidenceClientError::Unavailable(e.to_string()))?;

            let mut reader = TokioBufReader::new(read_half);
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .await
                .map_err(|e| EvidenceClientError::Unavailable(e.to_string()))?;
            if n == 0 {
                return Err(EvidenceClientError::Unavailable(
                    "serviço evidencial encerrou a conexão sem resposta".to_string(),
                ));
            }
            serde_json::from_str::<DaemonResponse>(line.trim())
                .map_err(|e| EvidenceClientError::Serialization(e.to_string()))
        };

        tokio::time::timeout(self.rpc_timeout, rpc_fut)
            .await
            .map_err(|_| {
                EvidenceClientError::Timeout(format!(
                    "tempo limite excedido aguardando resposta RPC de `{}`",
                    self.endpoint
                ))
            })?
    }
}

fn verify_append_receipt_body(
    expected_payload_hash: &blake3::Hash,
    receipt: &EvidentialReceipt,
) -> Result<(), EvidenceClientError> {
    let rec = &receipt.record;
    if rec.timestamp == 0 {
        return Err(EvidenceClientError::Crypto(
            "enclave retornou carimbo de tempo nulo".to_string(),
        ));
    }
    if blake3::hash(&rec.payload) != *expected_payload_hash {
        return Err(EvidenceClientError::Crypto(
            "payload do recibo diverge do payload enviado".to_string(),
        ));
    }
    if EvidenceRecord::compute_hash(&rec.prev_hash, &rec.payload) != rec.hash {
        return Err(EvidenceClientError::Crypto(
            "hash de catálogo do registro no recibo não confere".to_string(),
        ));
    }
    if EvidenceRecord::compute_record_hash(rec.index, rec.timestamp, &rec.prev_hash, &rec.payload)
        != rec.record_hash
    {
        return Err(EvidenceClientError::Crypto(
            "record_hash do registro no recibo não confere".to_string(),
        ));
    }
    if receipt.tree_size != receipt.checkpoint.tree_size {
        return Err(EvidenceClientError::Crypto(format!(
            "tree_size do recibo ({}) diverge do checkpoint ({})",
            receipt.tree_size, receipt.checkpoint.tree_size
        )));
    }
    if receipt.mmr_root_hex != receipt.checkpoint.mmr_root_hex {
        return Err(EvidenceClientError::Crypto(
            "mmr_root_hex do recibo diverge do checkpoint".to_string(),
        ));
    }
    if rec.index >= receipt.tree_size {
        return Err(EvidenceClientError::Crypto(format!(
            "índice do registro ({}) fora dos limites de tree_size ({})",
            rec.index, receipt.tree_size
        )));
    }
    if receipt.inclusion_proof.leaf_index != rec.index {
        return Err(EvidenceClientError::Crypto(format!(
            "leaf_index da prova de inclusão ({}) diverge do índice do registro ({})",
            receipt.inclusion_proof.leaf_index, rec.index
        )));
    }
    if receipt.inclusion_proof.total_leaves != receipt.tree_size {
        return Err(EvidenceClientError::Crypto(format!(
            "total_leaves da prova de inclusão ({}) diverge de tree_size ({})",
            receipt.inclusion_proof.total_leaves, receipt.tree_size
        )));
    }
    if receipt.mmr_profile != PROFILE_ID {
        return Err(EvidenceClientError::Crypto(format!(
            "perfil MMR do recibo inválido: esperado '{PROFILE_ID}', obtido '{}'",
            receipt.mmr_profile
        )));
    }

    let leaf_digest = record_leaf_digest(&rec.mmr_leaf_bytes());
    let receipt_leaf_digest = decode_32(&receipt.leaf_digest_hex)?;
    if receipt_leaf_digest != leaf_digest {
        return Err(EvidenceClientError::Crypto(
            "leaf_digest_hex do recibo diverge do digest recomputado da folha".to_string(),
        ));
    }

    let mmr_root = decode_32(&receipt.checkpoint.mmr_root_hex)?;
    verify_inclusion_proof_checked(&leaf_digest, &receipt.inclusion_proof, &mmr_root)
        .map_err(|e| EvidenceClientError::Crypto(format!("prova de inclusão MMR inválida: {e}")))?;

    Ok(())
}

#[cfg_attr(not(test), allow(dead_code))]
fn verify_append_receipt(
    expected_payload_hash: &blake3::Hash,
    receipt: &EvidentialReceipt,
    pinned_trust: &PinnedEnclaveTrust,
) -> Result<(), EvidenceClientError> {
    receipt.checkpoint.verify_pinned(pinned_trust)?;
    verify_append_receipt_body(expected_payload_hash, receipt)
}

async fn verify_append_receipt_async(
    expected_payload_hash: &blake3::Hash,
    receipt: &EvidentialReceipt,
    pinned_trust: &PinnedEnclaveTrust,
) -> Result<(), EvidenceClientError> {
    receipt.checkpoint.verify_pinned_async(pinned_trust).await?;
    verify_append_receipt_body(expected_payload_hash, receipt)
}

#[async_trait]
impl EvidentialClient for MtlsEvidentialClient {
    async fn append(&self, payload: Vec<u8>) -> Result<EvidentialReceipt, EvidenceClientError> {
        let expected_payload_hash = blake3::hash(&payload);
        match self.rpc(DaemonRequest::Append { payload }).await? {
            DaemonResponse::Receipt(receipt) => {
                verify_append_receipt_async(&expected_payload_hash, &receipt, &self.pinned_trust)
                    .await?;
                Ok(*receipt)
            }
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "resposta inesperada para Append".to_string(),
            )),
        }
    }

    async fn len(&self) -> Result<usize, EvidenceClientError> {
        match self.rpc(DaemonRequest::Len).await? {
            DaemonResponse::Len(n) => Ok(n),
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "resposta inesperada para Len".to_string(),
            )),
        }
    }

    async fn record_at(&self, index: u64) -> Result<Option<EvidenceRecord>, EvidenceClientError> {
        match self.rpc(DaemonRequest::RecordAt { index }).await? {
            DaemonResponse::Record(r) => Ok(r),
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "resposta inesperada para RecordAt".to_string(),
            )),
        }
    }

    async fn all_records(&self) -> Result<Vec<EvidenceRecord>, EvidenceClientError> {
        match self.rpc(DaemonRequest::AllRecords).await? {
            DaemonResponse::Records(r) => Ok(r),
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "resposta inesperada para AllRecords".to_string(),
            )),
        }
    }

    async fn latest_hash(&self) -> Result<ArkheHash, EvidenceClientError> {
        match self.rpc(DaemonRequest::LatestHash).await? {
            DaemonResponse::Hash(h) => decode_32(&h),
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "resposta inesperada para LatestHash".to_string(),
            )),
        }
    }

    async fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidenceClientError> {
        match self.rpc(DaemonRequest::LatestCheckpoint).await? {
            DaemonResponse::Checkpoint(Some(cp)) => {
                cp.verify_pinned_async(&self.pinned_trust).await?;
                Ok(Some(cp))
            }
            DaemonResponse::Checkpoint(None) => Ok(None),
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "resposta inesperada para LatestCheckpoint".to_string(),
            )),
        }
    }

    async fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<MmrConsistencyProof, EvidenceClientError> {
        match self
            .rpc(DaemonRequest::ConsistencyProof {
                first_size,
                second_size,
            })
            .await?
        {
            DaemonResponse::ConsistencyProof(p) => Ok(p),
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "resposta inesperada para ConsistencyProof".to_string(),
            )),
        }
    }

    async fn public_key_hex(&self) -> Result<String, EvidenceClientError> {
        match self.rpc(DaemonRequest::PublicKeyHex).await? {
            DaemonResponse::PublicKeyHex(pk) => {
                if pk != self.pinned_trust.pinned_public_key_hex {
                    return Err(EvidenceClientError::Crypto(
                        "chave pública remota diverge da chave fixada do enclave".to_string(),
                    ));
                }
                Ok(pk)
            }
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "resposta inesperada para PublicKeyHex".to_string(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simulator::LocalDevSimulatorClient;

    async fn sample_receipt() -> (blake3::Hash, EvidentialReceipt, PinnedEnclaveTrust) {
        let sim = LocalDevSimulatorClient::new();
        let _ = sim.append(b"first-entry".to_vec()).await.expect("append 1");
        let payload = b"second-entry-payload".to_vec();
        let expected_hash = blake3::hash(&payload);
        let receipt = sim.append(payload).await.expect("append 2");
        (expected_hash, receipt, sim.pinned_trust().clone())
    }

    #[tokio::test]
    async fn accepts_valid_append_receipt() {
        let (expected_hash, receipt, trust) = sample_receipt().await;
        assert!(verify_append_receipt(&expected_hash, &receipt, &trust).is_ok());
    }

    #[tokio::test]
    async fn rejects_tampered_payload() {
        let (_expected_hash, receipt, trust) = sample_receipt().await;
        let different_hash = blake3::hash(b"different-submitted-payload");
        assert!(matches!(
            verify_append_receipt(&different_hash, &receipt, &trust),
            Err(EvidenceClientError::Crypto(_))
        ));
    }

    #[tokio::test]
    async fn rejects_mutated_record_hashes() {
        let (expected_hash, mut receipt, trust) = sample_receipt().await;
        receipt.record.hash[0] ^= 0xFF;
        assert!(matches!(
            verify_append_receipt(&expected_hash, &receipt, &trust),
            Err(EvidenceClientError::Crypto(_))
        ));

        let (expected_hash, mut receipt, trust) = sample_receipt().await;
        receipt.record.record_hash[0] ^= 0xFF;
        assert!(matches!(
            verify_append_receipt(&expected_hash, &receipt, &trust),
            Err(EvidenceClientError::Crypto(_))
        ));
    }

    #[tokio::test]
    async fn rejects_mismatched_checkpoint_metadata() {
        let (expected_hash, mut receipt, trust) = sample_receipt().await;
        receipt.tree_size += 1;
        assert!(matches!(
            verify_append_receipt(&expected_hash, &receipt, &trust),
            Err(EvidenceClientError::Crypto(_))
        ));

        let (expected_hash, mut receipt, trust) = sample_receipt().await;
        receipt.mmr_root_hex = "00".repeat(32);
        assert!(matches!(
            verify_append_receipt(&expected_hash, &receipt, &trust),
            Err(EvidenceClientError::Crypto(_))
        ));

        let (expected_hash, mut receipt, trust) = sample_receipt().await;
        receipt.inclusion_proof.leaf_index = 0;
        assert!(matches!(
            verify_append_receipt(&expected_hash, &receipt, &trust),
            Err(EvidenceClientError::Crypto(_))
        ));

        let (expected_hash, mut receipt, trust) = sample_receipt().await;
        receipt.inclusion_proof.total_leaves += 1;
        assert!(matches!(
            verify_append_receipt(&expected_hash, &receipt, &trust),
            Err(EvidenceClientError::Crypto(_))
        ));

        let (expected_hash, mut receipt, trust) = sample_receipt().await;
        receipt.leaf_digest_hex = "ff".repeat(32);
        assert!(matches!(
            verify_append_receipt(&expected_hash, &receipt, &trust),
            Err(EvidenceClientError::Crypto(_))
        ));

        let (expected_hash, mut receipt, trust) = sample_receipt().await;
        receipt.mmr_profile = "AKG-MMR-v1".to_string();
        assert!(matches!(
            verify_append_receipt(&expected_hash, &receipt, &trust),
            Err(EvidenceClientError::Crypto(_))
        ));
    }

    #[tokio::test]
    async fn rejects_invalid_inclusion_proof() {
        let (expected_hash, mut receipt, trust) = sample_receipt().await;
        assert!(!receipt.inclusion_proof.hashes.is_empty());
        receipt.inclusion_proof.hashes[0][0] ^= 0x01;
        assert!(matches!(
            verify_append_receipt(&expected_hash, &receipt, &trust),
            Err(EvidenceClientError::Crypto(_))
        ));
    }
}
