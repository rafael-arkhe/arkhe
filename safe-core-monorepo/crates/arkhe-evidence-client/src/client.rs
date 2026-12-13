//! Cliente remoto assíncrono mTLS + SPIFFE/SPIRE para [`EvidentialClient`] sobre gRPC HTTP/2.

use std::time::Duration;

use arkhe_core::ArkheHash;
use arkhe_evidence_verify::{MonotonicAnchorState, SpiffeIdentity, VerifiedReceipt};
use async_trait::async_trait;
use rustls::pki_types::ServerName;
use tonic::transport::Channel;

use crate::grpc::pb::evidence_service_client::EvidenceServiceClient;
use crate::grpc::{
    build_spiffe_tls_client_config, map_tonic_status, pb, GrpcTransportConfig,
    SpiffeMtlsChannelManager, DEFAULT_GRPC_MAX_MESSAGE_SIZE,
};
use crate::mmr::MmrConsistencyProof;
use crate::types::{
    decode_32, EvidenceClientError, EvidenceRecord, EvidentialReceipt, PinnedEnclaveTrust,
    SignedCheckpoint,
};

/// Número máximo padrão de conexões mTLS simultâneas no pool do cliente evidencial.
pub const DEFAULT_MTLS_POOL_MAX_SIZE: usize = 16;

/// Tempo máximo padrão de ociosidade antes de descartar uma conexão mTLS do pool.
pub const DEFAULT_MTLS_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Tempo máximo padrão de vida de uma conexão mTLS no pool antes de exigir novo handshake SPIFFE.
pub const DEFAULT_MTLS_MAX_CONNECTION_AGE: Duration = Duration::from_secs(240);

/// Limite máximo padrão de bytes aceito por linha NDJSON de resposta RPC (16 MiB).
pub const DEFAULT_MAX_NDJSON_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Configuração do pool limitado de conexões mTLS persistentes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MtlsPoolConfig {
    /// Número máximo de conexões mTLS simultâneas (em uso + ociosas) no pool.
    pub max_pool_size: usize,
    /// Tempo máximo de ociosidade antes de descartar uma conexão do pool.
    pub idle_timeout: Duration,
    /// Tempo de vida máximo de uma conexão mTLS antes de forçar reconexão e nova verificação SPIFFE.
    pub max_connection_age: Duration,
    /// Limite máximo de bytes por linha NDJSON recebida na conexão.
    pub max_line_bytes: usize,
}

impl Default for MtlsPoolConfig {
    fn default() -> Self {
        Self {
            max_pool_size: DEFAULT_MTLS_POOL_MAX_SIZE,
            idle_timeout: DEFAULT_MTLS_POOL_IDLE_TIMEOUT,
            max_connection_age: DEFAULT_MTLS_MAX_CONNECTION_AGE,
            max_line_bytes: DEFAULT_MAX_NDJSON_LINE_BYTES,
        }
    }
}

/// Resultado da leitura limitada de uma linha NDJSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedLineRead {
    /// Fim do fluxo (EOF) sem dados pendentes.
    Eof,
    /// Linha completa lida dentro do limite configurado.
    Line,
    /// Linha excedeu o limite máximo de bytes permitido.
    TooLong,
}

/// Lê uma linha delimitada por `\n` em `buf` sem ultrapassar `max_bytes`.
pub async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<BoundedLineRead> {
    buf.clear();
    let limit = max_bytes.max(1);
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return if buf.is_empty() {
                Ok(BoundedLineRead::Eof)
            } else {
                Ok(BoundedLineRead::Line)
            };
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > limit {
                reader.consume(take);
                return Ok(BoundedLineRead::TooLong);
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(BoundedLineRead::Line);
        }
        let avail_len = available.len();
        if buf.len().saturating_add(avail_len) > limit {
            reader.consume(avail_len);
            return Ok(BoundedLineRead::TooLong);
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }
}

/// Interface append-only usada pelos runtimes operacionais (`AgiCoordinator`,
/// `EvidenceBus`, verificadores de grafo).
///
/// Nenhum carimbo de tempo do host operacional é aceito: o enclave evidencial
/// atribui carimbos estritamente monotônicos no momento do recebimento.
#[async_trait]
pub trait EvidentialClient: Send + Sync {
    /// Anexa `payload` ao log evidencial remoto e retorna o recibo criptograficamente verificado e selado.
    async fn append(&self, payload: Vec<u8>) -> Result<VerifiedReceipt, EvidenceClientError>;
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
    async fn append(&self, _payload: Vec<u8>) -> Result<VerifiedReceipt, EvidenceClientError> {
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

/// Cliente remoto mTLS autenticado por certificados SPIFFE/SPIRE sobre gRPC HTTP/2.
///
/// Mantém um canal HTTP/2 persistente multiplexado por endpoint com validação de
/// identidade SPIFFE X.509-SVID no handshake TLS, constrói [`VerifiedReceipt`]
/// via [`arkhe_evidence_verify`] e mantém estado monotônico de âncora
/// ([`MonotonicAnchorState`]) contra replay e rollback.
pub struct MtlsEvidentialClient {
    endpoint: String,
    pinned_trust: PinnedEnclaveTrust,
    channel_manager: SpiffeMtlsChannelManager,
    anchor_state: MonotonicAnchorState,
    verify_consistency_on_advance: bool,
}

impl MtlsEvidentialClient {
    /// Constrói um cliente mTLS gRPC validando o certificado SVID SPIFFE local, a raiz
    /// CA configurada e instalando [`crate::SpiffeServerCertVerifier`] no handshake TLS.
    pub fn new(cfg: MtlsClientConfig) -> Result<Self, EvidenceClientError> {
        Self::with_transport_config(cfg, GrpcTransportConfig::default())
    }

    /// Constrói um cliente mTLS gRPC com parâmetros explícitos de keep-alive HTTP/2,
    /// ociosidade e idade máxima de conexão ([`GrpcTransportConfig`]).
    pub fn with_transport_config(
        cfg: MtlsClientConfig,
        transport_config: GrpcTransportConfig,
    ) -> Result<Self, EvidenceClientError> {
        let tls_config = build_spiffe_tls_client_config(
            &cfg.ca_bundle_pem,
            &cfg.client_cert_pem,
            &cfg.client_key_pem,
            &cfg.workload_spiffe_id,
            cfg.expected_server_spiffe_id,
        )?;
        let server_name = ServerName::try_from(cfg.server_name.clone())
            .map_err(|e| EvidenceClientError::Crypto(format!("SNI inválido: {e}")))?;
        let channel_manager = SpiffeMtlsChannelManager::new(
            cfg.endpoint.clone(),
            server_name,
            tls_config,
            cfg.connect_timeout,
            cfg.rpc_timeout,
            transport_config,
        )?;

        let max_pool_size = pool_config.max_pool_size.max(1);
        let normalized_pool = MtlsPoolConfig {
            max_pool_size,
            ..pool_config
        };

        Ok(Self {
            endpoint: cfg.endpoint,
            pinned_trust: cfg.pinned_trust,
            channel_manager,
            anchor_state: MonotonicAnchorState::new(),
            verify_consistency_on_advance: false,
        })
    }

    /// Habilita ou desabilita a verificação automática de `MmrConsistencyProof`
    /// sempre que `tree_size` avançar entre chamadas `append`.
    pub fn with_consistency_verification(mut self, enabled: bool) -> Self {
        self.verify_consistency_on_advance = enabled;
        self
    }

    /// Retorna a política de confiança fixada do enclave.
    pub fn pinned_trust(&self) -> &PinnedEnclaveTrust {
        &self.pinned_trust
    }

    /// Retorna referência ao estado monotônico de âncora deste cliente.
    pub fn anchor_state(&self) -> &MonotonicAnchorState {
        &self.anchor_state
    }

    fn grpc_client(&self) -> Result<EvidenceServiceClient<Channel>, EvidenceClientError> {
        let channel = self.channel_manager.channel()?;
        Ok(EvidenceServiceClient::new(channel)
            .max_decoding_message_size(DEFAULT_GRPC_MAX_MESSAGE_SIZE)
            .max_encoding_message_size(DEFAULT_GRPC_MAX_MESSAGE_SIZE))
    }
}

#[async_trait]
impl EvidentialClient for MtlsEvidentialClient {
    async fn append(&self, payload: Vec<u8>) -> Result<VerifiedReceipt, EvidenceClientError> {
        let snapshot = self.anchor_state.snapshot();
        let mut client = self.grpc_client()?;
        let response = client
            .append(pb::AppendRequest {
                payload: payload.clone(),
            })
            .await
            .map_err(|status| map_tonic_status(status, &self.endpoint))?
            .into_inner();
        let pb_receipt = response.receipt.ok_or_else(|| {
            EvidenceClientError::Rejected("resposta Append sem recibo evidencial".to_string())
        })?;
        let receipt = EvidentialReceipt::try_from(pb_receipt)?;
        let verified = VerifiedReceipt::verify(receipt, &payload, &self.pinned_trust)?;
        let consistency_proof = if self.verify_consistency_on_advance
            && snapshot.tree_size > 0
            && verified.checkpoint.tree_size > snapshot.tree_size
        {
            Some(
                self.consistency_proof(snapshot.tree_size, verified.checkpoint.tree_size)
                    .await?,
            )
        } else {
            None
        };
        self.anchor_state
            .observe_receipt(snapshot, &verified, consistency_proof.as_ref())?;
        Ok(verified)
    }

    async fn len(&self) -> Result<usize, EvidenceClientError> {
        let mut client = self.grpc_client()?;
        let response = client
            .len(pb::LenRequest {})
            .await
            .map_err(|status| map_tonic_status(status, &self.endpoint))?
            .into_inner();
        Ok(response.len as usize)
    }

    async fn record_at(&self, index: u64) -> Result<Option<EvidenceRecord>, EvidenceClientError> {
        let mut client = self.grpc_client()?;
        let response = client
            .record_at(pb::RecordAtRequest { index })
            .await
            .map_err(|status| map_tonic_status(status, &self.endpoint))?
            .into_inner();
        response.record.map(EvidenceRecord::try_from).transpose()
    }

    async fn all_records(&self) -> Result<Vec<EvidenceRecord>, EvidenceClientError> {
        let mut client = self.grpc_client()?;
        let response = client
            .all_records(pb::AllRecordsRequest {})
            .await
            .map_err(|status| map_tonic_status(status, &self.endpoint))?
            .into_inner();
        response
            .records
            .into_iter()
            .map(EvidenceRecord::try_from)
            .collect()
    }

    async fn latest_hash(&self) -> Result<ArkheHash, EvidenceClientError> {
        let mut client = self.grpc_client()?;
        let response = client
            .latest_hash(pb::LatestHashRequest {})
            .await
            .map_err(|status| map_tonic_status(status, &self.endpoint))?
            .into_inner();
        decode_32(&response.hash_hex)
    }

    async fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidenceClientError> {
        let snapshot = self.anchor_state.snapshot();
        let mut client = self.grpc_client()?;
        let response = client
            .latest_checkpoint(pb::LatestCheckpointRequest {})
            .await
            .map_err(|status| map_tonic_status(status, &self.endpoint))?
            .into_inner();
        match response.checkpoint {
            Some(pb_cp) => {
                let cp = SignedCheckpoint::try_from(pb_cp)?;
                cp.verify_pinned(&self.pinned_trust)?;
                self.anchor_state
                    .observe_readonly_checkpoint_with_snapshot(snapshot, &cp)?;
                Ok(Some(cp))
            }
            None => Ok(None),
        }
    }

    async fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<MmrConsistencyProof, EvidenceClientError> {
        let mut client = self.grpc_client()?;
        let response = client
            .consistency_proof(pb::ConsistencyProofRequest {
                first_size,
                second_size,
            })
            .await
            .map_err(|status| map_tonic_status(status, &self.endpoint))?
            .into_inner();
        let pb_proof = response.proof.ok_or_else(|| {
            EvidenceClientError::Rejected("resposta ConsistencyProof sem prova MMR".to_string())
        })?;
        MmrConsistencyProof::try_from(pb_proof)
    }

    async fn public_key_hex(&self) -> Result<String, EvidenceClientError> {
        let mut client = self.grpc_client()?;
        let response = client
            .public_key_hex(pb::PublicKeyHexRequest {})
            .await
            .map_err(|status| map_tonic_status(status, &self.endpoint))?
            .into_inner();
        if response.public_key_hex != self.pinned_trust.pinned_public_key_hex {
            return Err(EvidenceClientError::Crypto(
                "chave pública remota diverge da chave fixada do enclave".to_string(),
            ));
        }
        Ok(response.public_key_hex)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simulator::LocalDevSimulatorClient;
    use crate::types::EvidentialReceipt;
    use arkhe_evidence_verify::EvidenceVerifyError;

    async fn sample_receipt() -> (Vec<u8>, EvidentialReceipt, PinnedEnclaveTrust) {
        let sim = LocalDevSimulatorClient::new();
        let _ = sim.append(b"first-entry".to_vec()).await.expect("append 1");
        let payload = b"second-entry-payload".to_vec();
        let verified = sim.append(payload.clone()).await.expect("append 2");
        (payload, verified.into_inner(), sim.pinned_trust().clone())
    }

    #[tokio::test]
    async fn accepts_valid_append_receipt() {
        let (payload, receipt, trust) = sample_receipt().await;
        assert!(VerifiedReceipt::verify(receipt, &payload, &trust).is_ok());
    }

    #[tokio::test]
    async fn rejects_tampered_payload() {
        let (_payload, receipt, trust) = sample_receipt().await;
        assert!(matches!(
            VerifiedReceipt::verify(receipt, b"different-submitted-payload", &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));
    }

    #[tokio::test]
    async fn rejects_mutated_record_hashes() {
        let (payload, mut receipt, trust) = sample_receipt().await;
        receipt.record.hash[0] ^= 0xFF;
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::Chain(_))
        ));

        let (payload, mut receipt, trust) = sample_receipt().await;
        receipt.record.record_hash[0] ^= 0xFF;
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::Chain(_))
        ));
    }

    #[tokio::test]
    async fn rejects_mismatched_checkpoint_metadata() {
        let (payload, mut receipt, trust) = sample_receipt().await;
        receipt.tree_size += 1;
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));

        let (payload, mut receipt, trust) = sample_receipt().await;
        receipt.mmr_root_hex = "00".repeat(32);
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));

        let (payload, mut receipt, trust) = sample_receipt().await;
        receipt.inclusion_proof.leaf_index = 0;
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));

        let (payload, mut receipt, trust) = sample_receipt().await;
        receipt.inclusion_proof.total_leaves += 1;
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));

        let (payload, mut receipt, trust) = sample_receipt().await;
        receipt.leaf_digest_hex = "ff".repeat(32);
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));

        let (payload, mut receipt, trust) = sample_receipt().await;
        receipt.mmr_profile = "AKG-MMR-v1".to_string();
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));
    }

    #[tokio::test]
    async fn rejects_invalid_inclusion_proof() {
        let (payload, mut receipt, trust) = sample_receipt().await;
        assert!(!receipt.inclusion_proof.hashes.is_empty());
        receipt.inclusion_proof.hashes[0][0] ^= 0x01;
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));
    }
}
