//! Ancoragem em quórum distribuído de testemunhas remotas (`t`-de-`n`).
//!
//! Substitui completamente âncoras baseadas em arquivos locais (`FileWitnessAnchor`):
//! nenhum registro é confirmado ao chamador antes de obter coassinaturas válidas
//! de pelo menos `quorum_threshold` testemunhas externas independentes.

use std::collections::{HashSet, VecDeque};
#[cfg(any(test, feature = "local-dev-simulator"))]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arkhe_evidence_client::grpc::pb;
use arkhe_evidence_client::grpc::pb::witness_service_client::WitnessServiceClient;
use arkhe_evidence_client::{
    build_spiffe_tls_client_config, decode_32, map_tonic_status, EvidenceClientError,
    GrpcTransportConfig, PinnedEnclaveTrust, SignedCheckpoint, SpiffeIdentity,
    SpiffeMtlsChannelManager, TrustedWitness, WitnessCosignature, DEFAULT_GRPC_MAX_MESSAGE_SIZE,
};
use async_trait::async_trait;
use ed25519_dalek::{Signature as Ed25519Signature, Verifier as Ed25519Verifier, VerifyingKey};
#[cfg(any(test, feature = "local-dev-simulator"))]
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tokio::task::JoinSet;
use tonic::transport::Channel;

/// Tempo limite padrão para conexão TCP e handshake mTLS com uma testemunha remota.
pub const DEFAULT_WITNESS_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Tempo limite padrão para resposta RPC de coassinatura de uma testemunha remota.
pub const DEFAULT_WITNESS_RPC_TIMEOUT: Duration = Duration::from_secs(5);

/// Número máximo padrão de conexões mTLS simultâneas no pool por testemunha remota.
pub const DEFAULT_WITNESS_POOL_MAX_SIZE: usize = 4;

/// Tempo máximo padrão de ociosidade antes de descartar uma conexão mTLS de testemunha.
pub const DEFAULT_WITNESS_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Tempo máximo padrão de vida de uma conexão mTLS com uma testemunha remota.
pub const DEFAULT_WITNESS_MAX_CONNECTION_AGE: Duration = Duration::from_secs(240);

/// Retorna a configuração padrão de pool mTLS recomendada para [`RemoteMtlsWitness`].
pub fn default_witness_pool_config() -> MtlsPoolConfig {
    MtlsPoolConfig {
        max_pool_size: DEFAULT_WITNESS_POOL_MAX_SIZE,
        idle_timeout: DEFAULT_WITNESS_POOL_IDLE_TIMEOUT,
        max_connection_age: DEFAULT_WITNESS_MAX_CONNECTION_AGE,
        max_line_bytes: DEFAULT_MAX_NDJSON_LINE_BYTES,
    }
}

/// Requisição RPC enviada pelo serviço evidencial a um nó `arkhe-witness-node` sobre mTLS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WitnessRpcRequest {
    /// Solicita verificação de atestação/equivocação e coassinatura Ed25519 de um checkpoint.
    Cosign {
        /// Checkpoint assinado pelo enclave/KMS aguardando coassinatura.
        checkpoint: SignedCheckpoint,
    },
}

/// Resposta RPC emitida por um nó `arkhe-witness-node`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WitnessRpcResponse {
    /// Coassinatura Ed25519 emitida pela testemunha após persistir o novo estado em disco.
    Cosignature(WitnessCosignature),
    /// Erro ou rejeição (ex.: equivocação, regressão ou atestação inválida).
    Err(String),
}

impl From<WitnessRpcRequest> for pb::WitnessRpcRequestEnvelope {
    fn from(req: WitnessRpcRequest) -> Self {
        let variant = match req {
            WitnessRpcRequest::Cosign { checkpoint } => {
                pb::witness_rpc_request_envelope::Request::Cosign(pb::CosignRequest {
                    checkpoint: Some(pb::SignedCheckpoint::from(checkpoint)),
                })
            }
        };
        Self {
            request: Some(variant),
        }
    }
}

impl TryFrom<pb::WitnessRpcRequestEnvelope> for WitnessRpcRequest {
    type Error = EvidenceClientError;

    fn try_from(env: pb::WitnessRpcRequestEnvelope) -> Result<Self, Self::Error> {
        let req = env.request.ok_or_else(|| {
            EvidenceClientError::Serialization("WitnessRpcRequestEnvelope vazio".to_string())
        })?;
        match req {
            pb::witness_rpc_request_envelope::Request::Cosign(r) => {
                let cp = r
                    .checkpoint
                    .ok_or_else(|| {
                        EvidenceClientError::Serialization(
                            "campo obrigatório CosignRequest.checkpoint ausente".to_string(),
                        )
                    })?
                    .try_into()?;
                Ok(WitnessRpcRequest::Cosign { checkpoint: cp })
            }
        }
    }
}

impl From<WitnessRpcResponse> for pb::WitnessRpcResponseEnvelope {
    fn from(resp: WitnessRpcResponse) -> Self {
        let variant = match resp {
            WitnessRpcResponse::Cosignature(c) => {
                pb::witness_rpc_response_envelope::Response::Cosignature(
                    pb::WitnessCosignature::from(c),
                )
            }
            WitnessRpcResponse::Err(msg) => pb::witness_rpc_response_envelope::Response::Error(msg),
        };
        Self {
            response: Some(variant),
        }
    }
}

impl TryFrom<pb::WitnessRpcResponseEnvelope> for WitnessRpcResponse {
    type Error = EvidenceClientError;

    fn try_from(env: pb::WitnessRpcResponseEnvelope) -> Result<Self, Self::Error> {
        let resp = env.response.ok_or_else(|| {
            EvidenceClientError::Serialization("WitnessRpcResponseEnvelope vazio".to_string())
        })?;
        Ok(match resp {
            pb::witness_rpc_response_envelope::Response::Cosignature(c) => {
                WitnessRpcResponse::Cosignature(WitnessCosignature::from(c))
            }
            pb::witness_rpc_response_envelope::Response::Error(msg) => WitnessRpcResponse::Err(msg),
        })
    }
}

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

/// Configuração mTLS + SPIFFE para [`RemoteMtlsWitness`].
#[derive(Debug, Clone)]
pub struct RemoteMtlsWitnessConfig {
    /// Identificador único da testemunha remota.
    pub witness_id: String,
    /// Chave pública Ed25519 fixada da testemunha em hexadecimal.
    pub public_key_hex: String,
    /// Endereço `host:porta` do nó `arkhe-witness-node`.
    pub endpoint: String,
    /// Nome DNS/SNI TLS esperado pelo nó testemunha.
    pub server_name: String,
    /// Identidade SPIFFE desta instância de `arkhe-evidence-service`.
    pub workload_spiffe_id: SpiffeIdentity,
    /// Identidade SPIFFE esperada do certificado apresentado pela testemunha remota.
    pub expected_witness_spiffe_id: SpiffeIdentity,
    /// Certificado cliente PEM mTLS (SVID SPIFFE).
    pub client_cert_pem: Vec<u8>,
    /// Chave privada cliente PEM mTLS.
    pub client_key_pem: Vec<u8>,
    /// Pacote CA PEM confiável para autenticar o nó testemunha.
    pub ca_bundle_pem: Vec<u8>,
    /// Tempo limite máximo para conexão TCP e handshake mTLS.
    pub connect_timeout: Duration,
    /// Tempo limite máximo para a chamada RPC de coassinatura.
    pub rpc_timeout: Duration,
}

/// Cliente remoto mTLS + SPIFFE sobre gRPC HTTP/2 para um processo independente `arkhe-witness-node`.
///
/// Mantém um canal HTTP/2 persistente multiplexado por testemunha com validação SPIFFE
/// no handshake TLS, aplica timeouts explícitos de conexão e RPC e verifica a assinatura
/// Ed25519 retornada antes de aceitá-la no quórum.
pub struct RemoteMtlsWitness {
    witness_id: String,
    public_key_hex: String,
    verifying_key: VerifyingKey,
    endpoint: String,
    rpc_timeout: Duration,
    channel_manager: SpiffeMtlsChannelManager,
}

impl RemoteMtlsWitness {
    /// Constrói um cliente [`RemoteMtlsWitness`] com política padrão de pool mTLS
    /// ([`default_witness_pool_config`]), validando chave pública Ed25519,
    /// certificados mTLS, SPIFFE ID local e parâmetros de timeout.
    pub fn new(cfg: RemoteMtlsWitnessConfig) -> Result<Self, EvidenceClientError> {
        Self::with_transport_config(cfg, GrpcTransportConfig::default())
    }

    /// Constrói um cliente [`RemoteMtlsWitness`] com parâmetros explícitos de keep-alive
    /// HTTP/2, ociosidade e idade máxima de conexão ([`GrpcTransportConfig`]).
    pub fn with_transport_config(
        cfg: RemoteMtlsWitnessConfig,
        transport_config: GrpcTransportConfig,
    ) -> Result<Self, EvidenceClientError> {
        if cfg.witness_id.trim().is_empty() {
            return Err(EvidenceClientError::Crypto(
                "witness_id não pode ser vazio".to_string(),
            ));
        }
        if cfg.endpoint.trim().is_empty() {
            return Err(EvidenceClientError::Unavailable(
                "endpoint da testemunha remota não pode ser vazio".to_string(),
            ));
        }
        let pk_bytes = decode_32(&cfg.public_key_hex)?;
        let verifying_key = VerifyingKey::from_bytes(&pk_bytes).map_err(|e| {
            EvidenceClientError::Crypto(format!(
                "chave pública Ed25519 inválida para testemunha '{}': {e}",
                cfg.witness_id
            ))
        })?;

        let tls_config = build_spiffe_tls_client_config(
            &cfg.ca_bundle_pem,
            &cfg.client_cert_pem,
            &cfg.client_key_pem,
            &cfg.workload_spiffe_id,
            cfg.expected_witness_spiffe_id,
        )?;
        let server_name = ServerName::try_from(cfg.server_name.clone())
            .map_err(|e| EvidenceClientError::Crypto(format!("SNI da testemunha inválido: {e}")))?;

        let channel_manager = SpiffeMtlsChannelManager::new(
            cfg.endpoint.clone(),
            server_name,
            tls_config,
            cfg.connect_timeout,
            cfg.rpc_timeout,
            transport_config,
        )?;

        Ok(Self {
            witness_id: cfg.witness_id,
            public_key_hex: cfg.public_key_hex,
            verifying_key,
            endpoint: cfg.endpoint,
            rpc_timeout: cfg.rpc_timeout,
            channel_manager,
        })
    }

    fn grpc_client(&self) -> Result<WitnessServiceClient<Channel>, EvidenceClientError> {
        let channel = self.channel_manager.channel()?;
        Ok(WitnessServiceClient::new(channel)
            .max_decoding_message_size(DEFAULT_GRPC_MAX_MESSAGE_SIZE)
            .max_encoding_message_size(DEFAULT_GRPC_MAX_MESSAGE_SIZE))
    }
}

    /// Retorna o total acumulado de conexões TCP + handshakes mTLS estabelecidos com esta testemunha.
    pub fn connection_dials(&self) -> u64 {
        self.dial_count.load(Ordering::Relaxed)
    }

    /// Retorna o total acumulado de chamadas de coassinatura atendidas em conexões reutilizadas.
    pub fn connection_reuses(&self) -> u64 {
        self.reuse_count.load(Ordering::Relaxed)
    }

    async fn cosign(
        &self,
        checkpoint: &SignedCheckpoint,
        _trust: &PinnedEnclaveTrust,
    ) -> Result<WitnessCosignature, EvidenceClientError> {
        let mut client = self.grpc_client()?;
        let response = tokio::time::timeout(
            self.rpc_timeout,
            client.cosign(pb::CosignRequest {
                checkpoint: Some(pb::SignedCheckpoint::from(checkpoint)),
            }),
        )
        .await
        .map_err(|_| {
            EvidenceClientError::Timeout(format!(
                "tempo limite excedido aguardando coassinatura da testemunha '{}' em `{}`",
                self.witness_id, self.endpoint
            ))
        })?
        .map_err(|status| match map_tonic_status(status, &self.endpoint) {
            EvidenceClientError::Rejected(msg) => EvidenceClientError::Rejected(format!(
                "testemunha '{}' rejeitou checkpoint: {msg}",
                self.witness_id
            )),
            other => other,
        })?
        .into_inner();

        let pb_cosig = response.cosignature.ok_or_else(|| {
            EvidenceClientError::Rejected(format!(
                "testemunha '{}' retornou resposta Cosign sem coassinatura",
                self.witness_id
            ))
        })?;
        let cosig = WitnessCosignature::from(pb_cosig);

        if cosig.witness_id != self.witness_id || cosig.public_key_hex != self.public_key_hex {
            return Err(EvidenceClientError::WitnessQuorumFailed(format!(
                "identidade ou chave retornada pela testemunha '{}' diverge da configuração fixada",
                self.witness_id
            )));
        }

        // Verifica localmente a coassinatura Ed25519 antes de retornar.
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
        let sig_bytes = hex::decode(&cosig.signature_hex).map_err(|e| {
            EvidenceClientError::Crypto(format!("coassinatura hexadecimal inválida: {e}"))
        })?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            EvidenceClientError::Crypto("esperada coassinatura Ed25519 de 64 bytes".to_string())
        })?;
        let sig = Ed25519Signature::from_bytes(&sig_arr);
        self.verifying_key.verify(&witness_msg, &sig).map_err(|_| {
            EvidenceClientError::WitnessQuorumFailed(format!(
                "coassinatura Ed25519 inválida retornada pela testemunha '{}'",
                self.witness_id
            ))
        })?;

        Ok(cosig)
    }
}

/// Testemunha em memória com chave Ed25519 independente e suporte a simulação
/// de indisponibilidade para testes fail-closed de quórum.
///
/// Disponível exclusivamente em testes ou com a feature `local-dev-simulator`
/// (bloqueada em builds de produção por `compile_error!`).
#[cfg(any(test, feature = "local-dev-simulator"))]
pub struct InMemoryWitness {
    witness_id: String,
    signing_key: SigningKey,
    available: AtomicBool,
    last_tree_size: RwLock<u64>,
}

#[cfg(any(test, feature = "local-dev-simulator"))]
impl InMemoryWitness {
    /// Cria uma testemunha a partir de uma chave Ed25519 fornecida.
    pub fn new(witness_id: impl Into<String>, signing_key: SigningKey) -> Self {
        Self {
            witness_id: witness_id.into(),
            signing_key,
            available: AtomicBool::new(true),
            last_tree_size: RwLock::new(0),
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

        // Verifica atestação de hardware + assinatura ML-DSA-65 fixada fora da thread Tokio antes de coassinar.
        let cp_clone = checkpoint.clone();
        let trust_clone = trust.clone();
        tokio::task::spawn_blocking(move || cp_clone.verify_enclave_signature_pinned(&trust_clone))
            .await
            .map_err(|e| {
                EvidenceClientError::Unavailable(format!(
                    "falha na tarefa bloqueante de verificação da testemunha: {e}"
                ))
            })??;

        let mut last = self.last_tree_size.write().await;
        if checkpoint.tree_size < *last {
            return Err(EvidenceClientError::AnchorMismatch(format!(
                "testemunha '{}' detectou regressão de tree_size: {} < {}",
                self.witness_id, checkpoint.tree_size, *last
            )));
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

        *last = checkpoint.tree_size;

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

    /// Verifica se uma coassinatura recebida pertence a uma testemunha confiável fixada
    /// em `self.trust` e possui assinatura Ed25519 válida sobre `witness_msg`.
    fn is_valid_trusted_cosignature(&self, cosig: &WitnessCosignature, witness_msg: &[u8]) -> bool {
        let Some(trusted) = self
            .trust
            .trusted_witnesses
            .iter()
            .find(|w| w.witness_id == cosig.witness_id)
        else {
            return false;
        };
        if cosig.public_key_hex != trusted.public_key_hex {
            return false;
        }
        let Ok(pk_bytes) = decode_32(&trusted.public_key_hex) else {
            return false;
        };
        let Ok(vk) = VerifyingKey::from_bytes(&pk_bytes) else {
            return false;
        };
        let Ok(sig_bytes) = hex::decode(&cosig.signature_hex) else {
            return false;
        };
        let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
            return false;
        };
        let sig = Ed25519Signature::from_bytes(&sig_arr);
        vk.verify(witness_msg, &sig).is_ok()
    }

    /// Ancora o checkpoint junto ao quórum remoto em paralelo, anexando as coassinaturas válidas.
    ///
    /// Encerra antecipadamente e cancela as tarefas restantes assim que `quorum_threshold`
    /// coassinaturas confiáveis válidas forem obtidas, ou falha fechado imediatamente
    /// (`WitnessQuorumFailed`) quando o limiar se torna matematicamente inalcançável.
    pub async fn anchor(
        &self,
        checkpoint: &SignedCheckpoint,
    ) -> Result<SignedCheckpoint, EvidenceClientError> {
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

        let mut join_set = JoinSet::new();
        for witness in &self.witnesses {
            let witness = Arc::clone(witness);
            let cp = checkpoint.clone();
            let trust = self.trust.clone();
            join_set.spawn(async move { witness.cosign(&cp, &trust).await });
        }

        let mut cosigs = Vec::new();
        let mut seen = HashSet::new();

        while let Some(res) = join_set.join_next().await {
            if let Ok(Ok(cosig)) = res {
                if self.is_valid_trusted_cosignature(&cosig, &witness_msg)
                    && seen.insert(cosig.witness_id.clone())
                {
                    cosigs.push(cosig);
                    if cosigs.len() >= self.quorum_threshold {
                        join_set.abort_all();
                        break;
                    }
                }
            }
            if cosigs.len() + join_set.len() < self.quorum_threshold {
                join_set.abort_all();
                break;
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
        let anchored_for_verify = anchored.clone();
        let trust_for_verify = self.trust.clone();
        tokio::task::spawn_blocking(move || anchored_for_verify.verify_pinned(&trust_for_verify))
            .await
            .map_err(|e| {
                EvidenceClientError::Unavailable(format!(
                    "falha na tarefa bloqueante de verificação do quórum: {e}"
                ))
            })??;

        *self.latest.write().await = Some(anchored.clone());
        Ok(anchored)
    }

    /// Retorna o último checkpoint ancorado pelo quórum.
    pub async fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidenceClientError> {
        Ok(self.latest.read().await.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enclave::SealedEnclaveSigner;
    use arkhe_evidence_client::TeePlatform;
    use std::time::Instant;

    /// Testemunha simulada com atraso configurável, falha imediata ou coassinatura adulterada.
    struct MockWitness {
        inner: InMemoryWitness,
        delay: Duration,
        corrupt_signature: bool,
        override_witness_id: Option<String>,
    }

    impl MockWitness {
        fn fast(witness_id: &str, seed: [u8; 32]) -> Self {
            Self {
                inner: InMemoryWitness::from_seed(witness_id, seed),
                delay: Duration::ZERO,
                corrupt_signature: false,
                override_witness_id: None,
            }
        }

        fn delayed(witness_id: &str, seed: [u8; 32], delay: Duration) -> Self {
            Self {
                inner: InMemoryWitness::from_seed(witness_id, seed),
                delay,
                corrupt_signature: false,
                override_witness_id: None,
            }
        }

        fn failing(witness_id: &str, seed: [u8; 32]) -> Self {
            let inner = InMemoryWitness::from_seed(witness_id, seed);
            inner.set_available(false);
            Self {
                inner,
                delay: Duration::ZERO,
                corrupt_signature: false,
                override_witness_id: None,
            }
        }

        fn corrupted(witness_id: &str, seed: [u8; 32]) -> Self {
            Self {
                inner: InMemoryWitness::from_seed(witness_id, seed),
                delay: Duration::ZERO,
                corrupt_signature: true,
                override_witness_id: None,
            }
        }

        fn untrusted(witness_id: &str, seed: [u8; 32], spoofed_id: &str) -> Self {
            Self {
                inner: InMemoryWitness::from_seed(witness_id, seed),
                delay: Duration::ZERO,
                corrupt_signature: false,
                override_witness_id: Some(spoofed_id.to_string()),
            }
        }
    }

    #[async_trait]
    impl RemoteWitness for MockWitness {
        fn witness_id(&self) -> &str {
            self.inner.witness_id()
        }

        fn trusted_descriptor(&self) -> TrustedWitness {
            self.inner.trusted_descriptor()
        }

        async fn cosign(
            &self,
            checkpoint: &SignedCheckpoint,
            trust: &PinnedEnclaveTrust,
        ) -> Result<WitnessCosignature, EvidenceClientError> {
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            let mut cosig = self.inner.cosign(checkpoint, trust).await?;
            if let Some(ref spoofed) = self.override_witness_id {
                cosig.witness_id = spoofed.clone();
            }
            if self.corrupt_signature {
                cosig.signature_hex = hex::encode([0xFFu8; 64]);
            }
            Ok(cosig)
        }
    }

    fn make_signer_and_checkpoint() -> (SealedEnclaveSigner, SignedCheckpoint) {
        let att_root_key = SigningKey::from_bytes(&[0x42u8; 32]);
        let signer = SealedEnclaveSigner::generate(
            TeePlatform::IntelTdx,
            "tdx-mrtd-00112233445566778899aabbccddeeff",
            &att_root_key,
        )
        .expect("enclave signer");
        let checkpoint = signer
            .sign_checkpoint(1, &[0x11u8; 32], &[0x22u8; 32], 1_700_000_000)
            .expect("sign checkpoint");
        (signer, checkpoint)
    }

    #[tokio::test]
    async fn quorum_short_circuits_with_slow_straggler() {
        let (signer, checkpoint) = make_signer_and_checkpoint();
        let w1 = Arc::new(MockWitness::fast("witness-1", [1u8; 32]));
        let w2 = Arc::new(MockWitness::fast("witness-2", [2u8; 32]));
        let w3 = Arc::new(MockWitness::delayed(
            "witness-3",
            [3u8; 32],
            Duration::from_secs(3),
        ));

        let trust = signer.pinned_trust(
            vec![
                w1.trusted_descriptor(),
                w2.trusted_descriptor(),
                w3.trusted_descriptor(),
            ],
            2,
        );
        let anchor =
            WitnessQuorumAnchor::new(vec![w1, w2, w3], 2, trust.clone()).expect("quorum anchor");

        let start = Instant::now();
        let anchored = anchor
            .anchor(&checkpoint)
            .await
            .expect("quórum 2-de-3 deve concluir sem aguardar testemunha lenta");
        let elapsed = start.elapsed();

        assert!(anchored.witness_cosignatures.len() >= 2);
        anchored
            .verify_pinned(&trust)
            .expect("checkpoint ancorado deve passar em verify_pinned");
        assert!(
            elapsed < Duration::from_millis(200),
            "quórum deveria encerrar em < 200ms com 2 testemunhas rápidas, mas levou {:?}",
            elapsed
        );
    }

    #[tokio::test]
    async fn quorum_fails_fast_when_threshold_impossible() {
        let (signer, checkpoint) = make_signer_and_checkpoint();
        let w1 = Arc::new(MockWitness::failing("witness-1", [1u8; 32]));
        let w2 = Arc::new(MockWitness::failing("witness-2", [2u8; 32]));
        let w3 = Arc::new(MockWitness::delayed(
            "witness-3",
            [3u8; 32],
            Duration::from_secs(3),
        ));

        let trust = signer.pinned_trust(
            vec![
                w1.trusted_descriptor(),
                w2.trusted_descriptor(),
                w3.trusted_descriptor(),
            ],
            2,
        );
        let anchor = WitnessQuorumAnchor::new(vec![w1, w2, w3], 2, trust).expect("quorum anchor");

        let start = Instant::now();
        let err = anchor
            .anchor(&checkpoint)
            .await
            .expect_err("quórum impossível deve falhar fechado imediatamente");
        let elapsed = start.elapsed();

        assert!(
            matches!(err, EvidenceClientError::WitnessQuorumFailed(_)),
            "esperado WitnessQuorumFailed, obtido: {err:?}"
        );
        assert!(
            elapsed < Duration::from_millis(200),
            "falha rápida de quórum deveria ocorrer em < 200ms, mas levou {:?}",
            elapsed
        );
    }

    #[tokio::test]
    async fn quorum_ignores_untrusted_cosignature_and_waits_for_valid_quorum() {
        let (signer, checkpoint) = make_signer_and_checkpoint();
        let w1 = Arc::new(MockWitness::untrusted(
            "witness-1",
            [1u8; 32],
            "untrusted-rogue",
        ));
        let w2 = Arc::new(MockWitness::fast("witness-2", [2u8; 32]));
        let w3 = Arc::new(MockWitness::delayed(
            "witness-3",
            [3u8; 32],
            Duration::from_millis(50),
        ));

        let trust = signer.pinned_trust(
            vec![
                w1.trusted_descriptor(),
                w2.trusted_descriptor(),
                w3.trusted_descriptor(),
            ],
            2,
        );
        let anchor =
            WitnessQuorumAnchor::new(vec![w1, w2, w3], 2, trust.clone()).expect("quorum anchor");

        let anchored = anchor
            .anchor(&checkpoint)
            .await
            .expect("coassinatura não confiável não deve impedir quórum das duas válidas");
        assert_eq!(anchored.witness_cosignatures.len(), 2);
        anchored
            .verify_pinned(&trust)
            .expect("checkpoint ancorado deve passar em verify_pinned");
    }

    #[tokio::test]
    async fn quorum_ignores_invalid_signature_and_waits_for_valid_quorum() {
        let (signer, checkpoint) = make_signer_and_checkpoint();
        let w1 = Arc::new(MockWitness::corrupted("witness-1", [1u8; 32]));
        let w2 = Arc::new(MockWitness::fast("witness-2", [2u8; 32]));
        let w3 = Arc::new(MockWitness::delayed(
            "witness-3",
            [3u8; 32],
            Duration::from_millis(50),
        ));

        let trust = signer.pinned_trust(
            vec![
                w1.trusted_descriptor(),
                w2.trusted_descriptor(),
                w3.trusted_descriptor(),
            ],
            2,
        );
        let anchor =
            WitnessQuorumAnchor::new(vec![w1, w2, w3], 2, trust.clone()).expect("quorum anchor");

        let anchored = anchor
            .anchor(&checkpoint)
            .await
            .expect("coassinatura inválida não deve provocar aborto precoce");
        assert_eq!(anchored.witness_cosignatures.len(), 2);
        anchored
            .verify_pinned(&trust)
            .expect("checkpoint ancorado deve passar em verify_pinned");
    }

    #[test]
    fn witness_rpc_protobuf_roundtrip_is_lossless() {
        use prost::Message;

        let (_signer, checkpoint) = make_signer_and_checkpoint();
        let reqs = vec![WitnessRpcRequest::Cosign { checkpoint }];
        for req in reqs {
            let pb_env = pb::WitnessRpcRequestEnvelope::from(req.clone());
            let mut bytes = Vec::new();
            pb_env.encode(&mut bytes).expect("codificar req proto");
            let decoded_env =
                pb::WitnessRpcRequestEnvelope::decode(bytes.as_slice()).expect("decodificar req");
            let decoded = WitnessRpcRequest::try_from(decoded_env).expect("converter req");
            assert_eq!(
                serde_json::to_string(&req).unwrap(),
                serde_json::to_string(&decoded).unwrap()
            );
        }

        let resps = vec![
            WitnessRpcResponse::Cosignature(WitnessCosignature {
                witness_id: "witness-alpha".to_string(),
                public_key_hex: hex::encode([0x11u8; 32]),
                signature_hex: hex::encode([0x22u8; 64]),
            }),
            WitnessRpcResponse::Err("equivocação detectada".to_string()),
        ];
        for resp in resps {
            let pb_env = pb::WitnessRpcResponseEnvelope::from(resp.clone());
            let mut bytes = Vec::new();
            pb_env.encode(&mut bytes).expect("codificar resp proto");
            let decoded_env =
                pb::WitnessRpcResponseEnvelope::decode(bytes.as_slice()).expect("decodificar resp");
            let decoded = WitnessRpcResponse::try_from(decoded_env).expect("converter resp");
            assert_eq!(
                serde_json::to_string(&resp).unwrap(),
                serde_json::to_string(&decoded).unwrap()
            );
        }
    }
}
