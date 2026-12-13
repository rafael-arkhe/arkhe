//! Ancoragem em quórum distribuído de testemunhas remotas (`t`-de-`n`).
//!
//! Substitui completamente âncoras baseadas em arquivos locais (`FileWitnessAnchor`):
//! nenhum registro é confirmado ao chamador antes de obter coassinaturas válidas
//! de pelo menos `quorum_threshold` testemunhas externas independentes.

use std::collections::HashSet;
#[cfg(any(test, feature = "local-dev-simulator"))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[cfg(any(test, feature = "local-dev-simulator"))]
use arkhe_evidence_client::decode_32;
use arkhe_evidence_client::{
    EvidenceClientError, PinnedEnclaveTrust, SignedCheckpoint, TrustedWitness, WitnessCosignature,
};
use async_trait::async_trait;
#[cfg(any(test, feature = "local-dev-simulator"))]
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
use tokio::sync::RwLock;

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

/// Testemunha em memória com chave Ed25519 independente e suporte a simulação
/// de indisponibilidade para testes fail-closed de quórum.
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
