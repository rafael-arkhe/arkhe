//! Fronteira de assinatura em enclave TEE/HSM (`ML-DSA-65` não exportável)
//! e relógio estritamente monotônico do enclave.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_evidence_client::{EvidenceClientError, TeeAttestationEvidence, TeePlatform};
#[cfg(any(test, feature = "local-dev-simulator"))]
use arkhe_evidence_client::{PinnedEnclaveTrust, SignedCheckpoint, TrustedWitness, ML_DSA_65_CTX};
#[cfg(any(test, feature = "local-dev-simulator"))]
use arkhe_pqc_core::{generate_ml_dsa_65_keypair, MlDsa65PrivateKey};
#[cfg(any(test, feature = "local-dev-simulator"))]
use arkhe_tee::derive_report_data;
#[cfg(any(test, feature = "local-dev-simulator"))]
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};

/// Relógio estritamente monotônico pertencente ao enclave evidencial.
///
/// Jamais aceita carimbos de tempo fornecidos pelo host operacional: cada
/// evento recebe `max(wall_clock_enclave, ultimo + 1)`.
#[derive(Debug)]
pub struct MonotonicEnclaveClock {
    last_timestamp: AtomicU64,
}

impl MonotonicEnclaveClock {
    /// Cria um novo relógio monotônico de enclave inicializado no instante atual.
    pub fn new() -> Self {
        let now = current_enclave_unix_secs();
        Self {
            last_timestamp: AtomicU64::new(now),
        }
    }

    /// Cria um relógio inicializado com um valor base específico (útil em testes).
    pub fn with_initial(initial: u64) -> Self {
        Self {
            last_timestamp: AtomicU64::new(initial),
        }
    }

    /// Emite o próximo carimbo estritamente crescente (`> 0` e `> anterior`).
    pub fn next_timestamp(&self) -> u64 {
        let wall = current_enclave_unix_secs();
        loop {
            let prev = self.last_timestamp.load(Ordering::SeqCst);
            let next = wall.max(prev.saturating_add(1)).max(1);
            if self
                .last_timestamp
                .compare_exchange(prev, next, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return next;
            }
        }
    }
}

impl Default for MonotonicEnclaveClock {
    fn default() -> Self {
        Self::new()
    }
}

fn current_enclave_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1)
        .max(1)
}

/// Contrato de assinatura em hardware/enclave TEE ou HSM.
///
/// A chave privada `ML-DSA-65` permanece selada dentro da implementação e não
/// existe método para exportá-la ou serializá-la para fora do enclave.
pub trait EnclaveSigner: Send + Sync {
    /// Plataforma de hardware que custodía a chave.
    fn platform(&self) -> TeePlatform;

    /// Chave pública `ML-DSA-65` em hexadecimal.
    fn public_key_hex(&self) -> &str;

    /// Evidência de atestação remota vinculando medição do enclave e chave pública.
    fn attestation(&self) -> TeeAttestationEvidence;

    /// Assina os bytes canônicos do checkpoint usando a chave `ML-DSA-65` selada.
    fn sign_checkpoint_bytes(&self, message: &[u8]) -> Result<String, EvidenceClientError>;
}

/// Implementação simulada em memória de [`EnclaveSigner`] mantendo a chave privada `ML-DSA-65`
/// encapsulada sem método de exportação, vinculada via `arkhe_tee::derive_report_data`.
///
/// Disponível exclusivamente em testes ou com a feature `local-dev-simulator`
/// (bloqueada em builds de produção por `compile_error!`).
#[cfg(any(test, feature = "local-dev-simulator"))]
pub struct SealedEnclaveSigner {
    platform: TeePlatform,
    enclave_measurement_hex: String,
    public_key_hex: String,
    /// Chave privada `ML-DSA-65` não exportável (nenhum getter público).
    secret_key: MlDsa65PrivateKey,
    attestation: TeeAttestationEvidence,
    attestation_root_public_key_hex: String,
}

#[cfg(any(test, feature = "local-dev-simulator"))]
impl SealedEnclaveSigner {
    /// Constrói um assinador selado a partir de uma chave privada `ML-DSA-65`
    /// e de uma chave raiz de atestação provisionadas externamente.
    pub fn from_provisioned_keys(
        platform: TeePlatform,
        enclave_measurement_hex: impl Into<String>,
        secret_key: MlDsa65PrivateKey,
        attestation_root_key: &SigningKey,
    ) -> Result<Self, EvidenceClientError> {
        let pk_bytes = secret_key.public_key().to_bytes();
        let public_key_hex = hex::encode(pk_bytes);

        let report_data = derive_report_data(&pk_bytes);
        let report_data_hex = hex::encode(report_data);
        let enclave_measurement_hex = enclave_measurement_hex.into();

        let att_msg = TeeAttestationEvidence::signing_bytes(
            platform,
            &enclave_measurement_hex,
            &report_data_hex,
        );
        let att_sig = attestation_root_key.sign(&att_msg);
        let attestation = TeeAttestationEvidence {
            platform,
            enclave_measurement_hex: enclave_measurement_hex.clone(),
            report_data_hex,
            attestation_chain_sig_hex: hex::encode(att_sig.to_bytes()),
        };

        Ok(Self {
            platform,
            enclave_measurement_hex,
            public_key_hex,
            secret_key,
            attestation,
            attestation_root_public_key_hex: hex::encode(
                attestation_root_key.verifying_key().to_bytes(),
            ),
        })
    }

    /// Gera uma nova identidade selada `ML-DSA-65` em memória apenas para desenvolvimento
    /// local e testes (`test` ou feature `local-dev-simulator`).
    #[cfg(any(test, feature = "local-dev-simulator"))]
    pub fn generate(
        platform: TeePlatform,
        enclave_measurement_hex: impl Into<String>,
        attestation_root_key: &SigningKey,
    ) -> Result<Self, EvidenceClientError> {
        let (_pk, sk) = generate_ml_dsa_65_keypair().map_err(|e| {
            EvidenceClientError::Crypto(format!("falha ao gerar par ML-DSA-65 no enclave: {e}"))
        })?;
        Self::from_provisioned_keys(platform, enclave_measurement_hex, sk, attestation_root_key)
    }

    /// Constrói a política [`PinnedEnclaveTrust`] correspondente a este enclave
    /// e ao conjunto de testemunhas confiáveis fornecido.
    pub fn pinned_trust(
        &self,
        trusted_witnesses: Vec<TrustedWitness>,
        witness_quorum_threshold: usize,
    ) -> PinnedEnclaveTrust {
        PinnedEnclaveTrust {
            expected_platform: self.platform,
            expected_measurement_hex: self.enclave_measurement_hex.clone(),
            attestation_root_public_key_hex: self.attestation_root_public_key_hex.clone(),
            pinned_public_key_hex: self.public_key_hex.clone(),
            trusted_witnesses,
            witness_quorum_threshold,
        }
    }

    /// Constrói um [`SignedCheckpoint`] pré-testemunhas assinado no enclave.
    pub fn sign_checkpoint(
        &self,
        tree_size: u64,
        mmr_root: &[u8; 32],
        latest_record_hash: &[u8; 32],
        timestamp: u64,
    ) -> Result<SignedCheckpoint, EvidenceClientError> {
        let msg =
            SignedCheckpoint::signing_bytes(tree_size, mmr_root, latest_record_hash, timestamp);
        let signature_hex = self.sign_checkpoint_bytes(&msg)?;
        Ok(SignedCheckpoint {
            tree_size,
            mmr_root_hex: hex::encode(mmr_root),
            latest_record_hash_hex: hex::encode(latest_record_hash),
            timestamp,
            public_key_hex: self.public_key_hex.clone(),
            signature_hex,
            attestation: self.attestation.clone(),
            witness_cosignatures: Vec::new(),
        })
    }
}

#[cfg(any(test, feature = "local-dev-simulator"))]
impl EnclaveSigner for SealedEnclaveSigner {
    fn platform(&self) -> TeePlatform {
        self.platform
    }

    fn public_key_hex(&self) -> &str {
        &self.public_key_hex
    }

    fn attestation(&self) -> TeeAttestationEvidence {
        self.attestation.clone()
    }

    fn sign_checkpoint_bytes(&self, message: &[u8]) -> Result<String, EvidenceClientError> {
        let sig = self.secret_key.sign(message, ML_DSA_65_CTX).map_err(|e| {
            EvidenceClientError::Crypto(format!(
                "falha na assinatura ML-DSA-65 dentro do enclave: {e}"
            ))
        })?;
        Ok(hex::encode(sig))
    }
}
