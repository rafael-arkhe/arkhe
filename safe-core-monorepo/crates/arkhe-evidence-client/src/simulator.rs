//! Simulador explícito de cliente remoto para desenvolvimento local e testes.
//!
//! Habilitado somente sob `#[cfg(any(test, feature = "local-dev-simulator"))]`
//! e proibido em builds de produção (`release`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use arkhe_core::ArkheHash;
use arkhe_pqc_core::{generate_ml_dsa_65_keypair, MlDsa65PrivateKey};
use async_trait::async_trait;
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
use tokio::sync::Mutex;

use crate::client::EvidentialClient;
use crate::mmr::{record_leaf_digest, Blake3Mmr, MmrConsistencyProof, PROFILE_ID};
use crate::types::{
    derive_enclave_report_data, EvidenceClientError, EvidenceRecord, EvidentialReceipt,
    PinnedEnclaveTrust, SignedCheckpoint, TeeAttestationEvidence, TeePlatform, TrustedWitness,
    VerifiedReceipt, WitnessCosignature, GENESIS_HASH, ML_DSA_65_CTX,
};

struct SimulatorState {
    records: Vec<EvidenceRecord>,
    mmr: Blake3Mmr,
    next_timestamp: u64,
    latest_checkpoint: Option<SignedCheckpoint>,
}

/// Simulador explícito em memória para desenvolvimento local e testes unitários.
/// Nunca compilado em builds de produção.
pub struct LocalDevSimulatorClient {
    state: Mutex<SimulatorState>,
    available: AtomicBool,
    signing_key: MlDsa65PrivateKey,
    attestation: TeeAttestationEvidence,
    witness_keys: Vec<(String, SigningKey)>,
    pinned_trust: PinnedEnclaveTrust,
}

impl LocalDevSimulatorClient {
    /// Cria um novo simulador local com chave `ML-DSA-65`, atestação simulada
    /// e quórum de 2 testemunhas simuladas.
    pub fn new() -> Self {
        let (pk, sk) = generate_ml_dsa_65_keypair().expect("simulated ML-DSA-65 keygen");
        let pk_bytes = pk.to_bytes();
        let pk_hex = hex::encode(pk_bytes);

        let report_data = derive_enclave_report_data(&pk_bytes);
        let report_data_hex = hex::encode(report_data);
        let vector = arkhe_tee::test_fixtures::shared_vectors::valid_intel_tdx_vector(report_data);
        let measurement_hex = vector.measurement.to_hex();
        let attestation = TeeAttestationEvidence {
            schema_version: arkhe_evidence_verify::TEE_ATTESTATION_SCHEMA_VERSION,
            platform: TeePlatform::IntelTdx,
            enclave_measurement_hex: measurement_hex.clone(),
            report_data_hex,
            attestation_chain_sig_hex: String::new(),
            tdx_quote_bytes: None,
            hardware_quote: Some(vector.hardware_quote),
            issued_at: Some(vector.evaluation_time_unix_secs),
        };

        let witness_keys = vec![
            (
                "sim-witness-1".to_string(),
                SigningKey::from_bytes(&[0x11; 32]),
            ),
            (
                "sim-witness-2".to_string(),
                SigningKey::from_bytes(&[0x22; 32]),
            ),
        ];
        let trusted_witnesses = witness_keys
            .iter()
            .map(|(id, wk)| TrustedWitness {
                witness_id: id.clone(),
                public_key_hex: hex::encode(wk.verifying_key().to_bytes()),
            })
            .collect();

        let pinned_trust = PinnedEnclaveTrust {
            expected_platform: TeePlatform::IntelTdx,
            expected_measurement_hex: measurement_hex,
            attestation_root_public_key_hex: String::new(),
            pinned_public_key_hex: pk_hex,
            trusted_witnesses,
            witness_quorum_threshold: 2,
            expected_rtmr_hex: None,
            tdx_pccs_url: None,
            tdx_collateral_cache_dir: None,
            tdx_collateral_ttl_secs: None,
            tdx_offline_cache_only: false,
            require_hardware_tdx_quote: true,
            pinned_vendor_root_certs_der_hex: vec![vector.pinned_root_cert_der_hex],
        };

        Self {
            state: Mutex::new(SimulatorState {
                records: Vec::new(),
                mmr: Blake3Mmr::new(),
                next_timestamp: 1_700_000_000,
                latest_checkpoint: None,
            }),
            available: AtomicBool::new(true),
            signing_key: sk,
            attestation,
            witness_keys,
            pinned_trust,
        }
    }

    /// Constrói um `Arc<dyn EvidentialClient>` apontando para um novo simulador local.
    pub fn new_arc() -> Arc<dyn EvidentialClient> {
        Arc::new(Self::new())
    }

    /// Retorna a política de confiança fixada correspondente a este simulador.
    pub fn pinned_trust(&self) -> &PinnedEnclaveTrust {
        &self.pinned_trust
    }

    /// Alterna disponibilidade do simulador para testar comportamento fail-closed.
    pub fn set_available(&self, available: bool) {
        self.available.store(available, Ordering::SeqCst);
    }

    fn ensure_available(&self) -> Result<(), EvidenceClientError> {
        if !self.available.load(Ordering::SeqCst) {
            return Err(EvidenceClientError::Unavailable(
                "simulador local marcado como indisponível".to_string(),
            ));
        }
        Ok(())
    }
}

impl Default for LocalDevSimulatorClient {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl EvidentialClient for LocalDevSimulatorClient {
    async fn append(&self, payload: Vec<u8>) -> Result<VerifiedReceipt, EvidenceClientError> {
        self.ensure_available()?;
        let expected_payload = payload.clone();
        let mut state = self.state.lock().await;
        let index = state.records.len() as u64;
        let prev_hash = state.records.last().map(|r| r.hash).unwrap_or(GENESIS_HASH);
        state.next_timestamp += 1;
        let timestamp = state.next_timestamp;
        let record = EvidenceRecord::build(index, payload, timestamp, prev_hash);

        let leaf_digest = record_leaf_digest(&record.mmr_leaf_bytes());
        state.mmr.push_leaf(leaf_digest);
        state.records.push(record.clone());

        let tree_size = state.mmr.len();
        let mmr_root = state.mmr.root();
        let inclusion_proof = state
            .mmr
            .inclusion_proof(index)
            .map_err(|e| EvidenceClientError::Crypto(format!("erro na prova de inclusão: {e}")))?;

        let msg = SignedCheckpoint::signing_bytes(tree_size, &mmr_root, &record.hash, timestamp);
        let sig = self
            .signing_key
            .sign(&msg, ML_DSA_65_CTX)
            .map_err(|e| EvidenceClientError::Crypto(format!("erro ML-DSA-65: {e}")))?;

        let att_digest = self.attestation.digest();
        let witness_msg = WitnessCosignature::signing_bytes(&msg, &att_digest);
        let witness_cosignatures = self
            .witness_keys
            .iter()
            .map(|(id, wk)| WitnessCosignature {
                witness_id: id.clone(),
                public_key_hex: hex::encode(wk.verifying_key().to_bytes()),
                signature_hex: hex::encode(wk.sign(&witness_msg).to_bytes()),
            })
            .collect();

        let checkpoint = SignedCheckpoint {
            tree_size,
            mmr_root_hex: hex::encode(mmr_root),
            latest_record_hash_hex: hex::encode(record.hash),
            timestamp,
            public_key_hex: self.pinned_trust.pinned_public_key_hex.clone(),
            signature_hex: hex::encode(sig),
            attestation: self.attestation.clone(),
            witness_cosignatures,
        };
        let receipt = EvidentialReceipt {
            record,
            tree_size,
            mmr_profile: PROFILE_ID.to_string(),
            mmr_root_hex: hex::encode(mmr_root),
            leaf_digest_hex: hex::encode(leaf_digest),
            inclusion_proof,
            checkpoint: checkpoint.clone(),
        };
        let verified = VerifiedReceipt::verify(receipt, &expected_payload, &self.pinned_trust)?;
        state.latest_checkpoint = Some(checkpoint);

        Ok(verified)
    }

    async fn len(&self) -> Result<usize, EvidenceClientError> {
        self.ensure_available()?;
        Ok(self.state.lock().await.records.len())
    }

    async fn record_at(&self, index: u64) -> Result<Option<EvidenceRecord>, EvidenceClientError> {
        self.ensure_available()?;
        Ok(self.state.lock().await.records.get(index as usize).cloned())
    }

    async fn all_records(&self) -> Result<Vec<EvidenceRecord>, EvidenceClientError> {
        self.ensure_available()?;
        Ok(self.state.lock().await.records.clone())
    }

    async fn latest_hash(&self) -> Result<ArkheHash, EvidenceClientError> {
        self.ensure_available()?;
        Ok(self
            .state
            .lock()
            .await
            .records
            .last()
            .map(|r| r.hash)
            .unwrap_or(GENESIS_HASH))
    }

    async fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidenceClientError> {
        self.ensure_available()?;
        Ok(self.state.lock().await.latest_checkpoint.clone())
    }

    async fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<MmrConsistencyProof, EvidenceClientError> {
        self.ensure_available()?;
        self.state
            .lock()
            .await
            .mmr
            .consistency_proof(first_size, second_size)
            .map_err(|e| {
                EvidenceClientError::Rejected(format!(
                    "não foi possível provar consistência {first_size} -> {second_size}: {e}"
                ))
            })
    }

    async fn public_key_hex(&self) -> Result<String, EvidenceClientError> {
        self.ensure_available()?;
        Ok(self.pinned_trust.pinned_public_key_hex.clone())
    }
}
