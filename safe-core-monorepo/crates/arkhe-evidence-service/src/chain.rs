//! Cadeia de registros de evidência exclusiva do serviço evidencial em enclave TEE.
//!
//! Este tipo **não** é reexportado por `arkhe-evidence-client` nem por `arkhe-evidence`,
//! garantindo que crates operacionais (`arkhe-agi`, `arkhe-web3-security`, `arkhe-wormgraph`)
//! não consigam instanciar nem manipular uma cadeia local em memória.

use arkhe_core::ArkheHash;
use arkhe_evidence_client::{ChainError, EvidenceRecord, GENESIS_HASH};
use tokio::sync::RwLock;

/// Cadeia append-only em memória mantida exclusivamente dentro do serviço evidencial.
#[derive(Debug, Default)]
pub struct EvidenceChain {
    records: RwLock<Vec<EvidenceRecord>>,
}

impl EvidenceChain {
    /// Cria uma cadeia vazia.
    pub fn new() -> Self {
        Self {
            records: RwLock::new(Vec::new()),
        }
    }

    /// Anexa um novo registro usando o carimbo monotônico emitido pelo enclave TEE.
    pub async fn append(&self, payload: Vec<u8>, enclave_timestamp: u64) -> EvidenceRecord {
        let mut guard = self.records.write().await;
        let index = guard.len() as u64;
        let prev_hash = guard.last().map(|r| r.hash).unwrap_or(GENESIS_HASH);
        let record = EvidenceRecord::build(index, payload, enclave_timestamp, prev_hash);
        guard.push(record.clone());
        record
    }

    /// Retorna todos os registros atuais.
    pub async fn records(&self) -> Vec<EvidenceRecord> {
        self.records.read().await.clone()
    }

    /// Retorna o registro no índice solicitado.
    pub async fn get(&self, index: u64) -> Option<EvidenceRecord> {
        self.records.read().await.get(index as usize).cloned()
    }

    /// Retorna o último `hash` da cadeia, ou [`GENESIS_HASH`] se vazia.
    pub async fn latest_hash(&self) -> ArkheHash {
        self.records
            .read()
            .await
            .last()
            .map(|r| r.hash)
            .unwrap_or(GENESIS_HASH)
    }

    /// Quantidade de registros na cadeia.
    pub async fn len(&self) -> usize {
        self.records.read().await.len()
    }

    /// Indica se a cadeia está vazia.
    pub async fn is_empty(&self) -> bool {
        self.records.read().await.is_empty()
    }

    /// Verifica a integridade completa da cadeia (encadeamento, hash de catálogo,
    /// `record_hash` aditivo e monotonicidade dos carimbos do enclave).
    pub async fn verify_chain(&self) -> Result<(), ChainError> {
        let guard = self.records.read().await;
        EvidenceRecord::verify_slice(&guard)
    }
}
