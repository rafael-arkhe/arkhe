//! Tipos de transporte RPC e erros do cliente evidencial remoto.
//!
//! Os tipos criptográficos, verificadores de checkpoint, recibo selado e âncora
//! são reexportados diretamente de [`arkhe_evidence_verify`].

pub use arkhe_evidence_verify::{
    derive_enclave_report_data, ChainError, EvidenceRecord, EvidenceVerifyError, EvidentialReceipt,
    PinnedEnclaveTrust, SignedCheckpoint, TdxAttestationVerification, TeeAttestationEvidence,
    TeePlatform, TrustedWitness, VerifiedReceipt, WitnessCosignature, ATTESTATION_CHAIN_DOMAIN,
    CHECKPOINT_DOMAIN, GENESIS_HASH, ML_DSA_65_CTX, RECORD_HASH_DOMAIN, REPORT_DATA_DOMAIN,
    WITNESS_COSIGN_DOMAIN,
};
use serde::{Deserialize, Serialize};

use crate::mmr::MmrConsistencyProof;

/// Erros retornados pelo cliente evidencial remoto e verificadores de checkpoint.
#[derive(Debug, thiserror::Error)]
pub enum EvidenceClientError {
    /// Serviço evidencial remoto inacessível ou desconectado.
    #[error("serviço evidencial indisponível: {0}")]
    Unavailable(String),
    /// Serviço evidencial rejeitou a operação.
    #[error("serviço evidencial rejeitou a requisição: {0}")]
    Rejected(String),
    /// Erro de E/S.
    #[error("erro de E/S no cliente evidencial: {0}")]
    Io(String),
    /// Erro de serialização.
    #[error("erro de serialização: {0}")]
    Serialization(String),
    /// Erro criptográfico ou chave pública não fixada.
    #[error("erro criptográfico: {0}")]
    Crypto(String),
    /// Divergência contra a âncora externa ou quórum de testemunhas.
    #[error("falha na verificação da âncora: {0}")]
    AnchorMismatch(String),
    /// Falha na verificação da cadeia de atestação de hardware TEE.
    #[error("falha na atestação de hardware TEE: {0}")]
    AttestationFailed(String),
    /// Quórum mínimo de testemunhas não atingido ou coassinatura inválida.
    #[error("falha no quórum de testemunhas: {0}")]
    WitnessQuorumFailed(String),
    /// Identidade SPIFFE divergente ou ausente no certificado mTLS.
    #[error("divergência de identidade SPIFFE: {0}")]
    SpiffeIdentityMismatch(String),
    /// Tempo limite de conexão ou RPC excedido.
    #[error("tempo limite excedido na comunicação evidencial: {0}")]
    Timeout(String),
    /// Falha de integridade na cadeia de registros.
    #[error("falha na verificação da cadeia de evidências: {0}")]
    Chain(#[from] ChainError),
}

impl From<EvidenceVerifyError> for EvidenceClientError {
    fn from(err: EvidenceVerifyError) -> Self {
        match err {
            EvidenceVerifyError::Crypto(m) => Self::Crypto(m),
            EvidenceVerifyError::AnchorMismatch(m) => Self::AnchorMismatch(m),
            EvidenceVerifyError::AttestationFailed(m) => Self::AttestationFailed(m),
            EvidenceVerifyError::WitnessQuorumFailed(m) => Self::WitnessQuorumFailed(m),
            EvidenceVerifyError::SpiffeIdentityMismatch(m) => Self::SpiffeIdentityMismatch(m),
            EvidenceVerifyError::Chain(c) => Self::Chain(c),
        }
    }
}

/// Requisição RPC enviada pelo cliente mTLS ao serviço evidencial remoto.
#[derive(Debug, Serialize, Deserialize)]
pub enum DaemonRequest {
    /// Anexa `payload` recebendo carimbo monotônico emitido pelo enclave TEE.
    Append {
        /// Bytes opacos a registrar.
        payload: Vec<u8>,
    },
    /// Consulta a quantidade de registros.
    Len,
    /// Consulta um registro pelo índice.
    RecordAt {
        /// Índice do registro.
        index: u64,
    },
    /// Retorna todos os registros.
    AllRecords,
    /// Retorna o último hash da cadeia.
    LatestHash,
    /// Retorna o último checkpoint assinado e coassinado.
    LatestCheckpoint,
    /// Gera prova de consistência MMR entre `first_size` e `second_size`.
    ConsistencyProof {
        /// Tamanho anterior da árvore.
        first_size: u64,
        /// Tamanho posterior da árvore.
        second_size: u64,
    },
    /// Retorna a chave pública `ML-DSA-65` do enclave.
    PublicKeyHex,
}

/// Resposta RPC emitida pelo serviço evidencial remoto.
#[derive(Debug, Serialize, Deserialize)]
pub enum DaemonResponse {
    /// Recibo de anexação confirmado pelo enclave e pelo quórum de testemunhas.
    Receipt(Box<EvidentialReceipt>),
    /// Quantidade de registros.
    Len(usize),
    /// Registro opcional por índice.
    Record(Option<EvidenceRecord>),
    /// Lista completa de registros.
    Records(Vec<EvidenceRecord>),
    /// Hash em hexadecimal.
    Hash(String),
    /// Último checkpoint opcional.
    Checkpoint(Option<SignedCheckpoint>),
    /// Prova de consistência MMR.
    ConsistencyProof(MmrConsistencyProof),
    /// Chave pública `ML-DSA-65` em hexadecimal.
    PublicKeyHex(String),
    /// Erro de execução no serviço.
    Err(String),
}

/// Verifica uma sequência de [`EvidenceRecord`]s contra um [`SignedCheckpoint`]
/// ancorado e validado via [`PinnedEnclaveTrust`].
pub fn verify_records_against_anchor(
    records: &[EvidenceRecord],
    anchored: &SignedCheckpoint,
    trust: &PinnedEnclaveTrust,
    consistency_proof: Option<&MmrConsistencyProof>,
) -> Result<(), EvidenceClientError> {
    arkhe_evidence_verify::verify_records_against_anchor(
        records,
        anchored,
        trust,
        consistency_proof,
    )
    .map_err(Into::into)
}

/// Decodifica uma string hexadecimal de exatamente 32 bytes.
pub fn decode_32(hex_str: &str) -> Result<[u8; 32], EvidenceClientError> {
    arkhe_evidence_verify::decode_32(hex_str).map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::EvidentialClient;
    use crate::mmr::record_leaf_digest;
    use crate::simulator::LocalDevSimulatorClient;

    #[tokio::test]
    async fn receipt_verify_accepts_valid_and_rejects_every_tampered_field() {
        let sim = LocalDevSimulatorClient::new();
        let trust = sim.pinned_trust().clone();
        let payload = b"intent-payload-canonical-v1".to_vec();
        let valid = sim
            .append(payload.clone())
            .await
            .expect("append 1")
            .into_inner();
        VerifiedReceipt::verify(valid.clone(), &payload, &trust).expect("valid receipt");

        // 1. Payload divergente do submetido
        assert!(matches!(
            VerifiedReceipt::verify(valid.clone(), b"other-payload", &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));

        // 2. Mutação em record.payload
        let mut tampered = valid.clone();
        tampered.record.payload.push(0xFF);
        let tampered_payload = tampered.record.payload.clone();
        assert!(matches!(
            VerifiedReceipt::verify(tampered, &tampered_payload, &trust),
            Err(EvidenceVerifyError::Chain(_))
        ));

        // 3. Mutação em record.hash
        let mut tampered = valid.clone();
        tampered.record.hash[0] ^= 0x01;
        assert!(matches!(
            VerifiedReceipt::verify(tampered, &payload, &trust),
            Err(EvidenceVerifyError::Chain(_))
        ));

        // 4. Mutação em record.record_hash
        let mut tampered = valid.clone();
        tampered.record.record_hash[0] ^= 0x01;
        assert!(matches!(
            VerifiedReceipt::verify(tampered, &payload, &trust),
            Err(EvidenceVerifyError::Chain(_))
        ));

        // 5. Mutação em tree_size
        let mut tampered = valid.clone();
        tampered.tree_size += 1;
        assert!(matches!(
            VerifiedReceipt::verify(tampered, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));

        // 6. Mutação em mmr_root_hex
        let mut tampered = valid.clone();
        tampered.mmr_root_hex = hex::encode([0xAAu8; 32]);
        assert!(matches!(
            VerifiedReceipt::verify(tampered, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));

        // 7. Mutação em mmr_profile
        let mut tampered = valid.clone();
        tampered.mmr_profile = "AKG-MMR-v1".to_string();
        assert!(matches!(
            VerifiedReceipt::verify(tampered, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));

        // 8. Mutação em leaf_digest_hex
        let mut tampered = valid.clone();
        tampered.leaf_digest_hex = hex::encode([0xBBu8; 32]);
        assert!(matches!(
            VerifiedReceipt::verify(tampered, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));

        // 9. Mutação em inclusion_proof
        let mut tampered = valid.clone();
        tampered.inclusion_proof.leaf_index = 99;
        assert!(matches!(
            VerifiedReceipt::verify(tampered, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));

        // 10. Registro forjado autoconsistente pareado com checkpoint reaproveitado
        let second_payload = b"second-valid-payload".to_vec();
        let second = sim
            .append(second_payload.clone())
            .await
            .expect("append 2")
            .into_inner();
        let forged_payload = b"forged-payload".to_vec();
        let forged_record = EvidenceRecord::build(
            second.record.index,
            forged_payload.clone(),
            second.record.timestamp,
            second.record.prev_hash,
        );
        let mut replayed = second.clone();
        replayed.record = forged_record;
        replayed.leaf_digest_hex =
            hex::encode(record_leaf_digest(&replayed.record.mmr_leaf_bytes()));
        assert!(matches!(
            VerifiedReceipt::verify(replayed, &forged_payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));
    }
}
