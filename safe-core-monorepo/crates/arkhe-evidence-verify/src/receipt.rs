//! Invólucro selado [`VerifiedReceipt`] garantindo em tempo de compilação que
//! todo recibo evidencial passou por verificação criptográfica completa.

use std::ops::Deref;

use subtle::ConstantTimeEq;

use crate::mmr::{record_leaf_digest, verify_inclusion_proof_checked, PROFILE_ID};
use crate::types::{decode_32, EvidenceVerifyError, EvidentialReceipt, PinnedEnclaveTrust};

/// Recibo evidencial criptograficamente verificado e selado.
///
/// O campo interno é privado e o tipo **não** implementa `Deserialize`: o único
/// construtor público é [`VerifiedReceipt::verify`], impedindo que recibos não
/// verificados cruzem fronteiras de estágio em tempo de compilação.
///
/// ```compile_fail
/// use arkhe_evidence_verify::{EvidentialReceipt, VerifiedReceipt};
///
/// fn executar_com_recibo(_recibo: &VerifiedReceipt) {}
///
/// fn tentativa_invalida(bruto: &EvidentialReceipt) {
///     // Não compila: `EvidentialReceipt` bruto não pode ser passado como `&VerifiedReceipt`.
///     executar_com_recibo(bruto);
/// }
/// ```
///
/// ```compile_fail
/// use arkhe_evidence_verify::VerifiedReceipt;
///
/// fn desserializar_sem_verificar(json: &str) -> Result<VerifiedReceipt, serde_json::Error> {
///     // Não compila: `VerifiedReceipt` não implementa `serde::Deserialize`.
///     serde_json::from_str(json)
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReceipt {
    receipt: EvidentialReceipt,
}

impl VerifiedReceipt {
    /// Único construtor de [`VerifiedReceipt`].
    ///
    /// Executa todas as verificações criptográficas obrigatórias:
    /// 1. Verificação fixada do [`SignedCheckpoint`](crate::SignedCheckpoint)
    ///    (atestação TEE, chave `ML-DSA-65` fixada e quórum de testemunhas).
    /// 2. Carimbo de tempo positivo emitido pelo enclave.
    /// 3. Igualdade exata entre `receipt.record.payload` e `expected_payload`.
    /// 4. Integridade de `record.hash` e `record.record_hash` em tempo constante.
    /// 5. Consistência estrutural entre o recibo, o registro e o checkpoint
    ///    (`tree_size`, `mmr_root_hex`, `mmr_profile`, índices e carimbos).
    /// 6. Verificação da folha canônica e da prova de inclusão `AKG-MMR-v2` via
    ///    [`verify_inclusion_proof_checked`].
    pub fn verify(
        receipt: EvidentialReceipt,
        expected_payload: &[u8],
        trust: &PinnedEnclaveTrust,
    ) -> Result<Self, EvidenceVerifyError> {
        // 1. Verifica atestação de hardware, assinatura ML-DSA-65 fixada e quórum.
        receipt.checkpoint.verify_pinned(trust)?;
        Self::verify_body(receipt, expected_payload)
    }

    /// Versão assíncrona de [`Self::verify`], utilizando
    /// [`SignedCheckpoint::verify_pinned_async`](crate::SignedCheckpoint::verify_pinned_async)
    /// para verificação Intel TDX DCAP sem criar runtimes Tokio aninhados.
    pub async fn verify_async(
        receipt: EvidentialReceipt,
        expected_payload: &[u8],
        trust: &PinnedEnclaveTrust,
    ) -> Result<Self, EvidenceVerifyError> {
        // 1. Verifica atestação de hardware (incluindo DCAP TDX assíncrono), ML-DSA-65 e quórum.
        receipt.checkpoint.verify_pinned_async(trust).await?;
        Self::verify_body(receipt, expected_payload)
    }

    fn verify_body(
        receipt: EvidentialReceipt,
        expected_payload: &[u8],
    ) -> Result<Self, EvidenceVerifyError> {
        // 2. Carimbo de tempo do registro deve ser estritamente positivo.
        if receipt.record.timestamp == 0 {
            return Err(EvidenceVerifyError::Crypto(
                "enclave retornou carimbo de tempo nulo no registro".to_string(),
            ));
        }

        // 3. Vínculo exato de payload.
        if receipt.record.payload != expected_payload {
            return Err(EvidenceVerifyError::AnchorMismatch(
                "payload do recibo diverge do payload enviado na requisição".to_string(),
            ));
        }

        // 4. Integridade de hashes do registro.
        receipt.record.verify_hashes()?;

        // 5. Consistência entre recibo, registro e checkpoint.
        if receipt.tree_size == 0 {
            return Err(EvidenceVerifyError::AnchorMismatch(
                "tree_size do recibo não pode ser zero".to_string(),
            ));
        }
        if receipt.tree_size != receipt.checkpoint.tree_size {
            return Err(EvidenceVerifyError::AnchorMismatch(format!(
                "tree_size do recibo ({}) diverge do checkpoint ({})",
                receipt.tree_size, receipt.checkpoint.tree_size
            )));
        }
        if receipt.mmr_root_hex != receipt.checkpoint.mmr_root_hex {
            return Err(EvidenceVerifyError::AnchorMismatch(
                "mmr_root_hex do recibo diverge do checkpoint".to_string(),
            ));
        }
        if receipt.mmr_profile != PROFILE_ID {
            return Err(EvidenceVerifyError::AnchorMismatch(format!(
                "perfil MMR do recibo inválido: esperado `{PROFILE_ID}`, obtido `{}`",
                receipt.mmr_profile
            )));
        }
        if receipt.record.index >= receipt.tree_size {
            return Err(EvidenceVerifyError::AnchorMismatch(format!(
                "índice do registro ({}) fora do tree_size do checkpoint ({})",
                receipt.record.index, receipt.tree_size
            )));
        }
        if receipt.record.timestamp > receipt.checkpoint.timestamp {
            return Err(EvidenceVerifyError::AnchorMismatch(format!(
                "carimbo do registro ({}) excede o carimbo do checkpoint ({})",
                receipt.record.timestamp, receipt.checkpoint.timestamp
            )));
        }
        if receipt.record.index + 1 == receipt.checkpoint.tree_size {
            let latest_hash = decode_32(&receipt.checkpoint.latest_record_hash_hex)?;
            if !bool::from(latest_hash.ct_eq(&receipt.record.hash)) {
                return Err(EvidenceVerifyError::AnchorMismatch(
                    "hash do último registro diverge de checkpoint.latest_record_hash_hex"
                        .to_string(),
                ));
            }
            if receipt.record.timestamp != receipt.checkpoint.timestamp {
                return Err(EvidenceVerifyError::AnchorMismatch(
                    "carimbo do último registro diverge do carimbo do checkpoint".to_string(),
                ));
            }
        }

        // 6. Digest da folha e prova de inclusão AKG-MMR-v2 contra a raiz do checkpoint.
        let expected_leaf_digest = record_leaf_digest(&receipt.record.mmr_leaf_bytes());
        let declared_leaf_digest = decode_32(&receipt.leaf_digest_hex).map_err(|e| {
            EvidenceVerifyError::AnchorMismatch(format!("leaf_digest_hex inválido no recibo: {e}"))
        })?;
        if !bool::from(expected_leaf_digest.ct_eq(&declared_leaf_digest)) {
            return Err(EvidenceVerifyError::AnchorMismatch(
                "leaf_digest_hex do recibo diverge do digest canônico da folha do registro"
                    .to_string(),
            ));
        }

        if receipt.inclusion_proof.leaf_index != receipt.record.index
            || receipt.inclusion_proof.total_leaves != receipt.tree_size
        {
            return Err(EvidenceVerifyError::AnchorMismatch(format!(
                "metadados da prova de inclusão (leaf_index={}, total_leaves={}) divergem do recibo (index={}, tree_size={})",
                receipt.inclusion_proof.leaf_index,
                receipt.inclusion_proof.total_leaves,
                receipt.record.index,
                receipt.tree_size
            )));
        }

        let mmr_root = decode_32(&receipt.checkpoint.mmr_root_hex)?;
        verify_inclusion_proof_checked(&expected_leaf_digest, &receipt.inclusion_proof, &mmr_root)
            .map_err(|e| {
                EvidenceVerifyError::AnchorMismatch(format!(
                    "prova de inclusão AKG-MMR-v2 inválida contra a raiz do checkpoint: {e}"
                ))
            })?;

        Ok(Self { receipt })
    }

    /// Retorna referência somente leitura ao [`EvidentialReceipt`] verificado.
    pub fn receipt(&self) -> &EvidentialReceipt {
        &self.receipt
    }

    /// Consome o invólucro selado e devolve o [`EvidentialReceipt`] interno.
    pub fn into_inner(self) -> EvidentialReceipt {
        self.receipt
    }
}

impl Deref for VerifiedReceipt {
    type Target = EvidentialReceipt;

    fn deref(&self) -> &Self::Target {
        &self.receipt
    }
}
