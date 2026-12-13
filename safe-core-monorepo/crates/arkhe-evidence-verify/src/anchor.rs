//! Rastreamento monotônico thread-safe do estado de âncora (`last_tree_size`,
//! `last_mmr_root`, `last_timestamp`) para detectar replay, rollback e equívoco
//! entre chamadas `append`, preservando suporte seguro a chamadas concorrentes.

use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;

use crate::mmr::{verify_consistency_proof_checked, MmrConsistencyProof};
use crate::receipt::VerifiedReceipt;
use crate::types::{decode_32, EvidenceVerifyError, SignedCheckpoint};

/// Instantâneo do último estado de âncora conhecido antes do envio de uma
/// requisição `append`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorSnapshot {
    /// Último `tree_size` verificado antes do envio da requisição.
    pub tree_size: u64,
    /// Último `mmr_root` verificado antes do envio da requisição.
    pub mmr_root: Option<[u8; 32]>,
    /// Último `timestamp` verificado antes do envio da requisição.
    pub timestamp: u64,
}

#[derive(Debug, Default)]
struct AnchorInner {
    last_tree_size: u64,
    last_mmr_root: Option<[u8; 32]>,
    last_timestamp: u64,
    seen_indices: HashSet<u64>,
    /// Mapa `tree_size -> (mmr_root, timestamp)` de todos os checkpoints verificados.
    observed_checkpoints: BTreeMap<u64, ([u8; 32], u64)>,
}

/// Estado interno mutável e thread-safe de âncora monotônica para clientes evidenciais.
///
/// Regras garantidas:
/// - **Replay / Rollback sequencial**: se uma chamada `append` iniciou após a
///   observação de `(tree_size, timestamp)` e o servidor devolver um checkpoint
///   com `tree_size <= snapshot.tree_size` ou `timestamp <= snapshot.timestamp`,
///   a resposta é rejeitada com [`EvidenceVerifyError::AnchorMismatch`].
/// - **Replay de índice**: duas chamadas `append` distintas nunca podem receber
///   o mesmo `record.index`.
/// - **Equívoco**: dois checkpoints com o mesmo `tree_size` e `mmr_root` ou
///   `timestamp` diferentes são rejeitados.
/// - **Concorrência segura**: chamadas `append` concorrentes capturam seu
///   [`AnchorSnapshot`] antes do RPC e podem retornar fora de ordem ou no mesmo
///   lote de group-commit sem falsos positivos de rollback, desde que a ordem
///   global `(tree_size, timestamp)` permaneça estritamente monotônica.
#[derive(Debug, Default)]
pub struct MonotonicAnchorState {
    inner: Mutex<AnchorInner>,
}

impl MonotonicAnchorState {
    /// Cria um novo estado de âncora monotônica vazio.
    pub fn new() -> Self {
        Self::default()
    }

    /// Captura o estado atual da âncora antes de iniciar uma chamada `append`.
    pub fn snapshot(&self) -> AnchorSnapshot {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        AnchorSnapshot {
            tree_size: guard.last_tree_size,
            mmr_root: guard.last_mmr_root,
            timestamp: guard.last_timestamp,
        }
    }

    /// Valida e registra um [`VerifiedReceipt`] em relação ao [`AnchorSnapshot`]
    /// capturado antes da chamada `append` e ao histórico monotônico já verificado.
    ///
    /// Quando `consistency_proof` é fornecida, verifica também a prova
    /// `AKG-MMR-v2` entre o tamanho anterior e o novo checkpoint.
    pub fn observe_receipt(
        &self,
        snapshot: AnchorSnapshot,
        receipt: &VerifiedReceipt,
        consistency_proof: Option<&MmrConsistencyProof>,
    ) -> Result<(), EvidenceVerifyError> {
        let cp = &receipt.checkpoint;
        let new_size = cp.tree_size;
        let new_ts = cp.timestamp;
        let new_root = decode_32(&cp.mmr_root_hex)?;

        // Um append emitido após `snapshot` DEVE produzir um checkpoint estritamente mais novo.
        if new_size <= snapshot.tree_size {
            return Err(EvidenceVerifyError::AnchorMismatch(format!(
                "replay ou rollback de checkpoint detectado: tree_size retornado ({new_size}) não avançou além do último conhecido ({})",
                snapshot.tree_size
            )));
        }
        if new_ts <= snapshot.timestamp {
            return Err(EvidenceVerifyError::AnchorMismatch(format!(
                "replay ou rollback de carimbo detectado: timestamp retornado ({new_ts}) não avançou além do último conhecido ({})",
                snapshot.timestamp
            )));
        }

        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        // Nenhuma duas chamadas append podem receber o mesmo record.index.
        if guard.seen_indices.contains(&receipt.record.index) {
            return Err(EvidenceVerifyError::AnchorMismatch(format!(
                "replay detectado: record.index {} já foi aceito anteriormente",
                receipt.record.index
            )));
        }

        validate_checkpoint_order(&guard.observed_checkpoints, new_size, new_root, new_ts)?;

        if let Some(proof) = consistency_proof {
            let old_root = guard
                .observed_checkpoints
                .get(&proof.old_size)
                .map(|(r, _)| *r)
                .or(if proof.old_size == snapshot.tree_size {
                    snapshot.mmr_root
                } else {
                    None
                })
                .ok_or_else(|| {
                    EvidenceVerifyError::AnchorMismatch(format!(
                        "raiz MMR anterior desconhecida para old_size={} na prova de consistência",
                        proof.old_size
                    ))
                })?;

            if proof.new_size != new_size {
                return Err(EvidenceVerifyError::AnchorMismatch(format!(
                    "prova de consistência aponta new_size={}, mas o checkpoint tem tree_size={new_size}",
                    proof.new_size
                )));
            }
            verify_consistency_proof_checked(&old_root, &new_root, proof).map_err(|e| {
                EvidenceVerifyError::AnchorMismatch(format!(
                    "prova de consistência MMR falhou ({} -> {}): {e}",
                    proof.old_size, proof.new_size
                ))
            })?;
        }

        guard.seen_indices.insert(receipt.record.index);
        guard
            .observed_checkpoints
            .entry(new_size)
            .or_insert((new_root, new_ts));

        if new_size > guard.last_tree_size {
            guard.last_tree_size = new_size;
            guard.last_mmr_root = Some(new_root);
            guard.last_timestamp = new_ts;
        }

        Ok(())
    }

    /// Valida monotonicidade de um [`SignedCheckpoint`] retornado por consultas
    /// somente leitura (como `latest_checkpoint`), rejeitando regressões e equívocos.
    pub fn observe_readonly_checkpoint(
        &self,
        checkpoint: &SignedCheckpoint,
    ) -> Result<(), EvidenceVerifyError> {
        let snapshot = self.snapshot();
        self.observe_readonly_checkpoint_with_snapshot(snapshot, checkpoint)
    }

    /// Valida monotonicidade de um [`SignedCheckpoint`] somente leitura relativo a
    /// um `snapshot` capturado antes do envio da requisição RPC, permitindo leituras
    /// concorrentes em voo com `append` sem falsos positivos de rollback.
    pub fn observe_readonly_checkpoint_with_snapshot(
        &self,
        snapshot: AnchorSnapshot,
        checkpoint: &SignedCheckpoint,
    ) -> Result<(), EvidenceVerifyError> {
        let new_size = checkpoint.tree_size;
        let new_ts = checkpoint.timestamp;
        let new_root = decode_32(&checkpoint.mmr_root_hex)?;

        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if new_size < snapshot.tree_size {
            return Err(EvidenceVerifyError::AnchorMismatch(format!(
                "rollback detectado em checkpoint: tree_size {new_size} < último observado {}",
                snapshot.tree_size
            )));
        }
        if new_ts < snapshot.timestamp {
            return Err(EvidenceVerifyError::AnchorMismatch(format!(
                "rollback de carimbo detectado em checkpoint: timestamp {new_ts} < último observado {}",
                snapshot.timestamp
            )));
        }

        validate_checkpoint_order(&guard.observed_checkpoints, new_size, new_root, new_ts)?;

        guard
            .observed_checkpoints
            .entry(new_size)
            .or_insert((new_root, new_ts));
        if new_size > guard.last_tree_size {
            guard.last_tree_size = new_size;
            guard.last_mmr_root = Some(new_root);
            guard.last_timestamp = new_ts;
        }

        Ok(())
    }
}

fn validate_checkpoint_order(
    observed: &BTreeMap<u64, ([u8; 32], u64)>,
    tree_size: u64,
    mmr_root: [u8; 32],
    timestamp: u64,
) -> Result<(), EvidenceVerifyError> {
    if let Some(&(existing_root, existing_ts)) = observed.get(&tree_size) {
        if existing_root != mmr_root || existing_ts != timestamp {
            return Err(EvidenceVerifyError::AnchorMismatch(format!(
                "equívoco detectado para tree_size={tree_size}: raiz MMR ou carimbo diverge do checkpoint já verificado"
            )));
        }
        return Ok(());
    }

    if let Some((&prev_size, &(_, prev_ts))) = observed.range(..tree_size).next_back() {
        if timestamp <= prev_ts {
            return Err(EvidenceVerifyError::AnchorMismatch(format!(
                "carimbo não monotônico: tree_size={tree_size} possui timestamp={timestamp} <= timestamp={prev_ts} de tree_size={prev_size}"
            )));
        }
    }

    if let Some((&next_size, &(_, next_ts))) = observed.range((tree_size + 1)..).next() {
        if timestamp >= next_ts {
            return Err(EvidenceVerifyError::AnchorMismatch(format!(
                "carimbo não monotônico: tree_size={tree_size} possui timestamp={timestamp} >= timestamp={next_ts} de tree_size={next_size}"
            )));
        }
    }

    Ok(())
}
