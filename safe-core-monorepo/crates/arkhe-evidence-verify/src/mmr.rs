//! Acumulador Merkle Mountain Range (MMR) `AKG-MMR-v2` compartilhado.
//!
//! Delega integralmente a implementação criptográfica (`BLAKE3`, separadores
//! `0x00`/`0x01`/`0x02`, `total_leaves` em `u64` little-endian, bagging da
//! direita para a esquerda e raiz vazia `BLAKE3("")`) ao crate canônico
//! [`arkhe_mmr`].

#![allow(missing_docs)]

pub use arkhe_mmr::{
    bag_hash, bag_peaks, empty_root, leaf_hash, mountain_layout, node_hash,
    verify_consistency_proof, verify_consistency_proof_checked, verify_inclusion_proof,
    verify_inclusion_proof_bytes_checked, verify_inclusion_proof_checked, ConsistencyProof,
    InclusionProof, Mmr, MmrBatchDelta, MmrBatchOverlay, MmrCheckpoint, MmrError,
    PersistentHashVec, MAX_CONSISTENCY_PROOF_VECTOR_LEN, MAX_INCLUSION_PROOF_HASHES,
    PROFILE_DIGEST_HEX, PROFILE_ID, PROFILE_VERSION,
};

pub const BLAKE3_LEN: usize = 32;

/// Alias tipado para provas de consistência `AKG-MMR-v2`.
pub type MmrConsistencyProof = ConsistencyProof;

/// Alias tipado para provas de inclusão `AKG-MMR-v2`.
pub type MmrInclusionProof = InclusionProof;

/// Deriva o digest canônico de 32 bytes de um registro evidencial antes de
/// inseri-lo como folha `AKG-MMR-v2` (`LeafHash = BLAKE3(0x00 || digest)`).
pub fn record_leaf_digest(leaf_bytes: &[u8]) -> [u8; BLAKE3_LEN] {
    *blake3::hash(leaf_bytes).as_bytes()
}

/// Ponto de restauração leve O(1) para [`Blake3Mmr`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blake3MmrCheckpoint {
    inner: MmrCheckpoint,
    leaves: PersistentHashVec,
}

impl Blake3MmrCheckpoint {
    /// Retorna o número de folhas capturado neste ponto de restauração.
    pub fn leaf_count(&self) -> u64 {
        self.inner.leaf_count()
    }
}

/// Acumulador append-only `AKG-MMR-v2` apoiado no crate canônico [`arkhe_mmr::Mmr`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Blake3Mmr {
    inner: Mmr,
    leaves: PersistentHashVec,
}

impl Blake3Mmr {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> u64 {
        self.inner.leaf_count()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Captura um ponto de restauração leve O(1) sem clonar nós ou folhas históricas.
    pub fn checkpoint(&self) -> Blake3MmrCheckpoint {
        Blake3MmrCheckpoint {
            inner: self.inner.checkpoint(),
            leaves: self.leaves.clone(),
        }
    }

    /// Reverte o acumulador para um [`Blake3MmrCheckpoint`] anterior em O(1),
    /// restaurando tanto `inner` quanto o vetor persistente `leaves`.
    pub fn rollback(&mut self, checkpoint: Blake3MmrCheckpoint) {
        self.inner.rollback(checkpoint.inner);
        self.leaves = checkpoint.leaves;
    }

    /// Compromete os bytes canônicos de um registro evidencial como uma folha
    /// de 32 bytes (`BLAKE3(leaf_bytes)`) no MMR `AKG-MMR-v2`.
    pub fn push(&mut self, leaf_bytes: &[u8]) -> u64 {
        let digest = record_leaf_digest(leaf_bytes);
        self.push_leaf(digest)
    }

    /// Insere diretamente uma folha de 32 bytes no MMR `AKG-MMR-v2`.
    pub fn push_leaf(&mut self, leaf: [u8; BLAKE3_LEN]) -> u64 {
        self.leaves.push(leaf);
        self.inner.append(leaf)
    }

    /// Retorna os picos das montanhas (esquerda para a direita) no tamanho `size`.
    pub fn peaks_at(&self, size: u64) -> Vec<[u8; BLAKE3_LEN]> {
        self.inner
            .peaks_at(size)
            .expect("tamanho de prefixo MMR fora dos limites")
    }

    /// Retorna a raiz `AKG-MMR-v2` atual.
    pub fn root(&self) -> [u8; BLAKE3_LEN] {
        self.inner.root()
    }

    /// Retorna a raiz `AKG-MMR-v2` para o prefixo de tamanho `size`.
    pub fn root_at(&self, size: u64) -> [u8; BLAKE3_LEN] {
        self.inner
            .root_at(size)
            .expect("tamanho de prefixo MMR fora dos limites")
    }

    /// Gera uma prova de inclusão `AKG-MMR-v2` O(log N) para `leaf_index`.
    pub fn inclusion_proof(&self, leaf_index: u64) -> Result<InclusionProof, MmrError> {
        let idx = usize::try_from(leaf_index).map_err(|_| MmrError::IndexOutOfBounds {
            index: leaf_index,
            len: self.len(),
        })?;
        self.inner.generate_proof(idx)
    }

    /// Inicia um overlay especulativo somente leitura sobre este [`Blake3Mmr`]
    /// para computar raízes e provas de inclusão em lote sem clonar os nós existentes.
    pub fn begin_batch(&self) -> Blake3MmrBatch<'_> {
        Blake3MmrBatch {
            overlay: self.inner.batch_overlay(),
            leaf_digests: Vec::new(),
        }
    }

    /// Aplica um [`Blake3MmrDelta`] pré-computado em tempo `O(B)` sem recalcular
    /// hashes BLAKE3, estendendo `inner` e `leaves` atomicamente em caso de sucesso.
    pub fn apply_delta(&mut self, delta: Blake3MmrDelta) -> Result<(), MmrError> {
        self.inner.apply_delta(delta.inner_delta)?;
        self.leaves.extend_from_slice(&delta.leaf_digests);
        Ok(())
    }

    /// Gera uma prova de consistência M-para-N `AKG-MMR-v2` entre `first_size` e `second_size`.
    pub fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<ConsistencyProof, MmrError> {
        self.inner
            .generate_consistency_proof_between(first_size, second_size)
    }
}

/// Verifica uma prova de inclusão `AKG-MMR-v2` para `leaf` contra `expected_root`.
pub fn verify_mmr_inclusion(
    leaf: &[u8; BLAKE3_LEN],
    proof: &InclusionProof,
    expected_root: &[u8; BLAKE3_LEN],
) -> bool {
    verify_inclusion_proof(leaf, proof, expected_root)
}

/// Verifica uma prova de consistência `AKG-MMR-v2` entre `old_root` e `new_root`.
pub fn verify_mmr_consistency(
    old_root: &[u8; BLAKE3_LEN],
    new_root: &[u8; BLAKE3_LEN],
    proof: &ConsistencyProof,
) -> bool {
    verify_consistency_proof(old_root, new_root, proof)
}

/// Delta pré-computado de um lote append-only para [`Blake3Mmr::apply_delta`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blake3MmrDelta {
    inner_delta: MmrBatchDelta,
    leaf_digests: Vec<[u8; BLAKE3_LEN]>,
}

impl Blake3MmrDelta {
    /// Retorna a contagem de nós base esperada no MMR subjacente ao aplicar este delta.
    pub fn base_nodes_len(&self) -> usize {
        self.inner_delta.base_nodes_len()
    }

    /// Retorna o número de novos nós pós-ordem presentes neste delta.
    pub fn delta_nodes_len(&self) -> usize {
        self.inner_delta.delta_nodes_len()
    }

    /// Retorna o número de folhas adicionadas neste lote.
    pub fn batch_len(&self) -> usize {
        self.leaf_digests.len()
    }

    /// Retorna o tamanho total resultante da árvore após aplicar este delta.
    pub fn tree_size(&self) -> u64 {
        self.inner_delta.leaf_count()
    }
}

/// Overlay especulativo somente leitura sobre [`Blake3Mmr`] para cálculo de lote
/// sem clonar o vetor histórico de nós nem o vetor de folhas.
#[derive(Debug)]
pub struct Blake3MmrBatch<'a> {
    overlay: MmrBatchOverlay<'a>,
    leaf_digests: Vec<[u8; BLAKE3_LEN]>,
}

impl<'a> Blake3MmrBatch<'a> {
    /// Retorna o número especulativo de folhas na árvore.
    pub fn len(&self) -> u64 {
        self.overlay.leaf_count()
    }

    /// Retorna `true` se o overlay especulativo não contiver folhas.
    pub fn is_empty(&self) -> bool {
        self.overlay.is_empty()
    }

    /// Compromete os bytes canônicos de um registro como folha de 32 bytes no overlay.
    pub fn push(&mut self, leaf_bytes: &[u8]) -> u64 {
        let digest = record_leaf_digest(leaf_bytes);
        self.push_leaf(digest)
    }

    /// Insere diretamente uma folha de 32 bytes no overlay especulativo.
    pub fn push_leaf(&mut self, leaf: [u8; BLAKE3_LEN]) -> u64 {
        self.leaf_digests.push(leaf);
        self.overlay.append(leaf)
    }

    /// Retorna a raiz `AKG-MMR-v2` especulativa atual.
    pub fn root(&self) -> [u8; BLAKE3_LEN] {
        self.overlay.root()
    }

    /// Gera uma prova de inclusão `AKG-MMR-v2` O(log N) para `leaf_index` no overlay.
    pub fn inclusion_proof(&self, leaf_index: u64) -> Result<InclusionProof, MmrError> {
        let idx = usize::try_from(leaf_index).map_err(|_| MmrError::IndexOutOfBounds {
            index: leaf_index,
            len: self.len(),
        })?;
        self.overlay.generate_proof(idx)
    }

    /// Consome o overlay e produz o [`Blake3MmrDelta`] pronto para confirmação em `O(B)`.
    pub fn into_delta(self) -> Blake3MmrDelta {
        Blake3MmrDelta {
            inner_delta: self.overlay.into_delta(),
            leaf_digests: self.leaf_digests,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake3_mmr_persistent_snapshot_clone_isolates_speculative_batch() {
        let mut direct = Blake3Mmr::new();
        let mut base = Blake3Mmr::new();

        for i in 0..17u64 {
            let bytes = format!("base-record-{i}");
            assert_eq!(direct.push(bytes.as_bytes()), base.push(bytes.as_bytes()));
        }

        let initial_size = base.len();
        let initial_root = base.root();

        let batch_items: Vec<[u8; 32]> = (0..13u64)
            .map(|j| record_leaf_digest(format!("batch-record-{j}").as_bytes()))
            .collect();

        let mut via_delta = base.clone();
        let mut overlay = via_delta.begin_batch();
        let mut speculative = base.clone();
        for &digest in &batch_items {
            let direct_idx = direct.push_leaf(digest);
            assert_eq!(speculative.push_leaf(digest), direct_idx);
            assert_eq!(overlay.push_leaf(digest), direct_idx);
        }

        // O snapshot base permanece inalterado enquanto o lote especulativo diverge.
        assert_eq!(base.len(), initial_size);
        assert_eq!(base.root(), initial_root);
        assert_eq!(base.leaves.len(), initial_size as usize);

        assert_eq!(speculative.len(), direct.len());
        assert_eq!(speculative.root(), direct.root());
        assert_eq!(speculative.root_at(initial_size), initial_root);

        for idx in 0..direct.len() {
            assert_eq!(
                speculative.inclusion_proof(idx).unwrap(),
                direct.inclusion_proof(idx).unwrap()
            );
        }

        let delta = overlay.into_delta();
        assert_eq!(delta.batch_len(), batch_items.len());
        assert_eq!(delta.tree_size(), direct.len());

        via_delta.apply_delta(delta).unwrap();
        assert_eq!(via_delta.len(), direct.len());
        assert_eq!(via_delta.root(), direct.root());
        assert_eq!(via_delta.root_at(initial_size), initial_root);
        assert_eq!(
            via_delta
                .consistency_proof(initial_size, via_delta.len())
                .unwrap(),
            direct
                .consistency_proof(initial_size, direct.len())
                .unwrap()
        );
    }

    #[test]
    fn blake3_mmr_apply_delta_rejects_stale_delta_without_mutating_leaves() {
        let mut mmr = Blake3Mmr::new();
        mmr.push(b"leaf-0");
        mmr.push(b"leaf-1");

        let mut overlay = mmr.begin_batch();
        overlay.push(b"speculative-2");
        let delta = overlay.into_delta();

        mmr.push(b"concurrent-2");
        let len_before = mmr.len();
        let root_before = mmr.root();

        let err = mmr.apply_delta(delta).unwrap_err();
        assert!(matches!(err, MmrError::StaleDelta { .. }));
        assert_eq!(mmr.len(), len_before);
        assert_eq!(mmr.root(), root_before);
        assert_eq!(mmr.leaves.len(), len_before as usize);
    }

    #[test]
    fn blake3_mmr_checkpoint_and_rollback_match_fresh_mmr() {
        let digests: Vec<[u8; BLAKE3_LEN]> = (0..64usize)
            .map(|i| record_leaf_digest(format!("record-{i}").as_bytes()))
            .collect();
        for &base_len in &[0usize, 1, 3, 4, 7, 8, 15, 16, 31, 32] {
            let mut mmr = Blake3Mmr::new();
            let mut fresh = Blake3Mmr::new();
            for &d in &digests[..base_len] {
                mmr.push_leaf(d);
                fresh.push_leaf(d);
            }

            let cp = mmr.checkpoint();
            assert_eq!(cp.leaf_count(), base_len as u64);

            for &d in &digests[base_len..base_len + 17] {
                mmr.push_leaf(d);
            }
            assert_eq!(mmr.len(), (base_len + 17) as u64);
            assert_eq!(mmr.leaves.len(), base_len + 17);

            mmr.rollback(cp);
            assert_eq!(mmr, fresh);
            assert_eq!(mmr.len(), fresh.len());
            assert_eq!(mmr.leaves.len(), base_len);
            assert_eq!(mmr.root(), fresh.root());

            for size in 0..=base_len as u64 {
                assert_eq!(mmr.peaks_at(size), fresh.peaks_at(size));
                assert_eq!(mmr.root_at(size), fresh.root_at(size));
            }
            if base_len >= 2 {
                let mid = (base_len / 2) as u64;
                let cp_mmr = mmr.consistency_proof(mid, base_len as u64).unwrap();
                let cp_fresh = fresh.consistency_proof(mid, base_len as u64).unwrap();
                assert_eq!(cp_mmr, cp_fresh);
                assert!(verify_mmr_consistency(
                    &mmr.root_at(mid),
                    &mmr.root(),
                    &cp_mmr
                ));
            }

            let extra = &digests[base_len + 5..base_len + 15];
            for &d in extra {
                mmr.push_leaf(d);
                fresh.push_leaf(d);
            }
            assert_eq!(mmr, fresh);
            assert_eq!(mmr.root(), fresh.root());
            let new_len = mmr.len();
            let proof = mmr.consistency_proof(base_len as u64, new_len).unwrap();
            let expected_proof = fresh.consistency_proof(base_len as u64, new_len).unwrap();
            assert_eq!(proof, expected_proof);
            assert!(verify_mmr_consistency(
                &mmr.root_at(base_len as u64),
                &mmr.root(),
                &proof
            ));
        }
    }

    #[test]
    #[ignore = "benchmark manual antes/depois em 10k e 50k registros"]
    fn bench_overlay_vs_double_clone_10k_and_50k() {
        use std::time::Instant;

        const BATCH_SIZE: usize = 64;
        const ITERS: usize = 50;

        for &base_n in &[10_000usize, 50_000usize] {
            let mut base = Blake3Mmr::new();
            for i in 0..base_n {
                base.push_leaf(*blake3::hash(&(i as u64).to_le_bytes()).as_bytes());
            }

            let batch: Vec<[u8; 32]> = (0..BATCH_SIZE)
                .map(|j| *blake3::hash(&((base_n + j) as u64).to_le_bytes()).as_bytes())
                .collect();

            // Memória residente de uma instância Blake3Mmr: (nodes + leaves) * 32 bytes.
            let single_mmr_bytes = (base.inner.node_count() + base.leaves.len()) * BLAKE3_LEN;
            let legacy_resident_bytes = single_mmr_bytes * 2;
            let overlay_resident_bytes = single_mmr_bytes;

            // 1. Caminho legado (dois clones por lote + 2 cópias residentes).
            let mut worker_mmr = base.clone();
            let mut read_state_mmr = base.clone();
            let mut legacy_step1_ns = 0u128;
            let mut legacy_write_lock_ns = 0u128;

            for iter in 0..ITERS {
                let start_idx = base_n + iter * BATCH_SIZE;
                let t0 = Instant::now();
                let mut speculative = worker_mmr.clone();
                for &leaf in &batch {
                    speculative.push_leaf(leaf);
                }
                let _root = speculative.root();
                for offset in 0..BATCH_SIZE {
                    let _ = speculative
                        .inclusion_proof((start_idx + offset) as u64)
                        .unwrap();
                }
                legacy_step1_ns += t0.elapsed().as_nanos();

                worker_mmr = speculative;
                let t1 = Instant::now();
                read_state_mmr = worker_mmr.clone();
                legacy_write_lock_ns += t1.elapsed().as_nanos();
            }
            let legacy_last_root = read_state_mmr.root();

            // 2. Caminho novo (overlay somente leitura + apply_delta O(B) em ReadState único).
            let mut shared_mmr = base;
            let mut overlay_step1_ns = 0u128;
            let mut overlay_write_lock_ns = 0u128;
            let mut delta_copied_bytes = 0usize;

            for iter in 0..ITERS {
                let start_idx = base_n + iter * BATCH_SIZE;
                let t0 = Instant::now();
                let mut overlay = shared_mmr.begin_batch();
                for &leaf in &batch {
                    overlay.push_leaf(leaf);
                }
                let _root = overlay.root();
                for offset in 0..BATCH_SIZE {
                    let _ = overlay
                        .inclusion_proof((start_idx + offset) as u64)
                        .unwrap();
                }
                let delta = overlay.into_delta();
                overlay_step1_ns += t0.elapsed().as_nanos();

                delta_copied_bytes = (delta.delta_nodes_len() + delta.batch_len()) * BLAKE3_LEN;

                let t1 = Instant::now();
                shared_mmr.apply_delta(delta).unwrap();
                overlay_write_lock_ns += t1.elapsed().as_nanos();
            }
            let overlay_last_root = shared_mmr.root();

            assert_eq!(legacy_last_root, overlay_last_root);
            assert_eq!(shared_mmr.len(), (base_n + ITERS * BATCH_SIZE) as u64);

            let legacy_step1_us = (legacy_step1_ns as f64) / (ITERS as f64) / 1_000.0;
            let legacy_write_us = (legacy_write_lock_ns as f64) / (ITERS as f64) / 1_000.0;
            let overlay_step1_us = (overlay_step1_ns as f64) / (ITERS as f64) / 1_000.0;
            let overlay_write_us = (overlay_write_lock_ns as f64) / (ITERS as f64) / 1_000.0;

            println!(
                "N={base_n}, B={BATCH_SIZE}: \
                 legacy_step1={legacy_step1_us:.2}us, legacy_write_lock={legacy_write_us:.2}us, \
                 overlay_step1={overlay_step1_us:.2}us, overlay_write_lock={overlay_write_us:.2}us, \
                 legacy_resident={legacy_resident_bytes}B, overlay_resident={overlay_resident_bytes}B, \
                 legacy_batch_copy={}B, overlay_delta_copy={delta_copied_bytes}B",
                single_mmr_bytes * 2
            );
        }
    }
}
