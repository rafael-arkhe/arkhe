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
    InclusionProof, Mmr, MmrError, PersistentHashVec, MAX_CONSISTENCY_PROOF_VECTOR_LEN,
    MAX_INCLUSION_PROOF_HASHES, PROFILE_DIGEST_HEX, PROFILE_ID, PROFILE_VERSION,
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

        let mut speculative = base.clone();
        for &digest in &batch_items {
            assert_eq!(speculative.push_leaf(digest), direct.push_leaf(digest));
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

        let cp = speculative
            .consistency_proof(initial_size, speculative.len())
            .unwrap();
        assert!(verify_mmr_consistency(
            &initial_root,
            &speculative.root(),
            &cp
        ));
    }
}
