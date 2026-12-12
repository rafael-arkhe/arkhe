//! Verificação MMR (`AKG-MMR-v2`, `v2-pqc` de atestação e OVB) sobre BLAKE3.

use serde::{Deserialize, Serialize};

use crate::blake3_hash::{blake3_domain, ct_eq_digest};
use crate::encoding::decode_fixed_hex;
use crate::error::VerifyError;
use crate::hash::BLAKE3_LEN;

/// Prefixo de domínio para folhas MMR (OVB).
const OVB_MMR_LEAF_PREFIX: &[u8] = &[0x00];
/// Prefixo de domínio para nós internos MMR (OVB).
const OVB_MMR_NODE_PREFIX: &[u8] = &[0x01];
/// Prefixo de domínio para bagging de picos MMR (OVB).
const OVB_MMR_BAG_PREFIX: &[u8] = &[0x02];
/// Separador de domínio para bagging de picos da MMR (`v2-pqc` de atestação).
const MMR_ROOT_DOMAIN: &[u8] = b"arkhe-mmr/root/v1";

// ---------------------------------------------------------------------------
// AKG-MMR-v2 (delegado a `arkhe-mmr`)
// ---------------------------------------------------------------------------

/// Domain prefix for OVB MMR leaf nodes.
const OVB_MMR_LEAF_PREFIX: &[u8] = &[0x00];
/// Domain prefix for OVB MMR internal nodes.
const OVB_MMR_NODE_PREFIX: &[u8] = &[0x01];
/// Domain prefix for OVB MMR peak bagging.
const OVB_MMR_BAG_PREFIX: &[u8] = &[0x02];
/// Separador de domínio para bagging de picos da MMR de atestações `v2-pqc`.
const MMR_ROOT_DOMAIN: &[u8] = b"arkhe-mmr/root/v1";

/// Hashes a 32-byte leaf digest into an OVB MMR leaf node.
#[must_use]
pub fn mmr_leaf_hash(leaf_digest: &[u8; BLAKE3_LEN]) -> [u8; BLAKE3_LEN] {
    blake3_domain(OVB_MMR_LEAF_PREFIX, leaf_digest)
}

/// Hashes two child nodes into an MMR internal node (`BLAKE3(0x01 || left || right)`).
#[must_use]
pub fn mmr_node_hash(left: &[u8; BLAKE3_LEN], right: &[u8; BLAKE3_LEN]) -> [u8; BLAKE3_LEN] {
    let mut buf = [0u8; BLAKE3_LEN * 2];
    buf[..BLAKE3_LEN].copy_from_slice(left);
    buf[BLAKE3_LEN..].copy_from_slice(right);
    blake3_domain(OVB_MMR_NODE_PREFIX, &buf)
}

/// Computes the ordered MMR peaks (from tallest mountain on the left to
/// smallest mountain on the right) for the given 32-byte leaf digests.
#[must_use]
pub fn compute_mmr_peaks(leaf_digests: &[[u8; BLAKE3_LEN]]) -> Vec<[u8; BLAKE3_LEN]> {
    let mut stack: Vec<(u32, [u8; BLAKE3_LEN])> = Vec::new();
    for leaf in leaf_digests {
        let mut cur_height = 0u32;
        let mut cur_hash = mmr_leaf_hash(leaf);
        while let Some(&(top_height, top_hash)) = stack.last() {
            if top_height == cur_height {
                stack.pop();
                cur_hash = mmr_node_hash(&top_hash, &cur_hash);
                cur_height += 1;
            } else {
                break;
            }
        }
        stack.push((cur_height, cur_hash));
    }
    stack.into_iter().map(|(_, h)| h).collect()
}

/// Bags the OVB MMR peaks right-to-left into a single 32-byte MMR root.
///
/// For an empty MMR (0 peaks), returns `BLAKE3(b"arkhe-mmr-empty/v2")`.
#[must_use]
pub fn bag_mmr_peaks(peaks: &[[u8; BLAKE3_LEN]]) -> [u8; BLAKE3_LEN] {
    let Some((&last, init)) = peaks.split_last() else {
        return blake3_domain(b"arkhe-mmr-empty/v2", &[]);
    };
    let mut acc = last;
    for peak in init.iter().rev() {
        let mut buf = [0u8; BLAKE3_LEN * 2];
        buf[..BLAKE3_LEN].copy_from_slice(peak);
        buf[BLAKE3_LEN..].copy_from_slice(&acc);
        acc = blake3_domain(OVB_MMR_BAG_PREFIX, &buf);
    }
    acc
}

/// Computes the canonical OVB MMR root for `leaf_digests`.
#[must_use]
pub fn compute_mmr_root(leaf_digests: &[[u8; BLAKE3_LEN]]) -> [u8; BLAKE3_LEN] {
    let peaks = compute_mmr_peaks(leaf_digests);
    bag_mmr_peaks(&peaks)
}

/// Verifies that `leaf_digests` produce both `expected_peaks` and `expected_root`.
pub fn verify_mmr_consistency(
    leaf_digests: &[[u8; BLAKE3_LEN]],
    expected_peaks: &[[u8; BLAKE3_LEN]],
    expected_root: &[u8; BLAKE3_LEN],
) -> Result<[u8; BLAKE3_LEN], VerifyError> {
    let computed_peaks = compute_mmr_peaks(leaf_digests);
    if computed_peaks.len() != expected_peaks.len() {
        return Err(VerifyError::InvalidMmr(format!(
            "contagem de picos MMR não confere (esperado {}, calculado {})",
            expected_peaks.len(),
            computed_peaks.len()
        )));
    }
    for (idx, (computed, expected)) in computed_peaks.iter().zip(expected_peaks.iter()).enumerate()
    {
        if !ct_eq_digest(computed, expected) {
            return Err(VerifyError::InvalidMmr(format!(
                "pico MMR #{idx} não confere com o histórico declarado"
            )));
        }
    }
    let computed_root = bag_mmr_peaks(&computed_peaks);
    if !ct_eq_digest(&computed_root, expected_root) {
        return Err(VerifyError::InvalidMmr(
            "raiz MMR recalculada não confere com o manifesto".to_string(),
        ));
    }
    Ok(computed_root)
}

fn attestation_mmr_leaf_hash(leaf: &[u8]) -> [u8; BLAKE3_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x00]);
    hasher.update(leaf);
    *hasher.finalize().as_bytes()
}

fn bag_attestation_mmr_peaks(leaf_count: u64, peaks: &[[u8; BLAKE3_LEN]]) -> [u8; BLAKE3_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MMR_ROOT_DOMAIN);
    hasher.update(&leaf_count.to_be_bytes());
    for peak in peaks {
        hasher.update(peak);
    }
    *hasher.finalize().as_bytes()
}

/// Decompõe `leaf_count` nas alturas das montanhas (bits ligados de `leaf_count`,
/// do bit mais significativo para o menos significativo).
pub fn mountain_ranges(leaf_count: u64) -> Vec<(u64, u32)> {
    let mut ranges = Vec::new();
    let mut offset = 0u64;
    for bit in (0..64u32).rev() {
        let size = 1u64 << bit;
        if (leaf_count & size) != 0 {
            ranges.push((offset, bit));
            offset += size;
        }
    }
    ranges
}

fn perfect_tree_root(leaf_hashes: &[[u8; BLAKE3_LEN]]) -> [u8; BLAKE3_LEN] {
    debug_assert!(!leaf_hashes.is_empty() && leaf_hashes.len().is_power_of_two());
    let mut level = leaf_hashes.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.as_chunks::<2>().0 {
            next.push(mmr_node_hash(&pair[0], &pair[1]));
        }
        level = next;
    }
    level[0]
}

/// Calcula todos os picos da MMR de atestações a partir das folhas brutas.
pub fn mmr_peaks_from_leaves(leaves: &[Vec<u8>]) -> Vec<[u8; BLAKE3_LEN]> {
    let leaf_hashes: Vec<[u8; BLAKE3_LEN]> = leaves
        .iter()
        .map(|l| attestation_mmr_leaf_hash(l))
        .collect();
    let mut peaks = Vec::new();
    for (start, height) in mountain_ranges(leaves.len() as u64) {
        let size = 1usize << height;
        let slice = &leaf_hashes[start as usize..start as usize + size];
        peaks.push(perfect_tree_root(slice));
    }
    peaks
}

/// Raiz MMR BLAKE3 de uma lista de folhas.
pub fn mmr_root_from_leaves(leaves: &[Vec<u8>]) -> [u8; BLAKE3_LEN] {
    let peaks = mmr_peaks_from_leaves(leaves);
    bag_attestation_mmr_peaks(leaves.len() as u64, &peaks)
}

/// Gera a prova de inclusão MMR (bytes concatenados) para `leaf_index` numa lista de folhas.
pub fn mmr_inclusion_proof_from_leaves(
    leaves: &[Vec<u8>],
    leaf_index: u64,
) -> Result<Vec<u8>, VerifyError> {
    let tree_size = leaves.len() as u64;
    if leaf_index >= tree_size {
        return Err(VerifyError::InvalidInclusionProof(format!(
            "leaf_index {leaf_index} >= tree_size {tree_size}"
        )));
    }

    let leaf_hashes: Vec<[u8; BLAKE3_LEN]> = leaves
        .iter()
        .map(|l| attestation_mmr_leaf_hash(l))
        .collect();
    let ranges = mountain_ranges(tree_size);
    let mut mountain_idx = 0usize;
    let mut mountain_start = 0u64;
    let mut mountain_height = 0u32;
    let mut peaks = Vec::with_capacity(ranges.len());

    for (i, &(start, height)) in ranges.iter().enumerate() {
        let size = 1u64 << height;
        let peak = perfect_tree_root(&leaf_hashes[start as usize..(start + size) as usize]);
        peaks.push(peak);
        if leaf_index >= start && leaf_index < start + size {
            mountain_idx = i;
            mountain_start = start;
            mountain_height = height;
        }
    }

    let mountain_size = 1usize << mountain_height;
    let mut level =
        leaf_hashes[mountain_start as usize..mountain_start as usize + mountain_size].to_vec();
    let mut pos = (leaf_index - mountain_start) as usize;
    let mut proof = Vec::with_capacity(
        ((mountain_height as usize) + peaks.len().saturating_sub(1)) * BLAKE3_LEN,
    );

    for _ in 0..mountain_height {
        let sibling_pos = pos ^ 1;
        proof.extend_from_slice(&level[sibling_pos]);
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.as_chunks::<2>().0 {
            next.push(mmr_node_hash(&pair[0], &pair[1]));
        }
        level = next;
        pos /= 2;
    }

    for (i, peak) in peaks.iter().enumerate() {
        if i != mountain_idx {
            proof.extend_from_slice(peak);
        }
    }

    Ok(proof)
}

/// Verifica uma prova de inclusão MMR BLAKE3 contra `root_hex`.
pub fn verify_mmr_inclusion_inner(
    leaf: &[u8],
    leaf_index: u64,
    tree_size: u64,
    proof: &[u8],
    root_hex: &str,
) -> Result<(), VerifyError> {
    if tree_size == 0 || leaf_index >= tree_size {
        return Err(VerifyError::InvalidInclusionProof(format!(
            "índice de folha ({leaf_index}) fora do tamanho da árvore ({tree_size})"
        )));
    }
    if !proof.len().is_multiple_of(BLAKE3_LEN) {
        return Err(VerifyError::InvalidInclusionProof(format!(
            "comprimento da prova MMR ({}) não é múltiplo de {BLAKE3_LEN}",
            proof.len()
        )));
    }
    let expected_root = decode_fixed_hex::<BLAKE3_LEN>(root_hex)?;

    let ranges = mountain_ranges(tree_size);
    let mut found = None;
    for (i, &(start, height)) in ranges.iter().enumerate() {
        let size = 1u64 << height;
        if leaf_index >= start && leaf_index < start + size {
            found = Some((i, start, height));
            break;
        }
    }
    let (mountain_idx, mountain_start, mountain_height) = found.ok_or_else(|| {
        VerifyError::InvalidInclusionProof("montanha não encontrada para leaf_index".to_string())
    })?;

    let expected_hashes = (mountain_height as usize) + ranges.len().saturating_sub(1);
    let provided_hashes = proof.len() / BLAKE3_LEN;
    if provided_hashes != expected_hashes {
        return Err(VerifyError::InvalidInclusionProof(format!(
            "esperava {expected_hashes} hashes na prova MMR, recebeu {provided_hashes}"
        )));
    }

    let mut current = attestation_mmr_leaf_hash(leaf);
    let mut pos = leaf_index - mountain_start;
    let mut chunks = proof.as_chunks::<BLAKE3_LEN>().0.iter();

    for _ in 0..mountain_height {
        let sibling = *chunks
            .next()
            .ok_or_else(|| VerifyError::InvalidInclusionProof("prova MMR truncada".to_string()))?;
        if (pos & 1) == 0 {
            current = mmr_node_hash(&current, &sibling);
        } else {
            current = mmr_node_hash(&sibling, &current);
        }
        pos >>= 1;
    }

    let mut peaks = Vec::with_capacity(ranges.len());
    for i in 0..ranges.len() {
        if i == mountain_idx {
            peaks.push(current);
        } else {
            let peak = *chunks.next().ok_or_else(|| {
                VerifyError::InvalidInclusionProof("prova MMR truncada nos picos".to_string())
            })?;
            peaks.push(peak);
        }
    }

    let computed_root = bag_attestation_mmr_peaks(tree_size, &peaks);
    if computed_root == expected_root {
        Ok(())
    } else {
        Err(VerifyError::InvalidInclusionProof(
            "raiz MMR reconstruída não confere com a declarada".to_string(),
        ))
    }
}

/// Prova de consistência MMR serializável entre `first_size` e `second_size`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmrConsistencyProof {
    /// Picos da árvore antiga (`first_size`), em hex.
    pub old_peaks_hex: Vec<String>,
    /// Hashes auxiliares (irmãos à direita para fusão + novos picos à direita), em hex.
    pub right_hashes_hex: Vec<String>,
}

/// Gera uma prova de consistência MMR entre `first_size` e `leaves.len()`.
pub fn mmr_consistency_proof_from_leaves(
    leaves: &[Vec<u8>],
    first_size: u64,
) -> Result<MmrConsistencyProof, VerifyError> {
    let second_size = leaves.len() as u64;
    if first_size == 0 || first_size > second_size {
        return Err(VerifyError::InvalidConsistencyProof(format!(
            "tamanhos inválidos para consistência MMR: first_size={first_size}, second_size={second_size}"
        )));
    }

    let leaf_hashes: Vec<[u8; BLAKE3_LEN]> = leaves
        .iter()
        .map(|l| attestation_mmr_leaf_hash(l))
        .collect();
    let old_ranges = mountain_ranges(first_size);
    let old_peaks: Vec<[u8; BLAKE3_LEN]> = old_ranges
        .iter()
        .map(|&(start, height)| {
            let size = 1usize << height;
            perfect_tree_root(&leaf_hashes[start as usize..start as usize + size])
        })
        .collect();

    if first_size == second_size {
        return Ok(MmrConsistencyProof {
            old_peaks_hex: old_peaks
                .iter()
                .map(|p| crate::encoding::encode_hex(p))
                .collect(),
            right_hashes_hex: Vec::new(),
        });
    }

    let mut right_hashes = Vec::new();
    let mut pos = first_size;
    while pos < second_size {
        let remaining = second_size - pos;
        let max_pow_remaining = 1u64 << (63 - remaining.leading_zeros());
        let align_pow = if pos == 0 {
            max_pow_remaining
        } else {
            1u64 << pos.trailing_zeros()
        };
        let block_size = max_pow_remaining.min(align_pow);
        let root = perfect_tree_root(&leaf_hashes[pos as usize..(pos + block_size) as usize]);
        right_hashes.push(root);
        pos += block_size;
    }

    Ok(MmrConsistencyProof {
        old_peaks_hex: old_peaks
            .iter()
            .map(|p| crate::encoding::encode_hex(p))
            .collect(),
        right_hashes_hex: right_hashes
            .iter()
            .map(|h| crate::encoding::encode_hex(h))
            .collect(),
    })
}

/// Verifica uma prova de consistência MMR entre `(first_size, first_root_hex)` e
/// `(second_size, second_root_hex)`.
pub fn verify_mmr_consistency_inner(
    first_size: u64,
    second_size: u64,
    first_root_hex: &str,
    second_root_hex: &str,
    proof: &MmrConsistencyProof,
) -> Result<(), VerifyError> {
    if first_size == 0 || first_size > second_size {
        return Err(VerifyError::InvalidConsistencyProof(format!(
            "tamanhos inválidos: first_size={first_size}, second_size={second_size}"
        )));
    }
    let first_root = decode_fixed_hex::<BLAKE3_LEN>(first_root_hex)?;
    let second_root = decode_fixed_hex::<BLAKE3_LEN>(second_root_hex)?;

    let old_ranges = mountain_ranges(first_size);
    if proof.old_peaks_hex.len() != old_ranges.len() {
        return Err(VerifyError::InvalidConsistencyProof(format!(
            "esperava {} picos antigos, recebeu {}",
            old_ranges.len(),
            proof.old_peaks_hex.len()
        )));
    }

    let mut stack: Vec<(u32, [u8; BLAKE3_LEN])> = Vec::with_capacity(old_ranges.len() + 1);
    let mut old_peaks = Vec::with_capacity(old_ranges.len());
    for (&(_, height), hex_peak) in old_ranges.iter().zip(&proof.old_peaks_hex) {
        let peak = decode_fixed_hex::<BLAKE3_LEN>(hex_peak)?;
        old_peaks.push(peak);
        stack.push((height, peak));
    }

    if bag_attestation_mmr_peaks(first_size, &old_peaks) != first_root {
        return Err(VerifyError::InvalidConsistencyProof(
            "picos antigos não reconstroem first_root".to_string(),
        ));
    }

    if first_size == second_size {
        if !proof.right_hashes_hex.is_empty() {
            return Err(VerifyError::InvalidConsistencyProof(
                "right_hashes deve ser vazio quando first_size == second_size".to_string(),
            ));
        }
        return if first_root == second_root {
            Ok(())
        } else {
            Err(VerifyError::InvalidConsistencyProof(
                "first_root e second_root divergem para o mesmo tamanho".to_string(),
            ))
        };
    }

    let mut expected_blocks = Vec::new();
    let mut pos = first_size;
    while pos < second_size {
        let remaining = second_size - pos;
        let max_pow_remaining = 1u64 << (63 - remaining.leading_zeros());
        let align_pow = 1u64 << pos.trailing_zeros();
        let block_size = max_pow_remaining.min(align_pow);
        let height = block_size.trailing_zeros();
        expected_blocks.push(height);
        pos += block_size;
    }

    if proof.right_hashes_hex.len() != expected_blocks.len() {
        return Err(VerifyError::InvalidConsistencyProof(format!(
            "esperava {} hashes de extensão à direita, recebeu {}",
            expected_blocks.len(),
            proof.right_hashes_hex.len()
        )));
    }

    for (block_height, hex_hash) in expected_blocks.into_iter().zip(&proof.right_hashes_hex) {
        let mut h = block_height;
        let mut node = decode_fixed_hex::<BLAKE3_LEN>(hex_hash)?;
        while let Some(&(top_h, top_node)) = stack.last() {
            if top_h == h {
                stack.pop();
                node = mmr_node_hash(&top_node, &node);
                h += 1;
            } else {
                break;
            }
        }
        stack.push((h, node));
    }

    let new_peaks: Vec<[u8; BLAKE3_LEN]> = stack.into_iter().map(|(_, p)| p).collect();
    if bag_attestation_mmr_peaks(second_size, &new_peaks) == second_root {
        Ok(())
    } else {
        Err(VerifyError::InvalidConsistencyProof(
            "extensão da MMR não reconstrói second_root".to_string(),
        ))
    }
}

/// Verifica uma prova de inclusão `AKG-MMR-v2` serializada em JSON.
pub fn verify_mmr_inclusion_v2_inner(
    leaf_hex: &str,
    proof_json: &str,
    expected_root_hex: &str,
) -> Result<(), VerifyError> {
    let leaf = decode_fixed_hex::<32>(leaf_hex)?;
    let expected_root = decode_fixed_hex::<32>(expected_root_hex)?;
    let proof: arkhe_mmr::InclusionProof = serde_json::from_str(proof_json)
        .map_err(|_| VerifyError::InvalidJson("prova de inclusão AKG-MMR-v2".to_string()))?;
    arkhe_mmr::verify_inclusion_proof_checked(&leaf, &proof, &expected_root)
        .map_err(|e| VerifyError::InvalidInclusionProof(e.to_string()))
}

/// Verifica uma prova de consistência M-para-N `AKG-MMR-v2` serializada em JSON.
pub fn verify_mmr_consistency_v2_inner(
    old_root_hex: &str,
    new_root_hex: &str,
    proof_json: &str,
) -> Result<(), VerifyError> {
    let old_root = decode_fixed_hex::<32>(old_root_hex)?;
    let new_root = decode_fixed_hex::<32>(new_root_hex)?;
    let proof: arkhe_mmr::ConsistencyProof = serde_json::from_str(proof_json)
        .map_err(|_| VerifyError::InvalidJson("prova de consistência AKG-MMR-v2".to_string()))?;
    arkhe_mmr::verify_consistency_proof_checked(&old_root, &new_root, &proof)
        .map_err(|e| VerifyError::InvalidInclusionProof(e.to_string()))
}

// ---------------------------------------------------------------------------
// OVB MMR (bagging direita-para-esquerda sobre digests BLAKE3 de 32 bytes)
// ---------------------------------------------------------------------------

fn ovb_mmr_leaf_hash(leaf_digest: &[u8; BLAKE3_LEN]) -> [u8; BLAKE3_LEN] {
    blake3_domain(OVB_MMR_LEAF_PREFIX, leaf_digest)
}

fn ovb_mmr_node_hash(left: &[u8; BLAKE3_LEN], right: &[u8; BLAKE3_LEN]) -> [u8; BLAKE3_LEN] {
    let mut buf = [0u8; BLAKE3_LEN * 2];
    buf[..BLAKE3_LEN].copy_from_slice(left);
    buf[BLAKE3_LEN..].copy_from_slice(right);
    blake3_domain(OVB_MMR_NODE_PREFIX, &buf)
}

/// Calcula os picos ordenados da MMR (da maior montanha à esquerda para a menor
/// à direita) para os digests de folha fornecidos (formato OVB).
#[must_use]
pub fn compute_mmr_peaks(leaf_digests: &[[u8; BLAKE3_LEN]]) -> Vec<[u8; BLAKE3_LEN]> {
    let mut stack: Vec<(u32, [u8; BLAKE3_LEN])> = Vec::new();
    for leaf in leaf_digests {
        let mut cur_height = 0u32;
        let mut cur_hash = ovb_mmr_leaf_hash(leaf);
        while let Some(&(top_height, top_hash)) = stack.last() {
            if top_height == cur_height {
                stack.pop();
                cur_hash = ovb_mmr_node_hash(&top_hash, &cur_hash);
                cur_height += 1;
            } else {
                break;
            }
        }
        stack.push((cur_height, cur_hash));
    }
    stack.into_iter().map(|(_, h)| h).collect()
}

/// Combina os picos da MMR da direita para a esquerda em uma única raiz de 32 bytes (OVB).
#[must_use]
pub fn bag_mmr_peaks(peaks: &[[u8; BLAKE3_LEN]]) -> [u8; BLAKE3_LEN] {
    let Some((&last, init)) = peaks.split_last() else {
        return blake3_domain(b"arkhe-mmr-empty/v2", &[]);
    };
    let mut acc = last;
    for peak in init.iter().rev() {
        let mut buf = [0u8; BLAKE3_LEN * 2];
        buf[..BLAKE3_LEN].copy_from_slice(peak);
        buf[BLAKE3_LEN..].copy_from_slice(&acc);
        acc = blake3_domain(OVB_MMR_BAG_PREFIX, &buf);
    }
    acc
}

/// Calcula a raiz MMR canônica para `leaf_digests` (formato OVB).
#[must_use]
pub fn compute_mmr_root(leaf_digests: &[[u8; BLAKE3_LEN]]) -> [u8; BLAKE3_LEN] {
    let peaks = compute_mmr_peaks(leaf_digests);
    bag_mmr_peaks(&peaks)
}

/// Verifica que `leaf_digests` produzem tanto `expected_peaks` quanto `expected_root` (OVB).
pub fn verify_mmr_consistency(
    leaf_digests: &[[u8; BLAKE3_LEN]],
    expected_peaks: &[[u8; BLAKE3_LEN]],
    expected_root: &[u8; BLAKE3_LEN],
) -> Result<[u8; BLAKE3_LEN], VerifyError> {
    let computed_peaks = compute_mmr_peaks(leaf_digests);
    if computed_peaks.len() != expected_peaks.len() {
        return Err(VerifyError::InvalidMmr(format!(
            "contagem de picos MMR não confere (esperado {}, calculado {})",
            expected_peaks.len(),
            computed_peaks.len()
        )));
    }
    for (idx, (computed, expected)) in computed_peaks.iter().zip(expected_peaks.iter()).enumerate()
    {
        if !ct_eq_digest(computed, expected) {
            return Err(VerifyError::InvalidMmr(format!(
                "pico MMR #{idx} não confere com o histórico declarado"
            )));
        }
    }
    let computed_root = bag_mmr_peaks(&computed_peaks);
    if !ct_eq_digest(&computed_root, expected_root) {
        return Err(VerifyError::InvalidMmr(
            "raiz MMR recalculada não confere com o manifesto".to_string(),
        ));
    }
    Ok(computed_root)
}

// ---------------------------------------------------------------------------
// MMR v1 de atestação (`v2-pqc`: provas de inclusão e consistência)
// ---------------------------------------------------------------------------

/// Hash de folha da MMR: `BLAKE3(0x00 ∥ leaf)`.
pub fn mmr_leaf_hash(leaf: &[u8]) -> [u8; BLAKE3_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x00]);
    hasher.update(leaf);
    *hasher.finalize().as_bytes()
}

/// Hash de nó interno da MMR: `BLAKE3(0x01 ∥ left ∥ right)`.
pub fn mmr_node_hash(left: &[u8; BLAKE3_LEN], right: &[u8; BLAKE3_LEN]) -> [u8; BLAKE3_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x01]);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

fn bag_mmr_v1_peaks(leaf_count: u64, peaks: &[[u8; BLAKE3_LEN]]) -> [u8; BLAKE3_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MMR_ROOT_DOMAIN);
    hasher.update(&leaf_count.to_be_bytes());
    for peak in peaks {
        hasher.update(peak);
    }
    *hasher.finalize().as_bytes()
}

/// Decompõe `leaf_count` nas alturas das montanhas (bits ligados de `leaf_count`,
/// do bit mais significativo para o menos significativo).
pub fn mountain_ranges(leaf_count: u64) -> Vec<(u64, u32)> {
    let mut ranges = Vec::new();
    let mut offset = 0u64;
    for bit in (0..64u32).rev() {
        let size = 1u64 << bit;
        if (leaf_count & size) != 0 {
            ranges.push((offset, bit));
            offset += size;
        }
    }
    ranges
}

fn perfect_tree_root(leaf_hashes: &[[u8; BLAKE3_LEN]]) -> [u8; BLAKE3_LEN] {
    debug_assert!(!leaf_hashes.is_empty() && leaf_hashes.len().is_power_of_two());
    let mut level = leaf_hashes.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        let (pairs, _) = level.as_chunks::<2>();
        for pair in pairs {
            next.push(mmr_node_hash(&pair[0], &pair[1]));
        }
        level = next;
    }
    level[0]
}

/// Calcula todos os picos da MMR a partir das folhas brutas.
pub fn mmr_peaks_from_leaves(leaves: &[Vec<u8>]) -> Vec<[u8; BLAKE3_LEN]> {
    let leaf_hashes: Vec<[u8; BLAKE3_LEN]> = leaves.iter().map(|l| mmr_leaf_hash(l)).collect();
    let mut peaks = Vec::new();
    for (start, height) in mountain_ranges(leaves.len() as u64) {
        let size = 1usize << height;
        let slice = &leaf_hashes[start as usize..start as usize + size];
        peaks.push(perfect_tree_root(slice));
    }
    peaks
}

/// Raiz MMR BLAKE3 de uma lista de folhas.
pub fn mmr_root_from_leaves(leaves: &[Vec<u8>]) -> [u8; BLAKE3_LEN] {
    let peaks = mmr_peaks_from_leaves(leaves);
    bag_mmr_v1_peaks(leaves.len() as u64, &peaks)
}

/// Gera a prova de inclusão MMR (bytes concatenados) para `leaf_index` numa lista de folhas.
pub fn mmr_inclusion_proof_from_leaves(
    leaves: &[Vec<u8>],
    leaf_index: u64,
) -> Result<Vec<u8>, VerifyError> {
    let tree_size = leaves.len() as u64;
    if leaf_index >= tree_size {
        return Err(VerifyError::InvalidInclusionProof(format!(
            "leaf_index {leaf_index} >= tree_size {tree_size}"
        )));
    }

    let leaf_hashes: Vec<[u8; BLAKE3_LEN]> = leaves.iter().map(|l| mmr_leaf_hash(l)).collect();
    let ranges = mountain_ranges(tree_size);
    let mut mountain_idx = 0usize;
    let mut mountain_start = 0u64;
    let mut mountain_height = 0u32;
    let mut peaks = Vec::with_capacity(ranges.len());

    for (i, &(start, height)) in ranges.iter().enumerate() {
        let size = 1u64 << height;
        let peak = perfect_tree_root(&leaf_hashes[start as usize..(start + size) as usize]);
        peaks.push(peak);
        if leaf_index >= start && leaf_index < start + size {
            mountain_idx = i;
            mountain_start = start;
            mountain_height = height;
        }
    }

    let mountain_size = 1usize << mountain_height;
    let mut level =
        leaf_hashes[mountain_start as usize..mountain_start as usize + mountain_size].to_vec();
    let mut pos = (leaf_index - mountain_start) as usize;
    let mut proof = Vec::with_capacity(
        ((mountain_height as usize) + peaks.len().saturating_sub(1)) * BLAKE3_LEN,
    );

    for _ in 0..mountain_height {
        let sibling_pos = pos ^ 1;
        proof.extend_from_slice(&level[sibling_pos]);
        let mut next = Vec::with_capacity(level.len() / 2);
        let (pairs, _) = level.as_chunks::<2>();
        for pair in pairs {
            next.push(mmr_node_hash(&pair[0], &pair[1]));
        }
        level = next;
        pos /= 2;
    }

    for (i, peak) in peaks.iter().enumerate() {
        if i != mountain_idx {
            proof.extend_from_slice(peak);
        }
    }

    Ok(proof)
}

/// Verifica uma prova de inclusão MMR BLAKE3 contra `root_hex`.
pub fn verify_mmr_inclusion_inner(
    leaf: &[u8],
    leaf_index: u64,
    tree_size: u64,
    proof: &[u8],
    root_hex: &str,
) -> Result<(), VerifyError> {
    if tree_size == 0 || leaf_index >= tree_size {
        return Err(VerifyError::InvalidInclusionProof(format!(
            "índice de folha ({leaf_index}) fora do tamanho da árvore ({tree_size})"
        )));
    }
    if !proof.len().is_multiple_of(BLAKE3_LEN) {
        return Err(VerifyError::InvalidInclusionProof(format!(
            "comprimento da prova MMR ({}) não é múltiplo de {BLAKE3_LEN}",
            proof.len()
        )));
    }
    let expected_root = decode_fixed_hex::<BLAKE3_LEN>(root_hex)?;

    let ranges = mountain_ranges(tree_size);
    let mut found = None;
    for (i, &(start, height)) in ranges.iter().enumerate() {
        let size = 1u64 << height;
        if leaf_index >= start && leaf_index < start + size {
            found = Some((i, start, height));
            break;
        }
    }
    let (mountain_idx, mountain_start, mountain_height) = found.ok_or_else(|| {
        VerifyError::InvalidInclusionProof("montanha não encontrada para leaf_index".to_string())
    })?;

    let expected_hashes = (mountain_height as usize) + ranges.len().saturating_sub(1);
    let provided_hashes = proof.len() / BLAKE3_LEN;
    if provided_hashes != expected_hashes {
        return Err(VerifyError::InvalidInclusionProof(format!(
            "esperava {expected_hashes} hashes na prova MMR, recebeu {provided_hashes}"
        )));
    }

    let mut current = mmr_leaf_hash(leaf);
    let mut pos = leaf_index - mountain_start;
    let (proof_chunks, _) = proof.as_chunks::<BLAKE3_LEN>();
    let mut chunks = proof_chunks.iter();

    for _ in 0..mountain_height {
        let sibling = chunks
            .next()
            .ok_or_else(|| VerifyError::InvalidInclusionProof("prova MMR truncada".to_string()))?;
        if (pos & 1) == 0 {
            current = mmr_node_hash(&current, sibling);
        } else {
            current = mmr_node_hash(sibling, &current);
        }
        pos >>= 1;
    }

    let mut peaks = Vec::with_capacity(ranges.len());
    for i in 0..ranges.len() {
        if i == mountain_idx {
            peaks.push(current);
        } else {
            let peak = chunks.next().ok_or_else(|| {
                VerifyError::InvalidInclusionProof("prova MMR truncada nos picos".to_string())
            })?;
            peaks.push(*peak);
        }
    }

    let computed_root = bag_mmr_v1_peaks(tree_size, &peaks);
    if computed_root == expected_root {
        Ok(())
    } else {
        Err(VerifyError::InvalidInclusionProof(
            "raiz MMR reconstruída não confere com a declarada".to_string(),
        ))
    }
}

/// Prova de consistência MMR serializável entre `first_size` e `second_size`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmrConsistencyProof {
    /// Picos da árvore antiga (`first_size`), em hex.
    pub old_peaks_hex: Vec<String>,
    /// Hashes auxiliares (irmãos à direita para fusão + novos picos à direita), em hex.
    pub right_hashes_hex: Vec<String>,
}

/// Gera uma prova de consistência MMR entre `first_size` e `leaves.len()`.
pub fn mmr_consistency_proof_from_leaves(
    leaves: &[Vec<u8>],
    first_size: u64,
) -> Result<MmrConsistencyProof, VerifyError> {
    let second_size = leaves.len() as u64;
    if first_size == 0 || first_size > second_size {
        return Err(VerifyError::InvalidConsistencyProof(format!(
            "tamanhos inválidos para consistência MMR: first_size={first_size}, second_size={second_size}"
        )));
    }

    let leaf_hashes: Vec<[u8; BLAKE3_LEN]> = leaves.iter().map(|l| mmr_leaf_hash(l)).collect();
    let old_ranges = mountain_ranges(first_size);
    let old_peaks: Vec<[u8; BLAKE3_LEN]> = old_ranges
        .iter()
        .map(|&(start, height)| {
            let size = 1usize << height;
            perfect_tree_root(&leaf_hashes[start as usize..start as usize + size])
        })
        .collect();

    if first_size == second_size {
        return Ok(MmrConsistencyProof {
            old_peaks_hex: old_peaks
                .iter()
                .map(|p| crate::encoding::encode_hex(p))
                .collect(),
            right_hashes_hex: Vec::new(),
        });
    }

    let mut right_hashes = Vec::new();
    let mut pos = first_size;
    while pos < second_size {
        let remaining = second_size - pos;
        let max_pow_remaining = 1u64 << (63 - remaining.leading_zeros());
        let align_pow = if pos == 0 {
            max_pow_remaining
        } else {
            1u64 << pos.trailing_zeros()
        };
        let block_size = max_pow_remaining.min(align_pow);
        let root = perfect_tree_root(&leaf_hashes[pos as usize..(pos + block_size) as usize]);
        right_hashes.push(root);
        pos += block_size;
    }

    Ok(MmrConsistencyProof {
        old_peaks_hex: old_peaks
            .iter()
            .map(|p| crate::encoding::encode_hex(p))
            .collect(),
        right_hashes_hex: right_hashes
            .iter()
            .map(|h| crate::encoding::encode_hex(h))
            .collect(),
    })
}

/// Verifica uma prova de consistência MMR entre `(first_size, first_root_hex)` e
/// `(second_size, second_root_hex)`.
pub fn verify_mmr_consistency_inner(
    first_size: u64,
    second_size: u64,
    first_root_hex: &str,
    second_root_hex: &str,
    proof: &MmrConsistencyProof,
) -> Result<(), VerifyError> {
    if first_size == 0 || first_size > second_size {
        return Err(VerifyError::InvalidConsistencyProof(format!(
            "tamanhos inválidos: first_size={first_size}, second_size={second_size}"
        )));
    }
    let first_root = decode_fixed_hex::<BLAKE3_LEN>(first_root_hex)?;
    let second_root = decode_fixed_hex::<BLAKE3_LEN>(second_root_hex)?;

    let old_ranges = mountain_ranges(first_size);
    if proof.old_peaks_hex.len() != old_ranges.len() {
        return Err(VerifyError::InvalidConsistencyProof(format!(
            "esperava {} picos antigos, recebeu {}",
            old_ranges.len(),
            proof.old_peaks_hex.len()
        )));
    }

    let mut stack: Vec<(u32, [u8; BLAKE3_LEN])> = Vec::with_capacity(old_ranges.len() + 1);
    let mut old_peaks = Vec::with_capacity(old_ranges.len());
    for (&(_, height), hex_peak) in old_ranges.iter().zip(&proof.old_peaks_hex) {
        let peak = decode_fixed_hex::<BLAKE3_LEN>(hex_peak)?;
        old_peaks.push(peak);
        stack.push((height, peak));
    }

    if bag_mmr_v1_peaks(first_size, &old_peaks) != first_root {
        return Err(VerifyError::InvalidConsistencyProof(
            "picos antigos não reconstroem first_root".to_string(),
        ));
    }

    if first_size == second_size {
        if !proof.right_hashes_hex.is_empty() {
            return Err(VerifyError::InvalidConsistencyProof(
                "right_hashes deve ser vazio quando first_size == second_size".to_string(),
            ));
        }
        return if first_root == second_root {
            Ok(())
        } else {
            Err(VerifyError::InvalidConsistencyProof(
                "first_root e second_root divergem para o mesmo tamanho".to_string(),
            ))
        };
    }

    let mut expected_blocks = Vec::new();
    let mut pos = first_size;
    while pos < second_size {
        let remaining = second_size - pos;
        let max_pow_remaining = 1u64 << (63 - remaining.leading_zeros());
        let align_pow = 1u64 << pos.trailing_zeros();
        let block_size = max_pow_remaining.min(align_pow);
        let height = block_size.trailing_zeros();
        expected_blocks.push(height);
        pos += block_size;
    }

    if proof.right_hashes_hex.len() != expected_blocks.len() {
        return Err(VerifyError::InvalidConsistencyProof(format!(
            "esperava {} hashes de extensão à direita, recebeu {}",
            expected_blocks.len(),
            proof.right_hashes_hex.len()
        )));
    }

    for (block_height, hex_hash) in expected_blocks.into_iter().zip(&proof.right_hashes_hex) {
        let mut h = block_height;
        let mut node = decode_fixed_hex::<BLAKE3_LEN>(hex_hash)?;
        while let Some(&(top_h, top_node)) = stack.last() {
            if top_h == h {
                stack.pop();
                node = mmr_node_hash(&top_node, &node);
                h += 1;
            } else {
                break;
            }
        }
        stack.push((h, node));
    }

    let new_peaks: Vec<[u8; BLAKE3_LEN]> = stack.into_iter().map(|(_, p)| p).collect();
    if bag_mmr_v1_peaks(second_size, &new_peaks) == second_root {
        Ok(())
    } else {
        Err(VerifyError::InvalidConsistencyProof(
            "extensão da MMR não reconstrói second_root".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_akg_mmr_v2_inclusion_and_consistency_proofs() {
        let mut mmr = arkhe_mmr::Mmr::new();
        let mut leaves = Vec::new();
        let mut root_3 = [0u8; 32];
        for i in 1u8..=7 {
            let mut l = [0u8; 32];
            l[31] = i;
            mmr.append(l);
            leaves.push(l);
            if i == 3 {
                root_3 = mmr.root();
            }
        }
        let root_7 = mmr.root();

        let inc = mmr.generate_proof(2).expect("inclusion proof");
        let inc_json = serde_json::to_string(&inc).expect("serialize");
        assert!(verify_mmr_inclusion_v2_inner(
            &hex::encode(leaves[2]),
            &inc_json,
            &hex::encode(root_7)
        )
        .is_ok());

        let mut bad_leaf = leaves[2];
        bad_leaf[0] ^= 0xFF;
        assert!(verify_mmr_inclusion_v2_inner(
            &hex::encode(bad_leaf),
            &inc_json,
            &hex::encode(root_7)
        )
        .is_err());

        let cons = mmr
            .generate_consistency_proof(3)
            .expect("consistency proof");
        let cons_json = serde_json::to_string(&cons).expect("serialize");
        assert!(verify_mmr_consistency_v2_inner(
            &hex::encode(root_3),
            &hex::encode(root_7),
            &cons_json
        )
        .is_ok());

        assert!(verify_mmr_inclusion_v2_inner(
            &hex::encode(leaves[2]),
            "not json",
            &hex::encode(root_7)
        )
        .is_err());
        assert!(verify_mmr_consistency_v2_inner(
            &hex::encode(root_3),
            &hex::encode(root_7),
            "not json"
        )
        .is_err());
    }
}
