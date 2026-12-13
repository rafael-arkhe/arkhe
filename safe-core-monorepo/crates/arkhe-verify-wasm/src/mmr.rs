//! Verificação de Merkle Mountain Range (MMR) sobre BLAKE3.
//!
//! Este módulo consolida três superfícies compatíveis com `wasm32-unknown-unknown`:
//!
//! 1. **`AKG-MMR-v2`** (`verify_mmr_inclusion_v2_inner`, `verify_mmr_consistency_v2_inner`),
//!    delegada ao crate compartilhado `arkhe-mmr`.
//! 2. **MMR v1 (`v2-pqc` attestation)** (`mmr_root_from_leaves`,
//!    `mmr_inclusion_proof_from_leaves`, `mmr_consistency_proof_from_leaves`,
//!    `verify_mmr_inclusion_inner`, `verify_mmr_consistency_inner`, `MmrConsistencyProof`).
//! 3. **MMR `.ovb` v2** (`compute_mmr_peaks`, `bag_mmr_peaks`, `compute_mmr_root`,
//!    `verify_mmr_consistency`) usada pelo verificador de pacotes offline `.ovb`.

use arkhe_verify_primitives::{MmrProfile, MmrProfilePolicy};
use serde::{Deserialize, Serialize};

use crate::encoding::decode_fixed_hex;
use crate::error::VerifyError;
use crate::hash::{blake3_domain, ct_eq_digest, BLAKE3_LEN};

fn require_mmr_profile(policy: &MmrProfilePolicy, profile: MmrProfile) -> Result<(), VerifyError> {
    policy
        .require_allowed(profile)
        .map_err(|err| VerifyError::DisallowedMmrProfile(err.to_string()))
}

// ---------------------------------------------------------------------------
// 1. AKG-MMR-v2 (delegada a `arkhe-mmr`)
// ---------------------------------------------------------------------------

/// Verifica uma prova de inclusão `AKG-MMR-v2` serializada em JSON sob
/// [`MmrProfilePolicy`] explícita.
pub fn verify_mmr_inclusion_v2_with_policy(
    leaf_hex: &str,
    proof_json: &str,
    expected_root_hex: &str,
    policy: &MmrProfilePolicy,
) -> Result<(), VerifyError> {
    require_mmr_profile(policy, MmrProfile::AkgMmrV2)?;
    verify_mmr_inclusion_v2_inner(leaf_hex, proof_json, expected_root_hex)
}

/// Verifica uma prova de consistência M-para-N `AKG-MMR-v2` serializada em JSON
/// sob [`MmrProfilePolicy`] explícita.
pub fn verify_mmr_consistency_v2_with_policy(
    old_root_hex: &str,
    new_root_hex: &str,
    proof_json: &str,
    policy: &MmrProfilePolicy,
) -> Result<(), VerifyError> {
    require_mmr_profile(policy, MmrProfile::AkgMmrV2)?;
    verify_mmr_consistency_v2_inner(old_root_hex, new_root_hex, proof_json)
}

/// Verifica uma prova de inclusão `arkhe-mmr/root/v1` em modo somente leitura,
/// exigindo autorização explícita em [`MmrProfilePolicy`].
pub fn verify_mmr_inclusion_v1_with_policy(
    leaf: &[u8],
    leaf_index: u64,
    tree_size: u64,
    proof: &[u8],
    root_hex: &str,
    policy: &MmrProfilePolicy,
) -> Result<(), VerifyError> {
    require_mmr_profile(policy, MmrProfile::LegacyRootV1)?;
    verify_mmr_inclusion_inner(leaf, leaf_index, tree_size, proof, root_hex)
}

/// Verifica uma prova de consistência `arkhe-mmr/root/v1` em modo somente leitura,
/// exigindo autorização explícita em [`MmrProfilePolicy`].
pub fn verify_mmr_consistency_v1_with_policy(
    first_size: u64,
    second_size: u64,
    first_root_hex: &str,
    second_root_hex: &str,
    proof: &MmrConsistencyProof,
    policy: &MmrProfilePolicy,
) -> Result<(), VerifyError> {
    require_mmr_profile(policy, MmrProfile::LegacyRootV1)?;
    verify_mmr_consistency_inner(
        first_size,
        second_size,
        first_root_hex,
        second_root_hex,
        proof,
    )
}

/// Verifica consistência `.ovb` v2 em modo somente leitura, exigindo autorização
/// explícita em [`MmrProfilePolicy`].
pub fn verify_ovb_mmr_consistency_with_policy(
    leaf_digests: &[[u8; BLAKE3_LEN]],
    expected_peaks: &[[u8; BLAKE3_LEN]],
    expected_root: &[u8; BLAKE3_LEN],
    policy: &MmrProfilePolicy,
) -> Result<[u8; BLAKE3_LEN], VerifyError> {
    require_mmr_profile(policy, MmrProfile::LegacyOvbV2)?;
    verify_mmr_consistency(leaf_digests, expected_peaks, expected_root)
}

/// Verifica um checkpoint legado `arkhe-mmr@1` (`arkhe-wormgraph`) em modo
/// somente leitura, exigindo autorização explícita em [`MmrProfilePolicy`].
pub fn verify_wormgraph_mmr_at_1_with_policy(
    record_hashes: &[[u8; BLAKE3_LEN]],
    expected_peaks: &[[u8; BLAKE3_LEN]],
    expected_root: &[u8; BLAKE3_LEN],
    policy: &MmrProfilePolicy,
) -> Result<[u8; BLAKE3_LEN], VerifyError> {
    require_mmr_profile(policy, MmrProfile::LegacyWormgraphV1)?;
    if record_hashes.is_empty() {
        return Err(VerifyError::InvalidMmr(
            "checkpoint arkhe-mmr@1 não pode ter zero folhas".to_string(),
        ));
    }

    let leaf_count = record_hashes.len() as u64;
    let mmr_size = 2 * leaf_count - u64::from(leaf_count.count_ones());
    let computed_peaks = compute_mmr_peaks(record_hashes);
    if computed_peaks.len() != expected_peaks.len() {
        return Err(VerifyError::InvalidMmr(format!(
            "contagem de picos arkhe-mmr@1 não confere (esperado {}, calculado {})",
            expected_peaks.len(),
            computed_peaks.len()
        )));
    }
    for (idx, (computed, expected)) in computed_peaks.iter().zip(expected_peaks.iter()).enumerate()
    {
        if !ct_eq_digest(computed, expected) {
            return Err(VerifyError::InvalidMmr(format!(
                "pico arkhe-mmr@1 #{idx} não confere"
            )));
        }
    }

    let computed_root = bag_wormgraph_mmr_at_1_peaks(&computed_peaks, mmr_size);
    if !ct_eq_digest(&computed_root, expected_root) {
        return Err(VerifyError::InvalidMmr(
            "raiz arkhe-mmr@1 recalculada não confere com a declarada".to_string(),
        ));
    }
    Ok(computed_root)
}

fn bag_wormgraph_mmr_at_1_peaks(peaks: &[[u8; BLAKE3_LEN]], mmr_size: u64) -> [u8; BLAKE3_LEN] {
    let (&last, init) = peaks.split_last().expect("non-empty arkhe-mmr@1 peaks");
    let mut acc = last;
    for peak in init.iter().rev() {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&[0x02]);
        hasher.update(&mmr_size.to_be_bytes());
        hasher.update(peak);
        hasher.update(&acc);
        acc = *hasher.finalize().as_bytes();
    }
    acc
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
// 2. MMR v1 (BLAKE3, usada por `v2-pqc` attestations e `arkhe-verify`)
// ---------------------------------------------------------------------------

/// Separador de domínio para bagging de picos da MMR v1.
const MMR_ROOT_DOMAIN: &[u8] = b"arkhe-mmr/root/v1";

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

/// Combina os picos (ordenados da maior montanha para a menor) na raiz da MMR v1.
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
///
/// Cada entrada `(start_leaf, height)` indica uma árvore perfeita de `2^height`
/// folhas começando em `start_leaf`.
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

/// Calcula a raiz de uma árvore perfeita de `2^h` hashes de folha.
fn perfect_tree_root(leaf_hashes: &[[u8; BLAKE3_LEN]]) -> [u8; BLAKE3_LEN] {
    debug_assert!(!leaf_hashes.is_empty() && leaf_hashes.len().is_power_of_two());
    let mut level = leaf_hashes.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for [left, right] in level.as_chunks::<2>().0 {
            next.push(mmr_node_hash(left, right));
        }
        level = next;
    }
    level[0]
}

/// Calcula todos os picos da MMR v1 a partir das folhas brutas.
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
        for [left, right] in level.as_chunks::<2>().0 {
            next.push(mmr_node_hash(left, right));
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
    let mut chunks = proof.as_chunks::<BLAKE3_LEN>().0.iter();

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
            "tamanhos inválidos: first_size={first_size}, second_size={second_size}"
        )));
    }

    let leaf_hashes: Vec<[u8; BLAKE3_LEN]> = leaves.iter().map(|l| mmr_leaf_hash(l)).collect();
    let old_peaks: Vec<[u8; BLAKE3_LEN]> = mountain_ranges(first_size)
        .into_iter()
        .map(|(start, height)| {
            let size = 1usize << height;
            perfect_tree_root(&leaf_hashes[start as usize..start as usize + size])
        })
        .collect();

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

// ---------------------------------------------------------------------------
// 3. MMR `.ovb` v2 (right-to-left peak bagging usada por `ovb.rs`)
// ---------------------------------------------------------------------------

/// Domain prefix for OVB MMR peak bagging.
const MMR_BAG_PREFIX: &[u8] = &[0x02];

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

/// Bags the MMR peaks right-to-left into a single 32-byte MMR root.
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
        acc = blake3_domain(MMR_BAG_PREFIX, &buf);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::blake3_bytes;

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

        // Tampered leaf fails cleanly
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

        // Malformed JSON and forged bounds never panic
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

    #[test]
    fn mmr_peaks_and_root_detect_single_leaf_tamper() {
        let leaves: Vec<[u8; 32]> = (0..12u32)
            .map(|i| blake3_bytes(format!("receipt-{i}").as_bytes()))
            .collect();
        let peaks = compute_mmr_peaks(&leaves);
        assert_eq!(peaks.len(), 2);
        let root = compute_mmr_root(&leaves);
        assert!(verify_mmr_consistency(&leaves, &peaks, &root).is_ok());

        let mut tampered = leaves.clone();
        tampered[5][0] ^= 0x01;
        assert!(verify_mmr_consistency(&tampered, &peaks, &root).is_err());
    }

    #[test]
    fn attestation_mmr_inclusion_and_consistency_roundtrip() {
        let leaves: Vec<Vec<u8>> = (0..7u32)
            .map(|i| format!("leaf-{i}").into_bytes())
            .collect();
        let root_3 = crate::encoding::encode_hex(&mmr_root_from_leaves(&leaves[..3]));
        let root_7 = crate::encoding::encode_hex(&mmr_root_from_leaves(&leaves));

        let proof = mmr_inclusion_proof_from_leaves(&leaves, 4).expect("inclusion proof");
        assert!(verify_mmr_inclusion_inner(&leaves[4], 4, 7, &proof, &root_7).is_ok());
        assert!(verify_mmr_inclusion_inner(b"tampered", 4, 7, &proof, &root_7).is_err());

        let cons = mmr_consistency_proof_from_leaves(&leaves, 3).expect("consistency proof");
        assert!(verify_mmr_consistency_inner(3, 7, &root_3, &root_7, &cons).is_ok());
    }

    #[test]
    fn mmr_profile_policy_enforces_akg_mmr_v2_by_default_and_gates_legacy_profiles() {
        let strict = MmrProfilePolicy::default();

        // 1. AKG-MMR-v2 succeeds under default strict policy.
        let mut mmr = arkhe_mmr::Mmr::new();
        let leaf = blake3_bytes(b"v2-leaf");
        mmr.append(leaf);
        let inc = mmr.generate_proof(0).expect("proof");
        let inc_json = serde_json::to_string(&inc).expect("json");
        assert!(verify_mmr_inclusion_v2_with_policy(
            &hex::encode(leaf),
            &inc_json,
            &hex::encode(mmr.root()),
            &strict
        )
        .is_ok());

        // 2. Legacy arkhe-mmr/root/v1 fails closed under default policy, succeeds with explicit opt-in.
        let v1_leaves = vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()];
        let v1_root = crate::encoding::encode_hex(&mmr_root_from_leaves(&v1_leaves));
        let v1_proof = mmr_inclusion_proof_from_leaves(&v1_leaves, 1).expect("v1 proof");
        assert!(matches!(
            verify_mmr_inclusion_v1_with_policy(&v1_leaves[1], 1, 3, &v1_proof, &v1_root, &strict),
            Err(VerifyError::DisallowedMmrProfile(_))
        ));
        let allow_v1 = strict.with_legacy_root_v1();
        assert!(verify_mmr_inclusion_v1_with_policy(
            &v1_leaves[1],
            1,
            3,
            &v1_proof,
            &v1_root,
            &allow_v1
        )
        .is_ok());

        // 3. Legacy .ovb v2 fails closed under default policy, succeeds with explicit opt-in.
        let ovb_leaves: Vec<[u8; 32]> = (0..5u8).map(|i| blake3_bytes(&[i])).collect();
        let ovb_peaks = compute_mmr_peaks(&ovb_leaves);
        let ovb_root = bag_mmr_peaks(&ovb_peaks);
        assert!(matches!(
            verify_ovb_mmr_consistency_with_policy(&ovb_leaves, &ovb_peaks, &ovb_root, &strict),
            Err(VerifyError::DisallowedMmrProfile(_))
        ));
        let allow_ovb = strict.with_legacy_ovb_v2();
        assert!(verify_ovb_mmr_consistency_with_policy(
            &ovb_leaves,
            &ovb_peaks,
            &ovb_root,
            &allow_ovb
        )
        .is_ok());

        // 4. Legacy arkhe-mmr@1 fails closed under default policy, succeeds with explicit opt-in.
        let wg_mmr_size =
            2 * (ovb_leaves.len() as u64) - u64::from((ovb_leaves.len() as u64).count_ones());
        let wg_root = bag_wormgraph_mmr_at_1_peaks(&ovb_peaks, wg_mmr_size);
        assert_ne!(wg_root, ovb_root);
        assert!(matches!(
            verify_wormgraph_mmr_at_1_with_policy(&ovb_leaves, &ovb_peaks, &wg_root, &strict),
            Err(VerifyError::DisallowedMmrProfile(_))
        ));
        let allow_wg = strict.with_legacy_wormgraph_v1();
        assert!(verify_wormgraph_mmr_at_1_with_policy(
            &ovb_leaves,
            &ovb_peaks,
            &wg_root,
            &allow_wg
        )
        .is_ok());
    }
}
