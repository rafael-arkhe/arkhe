//! BLAKE3-based append-only Merkle Mountain Range (MMR) verification.
//!
//! Leaves are domain-separated with `0x00 || leaf_digest`, internal nodes with
//! `0x01 || left || right`, and peaks are bagged right-to-left with
//! `0x02 || left_peak || right_bagged` to produce the canonical 32-byte MMR root.

use crate::blake3_hash::{blake3_domain, ct_eq_digest, BLAKE3_LEN};
use crate::error::VerifyError;

/// Domain prefix for MMR leaf nodes.
const MMR_LEAF_PREFIX: &[u8] = &[0x00];
/// Domain prefix for MMR internal nodes.
const MMR_NODE_PREFIX: &[u8] = &[0x01];
/// Domain prefix for MMR peak bagging.
const MMR_BAG_PREFIX: &[u8] = &[0x02];

/// Hashes a 32-byte leaf digest into an MMR leaf node.
#[must_use]
pub fn mmr_leaf_hash(leaf_digest: &[u8; BLAKE3_LEN]) -> [u8; BLAKE3_LEN] {
    blake3_domain(MMR_LEAF_PREFIX, leaf_digest)
}

/// Hashes two child nodes into an MMR internal node.
#[must_use]
pub fn mmr_node_hash(left: &[u8; BLAKE3_LEN], right: &[u8; BLAKE3_LEN]) -> [u8; BLAKE3_LEN] {
    let mut buf = [0u8; BLAKE3_LEN * 2];
    buf[..BLAKE3_LEN].copy_from_slice(left);
    buf[BLAKE3_LEN..].copy_from_slice(right);
    blake3_domain(MMR_NODE_PREFIX, &buf)
}

/// Computes the ordered MMR peaks (from tallest mountain on the left to
/// smallest mountain on the right) for the given leaf digests.
#[must_use]
pub fn compute_mmr_peaks(leaf_digests: &[[u8; BLAKE3_LEN]]) -> Vec<[u8; BLAKE3_LEN]> {
    // Stack of (height, hash). Whenever two adjacent entries share the same
    // height, merge them into a parent of height + 1.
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

/// Computes the canonical MMR root for `leaf_digests`.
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
    use crate::blake3_hash::blake3_bytes;

    #[test]
    fn mmr_peaks_and_root_detect_single_leaf_tamper() {
        let leaves: Vec<[u8; 32]> = (0..12u32)
            .map(|i| blake3_bytes(format!("receipt-{i}").as_bytes()))
            .collect();
        let peaks = compute_mmr_peaks(&leaves);
        // 12 in binary is 1100 -> 2 mountains (sizes 8 and 4)
        assert_eq!(peaks.len(), 2);
        let root = bag_mmr_peaks(&peaks);
        assert!(verify_mmr_consistency(&leaves, &peaks, &root).is_ok());

        let mut tampered = leaves.clone();
        tampered[3][0] ^= 0x01;
        assert!(verify_mmr_consistency(&tampered, &peaks, &root).is_err());
    }
}
