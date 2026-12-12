//! Normative `AKG-MMR-v2` Merkle Mountain Range bindings for `arkhe-evidence`,
//! backed directly by the shared `arkhe-mmr` crate.
//!
//! Historical `b"arkhe-mmr/root/v1"` verification is isolated behind the optional
//! `legacy-mmr-v1` Cargo feature (deprecated, read-only, scheduled for removal
//! on `2027-06-30`).

pub const BLAKE3_LEN: usize = 32;

/// Legacy profile tag for pre-migration `arkhe-evidence` checkpoints (`b"arkhe-mmr/root/v1"`).
pub const LEGACY_MMR_V1_PROFILE_ID: &str = "arkhe-mmr/root/v1";

/// Mandatory removal deadline for the `legacy-mmr-v1` read-only compatibility adapter.
pub const LEGACY_MMR_V1_REMOVAL_DATE: &str = "2027-06-30";

pub use arkhe_mmr::{
    bag_hash, bag_peaks, empty_root, leaf_hash, mountain_layout, node_hash,
    verify_consistency_proof, verify_consistency_proof_checked, verify_inclusion_proof,
    verify_inclusion_proof_bytes_checked, verify_inclusion_proof_checked, ConsistencyProof,
    InclusionProof, Mmr, MmrError, PROFILE_DIGEST_HEX, PROFILE_ID, PROFILE_VERSION,
};

/// Canonical `AKG-MMR-v2` append-only consistency proof type emitted by `EvidentialDaemon`.
pub type MmrConsistencyProof = arkhe_mmr::ConsistencyProof;

/// Deprecated read-only compatibility verifier for historical `b"arkhe-mmr/root/v1"` checkpoints.
///
/// Restricted strictly to historical anchor reads in `verify_records_against_anchor`.
/// No new checkpoints or proofs may be emitted in this format.
/// Scheduled for removal on `2027-06-30`.
#[cfg(feature = "legacy-mmr-v1")]
#[deprecated(
    since = "0.2.0",
    note = "Legacy read-only b\"arkhe-mmr/root/v1\" verifier; migrate to AKG-MMR-v2. Scheduled for removal on 2027-06-30."
)]
pub mod legacy_v1 {
    use super::BLAKE3_LEN;

    const MMR_ROOT_DOMAIN: &[u8] = b"arkhe-mmr/root/v1";

    #[deprecated(
        since = "0.2.0",
        note = "Legacy b\"arkhe-mmr/root/v1\" leaf hash; scheduled for removal on 2027-06-30."
    )]
    pub fn mmr_leaf_hash(leaf: &[u8]) -> [u8; BLAKE3_LEN] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&[0x00]);
        hasher.update(leaf);
        *hasher.finalize().as_bytes()
    }

    #[deprecated(
        since = "0.2.0",
        note = "Legacy b\"arkhe-mmr/root/v1\" node hash; scheduled for removal on 2027-06-30."
    )]
    pub fn mmr_node_hash(left: &[u8; BLAKE3_LEN], right: &[u8; BLAKE3_LEN]) -> [u8; BLAKE3_LEN] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&[0x01]);
        hasher.update(left);
        hasher.update(right);
        *hasher.finalize().as_bytes()
    }

    #[deprecated(
        since = "0.2.0",
        note = "Legacy b\"arkhe-mmr/root/v1\" peak bagging; scheduled for removal on 2027-06-30."
    )]
    #[allow(deprecated)]
    pub fn bag_mmr_peaks(leaf_count: u64, peaks: &[[u8; BLAKE3_LEN]]) -> [u8; BLAKE3_LEN] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MMR_ROOT_DOMAIN);
        hasher.update(&leaf_count.to_be_bytes());
        for peak in peaks {
            hasher.update(peak);
        }
        *hasher.finalize().as_bytes()
    }

    fn mountain_ranges(leaf_count: u64) -> Vec<(u64, u32)> {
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

    #[allow(deprecated, clippy::chunks_exact_to_as_chunks)]
    fn perfect_tree_root(leaf_hashes: &[[u8; BLAKE3_LEN]]) -> [u8; BLAKE3_LEN] {
        debug_assert!(!leaf_hashes.is_empty() && leaf_hashes.len().is_power_of_two());
        let mut level = leaf_hashes.to_vec();
        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len() / 2);
            for pair in level.chunks_exact(2) {
                next.push(mmr_node_hash(&pair[0], &pair[1]));
            }
            level = next;
        }
        level[0]
    }

    /// Computes the legacy `b"arkhe-mmr/root/v1"` root for the first `size` leaves (read-only).
    #[deprecated(
        since = "0.2.0",
        note = "Read-only historical b\"arkhe-mmr/root/v1\" root computation; scheduled for removal on 2027-06-30."
    )]
    #[allow(deprecated)]
    pub fn root_at_v1(leaves: &[Vec<u8>], size: u64) -> Option<[u8; BLAKE3_LEN]> {
        let size_usize = usize::try_from(size).ok()?;
        if size_usize > leaves.len() {
            return None;
        }
        let leaf_hashes: Vec<[u8; BLAKE3_LEN]> = leaves[..size_usize]
            .iter()
            .map(|leaf| mmr_leaf_hash(leaf))
            .collect();
        let mut peaks = Vec::new();
        for (start, height) in mountain_ranges(size) {
            let len = 1usize << height;
            peaks.push(perfect_tree_root(
                &leaf_hashes[start as usize..start as usize + len],
            ));
        }
        Some(bag_mmr_peaks(size, &peaks))
    }
}
