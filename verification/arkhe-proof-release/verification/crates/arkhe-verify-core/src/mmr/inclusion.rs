//! `AKG-MMR-v2` proof adapter delegating all hashing, peak bagging, and verification
//! to the shared `arkhe-mmr` crate.

use crate::error::VerifyError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProofStep {
    pub kind: String,
    pub direction: String,
    pub hash: [u8; 32],
}

/// Builds the `AKG-MMR-v2` root and O(log N) inclusion proof steps for `target`
/// by delegating directly to `arkhe_mmr::Mmr`.
pub fn build_root_and_proof(
    leaves: &[Vec<u8>],
    target: usize,
) -> Result<([u8; 32], Vec<ProofStep>), VerifyError> {
    if leaves.is_empty() {
        return Err(VerifyError::InvalidInput("empty MMR".into()));
    }
    if target >= leaves.len() {
        return Err(VerifyError::InvalidInput("target out of range".into()));
    }

    let mmr = arkhe_mmr::Mmr::from_raw_leaves(leaves);
    let root = mmr.root();
    let core_proof = mmr
        .generate_proof(target)
        .map_err(|e| VerifyError::InvalidInput(e.to_string()))?;

    let steps = core_proof
        .hashes
        .into_iter()
        .zip(core_proof.directions)
        .map(|(hash, direction)| {
            let kind = if direction.starts_with("bag_peak_") {
                "bag".to_string()
            } else {
                "node".to_string()
            };
            ProofStep {
                kind,
                direction,
                hash,
            }
        })
        .collect();

    Ok((root, steps))
}

/// Verifies membership against `expected_root` using `arkhe_mmr` primitives when the
/// caller does not supply `leaf_index` explicitly. Never panics on untrusted input.
pub fn verify_proof(
    leaf: &[u8],
    leaf_count: usize,
    proof: &[ProofStep],
    expected_root: &[u8; 32],
) -> Result<bool, VerifyError> {
    if leaf_count == 0 {
        return Err(VerifyError::InvalidInput("empty MMR".into()));
    }
    if (leaf_count as u64) > u64::MAX / 2 {
        return Err(VerifyError::InvalidInput("MMR size overflow".into()));
    }
    if proof.len() > arkhe_mmr::MAX_INCLUSION_PROOF_HASHES {
        return Err(VerifyError::InvalidInput("MMR proof too large".into()));
    }

    let layout = arkhe_mmr::mountain_layout(leaf_count as u64);
    let node_count = proof.iter().take_while(|s| s.kind == "node").count();
    let bag_steps = &proof[node_count..];
    if !bag_steps.iter().all(|s| s.kind == "bag") {
        return Err(VerifyError::InvalidInput("invalid MMR proof shape".into()));
    }
    if bag_steps.len() != layout.len().saturating_sub(1) {
        return Err(VerifyError::InvalidInput("invalid MMR proof shape".into()));
    }

    // Reconstruct the leaf's mountain peak using `arkhe_mmr::leaf_hash` and `arkhe_mmr::node_hash`.
    let mut cur = arkhe_mmr::leaf_hash(leaf);
    for step in &proof[..node_count] {
        cur = match step.direction.as_str() {
            "left" => arkhe_mmr::node_hash(&step.hash, &cur),
            "right" => arkhe_mmr::node_hash(&cur, &step.hash),
            _ => return Err(VerifyError::InvalidInput("invalid proof step".into())),
        };
    }

    // Assemble peaks and delegate bagging to `arkhe_mmr::bag_peaks`.
    let mut peaks: Vec<Option<[u8; 32]>> = vec![None; layout.len()];
    for step in bag_steps {
        let idx = step
            .direction
            .strip_prefix("bag_peak_")
            .and_then(|s| s.parse::<usize>().ok())
            .ok_or_else(|| VerifyError::InvalidInput("invalid bag peak direction".into()))?;
        if idx >= layout.len() || peaks[idx].is_some() {
            return Err(VerifyError::InvalidInput(
                "invalid or duplicate bag peak".into(),
            ));
        }
        peaks[idx] = Some(step.hash);
    }

    // Exactly one peak slot must remain unfilled (the leaf's own mountain), and its height must match `node_count`.
    let mut missing_idx = None;
    for (i, slot) in peaks.iter().enumerate() {
        if slot.is_none() {
            if missing_idx.is_some() {
                return Err(VerifyError::InvalidInput("invalid MMR proof shape".into()));
            }
            missing_idx = Some(i);
        }
    }
    let target_peak_idx =
        missing_idx.ok_or_else(|| VerifyError::InvalidInput("invalid MMR proof shape".into()))?;
    if layout[target_peak_idx].2 as usize != node_count {
        return Err(VerifyError::InvalidInput("invalid MMR proof shape".into()));
    }
    peaks[target_peak_idx] = Some(cur);

    let resolved: Vec<[u8; 32]> = peaks
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| VerifyError::InvalidInput("invalid MMR proof shape".into()))?;

    Ok(arkhe_mmr::bag_peaks(leaf_count as u64, &resolved) == *expected_root)
}

/// Verifies both membership and the claimed `leaf_index` under `AKG-MMR-v2` by
/// delegating directly to `arkhe_mmr::verify_inclusion_proof_bytes_checked`.
pub fn verify_proof_at(
    leaf: &[u8],
    leaf_count: usize,
    leaf_index: usize,
    proof: &[ProofStep],
    expected_root: &[u8; 32],
) -> Result<bool, VerifyError> {
    if leaf_count == 0 || leaf_index >= leaf_count {
        return Err(VerifyError::InvalidInput(
            "invalid MMR leaf position".into(),
        ));
    }
    if (leaf_count as u64) > u64::MAX / 2 {
        return Err(VerifyError::InvalidInput("MMR size overflow".into()));
    }
    if proof.len() > arkhe_mmr::MAX_INCLUSION_PROOF_HASHES {
        return Err(VerifyError::InvalidInput("MMR proof too large".into()));
    }

    let mut hashes = Vec::with_capacity(proof.len());
    let mut directions = Vec::with_capacity(proof.len());
    for step in proof {
        match step.kind.as_str() {
            "node" if matches!(step.direction.as_str(), "left" | "right") => {}
            "bag" if step.direction.starts_with("bag_peak_") => {}
            _ => return Err(VerifyError::InvalidInput("invalid proof step".into())),
        }
        hashes.push(step.hash);
        directions.push(step.direction.clone());
    }

    let core_proof = arkhe_mmr::InclusionProof {
        profile: arkhe_mmr::PROFILE_ID.to_string(),
        leaf_index: leaf_index as u64,
        total_leaves: leaf_count as u64,
        hashes,
        directions,
    };

    match arkhe_mmr::verify_inclusion_proof_bytes_checked(leaf, &core_proof, expected_root) {
        Ok(()) => Ok(true),
        Err(arkhe_mmr::MmrError::RootMismatch) => Ok(false),
        Err(e) => Err(VerifyError::InvalidInput(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_akg_mmr_v2_golden_vector_mmr_007() {
        let leaves: Vec<Vec<u8>> = (1u8..=7)
            .map(|i| {
                let mut b = [0u8; 32];
                b[31] = i;
                b.to_vec()
            })
            .collect();
        let (root, steps) = build_root_and_proof(&leaves, 2).unwrap();
        assert_eq!(
            hex::encode(root),
            "4a31cdeab4b3724e5b70bf417f6c790d0493daa0ccacaa04fc7e74d5e2db0cfe"
        );
        assert!(verify_proof_at(&leaves[2], 7, 2, &steps, &root).unwrap());
        assert!(verify_proof(&leaves[2], 7, &steps, &root).unwrap());

        // Wrong index is rejected
        assert!(verify_proof_at(&leaves[2], 7, 3, &steps, &root).is_err());

        // Tampered leaf returns Ok(false)
        let mut tampered = leaves[2].clone();
        tampered[0] ^= 0xFF;
        assert!(!verify_proof_at(&tampered, 7, 2, &steps, &root).unwrap());
    }
}
