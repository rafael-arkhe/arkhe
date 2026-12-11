//! RFC 6962 §2.1 Merkle Tree Hashing and inclusion proof verification.

use std::fmt;

use crate::hash::{sha256_bytes, Sha256Hasher, SHA256_LEN};

/// Maximum depth of a Merkle inclusion proof for a `u64`-indexed tree.
pub const MAX_INCLUSION_PROOF_NODES: usize = 64;

/// Error returned when verifying an RFC 6962 Merkle inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MerkleError {
    /// The tree is empty or `leaf_index >= tree_size`.
    IndexOutOfRange,
    /// The proof contains more than 64 sibling digests.
    ProofTooLong,
    /// The proof byte slice length is not a multiple of 32 bytes.
    InvalidProofByteLength {
        /// Actual byte length of the proof slice.
        actual: usize,
    },
    /// The proof contains trailing nodes after reaching the root.
    ExcessProofNodes,
    /// The reconstructed root does not match the expected root (or the proof
    /// ended before reaching the root).
    RootMismatch,
}

impl fmt::Display for MerkleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IndexOutOfRange => {
                write!(
                    f,
                    "the index of the leaf being verified exceeds the number of leaves in the tree"
                )
            }
            Self::ProofTooLong => write!(f, "inclusion proof exceeds maximum depth"),
            Self::InvalidProofByteLength { actual } => {
                write!(
                    f,
                    "proof byte length ({actual}) is not a multiple of {SHA256_LEN}"
                )
            }
            Self::ExcessProofNodes => write!(f, "excess inclusion proof nodes"),
            Self::RootMismatch => write!(f, "this root hash doesn't match the proof's root hash"),
        }
    }
}

impl std::error::Error for MerkleError {}

/// Computes an RFC 6962 §2.1 leaf hash: `SHA-256(0x00 || leaf)`.
#[must_use]
pub fn leaf_hash(leaf: &[u8]) -> [u8; SHA256_LEN] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(&[0x00]);
    hasher.update(leaf);
    hasher.finalize_bytes()
}

/// Computes an RFC 6962 §2.1 interior node hash: `SHA-256(0x01 || left || right)`.
#[must_use]
pub fn node_hash(left: &[u8; SHA256_LEN], right: &[u8; SHA256_LEN]) -> [u8; SHA256_LEN] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(&[0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize_bytes()
}

/// Computes the RFC 6962 §2.1 Merkle Tree Hash (`MTH`) of a slice of leaves.
///
/// An empty slice returns `SHA-256("")` as specified by RFC 6962 §2.1.
#[must_use]
pub fn merkle_root_from_leaves<T: AsRef<[u8]>>(leaves: &[T]) -> [u8; SHA256_LEN] {
    match leaves.len() {
        0 => sha256_bytes(b""),
        1 => leaf_hash(leaves[0].as_ref()),
        n => {
            let k = n.next_power_of_two() / 2;
            node_hash(
                &merkle_root_from_leaves(&leaves[..k]),
                &merkle_root_from_leaves(&leaves[k..]),
            )
        }
    }
}

/// Builds an RFC 6962 §2.1.1 Merkle audit (inclusion) path for `leaf_index`
/// within `leaves`, or returns `None` if `leaf_index >= leaves.len()`.
#[must_use]
pub fn inclusion_proof<T: AsRef<[u8]>>(
    leaves: &[T],
    leaf_index: usize,
) -> Option<Vec<[u8; SHA256_LEN]>> {
    let n = leaves.len();
    if leaf_index >= n {
        return None;
    }
    if n == 1 {
        return Some(Vec::new());
    }
    let k = n.next_power_of_two() / 2;
    if leaf_index < k {
        let mut path = inclusion_proof(&leaves[..k], leaf_index)?;
        path.push(merkle_root_from_leaves(&leaves[k..]));
        Some(path)
    } else {
        let mut path = inclusion_proof(&leaves[k..], leaf_index - k)?;
        path.push(merkle_root_from_leaves(&leaves[..k]));
        Some(path)
    }
}

/// Verifies an RFC 6962 §2.1.1 inclusion proof given as a slice of 32-byte
/// sibling digests.
pub fn verify_inclusion(
    leaf: &[u8],
    leaf_index: u64,
    tree_size: u64,
    path: &[[u8; SHA256_LEN]],
    root: &[u8; SHA256_LEN],
) -> Result<(), MerkleError> {
    if tree_size == 0 || leaf_index >= tree_size {
        return Err(MerkleError::IndexOutOfRange);
    }
    if path.len() > MAX_INCLUSION_PROOF_NODES {
        return Err(MerkleError::ProofTooLong);
    }
    let (mut position, mut last) = (leaf_index, tree_size - 1);
    let mut hash = leaf_hash(leaf);
    for sibling in path {
        if last == 0 {
            return Err(MerkleError::ExcessProofNodes);
        }
        if position & 1 == 1 || position == last {
            hash = node_hash(sibling, &hash);
            while position != 0 && position & 1 == 0 {
                position >>= 1;
                last >>= 1;
            }
        } else {
            hash = node_hash(&hash, sibling);
        }
        position >>= 1;
        last >>= 1;
    }
    if last != 0 || &hash != root {
        return Err(MerkleError::RootMismatch);
    }
    Ok(())
}

/// Verifies an RFC 6962 §2.1.1 inclusion proof given as concatenated 32-byte
/// sibling digests (`n * 32` bytes).
pub fn verify_inclusion_bytes(
    leaf: &[u8],
    leaf_index: u64,
    tree_size: u64,
    proof_bytes: &[u8],
    root: &[u8; SHA256_LEN],
) -> Result<(), MerkleError> {
    if !proof_bytes.len().is_multiple_of(SHA256_LEN) {
        return Err(MerkleError::InvalidProofByteLength {
            actual: proof_bytes.len(),
        });
    }
    if tree_size == 0 || leaf_index >= tree_size {
        return Err(MerkleError::IndexOutOfRange);
    }
    let node_count = proof_bytes.len() / SHA256_LEN;
    if node_count > MAX_INCLUSION_PROOF_NODES {
        return Err(MerkleError::ProofTooLong);
    }
    let (mut position, mut last) = (leaf_index, tree_size - 1);
    let mut hash = leaf_hash(leaf);
    let (siblings, _) = proof_bytes.as_chunks::<SHA256_LEN>();
    for sibling in siblings {
        if last == 0 {
            return Err(MerkleError::ExcessProofNodes);
        }
        if position & 1 == 1 || position == last {
            hash = node_hash(sibling, &hash);
            while position != 0 && position & 1 == 0 {
                position >>= 1;
                last >>= 1;
            }
        } else {
            hash = node_hash(&hash, sibling);
        }
        position >>= 1;
        last >>= 1;
    }
    if last != 0 || &hash != root {
        return Err(MerkleError::RootMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::encode_hex;

    const RFC6962_MTH: [&str; 8] = [
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
        "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
        "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
        "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
        "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
    ];

    fn rfc6962_leaves() -> Vec<Vec<u8>> {
        vec![
            vec![],
            vec![0x00],
            vec![0x10],
            vec![0x20, 0x21],
            vec![0x30, 0x31],
            vec![0x40, 0x41, 0x42, 0x43],
            vec![0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57],
            vec![
                0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d,
                0x6e, 0x6f,
            ],
        ]
    }

    #[test]
    fn matches_rfc6962_known_answer_vectors_and_proofs() {
        let batch = rfc6962_leaves();
        for (idx, expected_hex) in RFC6962_MTH.iter().enumerate() {
            let n = idx + 1;
            let slice = &batch[..n];
            let root = merkle_root_from_leaves(slice);
            assert_eq!(&encode_hex(&root), expected_hex);
            for (leaf_idx, leaf) in slice.iter().enumerate() {
                let path = inclusion_proof(slice, leaf_idx).expect("proof");
                assert_eq!(
                    verify_inclusion(leaf, leaf_idx as u64, n as u64, &path, &root),
                    Ok(())
                );
                let flat: Vec<u8> = path.iter().flat_map(|h| h.iter().copied()).collect();
                assert_eq!(
                    verify_inclusion_bytes(leaf, leaf_idx as u64, n as u64, &flat, &root),
                    Ok(())
                );
            }
        }
    }

    #[test]
    fn rejects_empty_tree_excess_nodes_and_bad_lengths() {
        let empty_root = merkle_root_from_leaves::<Vec<u8>>(&[]);
        assert_eq!(
            verify_inclusion(b"", 0, 0, &[], &empty_root),
            Err(MerkleError::IndexOutOfRange)
        );
        let root = merkle_root_from_leaves(&[b"only"]);
        assert_eq!(
            verify_inclusion(b"only", 0, 1, &[[0u8; 32]], &root),
            Err(MerkleError::ExcessProofNodes)
        );
        assert_eq!(
            verify_inclusion_bytes(b"only", 0, 1, &[0u8; 31], &root),
            Err(MerkleError::InvalidProofByteLength { actual: 31 })
        );
    }
}
