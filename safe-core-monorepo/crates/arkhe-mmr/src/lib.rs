//! Normative `AKG-MMR-v2` Merkle Mountain Range (MMR) implementation (`no_std` + `alloc`).
//!
//! Parameters (per `spec/mmr-profile-v2.md`):
//! - Hash function: `BLAKE3` (32-byte digest)
//! - Leaf domain separation: `LeafHash = BLAKE3(0x00 || leaf)`
//! - Internal node domain separation: `NodeHash = BLAKE3(0x01 || left || right)`
//! - Bagging domain separation: `BagHash = BLAKE3(0x02 || total_leaves_u64_le || right_acc || left_peak)`
//! - Bagging order: right-to-left over peaks ordered left-to-right (largest mountain to smallest)
//! - Single peak: returned directly without `BagHash`
//! - Empty tree (`total_leaves == 0`): `BLAKE3("")`
//! - Inclusion proofs: O(log N), versioned with `profile = "AKG-MMR-v2"`
//! - Consistency proofs: O(log N) M-to-N append-only proofs, versioned with `profile = "AKG-MMR-v2"`
//!
//! All verification functions perform strict input validation before hashing and
//! never panic on untrusted inputs.

#![cfg_attr(not(feature = "std"), no_std)]
#![deny(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Index;
use serde::{Deserialize, Serialize};

#[cfg(feature = "wasm")]
pub mod wasm;

/// Normative MMR profile identifier.
pub const PROFILE_ID: &str = "AKG-MMR-v2";

/// Normative MMR profile numeric version.
pub const PROFILE_VERSION: u16 = 2;

/// Deterministic `BLAKE3("AKG-MMR-v2")` profile reference digest (lowercase hex).
pub const PROFILE_DIGEST_HEX: &str =
    "bc41aa7e27ef8ae51274f5c7ace829c5635e58ddcfcc02d9f7939ad88991143d";

/// Domain separation tag for leaf nodes.
pub const DOMAIN_LEAF: u8 = 0x00;

/// Domain separation tag for internal parent nodes.
pub const DOMAIN_NODE: u8 = 0x01;

/// Domain separation tag for right-to-left peak bagging.
pub const DOMAIN_BAG: u8 = 0x02;

/// Maximum number of hashes accepted in any inclusion proof (for `u64` leaf counts:
/// at most 63 internal siblings + 63 other peaks = 126).
pub const MAX_INCLUSION_PROOF_HASHES: usize = 128;

/// Maximum number of hashes accepted in any single consistency proof vector
/// (at most 64 peaks or 64 right siblings for `u64` leaf counts).
pub const MAX_CONSISTENCY_PROOF_VECTOR_LEN: usize = 64;

/// Typed errors returned by MMR proof generation and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MmrError {
    /// Requested leaf index is out of bounds.
    IndexOutOfBounds { index: u64, len: u64 },
    /// Consistency proof range `(old_size, new_size)` is invalid.
    InvalidConsistencyRange { old_size: u64, new_size: u64 },
    /// Proof profile identifier does not match `AKG-MMR-v2`.
    InvalidProfile {
        expected: &'static str,
        actual: String,
    },
    /// Inclusion proof cannot be verified against an empty tree (`total_leaves == 0`).
    EmptyTree,
    /// Proof vector exceeds the O(log N) safety bound.
    ProofSizeLimitExceeded { actual: usize, max: usize },
    /// Proof hashes/directions or consistency vector length does not match expected tree geometry.
    MismatchedProofShape { expected: usize, actual: usize },
    /// Proof direction token is malformed or inconsistent with the leaf's bit path.
    InvalidDirection { step: usize, direction: String },
    /// Bagged peak index is out of range, targets the leaf's own peak, or is duplicated.
    InvalidPeakIndex {
        peak_index: usize,
        peak_count: usize,
    },
    /// Recomputed root does not match the expected root.
    RootMismatch,
    /// Integer arithmetic overflow prevented on untrusted input.
    IntegerOverflow,
    /// Batch delta was computed against a different base MMR node count.
    StaleDelta {
        expected_base_nodes: usize,
        actual_base_nodes: usize,
    },
}

impl fmt::Display for MmrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IndexOutOfBounds { index, len } => {
                write!(
                    f,
                    "leaf index {index} out of bounds for MMR of length {len}"
                )
            }
            Self::InvalidConsistencyRange { old_size, new_size } => {
                write!(
                    f,
                    "invalid consistency range: old_size ({old_size}) > new_size ({new_size})"
                )
            }
            Self::InvalidProfile { expected, actual } => {
                write!(
                    f,
                    "invalid MMR profile: expected '{expected}', got '{actual}'"
                )
            }
            Self::EmptyTree => write!(f, "cannot verify inclusion proof for an empty MMR"),
            Self::ProofSizeLimitExceeded { actual, max } => {
                write!(f, "MMR proof length {actual} exceeds maximum bound {max}")
            }
            Self::MismatchedProofShape { expected, actual } => {
                write!(
                    f,
                    "MMR proof shape mismatch: expected {expected} elements, got {actual}"
                )
            }
            Self::InvalidDirection { step, direction } => {
                write!(
                    f,
                    "invalid MMR proof direction '{direction}' at step {step}"
                )
            }
            Self::InvalidPeakIndex {
                peak_index,
                peak_count,
            } => {
                write!(
                    f,
                    "invalid or duplicate bag peak index {peak_index} for {peak_count} peaks"
                )
            }
            Self::RootMismatch => write!(f, "recomputed MMR root does not match expected root"),
            Self::IntegerOverflow => write!(f, "integer overflow in MMR proof bounds"),
            Self::StaleDelta {
                expected_base_nodes,
                actual_base_nodes,
            } => {
                write!(
                    f,
                    "stale MMR batch delta: expected base node count {expected_base_nodes}, actual {actual_base_nodes}"
                )
            }
        }
    }
}

impl core::error::Error for MmrError {}

/// Computes `LeafHash = BLAKE3(0x00 || leaf)`.
pub fn leaf_hash(leaf: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[DOMAIN_LEAF]);
    hasher.update(leaf);
    *hasher.finalize().as_bytes()
}

/// Computes `NodeHash = BLAKE3(0x01 || left || right)`.
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[DOMAIN_NODE]);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Computes `BagHash = BLAKE3(0x02 || total_leaves_u64_le || right_acc || left_peak)`.
pub fn bag_hash(total_leaves: u64, right_acc: &[u8; 32], left_peak: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[DOMAIN_BAG]);
    hasher.update(&total_leaves.to_le_bytes());
    hasher.update(right_acc);
    hasher.update(left_peak);
    *hasher.finalize().as_bytes()
}

/// Returns the normative empty-tree root digest `BLAKE3("")`.
pub fn empty_root() -> [u8; 32] {
    *blake3::hash(b"").as_bytes()
}

/// Bags peaks right-to-left per `AKG-MMR-v2`.
///
/// - 0 peaks -> `BLAKE3("")`
/// - 1 peak -> `peaks[0]`
/// - >1 peaks -> right-to-left fold using `bag_hash(total_leaves, acc, left_peak)`
pub fn bag_peaks(total_leaves: u64, peaks: &[[u8; 32]]) -> [u8; 32] {
    match peaks.len() {
        0 => empty_root(),
        1 => peaks[0],
        _ => {
            let mut acc = peaks[peaks.len() - 1];
            for peak in peaks[..peaks.len() - 1].iter().rev() {
                acc = bag_hash(total_leaves, &acc, peak);
            }
            acc
        }
    }
}

/// Decomposes `total_leaves` into mountains `(start_leaf_index, leaf_count, height)`
/// ordered left-to-right from largest power-of-two mountain to smallest.
pub fn mountain_layout(total_leaves: u64) -> Vec<(u64, u64, u32)> {
    let mut layout = Vec::new();
    let mut current_idx = 0u64;
    let mut remaining = total_leaves;

    while remaining > 0 {
        let height = 63 - remaining.leading_zeros();
        let size = 1u64 << height;
        layout.push((current_idx, size, height));
        current_idx = current_idx.wrapping_add(size);
        remaining -= size;
    }

    layout
}

/// Versioned `AKG-MMR-v2` O(log N) inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InclusionProof {
    /// Normative profile identifier. Must be `"AKG-MMR-v2"`.
    pub profile: String,
    /// Zero-based index of the proven leaf.
    pub leaf_index: u64,
    /// Total number of leaves in the MMR when this proof was generated.
    pub total_leaves: u64,
    /// Sibling hashes within the leaf's mountain followed by the other mountain peaks.
    pub hashes: Vec<[u8; 32]>,
    /// Directions corresponding 1:1 with `hashes`: `"right"`, `"left"`, or `"bag_peak_<i>"`.
    pub directions: Vec<String>,
}

impl InclusionProof {
    /// Returns the proof hashes encoded as lowercase hex strings.
    pub fn hashes_hex(&self) -> Vec<String> {
        self.hashes.iter().map(hex::encode).collect()
    }
}

/// Versioned `AKG-MMR-v2` O(log N) append-only consistency proof between size `old_size` (M)
/// and size `new_size` (N), with `0 <= M <= N`.
///
/// Proves that the MMR of size `N` strictly extends the MMR of size `M` without modifying
/// or deleting any of the first `M` leaves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsistencyProof {
    /// Normative profile identifier. Must be `"AKG-MMR-v2"`.
    pub profile: String,
    /// Earlier tree leaf count (M).
    pub old_size: u64,
    /// Newer tree leaf count (N), where `old_size <= new_size`.
    pub new_size: u64,
    /// All mountain peaks of the tree of size M, ordered left-to-right.
    /// Empty when `old_size == 0` or `old_size == new_size`.
    pub old_peaks: Vec<[u8; 32]>,
    /// Right-sibling subtree hashes needed to merge the trailing peaks of M
    /// into the single enclosing mountain of N.
    pub right_siblings: Vec<[u8; 32]>,
    /// Trailing new mountain peaks of N that lie strictly after the first M leaves.
    pub new_peaks: Vec<[u8; 32]>,
}

impl ConsistencyProof {
    /// Returns the total number of 32-byte hashes carried by this proof.
    pub fn hash_count(&self) -> usize {
        self.old_peaks.len() + self.right_siblings.len() + self.new_peaks.len()
    }

    /// Returns `old_peaks` encoded as lowercase hex strings.
    pub fn old_peaks_hex(&self) -> Vec<String> {
        self.old_peaks.iter().map(hex::encode).collect()
    }

    /// Returns `right_siblings` encoded as lowercase hex strings.
    pub fn right_siblings_hex(&self) -> Vec<String> {
        self.right_siblings.iter().map(hex::encode).collect()
    }

    /// Returns `new_peaks` encoded as lowercase hex strings.
    pub fn new_peaks_hex(&self) -> Vec<String> {
        self.new_peaks.iter().map(hex::encode).collect()
    }
}

const RADIX_BITS: u32 = 5;
const RADIX_SIZE: usize = 1 << RADIX_BITS;
const RADIX_MASK: usize = RADIX_SIZE - 1;

#[derive(Debug, Clone, Eq)]
struct LeafChunk {
    items: [[u8; 32]; RADIX_SIZE],
    len: u8,
}

impl LeafChunk {
    fn single(hash: [u8; 32]) -> Self {
        let mut items = [[0u8; 32]; RADIX_SIZE];
        items[0] = hash;
        Self { items, len: 1 }
    }
}

impl PartialEq for LeafChunk {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len
            && self.items[..self.len as usize] == other.items[..other.len as usize]
    }
}

#[derive(Debug, Clone, Eq)]
struct BranchChunk {
    children: [Option<Arc<HashNode>>; RADIX_SIZE],
    len: u8,
}

impl BranchChunk {
    fn empty() -> Self {
        Self {
            children: [const { None }; RADIX_SIZE],
            len: 0,
        }
    }
}

impl PartialEq for BranchChunk {
    fn eq(&self, other: &Self) -> bool {
        if self.len != other.len {
            return false;
        }
        for i in 0..(self.len as usize) {
            match (&self.children[i], &other.children[i]) {
                (Some(a), Some(b)) => {
                    if !Arc::ptr_eq(a, b) && a != b {
                        return false;
                    }
                }
                (None, None) => {}
                _ => return false,
            }
        }
        true
    }
}

// `HashNode` is always heap-allocated behind `Arc` and ~97% of nodes in a 32-way radix
// tree are leaves; keeping `LeafChunk` inline avoids a second pointer dereference on `get()`.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
enum HashNode {
    Leaf(LeafChunk),
    Branch(BranchChunk),
}

/// Persistent append-only vector of 32-byte hashes backed by a 32-way `Arc` radix tree.
///
/// - [`Clone::clone`] runs in `O(1)` time via a single `Arc` reference count increment.
/// - [`PersistentHashVec::get`] runs in `O(log_32 N)` time with one dereference per tree level.
/// - [`PersistentHashVec::push`] runs in `O(log_32 N)` copy-on-write time using
///   [`alloc::sync::Arc::make_mut`], sharing all unmodified historical chunks across snapshots.
#[derive(Debug, Clone, Default, Eq)]
pub struct PersistentHashVec {
    root: Option<Arc<HashNode>>,
    len: usize,
    shift: u32,
}

impl PartialEq for PersistentHashVec {
    fn eq(&self, other: &Self) -> bool {
        if self.len != other.len || self.shift != other.shift {
            return false;
        }
        match (&self.root, &other.root) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b) || a == b,
            _ => false,
        }
    }
}

impl PersistentHashVec {
    /// Creates a new empty persistent hash vector with zero heap allocations.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of stored 32-byte hashes.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no hashes have been pushed.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns a reference to the hash at `index` in `O(log_32 N)` time, or `None` if out of bounds.
    #[inline]
    pub fn get(&self, index: usize) -> Option<&[u8; 32]> {
        if index >= self.len {
            return None;
        }
        let mut node = self.root.as_deref()?;
        let mut level = self.shift;
        while level > 0 {
            let slot = (index >> level) & RADIX_MASK;
            match node {
                HashNode::Branch(branch) => {
                    node = branch.children[slot].as_deref()?;
                }
                HashNode::Leaf(_) => return None,
            }
            level -= RADIX_BITS;
        }
        match node {
            HashNode::Leaf(leaf) => Some(&leaf.items[index & RADIX_MASK]),
            HashNode::Branch(_) => None,
        }
    }

    /// Appends `hash` using copy-on-write path copying (`O(log_32 N)`).
    pub fn push(&mut self, hash: [u8; 32]) {
        if self.len == 0 {
            self.root = Some(Arc::new(HashNode::Leaf(LeafChunk::single(hash))));
            self.len = 1;
            self.shift = 0;
            return;
        }

        // Overflow-safe check for both 32-bit WASM and 64-bit native targets:
        // tree is full when `len == RADIX_SIZE << shift`.
        if (self.len >> self.shift) >= RADIX_SIZE {
            let old_root = self
                .root
                .take()
                .expect("non-empty PersistentHashVec must have a root");
            let mut new_root = BranchChunk::empty();
            new_root.children[0] = Some(old_root);
            new_root.children[1] = Some(Self::new_path(self.shift, hash));
            new_root.len = 2;
            self.root = Some(Arc::new(HashNode::Branch(new_root)));
            self.shift += RADIX_BITS;
            self.len += 1;
            return;
        }

        let index = self.len;
        let root = self
            .root
            .as_mut()
            .expect("non-empty PersistentHashVec must have a root");
        Self::push_into(root, self.shift, index, hash);
        self.len += 1;
    }

    /// Appends all 32-byte hashes from `slice` in order via [`Self::push`].
    pub fn extend_from_slice(&mut self, slice: &[[u8; 32]]) {
        for &hash in slice {
            self.push(hash);
        }
    }

    fn new_path(level: u32, hash: [u8; 32]) -> Arc<HashNode> {
        let mut node = Arc::new(HashNode::Leaf(LeafChunk::single(hash)));
        let mut cur_level = 0;
        while cur_level < level {
            let mut branch = BranchChunk::empty();
            branch.children[0] = Some(node);
            branch.len = 1;
            node = Arc::new(HashNode::Branch(branch));
            cur_level += RADIX_BITS;
        }
        node
    }

    fn push_into(node: &mut Arc<HashNode>, level: u32, index: usize, hash: [u8; 32]) {
        if level == 0 {
            match Arc::make_mut(node) {
                HashNode::Leaf(leaf) => {
                    let slot = index & RADIX_MASK;
                    leaf.items[slot] = hash;
                    leaf.len = (slot + 1) as u8;
                }
                HashNode::Branch(_) => unreachable!("leaf chunk expected at level 0"),
            }
            return;
        }

        let slot = (index >> level) & RADIX_MASK;
        match Arc::make_mut(node) {
            HashNode::Branch(branch) => {
                if let Some(child) = branch.children[slot].as_mut() {
                    Self::push_into(child, level - RADIX_BITS, index, hash);
                } else {
                    branch.children[slot] = Some(Self::new_path(level - RADIX_BITS, hash));
                    branch.len = (slot + 1) as u8;
                }
            }
            HashNode::Leaf(_) => unreachable!("branch chunk expected at level > 0"),
        }
    }

    /// Truncates the vector to `new_len` elements in `O(log_32 N)` time without mutating
    /// chunks shared with other `Arc` snapshots.
    ///
    /// If `new_len >= self.len()`, this is a no-op. Collapses top-level single-child branches
    /// so `shift` matches a freshly built `PersistentHashVec` of length `new_len`.
    pub fn truncate(&mut self, new_len: usize) {
        if new_len >= self.len {
            return;
        }
        if new_len == 0 {
            self.root = None;
            self.len = 0;
            self.shift = 0;
            return;
        }

        let last_index = new_len - 1;
        while self.shift > 0 && ((last_index >> self.shift) & RADIX_MASK) == 0 {
            let next_root = match self.root.as_deref() {
                Some(HashNode::Branch(branch)) => branch.children[0].clone(),
                _ => unreachable!("branch chunk expected when shift > 0"),
            };
            self.root = next_root;
            self.shift -= RADIX_BITS;
        }

        let root = self
            .root
            .as_mut()
            .expect("non-empty PersistentHashVec must have a root");
        Self::truncate_node(root, self.shift, last_index);
        self.len = new_len;
    }

    fn truncate_node(node: &mut Arc<HashNode>, level: u32, last_index: usize) {
        if level == 0 {
            let keep = (last_index & RADIX_MASK) + 1;
            if let HashNode::Leaf(leaf) = node.as_ref() {
                if (leaf.len as usize) <= keep {
                    return;
                }
            }
            match Arc::make_mut(node) {
                HashNode::Leaf(leaf) => {
                    let old_len = leaf.len as usize;
                    for item in &mut leaf.items[keep..old_len] {
                        *item = [0u8; 32];
                    }
                    leaf.len = keep as u8;
                }
                HashNode::Branch(_) => unreachable!("leaf chunk expected at level 0"),
            }
            return;
        }

        let slot = (last_index >> level) & RADIX_MASK;
        let keep = slot + 1;
        let subtree_mask = (1usize << level) - 1;
        let child_needs_truncate = (last_index & subtree_mask) != subtree_mask;
        let branch_needs_prune = match node.as_ref() {
            HashNode::Branch(branch) => (branch.len as usize) > keep,
            HashNode::Leaf(_) => unreachable!("branch chunk expected at level > 0"),
        };
        if !branch_needs_prune && !child_needs_truncate {
            return;
        }

        match Arc::make_mut(node) {
            HashNode::Branch(branch) => {
                let old_len = branch.len as usize;
                if old_len > keep {
                    for child in &mut branch.children[keep..old_len] {
                        *child = None;
                    }
                    branch.len = keep as u8;
                }
                if child_needs_truncate {
                    let child = branch.children[slot]
                        .as_mut()
                        .expect("kept child must exist during truncate");
                    Self::truncate_node(child, level - RADIX_BITS, last_index);
                }
            }
            HashNode::Leaf(_) => unreachable!("branch chunk expected at level > 0"),
        }
    }

    #[cfg(test)]
    fn leaf_chunk_ptr(&self, index: usize) -> Option<*const HashNode> {
        if index >= self.len {
            return None;
        }
        let mut node = self.root.as_ref()?;
        let mut level = self.shift;
        while level > 0 {
            let slot = (index >> level) & RADIX_MASK;
            match node.as_ref() {
                HashNode::Branch(branch) => {
                    node = branch.children[slot].as_ref()?;
                }
                HashNode::Leaf(_) => return None,
            }
            level -= RADIX_BITS;
        }
        Some(Arc::as_ptr(node))
    }
}

impl Index<usize> for PersistentHashVec {
    type Output = [u8; 32];

    #[inline]
    fn index(&self, index: usize) -> &Self::Output {
        self.get(index)
            .expect("PersistentHashVec index out of bounds")
    }
}

/// Lightweight O(1) rollback checkpoint for [`Mmr`].
///
/// Captures the persistent radix-tree snapshot (`nodes`), active mountain
/// descriptors (at most 64 entries for `u64` leaf counts), and leaf count
/// without copying the underlying post-order hash chunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MmrCheckpoint {
    nodes: PersistentHashVec,
    mountains: Arc<Vec<(usize, u32)>>,
    leaf_count: u64,
}

impl MmrCheckpoint {
    /// Returns the number of leaves captured in this checkpoint.
    pub fn leaf_count(&self) -> u64 {
        self.leaf_count
    }
}

/// Append-only `AKG-MMR-v2` Merkle Mountain Range.
///
/// Internally stores mountain subtrees in post-order for O(1) amortized append,
/// O(1) persistent snapshot cloning, O(log N) root computation, O(log N)
/// inclusion proof generation, and O(log N) M-to-N consistency proof generation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mmr {
    /// Post-order node hashes across all mountains stored in a persistent 32-way radix tree.
    nodes: PersistentHashVec,
    /// Active mountains `(start_node_offset, height)` ordered left-to-right.
    mountains: Arc<Vec<(usize, u32)>>,
    /// Total number of appended leaves.
    leaf_count: u64,
}

impl Mmr {
    /// Creates a new empty MMR.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds an MMR from a slice of 32-byte leaves.
    pub fn from_leaves(leaves: &[[u8; 32]]) -> Self {
        let mut mmr = Self::new();
        for leaf in leaves {
            mmr.append(*leaf);
        }
        mmr
    }

    /// Builds an MMR from arbitrary byte-slice leaves.
    pub fn from_raw_leaves<T: AsRef<[u8]>>(leaves: &[T]) -> Self {
        let mut mmr = Self::new();
        for leaf in leaves {
            mmr.append_bytes(leaf.as_ref());
        }
        mmr
    }

    /// Appends a 32-byte leaf and returns its zero-based leaf index.
    pub fn append(&mut self, leaf: [u8; 32]) -> u64 {
        self.append_bytes(&leaf)
    }

    /// Appends an arbitrary byte-slice leaf (`LeafHash = BLAKE3(0x00 || leaf)`)
    /// and returns its zero-based leaf index.
    pub fn append_bytes(&mut self, leaf: &[u8]) -> u64 {
        let leaf_idx = self.leaf_count;
        let mut current = leaf_hash(leaf);
        let mut start_offset = self.nodes.len();
        let mut height = 0u32;

        self.nodes.push(current);

        let mountains = Arc::make_mut(&mut self.mountains);
        while let Some(&(left_start, left_height)) = mountains.last() {
            if left_height != height {
                break;
            }
            mountains.pop();
            let left_root = self.nodes[start_offset - 1];
            current = node_hash(&left_root, &current);
            self.nodes.push(current);
            start_offset = left_start;
            height += 1;
        }

        mountains.push((start_offset, height));
        self.leaf_count += 1;
        leaf_idx
    }

    /// Returns the number of leaves in the MMR.
    pub fn len(&self) -> usize {
        self.leaf_count as usize
    }

    /// Returns the number of leaves as `u64`.
    pub fn leaf_count(&self) -> u64 {
        self.leaf_count
    }

    /// Returns `true` if the MMR contains no leaves.
    pub fn is_empty(&self) -> bool {
        self.leaf_count == 0
    }

    /// Returns the number of stored post-order nodes (`2N - popcount(N)`).
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Captures a lightweight O(1) checkpoint of the current MMR state without
    /// copying the underlying post-order hash chunks.
    pub fn checkpoint(&self) -> MmrCheckpoint {
        MmrCheckpoint {
            nodes: self.nodes.clone(),
            mountains: self.mountains.clone(),
            leaf_count: self.leaf_count,
        }
    }

    /// Rolls back the MMR to a previously captured [`MmrCheckpoint`] in O(1) time.
    ///
    /// Restores `self.nodes`, `self.mountains`, and `self.leaf_count` from the
    /// persistent snapshot captured in `checkpoint`.
    pub fn rollback(&mut self, checkpoint: MmrCheckpoint) {
        debug_assert!(
            checkpoint.nodes.len() <= self.nodes.len(),
            "cannot rollback MMR to a checkpoint ahead of current nodes_len"
        );
        debug_assert!(
            checkpoint.leaf_count <= self.leaf_count,
            "cannot rollback MMR to a checkpoint ahead of current leaf_count"
        );
        self.nodes = checkpoint.nodes;
        self.mountains = checkpoint.mountains;
        self.leaf_count = checkpoint.leaf_count;
    }

    /// Returns the current mountain peaks ordered left-to-right.
    pub fn peaks(&self) -> Vec<[u8; 32]> {
        self.mountains
            .iter()
            .map(|&(start, height)| {
                let subtree_nodes = (1usize << (height + 1)) - 1;
                self.nodes[start + subtree_nodes - 1]
            })
            .collect()
    }

    /// Returns the mountain peaks (left-to-right) for the historical prefix of `size` leaves
    /// in O(log N) time without rebuilding the MMR.
    pub fn peaks_at(&self, size: u64) -> Result<Vec<[u8; 32]>, MmrError> {
        if size > self.leaf_count {
            return Err(MmrError::IndexOutOfBounds {
                index: size,
                len: self.leaf_count,
            });
        }
        if size == 0 {
            return Ok(Vec::new());
        }
        if size == self.leaf_count {
            return Ok(self.peaks());
        }

        let target_layout = mountain_layout(size);
        let mut peaks = Vec::with_capacity(target_layout.len());
        let mut m_idx = 0usize;
        let mut m_leaf_start = 0u64;

        for (p_start, _p_size, p_height) in target_layout {
            while m_idx < self.mountains.len() {
                let m_leaves = 1u64 << self.mountains[m_idx].1;
                if p_start < m_leaf_start + m_leaves {
                    break;
                }
                m_leaf_start += m_leaves;
                m_idx += 1;
            }
            let (m_offset, m_height) = self.mountains[m_idx];
            if p_height == m_height && p_start == m_leaf_start {
                let subtree_nodes = (1usize << (m_height + 1)) - 1;
                peaks.push(self.nodes[m_offset + subtree_nodes - 1]);
            } else {
                let local_start = p_start - m_leaf_start;
                peaks.push(self.subtree_root(m_offset, m_height, local_start, p_height));
            }
        }

        Ok(peaks)
    }

    /// Computes the bagged `AKG-MMR-v2` root hash.
    pub fn root(&self) -> [u8; 32] {
        let peaks = self.peaks();
        bag_peaks(self.leaf_count, &peaks)
    }

    /// Computes the bagged `AKG-MMR-v2` root hash for the historical prefix of `size` leaves
    /// in O(log N) time without rebuilding the MMR.
    pub fn root_at(&self, size: u64) -> Result<[u8; 32], MmrError> {
        let peaks = self.peaks_at(size)?;
        Ok(bag_peaks(size, &peaks))
    }

    /// Returns the post-order start offset of a complete subtree at `(local_start, sub_height)`
    /// inside the post-order mountain `(mountain_offset, mountain_height)`.
    fn subtree_offset(
        mountain_offset: usize,
        mountain_height: u32,
        local_start: u64,
        sub_height: u32,
    ) -> usize {
        let mut offset = mountain_offset;
        for h in (sub_height + 1..=mountain_height).rev() {
            let child_nodes = (1usize << h) - 1;
            if ((local_start >> (h - 1)) & 1) == 1 {
                offset += child_nodes;
            }
        }
        offset
    }

    /// Returns the root hash of a complete subtree at `(local_start, sub_height)`
    /// inside the post-order mountain `(mountain_offset, mountain_height)`.
    fn subtree_root(
        &self,
        mountain_offset: usize,
        mountain_height: u32,
        local_start: u64,
        sub_height: u32,
    ) -> [u8; 32] {
        let offset =
            Self::subtree_offset(mountain_offset, mountain_height, local_start, sub_height);
        let sub_nodes = (1usize << (sub_height + 1)) - 1;
        self.nodes[offset + sub_nodes - 1]
    }

    /// Finds the enclosing mountain `(node_offset, height, mountain_leaf_start)` containing `leaf_idx`.
    fn enclosing_mountain(&self, leaf_idx: u64) -> (usize, u32, u64) {
        let mut leaf_start = 0u64;
        for &(node_offset, height) in self.mountains.iter() {
            let mountain_leaves = 1u64 << height;
            if leaf_idx >= leaf_start && leaf_idx - leaf_start < mountain_leaves {
                return (node_offset, height, leaf_start);
            }
            leaf_start += mountain_leaves;
        }
        unreachable!("leaf_idx must be strictly less than self.leaf_count")
    }

    fn generate_proof_with_peaks(
        &self,
        leaf_index: usize,
        peaks: &[[u8; 32]],
    ) -> Result<InclusionProof, MmrError> {
        generate_proof_from_nodes(&self.mountains, self.leaf_count, leaf_index, peaks, |idx| {
            self.nodes[idx]
        })
    }

    /// Creates a read-only speculative batch overlay over this MMR.
    ///
    /// Appends and proof generation performed on the returned [`MmrBatchOverlay`]
    /// do not clone `self.nodes` and do not mutate `self` until [`Mmr::apply_delta`]
    /// is called with the resulting [`MmrBatchDelta`].
    pub fn batch_overlay(&self) -> MmrBatchOverlay<'_> {
        MmrBatchOverlay::new(self)
    }

    /// Commits a precomputed [`MmrBatchDelta`] onto this MMR in `O(B)` time without
    /// re-hashing.
    ///
    /// Returns [`MmrError::StaleDelta`] without mutating `self` if `self.node_count()`
    /// does not match the base node count recorded when the overlay was created.
    pub fn apply_delta(&mut self, delta: MmrBatchDelta) -> Result<(), MmrError> {
        if self.nodes.len() != delta.base_nodes_len {
            return Err(MmrError::StaleDelta {
                expected_base_nodes: delta.base_nodes_len,
                actual_base_nodes: self.nodes.len(),
            });
        }
        self.nodes.extend_from_slice(&delta.delta_nodes);
        self.mountains = Arc::new(delta.mountains);
        self.leaf_count = delta.leaf_count;
        Ok(())
    }

    /// Generates an O(log N) `AKG-MMR-v2` inclusion proof for `leaf_index`.
    pub fn generate_proof(&self, leaf_index: usize) -> Result<InclusionProof, MmrError> {
        let target_idx = leaf_index as u64;
        if target_idx >= self.leaf_count {
            return Err(MmrError::IndexOutOfBounds {
                index: target_idx,
                len: self.leaf_count,
            });
        }
        let peaks = self.peaks();
        self.generate_proof_with_peaks(leaf_index, &peaks)
    }

    /// Computes both the bagged `AKG-MMR-v2` root and an O(log N) inclusion proof for
    /// `leaf_index` in a single peak extraction pass.
    pub fn root_and_proof(
        &self,
        leaf_index: usize,
    ) -> Result<([u8; 32], InclusionProof), MmrError> {
        let target_idx = leaf_index as u64;
        if target_idx >= self.leaf_count {
            return Err(MmrError::IndexOutOfBounds {
                index: target_idx,
                len: self.leaf_count,
            });
        }
        let peaks = self.peaks();
        let root = bag_peaks(self.leaf_count, &peaks);
        let proof = self.generate_proof_with_peaks(leaf_index, &peaks)?;
        Ok((root, proof))
    }

    /// Generates an O(log N) `AKG-MMR-v2` append-only consistency proof showing that
    /// this MMR (of size `N = self.len()`) strictly extends the prefix MMR of size `old_size` (`M`).
    pub fn generate_consistency_proof(
        &self,
        old_size: usize,
    ) -> Result<ConsistencyProof, MmrError> {
        self.generate_consistency_proof_between(old_size as u64, self.leaf_count)
    }

    /// Generates an O(log N) `AKG-MMR-v2` append-only consistency proof between any two
    /// prefix sizes `old_size <= new_size <= self.leaf_count()` without rebuilding the MMR.
    pub fn generate_consistency_proof_between(
        &self,
        old_size: u64,
        new_size: u64,
    ) -> Result<ConsistencyProof, MmrError> {
        if old_size > new_size || new_size > self.leaf_count {
            return Err(MmrError::InvalidConsistencyRange { old_size, new_size });
        }

        if old_size == 0 || old_size == new_size {
            return Ok(ConsistencyProof {
                profile: PROFILE_ID.to_string(),
                old_size,
                new_size,
                old_peaks: Vec::new(),
                right_siblings: Vec::new(),
                new_peaks: Vec::new(),
            });
        }

        let old_layout = mountain_layout(old_size);
        let new_layout = mountain_layout(new_size);
        let all_new_peaks = self.peaks_at(new_size)?;

        // Count leading mountains that are identical in both M and N.
        let mut common = 0usize;
        while common < old_layout.len()
            && common < new_layout.len()
            && old_layout[common] == new_layout[common]
        {
            common += 1;
        }

        let mut old_peaks = Vec::with_capacity(old_layout.len());
        for peak in all_new_peaks.iter().take(common) {
            old_peaks.push(*peak);
        }

        let mut right_siblings = Vec::new();
        let new_peaks = if common == old_layout.len() {
            // M's mountains are an exact prefix of N's mountains.
            all_new_peaks[common..].to_vec()
        } else {
            // All remaining mountains of M lie inside the single mountain `new_layout[common]`.
            let (qc_leaf_start, _, qc_height) = new_layout[common];
            let qc_node_offset = if new_size == self.leaf_count {
                self.mountains[common].0
            } else {
                let (m_offset, m_height, m_leaf_start) = self.enclosing_mountain(qc_leaf_start);
                Self::subtree_offset(m_offset, m_height, qc_leaf_start - m_leaf_start, qc_height)
            };

            for &(p_start, _, p_height) in &old_layout[common..] {
                let local_start = p_start - qc_leaf_start;
                old_peaks.push(self.subtree_root(qc_node_offset, qc_height, local_start, p_height));
            }

            // Walk up from the rightmost old peak inside Q_c to height `qc_height`,
            // collecting right siblings whenever the current subtree is a left child.
            let &(last_start, last_size, last_height) = old_layout.last().unwrap();
            let mut cur_start = last_start - qc_leaf_start;
            let mut h = last_height;

            // The rightmost old peak is always a left child inside Q_c; collect its right sibling.
            right_siblings.push(self.subtree_root(
                qc_node_offset,
                qc_height,
                cur_start + last_size,
                h,
            ));
            h += 1;

            while h < qc_height {
                if ((cur_start >> h) & 1) == 1 {
                    // Left sibling is one of `old_peaks`; merge without adding a right sibling.
                    cur_start -= 1u64 << h;
                } else {
                    // Current subtree is a left child; include its right sibling.
                    let sib_start = cur_start + (1u64 << h);
                    right_siblings.push(self.subtree_root(qc_node_offset, qc_height, sib_start, h));
                }
                h += 1;
            }

            all_new_peaks[common + 1..].to_vec()
        };

        Ok(ConsistencyProof {
            profile: PROFILE_ID.to_string(),
            old_size,
            new_size,
            old_peaks,
            right_siblings,
            new_peaks,
        })
    }
}

fn generate_proof_from_nodes<F>(
    mountains: &[(usize, u32)],
    leaf_count: u64,
    leaf_index: usize,
    peaks: &[[u8; 32]],
    node_at: F,
) -> Result<InclusionProof, MmrError>
where
    F: Fn(usize) -> [u8; 32],
{
    let target_idx = leaf_index as u64;
    if target_idx >= leaf_count {
        return Err(MmrError::IndexOutOfBounds {
            index: target_idx,
            len: leaf_count,
        });
    }

    let mut leaf_start = 0u64;
    let mut target_peak_idx = 0usize;
    let mut target_mountain_offset = 0usize;
    let mut target_height = 0u32;
    let mut local_leaf_idx = 0u64;

    for (i, &(node_offset, height)) in mountains.iter().enumerate() {
        let mountain_leaves = 1u64 << height;
        if target_idx >= leaf_start && target_idx - leaf_start < mountain_leaves {
            target_peak_idx = i;
            target_mountain_offset = node_offset;
            target_height = height;
            local_leaf_idx = target_idx - leaf_start;
            break;
        }
        leaf_start += mountain_leaves;
    }

    // Navigate top-down through the post-order mountain to collect siblings in O(height),
    // then reverse to produce bottom-up proof order.
    let mut mountain_hashes = Vec::with_capacity(target_height as usize);
    let mut mountain_dirs = Vec::with_capacity(target_height as usize);
    let mut offset = target_mountain_offset;

    for h in (1..=target_height).rev() {
        let child_nodes = (1usize << h) - 1;
        let go_right = ((local_leaf_idx >> (h - 1)) & 1) == 1;
        if go_right {
            let left_sibling_root = node_at(offset + child_nodes - 1);
            mountain_hashes.push(left_sibling_root);
            mountain_dirs.push("left".to_string());
            offset += child_nodes;
        } else {
            let right_sibling_root = node_at(offset + 2 * child_nodes - 1);
            mountain_hashes.push(right_sibling_root);
            mountain_dirs.push("right".to_string());
        }
    }

    mountain_hashes.reverse();
    mountain_dirs.reverse();

    let mut hashes = mountain_hashes;
    let mut directions = mountain_dirs;

    for (i, &peak) in peaks.iter().enumerate() {
        if i != target_peak_idx {
            hashes.push(peak);
            directions.push(format!("bag_peak_{i}"));
        }
    }

    Ok(InclusionProof {
        profile: PROFILE_ID.to_string(),
        leaf_index: target_idx,
        total_leaves: leaf_count,
        hashes,
        directions,
    })
}

/// Precomputed append-only batch delta produced by [`MmrBatchOverlay::into_delta`].
///
/// Can be applied to the base [`Mmr`] via [`Mmr::apply_delta`] in `O(B)` time without
/// re-running BLAKE3 hashing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MmrBatchDelta {
    base_nodes_len: usize,
    delta_nodes: Vec<[u8; 32]>,
    mountains: Vec<(usize, u32)>,
    leaf_count: u64,
}

impl MmrBatchDelta {
    /// Returns the base MMR node count expected when applying this delta.
    pub fn base_nodes_len(&self) -> usize {
        self.base_nodes_len
    }

    /// Returns the number of newly computed post-order nodes in this delta.
    pub fn delta_nodes_len(&self) -> usize {
        self.delta_nodes.len()
    }

    /// Returns the resulting total leaf count after applying this delta.
    pub fn leaf_count(&self) -> u64 {
        self.leaf_count
    }
}

/// Read-only speculative batch overlay over an immutable [`Mmr`].
///
/// Stores only the newly appended post-order nodes (`delta_nodes`) and updated
/// mountain metadata (`mountains`, `leaf_count`), avoiding `O(N)` cloning of `base.nodes`.
#[derive(Debug)]
pub struct MmrBatchOverlay<'a> {
    base: &'a Mmr,
    base_nodes_len: usize,
    delta_nodes: Vec<[u8; 32]>,
    mountains: Vec<(usize, u32)>,
    leaf_count: u64,
}

impl<'a> MmrBatchOverlay<'a> {
    /// Creates a new speculative overlay anchored at `base`.
    pub fn new(base: &'a Mmr) -> Self {
        Self {
            base,
            base_nodes_len: base.nodes.len(),
            delta_nodes: Vec::new(),
            mountains: base.mountains.as_ref().clone(),
            leaf_count: base.leaf_count,
        }
    }

    #[inline]
    fn node_at(&self, idx: usize) -> [u8; 32] {
        if idx < self.base_nodes_len {
            self.base.nodes[idx]
        } else {
            self.delta_nodes[idx - self.base_nodes_len]
        }
    }

    #[inline]
    fn total_nodes(&self) -> usize {
        self.base_nodes_len + self.delta_nodes.len()
    }

    /// Appends a 32-byte leaf to the speculative overlay and returns its zero-based index.
    pub fn append(&mut self, leaf: [u8; 32]) -> u64 {
        self.append_bytes(&leaf)
    }

    /// Appends an arbitrary byte-slice leaf (`LeafHash = BLAKE3(0x00 || leaf)`) to the
    /// speculative overlay and returns its zero-based leaf index.
    pub fn append_bytes(&mut self, leaf: &[u8]) -> u64 {
        let leaf_idx = self.leaf_count;
        let mut current = leaf_hash(leaf);
        let mut start_offset = self.total_nodes();
        let mut height = 0u32;

        self.delta_nodes.push(current);

        while let Some(&(left_start, left_height)) = self.mountains.last() {
            if left_height != height {
                break;
            }
            self.mountains.pop();
            let left_root = self.node_at(start_offset - 1);
            current = node_hash(&left_root, &current);
            self.delta_nodes.push(current);
            start_offset = left_start;
            height += 1;
        }

        self.mountains.push((start_offset, height));
        self.leaf_count += 1;
        leaf_idx
    }

    /// Returns the speculative number of leaves.
    pub fn len(&self) -> usize {
        self.leaf_count as usize
    }

    /// Returns the speculative number of leaves as `u64`.
    pub fn leaf_count(&self) -> u64 {
        self.leaf_count
    }

    /// Returns `true` if the speculative MMR contains no leaves.
    pub fn is_empty(&self) -> bool {
        self.leaf_count == 0
    }

    /// Returns the speculative total number of post-order nodes.
    pub fn node_count(&self) -> usize {
        self.total_nodes()
    }

    /// Returns the current speculative mountain peaks ordered left-to-right.
    pub fn peaks(&self) -> Vec<[u8; 32]> {
        self.mountains
            .iter()
            .map(|&(start, height)| {
                let subtree_nodes = (1usize << (height + 1)) - 1;
                self.node_at(start + subtree_nodes - 1)
            })
            .collect()
    }

    /// Computes the speculative bagged `AKG-MMR-v2` root hash.
    pub fn root(&self) -> [u8; 32] {
        let peaks = self.peaks();
        bag_peaks(self.leaf_count, &peaks)
    }

    /// Generates an O(log N) `AKG-MMR-v2` inclusion proof for `leaf_index` against the
    /// speculative overlay state.
    pub fn generate_proof(&self, leaf_index: usize) -> Result<InclusionProof, MmrError> {
        let target_idx = leaf_index as u64;
        if target_idx >= self.leaf_count {
            return Err(MmrError::IndexOutOfBounds {
                index: target_idx,
                len: self.leaf_count,
            });
        }
        let peaks = self.peaks();
        generate_proof_from_nodes(
            &self.mountains,
            self.leaf_count,
            leaf_index,
            &peaks,
            |idx| self.node_at(idx),
        )
    }

    /// Computes both the speculative bagged root and an O(log N) inclusion proof for
    /// `leaf_index` in a single peak extraction pass.
    pub fn root_and_proof(
        &self,
        leaf_index: usize,
    ) -> Result<([u8; 32], InclusionProof), MmrError> {
        let target_idx = leaf_index as u64;
        if target_idx >= self.leaf_count {
            return Err(MmrError::IndexOutOfBounds {
                index: target_idx,
                len: self.leaf_count,
            });
        }
        let peaks = self.peaks();
        let root = bag_peaks(self.leaf_count, &peaks);
        let proof = generate_proof_from_nodes(
            &self.mountains,
            self.leaf_count,
            leaf_index,
            &peaks,
            |idx| self.node_at(idx),
        )?;
        Ok((root, proof))
    }

    /// Consumes this overlay and returns the [`MmrBatchDelta`] ready to be committed
    /// onto the base [`Mmr`] via [`Mmr::apply_delta`].
    pub fn into_delta(self) -> MmrBatchDelta {
        MmrBatchDelta {
            base_nodes_len: self.base_nodes_len,
            delta_nodes: self.delta_nodes,
            mountains: self.mountains,
            leaf_count: self.leaf_count,
        }
    }
}

/// Strictly validates and verifies an `AKG-MMR-v2` inclusion proof for an arbitrary byte-slice
/// `leaf` against `expected_root`. Returns a typed [`MmrError`] and never panics.
pub fn verify_inclusion_proof_bytes_checked(
    leaf: &[u8],
    proof: &InclusionProof,
    expected_root: &[u8; 32],
) -> Result<(), MmrError> {
    if proof.profile != PROFILE_ID {
        return Err(MmrError::InvalidProfile {
            expected: PROFILE_ID,
            actual: proof.profile.clone(),
        });
    }
    if proof.total_leaves == 0 {
        return Err(MmrError::EmptyTree);
    }
    if proof.leaf_index >= proof.total_leaves {
        return Err(MmrError::IndexOutOfBounds {
            index: proof.leaf_index,
            len: proof.total_leaves,
        });
    }
    if proof.hashes.len() > MAX_INCLUSION_PROOF_HASHES {
        return Err(MmrError::ProofSizeLimitExceeded {
            actual: proof.hashes.len(),
            max: MAX_INCLUSION_PROOF_HASHES,
        });
    }
    if proof.directions.len() > MAX_INCLUSION_PROOF_HASHES {
        return Err(MmrError::ProofSizeLimitExceeded {
            actual: proof.directions.len(),
            max: MAX_INCLUSION_PROOF_HASHES,
        });
    }
    if proof.hashes.len() != proof.directions.len() {
        return Err(MmrError::MismatchedProofShape {
            expected: proof.hashes.len(),
            actual: proof.directions.len(),
        });
    }

    let layout = mountain_layout(proof.total_leaves);
    let mut target_peak_idx = None;
    let mut target_start = 0u64;
    let mut target_height = 0u32;

    for (i, &(start, size, height)) in layout.iter().enumerate() {
        if proof.leaf_index >= start && proof.leaf_index - start < size {
            target_peak_idx = Some(i);
            target_start = start;
            target_height = height;
            break;
        }
    }

    let target_peak_idx = target_peak_idx.ok_or(MmrError::IndexOutOfBounds {
        index: proof.leaf_index,
        len: proof.total_leaves,
    })?;

    let expected_steps = (target_height as usize)
        .checked_add(layout.len().saturating_sub(1))
        .ok_or(MmrError::IntegerOverflow)?;
    if proof.hashes.len() != expected_steps {
        return Err(MmrError::MismatchedProofShape {
            expected: expected_steps,
            actual: proof.hashes.len(),
        });
    }

    let mut current = leaf_hash(leaf);
    let mut pos = proof.leaf_index - target_start;

    for step in 0..(target_height as usize) {
        let sibling = &proof.hashes[step];
        let dir = proof.directions[step].as_str();
        let expect_right = (pos & 1) == 0;

        if expect_right {
            if dir != "right" {
                return Err(MmrError::InvalidDirection {
                    step,
                    direction: dir.to_string(),
                });
            }
            current = node_hash(&current, sibling);
        } else {
            if dir != "left" {
                return Err(MmrError::InvalidDirection {
                    step,
                    direction: dir.to_string(),
                });
            }
            current = node_hash(sibling, &current);
        }
        pos >>= 1;
    }

    let mut peaks: Vec<Option<[u8; 32]>> = vec![None; layout.len()];
    peaks[target_peak_idx] = Some(current);

    for step in (target_height as usize)..proof.hashes.len() {
        let dir = proof.directions[step].as_str();
        let Some(idx_str) = dir.strip_prefix("bag_peak_") else {
            return Err(MmrError::InvalidDirection {
                step,
                direction: dir.to_string(),
            });
        };
        let Ok(peak_idx) = idx_str.parse::<usize>() else {
            return Err(MmrError::InvalidDirection {
                step,
                direction: dir.to_string(),
            });
        };
        if peak_idx >= layout.len() || peak_idx == target_peak_idx || peaks[peak_idx].is_some() {
            return Err(MmrError::InvalidPeakIndex {
                peak_index: peak_idx,
                peak_count: layout.len(),
            });
        }
        peaks[peak_idx] = Some(proof.hashes[step]);
    }

    let resolved_peaks: Vec<[u8; 32]> =
        peaks
            .into_iter()
            .collect::<Option<Vec<_>>>()
            .ok_or(MmrError::MismatchedProofShape {
                expected: layout.len(),
                actual: 0,
            })?;

    if bag_peaks(proof.total_leaves, &resolved_peaks) == *expected_root {
        Ok(())
    } else {
        Err(MmrError::RootMismatch)
    }
}

/// Strictly validates and verifies an `AKG-MMR-v2` inclusion proof for a 32-byte `leaf`
/// against `expected_root`. Returns a typed [`MmrError`] and never panics.
pub fn verify_inclusion_proof_checked(
    leaf: &[u8; 32],
    proof: &InclusionProof,
    expected_root: &[u8; 32],
) -> Result<(), MmrError> {
    verify_inclusion_proof_bytes_checked(leaf, proof, expected_root)
}

/// Verifies an `AKG-MMR-v2` inclusion proof for a raw 32-byte `leaf` against `expected_root`.
/// Never panics on untrusted input.
pub fn verify_inclusion_proof(
    leaf: &[u8; 32],
    proof: &InclusionProof,
    expected_root: &[u8; 32],
) -> bool {
    verify_inclusion_proof_checked(leaf, proof, expected_root).is_ok()
}

/// Strictly validates and verifies an `AKG-MMR-v2` M-to-N consistency proof between
/// `old_root` (tree of size `proof.old_size`) and `new_root` (tree of size `proof.new_size`).
/// Returns a typed [`MmrError`] and never panics on untrusted input.
pub fn verify_consistency_proof_checked(
    old_root: &[u8; 32],
    new_root: &[u8; 32],
    proof: &ConsistencyProof,
) -> Result<(), MmrError> {
    if proof.profile != PROFILE_ID {
        return Err(MmrError::InvalidProfile {
            expected: PROFILE_ID,
            actual: proof.profile.clone(),
        });
    }
    if proof.old_size > proof.new_size {
        return Err(MmrError::InvalidConsistencyRange {
            old_size: proof.old_size,
            new_size: proof.new_size,
        });
    }
    if proof.old_peaks.len() > MAX_CONSISTENCY_PROOF_VECTOR_LEN {
        return Err(MmrError::ProofSizeLimitExceeded {
            actual: proof.old_peaks.len(),
            max: MAX_CONSISTENCY_PROOF_VECTOR_LEN,
        });
    }
    if proof.right_siblings.len() > MAX_CONSISTENCY_PROOF_VECTOR_LEN {
        return Err(MmrError::ProofSizeLimitExceeded {
            actual: proof.right_siblings.len(),
            max: MAX_CONSISTENCY_PROOF_VECTOR_LEN,
        });
    }
    if proof.new_peaks.len() > MAX_CONSISTENCY_PROOF_VECTOR_LEN {
        return Err(MmrError::ProofSizeLimitExceeded {
            actual: proof.new_peaks.len(),
            max: MAX_CONSISTENCY_PROOF_VECTOR_LEN,
        });
    }

    if proof.old_size == 0 {
        if !proof.old_peaks.is_empty()
            || !proof.right_siblings.is_empty()
            || !proof.new_peaks.is_empty()
        {
            return Err(MmrError::MismatchedProofShape {
                expected: 0,
                actual: proof.hash_count(),
            });
        }
        if *old_root != empty_root() {
            return Err(MmrError::RootMismatch);
        }
        if proof.new_size == 0 && *new_root != empty_root() {
            return Err(MmrError::RootMismatch);
        }
        return Ok(());
    }

    if proof.old_size == proof.new_size {
        if !proof.old_peaks.is_empty()
            || !proof.right_siblings.is_empty()
            || !proof.new_peaks.is_empty()
        {
            return Err(MmrError::MismatchedProofShape {
                expected: 0,
                actual: proof.hash_count(),
            });
        }
        return if old_root == new_root {
            Ok(())
        } else {
            Err(MmrError::RootMismatch)
        };
    }

    let old_layout = mountain_layout(proof.old_size);
    let new_layout = mountain_layout(proof.new_size);

    if proof.old_peaks.len() != old_layout.len() {
        return Err(MmrError::MismatchedProofShape {
            expected: old_layout.len(),
            actual: proof.old_peaks.len(),
        });
    }

    // 1. Verify that `old_peaks` bags to `old_root` for size M.
    if bag_peaks(proof.old_size, &proof.old_peaks) != *old_root {
        return Err(MmrError::RootMismatch);
    }

    // 2. Determine common leading peaks between M and N.
    let mut common = 0usize;
    while common < old_layout.len()
        && common < new_layout.len()
        && old_layout[common] == new_layout[common]
    {
        common += 1;
    }

    let mut reconstructed_new_peaks = Vec::with_capacity(new_layout.len());
    reconstructed_new_peaks.extend_from_slice(&proof.old_peaks[..common]);

    if common == old_layout.len() {
        // No merging needed; M's mountains are an exact prefix of N's mountains.
        if !proof.right_siblings.is_empty() {
            return Err(MmrError::MismatchedProofShape {
                expected: 0,
                actual: proof.right_siblings.len(),
            });
        }
        let expected_new_peaks = new_layout.len() - common;
        if proof.new_peaks.len() != expected_new_peaks {
            return Err(MmrError::MismatchedProofShape {
                expected: expected_new_peaks,
                actual: proof.new_peaks.len(),
            });
        }
        reconstructed_new_peaks.extend_from_slice(&proof.new_peaks);
    } else {
        // Merge `old_peaks[common..]` with `right_siblings` to reconstruct `Q_c`.
        let (qc_leaf_start, _, qc_height) = new_layout[common];
        let &(last_start, _, last_height) = old_layout.last().unwrap();

        let mut cur = *proof.old_peaks.last().unwrap();
        let mut cur_start = last_start - qc_leaf_start;
        let mut old_peak_cursor = proof.old_peaks.len() - 1;
        let mut sib_cursor = 0usize;

        // First merge: rightmost old peak with its right sibling.
        let first_sib =
            proof
                .right_siblings
                .get(sib_cursor)
                .ok_or(MmrError::MismatchedProofShape {
                    expected: sib_cursor + 1,
                    actual: proof.right_siblings.len(),
                })?;
        sib_cursor += 1;
        cur = node_hash(&cur, first_sib);
        let mut h = last_height + 1;

        while h < qc_height {
            if ((cur_start >> h) & 1) == 1 {
                if old_peak_cursor <= common {
                    return Err(MmrError::MismatchedProofShape {
                        expected: old_layout.len(),
                        actual: proof.old_peaks.len(),
                    });
                }
                old_peak_cursor -= 1;
                cur = node_hash(&proof.old_peaks[old_peak_cursor], &cur);
                cur_start -= 1u64 << h;
            } else {
                let sib =
                    proof
                        .right_siblings
                        .get(sib_cursor)
                        .ok_or(MmrError::MismatchedProofShape {
                            expected: sib_cursor + 1,
                            actual: proof.right_siblings.len(),
                        })?;
                sib_cursor += 1;
                cur = node_hash(&cur, sib);
            }
            h += 1;
        }

        if old_peak_cursor != common || sib_cursor != proof.right_siblings.len() {
            return Err(MmrError::MismatchedProofShape {
                expected: sib_cursor,
                actual: proof.right_siblings.len(),
            });
        }

        let expected_new_peaks = new_layout.len() - common - 1;
        if proof.new_peaks.len() != expected_new_peaks {
            return Err(MmrError::MismatchedProofShape {
                expected: expected_new_peaks,
                actual: proof.new_peaks.len(),
            });
        }

        reconstructed_new_peaks.push(cur);
        reconstructed_new_peaks.extend_from_slice(&proof.new_peaks);
    }

    if bag_peaks(proof.new_size, &reconstructed_new_peaks) == *new_root {
        Ok(())
    } else {
        Err(MmrError::RootMismatch)
    }
}

/// Verifies an `AKG-MMR-v2` M-to-N consistency proof. Never panics on untrusted input.
pub fn verify_consistency_proof(
    old_root: &[u8; 32],
    new_root: &[u8; 32],
    proof: &ConsistencyProof,
) -> bool {
    verify_consistency_proof_checked(old_root, new_root, proof).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_seq_leaves(n: usize) -> Vec<[u8; 32]> {
        (1..=n)
            .map(|i| {
                let hex_str = format!("{i:0>64}");
                let bytes = hex::decode(hex_str).unwrap();
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                arr
            })
            .collect()
    }

    /// Deterministic PRNG (xorshift64*) for property and fuzz-style tests without external deps.
    struct Rng(u64);
    impl Rng {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn next_hash(&mut self) -> [u8; 32] {
            let mut out = [0u8; 32];
            for chunk in out.as_chunks_mut::<8>().0 {
                chunk.copy_from_slice(&self.next_u64().to_le_bytes());
            }
            out
        }
    }

    #[test]
    fn profile_digest_matches_blake3_of_profile_id() {
        let computed = hex::encode(blake3::hash(PROFILE_ID.as_bytes()).as_bytes());
        assert_eq!(computed, PROFILE_DIGEST_HEX);
    }

    #[test]
    fn empty_tree_matches_blake3_empty() {
        let mmr = Mmr::new();
        assert!(mmr.is_empty());
        assert_eq!(mmr.len(), 0);
        assert_eq!(
            hex::encode(mmr.root()),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            mmr.generate_proof(0),
            Err(MmrError::IndexOutOfBounds { index: 0, len: 0 })
        );
        let cproof = mmr.generate_consistency_proof(0).unwrap();
        assert!(verify_consistency_proof(&mmr.root(), &mmr.root(), &cproof));
    }

    #[test]
    fn golden_vectors_mmr_001_through_007() {
        struct GoldenCase {
            size: usize,
            target_idx: usize,
            expected_root: &'static str,
            expected_hashes: &'static [&'static str],
            expected_dirs: &'static [&'static str],
        }

        let cases = &[
            GoldenCase {
                size: 1,
                target_idx: 0,
                expected_root: "60499eb380feaca0c5b5385982e20abe3b4b3ef7ff5037dfad344b5f8a802c7b",
                expected_hashes: &[],
                expected_dirs: &[],
            },
            GoldenCase {
                size: 3,
                target_idx: 2,
                expected_root: "ec10fcf94642ccc8a34d4cf20238df552f645513a0d0edeb9b5c224dbb9c0fa6",
                expected_hashes: &[
                    "f372742b780b1e913a79685dfa797b92716f38576d35b08840a369eafb26360c",
                ],
                expected_dirs: &["bag_peak_0"],
            },
            GoldenCase {
                size: 4,
                target_idx: 2,
                expected_root: "ff55b1c86c203cbc5c84a79803d4f921e317a8e72c0645535db4c1cc2e7d5d94",
                expected_hashes: &[
                    "ae0a16419db8f57ecc730b1fcd8c2957637e5a5dbd83078960759a9b9bf8b637",
                    "f372742b780b1e913a79685dfa797b92716f38576d35b08840a369eafb26360c",
                ],
                expected_dirs: &["right", "left"],
            },
            GoldenCase {
                size: 5,
                target_idx: 2,
                expected_root: "0fe4f06ecbc8bde7d1b8ce50c19575f050d1d69110f1112a3109e7fccc86582f",
                expected_hashes: &[
                    "ae0a16419db8f57ecc730b1fcd8c2957637e5a5dbd83078960759a9b9bf8b637",
                    "f372742b780b1e913a79685dfa797b92716f38576d35b08840a369eafb26360c",
                    "014486f26ca863608c1ffb242275bbcbcf1479a662124e631d1719a0b795f71a",
                ],
                expected_dirs: &["right", "left", "bag_peak_1"],
            },
            GoldenCase {
                size: 7,
                target_idx: 2,
                expected_root: "4a31cdeab4b3724e5b70bf417f6c790d0493daa0ccacaa04fc7e74d5e2db0cfe",
                expected_hashes: &[
                    "ae0a16419db8f57ecc730b1fcd8c2957637e5a5dbd83078960759a9b9bf8b637",
                    "f372742b780b1e913a79685dfa797b92716f38576d35b08840a369eafb26360c",
                    "3e405514d5bd48d670e457b92c484d3f6089cb692472e9c2ffc6a68415ba1543",
                    "fbb0dc973121b4536952de0370b3dfd5cc1eb45c432d8b7c33e8142cc9fb91ed",
                ],
                expected_dirs: &["right", "left", "bag_peak_1", "bag_peak_2"],
            },
        ];

        for c in cases {
            let leaves = make_seq_leaves(c.size);
            let mmr = Mmr::from_leaves(&leaves);
            let root = mmr.root();
            assert_eq!(hex::encode(root), c.expected_root);

            let proof = mmr.generate_proof(c.target_idx).unwrap();
            assert_eq!(proof.profile, PROFILE_ID);
            assert_eq!(proof.hashes_hex(), c.expected_hashes);
            assert_eq!(proof.directions, c.expected_dirs);
            assert_eq!(
                verify_inclusion_proof_checked(&leaves[c.target_idx], &proof, &root),
                Ok(())
            );
        }
    }

    #[test]
    fn exhaustive_inclusion_and_consistency_up_to_33() {
        let leaves = make_seq_leaves(33);
        let mut roots = Vec::with_capacity(34);
        let mut mmr = Mmr::new();
        roots.push(mmr.root());

        for (n_minus_1, leaf) in leaves.iter().enumerate() {
            mmr.append(*leaf);
            let n = n_minus_1 + 1;
            let root = mmr.root();
            roots.push(root);

            // Inclusion proofs for every leaf in 0..n
            for (idx, target_leaf) in leaves[..n].iter().enumerate() {
                let proof = mmr.generate_proof(idx).unwrap();
                assert!(
                    proof.hashes.len() <= 2 * (usize::BITS as usize),
                    "proof must remain O(log N)"
                );
                assert_eq!(
                    verify_inclusion_proof_checked(target_leaf, &proof, &root),
                    Ok(())
                );

                // Tampered leaf must fail
                let mut bad_leaf = *target_leaf;
                bad_leaf[0] ^= 0x01;
                assert_eq!(
                    verify_inclusion_proof_checked(&bad_leaf, &proof, &root),
                    Err(MmrError::RootMismatch)
                );
            }

            // Consistency proofs for every M in 0..=n
            for (m, old_root) in roots.iter().enumerate().take(n + 1) {
                let cproof = mmr.generate_consistency_proof(m).unwrap();
                assert_eq!(cproof.profile, PROFILE_ID);
                assert_eq!(
                    verify_consistency_proof_checked(old_root, &root, &cproof),
                    Ok(()),
                    "consistency failed for m={m}, n={n}"
                );

                // Tampered old root must fail
                let mut bad_old = *old_root;
                bad_old[0] ^= 0xFF;
                assert_eq!(
                    verify_consistency_proof_checked(&bad_old, &root, &cproof),
                    Err(MmrError::RootMismatch)
                );

                // Tampered new root must fail (except m == 0 && n > 0 where empty tree extends to any root)
                if m > 0 || n == 0 {
                    let mut bad_new = root;
                    bad_new[31] ^= 0xFF;
                    assert_eq!(
                        verify_consistency_proof_checked(old_root, &bad_new, &cproof),
                        Err(MmrError::RootMismatch)
                    );
                }
            }
        }
    }

    #[test]
    fn consistency_rejects_history_rewrite() {
        let mut leaves_a = make_seq_leaves(10);
        let mmr_old = Mmr::from_leaves(&leaves_a[..5]);
        let old_root = mmr_old.root();

        // Rewrite leaf 2 in the newer tree of size 10
        leaves_a[2][15] ^= 0x42;
        let mmr_rewritten = Mmr::from_leaves(&leaves_a);
        let rewritten_root = mmr_rewritten.root();

        let proof_from_rewritten = mmr_rewritten.generate_consistency_proof(5).unwrap();
        assert_eq!(
            verify_consistency_proof_checked(&old_root, &rewritten_root, &proof_from_rewritten),
            Err(MmrError::RootMismatch)
        );
    }

    #[test]
    fn o_log_n_proof_size_bound_for_large_tree() {
        let mut rng = Rng(0xDEAD_BEEF_CAFE_BABEu64);
        let mut mmr = Mmr::new();
        let n = 1023usize; // 10 peaks: worst-case non-power-of-two
        let mut leaves = Vec::with_capacity(n);
        let mut root_500 = [0u8; 32];
        for i in 0..n {
            let l = rng.next_hash();
            mmr.append(l);
            leaves.push(l);
            if i + 1 == 500 {
                root_500 = mmr.root();
            }
        }
        let root = mmr.root();
        let inc = mmr.generate_proof(0).unwrap();
        // height(512) = 9 + 9 other peaks = 18 hashes (vs 1022 for O(N))
        assert_eq!(inc.hashes.len(), 18);
        assert!(verify_inclusion_proof(&leaves[0], &inc, &root));

        let cons = mmr.generate_consistency_proof(500).unwrap();
        assert!(
            cons.hash_count() <= 30,
            "consistency proof must be O(log N)"
        );
        assert!(verify_consistency_proof(&root_500, &root, &cons));
    }

    #[test]
    fn fuzz_malformed_and_adversarial_proofs_never_panic() {
        let mut rng = Rng(0x1234_5678_9ABC_DEF0u64);
        let leaf = rng.next_hash();
        let root = rng.next_hash();

        // Explicit edge cases: zero leaves, u64::MAX, oversized vectors, invalid directions, duplicate peaks
        let edge_inclusion_proofs = vec![
            InclusionProof {
                profile: "AKG-MMR-v1".into(),
                leaf_index: 0,
                total_leaves: 1,
                hashes: vec![],
                directions: vec![],
            },
            InclusionProof {
                profile: PROFILE_ID.into(),
                leaf_index: 0,
                total_leaves: 0,
                hashes: vec![],
                directions: vec![],
            },
            InclusionProof {
                profile: PROFILE_ID.into(),
                leaf_index: u64::MAX,
                total_leaves: u64::MAX,
                hashes: vec![],
                directions: vec![],
            },
            InclusionProof {
                profile: PROFILE_ID.into(),
                leaf_index: u64::MAX - 1,
                total_leaves: u64::MAX,
                hashes: vec![[0u8; 32]; 63],
                directions: (0..63).map(|i| format!("bag_peak_{i}")).collect(),
            },
            InclusionProof {
                profile: PROFILE_ID.into(),
                leaf_index: 0,
                total_leaves: 10,
                hashes: vec![[0u8; 32]; MAX_INCLUSION_PROOF_HASHES + 1],
                directions: vec!["right".into(); MAX_INCLUSION_PROOF_HASHES + 1],
            },
            InclusionProof {
                profile: PROFILE_ID.into(),
                leaf_index: 0,
                total_leaves: 7,
                hashes: vec![[0u8; 32]; 4],
                directions: vec![
                    "right".into(),
                    "right".into(),
                    "bag_peak_1".into(),
                    "bag_peak_1".into(),
                ],
            },
            InclusionProof {
                profile: PROFILE_ID.into(),
                leaf_index: 0,
                total_leaves: 7,
                hashes: vec![[0u8; 32]; 4],
                directions: vec![
                    "right".into(),
                    "right".into(),
                    "bag_peak_0".into(),
                    "bag_peak_2".into(),
                ],
            },
            InclusionProof {
                profile: PROFILE_ID.into(),
                leaf_index: 0,
                total_leaves: 7,
                hashes: vec![[0u8; 32]; 4],
                directions: vec![
                    "right".into(),
                    "right".into(),
                    "bag_peak_999".into(),
                    "bag_peak_2".into(),
                ],
            },
        ];

        for p in &edge_inclusion_proofs {
            assert!(verify_inclusion_proof_checked(&leaf, p, &root).is_err());
        }

        // Explicit edge cases for consistency proofs
        let edge_consistency_proofs = vec![
            ConsistencyProof {
                profile: "AKG-MMR-v1".into(),
                old_size: 1,
                new_size: 2,
                old_peaks: vec![],
                right_siblings: vec![],
                new_peaks: vec![],
            },
            ConsistencyProof {
                profile: PROFILE_ID.into(),
                old_size: 5,
                new_size: 3,
                old_peaks: vec![],
                right_siblings: vec![],
                new_peaks: vec![],
            },
            ConsistencyProof {
                profile: PROFILE_ID.into(),
                old_size: u64::MAX - 5,
                new_size: u64::MAX,
                old_peaks: vec![[0u8; 32]; 64],
                right_siblings: vec![[0u8; 32]; 64],
                new_peaks: vec![[0u8; 32]; 64],
            },
            ConsistencyProof {
                profile: PROFILE_ID.into(),
                old_size: 1,
                new_size: 2,
                old_peaks: vec![[0u8; 32]; MAX_CONSISTENCY_PROOF_VECTOR_LEN + 1],
                right_siblings: vec![],
                new_peaks: vec![],
            },
            ConsistencyProof {
                profile: PROFILE_ID.into(),
                old_size: 0,
                new_size: 5,
                old_peaks: vec![[0u8; 32]],
                right_siblings: vec![],
                new_peaks: vec![],
            },
        ];

        for cp in &edge_consistency_proofs {
            assert!(verify_consistency_proof_checked(&leaf, &root, cp).is_err());
        }

        // Randomized fuzz-style loop (500 iterations)
        for _ in 0..500 {
            let total = rng.next_u64();
            let idx = rng.next_u64();
            let h_len = (rng.next_u64() % 140) as usize;
            let d_len = (rng.next_u64() % 140) as usize;
            let proof = InclusionProof {
                profile: PROFILE_ID.into(),
                leaf_index: idx,
                total_leaves: total,
                hashes: (0..h_len).map(|_| rng.next_hash()).collect(),
                directions: (0..d_len)
                    .map(|k| match rng.next_u64() % 4 {
                        0 => "left".into(),
                        1 => "right".into(),
                        2 => format!("bag_peak_{}", rng.next_u64() % 80),
                        _ => format!("bogus_{k}"),
                    })
                    .collect(),
            };
            let _ = verify_inclusion_proof_checked(&leaf, &proof, &root);

            let cproof = ConsistencyProof {
                profile: PROFILE_ID.into(),
                old_size: rng.next_u64(),
                new_size: rng.next_u64(),
                old_peaks: (0..(rng.next_u64() % 70) as usize)
                    .map(|_| rng.next_hash())
                    .collect(),
                right_siblings: (0..(rng.next_u64() % 70) as usize)
                    .map(|_| rng.next_hash())
                    .collect(),
                new_peaks: (0..(rng.next_u64() % 70) as usize)
                    .map(|_| rng.next_hash())
                    .collect(),
            };
            let _ = verify_consistency_proof_checked(&leaf, &root, &cproof);
        }
    }

    #[test]
    fn historical_peaks_at_root_at_and_consistency_between_exhaustive() {
        let leaves = make_seq_leaves(33);
        let mut snapshots_peaks = Vec::with_capacity(34);
        let mut snapshots_roots = Vec::with_capacity(34);
        let mut mmr = Mmr::new();
        snapshots_peaks.push(mmr.peaks());
        snapshots_roots.push(mmr.root());

        for leaf in &leaves {
            mmr.append(*leaf);
            snapshots_peaks.push(mmr.peaks());
            snapshots_roots.push(mmr.root());
        }

        // Verify peaks_at and root_at for every historical prefix 0..=33
        for size in 0..=33u64 {
            assert_eq!(
                mmr.peaks_at(size).unwrap(),
                snapshots_peaks[size as usize],
                "peaks_at mismatch at size={size}"
            );
            assert_eq!(
                mmr.root_at(size).unwrap(),
                snapshots_roots[size as usize],
                "root_at mismatch at size={size}"
            );
        }

        // Verify out-of-bounds rejection
        assert_eq!(
            mmr.peaks_at(34),
            Err(MmrError::IndexOutOfBounds { index: 34, len: 33 })
        );
        assert_eq!(
            mmr.root_at(34),
            Err(MmrError::IndexOutOfBounds { index: 34, len: 33 })
        );
        assert_eq!(
            mmr.generate_consistency_proof_between(10, 5),
            Err(MmrError::InvalidConsistencyRange {
                old_size: 10,
                new_size: 5
            })
        );
        assert_eq!(
            mmr.generate_consistency_proof_between(5, 34),
            Err(MmrError::InvalidConsistencyRange {
                old_size: 5,
                new_size: 34
            })
        );

        // Verify golden vectors via root_at on the full 33-leaf tree
        let golden_roots: &[(u64, &str)] = &[
            (
                0,
                "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            ),
            (
                1,
                "60499eb380feaca0c5b5385982e20abe3b4b3ef7ff5037dfad344b5f8a802c7b",
            ),
            (
                3,
                "ec10fcf94642ccc8a34d4cf20238df552f645513a0d0edeb9b5c224dbb9c0fa6",
            ),
            (
                4,
                "ff55b1c86c203cbc5c84a79803d4f921e317a8e72c0645535db4c1cc2e7d5d94",
            ),
            (
                5,
                "0fe4f06ecbc8bde7d1b8ce50c19575f050d1d69110f1112a3109e7fccc86582f",
            ),
            (
                7,
                "4a31cdeab4b3724e5b70bf417f6c790d0493daa0ccacaa04fc7e74d5e2db0cfe",
            ),
        ];
        for &(size, expected_hex) in golden_roots {
            assert_eq!(hex::encode(mmr.root_at(size).unwrap()), expected_hex);
        }

        // Verify generate_consistency_proof_between for every (first_size, second_size) pair
        for second_size in 0..=33u64 {
            let new_root = snapshots_roots[second_size as usize];
            for first_size in 0..=second_size {
                let old_root = snapshots_roots[first_size as usize];
                let proof = mmr
                    .generate_consistency_proof_between(first_size, second_size)
                    .unwrap();
                assert_eq!(proof.profile, PROFILE_ID);
                assert_eq!(proof.old_size, first_size);
                assert_eq!(proof.new_size, second_size);
                assert_eq!(
                    verify_consistency_proof_checked(&old_root, &new_root, &proof),
                    Ok(()),
                    "consistency_between failed for ({first_size}, {second_size})"
                );
            }
        }
    }

    #[test]
    fn prefix_queries_and_root_and_proof_match_rebuilt_prefixes() {
        let mut mmr = Mmr::new();
        let mut leaves = Vec::new();
        assert_eq!(mmr.node_count(), 0);
        for i in 1usize..=65 {
            let leaf = *blake3::hash(&i.to_le_bytes()).as_bytes();
            mmr.append(leaf);
            leaves.push(leaf);
            assert_eq!(mmr.node_count(), 2 * i - (i.count_ones() as usize));
        }

        let total = leaves.len() as u64;
        assert_eq!(
            mmr.node_count(),
            2 * leaves.len() - (leaves.len().count_ones() as usize)
        );
        assert!(mmr.peaks_at(total + 1).is_err());
        assert!(mmr.root_at(total + 1).is_err());

        for k in 0..=leaves.len() {
            let prefix = Mmr::from_leaves(&leaves[..k]);
            assert_eq!(mmr.peaks_at(k as u64).unwrap(), prefix.peaks());
            assert_eq!(mmr.root_at(k as u64).unwrap(), prefix.root());
        }

        for i in [0usize, 1, 7, 31, 32, 63, 64] {
            let (root, proof) = mmr.root_and_proof(i).unwrap();
            assert_eq!(root, mmr.root());
            assert_eq!(proof, mmr.generate_proof(i).unwrap());
            assert!(verify_inclusion_proof(&leaves[i], &proof, &root));
        }

        for &(m, n) in &[
            (0u64, 0u64),
            (0, 17),
            (1, 17),
            (7, 17),
            (15, 33),
            (17, 64),
            (32, 65),
        ] {
            let prefix = Mmr::from_leaves(&leaves[..n as usize]);
            let expected = prefix.generate_consistency_proof(m as usize).unwrap();
            let actual = mmr.generate_consistency_proof_between(m, n).unwrap();
            assert_eq!(actual, expected);
            let old_root = mmr.root_at(m).unwrap();
            let new_root = mmr.root_at(n).unwrap();
            assert!(verify_consistency_proof(&old_root, &new_root, &actual));
        }
    }

    #[test]
    fn persistent_hash_vec_immutability_across_chunk_and_depth_boundaries() {
        let mut rng = Rng(0xA1B2_C3D4_E5F6_0718u64);
        let total = 32_800usize;
        let expected: Vec<[u8; 32]> = (0..total).map(|_| rng.next_hash()).collect();

        let boundaries = [0usize, 1, 31, 32, 33, 1_023, 1_024, 1_025, 32_767, 32_768];
        let mut snapshots: Vec<(usize, PersistentHashVec)> = Vec::new();
        let mut vec = PersistentHashVec::new();
        assert!(vec.is_empty());
        assert_eq!(vec.get(0), None);

        for (i, &h) in expected.iter().enumerate() {
            if boundaries.contains(&i) {
                snapshots.push((i, vec.clone()));
            }
            vec.push(h);
        }

        assert_eq!(vec.len(), total);
        assert_eq!(vec.get(total), None);

        // Verify full vector matches all pushed hashes.
        for (i, exp) in expected.iter().enumerate() {
            assert_eq!(vec.get(i), Some(exp), "mismatch at index {i}");
            assert_eq!(vec[i], *exp);
        }

        // Verify every historical snapshot taken across chunk/depth boundaries (32, 1_024, 32_768)
        // remained completely immutable and shares unchanged historical chunks via Arc.
        for (snap_len, snap) in &snapshots {
            assert_eq!(snap.len(), *snap_len);
            assert_eq!(snap.get(*snap_len), None);

            // Spot-check start, boundaries, and tail of each snapshot.
            let mut check_indices = Vec::new();
            for &idx in &[0usize, 1, 31, 32, 33, 1_023, 1_024, 1_025, 32_767] {
                if idx < *snap_len {
                    check_indices.push(idx);
                }
            }
            if *snap_len > 0 {
                check_indices.push(snap_len - 1);
            }
            for idx in check_indices {
                assert_eq!(
                    snap.get(idx),
                    Some(&expected[idx]),
                    "snapshot len={snap_len} corrupted at idx={idx}"
                );
            }

            // Full prefix chunks (aligned to 32) strictly before the last partial chunk
            // must share identical Arc pointers with the mutated successor.
            if *snap_len >= RADIX_SIZE {
                assert_eq!(
                    snap.leaf_chunk_ptr(0),
                    vec.leaf_chunk_ptr(0),
                    "first historical chunk should be shared via Arc at snap_len={snap_len}"
                );
            }
            if *snap_len >= 1_024 {
                assert_eq!(
                    snap.leaf_chunk_ptr(992),
                    vec.leaf_chunk_ptr(992),
                    "depth-2 historical chunk should be shared via Arc at snap_len={snap_len}"
                );
            }
            if *snap_len >= 32_768 {
                assert_eq!(
                    snap.leaf_chunk_ptr(32_736),
                    vec.leaf_chunk_ptr(32_736),
                    "depth-3 historical chunk should be shared via Arc at snap_len={snap_len}"
                );
            }
        }
    }

    #[test]
    fn persistent_hash_vec_mid_chunk_divergence_and_equality() {
        let mut rng = Rng(0x55AA_1234_9876_F00Du64);
        let mut base = PersistentHashVec::new();
        for _ in 0..1_050 {
            base.push(rng.next_hash());
        }

        let mut branch_a = base.clone();
        let mut branch_b = base.clone();
        assert_eq!(base, branch_a);
        assert_eq!(branch_a, branch_b);

        let a_hashes: Vec<[u8; 32]> = (0..100).map(|_| rng.next_hash()).collect();
        let b_hashes: Vec<[u8; 32]> = (0..100).map(|_| rng.next_hash()).collect();
        for &h in &a_hashes {
            branch_a.push(h);
        }
        for &h in &b_hashes {
            branch_b.push(h);
        }

        assert_eq!(base.len(), 1_050);
        assert_eq!(branch_a.len(), 1_150);
        assert_eq!(branch_b.len(), 1_150);
        assert_ne!(branch_a, branch_b);
        assert_ne!(base, branch_a);

        // Unmodified historical chunks remain shared across base, branch_a, and branch_b.
        assert_eq!(base.leaf_chunk_ptr(0), branch_a.leaf_chunk_ptr(0));
        assert_eq!(base.leaf_chunk_ptr(0), branch_b.leaf_chunk_ptr(0));
        assert_eq!(base.leaf_chunk_ptr(1_000), branch_a.leaf_chunk_ptr(1_000));
        assert_eq!(base.leaf_chunk_ptr(1_000), branch_b.leaf_chunk_ptr(1_000));

        // Divergent suffixes do not contaminate each other or base.
        for i in 0..100 {
            assert_eq!(branch_a[1_050 + i], a_hashes[i]);
            assert_eq!(branch_b[1_050 + i], b_hashes[i]);
        }
        assert_eq!(base.get(1_050), None);
    }

    #[test]
    fn mmr_persistent_matches_baseline_vec_reference_bit_for_bit() {
        /// Minimal flat-Vec baseline reference implementation of post-order AKG-MMR-v2.
        struct BaselineVecMmr {
            nodes: Vec<[u8; 32]>,
            mountains: Vec<(usize, u32)>,
            leaf_count: u64,
        }

        impl BaselineVecMmr {
            fn new() -> Self {
                Self {
                    nodes: Vec::new(),
                    mountains: Vec::new(),
                    leaf_count: 0,
                }
            }

            fn append(&mut self, leaf: [u8; 32]) {
                let mut current = leaf_hash(&leaf);
                let mut start_offset = self.nodes.len();
                let mut height = 0u32;
                self.nodes.push(current);
                while let Some(&(left_start, left_height)) = self.mountains.last() {
                    if left_height != height {
                        break;
                    }
                    self.mountains.pop();
                    let left_root = self.nodes[start_offset - 1];
                    current = node_hash(&left_root, &current);
                    self.nodes.push(current);
                    start_offset = left_start;
                    height += 1;
                }
                self.mountains.push((start_offset, height));
                self.leaf_count += 1;
            }

            fn peaks(&self) -> Vec<[u8; 32]> {
                self.mountains
                    .iter()
                    .map(|&(start, height)| {
                        let subtree_nodes = (1usize << (height + 1)) - 1;
                        self.nodes[start + subtree_nodes - 1]
                    })
                    .collect()
            }

            fn root(&self) -> [u8; 32] {
                bag_peaks(self.leaf_count, &self.peaks())
            }

            fn generate_proof(&self, leaf_index: usize) -> InclusionProof {
                let target_idx = leaf_index as u64;
                let mut leaf_start = 0u64;
                let mut target_peak_idx = 0usize;
                let mut target_mountain_offset = 0usize;
                let mut target_height = 0u32;
                let mut local_leaf_idx = 0u64;

                for (i, &(node_offset, height)) in self.mountains.iter().enumerate() {
                    let mountain_leaves = 1u64 << height;
                    if target_idx >= leaf_start && target_idx - leaf_start < mountain_leaves {
                        target_peak_idx = i;
                        target_mountain_offset = node_offset;
                        target_height = height;
                        local_leaf_idx = target_idx - leaf_start;
                        break;
                    }
                    leaf_start += mountain_leaves;
                }

                let mut hashes = Vec::with_capacity(target_height as usize);
                let mut directions = Vec::with_capacity(target_height as usize);
                let mut offset = target_mountain_offset;
                for h in (1..=target_height).rev() {
                    let child_nodes = (1usize << h) - 1;
                    let go_right = ((local_leaf_idx >> (h - 1)) & 1) == 1;
                    if go_right {
                        hashes.push(self.nodes[offset + child_nodes - 1]);
                        directions.push("left".to_string());
                        offset += child_nodes;
                    } else {
                        hashes.push(self.nodes[offset + 2 * child_nodes - 1]);
                        directions.push("right".to_string());
                    }
                }
                hashes.reverse();
                directions.reverse();

                for (i, &peak) in self.peaks().iter().enumerate() {
                    if i != target_peak_idx {
                        hashes.push(peak);
                        directions.push(format!("bag_peak_{i}"));
                    }
                }

                InclusionProof {
                    profile: PROFILE_ID.to_string(),
                    leaf_index: target_idx,
                    total_leaves: self.leaf_count,
                    hashes,
                    directions,
                }
            }
        }

        let mut rng = Rng(0xC0FF_EE00_1234_5678u64);
        let n = 1_100usize;
        let leaves: Vec<[u8; 32]> = (0..n).map(|_| rng.next_hash()).collect();

        let mut persistent = Mmr::new();
        let mut baseline = BaselineVecMmr::new();
        let mut snapshot_512: Option<(Mmr, [u8; 32])> = None;

        for (i, &leaf) in leaves.iter().enumerate() {
            persistent.append(leaf);
            baseline.append(leaf);

            let size = i + 1;
            if matches!(
                size,
                1 | 2 | 3 | 15 | 16 | 17 | 31 | 32 | 33 | 512 | 1_023 | 1_024 | 1_025 | 1_100
            ) {
                assert_eq!(persistent.peaks(), baseline.peaks(), "peaks at size={size}");
                assert_eq!(persistent.root(), baseline.root(), "root at size={size}");
                for &idx in &[0usize, size / 2, size - 1] {
                    assert_eq!(
                        persistent.generate_proof(idx).unwrap(),
                        baseline.generate_proof(idx),
                        "inclusion proof mismatch at size={size}, idx={idx}"
                    );
                }
            }
            if size == 512 {
                snapshot_512 = Some((persistent.clone(), baseline.root()));
            }
        }

        // Snapshot taken at 512 must remain bit-for-bit identical after 588 more appends.
        let (snap_mmr, snap_root) = snapshot_512.unwrap();
        assert_eq!(snap_mmr.leaf_count(), 512);
        assert_eq!(snap_mmr.root(), snap_root);
        assert_eq!(persistent.root_at(512).unwrap(), snap_root);

        // Consistency proofs across chunk/depth boundaries must verify cleanly.
        for &(m, k) in &[
            (0u64, 1_100u64),
            (1, 33),
            (32, 1_024),
            (512, 1_100),
            (1_023, 1_025),
            (1_024, 1_100),
        ] {
            let cp = persistent.generate_consistency_proof_between(m, k).unwrap();
            let old_r = persistent.root_at(m).unwrap();
            let new_r = persistent.root_at(k).unwrap();
            assert_eq!(
                verify_consistency_proof_checked(&old_r, &new_r, &cp),
                Ok(()),
                "consistency proof failed for ({m}, {k})"
            );
        }
    }

    #[test]
    fn persistent_hash_vec_truncate_across_depth_boundaries_and_repush() {
        let mut rng = Rng(0x7777_8888_9999_AAAAu64);
        let total = 32_800usize;
        let expected: Vec<[u8; 32]> = (0..total).map(|_| rng.next_hash()).collect();

        let mut vec = PersistentHashVec::new();
        vec.extend_from_slice(&expected);
        assert_eq!(vec.len(), total);

        // No-op when new_len >= self.len.
        let before_noop = vec.clone();
        vec.truncate(total);
        vec.truncate(total + 500);
        assert_eq!(vec, before_noop);

        // Truncate progressively across all 32-way height and chunk boundaries.
        let targets = [32_768usize, 32_767, 1_025, 1_024, 1_023, 33, 32, 31, 1, 0];
        for &target in &targets {
            vec.truncate(target);
            assert_eq!(vec.len(), target);
            assert_eq!(vec.is_empty(), target == 0);
            assert_eq!(vec.get(target), None);

            // Structural equality with a freshly constructed vector verifies `shift`,
            // `BranchChunk::len`, and `LeafChunk::len` match canonically.
            let mut fresh = PersistentHashVec::new();
            fresh.extend_from_slice(&expected[..target]);
            assert_eq!(
                vec, fresh,
                "truncated PersistentHashVec diverged from fresh vector at len={target}"
            );

            if target > 0 {
                assert_eq!(vec[0], expected[0]);
                assert_eq!(vec[target - 1], expected[target - 1]);
            }
            if target == 0 {
                assert_eq!(vec.shift, 0);
                assert!(vec.root.is_none());
            }
        }

        // Verify pushing and extend_from_slice after truncating back to 0 and mid-tree.
        let extra: Vec<[u8; 32]> = (0..1_100).map(|_| rng.next_hash()).collect();
        vec.extend_from_slice(&extra);
        assert_eq!(vec.len(), 1_100);
        vec.truncate(33);
        vec.extend_from_slice(&extra[33..100]);
        let mut fresh_after_repush = PersistentHashVec::new();
        fresh_after_repush.extend_from_slice(&extra[..100]);
        assert_eq!(vec, fresh_after_repush);
    }

    #[test]
    fn persistent_hash_vec_truncate_preserves_cloned_snapshots() {
        let mut rng = Rng(0xDEAD_BEEF_CAFE_0123u64);
        let initial: Vec<[u8; 32]> = (0..1_100).map(|_| rng.next_hash()).collect();
        let replacement: Vec<[u8; 32]> = (0..200).map(|_| rng.next_hash()).collect();

        let mut vec = PersistentHashVec::new();
        vec.extend_from_slice(&initial);
        let full_snapshot = vec.clone();

        // Truncate across depth-2 -> depth-1 boundary and overwrite suffix.
        vec.truncate(40);
        assert_eq!(vec.len(), 40);
        assert_eq!(full_snapshot.len(), 1_100);
        // Unmodified first leaf chunk remains shared via Arc.
        assert_eq!(vec.leaf_chunk_ptr(0), full_snapshot.leaf_chunk_ptr(0));

        vec.extend_from_slice(&replacement);
        assert_eq!(vec.len(), 240);

        // Full snapshot must remain completely intact.
        for (i, exp) in initial.iter().enumerate() {
            assert_eq!(
                full_snapshot.get(i),
                Some(exp),
                "snapshot corrupted at index {i} after truncate + repush"
            );
        }

        // Truncated + re-extended vector has the expected prefix and new suffix.
        for (i, exp) in initial[..40].iter().enumerate() {
            assert_eq!(vec[i], *exp);
        }
        for (i, exp) in replacement.iter().enumerate() {
            assert_eq!(vec[40 + i], *exp);
        }

        // Truncating to 0 also leaves the snapshot untouched.
        vec.truncate(0);
        assert!(vec.is_empty());
        assert_eq!(full_snapshot.len(), 1_100);
        assert_eq!(full_snapshot[1_099], initial[1_099]);
    }

    #[test]
    fn mmr_checkpoint_and_rollback_across_radix_boundaries() {
        let mut rng = Rng(0x1357_2468_ABCD_EF01u64);
        let leaves: Vec<[u8; 32]> = (0..600).map(|_| rng.next_hash()).collect();

        let mut mmr = Mmr::new();
        let cp_empty = mmr.checkpoint();
        assert_eq!(cp_empty.leaf_count(), 0);

        for &leaf in &leaves[..20] {
            mmr.append(leaf);
        }
        let cp_20 = mmr.checkpoint();
        let root_20 = mmr.root();
        let expected_20 = mmr.clone();
        assert_eq!(cp_20.leaf_count(), 20);

        // Grow past multiple PersistentHashVec depth boundaries (600 leaves => ~1195 nodes > 1024).
        for &leaf in &leaves[20..] {
            mmr.append(leaf);
        }
        let snapshot_600 = mmr.clone();
        let root_600 = mmr.root();
        assert_eq!(mmr.leaf_count(), 600);
        assert!(mmr.node_count() > 1_024);

        // Rollback to 20 leaves and verify exact state equivalence and snapshot immutability.
        mmr.rollback(cp_20);
        assert_eq!(mmr.leaf_count(), 20);
        assert_eq!(mmr.root(), root_20);
        assert_eq!(mmr, expected_20);
        assert_eq!(snapshot_600.leaf_count(), 600);
        assert_eq!(snapshot_600.root(), root_600);

        // Append divergent leaves after rollback and verify proofs.
        let alt_leaves: Vec<[u8; 32]> = (0..50).map(|_| rng.next_hash()).collect();
        for &leaf in &alt_leaves {
            mmr.append(leaf);
        }
        let mut fresh_alt = Mmr::from_leaves(&leaves[..20]);
        for &leaf in &alt_leaves {
            fresh_alt.append(leaf);
        }
        assert_eq!(mmr, fresh_alt);
        assert_eq!(mmr.root(), fresh_alt.root());
        let proof = mmr.generate_proof(69).unwrap();
        assert!(verify_inclusion_proof(&alt_leaves[49], &proof, &mmr.root()));

        // Rollback all the way to empty.
        mmr.rollback(cp_empty);
        assert!(mmr.is_empty());
        assert_eq!(mmr.node_count(), 0);
        assert_eq!(mmr.root(), empty_root());
        assert_eq!(mmr, Mmr::new());
    }

    #[test]
    fn mmr_batch_overlay_and_apply_delta_match_direct_append() {
        let mut rng = Rng(0xFACE_B00C_9001_0042u64);
        let base_leaves: Vec<[u8; 32]> = (0..35).map(|_| rng.next_hash()).collect();
        let batch_leaves: Vec<[u8; 32]> = (0..45).map(|_| rng.next_hash()).collect();

        let mut direct = Mmr::from_leaves(&base_leaves);
        let mut via_delta = Mmr::from_leaves(&base_leaves);

        let mut overlay = via_delta.batch_overlay();
        for &leaf in &batch_leaves {
            assert_eq!(overlay.append(leaf), direct.append(leaf));
        }

        assert_eq!(overlay.leaf_count(), direct.leaf_count());
        assert_eq!(overlay.node_count(), direct.node_count());
        assert_eq!(overlay.root(), direct.root());

        for idx in [0usize, 15, 34, 35, 63, 79] {
            let (ov_root, ov_proof) = overlay.root_and_proof(idx).unwrap();
            assert_eq!(ov_root, direct.root());
            assert_eq!(ov_proof, direct.generate_proof(idx).unwrap());
        }

        let delta = overlay.into_delta();
        assert_eq!(delta.leaf_count(), direct.leaf_count());
        via_delta.apply_delta(delta.clone()).unwrap();
        assert_eq!(via_delta, direct);
        assert_eq!(via_delta.root(), direct.root());

        // Re-applying the same delta is rejected as stale without mutating state.
        let err = via_delta.apply_delta(delta).unwrap_err();
        assert!(matches!(err, MmrError::StaleDelta { .. }));
        assert_eq!(via_delta, direct);
    }

    #[test]
    fn persistent_hash_vec_truncate_across_boundaries_shift_collapse_and_isolation() {
        let mut rng = Rng(0x1357_9BDF_2468_ACE0u64);
        let total = 32_800usize;
        let expected: Vec<[u8; 32]> = (0..total).map(|_| rng.next_hash()).collect();

        let mut vec = PersistentHashVec::new();
        vec.extend_from_slice(&expected);
        assert_eq!(vec.len(), total);
        assert_eq!(vec.shift, 15);

        // No-op truncation when new_len >= len.
        let full_snapshot = vec.clone();
        vec.truncate(total);
        vec.truncate(total + 100);
        assert_eq!(vec, full_snapshot);

        // Truncate progressively across multi-level shift collapse and 32-way chunk boundaries.
        let targets = [
            32_769usize,
            32_768,
            32_767,
            1_025,
            1_024,
            1_023,
            64,
            33,
            32,
            31,
            1,
            0,
        ];
        for &target in &targets {
            let mut candidate = full_snapshot.clone();
            candidate.truncate(target);

            let mut fresh = PersistentHashVec::new();
            fresh.extend_from_slice(&expected[..target]);

            assert_eq!(candidate.len(), target, "len mismatch for target={target}");
            assert_eq!(
                candidate.shift, fresh.shift,
                "shift mismatch for target={target}"
            );
            assert_eq!(
                candidate, fresh,
                "PartialEq mismatch against fresh tree for target={target}"
            );
            assert_eq!(candidate.get(target), None);
            if target > 0 {
                assert_eq!(candidate.get(0), Some(&expected[0]));
                assert_eq!(candidate.get(target - 1), Some(&expected[target - 1]));
            }

            // Re-extending after truncate must still match a freshly built vector.
            let suffix_end = (target + 40).min(total);
            candidate.extend_from_slice(&expected[target..suffix_end]);
            fresh.extend_from_slice(&expected[target..suffix_end]);
            assert_eq!(
                candidate, fresh,
                "post-truncate extend mismatch for target={target}"
            );
        }

        // Verify the pre-truncate snapshot was never mutated by any truncation or re-extension.
        assert_eq!(full_snapshot.len(), total);
        assert_eq!(full_snapshot.shift, 15);
        for &idx in &[
            0usize,
            31,
            32,
            33,
            1_023,
            1_024,
            1_025,
            32_767,
            32_768,
            total - 1,
        ] {
            assert_eq!(full_snapshot.get(idx), Some(&expected[idx]));
        }

        // Progressive in-place truncation on a single vector across all shift levels.
        let mut progressive = full_snapshot.clone();
        for &target in &targets {
            progressive.truncate(target);
            let mut fresh = PersistentHashVec::new();
            fresh.extend_from_slice(&expected[..target]);
            assert_eq!(progressive.shift, fresh.shift);
            assert_eq!(progressive, fresh);
        }
        assert!(progressive.is_empty());
        assert_eq!(progressive.root, None);
        assert_eq!(progressive.shift, 0);
    }

    #[test]
    fn checkpoint_and_rollback_restore_exact_state_across_boundaries() {
        let all_leaves = make_seq_leaves(80);

        // Test power-of-two and non-power-of-two checkpoint sizes, including empty (0).
        let checkpoint_sizes = [0usize, 1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64];
        let speculative_deltas = [0usize, 1, 2, 3, 4, 7, 8, 15, 16];

        for &base_len in &checkpoint_sizes {
            for &delta in &speculative_deltas {
                let mut mmr = Mmr::from_leaves(&all_leaves[..base_len]);
                let expected = mmr.clone();
                let cp = mmr.checkpoint();
                assert_eq!(cp.leaf_count(), base_len as u64);
                assert!(cp.mountains.len() <= 64);

                // Append speculative leaves that cross mountain merge boundaries.
                for leaf in &all_leaves[base_len..base_len + delta] {
                    mmr.append(*leaf);
                }
                assert_eq!(mmr.len(), base_len + delta);

                // Roll back and assert bit-for-bit internal and external equality.
                mmr.rollback(cp);
                assert_eq!(mmr, expected);
                assert_eq!(mmr.nodes, expected.nodes);
                assert_eq!(mmr.mountains, expected.mountains);
                assert_eq!(mmr.leaf_count(), expected.leaf_count());
                assert_eq!(mmr.node_count(), expected.node_count());
                assert_eq!(mmr.peaks(), expected.peaks());
                assert_eq!(mmr.root(), expected.root());

                for (idx, leaf) in all_leaves.iter().enumerate().take(base_len) {
                    let proof = mmr.generate_proof(idx).unwrap();
                    let expected_proof = expected.generate_proof(idx).unwrap();
                    assert_eq!(proof, expected_proof);
                    assert!(verify_inclusion_proof(leaf, &proof, &mmr.root()));
                }

                // Subsequent appends after rollback must match a fresh MMR.
                let mut fresh = Mmr::from_leaves(&all_leaves[..base_len]);
                for leaf in &all_leaves[base_len..base_len + 9] {
                    mmr.append(*leaf);
                    fresh.append(*leaf);
                }
                assert_eq!(mmr, fresh);
                assert_eq!(mmr.root(), fresh.root());
                for idx in [0usize, base_len, base_len + 8] {
                    let p1 = mmr.generate_proof(idx).unwrap();
                    let p2 = fresh.generate_proof(idx).unwrap();
                    assert_eq!(p1, p2);
                    assert!(verify_inclusion_proof(&all_leaves[idx], &p1, &mmr.root()));
                }
            }
        }
    }

    #[test]
    fn batch_overlay_matches_cloned_mmr_across_base_and_batch_sizes() {
        let base_sizes = [
            0usize, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255,
        ];
        let batch_sizes = [1usize, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64];

        for &base_size in &base_sizes {
            let base_leaves = make_seq_leaves(base_size);
            let base = Mmr::from_leaves(&base_leaves);

            for &batch_size in &batch_sizes {
                let batch_leaves: Vec<[u8; 32]> = (0..batch_size)
                    .map(|j| {
                        let tag = ((base_size + j) as u64).to_le_bytes();
                        *blake3::hash(&tag).as_bytes()
                    })
                    .collect();

                let mut cloned = base.clone();
                let mut overlay = base.batch_overlay();

                for &leaf in &batch_leaves {
                    let cloned_idx = cloned.append(leaf);
                    let overlay_idx = overlay.append(leaf);
                    assert_eq!(overlay_idx, cloned_idx);
                }

                assert_eq!(overlay.len(), cloned.len());
                assert_eq!(overlay.leaf_count(), cloned.leaf_count());
                assert_eq!(overlay.node_count(), cloned.node_count());
                assert_eq!(overlay.peaks(), cloned.peaks());
                assert_eq!(overlay.root(), cloned.root());

                let total = cloned.len();
                let mut check_indices = Vec::new();
                if base_size > 0 {
                    check_indices.push(0);
                    check_indices.push(base_size - 1);
                    if base_size > 2 {
                        check_indices.push(base_size / 2);
                    }
                }
                for idx in base_size..total {
                    check_indices.push(idx);
                }

                for idx in check_indices {
                    let expected_proof = cloned.generate_proof(idx).unwrap();
                    let actual_proof = overlay.generate_proof(idx).unwrap();
                    assert_eq!(
                        actual_proof, expected_proof,
                        "proof mismatch for base_size={base_size}, batch_size={batch_size}, idx={idx}"
                    );
                    let (root_rp, proof_rp) = overlay.root_and_proof(idx).unwrap();
                    assert_eq!(root_rp, cloned.root());
                    assert_eq!(proof_rp, expected_proof);

                    let leaf = if idx < base_size {
                        base_leaves[idx]
                    } else {
                        batch_leaves[idx - base_size]
                    };
                    assert!(verify_inclusion_proof(&leaf, &actual_proof, &cloned.root()));
                }

                assert_eq!(
                    overlay.generate_proof(total),
                    Err(MmrError::IndexOutOfBounds {
                        index: total as u64,
                        len: total as u64
                    })
                );

                // Applying delta produces an MMR identical to direct append calls.
                let delta = overlay.into_delta();
                assert_eq!(delta.base_nodes_len(), base.node_count());
                assert_eq!(delta.leaf_count(), cloned.leaf_count());
                assert_eq!(
                    delta.delta_nodes_len(),
                    cloned.node_count() - base.node_count()
                );

                let mut applied = base.clone();
                applied.apply_delta(delta).unwrap();
                assert_eq!(applied, cloned);
            }
        }
    }

    #[test]
    fn batch_overlay_all_batch_sizes_1_to_64_on_arbitrary_base() {
        let base_leaves = make_seq_leaves(73);
        let base = Mmr::from_leaves(&base_leaves);

        for batch_size in 1usize..=64 {
            let mut cloned = base.clone();
            let mut overlay = base.batch_overlay();

            for j in 0..batch_size {
                let leaf = *blake3::hash(format!("arb-{batch_size}-{j}").as_bytes()).as_bytes();
                assert_eq!(overlay.append(leaf), cloned.append(leaf));
            }

            assert_eq!(overlay.root(), cloned.root());
            for idx in [0, 36, 72, 73, 73 + batch_size - 1] {
                assert_eq!(
                    overlay.generate_proof(idx).unwrap(),
                    cloned.generate_proof(idx).unwrap()
                );
            }

            let delta = overlay.into_delta();
            let mut applied = base.clone();
            applied.apply_delta(delta).unwrap();
            assert_eq!(applied, cloned);
        }
    }

    #[test]
    fn apply_delta_rejects_stale_base_nodes_len_without_mutating() {
        let mut mmr = Mmr::from_leaves(&make_seq_leaves(10));
        let mut overlay = mmr.batch_overlay();
        overlay.append(*blake3::hash(b"speculative-1").as_bytes());
        overlay.append(*blake3::hash(b"speculative-2").as_bytes());
        let delta = overlay.into_delta();

        // Advance the base MMR before applying the delta.
        let expected_base = mmr.node_count();
        mmr.append(*blake3::hash(b"concurrent-write").as_bytes());
        let actual_base = mmr.node_count();
        let snapshot = mmr.clone();

        let err = mmr.apply_delta(delta.clone()).unwrap_err();
        assert_eq!(
            err,
            MmrError::StaleDelta {
                expected_base_nodes: expected_base,
                actual_base_nodes: actual_base,
            }
        );
        // Base MMR must remain untouched.
        assert_eq!(mmr, snapshot);

        // Also reject applying a delta from a larger base onto a smaller MMR.
        let mut smaller = Mmr::from_leaves(&make_seq_leaves(3));
        let smaller_snapshot = smaller.clone();
        let err_smaller = smaller.apply_delta(delta).unwrap_err();
        assert_eq!(
            err_smaller,
            MmrError::StaleDelta {
                expected_base_nodes: expected_base,
                actual_base_nodes: smaller.node_count(),
            }
        );
        assert_eq!(smaller, smaller_snapshot);
    }

    #[test]
    fn batch_overlay_empty_delta_on_empty_and_nonempty_base() {
        let mut empty = Mmr::new();
        let empty_overlay = empty.batch_overlay();
        assert!(empty_overlay.is_empty());
        assert_eq!(empty_overlay.root(), empty_root());
        assert!(empty_overlay.generate_proof(0).is_err());
        let empty_delta = empty_overlay.into_delta();
        empty.apply_delta(empty_delta).unwrap();
        assert!(empty.is_empty());

        let mut base = Mmr::from_leaves(&make_seq_leaves(5));
        let snapshot = base.clone();
        let noop_overlay = base.batch_overlay();
        assert_eq!(noop_overlay.root(), base.root());
        let noop_delta = noop_overlay.into_delta();
        assert_eq!(noop_delta.delta_nodes_len(), 0);
        base.apply_delta(noop_delta).unwrap();
        assert_eq!(base, snapshot);
    }

    #[test]
    fn inclusion_and_consistency_proofs_reject_unknown_fields_fail_closed() {
        use serde::de::value::{Error as ValueError, MapDeserializer, SeqDeserializer};
        use serde::de::IntoDeserializer;

        #[derive(Clone)]
        enum TestVal {
            Str(&'static str),
            U64(u64),
            EmptySeq,
            Bool(bool),
        }

        impl<'de> serde::Deserializer<'de> for TestVal {
            type Error = ValueError;

            fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
            where
                V: serde::de::Visitor<'de>,
            {
                match self {
                    Self::Str(s) => visitor.visit_str(s),
                    Self::U64(n) => visitor.visit_u64(n),
                    Self::EmptySeq => {
                        let seq: SeqDeserializer<core::iter::Empty<u8>, ValueError> =
                            SeqDeserializer::new(core::iter::empty());
                        visitor.visit_seq(seq)
                    }
                    Self::Bool(b) => visitor.visit_bool(b),
                }
            }

            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
                bytes byte_buf option unit unit_struct newtype_struct seq tuple
                tuple_struct map struct enum identifier ignored_any
            }
        }

        impl<'de> IntoDeserializer<'de, ValueError> for TestVal {
            type Deserializer = Self;

            fn into_deserializer(self) -> Self::Deserializer {
                self
            }
        }

        let valid_inclusion = vec![
            ("profile", TestVal::Str(PROFILE_ID)),
            ("leaf_index", TestVal::U64(0)),
            ("total_leaves", TestVal::U64(1)),
            ("hashes", TestVal::EmptySeq),
            ("directions", TestVal::EmptySeq),
        ];
        let parsed_inclusion = InclusionProof::deserialize(MapDeserializer::<_, ValueError>::new(
            valid_inclusion.clone().into_iter(),
        ))
        .expect("valid InclusionProof map must deserialize");
        assert_eq!(parsed_inclusion.profile, PROFILE_ID);

        let mut inclusion_with_extra = valid_inclusion;
        inclusion_with_extra.push(("campo_desconhecido_f01", TestVal::Bool(true)));
        let inclusion_err = InclusionProof::deserialize(MapDeserializer::<_, ValueError>::new(
            inclusion_with_extra.into_iter(),
        ))
        .expect_err("FAIL_CLOSED: InclusionProof must reject unknown fields");
        assert!(
            inclusion_err.to_string().contains("unknown field"),
            "unexpected error for InclusionProof: {inclusion_err}"
        );

        let valid_consistency = vec![
            ("profile", TestVal::Str(PROFILE_ID)),
            ("old_size", TestVal::U64(1)),
            ("new_size", TestVal::U64(2)),
            ("old_peaks", TestVal::EmptySeq),
            ("right_siblings", TestVal::EmptySeq),
            ("new_peaks", TestVal::EmptySeq),
        ];
        let parsed_consistency = ConsistencyProof::deserialize(
            MapDeserializer::<_, ValueError>::new(valid_consistency.clone().into_iter()),
        )
        .expect("valid ConsistencyProof map must deserialize");
        assert_eq!(parsed_consistency.profile, PROFILE_ID);

        let mut consistency_with_extra = valid_consistency;
        consistency_with_extra.push(("campo_desconhecido_f01", TestVal::Bool(true)));
        let consistency_err = ConsistencyProof::deserialize(MapDeserializer::<_, ValueError>::new(
            consistency_with_extra.into_iter(),
        ))
        .expect_err("FAIL_CLOSED: ConsistencyProof must reject unknown fields");
        assert!(
            consistency_err.to_string().contains("unknown field"),
            "unexpected error for ConsistencyProof: {consistency_err}"
        );
    }
}
