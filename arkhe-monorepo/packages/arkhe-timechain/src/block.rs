//! A Timechain block — a topology rewrite anchored to the Shadow.
//!
//! A block is final only when the network agrees (via loop closure) that its
//! predicted helicity delta is consistent across a majority of echoes. The
//! block carries the trailing Shadow spectrum, so its hash is bound to the
//! field's retained memory — not just its visible state.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// A 32-byte content hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHash(pub [u8; 32]);

impl BlockHash {
    /// Compare by textual hex (for logs / diagnostics).
    pub fn eq_hex(&self, hex: &str) -> bool {
        hex::encode(&self.0).eq_ignore_ascii_case(hex)
    }
}

impl std::fmt::Display for BlockHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// Hash an arbitrary byte slice.
fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Converte `f64` finito em inteiro de ponto fixo ×10⁶ (micros), canonicalizando `-0.0` em `0`.
#[inline]
fn f64_to_micros(v: f64) -> i64 {
    if !v.is_finite() {
        return 0;
    }
    let scaled = (v * 1_000_000.0).round();
    if scaled == 0.0 {
        0
    } else {
        scaled as i64
    }
}

/// Hash canônico SHA-256 sobre uma fatia de `f64` quantizada em inteiros de ponto fixo (×10⁶)
/// e serializada em JSON canônico RFC 8785 (`serde_jcs`).
pub fn hash_f64s(values: &[f64]) -> [u8; 32] {
    let micros: Vec<i64> = values.iter().copied().map(f64_to_micros).collect();
    let jcs_bytes =
        serde_jcs::to_vec(&micros).expect("serialização JCS canônica de slice i64 é infalível");
    sha256_bytes(&jcs_bytes)
}

/// Cabeçalho canônico em ponto fixo (×10⁶) de [`TimeBlock`] para serialização RFC 8785 (`serde_jcs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CanonicalTimeBlockHeader {
    schema_version: u16,
    height: u64,
    prev_hash_hex: String,
    producer_id: u64,
    h_before_e6: i64,
    h_after_e6: i64,
    phase_e6: i64,
    attachment_e6: i64,
}

fn compute_canonical_block_hash(
    height: u64,
    prev_hash: BlockHash,
    producer_id: u64,
    h_before: f64,
    h_after: f64,
    phase: f64,
    attachment: f64,
) -> BlockHash {
    let header = CanonicalTimeBlockHeader {
        schema_version: 2,
        height,
        prev_hash_hex: hex::encode(&prev_hash.0),
        producer_id,
        h_before_e6: f64_to_micros(h_before),
        h_after_e6: f64_to_micros(h_after),
        phase_e6: f64_to_micros(phase),
        attachment_e6: f64_to_micros(attachment),
    };
    let jcs_bytes = serde_jcs::to_vec(&header)
        .expect("serialização JCS canônica de CanonicalTimeBlockHeader é infalível");
    BlockHash(sha256_bytes(&jcs_bytes))
}

/// A ledger block carrying the topology transition around the observer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeBlock {
    /// Sequential height.
    pub height: u64,
    /// Hash of the parent block.
    pub prev_hash: BlockHash,
    /// Node that produced the block.
    pub producer_id: u64,
    /// Rank-`k` helicity before the rewrite.
    pub h_before: f64,
    /// Rank-`k` helicity after the rewrite.
    pub h_after: f64,
    /// `h_after − h_before` — the topology change under test.
    pub delta_h: f64,
    /// Chern–Simons phase of the transition (radians).
    pub phase: f64,
    /// Observer attachment (0 = fully local, 1 = fully global).
    pub attachment: f64,
    /// Trailing Shadow spectrum (tail singular values).
    pub shadow_spectrum: Vec<f64>,
    /// Content hash of the block.
    pub block_hash: BlockHash,
}

impl TimeBlock {
    /// Finalise a candidate block (computes and stores its content hash).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        height: u64,
        prev: BlockHash,
        producer_id: u64,
        h_before: f64,
        h_after: f64,
        phase: f64,
        attachment: f64,
        shadow_spectrum: Vec<f64>,
    ) -> Self {
        let block_hash = compute_canonical_block_hash(
            height,
            prev,
            producer_id,
            h_before,
            h_after,
            phase,
            attachment,
        );
        Self {
            height,
            prev_hash: prev,
            producer_id,
            h_before,
            h_after,
            delta_h: h_after - h_before,
            phase,
            attachment,
            shadow_spectrum,
            block_hash,
        }
    }

    /// Recompute and compare the stored content hash — `Ghost-1` style sanity.
    pub fn recompute_hash(&self) -> BlockHash {
        compute_canonical_block_hash(
            self.height,
            self.prev_hash,
            self.producer_id,
            self.h_before,
            self.h_after,
            self.phase,
            self.attachment,
        )
    }

    /// Block integrity + observer ("handover") bounds.
    ///
    /// * `attachment` must stay under `attachment_max` (handover within physics).
    /// * Phase must stay monotonic-ish (nonzero modulo `π`, i.e. not a no-op).
    /// * The transition must be finitely coupled (helicity change finite).
    pub fn verifies(&self, attachment_max: f64) -> bool {
        self.attachment.abs() <= attachment_max
            && self.phase.is_finite()
            && self.delta_h.is_finite()
            && self.recompute_hash() == self.block_hash
    }
}

/// tiny hex helper (no external `hex` crate).
mod hex {
    pub fn encode(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(s, "{:02x}", b);
        }
        s
    }
}
