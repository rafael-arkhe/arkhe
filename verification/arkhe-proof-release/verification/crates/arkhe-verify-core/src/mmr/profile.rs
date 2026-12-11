pub use arkhe_mmr::{PROFILE_DIGEST_HEX, PROFILE_ID, PROFILE_VERSION};

pub fn mmr_size(leaf_count: u64) -> u64 {
    2 * leaf_count - leaf_count.count_ones() as u64
}
