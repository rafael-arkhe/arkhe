pub fn blake3_256(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    arkhe_verify_primitives::hash::sha256_bytes(data)
}
