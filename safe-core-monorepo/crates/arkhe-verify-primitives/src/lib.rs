//! Shared lightweight cryptographic and parsing primitives for Arkhe
//! verification crates.
//!
//! This crate intentionally carries zero runtime dependencies beyond `sha2`,
//! `ed25519-dalek`, and `hex` so it can be shared by both the browser
//! `arkhe-verify-wasm` stack and the size-constrained `arkhe-policy-verify-wasm`
//! release binary without pulling in `serde`, `wasm-bindgen`, `base64`, or RNG
//! dependencies.

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod gguf;
pub mod hash;
pub mod hex;
pub mod merkle;
pub mod signature;

pub use gguf::{
    parse_gguf_header, GgufHeader, GgufHeaderError, GGUF_HEADER_LEN, GGUF_MAGIC,
    GGUF_SUPPORTED_VERSIONS,
};
pub use hash::{sha256_bytes, sha256_hex, Sha256Hasher, SHA256_LEN};
pub use hex::{
    decode_fixed_hex, decode_fixed_hex_prefixed, decode_hex, decode_hex_prefixed, encode_hex,
    HexError,
};
pub use merkle::{
    inclusion_proof, leaf_hash, merkle_root_from_leaves, node_hash, verify_inclusion,
    verify_inclusion_bytes, MerkleError,
};
pub use signature::{
    parse_verifying_key, verify_ed25519_strict, SignatureError, ED25519_PUBLIC_KEY_LEN,
    ED25519_SIGNATURE_LEN,
};
