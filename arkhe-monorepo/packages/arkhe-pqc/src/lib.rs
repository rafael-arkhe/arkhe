#![deny(unsafe_code)]
//! Quantum-safe cryptography layer for the Arkhe Timechain.

pub mod kem;
pub mod sign;

pub mod auth_kem;
pub mod handshake;
pub mod wallet;

pub use auth_kem::{
    auth_decapsulate, auth_encapsulate, AuthCiphertext, AuthError, PqcIdentity, PqcKeyMaterial,
};
pub use handshake::{
    confirm_ss, initiator_finalize_ss, initiator_hello, responder_ack, verify_confirm,
};
pub use kem::{generate_kem_keypair, quantum_decapsulate, quantum_encapsulate};
#[cfg(feature = "legacy-mldsa87-verify")]
pub use sign::{legacy_mldsa87_verify_count, quantum_verify_legacy_mldsa87};
pub use sign::{
    quantum_sign, quantum_sign_with_context, quantum_verify, quantum_verify_with_context,
    QuantumSignature, QuantumSigner, FIPS204_CTX_HYBRID_PQC_V1, LEGACY_MLDSA87_VERIFY_SUNSET_UTC,
};
pub use wallet::{identity_fingerprint, KeyStatus, PqcWallet, WalletEntry};

#[cfg(test)]
mod tests;
