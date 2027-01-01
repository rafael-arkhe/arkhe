#![cfg_attr(not(feature = "std"), no_std)]
#![deny(unsafe_code)]

#[cfg(not(feature = "std"))]
extern crate alloc;

pub mod derivation;
pub mod error;
pub mod types;

#[cfg(feature = "std")]
pub mod mnemonic;

#[cfg(feature = "std")]
pub mod did;

#[cfg(feature = "std")]
pub mod sovereignty;

#[cfg(feature = "flock")]
pub mod flock_bridge;

#[cfg(feature = "qdrant-resolver")]
pub mod did_resolver_qdrant;

#[cfg(feature = "std")]
pub use mnemonic::ArkheMnemonic;

#[cfg(feature = "slh-dsa-recovery")]
pub use derivation::derive_slh_dsa_recovery_keypair;
pub use derivation::{derive_master_identity, pqc};

#[cfg(feature = "std")]
pub use did::{build_did, generate_did_document, resolve_did};

#[cfg(feature = "std")]
pub use sovereignty::{
    allowed_signers_pqc, car_pds_exit, eas_attestation, erc4337_binding, plural_public_binding,
    SovereigntyVerifier,
};

#[cfg(feature = "std")]
pub use types::*;

pub const VERSION: &str = "0.1.0-ARKHE-2026-07-28";
