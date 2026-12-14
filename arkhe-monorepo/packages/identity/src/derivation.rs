#[cfg(not(feature = "std"))]
use alloc::{
    format,
    string::{String, ToString},
};

use crate::error::IdentityError;
use crate::types::MasterIdentity;
use hkdf::Hkdf;
use sha3::{Digest, Sha3_256};
use zeroize::Zeroize;

/// Lowercase-hex encode, no external `hex` dependency (works in `no_std`).
fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn derive_master_identity(
    seed: &[u8; 64],
    agent_id: &str,
) -> Result<MasterIdentity, IdentityError> {
    let hk = Hkdf::<Sha3_256>::new(None, seed);

    let mut ml_dsa_65_seed = [0u8; 32];
    let info = format!("arkhe-v1-{}-mldsa65", agent_id);
    hk.expand(info.as_bytes(), &mut ml_dsa_65_seed)
        .map_err(|e| IdentityError::Derivation(format!("HKDF: {}", e)))?;

    // Bind the DID fingerprint to the actual public key (and agent id), so a
    // DID uniquely identifies one keypair rather than merely one master seed.
    // Two agents sharing a seed derive different keys and thus different DIDs.
    let (pk, mut sk) = pqc::ml_dsa_65_keypair_from_seed(&ml_dsa_65_seed)?;
    sk.zeroize(); // secret key is not needed here; wipe it promptly
    let mut hasher = Sha3_256::new();
    hasher.update(b"arkhe-did-v1");
    hasher.update(agent_id.as_bytes());
    hasher.update(&pk);
    let fingerprint = to_hex(&hasher.finalize()[..16]);

    Ok(MasterIdentity {
        ml_dsa_65_seed,
        agent_id: agent_id.to_string(),
        fingerprint,
    })
}

pub mod pqc {
    #[cfg(not(feature = "std"))]
    use alloc::{format, vec::Vec};

    use crate::error::IdentityError;
    use arkhe_pqc_core::{
        keygen_ml_dsa_65_from_seed, verify_ml_dsa_65, MlDsa65PrivateKey, PqcError,
    };
    use zeroize::Zeroize;

    pub fn ml_dsa_65_keypair_from_seed(
        seed: &[u8; 32],
    ) -> Result<(Vec<u8>, Vec<u8>), IdentityError> {
        let (pk, sk) = keygen_ml_dsa_65_from_seed(seed);
        let pk_vec = pk.to_bytes().to_vec();
        let mut sk_bytes = sk.to_bytes();
        let sk_vec = sk_bytes.to_vec();
        sk_bytes.zeroize();
        Ok((pk_vec, sk_vec))
    }

    /// Contexto FIPS 204 nomeado registrado em `arkhe-verify-primitives` (`Fips204Context::IdentityV1`).
    pub const FIPS204_CTX_IDENTITY_V1: &[u8] = b"arkhe-identity-v1";

    pub fn ml_dsa_65_sign(sk: &[u8], message: &[u8]) -> Result<Vec<u8>, IdentityError> {
        let signing_key = MlDsa65PrivateKey::from_bytes(sk)
            .map_err(|e| IdentityError::Pqc(format!("invalid sk: {e}")))?;
        let sig = signing_key
            .sign_deterministic(message, FIPS204_CTX_IDENTITY_V1)
            .map_err(|e| IdentityError::Pqc(format!("sign failed: {e}")))?;
        Ok(sig.to_vec())
    }

    pub fn ml_dsa_65_verify(
        pk: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, IdentityError> {
        match verify_ml_dsa_65(pk, message, signature, FIPS204_CTX_IDENTITY_V1) {
            Ok(()) => Ok(true),
            Err(PqcError::InvalidSignature | PqcError::InvalidPublicKey) => Ok(false),
            Err(e) => Err(IdentityError::Pqc(format!("{e}"))),
        }
    }
}
