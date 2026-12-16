#[cfg(all(not(feature = "std"), feature = "slh-dsa-recovery"))]
use alloc::vec::Vec;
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

/// Deriva deterministicamente um par de chaves de recuperação/raiz
/// NIST FIPS 205 **SLH-DSA-SHA2-128s** a partir da semente mestra via
/// `HKDF-SHA3-256` com `info = "arkhe-v1-{agent_id}-slhdsa-sha2-128s-recovery"`
/// (48 bytes: `SK.seed || SK.prf || PK.seed`).
#[cfg(feature = "slh-dsa-recovery")]
pub fn derive_slh_dsa_recovery_keypair(
    seed: &[u8; 64],
    agent_id: &str,
) -> Result<(Vec<u8>, Vec<u8>), IdentityError> {
    let hk = Hkdf::<Sha3_256>::new(None, seed);

    let mut slh_seed = [0u8; arkhe_pqc_core::SLH_DSA_SHA2_128S_SEED_LEN];
    let info = format!("arkhe-v1-{}-slhdsa-sha2-128s-recovery", agent_id);
    hk.expand(info.as_bytes(), &mut slh_seed)
        .map_err(|e| IdentityError::Derivation(format!("HKDF: {}", e)))?;

    let keypair = arkhe_pqc_core::keygen_slh_dsa_sha2_128s_from_seed(&slh_seed);
    slh_seed.zeroize();
    let (pk, sk) = keypair.map_err(|e| IdentityError::Pqc(format!("slh-dsa keygen: {e}")))?;

    let pk_vec = pk.to_bytes().to_vec();
    let mut sk_bytes = sk.to_bytes();
    let sk_vec = sk_bytes.to_vec();
    sk_bytes.zeroize();
    Ok((pk_vec, sk_vec))
}

pub mod pqc {
    #[cfg(not(feature = "std"))]
    use alloc::{format, vec::Vec};
    #[cfg(feature = "legacy-empty-ctx-verify")]
    use core::sync::atomic::{AtomicU64, Ordering};

    use crate::error::IdentityError;
    use arkhe_pqc_core::{
        keygen_ml_dsa_65_from_seed, verify_ml_dsa_65, MlDsa65PrivateKey, PqcError,
    };
    use zeroize::Zeroize;

    /// Contexto FIPS 204 nomeado para assinaturas de identidade Arkhe (`ML-DSA-65`).
    pub const FIPS204_CTX_IDENTITY_V1: &[u8] = b"arkhe-identity-v1";

    /// Data limite (UTC) para remoção definitiva da verificação dual de contexto vazio (`&[]`).
    pub const LEGACY_EMPTY_CTX_SUNSET_UTC: &str = "2027-06-30T00:00:00Z";

    #[cfg(feature = "legacy-empty-ctx-verify")]
    static LEGACY_EMPTY_CTX_VERIFY_HITS: AtomicU64 = AtomicU64::new(0);

    /// Retorna o total de verificações legadas com contexto vazio (`&[]`) aceitas nesta instância.
    #[cfg(feature = "legacy-empty-ctx-verify")]
    pub fn legacy_empty_ctx_verify_count() -> u64 {
        LEGACY_EMPTY_CTX_VERIFY_HITS.load(Ordering::Relaxed)
    }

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
            Err(PqcError::InvalidSignature) => {
                #[cfg(feature = "legacy-empty-ctx-verify")]
                {
                    use fips204::ml_dsa_65 as legacy_dsa;
                    use fips204::traits::{SerDes, Verifier};

                    if let (Ok(pk_arr), Ok(sig_arr)) = (
                        <[u8; legacy_dsa::PK_LEN]>::try_from(pk),
                        <[u8; legacy_dsa::SIG_LEN]>::try_from(signature),
                    ) {
                        if let Ok(parsed_pk) = legacy_dsa::PublicKey::try_from_bytes(pk_arr) {
                            if parsed_pk.verify(message, &sig_arr, &[]) {
                                let hits = LEGACY_EMPTY_CTX_VERIFY_HITS
                                    .fetch_add(1, Ordering::Relaxed)
                                    + 1;
                                #[cfg(feature = "std")]
                                eprintln!(
                                    "[DEPRECATION] arkhe-identity: verificação legada com contexto FIPS 204 vazio aceita (hits={hits}, sunset={LEGACY_EMPTY_CTX_SUNSET_UTC})"
                                );
                                #[cfg(not(feature = "std"))]
                                let _ = hits;
                                return Ok(true);
                            }
                        }
                    }
                }
                Ok(false)
            }
            Err(PqcError::InvalidPublicKey) => Ok(false),
            Err(e) => Err(IdentityError::Pqc(format!("{e}"))),
        }
    }

    /// Assina `message` deterministicamente com SLH-DSA-SHA2-128s sob o contexto
    /// [`FIPS204_CTX_IDENTITY_V1`] (`arkhe-identity-v1`).
    #[cfg(feature = "slh-dsa-recovery")]
    pub fn slh_dsa_sign(sk: &[u8], message: &[u8]) -> Result<Vec<u8>, IdentityError> {
        let signing_key = arkhe_pqc_core::SlhDsaSha2_128sPrivateKey::from_bytes(sk)
            .map_err(|e| IdentityError::Pqc(format!("invalid slh-dsa sk: {e}")))?;
        let sig = signing_key
            .sign_deterministic(message, FIPS204_CTX_IDENTITY_V1)
            .map_err(|e| IdentityError::Pqc(format!("slh-dsa sign failed: {e}")))?;
        Ok(sig.to_vec())
    }

    /// Verifica uma assinatura SLH-DSA-SHA2-128s sobre `message` sob o contexto
    /// [`FIPS204_CTX_IDENTITY_V1`] (`arkhe-identity-v1`).
    #[cfg(feature = "slh-dsa-recovery")]
    pub fn slh_dsa_verify(
        pk: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, IdentityError> {
        match arkhe_pqc_core::verify_slh_dsa_sha2_128s(
            pk,
            message,
            signature,
            FIPS204_CTX_IDENTITY_V1,
        ) {
            Ok(()) => Ok(true),
            Err(PqcError::InvalidSignature | PqcError::InvalidPublicKey) => Ok(false),
            Err(e) => Err(IdentityError::Pqc(format!("{e}"))),
        }
    }
}
