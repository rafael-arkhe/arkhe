//! `arkhe-pqc-core` — núcleo compartilhado de criptografia pós-quântica em Rust puro
//! para `safe-core-monorepo` e `arkhe-monorepo`.
//!
//! Unifica todos os consumidores sobre uma única família auditada FIPS 204 (`fips204`)
//! e FIPS 203 (`fips203`), com flags granulares:
//! - `verify-only` + `ml-dsa-65`: verificação sem RNG do sistema operacional (alvo `wasm32-unknown-unknown`).
//! - `sign`: geração de chaves e assinatura com CSPRNG do sistema operacional.
//! - `ml-dsa-65` / `ml-dsa-87`: seleção explícita de conjunto de parâmetros FIPS 204.
//! - `kem`: encapsulamento de chaves FIPS 203 (`ML-KEM-768` e `ML-KEM-1024`).
//!
//! Primitivas clássicas (`Ed25519`, `SHA-256`) **não** pertencem a este crate — vivem em
//! `arkhe-verify-primitives`.

#![cfg_attr(not(feature = "std"), no_std)]
#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod error;

#[cfg(feature = "ml-dsa-44")]
pub mod ml_dsa_44;

#[cfg(feature = "ml-dsa-65")]
pub mod ml_dsa_65;

#[cfg(feature = "ml-dsa-87")]
pub mod ml_dsa_87;

#[cfg(feature = "kem")]
pub mod kem;

pub use error::{PqcError, MAX_FIPS204_CONTEXT_LEN};

#[cfg(feature = "ml-dsa-44")]
pub use ml_dsa_44::{
    keygen_ml_dsa_44_from_seed, verify_ml_dsa_44, MlDsa44PrivateKey, MlDsa44PublicKey,
    ML_DSA_44_PK_LEN, ML_DSA_44_SIG_LEN, ML_DSA_44_SK_LEN,
};

#[cfg(all(feature = "ml-dsa-44", feature = "sign"))]
pub use ml_dsa_44::generate_ml_dsa_44_keypair;

#[cfg(feature = "ml-dsa-65")]
pub use ml_dsa_65::{
    keygen_ml_dsa_65_from_seed, verify_ml_dsa_65, MlDsa65PrivateKey, MlDsa65PublicKey,
    ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN, ML_DSA_65_SK_LEN,
};

#[cfg(all(feature = "ml-dsa-65", feature = "sign"))]
pub use ml_dsa_65::generate_ml_dsa_65_keypair;

#[cfg(feature = "ml-dsa-87")]
pub use ml_dsa_87::{
    keygen_ml_dsa_87_from_seed, verify_ml_dsa_87, MlDsa87PrivateKey, MlDsa87PublicKey,
    ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN, ML_DSA_87_SK_LEN,
};

#[cfg(all(feature = "ml-dsa-87", feature = "sign"))]
pub use ml_dsa_87::generate_ml_dsa_87_keypair;

#[cfg(feature = "kem")]
pub use kem::{
    ml_kem_768_decapsulate, ml_kem_768_encapsulate, MlKem1024EncapsKey, MlKem1024KeyPair,
    MlKem768KeyPair, ML_KEM_1024_CT_LEN, ML_KEM_1024_DK_LEN, ML_KEM_1024_EK_LEN,
    ML_KEM_1024_SS_LEN, ML_KEM_768_CT_LEN, ML_KEM_768_DK_LEN, ML_KEM_768_EK_LEN, ML_KEM_768_SS_LEN,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "ml-dsa-44")]
    #[test]
    fn ml_dsa_44_deterministic_vectors_and_context_binding() {
        assert_eq!(ML_DSA_44_PK_LEN, 1312);
        assert_eq!(ML_DSA_44_SIG_LEN, 2420);

        let seed = [0x44u8; 32];
        let (pk, sk) = keygen_ml_dsa_44_from_seed(&seed);
        let pk_bytes = pk.to_bytes();
        assert_eq!(sk.public_key().to_bytes(), pk_bytes);

        let msg = b"arkhe-pqc-core vector ml-dsa-44";
        let ctx = b"ARKHE_RBB_EVIDENCE_V3";
        let sig = sk.sign_deterministic(msg, ctx).expect("sign 44");
        assert_eq!(verify_ml_dsa_44(&pk_bytes, msg, &sig, ctx), Ok(()));
        assert_eq!(
            verify_ml_dsa_44(&pk_bytes, msg, &sig, &[]),
            Err(PqcError::InvalidSignature)
        );
        assert_eq!(
            verify_ml_dsa_44(&pk_bytes, b"tampered", &sig, ctx),
            Err(PqcError::InvalidSignature)
        );
    }

    #[cfg(feature = "ml-dsa-65")]
    #[test]
    fn ml_dsa_65_deterministic_vectors_empty_and_non_empty_context() {
        assert_eq!(ML_DSA_65_PK_LEN, 1952);
        assert_eq!(ML_DSA_65_SIG_LEN, 3309);

        let seed = [0x42u8; 32];
        let (pk, sk) = keygen_ml_dsa_65_from_seed(&seed);
        let pk_bytes = pk.to_bytes();
        assert_eq!(sk.public_key().to_bytes(), pk_bytes);

        let msg = b"arkhe-pqc-core vector ml-dsa-65";

        // Contexto vazio (arkhe-crypto-pqc / arkhe-verify-wasm)
        let sig_empty = sk.sign_deterministic(msg, &[]).expect("sign empty ctx");
        assert_eq!(verify_ml_dsa_65(&pk_bytes, msg, &sig_empty, &[]), Ok(()));
        // Rejeita contexto divergente
        assert_eq!(
            verify_ml_dsa_65(&pk_bytes, msg, &sig_empty, b"arkhe-wormgraph-v1"),
            Err(PqcError::InvalidSignature)
        );

        // Contextos de domínio não vazios (arkhe-wormgraph / arkhe-evidence)
        for ctx in [
            b"arkhe-wormgraph-v1".as_slice(),
            b"arkhe-evidential-v2".as_slice(),
        ] {
            let sig = sk.sign_deterministic(msg, ctx).expect("sign ctx");
            assert_eq!(verify_ml_dsa_65(&pk_bytes, msg, &sig, ctx), Ok(()));
            assert_eq!(
                verify_ml_dsa_65(&pk_bytes, msg, &sig, &[]),
                Err(PqcError::InvalidSignature)
            );
            assert_eq!(
                verify_ml_dsa_65(&pk_bytes, b"tampered", &sig, ctx),
                Err(PqcError::InvalidSignature)
            );

            let mut bad_sig = sig;
            bad_sig[0] ^= 0x01;
            assert_eq!(
                verify_ml_dsa_65(&pk_bytes, msg, &bad_sig, ctx),
                Err(PqcError::InvalidSignature)
            );
        }

        // Validação de comprimentos e contexto > 255
        assert_eq!(
            verify_ml_dsa_65(&pk_bytes[..10], msg, &sig_empty, &[]),
            Err(PqcError::InvalidPublicKeyLength {
                expected: ML_DSA_65_PK_LEN,
                actual: 10,
            })
        );
        assert_eq!(
            verify_ml_dsa_65(&pk_bytes, msg, &sig_empty[..10], &[]),
            Err(PqcError::InvalidSignatureLength {
                expected: ML_DSA_65_SIG_LEN,
                actual: 10,
            })
        );
        let long_ctx = [0u8; 256];
        assert_eq!(
            verify_ml_dsa_65(&pk_bytes, msg, &sig_empty, &long_ctx),
            Err(PqcError::ContextTooLong {
                max: MAX_FIPS204_CONTEXT_LEN,
                actual: 256,
            })
        );
    }

    #[cfg(feature = "ml-dsa-87")]
    #[test]
    fn ml_dsa_87_deterministic_vectors_empty_and_non_empty_context() {
        assert_eq!(ML_DSA_87_PK_LEN, 2592);
        assert_eq!(ML_DSA_87_SIG_LEN, 4627);

        let seed = [0x87u8; 32];
        let (pk, sk) = keygen_ml_dsa_87_from_seed(&seed);
        let pk_bytes = pk.to_bytes();
        assert_eq!(sk.public_key().to_bytes(), pk_bytes);

        let msg = b"arkhe-timechain finality vector";

        let sig_empty = sk.sign_deterministic(msg, &[]).expect("sign empty ctx");
        assert_eq!(verify_ml_dsa_87(&pk_bytes, msg, &sig_empty, &[]), Ok(()));
        assert_eq!(
            verify_ml_dsa_87(&pk_bytes, msg, &sig_empty, b"arkhe-timechain-v1"),
            Err(PqcError::InvalidSignature)
        );

        let ctx = b"arkhe-hypergraph-v1";
        let sig_ctx = sk.sign_deterministic(msg, ctx).expect("sign ctx");
        assert_eq!(verify_ml_dsa_87(&pk_bytes, msg, &sig_ctx, ctx), Ok(()));
        assert_eq!(
            verify_ml_dsa_87(&pk_bytes, msg, &sig_ctx, &[]),
            Err(PqcError::InvalidSignature)
        );
    }

    #[cfg(all(feature = "ml-dsa-65", feature = "ml-dsa-87"))]
    #[test]
    fn cross_parameter_keys_and_signatures_are_rejected() {
        let (pk65, sk65) = keygen_ml_dsa_65_from_seed(&[0x11u8; 32]);
        let (pk87, sk87) = keygen_ml_dsa_87_from_seed(&[0x22u8; 32]);
        let msg = b"cross-parameter isolation";
        let sig65 = sk65.sign_deterministic(msg, &[]).expect("sign 65");
        let sig87 = sk87.sign_deterministic(msg, &[]).expect("sign 87");

        // Chave ML-DSA-65 rejeitada pelo verificador ML-DSA-87 e vice-versa
        assert_eq!(
            verify_ml_dsa_87(&pk65.to_bytes(), msg, &sig87, &[]),
            Err(PqcError::InvalidPublicKeyLength {
                expected: ML_DSA_87_PK_LEN,
                actual: ML_DSA_65_PK_LEN,
            })
        );
        assert_eq!(
            verify_ml_dsa_65(&pk87.to_bytes(), msg, &sig65, &[]),
            Err(PqcError::InvalidPublicKeyLength {
                expected: ML_DSA_65_PK_LEN,
                actual: ML_DSA_87_PK_LEN,
            })
        );
        // Assinatura ML-DSA-65 rejeitada com chave ML-DSA-87 e vice-versa
        assert_eq!(
            verify_ml_dsa_87(&pk87.to_bytes(), msg, &sig65, &[]),
            Err(PqcError::InvalidSignatureLength {
                expected: ML_DSA_87_SIG_LEN,
                actual: ML_DSA_65_SIG_LEN,
            })
        );
        assert_eq!(
            verify_ml_dsa_65(&pk65.to_bytes(), msg, &sig87, &[]),
            Err(PqcError::InvalidSignatureLength {
                expected: ML_DSA_65_SIG_LEN,
                actual: ML_DSA_87_SIG_LEN,
            })
        );
    }

    #[cfg(all(feature = "ml-dsa-65", feature = "sign"))]
    #[test]
    fn ml_dsa_65_os_rng_sign_roundtrip() {
        let (pk, sk) = generate_ml_dsa_65_keypair().expect("keygen");
        let msg = b"os rng ml-dsa-65";
        let sig = sk.sign(msg, b"ctx-65").expect("sign");
        assert_eq!(
            verify_ml_dsa_65(&pk.to_bytes(), msg, &sig, b"ctx-65"),
            Ok(())
        );
    }

    #[cfg(all(feature = "ml-dsa-87", feature = "sign"))]
    #[test]
    fn ml_dsa_87_os_rng_sign_roundtrip() {
        let (pk, sk) = generate_ml_dsa_87_keypair().expect("keygen");
        let msg = b"os rng ml-dsa-87";
        let sig = sk.sign(msg, b"ctx-87").expect("sign");
        assert_eq!(
            verify_ml_dsa_87(&pk.to_bytes(), msg, &sig, b"ctx-87"),
            Ok(())
        );
    }

    #[cfg(feature = "kem")]
    #[test]
    fn ml_kem_768_and_1024_roundtrip_and_implicit_rejection() {
        // ML-KEM-768
        let kp768 = MlKem768KeyPair::generate().expect("keygen 768");
        let (mut ct768, ss_a768) =
            ml_kem_768_encapsulate(&kp768.encaps_key_bytes()).expect("encap");
        let ss_b768 = ml_kem_768_decapsulate(&kp768.decaps_key_bytes(), &ct768).expect("decap");
        assert_eq!(ss_a768, ss_b768);
        ct768[0] ^= 0xff;
        let ss_bad768 = ml_kem_768_decapsulate(&kp768.decaps_key_bytes(), &ct768).expect("decap");
        assert_ne!(ss_a768, ss_bad768);

        // ML-KEM-1024
        let kp1024 = MlKem1024KeyPair::generate().expect("keygen 1024");
        let ek = MlKem1024EncapsKey::from_array(kp1024.encaps_key_bytes()).expect("ek");
        let (ss_a1024, mut ct1024) = ek.encapsulate().expect("encap");
        let ss_b1024 = kp1024.decapsulate(&ct1024).expect("decap");
        assert_eq!(ss_a1024, ss_b1024);
        ct1024[0] ^= 0xff;
        let ss_bad1024 = kp1024.decapsulate(&ct1024).expect("decap");
        assert_ne!(ss_a1024, ss_bad1024);
    }

    #[cfg(feature = "std")]
    #[test]
    fn pqc_error_display_and_std_error() {
        fn assert_std_error<E: std::error::Error>(_: &E) {}

        let err = PqcError::InvalidPublicKeyLength {
            expected: 1952,
            actual: 10,
        };
        assert_std_error(&err);
        assert_eq!(
            err.to_string(),
            "comprimento de chave pública inválido: esperado 1952 bytes, recebido 10"
        );
        assert_eq!(
            PqcError::InvalidSignature.to_string(),
            "assinatura pós-quântica inválida"
        );
    }
}
