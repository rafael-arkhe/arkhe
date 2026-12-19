//! `arkhe-pqc-core` — núcleo compartilhado de criptografia pós-quântica em Rust puro
//! para `safe-core-monorepo` e `arkhe-monorepo`.
//!
//! Unifica todos os consumidores sobre uma única família auditada FIPS 204 (`fips204`)
//! e FIPS 203 (`fips203`), com flags granulares:
//! - `verify-only` + `ml-dsa-65`: verificação sem RNG do sistema operacional (alvo `wasm32-unknown-unknown`).
//! - `sign`: geração de chaves e assinatura com CSPRNG do sistema operacional.
//! - `ml-dsa-65`: seleção explícita do conjunto de parâmetros canônico FIPS 204.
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

#[cfg(feature = "slh-dsa")]
pub mod slh_dsa;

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

#[cfg(all(feature = "ml-dsa-65", feature = "legacy-fips204-context-audit"))]
pub use ml_dsa_65::verify_ml_dsa_65_legacy_empty_context;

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

#[cfg(feature = "slh-dsa")]
pub use slh_dsa::{
    keygen_slh_dsa_sha2_128s_from_seed, verify_slh_dsa_sha2_128s, SlhDsaSha2_128sPrivateKey,
    SlhDsaSha2_128sPublicKey, SLH_DSA_SHA2_128S_PK_LEN, SLH_DSA_SHA2_128S_SEED_LEN,
    SLH_DSA_SHA2_128S_SIG_LEN, SLH_DSA_SHA2_128S_SK_LEN,
};

#[cfg(all(feature = "slh-dsa", feature = "sign"))]
pub use slh_dsa::generate_slh_dsa_sha2_128s_keypair;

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
            Err(PqcError::EmptyContext)
        );
        assert_eq!(
            verify_ml_dsa_44(&pk_bytes, b"tampered", &sig, ctx),
            Err(PqcError::InvalidSignature)
        );
    }

    #[cfg(feature = "ml-dsa-65")]
    #[test]
    fn ml_dsa_65_deterministic_vectors_reject_empty_context_and_bind_domain() {
        assert_eq!(ML_DSA_65_PK_LEN, 1952);
        assert_eq!(ML_DSA_65_SIG_LEN, 3309);

        let seed = [0x42u8; 32];
        let (pk, sk) = keygen_ml_dsa_65_from_seed(&seed);
        let pk_bytes = pk.to_bytes();
        assert_eq!(sk.public_key().to_bytes(), pk_bytes);

        let msg = b"arkhe-pqc-core vector ml-dsa-65";

        // Contexto vazio deve ser rejeitado (fail-closed) tanto na assinatura quanto na verificação.
        assert_eq!(sk.sign_deterministic(msg, &[]), Err(PqcError::EmptyContext));

        // Contextos de domínio não vazios (arkhe-wormgraph / arkhe-evidence)
        let mut last_sig = [0u8; ML_DSA_65_SIG_LEN];
        for ctx in [
            b"arkhe-wormgraph-v1".as_slice(),
            b"arkhe-evidential-v2".as_slice(),
        ] {
            let sig = sk.sign_deterministic(msg, ctx).expect("sign ctx");
            last_sig = sig;
            assert_eq!(verify_ml_dsa_65(&pk_bytes, msg, &sig, ctx), Ok(()));
            assert_eq!(
                verify_ml_dsa_65(&pk_bytes, msg, &sig, &[]),
                Err(PqcError::EmptyContext)
            );
            assert_eq!(
                verify_ml_dsa_65(&pk_bytes, msg, &sig, b"arkhe-other-ctx"),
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

        let ctx = b"arkhe-evidential-v2";
        // Validação de comprimentos e contexto > 255
        assert_eq!(
            verify_ml_dsa_65(&pk_bytes[..10], msg, &last_sig, ctx),
            Err(PqcError::InvalidPublicKeyLength {
                expected: ML_DSA_65_PK_LEN,
                actual: 10,
            })
        );
        assert_eq!(
            verify_ml_dsa_65(&pk_bytes, msg, &last_sig[..10], ctx),
            Err(PqcError::InvalidSignatureLength {
                expected: ML_DSA_65_SIG_LEN,
                actual: 10,
            })
        );
        let long_ctx = [0u8; 256];
        assert_eq!(
            verify_ml_dsa_65(&pk_bytes, msg, &last_sig, &long_ctx),
            Err(PqcError::ContextTooLong {
                max: MAX_FIPS204_CONTEXT_LEN,
                actual: 256,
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
        assert_eq!(sk.sign(msg, &[]), Err(PqcError::EmptyContext));
    }

    #[cfg(all(feature = "ml-dsa-65", feature = "legacy-fips204-context-audit"))]
    #[test]
    fn ml_dsa_65_legacy_empty_context_audit_is_explicit_and_strict_api_remains_fail_closed() {
        let seed = [0x5au8; 32];
        let (pk, sk) = keygen_ml_dsa_65_from_seed(&seed);
        let pk_bytes = pk.to_bytes();
        let msg = b"arkhe-pqc-core rfc0002 legacy empty context audit";

        let legacy_sig = sk
            .sign_deterministic_legacy_empty_context(msg)
            .expect("sign legacy empty ctx");

        // A API padrão permanece fail-closed mesmo com a feature de auditoria habilitada.
        assert_eq!(
            verify_ml_dsa_65(&pk_bytes, msg, &legacy_sig, &[]),
            Err(PqcError::EmptyContext)
        );
        assert_eq!(
            verify_ml_dsa_65(&pk_bytes, msg, &legacy_sig, b"arkhe-rfc0002-v1"),
            Err(PqcError::InvalidSignature)
        );

        // Apenas a função explícita de auditoria aceita a assinatura pré-migração.
        assert_eq!(
            verify_ml_dsa_65_legacy_empty_context(&pk_bytes, msg, &legacy_sig),
            Ok(())
        );
        assert_eq!(
            verify_ml_dsa_65_legacy_empty_context(&pk_bytes, b"tampered", &legacy_sig),
            Err(PqcError::InvalidSignature)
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
        assert_eq!(
            PqcError::UnsupportedAlgorithm.to_string(),
            "algoritmo pós-quântico não suportado nesta compilação"
        );
    }

    #[cfg(feature = "slh-dsa")]
    #[test]
    fn slh_dsa_sha2_128s_deterministic_roundtrip_and_context_binding() {
        assert_eq!(SLH_DSA_SHA2_128S_PK_LEN, 32);
        assert_eq!(SLH_DSA_SHA2_128S_SK_LEN, 64);
        assert_eq!(SLH_DSA_SHA2_128S_SIG_LEN, 7856);
        assert_eq!(SLH_DSA_SHA2_128S_SEED_LEN, 48);

        let seed = [0x44u8; SLH_DSA_SHA2_128S_SEED_LEN];
        let (pk, sk) = keygen_slh_dsa_sha2_128s_from_seed(&seed).expect("keygen slh-dsa");
        let (pk2, sk2) = keygen_slh_dsa_sha2_128s_from_seed(&seed).expect("keygen deterministic");
        assert_eq!(pk, pk2);
        assert_eq!(sk.to_bytes(), sk2.to_bytes());

        let pk_bytes = pk.to_bytes();
        let sk_bytes = sk.to_bytes();
        assert_eq!(sk.public_key().expect("derive pk"), pk);
        assert_eq!(
            SlhDsaSha2_128sPublicKey::from_bytes(&pk_bytes).expect("pk roundtrip"),
            pk
        );
        let sk_roundtrip = SlhDsaSha2_128sPrivateKey::from_bytes(&sk_bytes).expect("sk roundtrip");
        assert_eq!(sk_roundtrip.to_bytes(), sk_bytes);

        let msg = b"arkhe-pqc-core vector slh-dsa-sha2-128s";
        let ctx = b"arkhe-receipt-envelope-v1";

        // Contexto vazio deve ser rejeitado (fail-closed) na assinatura.
        assert_eq!(sk.sign_deterministic(msg, &[]), Err(PqcError::EmptyContext));

        // Assinatura determinística reproduzível e verificação válida.
        let sig = sk.sign_deterministic(msg, ctx).expect("sign slh-dsa");
        let sig2 = sk_roundtrip
            .sign_deterministic(msg, ctx)
            .expect("sign deterministic");
        assert_eq!(sig, sig2);
        assert_eq!(verify_slh_dsa_sha2_128s(&pk_bytes, msg, &sig, ctx), Ok(()));

        // Rejeição de contexto vazio, contexto > 255 e contexto divergente.
        assert_eq!(
            verify_slh_dsa_sha2_128s(&pk_bytes, msg, &sig, &[]),
            Err(PqcError::EmptyContext)
        );
        let long_ctx = [0u8; 256];
        assert_eq!(
            verify_slh_dsa_sha2_128s(&pk_bytes, msg, &sig, &long_ctx),
            Err(PqcError::ContextTooLong {
                max: MAX_FIPS204_CONTEXT_LEN,
                actual: 256,
            })
        );
        assert_eq!(
            verify_slh_dsa_sha2_128s(&pk_bytes, msg, &sig, b"arkhe-other-ctx"),
            Err(PqcError::InvalidSignature)
        );

        // Rejeição de mensagem adulterada e assinatura adulterada.
        assert_eq!(
            verify_slh_dsa_sha2_128s(&pk_bytes, b"tampered", &sig, ctx),
            Err(PqcError::InvalidSignature)
        );
        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        assert_eq!(
            verify_slh_dsa_sha2_128s(&pk_bytes, msg, &bad_sig, ctx),
            Err(PqcError::InvalidSignature)
        );

        // Validação de comprimentos inválidos de chave pública, privada e assinatura.
        assert_eq!(
            SlhDsaSha2_128sPublicKey::from_bytes(&pk_bytes[..10]),
            Err(PqcError::InvalidPublicKeyLength {
                expected: SLH_DSA_SHA2_128S_PK_LEN,
                actual: 10,
            })
        );
        assert!(matches!(
            SlhDsaSha2_128sPrivateKey::from_bytes(&sk_bytes[..10]),
            Err(PqcError::InvalidSecretKeyLength {
                expected: SLH_DSA_SHA2_128S_SK_LEN,
                actual: 10,
            })
        ));
        assert_eq!(
            verify_slh_dsa_sha2_128s(&pk_bytes, msg, &sig[..10], ctx),
            Err(PqcError::InvalidSignatureLength {
                expected: SLH_DSA_SHA2_128S_SIG_LEN,
                actual: 10,
            })
        );
    }

    #[cfg(all(feature = "slh-dsa", feature = "sign"))]
    #[test]
    fn slh_dsa_sha2_128s_os_rng_sign_roundtrip() {
        let (pk, sk) = generate_slh_dsa_sha2_128s_keypair().expect("keygen slh-dsa os rng");
        let msg = b"os rng slh-dsa-sha2-128s";
        let ctx = b"arkhe-receipt-envelope-v1";
        let sig = sk.sign(msg, ctx).expect("sign slh-dsa os rng");
        assert_eq!(
            verify_slh_dsa_sha2_128s(&pk.to_bytes(), msg, &sig, ctx),
            Ok(())
        );
        assert_eq!(sk.sign(msg, &[]), Err(PqcError::EmptyContext));
    }
}
