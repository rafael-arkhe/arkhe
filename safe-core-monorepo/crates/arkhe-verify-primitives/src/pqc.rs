//! Fachada PQC reexportada diretamente de [`arkhe_pqc_core`].
//!
//! Expõe o núcleo pós-quântico canônico (FIPS 204 `ML-DSA-65`/`ML-DSA-44` e
//! FIPS 205 `SLH-DSA-SHA2-128s`) através de um único ponto de entrada cross-repo.
//! A geração de chaves e assinatura com CSPRNG do sistema operacional requer a
//! feature opt-in `sign-pqc`; o suporte a `SLH-DSA-SHA2-128s` requer `slh-dsa`.

pub use arkhe_pqc_core::*;

#[cfg(all(test, feature = "ml-dsa-65", feature = "sign-pqc"))]
mod tests {
    use super::*;
    use crate::FIPS204_CTX_RECEIPT_ENVELOPE_V1;

    #[test]
    fn sign_pqc_facade_roundtrip_and_empty_context_rejection() {
        let (pk, sk) = generate_ml_dsa_65_keypair().expect("keygen via facade");
        let msg = b"arkhe-verify-primitives-pqc-facade";
        let sig = sk
            .sign(msg, FIPS204_CTX_RECEIPT_ENVELOPE_V1)
            .expect("sign via facade");
        assert_eq!(
            verify_ml_dsa_65(&pk.to_bytes(), msg, &sig, FIPS204_CTX_RECEIPT_ENVELOPE_V1),
            Ok(())
        );
        assert_eq!(sk.sign(msg, &[]), Err(PqcError::EmptyContext));
    }
}
