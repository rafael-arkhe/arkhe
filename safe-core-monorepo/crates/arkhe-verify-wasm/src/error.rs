//! Erros tipados da verificação.
//!
//! Nenhum caminho de biblioteca desta crate usa `panic!`, `unwrap()` ou
//! `expect()`: toda falha previsível é um valor deste enum, e os pontos de
//! entrada `#[wasm_bindgen]` o convertem em um `bool` (ou em um relatório
//! JSON, no caso de [`crate::verify_attestation`]).

use thiserror::Error;

/// Falha ao interpretar uma entrada ou ao verificar uma afirmação.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VerifyError {
    /// A string não é hex válido.
    #[error("hex inválido: {0}")]
    InvalidHex(String),

    /// A string não é base64 válido.
    #[error("base64 inválido: {0}")]
    InvalidBase64(String),

    /// A string decodificou para um número de bytes diferente do exigido.
    #[error("esperava {expected} bytes, recebeu {actual}")]
    WrongLength {
        /// Número de bytes exigido pelo campo.
        expected: usize,
        /// Número de bytes efetivamente recebido.
        actual: usize,
    },

    /// O JSON não pôde ser interpretado.
    #[error("JSON inválido: {0}")]
    InvalidJson(String),

    /// O trust root não é um array JSON de chaves públicas Ed25519 em hex.
    #[error("trust root inválido: {0}")]
    InvalidTrustRoot(String),

    /// A chave pública apresentada não está no trust root.
    ///
    /// Uma assinatura criptograficamente válida por uma chave **não
    /// confiável** é rejeitada: sem esta checagem, qualquer um poderia
    /// assinar qualquer coisa e a verificação não diria nada.
    #[error("chave pública apresentada não está no trust root")]
    UntrustedKey,

    /// Os bytes não formam uma chave pública Ed25519 válida.
    #[error("chave pública Ed25519 inválida")]
    InvalidPublicKey,

    /// A assinatura Ed25519 não confere com a mensagem e a chave.
    #[error("assinatura Ed25519 inválida")]
    InvalidSignature,

    /// O contexto de separação de domínio FIPS 204 não está registrado no catálogo canônico.
    #[error("contexto de domínio FIPS 204 não registrado")]
    UnregisteredContext,

    /// O digest SHA-256 calculado não confere com o digest declarado.
    #[error("digest SHA-256 não confere com o declarado")]
    DigestMismatch,

    /// A prova de inclusão Merkle não confere com a raiz informada.
    #[error("prova de inclusão Merkle inválida: {0}")]
    InvalidInclusionProof(String),

    /// A prova de consistência Merkle/MMR não confere entre as duas raízes.
    #[error("prova de consistência inválida: {0}")]
    InvalidConsistencyProof(String),

    /// A assinatura de entrada do log (Rekor SET) é inválida.
    #[error("signedEntryTimestamp (SET) inválido: {0}")]
    InvalidSet(String),

    /// Suíte criptográfica não suportada ou incompatível com a chave.
    #[error("suíte criptográfica não suportada: {0}")]
    UnsupportedSuite(String),

    /// O limiar pedido é menor que o mínimo exigido.
    #[error("quórum pedido ({threshold}) abaixo do mínimo exigido ({minimum})")]
    QuorumBelowMinimum {
        /// Limiar pedido pelo chamador.
        threshold: u32,
        /// Mínimo exigido pela crate.
        minimum: u32,
    },

    /// Menos witnesses válidos do que o limiar exige.
    #[error("quórum não atingido: {valid} witnesses válidos, {required} exigidos")]
    QuorumNotMet {
        /// Número de witnesses distintos com assinatura válida e confiável.
        valid: u32,
        /// Limiar exigido.
        required: u32,
    },

    /// O payload CBOR não respeita RFC 8949 §4.2 determinístico.
    #[error("CBOR determinístico inválido: {0}")]
    InvalidCbor(String),

    /// A prova ou raiz MMR não confere com os recibos.
    #[error("consistência MMR inválida: {0}")]
    InvalidMmr(String),

    /// O perfil MMR declarado não é permitido pela [`arkhe_verify_primitives::MmrProfilePolicy`].
    #[error("perfil MMR não autorizado pela política: {0}")]
    DisallowedMmrProfile(String),

    /// O pacote `.ovb` é inválido ou excedeu os limites de segurança.
    #[error("pacote .ovb inválido: {0}")]
    InvalidOvb(String),
}

impl VerifyError {
    /// Retorna o código estruturado e estável deste erro de verificação.
    pub const fn code(&self) -> &'static str {
        match self {
            VerifyError::InvalidHex(_) => "VERIFY_INVALID_HEX",
            VerifyError::InvalidBase64(_) => "VERIFY_INVALID_BASE64",
            VerifyError::WrongLength { .. } => "VERIFY_WRONG_LENGTH",
            VerifyError::InvalidJson(_) => "VERIFY_INVALID_JSON",
            VerifyError::InvalidTrustRoot(_) => "VERIFY_INVALID_TRUST_ROOT",
            VerifyError::UntrustedKey => "VERIFY_UNTRUSTED_KEY",
            VerifyError::InvalidPublicKey => "VERIFY_INVALID_PUBLIC_KEY",
            VerifyError::InvalidSignature => "VERIFY_INVALID_SIGNATURE",
            VerifyError::UnregisteredContext => "VERIFY_UNREGISTERED_CONTEXT",
            VerifyError::DigestMismatch => "VERIFY_DIGEST_MISMATCH",
            VerifyError::InvalidInclusionProof(_) => "VERIFY_INVALID_INCLUSION_PROOF",
            VerifyError::InvalidConsistencyProof(_) => "VERIFY_INVALID_CONSISTENCY_PROOF",
            VerifyError::InvalidSet(_) => "VERIFY_INVALID_SET",
            VerifyError::UnsupportedSuite(_) => "VERIFY_UNSUPPORTED_SUITE",
            VerifyError::QuorumBelowMinimum { .. } => "VERIFY_QUORUM_BELOW_MINIMUM",
            VerifyError::QuorumNotMet { .. } => "VERIFY_QUORUM_NOT_MET",
            VerifyError::InvalidCbor(_) => "VERIFY_INVALID_CBOR",
            VerifyError::InvalidMmr(_) => "VERIFY_INVALID_MMR",
            VerifyError::DisallowedMmrProfile(_) => "VERIFY_DISALLOWED_MMR_PROFILE",
            VerifyError::InvalidOvb(_) => "VERIFY_INVALID_OVB",
        }
    }

    /// Retorna a mensagem legível localizada para o `locale` informado.
    pub fn localized_message(&self, locale: arkhe_l10n::Locale) -> String {
        match self {
            VerifyError::InvalidHex(detail) => {
                crate::l10n::t_fmt_for(locale, "verify_error.invalid_hex", &[("detail", detail)])
            }
            VerifyError::InvalidBase64(detail) => {
                crate::l10n::t_fmt_for(locale, "verify_error.invalid_base64", &[("detail", detail)])
            }
            VerifyError::WrongLength { expected, actual } => {
                let exp = expected.to_string();
                let act = actual.to_string();
                crate::l10n::t_fmt_for(
                    locale,
                    "verify_error.wrong_length",
                    &[("expected", &exp), ("actual", &act)],
                )
            }
            VerifyError::InvalidJson(detail) => {
                crate::l10n::t_fmt_for(locale, "verify_error.invalid_json", &[("detail", detail)])
            }
            VerifyError::InvalidTrustRoot(detail) => crate::l10n::t_fmt_for(
                locale,
                "verify_error.invalid_trust_root",
                &[("detail", detail)],
            ),
            VerifyError::UntrustedKey => {
                crate::l10n::t_for(locale, "verify_error.untrusted_key").to_string()
            }
            VerifyError::InvalidPublicKey => {
                crate::l10n::t_for(locale, "verify_error.invalid_public_key").to_string()
            }
            VerifyError::InvalidSignature => {
                crate::l10n::t_for(locale, "verify_error.invalid_signature").to_string()
            }
            VerifyError::UnregisteredContext => {
                crate::l10n::t_for(locale, "verify_error.unregistered_context").to_string()
            }
            VerifyError::DigestMismatch => {
                crate::l10n::t_for(locale, "verify_error.digest_mismatch").to_string()
            }
            VerifyError::InvalidInclusionProof(detail) => crate::l10n::t_fmt_for(
                locale,
                "verify_error.invalid_inclusion_proof",
                &[("detail", detail)],
            ),
            VerifyError::InvalidConsistencyProof(detail) => crate::l10n::t_fmt_for(
                locale,
                "verify_error.invalid_consistency_proof",
                &[("detail", detail)],
            ),
            VerifyError::InvalidSet(detail) => {
                crate::l10n::t_fmt_for(locale, "verify_error.invalid_set", &[("detail", detail)])
            }
            VerifyError::UnsupportedSuite(detail) => crate::l10n::t_fmt_for(
                locale,
                "verify_error.unsupported_suite",
                &[("detail", detail)],
            ),
            VerifyError::QuorumBelowMinimum { threshold, minimum } => {
                let t = threshold.to_string();
                let m = minimum.to_string();
                crate::l10n::t_fmt_for(
                    locale,
                    "verify_error.quorum_below_minimum",
                    &[("threshold", &t), ("minimum", &m)],
                )
            }
            VerifyError::QuorumNotMet { valid, required } => {
                let v = valid.to_string();
                let r = required.to_string();
                crate::l10n::t_fmt_for(
                    locale,
                    "verify_error.quorum_not_met",
                    &[("valid", &v), ("required", &r)],
                )
            }
            VerifyError::InvalidCbor(detail) => {
                crate::l10n::t_fmt_for(locale, "verify_error.invalid_cbor", &[("detail", detail)])
            }
            VerifyError::InvalidMmr(detail) => {
                crate::l10n::t_fmt_for(locale, "verify_error.invalid_mmr", &[("detail", detail)])
            }
            VerifyError::DisallowedMmrProfile(detail) => crate::l10n::t_fmt_for(
                locale,
                "verify_error.disallowed_mmr_profile",
                &[("detail", detail)],
            ),
            VerifyError::InvalidOvb(detail) => {
                crate::l10n::t_fmt_for(locale, "verify_error.invalid_ovb", &[("detail", detail)])
            }
        }
    }
}
