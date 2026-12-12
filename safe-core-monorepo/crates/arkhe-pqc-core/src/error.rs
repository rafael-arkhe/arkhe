//! Erros tipados das operações pós-quânticas FIPS 204 (ML-DSA) e FIPS 203 (ML-KEM).

use thiserror::Error;

/// Limite máximo de comprimento do contexto FIPS 204 (255 bytes).
pub const MAX_FIPS204_CONTEXT_LEN: usize = 255;

/// Erro retornado pelas operações criptográficas pós-quânticas do `arkhe-pqc-core`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PqcError {
    /// Comprimento de chave pública incompatível com o conjunto de parâmetros.
    #[error("comprimento de chave pública inválido: esperado {expected} bytes, recebido {actual}")]
    InvalidPublicKeyLength {
        /// Comprimento exigido em bytes.
        expected: usize,
        /// Comprimento recebido em bytes.
        actual: usize,
    },

    /// Comprimento de chave privada incompatível com o conjunto de parâmetros.
    #[error("comprimento de chave privada inválido: esperado {expected} bytes, recebido {actual}")]
    InvalidSecretKeyLength {
        /// Comprimento exigido em bytes.
        expected: usize,
        /// Comprimento recebido em bytes.
        actual: usize,
    },

    /// Comprimento de assinatura incompatível com o conjunto de parâmetros.
    #[error("comprimento de assinatura inválido: esperado {expected} bytes, recebido {actual}")]
    InvalidSignatureLength {
        /// Comprimento exigido em bytes.
        expected: usize,
        /// Comprimento recebido em bytes.
        actual: usize,
    },

    /// Comprimento de texto cifrado KEM incompatível com o conjunto de parâmetros.
    #[error("comprimento de texto cifrado inválido: esperado {expected} bytes, recebido {actual}")]
    InvalidCiphertextLength {
        /// Comprimento exigido em bytes.
        expected: usize,
        /// Comprimento recebido em bytes.
        actual: usize,
    },

    /// Comprimento de contexto FIPS 204 excede o limite de 255 bytes.
    #[error("contexto FIPS 204 excede o limite de {max} bytes (recebido {actual})")]
    ContextTooLong {
        /// Comprimento máximo permitido.
        max: usize,
        /// Comprimento recebido.
        actual: usize,
    },

    /// Bytes de chave pública não formam uma chave válida.
    #[error("chave pública pós-quântica inválida")]
    InvalidPublicKey,

    /// Bytes de chave privada não formam uma chave válida.
    #[error("chave privada pós-quântica inválida")]
    InvalidSecretKey,

    /// Bytes de texto cifrado KEM não formam um texto cifrado válido.
    #[error("texto cifrado KEM inválido")]
    InvalidCiphertext,

    /// A assinatura não confere com a mensagem, contexto e chave pública.
    #[error("assinatura pós-quântica inválida")]
    InvalidSignature,

    /// Falha na geração de par de chaves com CSPRNG do sistema.
    #[error("falha na geração de chaves pós-quânticas")]
    KeygenFailed,

    /// Falha ao assinar mensagem com ML-DSA.
    #[error("falha ao assinar com ML-DSA")]
    SigningFailed,

    /// Falha ao encapsular segredo compartilhado com ML-KEM.
    #[error("falha no encapsulamento ML-KEM")]
    EncapsulationFailed,

    /// Falha ao desencapsular segredo compartilhado com ML-KEM.
    #[error("falha no desencapsulamento ML-KEM")]
    DecapsulationFailed,
}

#[inline]
pub(crate) fn validate_context(context: &[u8]) -> Result<(), PqcError> {
    if context.len() > MAX_FIPS204_CONTEXT_LEN {
        return Err(PqcError::ContextTooLong {
            max: MAX_FIPS204_CONTEXT_LEN,
            actual: context.len(),
        });
    }
    Ok(())
}
