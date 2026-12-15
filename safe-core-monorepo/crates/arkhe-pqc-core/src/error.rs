//! Erros tipados das operações pós-quânticas FIPS 204 (ML-DSA) e FIPS 203 (ML-KEM).

use core::fmt;

/// Limite máximo de comprimento do contexto FIPS 204 (255 bytes).
pub const MAX_FIPS204_CONTEXT_LEN: usize = 255;

/// Erro retornado pelas operações criptográficas pós-quânticas do `arkhe-pqc-core`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqcError {
    /// Comprimento de chave pública incompatível com o conjunto de parâmetros.
    InvalidPublicKeyLength {
        /// Comprimento exigido em bytes.
        expected: usize,
        /// Comprimento recebido em bytes.
        actual: usize,
    },

    /// Comprimento de chave privada incompatível com o conjunto de parâmetros.
    InvalidSecretKeyLength {
        /// Comprimento exigido em bytes.
        expected: usize,
        /// Comprimento recebido em bytes.
        actual: usize,
    },

    /// Comprimento de assinatura incompatível com o conjunto de parâmetros.
    InvalidSignatureLength {
        /// Comprimento exigido em bytes.
        expected: usize,
        /// Comprimento recebido em bytes.
        actual: usize,
    },

    /// Comprimento de texto cifrado KEM incompatível com o conjunto de parâmetros.
    InvalidCiphertextLength {
        /// Comprimento exigido em bytes.
        expected: usize,
        /// Comprimento recebido em bytes.
        actual: usize,
    },

    /// Contexto FIPS 204 vazio não é permitido (exige separação explícita de domínio).
    EmptyContext,

    /// Comprimento de contexto FIPS 204 excede o limite de 255 bytes.
    ContextTooLong {
        /// Comprimento máximo permitido.
        max: usize,
        /// Comprimento recebido.
        actual: usize,
    },

    /// Bytes de chave pública não formam uma chave válida.
    InvalidPublicKey,

    /// Bytes de chave privada não formam uma chave válida.
    InvalidSecretKey,

    /// Bytes de texto cifrado KEM não formam um texto cifrado válido.
    InvalidCiphertext,

    /// A assinatura não confere com a mensagem, contexto e chave pública.
    InvalidSignature,

    /// Falha na geração de par de chaves com CSPRNG do sistema.
    KeygenFailed,

    /// Falha ao assinar mensagem com ML-DSA.
    SigningFailed,

    /// Falha ao encapsular segredo compartilhado com ML-KEM.
    EncapsulationFailed,

    /// Falha ao desencapsular segredo compartilhado com ML-KEM.
    DecapsulationFailed,

    /// Algoritmo ou parâmetro pós-quântico não suportado nesta compilação/etapa.
    UnsupportedAlgorithm,
}

impl fmt::Display for PqcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPublicKeyLength { expected, actual } => write!(
                f,
                "comprimento de chave pública inválido: esperado {expected} bytes, recebido {actual}"
            ),
            Self::InvalidSecretKeyLength { expected, actual } => write!(
                f,
                "comprimento de chave privada inválido: esperado {expected} bytes, recebido {actual}"
            ),
            Self::InvalidSignatureLength { expected, actual } => write!(
                f,
                "comprimento de assinatura inválido: esperado {expected} bytes, recebido {actual}"
            ),
            Self::InvalidCiphertextLength { expected, actual } => write!(
                f,
                "comprimento de texto cifrado inválido: esperado {expected} bytes, recebido {actual}"
            ),
            Self::EmptyContext => write!(
                f,
                "contexto FIPS 204 vazio não é permitido; informe um contexto de domínio nomeado"
            ),
            Self::ContextTooLong { max, actual } => write!(
                f,
                "contexto FIPS 204 excede o limite de {max} bytes (recebido {actual})"
            ),
            Self::InvalidPublicKey => write!(f, "chave pública pós-quântica inválida"),
            Self::InvalidSecretKey => write!(f, "chave privada pós-quântica inválida"),
            Self::InvalidCiphertext => write!(f, "texto cifrado KEM inválido"),
            Self::InvalidSignature => write!(f, "assinatura pós-quântica inválida"),
            Self::KeygenFailed => write!(f, "falha na geração de chaves pós-quânticas"),
            Self::SigningFailed => write!(f, "falha ao assinar com ML-DSA"),
            Self::EncapsulationFailed => write!(f, "falha no encapsulamento ML-KEM"),
            Self::DecapsulationFailed => write!(f, "falha no desencapsulamento ML-KEM"),
            Self::UnsupportedAlgorithm => {
                write!(f, "algoritmo pós-quântico não suportado nesta compilação")
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for PqcError {}

#[inline]
pub(crate) fn validate_context(context: &[u8]) -> Result<(), PqcError> {
    if context.is_empty() {
        return Err(PqcError::EmptyContext);
    }
    if context.len() > MAX_FIPS204_CONTEXT_LEN {
        return Err(PqcError::ContextTooLong {
            max: MAX_FIPS204_CONTEXT_LEN,
            actual: context.len(),
        });
    }
    Ok(())
}
