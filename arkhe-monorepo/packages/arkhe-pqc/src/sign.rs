//! Assinaturas digitais em reticulados FIPS 204 ML-DSA-65 (anteriormente CRYSTALS-Dilithium).

use arkhe_pqc_core::{
    generate_ml_dsa_65_keypair, verify_ml_dsa_65, MlDsa65PrivateKey, PqcError, ML_DSA_65_PK_LEN,
    ML_DSA_65_SIG_LEN,
};
pub use arkhe_verify_primitives::signature::Fips204Context;

/// Comprimento em bytes de uma chave pública ML-DSA-65 (NIST FIPS 204).
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = ML_DSA_65_PK_LEN;

/// Comprimento em bytes de uma assinatura ML-DSA-65 (NIST FIPS 204).
pub const ML_DSA_65_SIGNATURE_LEN: usize = ML_DSA_65_SIG_LEN;

/// Contexto FIPS 204 canônico padrão para assinaturas emitidas por `arkhe-pqc`.
pub const DEFAULT_CONTEXT: Fips204Context = Fips204Context::ArkhePqcV1;

#[derive(Debug, PartialEq, Eq)]
pub enum SignatureError {
    InvalidPublicKey,
    InvalidSignature,
    UnregisteredContext,
    Mismatch,
}

impl std::fmt::Display for SignatureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "quantum signature error: {self:?}")
    }
}

impl std::error::Error for SignatureError {}

/// Pacote de assinatura ML-DSA-65: chave pública serializada, assinatura e mensagem.
#[derive(Debug, Clone)]
pub struct QuantumSignature {
    pub public: Vec<u8>,
    pub signature: Vec<u8>,
    pub message: Vec<u8>,
}

fn map_pqc_error(err: PqcError) -> SignatureError {
    match err {
        PqcError::InvalidPublicKey | PqcError::InvalidPublicKeyLength { .. } => {
            SignatureError::InvalidPublicKey
        }
        PqcError::InvalidSignatureLength { .. } => SignatureError::InvalidSignature,
        _ => SignatureError::Mismatch,
    }
}

fn sign_with_key(
    sk: &MlDsa65PrivateKey,
    message: &[u8],
    context: Fips204Context,
) -> QuantumSignature {
    let sig = sk
        .sign(message, context.as_bytes())
        .expect("ML-DSA-65 signing with registered Fips204Context and OS CSPRNG");
    QuantumSignature {
        public: sk.public_key().to_bytes().to_vec(),
        signature: sig.to_vec(),
        message: message.to_vec(),
    }
}

/// Gera um novo par de chaves ML-DSA-65 e assina `message` sob `context`.
pub fn quantum_sign_with_context(message: &[u8], context: Fips204Context) -> QuantumSignature {
    let (_pk, sk) = generate_ml_dsa_65_keypair().expect("ML-DSA-65 keygen with OS CSPRNG");
    sign_with_key(&sk, message, context)
}

/// Gera um novo par de chaves ML-DSA-65 e assina `message` sob [`DEFAULT_CONTEXT`].
pub fn quantum_sign(message: &[u8]) -> QuantumSignature {
    quantum_sign_with_context(message, DEFAULT_CONTEXT)
}

/// Verifica `signature` sobre `message` contra a chave pública serializada `public` sob `context`.
pub fn quantum_verify_with_context(
    public: &[u8],
    message: &[u8],
    signature: &[u8],
    context: Fips204Context,
) -> Result<(), SignatureError> {
    verify_ml_dsa_65(public, message, signature, context.as_bytes()).map_err(map_pqc_error)
}

/// Verifica `signature` sobre `message` contra `public` sob [`DEFAULT_CONTEXT`].
pub fn quantum_verify(
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), SignatureError> {
    quantum_verify_with_context(public, message, signature, DEFAULT_CONTEXT)
}

/// Verifica ergonomicamente um [`QuantumSignature`] sob [`DEFAULT_CONTEXT`].
pub fn quantum_verify_sig(s: &QuantumSignature) -> Result<(), SignatureError> {
    quantum_verify(&s.public, &s.message, &s.signature)
}

/// Assinante reutilizável que mantém uma chave privada ML-DSA-65.
pub struct QuantumSigner {
    signing_key: MlDsa65PrivateKey,
}

impl QuantumSigner {
    pub fn new() -> Self {
        let (_pk, signing_key) =
            generate_ml_dsa_65_keypair().expect("ML-DSA-65 keygen with OS CSPRNG");
        Self { signing_key }
    }

    pub fn sign_with_context(&self, message: &[u8], context: Fips204Context) -> QuantumSignature {
        sign_with_key(&self.signing_key, message, context)
    }

    pub fn sign(&self, message: &[u8]) -> QuantumSignature {
        self.sign_with_context(message, DEFAULT_CONTEXT)
    }

    pub fn verify_with_context(
        &self,
        message: &[u8],
        signature: &[u8],
        context: Fips204Context,
    ) -> Result<(), SignatureError> {
        quantum_verify_with_context(&self.public(), message, signature, context)
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SignatureError> {
        self.verify_with_context(message, signature, DEFAULT_CONTEXT)
    }

    pub fn public(&self) -> Vec<u8> {
        self.signing_key.public_key().to_bytes().to_vec()
    }
}

impl Default for QuantumSigner {
    fn default() -> Self {
        Self::new()
    }
}
