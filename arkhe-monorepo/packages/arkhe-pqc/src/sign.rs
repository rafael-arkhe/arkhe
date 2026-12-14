//! FIPS 204 ML-DSA lattice digital signatures (formerly CRYSTALS-Dilithium).

use arkhe_pqc_core::{generate_ml_dsa_87_keypair, verify_ml_dsa_87, MlDsa87PrivateKey, PqcError};
use arkhe_verify_primitives::FIPS204_CTX_PQC_MLDSA87_V1;

/// Contexto FIPS 204 canônico não vazio registrado para assinaturas ML-DSA-87 em `arkhe-pqc`.
pub const ML_DSA_87_CONTEXT: &[u8] = FIPS204_CTX_PQC_MLDSA87_V1;

#[derive(Debug)]
pub enum SignatureError {
    InvalidPublicKey,
    InvalidSignature,
    Mismatch,
}

impl std::fmt::Display for SignatureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "quantum signature error: {self:?}")
    }
}

impl std::error::Error for SignatureError {}

/// ML-DSA signature bundle: serialized public key, signature, and message.
#[derive(Debug, Clone)]
pub struct QuantumSignature {
    pub public: Vec<u8>,
    pub signature: Vec<u8>,
    pub message: Vec<u8>,
}

fn sign_with_key(sk: &MlDsa87PrivateKey, message: &[u8]) -> QuantumSignature {
    let sig = sk
        .sign(message, ML_DSA_87_CONTEXT)
        .expect("ML-DSA-87 signing with registered FIPS 204 context and OS CSPRNG");
    QuantumSignature {
        public: sk.public_key().to_bytes().to_vec(),
        signature: sig.to_vec(),
        message: message.to_vec(),
    }
}

/// Generate a fresh ML-DSA-87 signing key and sign `message`.
pub fn quantum_sign(message: &[u8]) -> QuantumSignature {
    let (_pk, sk) = generate_ml_dsa_87_keypair().expect("ML-DSA-87 keygen with OS CSPRNG");
    sign_with_key(&sk, message)
}

/// Verify `sig` over `message` against serialized public key `public`.
pub fn quantum_verify(
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), SignatureError> {
    verify_ml_dsa_87(public, message, signature, ML_DSA_87_CONTEXT).map_err(|err| match err {
        PqcError::InvalidPublicKey | PqcError::InvalidPublicKeyLength { .. } => {
            SignatureError::InvalidPublicKey
        }
        PqcError::InvalidSignatureLength { .. } => SignatureError::InvalidSignature,
        _ => SignatureError::Mismatch,
    })
}

/// Ergonomic verify bound to a QuantumSignature.
pub fn quantum_verify_sig(s: &QuantumSignature) -> Result<(), SignatureError> {
    quantum_verify(&s.public, &s.message, &s.signature)
}

/// Reusable signer holding an ML-DSA-87 signing key.
pub struct QuantumSigner {
    signing_key: MlDsa87PrivateKey,
}

impl QuantumSigner {
    pub fn new() -> Self {
        let (_pk, signing_key) =
            generate_ml_dsa_87_keypair().expect("ML-DSA-87 keygen with OS CSPRNG");
        Self { signing_key }
    }

    pub fn sign(&self, message: &[u8]) -> QuantumSignature {
        sign_with_key(&self.signing_key, message)
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SignatureError> {
        quantum_verify(&self.public(), message, signature)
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
