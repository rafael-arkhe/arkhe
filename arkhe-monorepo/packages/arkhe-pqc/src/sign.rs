//! FIPS 204 ML-DSA-65 lattice digital signatures (formerly CRYSTALS-Dilithium).

#[cfg(feature = "legacy-mldsa87-verify")]
use std::sync::atomic::{AtomicU64, Ordering};

use arkhe_pqc_core::{
    generate_ml_dsa_65_keypair, verify_ml_dsa_65, MlDsa65PrivateKey, PqcError, ML_DSA_65_PK_LEN,
    ML_DSA_65_SIG_LEN,
};
#[cfg(feature = "legacy-mldsa87-verify")]
use arkhe_pqc_core::{verify_ml_dsa_87, ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN};

/// Contexto FIPS 204 canônico alinhado a `arkhe_verify_primitives::signature::FIPS204_CTX_HYBRID_PQC_V1`.
pub const FIPS204_CTX_HYBRID_PQC_V1: &[u8] = b"arkhe-hybrid-pqc-v1";

/// Contextos FIPS 204 nomeados aceitos por `arkhe-pqc` (alinhados a `arkhe-verify-primitives`).
pub const REGISTERED_FIPS204_CONTEXTS: &[&[u8]] = &[
    b"arkhe-wormgraph-v1",
    b"arkhe-evidential-v2",
    b"arkhe-evidential-v3",
    b"arkhe-afir-v2",
    b"arkhe-rfc0002-v1",
    b"arkhe-c2pa-claim-v1",
    b"ARKHE_RBB_EVIDENCE_V3",
    b"ARKHE_RBB_ATTEST_V1",
    b"AKG:CHAIN:MLDSA65:v1",
    b"arkhe-receipt-envelope-v1",
    FIPS204_CTX_HYBRID_PQC_V1,
];

/// Data limite (UTC) para remoção definitiva da feature `legacy-mldsa87-verify`.
pub const LEGACY_MLDSA87_VERIFY_SUNSET_UTC: &str = "2027-06-30T00:00:00Z";

/// Tamanho canônico da chave pública ML-DSA-65 em bytes.
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = ML_DSA_65_PK_LEN;

/// Tamanho canônico da assinatura ML-DSA-65 em bytes.
pub const ML_DSA_65_SIGNATURE_LEN: usize = ML_DSA_65_SIG_LEN;

#[cfg(feature = "legacy-mldsa87-verify")]
static LEGACY_MLDSA87_VERIFY_HITS: AtomicU64 = AtomicU64::new(0);

/// Retorna o total de verificações legadas ML-DSA-87 aceitas nesta instância.
#[cfg(feature = "legacy-mldsa87-verify")]
pub fn legacy_mldsa87_verify_count() -> u64 {
    LEGACY_MLDSA87_VERIFY_HITS.load(Ordering::Relaxed)
}

/// Retorna `true` se `context` for um contexto FIPS 204 nomeado e registrado.
pub fn is_registered_fips204_context(context: &[u8]) -> bool {
    !context.is_empty() && REGISTERED_FIPS204_CONTEXTS.contains(&context)
}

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

/// ML-DSA-65 signature bundle: serialized public key, signature, and message.
#[derive(Debug, Clone)]
pub struct QuantumSignature {
    pub public: Vec<u8>,
    pub signature: Vec<u8>,
    pub message: Vec<u8>,
}

fn sign_with_key_context(
    sk: &MlDsa65PrivateKey,
    message: &[u8],
    context: &[u8],
) -> Result<QuantumSignature, SignatureError> {
    if !is_registered_fips204_context(context) {
        return Err(SignatureError::UnregisteredContext);
    }
    let sig = sk
        .sign(message, context)
        .expect("ML-DSA-65 signing with registered FIPS 204 context and OS CSPRNG");
    Ok(QuantumSignature {
        public: sk.public_key().to_bytes().to_vec(),
        signature: sig.to_vec(),
        message: message.to_vec(),
    })
}

fn sign_with_key(sk: &MlDsa65PrivateKey, message: &[u8]) -> QuantumSignature {
    sign_with_key_context(sk, message, FIPS204_CTX_HYBRID_PQC_V1)
        .expect("FIPS204_CTX_HYBRID_PQC_V1 is always registered")
}

/// Generate a fresh ML-DSA-65 signing key and sign `message` under [`FIPS204_CTX_HYBRID_PQC_V1`].
pub fn quantum_sign(message: &[u8]) -> QuantumSignature {
    let (_pk, sk) = generate_ml_dsa_65_keypair().expect("ML-DSA-65 keygen with OS CSPRNG");
    sign_with_key(&sk, message)
}

/// Generate a fresh ML-DSA-65 signing key and sign `message` under an explicit registered FIPS 204 context.
/// Rejects empty (`&[]`) or unregistered contexts fail-closed.
pub fn quantum_sign_with_context(
    message: &[u8],
    context: &[u8],
) -> Result<QuantumSignature, SignatureError> {
    if !is_registered_fips204_context(context) {
        return Err(SignatureError::UnregisteredContext);
    }
    let (_pk, sk) = generate_ml_dsa_65_keypair().expect("ML-DSA-65 keygen with OS CSPRNG");
    sign_with_key_context(&sk, message, context)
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

/// Verify an ML-DSA-65 signature over `message` against `public` using an explicit registered FIPS 204 context.
/// Rejects empty (`&[]`) or unregistered contexts fail-closed.
pub fn quantum_verify_with_context(
    public: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), SignatureError> {
    if !is_registered_fips204_context(context) {
        return Err(SignatureError::UnregisteredContext);
    }
    verify_ml_dsa_65(public, message, signature, context).map_err(map_pqc_error)
}

/// Verificação somente leitura de registros legados ML-DSA-87 (contexto vazio `&[]`).
///
/// Disponível exclusivamente quando a feature opcional `legacy-mldsa87-verify` está habilitada.
/// Emite telemetria e aviso de depreciação com data de remoção [`LEGACY_MLDSA87_VERIFY_SUNSET_UTC`].
#[cfg(feature = "legacy-mldsa87-verify")]
pub fn quantum_verify_legacy_mldsa87(
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), SignatureError> {
    verify_ml_dsa_87(public, message, signature, &[]).map_err(map_pqc_error)?;
    let hits = LEGACY_MLDSA87_VERIFY_HITS.fetch_add(1, Ordering::Relaxed) + 1;
    eprintln!(
        "[DEPRECATION] arkhe-pqc: verificação legada ML-DSA-87 aceita (hits={hits}, sunset={LEGACY_MLDSA87_VERIFY_SUNSET_UTC})"
    );
    Ok(())
}

/// Verify `signature` over `message` against serialized public key `public` under [`FIPS204_CTX_HYBRID_PQC_V1`].
///
/// Quando a feature `legacy-mldsa87-verify` está habilitada, aceita fallback somente leitura
/// para assinaturas históricas ML-DSA-87 (2592B pk / 4627B sig) emitindo telemetria de depreciação.
pub fn quantum_verify(
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), SignatureError> {
    #[cfg(feature = "legacy-mldsa87-verify")]
    if public.len() == ML_DSA_87_PK_LEN && signature.len() == ML_DSA_87_SIG_LEN {
        return quantum_verify_legacy_mldsa87(public, message, signature);
    }

    quantum_verify_with_context(public, message, signature, FIPS204_CTX_HYBRID_PQC_V1)
}

/// Ergonomic verify bound to a QuantumSignature.
pub fn quantum_verify_sig(s: &QuantumSignature) -> Result<(), SignatureError> {
    quantum_verify(&s.public, &s.message, &s.signature)
}

/// Reusable signer holding an ML-DSA-65 signing key.
pub struct QuantumSigner {
    signing_key: MlDsa65PrivateKey,
}

impl QuantumSigner {
    pub fn new() -> Self {
        let (_pk, signing_key) =
            generate_ml_dsa_65_keypair().expect("ML-DSA-65 keygen with OS CSPRNG");
        Self { signing_key }
    }

    pub fn sign(&self, message: &[u8]) -> QuantumSignature {
        sign_with_key(&self.signing_key, message)
    }

    pub fn sign_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<QuantumSignature, SignatureError> {
        sign_with_key_context(&self.signing_key, message, context)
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
