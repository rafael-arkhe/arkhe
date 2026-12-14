//! FIPS 204 ML-DSA lattice digital signatures (formerly CRYSTALS-Dilithium).

use arkhe_pqc_core::{generate_ml_dsa_87_keypair, verify_ml_dsa_87, MlDsa87PrivateKey, PqcError};

/// Contexto FIPS 204 canônico não vazio para assinaturas ML-DSA-87 (`Fips204Context::PqcMldsa87V1`).
pub const ML_DSA_87_CONTEXT: &[u8] = b"arkhe-pqc-mldsa87-v1";

/// Código de diagnóstico estruturado emitido quando o modo de auditoria legada
/// valida uma assinatura ML-DSA-87 pré-migração gerada sob contexto vazio `&[]`.
pub const PQC_MLDSA87_LEGACY_EMPTY_CONTEXT_USED: &str = "PQC_MLDSA87_LEGACY_EMPTY_CONTEXT_USED";

/// Data de encerramento (*sunset*) planejada para o modo de auditoria legada.
pub const LEGACY_AUDIT_SUNSET_DATE: &str = "2027-06-30";

/// Ticket de remoção do modo de auditoria legada.
pub const LEGACY_AUDIT_REMOVAL_TICKET: &str = "ARKHE-FIPS204-LEGACY-SUNSET";

/// Política de verificação de contexto FIPS 204 para assinaturas ML-DSA-87.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ContextPolicy {
    /// Modo estrito fail-closed (padrão): aceita apenas [`ML_DSA_87_CONTEXT`].
    #[default]
    Strict,
    /// Modo de auditoria legada (opt-in via feature `legacy-fips204-context-audit`).
    /// Permite fallback controlado para assinaturas pré-migração sob `&[]`,
    /// retornando [`LegacyContextWarning`].
    /// Sunset: `2027-06-30` (ticket: `ARKHE-FIPS204-LEGACY-SUNSET`).
    #[cfg(feature = "legacy-fips204-context-audit")]
    LegacyAudit,
}

/// Diagnóstico estruturado de descontinuação emitido quando uma assinatura
/// ML-DSA-87 pré-migração é validada via [`ContextPolicy::LegacyAudit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyContextWarning {
    pub code: &'static str,
    pub legacy_context_hex: &'static str,
    pub expected_context: &'static str,
    pub sunset_date: &'static str,
    pub removal_ticket: &'static str,
    pub message: String,
}

#[derive(Debug, PartialEq, Eq)]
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

fn map_pqc_verify_err(err: PqcError) -> SignatureError {
    match err {
        PqcError::InvalidPublicKey | PqcError::InvalidPublicKeyLength { .. } => {
            SignatureError::InvalidPublicKey
        }
        PqcError::InvalidSignatureLength { .. } => SignatureError::InvalidSignature,
        _ => SignatureError::Mismatch,
    }
}

/// Verify `signature` over `message` against serialized public key `public`
/// under an explicit [`ContextPolicy`].
///
/// Under [`ContextPolicy::Strict`] (default), only [`ML_DSA_87_CONTEXT`] is accepted.
/// Under `ContextPolicy::LegacyAudit` (requires Cargo feature
/// `legacy-fips204-context-audit`), falls back to `&[]` for pre-cutover artifacts
/// and returns `Ok(Some(LegacyContextWarning))`.
pub fn quantum_verify_with_policy(
    public: &[u8],
    message: &[u8],
    signature: &[u8],
    policy: ContextPolicy,
) -> Result<Option<LegacyContextWarning>, SignatureError> {
    match verify_ml_dsa_87(public, message, signature, ML_DSA_87_CONTEXT) {
        Ok(()) => Ok(None),
        Err(err) => {
            let mapped = map_pqc_verify_err(err);
            #[cfg(feature = "legacy-fips204-context-audit")]
            if policy == ContextPolicy::LegacyAudit
                && mapped == SignatureError::Mismatch
                && verify_ml_dsa_87(public, message, signature, &[]).is_ok()
            {
                return Ok(Some(LegacyContextWarning {
                    code: PQC_MLDSA87_LEGACY_EMPTY_CONTEXT_USED,
                    legacy_context_hex: "",
                    expected_context: "arkhe-pqc-mldsa87-v1",
                    sunset_date: LEGACY_AUDIT_SUNSET_DATE,
                    removal_ticket: LEGACY_AUDIT_REMOVAL_TICKET,
                    message: format!(
                        "ML-DSA-87 signature verified using deprecated empty FIPS 204 context (&[]) instead of `arkhe-pqc-mldsa87-v1`; sunset {LEGACY_AUDIT_SUNSET_DATE} ({LEGACY_AUDIT_REMOVAL_TICKET})"
                    ),
                }));
            }
            let _ = policy;
            Err(mapped)
        }
    }
}

/// Verify `signature` over `message` against serialized public key `public`
/// in strict mode ([`ContextPolicy::Strict`]).
pub fn quantum_verify(
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), SignatureError> {
    quantum_verify_with_policy(public, message, signature, ContextPolicy::Strict).map(|_| ())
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
