//! Assinaturas digitais em reticulados FIPS 204 ML-DSA-65 (anteriormente CRYSTALS-Dilithium).

use arkhe_pqc_core::{generate_ml_dsa_65_keypair, verify_ml_dsa_65, MlDsa65PrivateKey, PqcError};
pub use arkhe_verify_primitives::signature::Fips204Context;

/// Contexto FIPS 204 canônico padrão para assinaturas emitidas por `arkhe-pqc`.
pub const DEFAULT_CONTEXT: Fips204Context = Fips204Context::ArkhePqcV1;

/// Código de diagnóstico estruturado emitido quando o modo de auditoria legada
/// valida uma assinatura ML-DSA-65 pré-migração gerada sob `arkhe-hybrid-pqc-v1`.
pub const PQC_LEGACY_CONTEXT_USED: &str = "PQC_LEGACY_CONTEXT_USED";

/// Data de encerramento (*sunset*) planejada para o modo de auditoria legada.
pub const LEGACY_AUDIT_SUNSET_DATE: &str = "2027-06-30";

/// Ticket de remoção do modo de auditoria legada.
pub const LEGACY_AUDIT_REMOVAL_TICKET: &str = "ARKHE-FIPS204-LEGACY-SUNSET";

/// Política de verificação de contexto FIPS 204 para assinaturas ML-DSA-65 em `arkhe-pqc`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ContextPolicy {
    /// Modo estrito fail-closed (padrão): aceita apenas o contexto registrado solicitado.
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
/// pré-migração é validada via [`ContextPolicy::LegacyAudit`].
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

fn map_pqc_verify_err(err: PqcError) -> SignatureError {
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

/// Verifica `signature` sobre `message` contra a chave pública serializada `public` sob `context`
/// utilizando uma [`ContextPolicy`] explícita.
///
/// Em [`ContextPolicy::Strict`] (padrão), apenas `context` é aceito.
/// Em `ContextPolicy::LegacyAudit` (requer a feature Cargo `legacy-fips204-context-audit`),
/// realiza fallback controlado para `&[]` em artefatos pré-migração e retorna
/// `Ok(Some(LegacyContextWarning))`.
pub fn quantum_verify_with_policy(
    public: &[u8],
    message: &[u8],
    signature: &[u8],
    context: Fips204Context,
    policy: ContextPolicy,
) -> Result<Option<LegacyContextWarning>, SignatureError> {
    match verify_ml_dsa_65(public, message, signature, context.as_bytes()) {
        Ok(()) => Ok(None),
        Err(err) => {
            let mapped = map_pqc_verify_err(err);
            #[cfg(feature = "legacy-fips204-context-audit")]
            if policy == ContextPolicy::LegacyAudit
                && context == DEFAULT_CONTEXT
                && mapped == SignatureError::Mismatch
                && verify_ml_dsa_65(
                    public,
                    message,
                    signature,
                    Fips204Context::HybridPqcV1.as_bytes(),
                )
                .is_ok()
            {
                return Ok(Some(LegacyContextWarning {
                    code: PQC_LEGACY_CONTEXT_USED,
                    legacy_context_hex: "61726b68652d6879627269642d7071632d7631",
                    expected_context: context.name(),
                    sunset_date: LEGACY_AUDIT_SUNSET_DATE,
                    removal_ticket: LEGACY_AUDIT_REMOVAL_TICKET,
                    message: format!(
                        "ML-DSA-65 signature verified using deprecated FIPS 204 context `arkhe-hybrid-pqc-v1` instead of `{}`; sunset {LEGACY_AUDIT_SUNSET_DATE} ({LEGACY_AUDIT_REMOVAL_TICKET})",
                        context.name()
                    ),
                }));
            }
            let _ = policy;
            Err(mapped)
        }
    }
}

/// Verifica `signature` sobre `message` contra a chave pública serializada `public` sob `context`
/// em modo estrito ([`ContextPolicy::Strict`]).
pub fn quantum_verify_with_context(
    public: &[u8],
    message: &[u8],
    signature: &[u8],
    context: Fips204Context,
) -> Result<(), SignatureError> {
    quantum_verify_with_policy(public, message, signature, context, ContextPolicy::Strict)
        .map(|_| ())
}

/// Verifica `signature` sobre `message` contra `public` sob [`DEFAULT_CONTEXT`]
/// em modo estrito ([`ContextPolicy::Strict`]).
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
