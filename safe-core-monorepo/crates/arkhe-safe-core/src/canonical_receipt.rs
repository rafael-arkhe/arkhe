//! Contrato canônico unificado de payloads e recibos criptográficos do monorepo Arkhe.
//!
//! Este módulo elimina a serialização não-determinística de ponto flutuante
//! (`f64::to_le_bytes()` / `to_bits().to_le_bytes()`) em payloads assinados e hasheados,
//! impondo três invariantes:
//!
//! 1. **Ponto fixo explicitamente tipado**: valores numéricos fracionários são
//!    convertidos em inteiros exatos ([`MicroUnit`] × 10⁶ ou [`BasisPoints`] × 10⁴),
//!    rejeitando `NaN`, `±∞` e estouro em modo *fail-closed* e canonicalizando `-0.0` em `0`.
//! 2. **Serialização JSON canônica RFC 8785 (`serde_jcs`)**: chaves ordenadas
//!    lexicograficamente, sem espaços supérfluos e com representação determinística
//!    byte-a-byte entre linguagens e plataformas.
//! 3. **Assinatura pós-quântica FIPS 204 (`ML-DSA-65`) via `arkhe-pqc-core`**:
//!    utiliza exclusivamente `fips204 = "=0.4.6"` com contexto de domínio obrigatório
//!    não vazio (`1..=255` bytes).

use arkhe_pqc_core::{
    verify_ml_dsa_65, MlDsa65PrivateKey, PqcError, MAX_FIPS204_CONTEXT_LEN, ML_DSA_65_SIG_LEN,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Fator de escala de [`MicroUnit`] (`1.0 == 1_000_000`).
pub const MICRO_UNIT_SCALE: i64 = 1_000_000;

/// Fator de escala de [`BasisPoints`] (`1.0 == 10_000`, equivalente a ×10⁴).
pub const BASIS_POINTS_SCALE: u32 = 10_000;

/// Limite seguro em `f64` para conversão sem saturação em `i64` (margem contra perda de precisão).
const MAX_SAFE_MICRO_F64: f64 = 9_007_199_254.0; // ~2^53 / 10^6

/// Erros retornados pela codificação, hash, assinatura ou verificação de recibos canônicos.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CanonicalReceiptError {
    /// Um valor `f64` fornecido era `NaN` ou infinito.
    #[error("valor de ponto flutuante não finito rejeitado em payload canônico: {field}")]
    NonFiniteFloat {
        /// Nome do campo que continha valor não finito.
        field: &'static str,
    },

    /// Um valor numérico violou o intervalo permitido para o tipo em ponto fixo.
    #[error("valor fora do intervalo permitido para `{field}`")]
    OutOfRange {
        /// Nome do campo fora do intervalo.
        field: &'static str,
    },

    /// Contexto de separação de domínio FIPS 204 vazio ou acima de 255 bytes.
    #[error("contexto de domínio FIPS 204 inválido: comprimento {actual} (permitido: 1..={max})")]
    InvalidDomainContext {
        /// Comprimento recebido em bytes.
        actual: usize,
        /// Comprimento máximo permitido.
        max: usize,
    },

    /// Falha ao serializar o payload em JSON canônico RFC 8785 (`serde_jcs`).
    #[error("falha na serialização canônica RFC 8785 (serde_jcs): {0}")]
    CanonicalSerialization(String),

    /// Versão de esquema divergente do contrato esperado.
    #[error("versão de esquema divergente: esperado {expected}, obtido {actual}")]
    SchemaVersionMismatch {
        /// Versão esperada pelo tipo do payload.
        expected: u16,
        /// Versão declarada no recibo.
        actual: u16,
    },

    /// Contexto de domínio declarado diverge do contrato do tipo do payload.
    #[error("contexto de domínio divergente: esperado `{expected}`, obtido `{actual}`")]
    DomainContextMismatch {
        /// Contexto esperado.
        expected: String,
        /// Contexto recebido.
        actual: String,
    },

    /// Falha ao decodificar campo hexadecimal (digest ou assinatura).
    #[error("codificação hexadecimal inválida em `{field}`: {reason}")]
    InvalidHex {
        /// Nome do campo hexadecimal inválido.
        field: &'static str,
        /// Motivo da falha de decodificação.
        reason: String,
    },

    /// Digest BLAKE3 declarado diverge do digest recomputado sobre os bytes JCS.
    #[error("digest canônico BLAKE3 do recibo não corresponde ao payload")]
    DigestMismatch,

    /// Falha na assinatura ou verificação pós-quântica `fips204` (`arkhe-pqc-core`).
    #[error("erro criptográfico pós-quântico (FIPS 204): {0}")]
    Pqc(#[from] PqcError),
}

/// Inteiro em ponto fixo com escala ×10⁶ (`1.0 == 1_000_000`), serializado como inteiro
/// JSON exato em RFC 8785 (`serde_jcs`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct MicroUnit(i64);

impl MicroUnit {
    /// Constrói diretamente a partir de unidades já escaladas em micros (`×10⁶`).
    #[must_use]
    pub const fn from_micros(raw: i64) -> Self {
        Self(raw)
    }

    /// Converte um `f64` finito em [`MicroUnit`], rejeitando `NaN`, `±∞` e estouro.
    ///
    /// Canonicaliza `-0.0` e `+0.0` no mesmo valor exato `MicroUnit(0)`.
    pub fn from_f64_checked(
        field: &'static str,
        value: f64,
    ) -> Result<Self, CanonicalReceiptError> {
        if !value.is_finite() {
            return Err(CanonicalReceiptError::NonFiniteFloat { field });
        }
        if value.abs() > MAX_SAFE_MICRO_F64 {
            return Err(CanonicalReceiptError::OutOfRange { field });
        }
        let scaled = (value * (MICRO_UNIT_SCALE as f64)).round();
        let raw = if scaled == 0.0 { 0i64 } else { scaled as i64 };
        Ok(Self(raw))
    }

    /// Converte um `f64` finito no intervalo unitário `[0.0, 1.0]` em `MicroUnit(0..=1_000_000)`.
    pub fn from_unit_interval(
        field: &'static str,
        value: f64,
    ) -> Result<Self, CanonicalReceiptError> {
        if !value.is_finite() {
            return Err(CanonicalReceiptError::NonFiniteFloat { field });
        }
        if !(0.0..=1.0).contains(&value) {
            return Err(CanonicalReceiptError::OutOfRange { field });
        }
        Self::from_f64_checked(field, value)
    }

    /// Converte um `f64` finito não negativo (`>= 0.0`) em [`MicroUnit`].
    pub fn from_non_negative(
        field: &'static str,
        value: f64,
    ) -> Result<Self, CanonicalReceiptError> {
        if !value.is_finite() {
            return Err(CanonicalReceiptError::NonFiniteFloat { field });
        }
        if value < 0.0 {
            return Err(CanonicalReceiptError::OutOfRange { field });
        }
        Self::from_f64_checked(field, value)
    }

    /// Retorna o valor bruto em micros (`×10⁶`).
    #[must_use]
    pub const fn as_micros(self) -> i64 {
        self.0
    }

    /// Converte de volta para `f64` apenas para exibição ou diagnósticos (nunca para hash).
    #[must_use]
    pub fn to_f64(self) -> f64 {
        (self.0 as f64) / (MICRO_UNIT_SCALE as f64)
    }
}

/// Inteiro em ponto fixo em *basis points* (`1.0 == 10_000`, intervalo `[0, 10_000]`),
/// compatível com a quantização `SCALE_X1E4` dos gates formais do monorepo.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct BasisPoints(u32);

impl BasisPoints {
    /// Constrói a partir de *basis points* brutos, validando `raw <= 10_000`.
    pub const fn from_bps_checked(
        field: &'static str,
        raw: u32,
    ) -> Result<Self, CanonicalReceiptError> {
        if raw > BASIS_POINTS_SCALE {
            return Err(CanonicalReceiptError::OutOfRange { field });
        }
        Ok(Self(raw))
    }

    /// Converte um `f64` finito em `[0.0, 1.0]` para [`BasisPoints`].
    pub fn from_unit_f64(field: &'static str, value: f64) -> Result<Self, CanonicalReceiptError> {
        if !value.is_finite() {
            return Err(CanonicalReceiptError::NonFiniteFloat { field });
        }
        if !(0.0..=1.0).contains(&value) {
            return Err(CanonicalReceiptError::OutOfRange { field });
        }
        let scaled = (value * (BASIS_POINTS_SCALE as f64)).round();
        let raw = if scaled == 0.0 { 0u32 } else { scaled as u32 };
        Self::from_bps_checked(field, raw)
    }

    /// Retorna o valor inteiro em *basis points* (`0..=10_000`).
    #[must_use]
    pub const fn as_bps(self) -> u32 {
        self.0
    }
}

/// Valida que o contexto de separação de domínio FIPS 204 é não vazio e respeita `<= 255` bytes.
pub fn validate_domain_context(domain: &[u8]) -> Result<(), CanonicalReceiptError> {
    if domain.is_empty() || domain.len() > MAX_FIPS204_CONTEXT_LEN {
        return Err(CanonicalReceiptError::InvalidDomainContext {
            actual: domain.len(),
            max: MAX_FIPS204_CONTEXT_LEN,
        });
    }
    Ok(())
}

/// Serializa qualquer valor `Serialize` para bytes JSON canônicos RFC 8785 (`serde_jcs`).
pub fn encode_canonical_jcs<T: Serialize + ?Sized>(
    value: &T,
) -> Result<Vec<u8>, CanonicalReceiptError> {
    serde_jcs::to_vec(value)
        .map_err(|err| CanonicalReceiptError::CanonicalSerialization(err.to_string()))
}

/// Calcula o digest BLAKE3 separado por domínio sobre os bytes JCS RFC 8785 de `value`.
///
/// Pré-imagem: `domain || 0x00 || serde_jcs::to_vec(value)`.
pub fn hash_canonical_jcs<T: Serialize + ?Sized>(
    domain: &[u8],
    value: &T,
) -> Result<[u8; 32], CanonicalReceiptError> {
    validate_domain_context(domain)?;
    let jcs_bytes = encode_canonical_jcs(value)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&[0x00]);
    hasher.update(&jcs_bytes);
    Ok(*hasher.finalize().as_bytes())
}

/// Assina deterministicamente os bytes JCS RFC 8785 de `value` com ML-DSA-65 (`fips204`).
pub fn sign_canonical_jcs_deterministic<T: Serialize + ?Sized>(
    value: &T,
    domain_ctx: &[u8],
    sk: &MlDsa65PrivateKey,
) -> Result<[u8; ML_DSA_65_SIG_LEN], CanonicalReceiptError> {
    validate_domain_context(domain_ctx)?;
    let jcs_bytes = encode_canonical_jcs(value)?;
    Ok(sk.sign_deterministic(&jcs_bytes, domain_ctx)?)
}

/// Verifica uma assinatura ML-DSA-65 (`fips204`) sobre os bytes JCS RFC 8785 de `value`,
/// retornando o digest BLAKE3 canônico separado por domínio em caso de sucesso.
pub fn verify_canonical_jcs<T: Serialize + ?Sized>(
    value: &T,
    domain_ctx: &[u8],
    pk_bytes: &[u8],
    signature: &[u8],
) -> Result<[u8; 32], CanonicalReceiptError> {
    validate_domain_context(domain_ctx)?;
    let jcs_bytes = encode_canonical_jcs(value)?;
    verify_ml_dsa_65(pk_bytes, &jcs_bytes, signature, domain_ctx)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain_ctx);
    hasher.update(&[0x00]);
    hasher.update(&jcs_bytes);
    Ok(*hasher.finalize().as_bytes())
}

/// Contrato canônico implementado por todos os payloads de recibos criptográficos do monorepo.
///
/// Todos os campos numéricos fracionários do implementador devem utilizar inteiros em ponto
/// fixo ([`MicroUnit`] ou [`BasisPoints`]) em vez de `f64`/`f32`.
pub trait CanonicalReceiptPayload: Serialize {
    /// Versão explícita do esquema do payload.
    const SCHEMA_VERSION: u16;

    /// Contexto de separação de domínio FIPS 204 não vazio (`1..=255` bytes).
    const DOMAIN_CONTEXT: &'static [u8];

    /// Serializa o payload em JSON canônico RFC 8785 (`serde_jcs`).
    fn canonical_jcs_bytes(&self) -> Result<Vec<u8>, CanonicalReceiptError> {
        validate_domain_context(Self::DOMAIN_CONTEXT)?;
        encode_canonical_jcs(self)
    }

    /// Calcula o digest BLAKE3 separado por domínio sobre [`Self::canonical_jcs_bytes`].
    fn canonical_digest(&self) -> Result<[u8; 32], CanonicalReceiptError> {
        hash_canonical_jcs(Self::DOMAIN_CONTEXT, self)
    }
}

/// Envelope unificado de recibo canônico assinado com `ML-DSA-65` (`fips204 = "=0.4.6"` via
/// `arkhe-pqc-core`) sobre serialização JSON canônica RFC 8785 (`serde_jcs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCanonicalReceipt<P> {
    /// Versão de esquema do payload vinculado.
    pub schema_version: u16,
    /// Contexto de domínio FIPS 204 em UTF-8 vinculado à assinatura.
    pub domain_context: String,
    /// Payload canônico em ponto fixo.
    pub payload: P,
    /// Digest BLAKE3 hexadecimal (64 chars) de `DOMAIN_CONTEXT || 0x00 || JCS(payload)`.
    pub payload_digest_hex: String,
    /// Assinatura pós-quântica `ML-DSA-65` em hexadecimal sobre `JCS(payload)`.
    pub signature_hex: String,
}

impl<P: CanonicalReceiptPayload> SignedCanonicalReceipt<P> {
    /// Emite um recibo assinado deterministicamente via ML-DSA-65 (`fips204`).
    pub fn sign_deterministic(
        payload: P,
        sk: &MlDsa65PrivateKey,
    ) -> Result<Self, CanonicalReceiptError> {
        validate_domain_context(P::DOMAIN_CONTEXT)?;
        let domain_context = std::str::from_utf8(P::DOMAIN_CONTEXT)
            .map_err(|err| CanonicalReceiptError::CanonicalSerialization(err.to_string()))?
            .to_string();
        let jcs_bytes = payload.canonical_jcs_bytes()?;
        let digest = payload.canonical_digest()?;
        let sig = sk.sign_deterministic(&jcs_bytes, P::DOMAIN_CONTEXT)?;
        Ok(Self {
            schema_version: P::SCHEMA_VERSION,
            domain_context,
            payload,
            payload_digest_hex: hex::encode(digest),
            signature_hex: hex::encode(sig),
        })
    }

    /// Emite um recibo assinado com CSPRNG do sistema operacional via ML-DSA-65 (`fips204`).
    #[cfg(feature = "pqc-sign")]
    pub fn sign(payload: P, sk: &MlDsa65PrivateKey) -> Result<Self, CanonicalReceiptError> {
        validate_domain_context(P::DOMAIN_CONTEXT)?;
        let domain_context = std::str::from_utf8(P::DOMAIN_CONTEXT)
            .map_err(|err| CanonicalReceiptError::CanonicalSerialization(err.to_string()))?
            .to_string();
        let jcs_bytes = payload.canonical_jcs_bytes()?;
        let digest = payload.canonical_digest()?;
        let sig = sk.sign(&jcs_bytes, P::DOMAIN_CONTEXT)?;
        Ok(Self {
            schema_version: P::SCHEMA_VERSION,
            domain_context,
            payload,
            payload_digest_hex: hex::encode(digest),
            signature_hex: hex::encode(sig),
        })
    }

    /// Verifica estritamente (*fail-closed*) versão de esquema, contexto de domínio,
    /// digest BLAKE3 canônico e assinatura `ML-DSA-65` (`fips204`).
    pub fn verify(&self, pk_bytes: &[u8]) -> Result<[u8; 32], CanonicalReceiptError> {
        if self.schema_version != P::SCHEMA_VERSION {
            return Err(CanonicalReceiptError::SchemaVersionMismatch {
                expected: P::SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        let expected_ctx = std::str::from_utf8(P::DOMAIN_CONTEXT)
            .map_err(|err| CanonicalReceiptError::CanonicalSerialization(err.to_string()))?;
        if self.domain_context != expected_ctx {
            return Err(CanonicalReceiptError::DomainContextMismatch {
                expected: expected_ctx.to_string(),
                actual: self.domain_context.clone(),
            });
        }

        let declared_digest = hex::decode(&self.payload_digest_hex).map_err(|err| {
            CanonicalReceiptError::InvalidHex {
                field: "payload_digest_hex",
                reason: err.to_string(),
            }
        })?;
        let computed_digest = self.payload.canonical_digest()?;
        if declared_digest.len() != 32 || !bool::from(declared_digest.ct_eq(&computed_digest)) {
            return Err(CanonicalReceiptError::DigestMismatch);
        }

        let sig_bytes =
            hex::decode(&self.signature_hex).map_err(|err| CanonicalReceiptError::InvalidHex {
                field: "signature_hex",
                reason: err.to_string(),
            })?;
        let jcs_bytes = self.payload.canonical_jcs_bytes()?;
        verify_ml_dsa_65(pk_bytes, &jcs_bytes, &sig_bytes, P::DOMAIN_CONTEXT)?;
        Ok(computed_digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_pqc_core::keygen_ml_dsa_65_from_seed;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct SamplePayload {
        zeta: MicroUnit,
        alpha: BasisPoints,
        label: String,
    }

    impl CanonicalReceiptPayload for SamplePayload {
        const SCHEMA_VERSION: u16 = 1;
        const DOMAIN_CONTEXT: &'static [u8] = b"arkhe-canonical-receipt-test-v1";
    }

    #[test]
    fn micro_unit_canonicalizes_signed_zero_and_rejects_non_finite() {
        let pos = MicroUnit::from_f64_checked("score", 0.0).unwrap();
        let neg = MicroUnit::from_f64_checked("score", -0.0).unwrap();
        assert_eq!(pos, neg);
        assert_eq!(pos.as_micros(), 0);

        assert_eq!(
            MicroUnit::from_f64_checked("score", f64::NAN),
            Err(CanonicalReceiptError::NonFiniteFloat { field: "score" })
        );
        assert_eq!(
            MicroUnit::from_f64_checked("score", f64::INFINITY),
            Err(CanonicalReceiptError::NonFiniteFloat { field: "score" })
        );
        assert_eq!(
            MicroUnit::from_unit_interval("safety", 1.01),
            Err(CanonicalReceiptError::OutOfRange { field: "safety" })
        );
        assert_eq!(
            MicroUnit::from_unit_interval("safety", -0.01),
            Err(CanonicalReceiptError::OutOfRange { field: "safety" })
        );
    }

    #[test]
    fn jcs_serialization_sorts_keys_lexicographically_with_exact_integers() {
        let payload = SamplePayload {
            zeta: MicroUnit::from_f64_checked("zeta", 0.941234).unwrap(),
            alpha: BasisPoints::from_unit_f64("alpha", 0.9646).unwrap(),
            label: "ok".to_string(),
        };
        let jcs = String::from_utf8(payload.canonical_jcs_bytes().unwrap()).unwrap();
        assert_eq!(jcs, r#"{"alpha":9646,"label":"ok","zeta":941234}"#);
    }

    #[test]
    fn signed_canonical_receipt_roundtrip_and_tamper_rejection() {
        let (pk, sk) = keygen_ml_dsa_65_from_seed(&[0x33u8; 32]);
        let payload = SamplePayload {
            zeta: MicroUnit::from_unit_interval("zeta", 0.85).unwrap(),
            alpha: BasisPoints::from_bps_checked("alpha", 9_500).unwrap(),
            label: "verificado".to_string(),
        };
        let receipt = SignedCanonicalReceipt::sign_deterministic(payload, &sk).unwrap();
        let digest = receipt.verify(&pk.to_bytes()).unwrap();
        assert_eq!(hex::encode(digest), receipt.payload_digest_hex);

        // Adulteração do payload deve falhar.
        let mut tampered_payload = receipt.clone();
        tampered_payload.payload.alpha = BasisPoints::from_bps_checked("alpha", 9_501).unwrap();
        assert_eq!(
            tampered_payload.verify(&pk.to_bytes()),
            Err(CanonicalReceiptError::DigestMismatch)
        );

        // Adulteração da assinatura ML-DSA-65 deve falhar.
        let mut tampered_sig = receipt.clone();
        let mut raw_sig = hex::decode(&tampered_sig.signature_hex).unwrap();
        raw_sig[0] ^= 0x01;
        tampered_sig.signature_hex = hex::encode(raw_sig);
        assert!(matches!(
            tampered_sig.verify(&pk.to_bytes()),
            Err(CanonicalReceiptError::Pqc(PqcError::InvalidSignature))
        ));
    }
}
