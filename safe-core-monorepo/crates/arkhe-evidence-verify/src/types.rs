//! Tipos de protocolo, registros encadeados, atestação de hardware TEE,
//! verificação de checkpoint com chave fixada e quórum de testemunhas.

use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;

use arkhe_pqc_core::{verify_ml_dsa_65, PqcError};
use arkhe_tee::{
    derive_report_data, parse_tdx_quote, verify_offline_hardware_quote, CollateralPolicy,
    CollateralSource, CollateralValidity, QuoteVerification, TdxVerifier, TeeHardwareQuote,
    TeeMeasurement, TeePlatform as HardwareTeePlatform, DEFAULT_COLLATERAL_TTL,
};
use ed25519_dalek::{Signature as Ed25519Signature, Verifier as Ed25519Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::mmr::{
    verify_consistency_proof_checked, Blake3Mmr, InclusionProof, MmrConsistencyProof, BLAKE3_LEN,
};

/// Sentinela de zeros usada como `prev_hash` do primeiro registro da cadeia.
pub const GENESIS_HASH: [u8; 32] = [0u8; 32];

/// Separador de domínio do `record_hash` aditivo.
pub const RECORD_HASH_DOMAIN: &[u8] = b"arkhe-evidence/record-hash/v1";

/// Separador de domínio dos checkpoints assinados em enclave TEE (`ML-DSA-65`).
pub const CHECKPOINT_DOMAIN: &[u8] = b"arkhe-evidential/checkpoint/v3-tee-pqc";

/// Contexto `ML-DSA-65` para assinatura de checkpoints.
pub const ML_DSA_65_CTX: &[u8] = b"arkhe-evidential-v3";

/// Separador de domínio para `report_data` (compatível com `arkhe-tee`).
pub const REPORT_DATA_DOMAIN: &[u8] = b"ARKHE-TEE";

/// Separador de domínio da cadeia de atestação de hardware.
pub const ATTESTATION_CHAIN_DOMAIN: &[u8] = b"arkhe-tee/attestation-chain/v1";

/// Separador de domínio das coassinaturas do quórum de testemunhas.
pub const WITNESS_COSIGN_DOMAIN: &[u8] = b"arkhe-evidential/witness-cosign/v1";

/// Erros de integridade da cadeia de registros de evidência.
#[derive(Debug, Clone, Copy, thiserror::Error, PartialEq, Eq)]
pub enum ChainError {
    /// O hash do catálogo não confere com o recomputado.
    #[error(
        "a cadeia está quebrada no índice {index}: o hash recomputado não corresponde ao hash armazenado no catálogo"
    )]
    HashMismatch {
        /// Índice do registro divergente.
        index: u64,
    },
    /// O `record_hash` aditivo não confere com o recomputado.
    #[error(
        "a cadeia está quebrada no índice {index}: o hash do registro recomputado não corresponde ao record_hash armazenado (index/timestamp/prev_hash/payload)"
    )]
    RecordHashMismatch {
        /// Índice do registro divergente.
        index: u64,
    },
    /// O `prev_hash` não liga ao registro anterior.
    #[error("a cadeia está quebrada no índice {index}: o prev_hash armazenado não corresponde ao hash do registro anterior")]
    LinkBroken {
        /// Índice do registro divergente.
        index: u64,
    },
    /// Carimbo de tempo não monotônico ou nulo.
    #[error("carimbo de tempo não monotônico ou inválido no índice {index}")]
    NonMonotonicTimestamp {
        /// Índice do registro divergente.
        index: u64,
    },
    /// Índice fora dos limites da cadeia.
    #[error("nenhum registro no índice {0}")]
    IndexOutOfBounds(u64),
}

/// Erros retornados pelos verificadores compartilhados de recibo, checkpoint, âncora e SPIFFE.
#[derive(Debug, thiserror::Error)]
pub enum EvidenceVerifyError {
    /// Erro criptográfico, assinatura inválida ou chave pública não fixada.
    #[error("erro criptográfico: {0}")]
    Crypto(String),
    /// Divergência contra a âncora externa, rollback, replay ou equívoco de checkpoint.
    #[error("falha na verificação da âncora: {0}")]
    AnchorMismatch(String),
    /// Falha na verificação da cadeia de atestação de hardware TEE.
    #[error("falha na atestação de hardware TEE: {0}")]
    AttestationFailed(String),
    /// Quórum mínimo de testemunhas não atingido ou coassinatura inválida.
    #[error("falha no quórum de testemunhas: {0}")]
    WitnessQuorumFailed(String),
    /// Identidade SPIFFE divergente, malformada ou ausente no certificado X.509-SVID.
    #[error("divergência de identidade SPIFFE: {0}")]
    SpiffeIdentityMismatch(String),
    /// Falha de integridade na cadeia de registros.
    #[error("falha na verificação da cadeia de evidências: {0}")]
    Chain(#[from] ChainError),
}

/// Um registro imutável da cadeia evidencial, com carimbo monotônico emitido pelo enclave TEE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRecord {
    /// Posição do registro na cadeia.
    pub index: u64,
    /// Bytes opacos atestados pela cadeia.
    pub payload: Vec<u8>,
    /// Carimbo monotônico emitido pelo enclave TEE no momento do recebimento.
    pub timestamp: u64,
    /// `hash` do registro anterior, ou [`GENESIS_HASH`] no primeiro registro.
    pub prev_hash: [u8; 32],
    /// Hash de catálogo FI-011/FI-017: `BLAKE3(prev_hash || len(payload) || payload)`.
    pub hash: [u8; 32],
    /// Hash aditivo com separação de domínio cobrindo `index`, `timestamp`, `prev_hash` e `payload`.
    pub record_hash: [u8; 32],
}

impl EvidenceRecord {
    /// Constrói um [`EvidenceRecord`] com `hash` e `record_hash` calculados.
    pub fn build(index: u64, payload: Vec<u8>, timestamp: u64, prev_hash: [u8; 32]) -> Self {
        let hash = Self::compute_hash(&prev_hash, &payload);
        let record_hash = Self::compute_record_hash(index, timestamp, &prev_hash, &payload);
        Self {
            index,
            payload,
            timestamp,
            prev_hash,
            hash,
            record_hash,
        }
    }

    /// Bytes canônicos da folha comprometida no MMR BLAKE3.
    pub fn mmr_leaf_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(8 + 8 + 32 + 32 + 32 + 8 + self.payload.len());
        buf.extend_from_slice(&self.index.to_be_bytes());
        buf.extend_from_slice(&self.timestamp.to_be_bytes());
        buf.extend_from_slice(&self.prev_hash);
        buf.extend_from_slice(&self.hash);
        buf.extend_from_slice(&self.record_hash);
        buf.extend_from_slice(&(self.payload.len() as u64).to_be_bytes());
        buf.extend_from_slice(&self.payload);
        buf
    }

    /// Verifica a integridade interna deste registro (carimbo positivo, `hash` e `record_hash`).
    pub fn verify_hashes(&self) -> Result<(), ChainError> {
        if self.timestamp == 0 {
            return Err(ChainError::NonMonotonicTimestamp { index: self.index });
        }
        let expected_hash = Self::compute_hash(&self.prev_hash, &self.payload);
        if !bool::from(expected_hash.ct_eq(&self.hash)) {
            return Err(ChainError::HashMismatch { index: self.index });
        }
        let expected_record_hash =
            Self::compute_record_hash(self.index, self.timestamp, &self.prev_hash, &self.payload);
        if !bool::from(expected_record_hash.ct_eq(&self.record_hash)) {
            return Err(ChainError::RecordHashMismatch { index: self.index });
        }
        Ok(())
    }

    /// Verifica a integridade completa de uma fatia de [`EvidenceRecord`]s
    /// (índice sequencial, encadeamento, hash de catálogo, `record_hash` e monotonicidade dos carimbos).
    pub fn verify_slice(records: &[EvidenceRecord]) -> Result<(), ChainError> {
        let mut expected_prev = GENESIS_HASH;
        let mut prev_ts: Option<u64> = None;
        for (pos, rec) in records.iter().enumerate() {
            let idx = pos as u64;
            if rec.index != idx {
                return Err(ChainError::IndexOutOfBounds(rec.index));
            }
            if rec.prev_hash != expected_prev {
                return Err(ChainError::LinkBroken { index: idx });
            }
            if rec.timestamp == 0 {
                return Err(ChainError::NonMonotonicTimestamp { index: idx });
            }
            if let Some(prev) = prev_ts {
                if rec.timestamp <= prev {
                    return Err(ChainError::NonMonotonicTimestamp { index: idx });
                }
            }
            if !bool::from(Self::compute_hash(&rec.prev_hash, &rec.payload).ct_eq(&rec.hash)) {
                return Err(ChainError::HashMismatch { index: idx });
            }
            if !bool::from(
                Self::compute_record_hash(rec.index, rec.timestamp, &rec.prev_hash, &rec.payload)
                    .ct_eq(&rec.record_hash),
            ) {
                return Err(ChainError::RecordHashMismatch { index: idx });
            }
            expected_prev = rec.hash;
            prev_ts = Some(rec.timestamp);
        }
        Ok(())
    }

    /// Fórmula FI-011/FI-017: `BLAKE3(prev_hash || len(payload) || payload)`.
    pub fn compute_hash(prev_hash: &[u8; 32], payload: &[u8]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(prev_hash);
        hasher.update(&(payload.len() as u64).to_be_bytes());
        hasher.update(payload);
        *hasher.finalize().as_bytes()
    }

    /// Fórmula aditiva: `BLAKE3(domain || index || timestamp || prev_hash || len(payload) || payload)`.
    pub fn compute_record_hash(
        index: u64,
        timestamp: u64,
        prev_hash: &[u8; 32],
        payload: &[u8],
    ) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(RECORD_HASH_DOMAIN);
        hasher.update(&index.to_be_bytes());
        hasher.update(&timestamp.to_be_bytes());
        hasher.update(prev_hash);
        hasher.update(&(payload.len() as u64).to_be_bytes());
        hasher.update(payload);
        *hasher.finalize().as_bytes()
    }
}

/// Versão atual do esquema wire de [`TeeAttestationEvidence`].
pub const TEE_ATTESTATION_SCHEMA_VERSION: u32 = 2;

fn default_attestation_schema_version() -> u32 {
    TEE_ATTESTATION_SCHEMA_VERSION
}

/// Plataforma de hardware TEE ou HSM que custodía a chave `ML-DSA-65` não exportável.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TeePlatform {
    /// AWS Nitro Enclaves (rejeitado fail-closed até suporte de quote nativo).
    AwsNitroEnclave,
    /// Intel Trust Domain Extensions (TDX) DCAP v4/v5.
    IntelTdx,
    /// AMD SEV-SNP ABI v2.
    AmdSevSnp,
    /// HSM / KMS dedicado (rejeitado fail-closed na verificação de quote TEE).
    HsmKms,
    /// Ambiente simulado (rejeitado fail-closed em verificação de produção).
    Simulated,
}

impl TeePlatform {
    /// Etiqueta canônica de domínio usada na atestação.
    pub fn domain_tag(&self) -> &'static [u8] {
        match self {
            TeePlatform::AwsNitroEnclave => b"aws-nitro-enclave",
            TeePlatform::IntelTdx => b"intel-tdx",
            TeePlatform::AmdSevSnp => b"amd-sev-snp",
            TeePlatform::HsmKms => b"hsm-kms",
            TeePlatform::Simulated => b"simulated-tee",
        }
    }

    /// Converte para [`arkhe_tee::TeePlatform`], falhando fechado para plataformas não suportadas.
    pub fn to_hardware_platform(self) -> Result<HardwareTeePlatform, EvidenceVerifyError> {
        match self {
            TeePlatform::IntelTdx => Ok(HardwareTeePlatform::IntelTdx),
            TeePlatform::AmdSevSnp => Ok(HardwareTeePlatform::AmdSevSnp),
            other => Err(EvidenceVerifyError::AttestationFailed(format!(
                "plataforma TEE não suportada para verificação de quote de hardware: {other:?}"
            ))),
        }
    }
}

/// Deriva o `report_data` de 64 bytes vinculando a chave pública `ML-DSA-65`:
/// `BLAKE3("ARKHE-TEE" || pk_bytes)` preenchido com zeros até 64 bytes.
pub fn derive_enclave_report_data(public_key_bytes: &[u8]) -> [u8; 64] {
    derive_report_data(public_key_bytes)
}

/// Resultado detalhado da verificação de uma atestação Intel TDX DCAP,
/// expondo explicitamente uso de cache local degradado (`degraded`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TdxAttestationVerification {
    /// Resultado completo retornado por [`arkhe_tee::TdxVerifier`].
    pub quote_verification: QuoteVerification,
    /// `true` quando o colateral não veio de consulta PCCS ao vivo (fallback de cache local).
    pub degraded: bool,
    /// Origem do colateral TCB utilizado na verificação.
    pub collateral_source: CollateralSource,
    /// Classificação de frescor do colateral utilizado.
    pub collateral_validity: CollateralValidity,
}

/// Evidência de atestação remota de hardware vinculando medição de 48 bytes do enclave
/// (`MRTD` Intel TDX ou `MEASUREMENT` AMD SEV-SNP) e a chave pública `ML-DSA-65` via `report_data`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeeAttestationEvidence {
    /// Versão do esquema wire da evidência TEE (`2` = hardware quote obrigatório).
    #[serde(default = "default_attestation_schema_version")]
    pub schema_version: u32,
    /// Plataforma de hardware TEE/HSM.
    pub platform: TeePlatform,
    /// Medição completa de 48 bytes do enclave em hexadecimal (`MRTD` ou `MEASUREMENT`).
    pub enclave_measurement_hex: String,
    /// `report_data` de 64 bytes em hexadecimal vinculando a chave pública `ML-DSA-65`.
    pub report_data_hex: String,
    /// Campo legado preservado apenas para compatibilidade de digest; não é usado como fallback de verificação.
    #[serde(default)]
    pub attestation_chain_sig_hex: String,
    /// Bytes brutos da quote Intel TDX DCAP v4/v5 gerada pelo hardware (verificação online/cache PCCS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx_quote_bytes: Option<Vec<u8>>,
    /// Quote binária de hardware + cadeia X.509 de fornecedor para verificação offline pura (`arkhe-tee`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_quote: Option<TeeHardwareQuote>,
    /// Carimbo Unix em segundos de emissão da atestação para validação determinística da cadeia X.509.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<u64>,
}

impl TeeAttestationEvidence {
    /// Bytes canônicos assinados pela raiz de atestação de hardware.
    pub fn signing_bytes(
        platform: TeePlatform,
        enclave_measurement_hex: &str,
        report_data_hex: &str,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(ATTESTATION_CHAIN_DOMAIN);
        buf.extend_from_slice(&(platform.domain_tag().len() as u64).to_be_bytes());
        buf.extend_from_slice(platform.domain_tag());
        buf.extend_from_slice(&(enclave_measurement_hex.len() as u64).to_be_bytes());
        buf.extend_from_slice(enclave_measurement_hex.as_bytes());
        buf.extend_from_slice(&(report_data_hex.len() as u64).to_be_bytes());
        buf.extend_from_slice(report_data_hex.as_bytes());
        buf
    }

    /// Resumo BLAKE3 desta atestação, incluído nas coassinaturas das testemunhas.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&Self::signing_bytes(
            self.platform,
            &self.enclave_measurement_hex,
            &self.report_data_hex,
        ));
        hasher.update(self.attestation_chain_sig_hex.as_bytes());
        if let Some(quote) = &self.tdx_quote_bytes {
            hasher.update(b"tdx-quote-v1");
            hasher.update(&(quote.len() as u64).to_be_bytes());
            hasher.update(quote);
        }
        if let Some(hw) = &self.hardware_quote {
            hasher.update(b"hw-quote-v2");
            hasher.update(&(hw.quote_bytes_hex.len() as u64).to_be_bytes());
            hasher.update(hw.quote_bytes_hex.as_bytes());
            hasher.update(&(hw.cert_chain_der_hex.len() as u64).to_be_bytes());
            for cert in &hw.cert_chain_der_hex {
                hasher.update(&(cert.len() as u64).to_be_bytes());
                hasher.update(cert.as_bytes());
            }
        }
        *hasher.finalize().as_bytes()
    }

    /// Constrói o [`TdxVerifier`] configurado com [`CollateralPolicy::FailClosedOnStale`]
    /// a partir dos parâmetros em [`PinnedEnclaveTrust`].
    pub fn build_tdx_verifier(trust: &PinnedEnclaveTrust) -> TdxVerifier {
        let pccs_url = trust
            .tdx_pccs_url
            .as_deref()
            .unwrap_or(arkhe_tee::verifier::DEFAULT_PCCS_URL);
        let cache_dir = trust.tdx_collateral_cache_dir.as_ref().map(PathBuf::from);
        let ttl = trust
            .tdx_collateral_ttl_secs
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_COLLATERAL_TTL);
        let timeout = if trust.tdx_offline_cache_only {
            Duration::ZERO
        } else {
            arkhe_tee::verifier::DEFAULT_NETWORK_TIMEOUT
        };
        TdxVerifier::new(pccs_url, cache_dir, ttl, timeout)
            .with_collateral_policy(CollateralPolicy::FailClosedOnStale)
    }

    /// Valida plataforma, medição completa de 48 bytes, vínculo de `report_data` e pré-parse da quote.
    fn validate_common_and_parse(
        &self,
        trust: &PinnedEnclaveTrust,
    ) -> Result<(HardwareTeePlatform, TeeMeasurement, Vec<u8>, [u8; 64]), EvidenceVerifyError> {
        if self.platform != trust.expected_platform {
            return Err(EvidenceVerifyError::AttestationFailed(format!(
                "plataforma TEE divergente: esperado {:?}, obtido {:?}",
                trust.expected_platform, self.platform
            )));
        }
        let hw_platform = self.platform.to_hardware_platform()?;

        let expected_measurement =
            TeeMeasurement::from_hex_for_platform(hw_platform, &trust.expected_measurement_hex)
                .map_err(|e| {
                    EvidenceVerifyError::AttestationFailed(format!(
                        "medição esperada inválida na política fixada: {e}"
                    ))
                })?;
        let observed_measurement =
            TeeMeasurement::from_hex_for_platform(hw_platform, &self.enclave_measurement_hex)
                .map_err(|e| {
                    EvidenceVerifyError::AttestationFailed(format!(
                        "medição do enclave inválida: {e}"
                    ))
                })?;
        if !expected_measurement.ct_eq_bytes(observed_measurement.as_bytes()) {
            return Err(EvidenceVerifyError::AttestationFailed(
                "medição de 48 bytes do enclave (MRTD/MEASUREMENT) não corresponde à medição fixada"
                    .to_string(),
            ));
        }

        let pinned_pk_bytes = hex::decode(&trust.pinned_public_key_hex).map_err(|e| {
            EvidenceVerifyError::AttestationFailed(format!("chave pública fixada inválida: {e}"))
        })?;
        let expected_report_data = derive_enclave_report_data(&pinned_pk_bytes);
        let expected_report_data_hex = hex::encode(expected_report_data);
        if !self
            .report_data_hex
            .eq_ignore_ascii_case(&expected_report_data_hex)
        {
            return Err(EvidenceVerifyError::AttestationFailed(
                "report_data da atestação não vincula a chave pública ML-DSA-65 fixada".to_string(),
            ));
        }

        if let Some(raw_quote) = self.tdx_quote_bytes.as_deref() {
            if hw_platform != HardwareTeePlatform::IntelTdx {
                return Err(EvidenceVerifyError::AttestationFailed(
                    "tdx_quote_bytes é permitido apenas para TeePlatform::IntelTdx".to_string(),
                ));
            }
            let meta = parse_tdx_quote(raw_quote).map_err(|e| {
                EvidenceVerifyError::AttestationFailed(format!(
                    "falha ao analisar quote Intel TDX DCAP: {e}"
                ))
            })?;
            if !expected_measurement.ct_eq_bytes(meta.mr_td.as_bytes()) {
                return Err(EvidenceVerifyError::AttestationFailed(format!(
                    "MRTD de 48 bytes da quote TDX ({}) diverge da medição fixada ({})",
                    meta.mr_td_hex(),
                    expected_measurement.to_hex()
                )));
            }
            if let Some(expected_rtmrs) = &trust.expected_rtmr_hex {
                for (idx, expected_rtmr) in expected_rtmrs.iter().enumerate() {
                    if expected_rtmr.is_empty() {
                        continue;
                    }
                    let observed = meta.rtmr(idx as u32).ok_or_else(|| {
                        EvidenceVerifyError::AttestationFailed(format!(
                            "índice RTMR inválido na política fixada: {idx}"
                        ))
                    })?;
                    if !observed.to_hex().eq_ignore_ascii_case(expected_rtmr) {
                        return Err(EvidenceVerifyError::AttestationFailed(format!(
                            "RTMR{idx} da quote TDX ({}) diverge do valor fixado ({expected_rtmr})",
                            observed.to_hex()
                        )));
                    }
                }
            }
            if !meta.report_data_matches(&pinned_pk_bytes) {
                return Err(EvidenceVerifyError::AttestationFailed(
                    "report_data interno da quote TDX não vincula a chave pública ML-DSA-65 fixada"
                        .to_string(),
                ));
            }
        }

        Ok((
            hw_platform,
            expected_measurement,
            pinned_pk_bytes,
            expected_report_data,
        ))
    }

    /// Verifica de forma assíncrona a atestação de hardware TEE via [`arkhe_tee`].
    ///
    /// - Se `tdx_quote_bytes` está presente (Intel TDX), delega a [`arkhe_tee::TdxVerifier`]
    ///   com [`CollateralPolicy::FailClosedOnStale`].
    /// - Caso contrário, se `hardware_quote` está presente (Intel TDX ou AMD SEV-SNP),
    ///   delega ao verificador offline puro [`arkhe_tee::verify_offline_hardware_quote`].
    /// - Sem quote de hardware válida, falha fechado (zero fallback sintético Ed25519).
    pub async fn verify_async(
        &self,
        trust: &PinnedEnclaveTrust,
    ) -> Result<Option<TdxAttestationVerification>, EvidenceVerifyError> {
        let (hw_platform, expected_measurement, pinned_pk_bytes, expected_report_data) =
            self.validate_common_and_parse(trust)?;
        if let Some(raw_quote) = self.tdx_quote_bytes.as_deref() {
            let verifier = Self::build_tdx_verifier(trust);
            let qv = verifier
                .verify_async_with_claim(raw_quote, &pinned_pk_bytes)
                .await
                .map_err(|e| {
                    EvidenceVerifyError::AttestationFailed(format!(
                        "verificação DCAP TDX falhou (CollateralPolicy::FailClosedOnStale): {e}"
                    ))
                })?;
            return Ok(Some(TdxAttestationVerification {
                degraded: qv.degraded,
                collateral_source: qv.collateral_source.clone(),
                collateral_validity: qv.collateral_validity,
                quote_verification: qv,
            }));
        }
        if let Some(hw_quote) = self.hardware_quote.as_ref() {
            let eval_time = self.issued_at.ok_or_else(|| {
                EvidenceVerifyError::AttestationFailed(
                    "carimbo `issued_at` obrigatório para verificação offline da cadeia X.509 TEE"
                        .to_string(),
                )
            })?;
            verify_offline_hardware_quote(
                hw_platform,
                hw_quote,
                &trust.pinned_vendor_root_certs_der_hex,
                &expected_measurement,
                &expected_report_data,
                eval_time,
            )
            .map_err(|e| EvidenceVerifyError::AttestationFailed(e.to_string()))?;
            return Ok(None);
        }
        Err(EvidenceVerifyError::AttestationFailed(
            "atestação TEE exige quote de hardware (`tdx_quote_bytes` ou `hardware_quote`); fallback sintético Ed25519 removido"
                .to_string(),
        ))
    }

    /// Verifica de forma síncrona a atestação de hardware TEE via [`arkhe_tee`],
    /// falhando fechado se não houver quote de hardware válida.
    pub fn verify(&self, trust: &PinnedEnclaveTrust) -> Result<(), EvidenceVerifyError> {
        let (hw_platform, expected_measurement, pinned_pk_bytes, expected_report_data) =
            self.validate_common_and_parse(trust)?;
        if let Some(raw_quote) = self.tdx_quote_bytes.as_deref() {
            let verifier = Self::build_tdx_verifier(trust);
            verifier
                .verify_with_claim(raw_quote, &pinned_pk_bytes)
                .map_err(|e| {
                    EvidenceVerifyError::AttestationFailed(format!(
                        "verificação DCAP TDX falhou (CollateralPolicy::FailClosedOnStale): {e}"
                    ))
                })?;
            return Ok(());
        }
        if let Some(hw_quote) = self.hardware_quote.as_ref() {
            let eval_time = self.issued_at.ok_or_else(|| {
                EvidenceVerifyError::AttestationFailed(
                    "carimbo `issued_at` obrigatório para verificação offline da cadeia X.509 TEE"
                        .to_string(),
                )
            })?;
            verify_offline_hardware_quote(
                hw_platform,
                hw_quote,
                &trust.pinned_vendor_root_certs_der_hex,
                &expected_measurement,
                &expected_report_data,
                eval_time,
            )
            .map_err(|e| EvidenceVerifyError::AttestationFailed(e.to_string()))?;
            return Ok(());
        }
        Err(EvidenceVerifyError::AttestationFailed(
            "atestação TEE exige quote de hardware (`tdx_quote_bytes` ou `hardware_quote`); fallback sintético Ed25519 removido"
                .to_string(),
        ))
    }
}

/// Coassinatura emitida por uma testemunha externa independente.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessCosignature {
    /// Identificador único da testemunha.
    pub witness_id: String,
    /// Chave pública Ed25519 da testemunha em hexadecimal.
    pub public_key_hex: String,
    /// Assinatura Ed25519 em hexadecimal.
    pub signature_hex: String,
}

impl WitnessCosignature {
    /// Mensagem canônica assinada por cada testemunha.
    pub fn signing_bytes(
        checkpoint_signing_bytes: &[u8],
        attestation_digest: &[u8; 32],
    ) -> Vec<u8> {
        let mut buf =
            Vec::with_capacity(WITNESS_COSIGN_DOMAIN.len() + checkpoint_signing_bytes.len() + 32);
        buf.extend_from_slice(WITNESS_COSIGN_DOMAIN);
        buf.extend_from_slice(checkpoint_signing_bytes);
        buf.extend_from_slice(attestation_digest);
        buf
    }
}

/// Testemunha externa confiável com chave pública Ed25519 fixada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedWitness {
    /// Identificador da testemunha.
    pub witness_id: String,
    /// Chave pública Ed25519 fixada em hexadecimal.
    pub public_key_hex: String,
}

/// Política de confiança fixada fora de banda exigida para validar todo [`SignedCheckpoint`].
///
/// Nunca confia em `SignedCheckpoint.public_key_hex` de forma isolada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedEnclaveTrust {
    /// Plataforma TEE/HSM esperada.
    pub expected_platform: TeePlatform,
    /// Medição esperada do enclave (`MRTD`/`PCR0`).
    pub expected_measurement_hex: String,
    /// Chave pública raiz Ed25519 da cadeia de atestação (usada apenas fora de TDX DCAP nativo).
    #[serde(default)]
    pub attestation_root_public_key_hex: String,
    /// Chave pública `ML-DSA-65` fixada e atestada pelo hardware.
    pub pinned_public_key_hex: String,
    /// Conjunto de testemunhas externas confiáveis.
    pub trusted_witnesses: Vec<TrustedWitness>,
    /// Quórum mínimo de testemunhas distintas exigido.
    pub witness_quorum_threshold: usize,
    /// Medições opcionais `RTMR0..RTMR3` esperadas para quotes Intel TDX.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_rtmr_hex: Option<Vec<String>>,
    /// URL opcional do servidor PCCS para busca de colateral Intel TDX DCAP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx_pccs_url: Option<String>,
    /// Diretório opcional de cache local de colateral TCB Intel TDX.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx_collateral_cache_dir: Option<String>,
    /// TTL opcional em segundos para frescor do colateral TCB em cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx_collateral_ttl_secs: Option<u64>,
    /// Quando `true`, desabilita a busca PCCS em rede e exige cache local válido (fail-closed se expirado).
    #[serde(default)]
    pub tdx_offline_cache_only: bool,
    /// Quando `true`, exige quote DCAP de hardware em `tdx_quote_bytes` mesmo em ambientes de teste.
    #[serde(default)]
    pub require_hardware_tdx_quote: bool,
    /// Certificados raiz CA X.509 de fornecedor fixados em DER hexadecimal (Intel SGX-TDX Root CA / AMD ARK).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_vendor_root_certs_der_hex: Vec<String>,
}

/// Checkpoint MMR assinado por `ML-DSA-65` no enclave TEE, acompanhado de
/// atestação remota de hardware e coassinaturas do quórum de testemunhas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCheckpoint {
    /// Tamanho atual da árvore MMR.
    pub tree_size: u64,
    /// Raiz MMR BLAKE3 em hexadecimal.
    pub mmr_root_hex: String,
    /// Hash do último registro incluído em hexadecimal.
    pub latest_record_hash_hex: String,
    /// Carimbo monotônico emitido pelo enclave TEE.
    pub timestamp: u64,
    /// Chave pública `ML-DSA-65` declarada (sempre confrontada com `PinnedEnclaveTrust`).
    pub public_key_hex: String,
    /// Assinatura `ML-DSA-65` em hexadecimal.
    pub signature_hex: String,
    /// Evidência de atestação de hardware do enclave.
    pub attestation: TeeAttestationEvidence,
    /// Coassinaturas das testemunhas externas.
    pub witness_cosignatures: Vec<WitnessCosignature>,
}

impl SignedCheckpoint {
    /// Mensagem canônica assinada com `ML-DSA-65` dentro do enclave.
    pub fn signing_bytes(
        tree_size: u64,
        mmr_root: &[u8; BLAKE3_LEN],
        latest_record_hash: &[u8; 32],
        timestamp: u64,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(CHECKPOINT_DOMAIN.len() + 8 + 32 + 32 + 8);
        buf.extend_from_slice(CHECKPOINT_DOMAIN);
        buf.extend_from_slice(&tree_size.to_be_bytes());
        buf.extend_from_slice(mmr_root);
        buf.extend_from_slice(latest_record_hash);
        buf.extend_from_slice(&timestamp.to_be_bytes());
        buf
    }

    /// Verifica a assinatura `ML-DSA-65` contra a chave fixada (após a validação de atestação).
    fn verify_ml_dsa_signature_only(
        &self,
        trust: &PinnedEnclaveTrust,
    ) -> Result<Vec<u8>, EvidenceVerifyError> {
        if self.public_key_hex != trust.pinned_public_key_hex {
            return Err(EvidenceVerifyError::Crypto(
                "public_key_hex do checkpoint não corresponde à chave ML-DSA-65 fixada".to_string(),
            ));
        }

        let pk_bytes = hex::decode(&trust.pinned_public_key_hex).map_err(|e| {
            EvidenceVerifyError::Crypto(format!("chave pública fixada inválida: {e}"))
        })?;
        let sig_bytes = hex::decode(&self.signature_hex).map_err(|e| {
            EvidenceVerifyError::Crypto(format!("assinatura hexadecimal inválida: {e}"))
        })?;

        let mmr_root = decode_32(&self.mmr_root_hex)?;
        let latest_hash = decode_32(&self.latest_record_hash_hex)?;
        let msg = Self::signing_bytes(self.tree_size, &mmr_root, &latest_hash, self.timestamp);

        verify_ml_dsa_65(&pk_bytes, &msg, &sig_bytes, ML_DSA_65_CTX).map_err(|err| match err {
            PqcError::InvalidPublicKeyLength { .. } => EvidenceVerifyError::Crypto(
                "comprimento inválido da chave pública ML-DSA-65".to_string(),
            ),
            PqcError::InvalidPublicKey => {
                EvidenceVerifyError::Crypto("chave pública ML-DSA-65 inválida".to_string())
            }
            PqcError::InvalidSignatureLength { .. } => EvidenceVerifyError::Crypto(
                "comprimento inválido da assinatura ML-DSA-65".to_string(),
            ),
            _ => EvidenceVerifyError::Crypto(
                "assinatura ML-DSA-65 do checkpoint falhou contra a chave fixada".to_string(),
            ),
        })?;
        Ok(msg)
    }

    /// Verifica a atestação de hardware e a assinatura `ML-DSA-65` contra a chave
    /// pública fixada em `trust`, antes da etapa de coassinatura pelas testemunhas.
    pub fn verify_enclave_signature_pinned(
        &self,
        trust: &PinnedEnclaveTrust,
    ) -> Result<Vec<u8>, EvidenceVerifyError> {
        if self.timestamp == 0 {
            return Err(EvidenceVerifyError::Crypto(
                "o carimbo de tempo do checkpoint deve ser estritamente positivo".to_string(),
            ));
        }

        self.attestation.verify(trust)?;
        self.verify_ml_dsa_signature_only(trust)
    }

    /// Versão assíncrona de [`Self::verify_enclave_signature_pinned`], utilizando
    /// [`TeeAttestationEvidence::verify_async`] para verificação Intel TDX DCAP
    /// sem criar runtimes Tokio aninhados.
    pub async fn verify_enclave_signature_pinned_async(
        &self,
        trust: &PinnedEnclaveTrust,
    ) -> Result<(Vec<u8>, Option<TdxAttestationVerification>), EvidenceVerifyError> {
        if self.timestamp == 0 {
            return Err(EvidenceVerifyError::Crypto(
                "o carimbo de tempo do checkpoint deve ser estritamente positivo".to_string(),
            ));
        }

        // arkhe-tee:allow-verify-async: TeeAttestationEvidence::verify_async delega a TdxVerifier::verify_async_with_claim com CollateralPolicy::FailClosedOnStale
        let tdx_ver = self.attestation.verify_async(trust).await?;
        let msg = self.verify_ml_dsa_signature_only(trust)?;
        Ok((msg, tdx_ver))
    }

    fn verify_witness_cosignatures(
        &self,
        msg: &[u8],
        trust: &PinnedEnclaveTrust,
    ) -> Result<(), EvidenceVerifyError> {
        if trust.witness_quorum_threshold == 0 {
            return Err(EvidenceVerifyError::WitnessQuorumFailed(
                "witness_quorum_threshold deve ser >= 1".to_string(),
            ));
        }

        let attestation_digest = self.attestation.digest();
        let witness_msg = WitnessCosignature::signing_bytes(msg, &attestation_digest);

        let mut verified = HashSet::new();
        for cosig in &self.witness_cosignatures {
            let Some(trusted) = trust
                .trusted_witnesses
                .iter()
                .find(|w| w.witness_id == cosig.witness_id)
            else {
                continue;
            };
            if cosig.public_key_hex != trusted.public_key_hex {
                continue;
            }
            let Ok(vk) = decode_ed25519_vk(&trusted.public_key_hex) else {
                continue;
            };
            let Ok(sig) = decode_ed25519_sig(&cosig.signature_hex) else {
                continue;
            };
            if vk.verify(&witness_msg, &sig).is_ok() {
                verified.insert(trusted.witness_id.clone());
            }
        }

        if verified.len() < trust.witness_quorum_threshold {
            return Err(EvidenceVerifyError::WitnessQuorumFailed(format!(
                "quórum de testemunhas insuficiente: {} verificadas < {} exigidas",
                verified.len(),
                trust.witness_quorum_threshold
            )));
        }

        Ok(())
    }

    /// Verificação completa fixada:
    /// 1. Cadeia de atestação de hardware TEE + medição + `report_data`.
    /// 2. Assinatura `ML-DSA-65` contra `trust.pinned_public_key_hex`.
    /// 3. Quórum de testemunhas externas (`>= trust.witness_quorum_threshold`).
    pub fn verify_pinned(&self, trust: &PinnedEnclaveTrust) -> Result<(), EvidenceVerifyError> {
        let msg = self.verify_enclave_signature_pinned(trust)?;
        self.verify_witness_cosignatures(&msg, trust)
    }

    /// Versão assíncrona de [`Self::verify_pinned`], retornando metadados explícitos
    /// da verificação TDX DCAP quando aplicável.
    pub async fn verify_pinned_async(
        &self,
        trust: &PinnedEnclaveTrust,
    ) -> Result<Option<TdxAttestationVerification>, EvidenceVerifyError> {
        let (msg, tdx_ver) = self.verify_enclave_signature_pinned_async(trust).await?;
        self.verify_witness_cosignatures(&msg, trust)?;
        Ok(tdx_ver)
    }
}

/// Recibo imutável emitido pelo serviço evidencial remoto após assinatura no enclave
/// e coassinatura do quórum de testemunhas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidentialReceipt {
    /// Registro anexado com carimbo monotônico do enclave.
    pub record: EvidenceRecord,
    /// Tamanho do MMR após a inserção.
    pub tree_size: u64,
    /// Perfil normativo do acumulador MMR (`AKG-MMR-v2`).
    #[serde(default)]
    pub mmr_profile: String,
    /// Raiz MMR BLAKE3 em hexadecimal.
    pub mmr_root_hex: String,
    /// Digest canônico de 32 bytes da folha inserida no MMR, em hexadecimal.
    #[serde(default)]
    pub leaf_digest_hex: String,
    /// Prova estruturada de inclusão `AKG-MMR-v2`.
    pub inclusion_proof: InclusionProof,
    /// Checkpoint assinado pelo enclave e coassinado pelo quórum de testemunhas.
    pub checkpoint: SignedCheckpoint,
}

/// Verifica uma sequência de [`EvidenceRecord`]s contra um [`SignedCheckpoint`]
/// ancorado e validado via [`PinnedEnclaveTrust`].
pub fn verify_records_against_anchor(
    records: &[EvidenceRecord],
    anchored: &SignedCheckpoint,
    trust: &PinnedEnclaveTrust,
    consistency_proof: Option<&MmrConsistencyProof>,
) -> Result<(), EvidenceVerifyError> {
    anchored.verify_pinned(trust)?;
    EvidenceRecord::verify_slice(records)?;

    let current_size = records.len() as u64;
    if current_size < anchored.tree_size {
        return Err(EvidenceVerifyError::AnchorMismatch(format!(
            "log truncado: tamanho atual {} < tree_size ancorado {}",
            current_size, anchored.tree_size
        )));
    }

    let mut mmr = Blake3Mmr::new();
    for rec in records {
        mmr.push(&rec.mmr_leaf_bytes());
    }

    let anchored_root = decode_32(&anchored.mmr_root_hex)?;
    let prefix_root = mmr.root_at(anchored.tree_size);
    if prefix_root != anchored_root {
        return Err(EvidenceVerifyError::AnchorMismatch(
            "raiz MMR do prefixo diverge do checkpoint ancorado (reescrita detectada)".to_string(),
        ));
    }

    if anchored.tree_size > 0 {
        let anchored_record = &records[(anchored.tree_size - 1) as usize];
        let expected_hash = decode_32(&anchored.latest_record_hash_hex)?;
        if anchored_record.hash != expected_hash {
            return Err(EvidenceVerifyError::AnchorMismatch(
                "hash do registro no tree_size ancorado diverge do checkpoint".to_string(),
            ));
        }
    }

    if let Some(proof) = consistency_proof {
        if proof.old_size != anchored.tree_size || proof.new_size != current_size {
            return Err(EvidenceVerifyError::AnchorMismatch(format!(
                "intervalo da prova de consistência MMR ({} -> {}) diverge dos tamanhos ancorado/atual ({} -> {})",
                proof.old_size, proof.new_size, anchored.tree_size, current_size
            )));
        }
        let current_root = mmr.root();
        if let Err(e) = verify_consistency_proof_checked(&anchored_root, &current_root, proof) {
            return Err(EvidenceVerifyError::AnchorMismatch(format!(
                "prova de consistência MMR falhou entre o checkpoint ancorado e a raiz atual: {e}"
            )));
        }
    }

    Ok(())
}

/// Decodifica uma string hexadecimal de exatamente 32 bytes.
pub fn decode_32(hex_str: &str) -> Result<[u8; 32], EvidenceVerifyError> {
    let bytes = hex::decode(hex_str)
        .map_err(|e| EvidenceVerifyError::Crypto(format!("hexadecimal inválido: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| EvidenceVerifyError::Crypto("esperado digest de 32 bytes".to_string()))
}

fn decode_ed25519_vk(hex_str: &str) -> Result<VerifyingKey, EvidenceVerifyError> {
    let bytes = decode_32(hex_str)?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|e| EvidenceVerifyError::Crypto(format!("chave pública Ed25519 inválida: {e}")))
}

fn decode_ed25519_sig(hex_str: &str) -> Result<Ed25519Signature, EvidenceVerifyError> {
    let bytes = hex::decode(hex_str).map_err(|e| {
        EvidenceVerifyError::Crypto(format!("assinatura hexadecimal inválida: {e}"))
    })?;
    let arr: [u8; 64] = bytes.try_into().map_err(|_| {
        EvidenceVerifyError::Crypto("esperada assinatura Ed25519 de 64 bytes".to_string())
    })?;
    Ok(Ed25519Signature::from_bytes(&arr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_tee::test_fixtures::shared_vectors::{
        tamper_last_16_bytes, valid_amd_sev_snp_vector, valid_intel_tdx_vector,
    };

    fn trust_from_vector(
        platform: TeePlatform,
        pk_bytes: &[u8],
        measurement_hex: String,
        pinned_root_hex: String,
    ) -> PinnedEnclaveTrust {
        PinnedEnclaveTrust {
            expected_platform: platform,
            expected_measurement_hex: measurement_hex,
            attestation_root_public_key_hex: String::new(),
            pinned_public_key_hex: hex::encode(pk_bytes),
            trusted_witnesses: vec![],
            witness_quorum_threshold: 0,
            expected_rtmr_hex: None,
            tdx_pccs_url: None,
            tdx_collateral_cache_dir: None,
            tdx_collateral_ttl_secs: None,
            tdx_offline_cache_only: false,
            require_hardware_tdx_quote: true,
            pinned_vendor_root_certs_der_hex: vec![pinned_root_hex],
        }
    }

    #[test]
    fn shared_vector_verifies_intel_tdx_48_byte_mrtd_and_rejects_tampered_16_byte_suffix() {
        let pk_bytes = [0x21u8; 32];
        let report_data = derive_enclave_report_data(&pk_bytes);
        let vec = valid_intel_tdx_vector(report_data);

        let att = TeeAttestationEvidence {
            schema_version: TEE_ATTESTATION_SCHEMA_VERSION,
            platform: TeePlatform::IntelTdx,
            enclave_measurement_hex: vec.measurement.to_hex(),
            report_data_hex: hex::encode(report_data),
            attestation_chain_sig_hex: String::new(),
            tdx_quote_bytes: None,
            hardware_quote: Some(vec.hardware_quote.clone()),
            issued_at: Some(vec.evaluation_time_unix_secs),
        };
        let trust = trust_from_vector(
            TeePlatform::IntelTdx,
            &pk_bytes,
            vec.measurement.to_hex(),
            vec.pinned_root_cert_der_hex.clone(),
        );
        att.verify(&trust)
            .expect("valid 48-byte Intel TDX hardware quote must verify");

        // Tamper last 16 bytes of MRTD: must fail closed.
        let tampered = tamper_last_16_bytes(&vec.measurement);
        let mut bad_trust = trust.clone();
        bad_trust.expected_measurement_hex = tampered.to_hex();
        let mut bad_att = att.clone();
        bad_att.enclave_measurement_hex = tampered.to_hex();
        assert!(bad_att.verify(&bad_trust).is_err());

        // Synthetic stub (no hardware quote): must fail closed.
        let mut stub = att.clone();
        stub.hardware_quote = None;
        assert!(stub.verify(&trust).is_err());
    }

    #[test]
    fn shared_vector_verifies_amd_sev_snp_48_byte_measurement_and_rejects_tampered_suffix() {
        let pk_bytes = [0x33u8; 32];
        let report_data = derive_enclave_report_data(&pk_bytes);
        let vec = valid_amd_sev_snp_vector(report_data);

        let att = TeeAttestationEvidence {
            schema_version: TEE_ATTESTATION_SCHEMA_VERSION,
            platform: TeePlatform::AmdSevSnp,
            enclave_measurement_hex: vec.measurement.to_hex(),
            report_data_hex: hex::encode(report_data),
            attestation_chain_sig_hex: String::new(),
            tdx_quote_bytes: None,
            hardware_quote: Some(vec.hardware_quote.clone()),
            issued_at: Some(vec.evaluation_time_unix_secs),
        };
        let trust = trust_from_vector(
            TeePlatform::AmdSevSnp,
            &pk_bytes,
            vec.measurement.to_hex(),
            vec.pinned_root_cert_der_hex.clone(),
        );
        att.verify(&trust)
            .expect("valid 48-byte AMD SEV-SNP hardware quote must verify");

        let tampered = tamper_last_16_bytes(&vec.measurement);
        let mut bad_trust = trust.clone();
        bad_trust.expected_measurement_hex = tampered.to_hex();
        let mut bad_att = att.clone();
        bad_att.enclave_measurement_hex = tampered.to_hex();
        assert!(bad_att.verify(&bad_trust).is_err());
    }
}
