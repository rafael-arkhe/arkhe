//! Tipos de protocolo, registros encadeados, atestação de hardware TEE,
//! verificação de checkpoint com chave fixada e quórum de testemunhas.

use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;

use arkhe_core::hash::blake3_hash;
use arkhe_core::ArkheHash;
use arkhe_pqc_core::{verify_ml_dsa_65, PqcError};
use arkhe_tee::{
    parse_tdx_quote, CollateralPolicy, CollateralSource, CollateralValidity, QuoteVerification,
    TdxVerifier, DEFAULT_COLLATERAL_TTL,
};
use ed25519_dalek::{Signature as Ed25519Signature, Verifier as Ed25519Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::mmr::{
    record_leaf_digest, verify_consistency_proof_checked, verify_inclusion_proof_checked,
    Blake3Mmr, InclusionProof, MmrConsistencyProof, BLAKE3_LEN, PROFILE_ID,
};

/// Sentinela de zeros usada como `prev_hash` do primeiro registro da cadeia.
pub const GENESIS_HASH: ArkheHash = [0u8; 32];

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
    pub prev_hash: ArkheHash,
    /// Hash de catálogo FI-011/FI-017: `BLAKE3(prev_hash || len(payload) || payload)`.
    pub hash: ArkheHash,
    /// Hash aditivo com separação de domínio cobrindo `index`, `timestamp`, `prev_hash` e `payload`.
    pub record_hash: ArkheHash,
}

impl EvidenceRecord {
    /// Constrói um [`EvidenceRecord`] com `hash` e `record_hash` calculados.
    pub fn build(index: u64, payload: Vec<u8>, timestamp: u64, prev_hash: ArkheHash) -> Self {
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

    /// Verifica a integridade completa de uma fatia de [`EvidenceRecord`]s
    /// (encadeamento, hash de catálogo, `record_hash` e monotonicidade dos carimbos).
    pub fn verify_slice(records: &[EvidenceRecord]) -> Result<(), ChainError> {
        let mut expected_prev = GENESIS_HASH;
        let mut prev_ts: Option<u64> = None;
        for (pos, rec) in records.iter().enumerate() {
            let idx = pos as u64;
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
            if Self::compute_hash(&rec.prev_hash, &rec.payload) != rec.hash {
                return Err(ChainError::HashMismatch { index: idx });
            }
            if Self::compute_record_hash(rec.index, rec.timestamp, &rec.prev_hash, &rec.payload)
                != rec.record_hash
            {
                return Err(ChainError::RecordHashMismatch { index: idx });
            }
            expected_prev = rec.hash;
            prev_ts = Some(rec.timestamp);
        }
        Ok(())
    }

    /// Fórmula FI-011/FI-017: `BLAKE3(prev_hash || len(payload) || payload)`.
    pub fn compute_hash(prev_hash: &ArkheHash, payload: &[u8]) -> ArkheHash {
        let mut buf = Vec::with_capacity(32 + 8 + payload.len());
        buf.extend_from_slice(prev_hash);
        buf.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        buf.extend_from_slice(payload);
        blake3_hash(&buf)
    }

    /// Fórmula aditiva: `BLAKE3(domain || index || timestamp || prev_hash || len(payload) || payload)`.
    pub fn compute_record_hash(
        index: u64,
        timestamp: u64,
        prev_hash: &ArkheHash,
        payload: &[u8],
    ) -> ArkheHash {
        let mut buf = Vec::with_capacity(RECORD_HASH_DOMAIN.len() + 8 + 8 + 32 + 8 + payload.len());
        buf.extend_from_slice(RECORD_HASH_DOMAIN);
        buf.extend_from_slice(&index.to_be_bytes());
        buf.extend_from_slice(&timestamp.to_be_bytes());
        buf.extend_from_slice(prev_hash);
        buf.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        buf.extend_from_slice(payload);
        blake3_hash(&buf)
    }
}

/// Erros retornados pelo cliente evidencial remoto e verificadores de checkpoint.
#[derive(Debug, thiserror::Error)]
pub enum EvidenceClientError {
    /// Serviço evidencial remoto inacessível ou desconectado.
    #[error("serviço evidencial indisponível: {0}")]
    Unavailable(String),
    /// Serviço evidencial rejeitou a operação.
    #[error("serviço evidencial rejeitou a requisição: {0}")]
    Rejected(String),
    /// Erro de E/S.
    #[error("erro de E/S no cliente evidencial: {0}")]
    Io(String),
    /// Erro de serialização.
    #[error("erro de serialização: {0}")]
    Serialization(String),
    /// Erro criptográfico ou chave pública não fixada.
    #[error("erro criptográfico: {0}")]
    Crypto(String),
    /// Divergência contra a âncora externa ou quórum de testemunhas.
    #[error("falha na verificação da âncora: {0}")]
    AnchorMismatch(String),
    /// Falha na verificação da cadeia de atestação de hardware TEE.
    #[error("falha na atestação de hardware TEE: {0}")]
    AttestationFailed(String),
    /// Quórum mínimo de testemunhas não atingido ou coassinatura inválida.
    #[error("falha no quórum de testemunhas: {0}")]
    WitnessQuorumFailed(String),
    /// Identidade SPIFFE divergente ou ausente no certificado mTLS.
    #[error("divergência de identidade SPIFFE: {0}")]
    SpiffeIdentityMismatch(String),
    /// Tempo limite de conexão ou RPC excedido.
    #[error("tempo limite excedido na comunicação evidencial: {0}")]
    Timeout(String),
    /// Falha de integridade na cadeia de registros.
    #[error("falha na verificação da cadeia de evidências: {0}")]
    Chain(#[from] ChainError),
}

/// Plataforma de hardware TEE ou HSM que custodía a chave `ML-DSA-65` não exportável.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TeePlatform {
    /// AWS Nitro Enclaves.
    AwsNitroEnclave,
    /// Intel Trust Domain Extensions (TDX).
    IntelTdx,
    /// HSM / KMS dedicado.
    HsmKms,
    /// Ambiente simulado apenas para desenvolvimento local e testes.
    Simulated,
}

impl TeePlatform {
    /// Etiqueta canônica de domínio usada na atestação.
    pub fn domain_tag(&self) -> &'static [u8] {
        match self {
            TeePlatform::AwsNitroEnclave => b"aws-nitro-enclave",
            TeePlatform::IntelTdx => b"intel-tdx",
            TeePlatform::HsmKms => b"hsm-kms",
            TeePlatform::Simulated => b"simulated-tee",
        }
    }
}

/// Deriva o `report_data` de 64 bytes vinculando a chave pública `ML-DSA-65`:
/// `BLAKE3("ARKHE-TEE" || pk_bytes)` preenchido com zeros até 64 bytes.
pub fn derive_enclave_report_data(public_key_bytes: &[u8]) -> [u8; 64] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(REPORT_DATA_DOMAIN);
    hasher.update(public_key_bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(digest.as_bytes());
    out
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

/// Evidência de atestação remota de hardware vinculando medição do enclave (`MRTD`/`PCR0`)
/// e a chave pública `ML-DSA-65` via `report_data`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeeAttestationEvidence {
    /// Plataforma de hardware TEE/HSM.
    pub platform: TeePlatform,
    /// Medição do enclave em hexadecimal (`MRTD` ou `PCR0`).
    pub enclave_measurement_hex: String,
    /// `report_data` de 64 bytes em hexadecimal vinculando a chave pública `ML-DSA-65`.
    pub report_data_hex: String,
    /// Assinatura da cadeia de atestação de hardware em hexadecimal.
    pub attestation_chain_sig_hex: String,
    /// Bytes brutos da quote Intel TDX DCAP v4/v5 gerada pelo hardware.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx_quote_bytes: Option<Vec<u8>>,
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

    /// Valida plataforma, medição, vínculo de `report_data` e pré-parse da quote TDX.
    fn validate_common_and_parse_tdx(
        &self,
        trust: &PinnedEnclaveTrust,
    ) -> Result<(Vec<u8>, Option<&[u8]>), EvidenceClientError> {
        if self.platform != trust.expected_platform {
            return Err(EvidenceClientError::AttestationFailed(format!(
                "plataforma TEE divergente: esperado {:?}, obtido {:?}",
                trust.expected_platform, self.platform
            )));
        }
        if !self
            .enclave_measurement_hex
            .eq_ignore_ascii_case(&trust.expected_measurement_hex)
        {
            return Err(EvidenceClientError::AttestationFailed(
                "medição do enclave (MRTD/PCR0) não corresponde à medição fixada".to_string(),
            ));
        }

        let pinned_pk_bytes = hex::decode(&trust.pinned_public_key_hex).map_err(|e| {
            EvidenceClientError::AttestationFailed(format!("chave pública fixada inválida: {e}"))
        })?;
        let expected_report_data = hex::encode(derive_enclave_report_data(&pinned_pk_bytes));
        if !self
            .report_data_hex
            .eq_ignore_ascii_case(&expected_report_data)
        {
            return Err(EvidenceClientError::AttestationFailed(
                "report_data da atestação não vincula a chave pública ML-DSA-65 fixada".to_string(),
            ));
        }

        if let Some(raw_quote) = self.tdx_quote_bytes.as_deref() {
            let meta = parse_tdx_quote(raw_quote).map_err(|e| {
                EvidenceClientError::AttestationFailed(format!(
                    "falha ao analisar quote Intel TDX DCAP: {e}"
                ))
            })?;
            if !meta
                .mr_td_hex()
                .eq_ignore_ascii_case(&trust.expected_measurement_hex)
            {
                return Err(EvidenceClientError::AttestationFailed(format!(
                    "MRTD da quote TDX ({}) diverge da medição fixada ({})",
                    meta.mr_td_hex(),
                    trust.expected_measurement_hex
                )));
            }
            if let Some(expected_rtmrs) = &trust.expected_rtmr_hex {
                for (idx, expected_rtmr) in expected_rtmrs.iter().enumerate() {
                    if expected_rtmr.is_empty() {
                        continue;
                    }
                    let observed = meta.rtmr(idx as u32).ok_or_else(|| {
                        EvidenceClientError::AttestationFailed(format!(
                            "índice RTMR inválido na política fixada: {idx}"
                        ))
                    })?;
                    if !observed.to_hex().eq_ignore_ascii_case(expected_rtmr) {
                        return Err(EvidenceClientError::AttestationFailed(format!(
                            "RTMR{idx} da quote TDX ({}) diverge do valor fixado ({expected_rtmr})",
                            observed.to_hex()
                        )));
                    }
                }
            }
            if !meta.report_data_matches(&pinned_pk_bytes) {
                return Err(EvidenceClientError::AttestationFailed(
                    "report_data interno da quote TDX não vincula a chave pública ML-DSA-65 fixada"
                        .to_string(),
                ));
            }
            return Ok((pinned_pk_bytes, Some(raw_quote)));
        }

        // Em produção (`not(debug_assertions)`) ou quando `require_hardware_tdx_quote` está ativo,
        // Intel TDX jamais pode aceitar atestação sem quote DCAP de hardware.
        if self.platform == TeePlatform::IntelTdx
            && (trust.require_hardware_tdx_quote || !cfg!(debug_assertions))
        {
            return Err(EvidenceClientError::AttestationFailed(
                "atestação Intel TDX exige bytes brutos da quote DCAP (`tdx_quote_bytes`)"
                    .to_string(),
            ));
        }

        Ok((pinned_pk_bytes, None))
    }

    fn verify_synthetic_chain(
        &self,
        trust: &PinnedEnclaveTrust,
    ) -> Result<(), EvidenceClientError> {
        let root_vk = decode_ed25519_vk(&trust.attestation_root_public_key_hex).map_err(|e| {
            EvidenceClientError::AttestationFailed(format!("chave raiz de atestação inválida: {e}"))
        })?;
        let sig = decode_ed25519_sig(&self.attestation_chain_sig_hex).map_err(|e| {
            EvidenceClientError::AttestationFailed(format!("assinatura de atestação inválida: {e}"))
        })?;

        let msg = Self::signing_bytes(
            self.platform,
            &self.enclave_measurement_hex,
            &self.report_data_hex,
        );
        root_vk.verify(&msg, &sig).map_err(|_| {
            EvidenceClientError::AttestationFailed(
                "falha na verificação da assinatura da cadeia de atestação de hardware".to_string(),
            )
        })
    }

    /// Verifica de forma assíncrona a quote Intel TDX DCAP usando [`arkhe_tee::TdxVerifier`]
    /// com [`CollateralPolicy::FailClosedOnStale`], retornando metadados explícitos de
    /// degradação de cache quando aplicável.
    pub async fn verify_async(
        &self,
        trust: &PinnedEnclaveTrust,
    ) -> Result<Option<TdxAttestationVerification>, EvidenceClientError> {
        let (pinned_pk_bytes, raw_quote_opt) = self.validate_common_and_parse_tdx(trust)?;
        if let Some(raw_quote) = raw_quote_opt {
            let verifier = Self::build_tdx_verifier(trust);
            let qv = verifier
                .verify_async_with_claim(raw_quote, &pinned_pk_bytes)
                .await
                .map_err(|e| {
                    EvidenceClientError::AttestationFailed(format!(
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
        self.verify_synthetic_chain(trust)?;
        Ok(None)
    }

    /// Verifica a cadeia de atestação contra [`PinnedEnclaveTrust`] e confirma o
    /// vínculo do `report_data` com a chave pública `ML-DSA-65` fixada.
    ///
    /// Quando `tdx_quote_bytes` está presente, delega à verificação síncrona de
    /// [`arkhe_tee::TdxVerifier`] com [`CollateralPolicy::FailClosedOnStale`].
    /// Em contextos assíncronos Tokio, prefira [`Self::verify_async`].
    pub fn verify(&self, trust: &PinnedEnclaveTrust) -> Result<(), EvidenceClientError> {
        let (pinned_pk_bytes, raw_quote_opt) = self.validate_common_and_parse_tdx(trust)?;
        if let Some(raw_quote) = raw_quote_opt {
            let verifier = Self::build_tdx_verifier(trust);
            verifier
                .verify_with_claim(raw_quote, &pinned_pk_bytes)
                .map_err(|e| {
                    EvidenceClientError::AttestationFailed(format!(
                        "verificação DCAP TDX falhou (CollateralPolicy::FailClosedOnStale): {e}"
                    ))
                })?;
            return Ok(());
        }
        self.verify_synthetic_chain(trust)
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
        latest_record_hash: &ArkheHash,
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
    ) -> Result<Vec<u8>, EvidenceClientError> {
        if self.public_key_hex != trust.pinned_public_key_hex {
            return Err(EvidenceClientError::Crypto(
                "public_key_hex do checkpoint não corresponde à chave ML-DSA-65 fixada".to_string(),
            ));
        }

        let pk_bytes = hex::decode(&trust.pinned_public_key_hex).map_err(|e| {
            EvidenceClientError::Crypto(format!("chave pública fixada inválida: {e}"))
        })?;
        let sig_bytes = hex::decode(&self.signature_hex).map_err(|e| {
            EvidenceClientError::Crypto(format!("assinatura hexadecimal inválida: {e}"))
        })?;

        let mmr_root = decode_32(&self.mmr_root_hex)?;
        let latest_hash = decode_32(&self.latest_record_hash_hex)?;
        let msg = Self::signing_bytes(self.tree_size, &mmr_root, &latest_hash, self.timestamp);

        verify_ml_dsa_65(&pk_bytes, &msg, &sig_bytes, ML_DSA_65_CTX).map_err(|err| match err {
            PqcError::InvalidPublicKeyLength { .. } => EvidenceClientError::Crypto(
                "comprimento inválido da chave pública ML-DSA-65".to_string(),
            ),
            PqcError::InvalidPublicKey => {
                EvidenceClientError::Crypto("chave pública ML-DSA-65 inválida".to_string())
            }
            PqcError::InvalidSignatureLength { .. } => EvidenceClientError::Crypto(
                "comprimento inválido da assinatura ML-DSA-65".to_string(),
            ),
            _ => EvidenceClientError::Crypto(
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
    ) -> Result<Vec<u8>, EvidenceClientError> {
        if self.timestamp == 0 {
            return Err(EvidenceClientError::Crypto(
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
    ) -> Result<(Vec<u8>, Option<TdxAttestationVerification>), EvidenceClientError> {
        if self.timestamp == 0 {
            return Err(EvidenceClientError::Crypto(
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
    ) -> Result<(), EvidenceClientError> {
        if trust.witness_quorum_threshold == 0 {
            return Err(EvidenceClientError::WitnessQuorumFailed(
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
            return Err(EvidenceClientError::WitnessQuorumFailed(format!(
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
    pub fn verify_pinned(&self, trust: &PinnedEnclaveTrust) -> Result<(), EvidenceClientError> {
        let msg = self.verify_enclave_signature_pinned(trust)?;
        self.verify_witness_cosignatures(&msg, trust)
    }

    /// Versão assíncrona de [`Self::verify_pinned`], retornando metadados explícitos
    /// da verificação TDX DCAP quando aplicável.
    pub async fn verify_pinned_async(
        &self,
        trust: &PinnedEnclaveTrust,
    ) -> Result<Option<TdxAttestationVerification>, EvidenceClientError> {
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
    pub mmr_profile: String,
    /// Raiz MMR BLAKE3 em hexadecimal.
    pub mmr_root_hex: String,
    /// Digest canônico de 32 bytes da folha inserida no MMR, em hexadecimal.
    pub leaf_digest_hex: String,
    /// Prova estruturada de inclusão `AKG-MMR-v2`.
    pub inclusion_proof: InclusionProof,
    /// Checkpoint assinado pelo enclave e coassinado pelo quórum de testemunhas.
    pub checkpoint: SignedCheckpoint,
}

impl EvidentialReceipt {
    /// Verifica a integridade estrutural e a prova de inclusão `AKG-MMR-v2` do recibo
    /// contra o checkpoint embutido (sem revalidar assinaturas do enclave/quórum).
    ///
    /// Valida:
    /// 1. Carimbo de tempo estritamente positivo (`record.timestamp > 0`).
    /// 2. Igualdade em tempo constante de `record.hash` e `record.record_hash`.
    /// 3. Consistência entre o recibo, o checkpoint e a prova de inclusão (`tree_size`,
    ///    `mmr_root_hex`, `mmr_profile`, `leaf_digest_hex`, `index < tree_size`,
    ///    `leaf_index`, `total_leaves`).
    /// 4. Quando o registro é a última folha do checkpoint (`index + 1 == tree_size`),
    ///    confirma que `record.hash` corresponde a `checkpoint.latest_record_hash_hex`,
    ///    mantendo compatibilidade com lotes de group-commit (`index + 1 < tree_size`).
    /// 5. Verificação criptográfica da prova de inclusão `AKG-MMR-v2` via
    ///    [`verify_inclusion_proof_checked`].
    pub fn verify_inclusion(&self) -> Result<(), EvidenceClientError> {
        if self.record.timestamp == 0 {
            return Err(EvidenceClientError::Crypto(
                "enclave retornou carimbo de tempo nulo no registro".to_string(),
            ));
        }

        let expected_hash =
            EvidenceRecord::compute_hash(&self.record.prev_hash, &self.record.payload);
        if !bool::from(expected_hash.ct_eq(&self.record.hash)) {
            return Err(EvidenceClientError::Crypto(
                "hash de catálogo do registro diverge do valor recomputado".to_string(),
            ));
        }

        let expected_record_hash = EvidenceRecord::compute_record_hash(
            self.record.index,
            self.record.timestamp,
            &self.record.prev_hash,
            &self.record.payload,
        );
        if !bool::from(expected_record_hash.ct_eq(&self.record.record_hash)) {
            return Err(EvidenceClientError::Crypto(
                "record_hash do registro diverge do valor recomputado".to_string(),
            ));
        }

        if self.mmr_profile != PROFILE_ID {
            return Err(EvidenceClientError::Crypto(format!(
                "perfil MMR do recibo inválido: esperado `{PROFILE_ID}`, obtido `{}`",
                self.mmr_profile
            )));
        }

        if self.tree_size != self.checkpoint.tree_size {
            return Err(EvidenceClientError::Crypto(format!(
                "tree_size do recibo ({}) diverge do checkpoint ({})",
                self.tree_size, self.checkpoint.tree_size
            )));
        }

        if self.mmr_root_hex != self.checkpoint.mmr_root_hex {
            return Err(EvidenceClientError::Crypto(
                "mmr_root_hex do recibo diverge do checkpoint".to_string(),
            ));
        }

        if self.record.index >= self.checkpoint.tree_size {
            return Err(EvidenceClientError::Crypto(format!(
                "índice do registro ({}) fora dos limites do checkpoint (tree_size {})",
                self.record.index, self.checkpoint.tree_size
            )));
        }

        if self.inclusion_proof.leaf_index != self.record.index {
            return Err(EvidenceClientError::Crypto(format!(
                "leaf_index da prova de inclusão ({}) diverge do índice do registro ({})",
                self.inclusion_proof.leaf_index, self.record.index
            )));
        }

        if self.inclusion_proof.total_leaves != self.checkpoint.tree_size {
            return Err(EvidenceClientError::Crypto(format!(
                "total_leaves da prova de inclusão ({}) diverge do tree_size do checkpoint ({})",
                self.inclusion_proof.total_leaves, self.checkpoint.tree_size
            )));
        }

        if self.record.index.checked_add(1) == Some(self.checkpoint.tree_size) {
            let expected_latest_hex = hex::encode(self.record.hash);
            if !bool::from(
                expected_latest_hex
                    .as_bytes()
                    .ct_eq(self.checkpoint.latest_record_hash_hex.as_bytes()),
            ) {
                return Err(EvidenceClientError::Crypto(
                    "hash do último registro diverge de checkpoint.latest_record_hash_hex"
                        .to_string(),
                ));
            }
        }

        let leaf_digest = record_leaf_digest(&self.record.mmr_leaf_bytes());
        let expected_leaf_hex = hex::encode(leaf_digest);
        if !bool::from(
            expected_leaf_hex
                .as_bytes()
                .ct_eq(self.leaf_digest_hex.as_bytes()),
        ) {
            return Err(EvidenceClientError::Crypto(
                "leaf_digest_hex do recibo diverge do digest canônico da folha".to_string(),
            ));
        }

        let expected_root = decode_32(&self.checkpoint.mmr_root_hex)?;
        verify_inclusion_proof_checked(&leaf_digest, &self.inclusion_proof, &expected_root)
            .map_err(|e| {
                EvidenceClientError::Crypto(format!(
                    "prova de inclusão AKG-MMR-v2 inválida no recibo: {e}"
                ))
            })?;

        Ok(())
    }

    /// Verifica integralmente o recibo contra o `expected_payload` submetido e a
    /// política de confiança fixada [`PinnedEnclaveTrust`].
    pub fn verify(
        &self,
        expected_payload: &[u8],
        trust: &PinnedEnclaveTrust,
    ) -> Result<(), EvidenceClientError> {
        self.checkpoint.verify_pinned(trust)?;

        if self.record.timestamp == 0 {
            return Err(EvidenceClientError::Crypto(
                "enclave retornou carimbo de tempo nulo no registro".to_string(),
            ));
        }

        if !bool::from(self.record.payload.as_slice().ct_eq(expected_payload)) {
            return Err(EvidenceClientError::Crypto(
                "payload retornado no recibo diverge do payload submetido".to_string(),
            ));
        }

        self.verify_inclusion()
    }
}

/// Requisição RPC enviada pelo cliente mTLS ao serviço evidencial remoto.
#[derive(Debug, Serialize, Deserialize)]
pub enum DaemonRequest {
    /// Anexa `payload` recebendo carimbo monotônico emitido pelo enclave TEE.
    Append {
        /// Bytes opacos a registrar.
        payload: Vec<u8>,
    },
    /// Consulta a quantidade de registros.
    Len,
    /// Consulta um registro pelo índice.
    RecordAt {
        /// Índice do registro.
        index: u64,
    },
    /// Retorna todos os registros.
    AllRecords,
    /// Retorna o último hash da cadeia.
    LatestHash,
    /// Retorna o último checkpoint assinado e coassinado.
    LatestCheckpoint,
    /// Gera prova de consistência MMR entre `first_size` e `second_size`.
    ConsistencyProof {
        /// Tamanho anterior da árvore.
        first_size: u64,
        /// Tamanho posterior da árvore.
        second_size: u64,
    },
    /// Retorna a chave pública `ML-DSA-65` do enclave.
    PublicKeyHex,
}

/// Resposta RPC emitida pelo serviço evidencial remoto.
#[derive(Debug, Serialize, Deserialize)]
pub enum DaemonResponse {
    /// Recibo de anexação confirmado pelo enclave e pelo quórum de testemunhas.
    Receipt(Box<EvidentialReceipt>),
    /// Quantidade de registros.
    Len(usize),
    /// Registro opcional por índice.
    Record(Option<EvidenceRecord>),
    /// Lista completa de registros.
    Records(Vec<EvidenceRecord>),
    /// Hash em hexadecimal.
    Hash(String),
    /// Último checkpoint opcional.
    Checkpoint(Option<SignedCheckpoint>),
    /// Prova de consistência MMR.
    ConsistencyProof(MmrConsistencyProof),
    /// Chave pública `ML-DSA-65` em hexadecimal.
    PublicKeyHex(String),
    /// Erro de execução no serviço.
    Err(String),
}

/// Verifica uma sequência de [`EvidenceRecord`]s contra um [`SignedCheckpoint`]
/// ancorado e validado via [`PinnedEnclaveTrust`].
pub fn verify_records_against_anchor(
    records: &[EvidenceRecord],
    anchored: &SignedCheckpoint,
    trust: &PinnedEnclaveTrust,
    consistency_proof: Option<&MmrConsistencyProof>,
) -> Result<(), EvidenceClientError> {
    anchored.verify_pinned(trust)?;
    EvidenceRecord::verify_slice(records)?;

    let current_size = records.len() as u64;
    if current_size < anchored.tree_size {
        return Err(EvidenceClientError::AnchorMismatch(format!(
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
        return Err(EvidenceClientError::AnchorMismatch(
            "raiz MMR do prefixo diverge do checkpoint ancorado (reescrita detectada)".to_string(),
        ));
    }

    if anchored.tree_size > 0 {
        let anchored_record = &records[(anchored.tree_size - 1) as usize];
        let expected_hash = decode_32(&anchored.latest_record_hash_hex)?;
        if anchored_record.hash != expected_hash {
            return Err(EvidenceClientError::AnchorMismatch(
                "hash do registro no tree_size ancorado diverge do checkpoint".to_string(),
            ));
        }
    }

    if let Some(proof) = consistency_proof {
        if proof.old_size != anchored.tree_size || proof.new_size != current_size {
            return Err(EvidenceClientError::AnchorMismatch(format!(
                "intervalo da prova de consistência MMR ({} -> {}) diverge dos tamanhos ancorado/atual ({} -> {})",
                proof.old_size, proof.new_size, anchored.tree_size, current_size
            )));
        }
        let current_root = mmr.root();
        if let Err(e) = verify_consistency_proof_checked(&anchored_root, &current_root, proof) {
            return Err(EvidenceClientError::AnchorMismatch(format!(
                "prova de consistência MMR falhou entre o checkpoint ancorado e a raiz atual: {e}"
            )));
        }
    }

    Ok(())
}

/// Decodifica uma string hexadecimal de exatamente 32 bytes.
pub fn decode_32(hex_str: &str) -> Result<[u8; 32], EvidenceClientError> {
    let bytes = hex::decode(hex_str)
        .map_err(|e| EvidenceClientError::Crypto(format!("hexadecimal inválido: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| EvidenceClientError::Crypto("esperado digest de 32 bytes".to_string()))
}

fn decode_ed25519_vk(hex_str: &str) -> Result<VerifyingKey, EvidenceClientError> {
    let bytes = decode_32(hex_str)?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|e| EvidenceClientError::Crypto(format!("chave pública Ed25519 inválida: {e}")))
}

fn decode_ed25519_sig(hex_str: &str) -> Result<Ed25519Signature, EvidenceClientError> {
    let bytes = hex::decode(hex_str).map_err(|e| {
        EvidenceClientError::Crypto(format!("assinatura hexadecimal inválida: {e}"))
    })?;
    let arr: [u8; 64] = bytes.try_into().map_err(|_| {
        EvidenceClientError::Crypto("esperada assinatura Ed25519 de 64 bytes".to_string())
    })?;
    Ok(Ed25519Signature::from_bytes(&arr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::EvidentialClient;
    use crate::simulator::LocalDevSimulatorClient;

    #[tokio::test]
    async fn receipt_verify_accepts_valid_and_rejects_every_tampered_field() {
        let sim = LocalDevSimulatorClient::new();
        let trust = sim.pinned_trust().clone();
        let payload = b"intent-payload-canonical-v1".to_vec();
        let valid = sim.append(payload.clone()).await.expect("append 1");
        valid.verify(&payload, &trust).expect("valid receipt");

        // 1. Payload divergente do submetido
        assert!(matches!(
            valid.verify(b"other-payload", &trust),
            Err(EvidenceClientError::Crypto(_))
        ));

        // 2. Mutação em record.payload
        let mut tampered = valid.clone();
        tampered.record.payload.push(0xFF);
        assert!(matches!(
            tampered.verify(&tampered.record.payload, &trust),
            Err(EvidenceClientError::Crypto(_))
        ));

        // 3. Mutação em record.hash
        let mut tampered = valid.clone();
        tampered.record.hash[0] ^= 0x01;
        assert!(matches!(
            tampered.verify(&payload, &trust),
            Err(EvidenceClientError::Crypto(_))
        ));

        // 4. Mutação em record.record_hash
        let mut tampered = valid.clone();
        tampered.record.record_hash[0] ^= 0x01;
        assert!(matches!(
            tampered.verify(&payload, &trust),
            Err(EvidenceClientError::Crypto(_))
        ));

        // 5. Mutação em tree_size
        let mut tampered = valid.clone();
        tampered.tree_size += 1;
        assert!(matches!(
            tampered.verify(&payload, &trust),
            Err(EvidenceClientError::Crypto(_))
        ));

        // 6. Mutação em mmr_root_hex
        let mut tampered = valid.clone();
        tampered.mmr_root_hex = hex::encode([0xAAu8; 32]);
        assert!(matches!(
            tampered.verify(&payload, &trust),
            Err(EvidenceClientError::Crypto(_))
        ));

        // 7. Mutação em mmr_profile
        let mut tampered = valid.clone();
        tampered.mmr_profile = "AKG-MMR-v1".to_string();
        assert!(matches!(
            tampered.verify(&payload, &trust),
            Err(EvidenceClientError::Crypto(_))
        ));

        // 8. Mutação em leaf_digest_hex
        let mut tampered = valid.clone();
        tampered.leaf_digest_hex = hex::encode([0xBBu8; 32]);
        assert!(matches!(
            tampered.verify(&payload, &trust),
            Err(EvidenceClientError::Crypto(_))
        ));

        // 9. Mutação em inclusion_proof
        let mut tampered = valid.clone();
        tampered.inclusion_proof.leaf_index = 99;
        assert!(matches!(
            tampered.verify(&payload, &trust),
            Err(EvidenceClientError::Crypto(_))
        ));

        // 10. Registro forjado autoconsistente pareado com checkpoint reaproveitado
        let second_payload = b"second-valid-payload".to_vec();
        let second = sim.append(second_payload.clone()).await.expect("append 2");
        let forged_record = EvidenceRecord::build(
            second.record.index,
            b"forged-payload".to_vec(),
            second.record.timestamp,
            second.record.prev_hash,
        );
        let mut replayed = second.clone();
        replayed.record = forged_record;
        replayed.leaf_digest_hex =
            hex::encode(record_leaf_digest(&replayed.record.mmr_leaf_bytes()));
        assert!(matches!(
            replayed.verify_inclusion(),
            Err(EvidenceClientError::Crypto(_))
        ));
    }
}
