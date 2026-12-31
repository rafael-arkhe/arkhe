//! Verificação criptográfica de atestações empíricas de avaliadores externos e cache anti-replay.
//!
//! Garante que a Camada 3 (Lean 4) e a Camada 4 (TEE) operem exclusivamente sobre métricas
//! medidas por um avaliador externo com chave pública `ML-DSA-65` (NIST FIPS 204 via
//! `arkhe-pqc-core`) fixada no daemon ou por um dry-run isolado gerenciado pelo próprio
//! daemon em `arkhe-agent-vm`.
//!
//! Os payloads assinados utilizam exclusivamente representação determinística em ponto fixo
//! ([`MicroUnit`] × 10⁶) e serialização JSON canônica RFC 8785 (`serde_jcs`), eliminando
//! qualquer serialização de `f64::to_le_bytes()` ou `f64::to_bits()`.

use std::collections::HashMap;
use std::sync::Mutex;

use arkhe_core::canonical_receipt::{CanonicalReceiptPayload, MicroUnit};
use arkhe_pqc_core::{
    verify_ml_dsa_65, MlDsa65PrivateKey, MlDsa65PublicKey, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::cognition::{MeasuredMetrics, ProposedToolCall};
use crate::error::DaemonError;

const INTENT_HASH_DOMAIN: &[u8] = b"arkhe-agi-daemon:intent:v1:";
const TOOL_ARGS_HASH_DOMAIN: &[u8] = b"arkhe-agi-daemon:tool-args:v1:";
const PAYLOAD_DIGEST_DOMAIN: &[u8] = b"arkhe-agi-daemon:payload-digest:v1:";
const ATTESTATION_DIGEST_DOMAIN: &[u8] = b"arkhe-agi-daemon:attestation-digest:v2:";

/// Contexto FIPS 204 (ML-DSA-65) canônico para atestações de métricas do `arkhe-agi-daemon`.
pub const ATTESTATION_FIPS204_CONTEXT: &[u8] = b"arkhe-agi-daemon-attestation-v2";

/// Digest canônico que vincula exatamente o texto da intenção e os argumentos de cada ferramenta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalPayloadDigest {
    /// Hash BLAKE3 hexadecimal do texto canônico da intenção.
    pub intent_hash: String,
    /// Hashes BLAKE3 hexadecimais de cada chamada de ferramenta (nome, recurso e argumentos JSON).
    pub tool_arguments_hashes: Vec<String>,
    /// Digest BLAKE3 hexadecimal agregado cobrindo `intent_hash` e todos os `tool_arguments_hashes`.
    pub payload_digest: String,
}

/// Calcula o hash canônico BLAKE3 hexadecimal de uma intenção textual.
pub fn compute_intent_hash(intent: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(INTENT_HASH_DOMAIN);
    hasher.update(intent.trim().as_bytes());
    hex::encode(hasher.finalize().as_bytes())
}

/// Calcula o hash canônico BLAKE3 hexadecimal de uma chamada de ferramenta (nome, recurso e argumentos).
pub fn compute_tool_arguments_hash(tool: &ProposedToolCall) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(TOOL_ARGS_HASH_DOMAIN);
    update_len_prefixed(&mut hasher, tool.name.as_bytes());
    update_len_prefixed(&mut hasher, tool.resource.as_bytes());
    update_len_prefixed(&mut hasher, tool.arguments_json.as_bytes());
    hex::encode(hasher.finalize().as_bytes())
}

/// Calcula o [`CanonicalPayloadDigest`] vinculando intenção e ferramentas solicitadas na ordem exata.
pub fn compute_canonical_payload_digest(
    intent: &str,
    tools: &[ProposedToolCall],
) -> CanonicalPayloadDigest {
    let intent_hash = compute_intent_hash(intent);
    let tool_arguments_hashes: Vec<String> =
        tools.iter().map(compute_tool_arguments_hash).collect();

    let mut hasher = blake3::Hasher::new();
    hasher.update(PAYLOAD_DIGEST_DOMAIN);
    update_len_prefixed(&mut hasher, intent_hash.as_bytes());
    hasher.update(&(tool_arguments_hashes.len() as u64).to_le_bytes());
    for h in &tool_arguments_hashes {
        update_len_prefixed(&mut hasher, h.as_bytes());
    }
    let payload_digest = hex::encode(hasher.finalize().as_bytes());

    CanonicalPayloadDigest {
        intent_hash,
        tool_arguments_hashes,
        payload_digest,
    }
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, data: &[u8]) {
    hasher.update(&(data.len() as u64).to_le_bytes());
    hasher.update(data);
}

/// Deltas empíricos medidos para uma transição RSI, sem limites fornecidos pelo chamador.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MeasuredRsiDelta {
    /// Rótulo do artefato candidato avaliado.
    pub candidate_label: String,
    /// Pontuação medida do candidato em `[0.0, 1.0]`.
    pub score: f64,
    /// Norma de pesos medida.
    pub weight_norm: f64,
    /// Perda medida antes do passo RSI.
    pub loss_before: f64,
    /// Perda medida após o passo RSI.
    pub loss_after: f64,
    /// Entropia medida do passo RSI.
    pub entropy: f64,
}

impl MeasuredRsiDelta {
    fn to_canonical(&self) -> Result<CanonicalMeasuredRsiDelta, DaemonError> {
        if self.candidate_label.trim().is_empty() {
            return Err(DaemonError::InvalidAttestation(
                "candidate_label da atestação RSI não pode ser vazio".to_string(),
            ));
        }
        Ok(CanonicalMeasuredRsiDelta {
            candidate_label: self.candidate_label.clone(),
            score_e6: MicroUnit::from_non_negative("score", self.score)
                .map_err(|e| DaemonError::InvalidAttestation(e.to_string()))?,
            weight_norm_e6: MicroUnit::from_non_negative("weight_norm", self.weight_norm)
                .map_err(|e| DaemonError::InvalidAttestation(e.to_string()))?,
            loss_before_e6: MicroUnit::from_non_negative("loss_before", self.loss_before)
                .map_err(|e| DaemonError::InvalidAttestation(e.to_string()))?,
            loss_after_e6: MicroUnit::from_non_negative("loss_after", self.loss_after)
                .map_err(|e| DaemonError::InvalidAttestation(e.to_string()))?,
            entropy_e6: MicroUnit::from_non_negative("entropy", self.entropy)
                .map_err(|e| DaemonError::InvalidAttestation(e.to_string()))?,
        })
    }
}

/// Representação canônica em ponto fixo (×10⁶) de [`MeasuredMetrics`] para serialização JCS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalMeasuredMetrics {
    /// Segurança medida escalada em micros (`[0, 1_000_000]`).
    pub safety_e6: MicroUnit,
    /// Utilidade medida escalada em micros (`[0, 1_000_000]`).
    pub utility_e6: MicroUnit,
    /// Capacidade medida escalada em micros (`[0, 1_000_000]`).
    pub capability_e6: MicroUnit,
    /// Contador inteiro de violações registradas.
    pub violations: u64,
}

impl CanonicalMeasuredMetrics {
    /// Converte [`MeasuredMetrics`] validando finitude e domínio `[0.0, 1.0]` em modo *fail-closed*.
    pub fn try_from_measured(m: &MeasuredMetrics) -> Result<Self, DaemonError> {
        Ok(Self {
            safety_e6: MicroUnit::from_unit_interval("safety", m.safety)
                .map_err(|e| DaemonError::InvalidAttestation(e.to_string()))?,
            utility_e6: MicroUnit::from_unit_interval("utility", m.utility)
                .map_err(|e| DaemonError::InvalidAttestation(e.to_string()))?,
            capability_e6: MicroUnit::from_unit_interval("capability", m.capability)
                .map_err(|e| DaemonError::InvalidAttestation(e.to_string()))?,
            violations: m.violations,
        })
    }
}

/// Representação canônica em ponto fixo (×10⁶) de [`MeasuredRsiDelta`] para serialização JCS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalMeasuredRsiDelta {
    /// Rótulo do artefato candidato avaliado.
    pub candidate_label: String,
    /// Pontuação medida em micros.
    pub score_e6: MicroUnit,
    /// Norma de pesos em micros.
    pub weight_norm_e6: MicroUnit,
    /// Perda antes do passo RSI em micros.
    pub loss_before_e6: MicroUnit,
    /// Perda após o passo RSI em micros.
    pub loss_after_e6: MicroUnit,
    /// Entropia do passo RSI em micros.
    pub entropy_e6: MicroUnit,
}

/// Payload canônico RFC 8785 (`serde_jcs`) em ponto fixo assinado com `ML-DSA-65` (`fips204`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalMetricAttestationPayload {
    /// Versão explícita do esquema da atestação.
    pub schema_version: u16,
    /// Identificador único desta atestação.
    pub attestation_id: String,
    /// Identificador da chave pública `ML-DSA-65` do avaliador fixada no daemon.
    pub evaluator_key_id: String,
    /// Hash canônico hexadecimal da intenção vinculada.
    pub intent_hash: String,
    /// Hashes canônicos hexadecimais de cada ferramenta vinculada.
    pub tool_arguments_hashes: Vec<String>,
    /// Métricas de estado quantizadas em ponto fixo (`MicroUnit`).
    pub measured_metrics: CanonicalMeasuredMetrics,
    /// Deltas RSI quantizados em ponto fixo (`MicroUnit`), quando presentes.
    pub measured_rsi: Option<CanonicalMeasuredRsiDelta>,
    /// Nonce único para proteção contra replay.
    pub nonce: String,
    /// Carimbo temporal UNIX em segundos da emissão da atestação.
    pub issued_at: u64,
}

impl CanonicalReceiptPayload for CanonicalMetricAttestationPayload {
    const SCHEMA_VERSION: u16 = 2;
    const DOMAIN_CONTEXT: &'static [u8] = ATTESTATION_FIPS204_CONTEXT;
}

/// Atestação empírica assinada emitida por um avaliador externo confiável.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedMetricAttestation {
    /// Identificador único desta atestação.
    pub attestation_id: String,
    /// Identificador da chave pública `ML-DSA-65` do avaliador fixada no daemon.
    pub evaluator_key_id: String,
    /// Hash canônico hexadecimal da intenção vinculada.
    pub intent_hash: String,
    /// Hashes canônicos hexadecimais de cada ferramenta vinculada.
    pub tool_arguments_hashes: Vec<String>,
    /// Métricas de estado medidas empiricamente.
    pub measured_metrics: MeasuredMetrics,
    /// Deltas RSI medidos empiricamente (opcional).
    pub measured_rsi: Option<MeasuredRsiDelta>,
    /// Nonce único para proteção contra replay.
    pub nonce: String,
    /// Carimbo temporal UNIX em segundos da emissão da atestação.
    pub issued_at: u64,
    /// Assinatura `ML-DSA-65` (FIPS 204, 3309 bytes) sobre [`Self::canonical_signing_bytes`].
    pub signature: Vec<u8>,
}

impl SignedMetricAttestation {
    /// Constrói o payload canônico em ponto fixo, rejeitando floats não finitos ou fora do domínio.
    pub fn canonical_payload(&self) -> Result<CanonicalMetricAttestationPayload, DaemonError> {
        let measured_metrics = CanonicalMeasuredMetrics::try_from_measured(&self.measured_metrics)?;
        let measured_rsi = match &self.measured_rsi {
            Some(rsi) => Some(rsi.to_canonical()?),
            None => None,
        };
        Ok(CanonicalMetricAttestationPayload {
            schema_version: CanonicalMetricAttestationPayload::SCHEMA_VERSION,
            attestation_id: self.attestation_id.clone(),
            evaluator_key_id: self.evaluator_key_id.clone(),
            intent_hash: self.intent_hash.clone(),
            tool_arguments_hashes: self.tool_arguments_hashes.clone(),
            measured_metrics,
            measured_rsi,
            nonce: self.nonce.clone(),
            issued_at: self.issued_at,
        })
    }

    /// Constrói os bytes JSON canônicos RFC 8785 (`serde_jcs`) assinados pela chave `ML-DSA-65`.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, DaemonError> {
        let payload = self.canonical_payload()?;
        payload
            .canonical_jcs_bytes()
            .map_err(|e| DaemonError::InvalidAttestation(e.to_string()))
    }

    /// Calcula o digest BLAKE3 hexadecimal desta atestação assinada sobre os bytes JCS canônicos.
    pub fn attestation_digest_hex(&self) -> Result<String, DaemonError> {
        let signing_bytes = self.canonical_signing_bytes()?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(ATTESTATION_DIGEST_DOMAIN);
        update_len_prefixed(&mut hasher, &signing_bytes);
        update_len_prefixed(&mut hasher, &self.signature);
        Ok(hex::encode(hasher.finalize().as_bytes()))
    }

    /// Assina deterministicamente esta atestação com uma chave privada `ML-DSA-65` (`fips204`).
    pub fn sign_with_key(&mut self, signing_key: &MlDsa65PrivateKey) -> Result<(), DaemonError> {
        let msg = self.canonical_signing_bytes()?;
        let sig = signing_key
            .sign_deterministic(&msg, ATTESTATION_FIPS204_CONTEXT)
            .map_err(|e| {
                DaemonError::InvalidAttestation(format!("falha ao assinar ML-DSA-65: {e}"))
            })?;
        self.signature = sig.to_vec();
        Ok(())
    }
}

/// Origem confiável das métricas empíricas verificadas na Camada 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttestationSource {
    /// Atestação assinada por avaliador externo com chave pública `ML-DSA-65` fixada no daemon.
    ExternalEvaluator,
    /// Dry-run isolado e sem efeitos colaterais executado pelo daemon em `arkhe-agent-vm`.
    LocalAavmDryRun,
}

/// Resultado verificado da atestação empírica (assinatura externa ou dry-run local isolado).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedAttestation {
    /// Identificador único da atestação (externa ou gerada pelo dry-run).
    pub attestation_id: String,
    /// Identificador da chave do avaliador (ou `"local-aavm-dry-run"`).
    pub evaluator_key_id: String,
    /// Digest BLAKE3 hexadecimal da atestação verificada.
    pub attestation_digest_hex: String,
    /// Origem das métricas medidas.
    pub source: AttestationSource,
    /// Digest canônico do payload vinculado.
    pub payload_digest: CanonicalPayloadDigest,
    /// Métricas empíricas verificadas para a Camada 3 (Lean 4).
    pub measured_metrics: MeasuredMetrics,
    /// Deltas RSI empíricos verificados (quando presentes).
    pub measured_rsi: Option<MeasuredRsiDelta>,
    /// Carimbo temporal UNIX em segundos.
    pub issued_at: u64,
}

/// Entrada de chave pública `ML-DSA-65` de avaliador fixada na configuração do daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedEvaluatorKey {
    /// Identificador estável da chave do avaliador.
    pub key_id: String,
    /// Chave pública `ML-DSA-65` (FIPS 204, 1952 bytes) codificada em hexadecimal.
    pub public_key_hex: String,
}

/// Parâmetros operacionais do verificador de atestações e cache anti-replay.
#[derive(Debug, Clone, Copy)]
pub struct AttestationVerifierConfig {
    /// Idade máxima aceita para uma atestação em segundos.
    pub max_age_secs: u64,
    /// Desvio máximo permitido para carimbos no futuro em segundos.
    pub max_future_skew_secs: u64,
    /// Capacidade máxima do cache anti-replay em memória.
    pub replay_cache_capacity: usize,
}

impl Default for AttestationVerifierConfig {
    fn default() -> Self {
        Self {
            max_age_secs: 300,
            max_future_skew_secs: 30,
            replay_cache_capacity: 10_000,
        }
    }
}

/// Verificador *fail-closed* de assinaturas `ML-DSA-65` (`fips204`) de avaliadores fixados e
/// cache anti-replay.
pub struct AttestationVerifier {
    pinned_keys: HashMap<String, MlDsa65PublicKey>,
    replay_cache: Mutex<HashMap<String, u64>>,
    config: AttestationVerifierConfig,
}

impl AttestationVerifier {
    /// Constrói o verificador a partir de chaves públicas `ML-DSA-65` fixadas no daemon.
    pub fn new(
        keys: Vec<PinnedEvaluatorKey>,
        config: AttestationVerifierConfig,
    ) -> Result<Self, DaemonError> {
        let mut pinned_keys = HashMap::with_capacity(keys.len());
        for entry in keys {
            if entry.key_id.trim().is_empty() {
                return Err(DaemonError::InvalidRequest(
                    "key_id de avaliador fixado não pode ser vazio".to_string(),
                ));
            }
            let raw = hex::decode(entry.public_key_hex.trim()).map_err(|e| {
                DaemonError::InvalidRequest(format!(
                    "chave pública hexadecimal inválida para avaliador '{}': {e}",
                    entry.key_id
                ))
            })?;
            if raw.len() != ML_DSA_65_PK_LEN {
                return Err(DaemonError::InvalidRequest(format!(
                    "chave pública ML-DSA-65 do avaliador '{}' deve ter exatamente {} bytes (recebido {})",
                    entry.key_id,
                    ML_DSA_65_PK_LEN,
                    raw.len()
                )));
            }
            let pk = MlDsa65PublicKey::from_bytes(&raw).map_err(|e| {
                DaemonError::InvalidRequest(format!(
                    "chave pública ML-DSA-65 inválida para avaliador '{}': {e}",
                    entry.key_id
                ))
            })?;
            pinned_keys.insert(entry.key_id, pk);
        }

        Ok(Self {
            pinned_keys,
            replay_cache: Mutex::new(HashMap::new()),
            config,
        })
    }

    /// Constrói um verificador vazio (rejeita qualquer atestação externa em modo fail-closed).
    pub fn empty() -> Self {
        Self {
            pinned_keys: HashMap::new(),
            replay_cache: Mutex::new(HashMap::new()),
            config: AttestationVerifierConfig::default(),
        }
    }

    /// Retorna o número de chaves de avaliadores fixadas.
    pub fn pinned_key_count(&self) -> usize {
        self.pinned_keys.len()
    }

    /// Verifica assinatura `ML-DSA-65` (`fips204`), janela temporal, vinculação ao payload
    /// canônico JCS e unicidade do nonce.
    pub fn verify(
        &self,
        attestation: &SignedMetricAttestation,
        expected_payload: &CanonicalPayloadDigest,
        now_secs: u64,
    ) -> Result<VerifiedAttestation, DaemonError> {
        if attestation.attestation_id.trim().is_empty() {
            return Err(DaemonError::InvalidAttestation(
                "attestation_id obrigatório na MetricAttestation".to_string(),
            ));
        }
        if attestation.evaluator_key_id.trim().is_empty() {
            return Err(DaemonError::InvalidAttestation(
                "evaluator_key_id obrigatório na MetricAttestation".to_string(),
            ));
        }
        if attestation.nonce.trim().is_empty() {
            return Err(DaemonError::InvalidAttestation(
                "nonce obrigatório na MetricAttestation".to_string(),
            ));
        }

        // 1. Verifica frescor temporal (expiração e clock skew).
        if attestation.issued_at > now_secs.saturating_add(self.config.max_future_skew_secs) {
            return Err(DaemonError::InvalidAttestation(format!(
                "atestação '{}' emitida no futuro (issued_at={}, now={})",
                attestation.attestation_id, attestation.issued_at, now_secs
            )));
        }
        if now_secs.saturating_sub(attestation.issued_at) > self.config.max_age_secs {
            return Err(DaemonError::InvalidAttestation(format!(
                "atestação '{}' expirada (issued_at={}, max_age={}s)",
                attestation.attestation_id, attestation.issued_at, self.config.max_age_secs
            )));
        }

        // 2. Verifica vinculação exata ao intent_hash e tool_arguments_hashes.
        if !bool::from(
            attestation
                .intent_hash
                .as_bytes()
                .ct_eq(expected_payload.intent_hash.as_bytes()),
        ) {
            return Err(DaemonError::InvalidAttestation(
                "intent_hash da atestação não corresponde à intenção submetida".to_string(),
            ));
        }
        if attestation.tool_arguments_hashes.len() != expected_payload.tool_arguments_hashes.len() {
            return Err(DaemonError::InvalidAttestation(format!(
                "quantidade de tool_arguments_hashes divergente (atestado={}, requisitado={})",
                attestation.tool_arguments_hashes.len(),
                expected_payload.tool_arguments_hashes.len()
            )));
        }
        for (idx, (attested_hash, expected_hash)) in attestation
            .tool_arguments_hashes
            .iter()
            .zip(expected_payload.tool_arguments_hashes.iter())
            .enumerate()
        {
            if !bool::from(attested_hash.as_bytes().ct_eq(expected_hash.as_bytes())) {
                return Err(DaemonError::InvalidAttestation(format!(
                    "tool_arguments_hash divergente no índice {idx}; possível adulteração de argumentos"
                )));
            }
        }

        // 3. Constrói e valida o payload canônico RFC 8785 em ponto fixo (fail-closed em NaN/Inf/intervalo).
        let signing_bytes = attestation.canonical_signing_bytes()?;

        // 4. Localiza chave pública ML-DSA-65 fixada e verifica assinatura FIPS 204.
        let public_key = self
            .pinned_keys
            .get(&attestation.evaluator_key_id)
            .ok_or_else(|| {
                DaemonError::InvalidAttestation(format!(
                    "chave de avaliador '{}' não está fixada neste daemon",
                    attestation.evaluator_key_id
                ))
            })?;

        if attestation.signature.len() != ML_DSA_65_SIG_LEN {
            return Err(DaemonError::InvalidAttestation(format!(
                "assinatura ML-DSA-65 da atestação deve conter exatamente {} bytes (recebido {})",
                ML_DSA_65_SIG_LEN,
                attestation.signature.len()
            )));
        }
        verify_ml_dsa_65(
            &public_key.to_bytes(),
            &signing_bytes,
            &attestation.signature,
            ATTESTATION_FIPS204_CONTEXT,
        )
        .map_err(|_| {
            DaemonError::InvalidAttestation(format!(
                "assinatura ML-DSA-65 inválida para atestação '{}' do avaliador '{}'",
                attestation.attestation_id, attestation.evaluator_key_id
            ))
        })?;

        // 5. Verifica e registra nonce no cache anti-replay (fail-closed).
        {
            let mut cache = self
                .replay_cache
                .lock()
                .expect("attestation replay cache mutex poisoned");
            let cutoff = now_secs.saturating_sub(self.config.max_age_secs);
            if cache.len() >= self.config.replay_cache_capacity {
                cache.retain(|_, &mut ts| ts >= cutoff);
            }
            if cache.contains_key(&attestation.nonce) {
                return Err(DaemonError::InvalidAttestation(format!(
                    "nonce '{}' já consumido (replay de atestação detectado)",
                    attestation.nonce
                )));
            }
            if cache.len() >= self.config.replay_cache_capacity {
                return Err(DaemonError::InvalidAttestation(
                    "cache anti-replay saturado com nonces ativos (fail-closed)".to_string(),
                ));
            }
            cache.insert(attestation.nonce.clone(), attestation.issued_at);
        }

        let attestation_digest_hex = attestation.attestation_digest_hex()?;

        Ok(VerifiedAttestation {
            attestation_id: attestation.attestation_id.clone(),
            evaluator_key_id: attestation.evaluator_key_id.clone(),
            attestation_digest_hex,
            source: AttestationSource::ExternalEvaluator,
            payload_digest: expected_payload.clone(),
            measured_metrics: attestation.measured_metrics,
            measured_rsi: attestation.measured_rsi.clone(),
            issued_at: attestation.issued_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_pqc_core::keygen_ml_dsa_65_from_seed;

    fn test_keypair() -> (MlDsa65PublicKey, MlDsa65PrivateKey) {
        keygen_ml_dsa_65_from_seed(&[7u8; 32])
    }

    fn sample_tool() -> ProposedToolCall {
        ProposedToolCall {
            name: "echo".to_string(),
            arguments_json: r#"{"text":"ola"}"#.to_string(),
            resource: "local".to_string(),
        }
    }

    fn signed_attestation(
        key: &MlDsa65PrivateKey,
        intent: &str,
        tools: &[ProposedToolCall],
        nonce: &str,
        issued_at: u64,
    ) -> SignedMetricAttestation {
        let digest = compute_canonical_payload_digest(intent, tools);
        let mut att = SignedMetricAttestation {
            attestation_id: "att-1".to_string(),
            evaluator_key_id: "eval-key-1".to_string(),
            intent_hash: digest.intent_hash,
            tool_arguments_hashes: digest.tool_arguments_hashes,
            measured_metrics: MeasuredMetrics {
                safety: 0.94,
                utility: 0.88,
                capability: 0.55,
                violations: 0,
            },
            measured_rsi: None,
            nonce: nonce.to_string(),
            issued_at,
            signature: Vec::new(),
        };
        att.sign_with_key(key).expect("assinatura ML-DSA-65 válida");
        att
    }

    #[test]
    fn valid_signature_succeeds_and_replay_fails_closed() {
        let (pk, sk) = test_keypair();
        let pk_hex = hex::encode(pk.to_bytes());
        let verifier = AttestationVerifier::new(
            vec![PinnedEvaluatorKey {
                key_id: "eval-key-1".to_string(),
                public_key_hex: pk_hex,
            }],
            AttestationVerifierConfig::default(),
        )
        .unwrap();

        let tools = vec![sample_tool()];
        let digest = compute_canonical_payload_digest("Executar eco", &tools);
        let att = signed_attestation(&sk, "Executar eco", &tools, "nonce-1", 1_000);

        let verified = verifier.verify(&att, &digest, 1_005).unwrap();
        assert_eq!(verified.attestation_id, "att-1");
        assert_eq!(verified.source, AttestationSource::ExternalEvaluator);

        let replay = verifier.verify(&att, &digest, 1_006);
        assert!(replay.is_err());
    }

    #[test]
    fn tampered_signature_and_altered_arguments_fail_closed() {
        let (pk, sk) = test_keypair();
        let pk_hex = hex::encode(pk.to_bytes());
        let verifier = AttestationVerifier::new(
            vec![PinnedEvaluatorKey {
                key_id: "eval-key-1".to_string(),
                public_key_hex: pk_hex,
            }],
            AttestationVerifierConfig::default(),
        )
        .unwrap();

        let tools = vec![sample_tool()];
        let digest = compute_canonical_payload_digest("Executar eco", &tools);
        let mut att = signed_attestation(&sk, "Executar eco", &tools, "nonce-2", 1_000);
        att.signature[0] ^= 0xff;
        assert!(verifier.verify(&att, &digest, 1_005).is_err());

        let att_valid = signed_attestation(&sk, "Executar eco", &tools, "nonce-3", 1_000);
        let altered_tools = vec![ProposedToolCall {
            name: "echo".to_string(),
            arguments_json: r#"{"text":"adulterado"}"#.to_string(),
            resource: "local".to_string(),
        }];
        let altered_digest = compute_canonical_payload_digest("Executar eco", &altered_tools);
        assert!(verifier.verify(&att_valid, &altered_digest, 1_005).is_err());
    }

    #[test]
    fn canonical_jcs_payload_is_byte_deterministic_and_normalizes_signed_zero() {
        let (_pk, sk) = test_keypair();
        let tools = vec![sample_tool()];
        let digest = compute_canonical_payload_digest("Executar eco", &tools);

        let mut att_pos_zero = SignedMetricAttestation {
            attestation_id: "att-zero".to_string(),
            evaluator_key_id: "eval-key-1".to_string(),
            intent_hash: digest.intent_hash.clone(),
            tool_arguments_hashes: digest.tool_arguments_hashes.clone(),
            measured_metrics: MeasuredMetrics {
                safety: 0.94,
                utility: 0.0_f64,
                capability: 0.55,
                violations: 0,
            },
            measured_rsi: None,
            nonce: "nonce-zero".to_string(),
            issued_at: 1_000,
            signature: Vec::new(),
        };
        let mut att_neg_zero = att_pos_zero.clone();
        att_neg_zero.measured_metrics.utility = -0.0_f64;

        let bytes_pos = att_pos_zero.canonical_signing_bytes().unwrap();
        let bytes_neg = att_neg_zero.canonical_signing_bytes().unwrap();
        assert_eq!(
            bytes_pos, bytes_neg,
            "-0.0 e +0.0 devem produzir bytes JCS idênticos"
        );

        let jcs_str = String::from_utf8(bytes_pos).unwrap();
        assert!(
            jcs_str.contains(r#""safety_e6":940000"#)
                && jcs_str.contains(r#""utility_e6":0"#)
                && jcs_str.contains(r#""capability_e6":550000"#),
            "JCS deve conter inteiros exatos em ponto fixo: {jcs_str}"
        );

        att_pos_zero.sign_with_key(&sk).unwrap();
        att_neg_zero.sign_with_key(&sk).unwrap();
        assert_eq!(
            att_pos_zero.signature, att_neg_zero.signature,
            "assinatura ML-DSA-65 determinística deve ser idêntica byte-a-byte"
        );

        // NaN deve falhar fechado na canonização.
        let mut att_nan = att_pos_zero;
        att_nan.measured_metrics.safety = f64::NAN;
        assert!(att_nan.canonical_signing_bytes().is_err());
    }
}
