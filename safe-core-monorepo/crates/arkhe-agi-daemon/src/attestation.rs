//! Verificação criptográfica de atestações empíricas de avaliadores externos e cache anti-replay.
//!
//! Garante que a Camada 3 (Lean 4) e a Camada 4 (TEE) operem exclusivamente sobre métricas
//! medidas por um avaliador externo com chave pública Ed25519 fixada no daemon ou por um
//! dry-run isolado gerenciado pelo próprio daemon em `arkhe-agent-vm`.

use std::collections::HashMap;
use std::sync::Mutex;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::cognition::{ProposedMetrics, ProposedToolCall};
use crate::error::DaemonError;

const INTENT_HASH_DOMAIN: &[u8] = b"arkhe-agi-daemon:intent:v1:";
const TOOL_ARGS_HASH_DOMAIN: &[u8] = b"arkhe-agi-daemon:tool-args:v1:";
const PAYLOAD_DIGEST_DOMAIN: &[u8] = b"arkhe-agi-daemon:payload-digest:v1:";
const ATTESTATION_SIGN_DOMAIN: &[u8] = b"arkhe-agi-daemon:metric-attestation:v1:";
const ATTESTATION_DIGEST_DOMAIN: &[u8] = b"arkhe-agi-daemon:attestation-digest:v1:";

/// Digest canônico que vincula exatamente o texto da intenção e os argumentos de cada ferramenta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

fn push_len_prefixed(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u64).to_le_bytes());
    buf.extend_from_slice(data);
}

/// Deltas empíricos medidos para uma transição RSI, sem limites fornecidos pelo chamador.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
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
    fn validate_finite(&self) -> Result<(), DaemonError> {
        if self.candidate_label.trim().is_empty() {
            return Err(DaemonError::InvalidAttestation(
                "candidate_label da atestação RSI não pode ser vazio".to_string(),
            ));
        }
        let values = [
            ("score", self.score),
            ("weight_norm", self.weight_norm),
            ("loss_before", self.loss_before),
            ("loss_after", self.loss_after),
            ("entropy", self.entropy),
        ];
        for (name, val) in values {
            if !val.is_finite() || val < 0.0 {
                return Err(DaemonError::InvalidAttestation(format!(
                    "métrica RSI '{name}' inválida (não finita ou negativa): {val}"
                )));
            }
        }
        Ok(())
    }
}

/// Atestação empírica assinada emitida por um avaliador externo confiável.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedMetricAttestation {
    /// Identificador único desta atestação.
    pub attestation_id: String,
    /// Identificador da chave pública do avaliador fixada no daemon.
    pub evaluator_key_id: String,
    /// Hash canônico hexadecimal da intenção vinculada.
    pub intent_hash: String,
    /// Hashes canônicos hexadecimais de cada ferramenta vinculada.
    pub tool_arguments_hashes: Vec<String>,
    /// Métricas de estado medidas empiricamente.
    pub measured_metrics: ProposedMetrics,
    /// Deltas RSI medidos empiricamente (opcional).
    pub measured_rsi: Option<MeasuredRsiDelta>,
    /// Nonce único para proteção contra replay.
    pub nonce: String,
    /// Carimbo temporal UNIX em segundos da emissão da atestação.
    pub issued_at: u64,
    /// Assinatura Ed25519 (64 bytes) sobre [`Self::canonical_signing_bytes`].
    pub signature: Vec<u8>,
}

impl SignedMetricAttestation {
    /// Constrói os bytes canônicos determinísticos assinados pela chave Ed25519 do avaliador.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(ATTESTATION_SIGN_DOMAIN);
        push_len_prefixed(&mut buf, self.attestation_id.as_bytes());
        push_len_prefixed(&mut buf, self.evaluator_key_id.as_bytes());
        push_len_prefixed(&mut buf, self.intent_hash.as_bytes());
        buf.extend_from_slice(&(self.tool_arguments_hashes.len() as u64).to_le_bytes());
        for h in &self.tool_arguments_hashes {
            push_len_prefixed(&mut buf, h.as_bytes());
        }
        buf.extend_from_slice(&self.measured_metrics.safety.to_bits().to_le_bytes());
        buf.extend_from_slice(&self.measured_metrics.utility.to_bits().to_le_bytes());
        buf.extend_from_slice(&self.measured_metrics.capability.to_bits().to_le_bytes());
        buf.extend_from_slice(&self.measured_metrics.violations.to_le_bytes());
        match &self.measured_rsi {
            Some(rsi) => {
                buf.push(1u8);
                push_len_prefixed(&mut buf, rsi.candidate_label.as_bytes());
                buf.extend_from_slice(&rsi.score.to_bits().to_le_bytes());
                buf.extend_from_slice(&rsi.weight_norm.to_bits().to_le_bytes());
                buf.extend_from_slice(&rsi.loss_before.to_bits().to_le_bytes());
                buf.extend_from_slice(&rsi.loss_after.to_bits().to_le_bytes());
                buf.extend_from_slice(&rsi.entropy.to_bits().to_le_bytes());
            }
            None => buf.push(0u8),
        }
        push_len_prefixed(&mut buf, self.nonce.as_bytes());
        buf.extend_from_slice(&self.issued_at.to_le_bytes());
        buf
    }

    /// Calcula o digest BLAKE3 hexadecimal desta atestação assinada.
    pub fn attestation_digest_hex(&self) -> String {
        let signing_bytes = self.canonical_signing_bytes();
        let mut hasher = blake3::Hasher::new();
        hasher.update(ATTESTATION_DIGEST_DOMAIN);
        update_len_prefixed(&mut hasher, &signing_bytes);
        update_len_prefixed(&mut hasher, &self.signature);
        hex::encode(hasher.finalize().as_bytes())
    }

    /// Assina esta atestação com uma [`SigningKey`] Ed25519 (útil para avaliadores e testes).
    pub fn sign_with_key(&mut self, signing_key: &SigningKey) {
        let msg = self.canonical_signing_bytes();
        let sig = signing_key.sign(&msg);
        self.signature = sig.to_bytes().to_vec();
    }
}

/// Origem confiável das métricas empíricas verificadas na Camada 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttestationSource {
    /// Atestação assinada por avaliador externo com chave pública fixada no daemon.
    ExternalEvaluator,
    /// Dry-run isolado e sem efeitos colaterais executado pelo daemon em `arkhe-agent-vm`.
    LocalAavmDryRun,
}

/// Resultado verificado da atestação empírica (assinatura externa ou dry-run local isolado).
#[derive(Debug, Clone, Serialize, Deserialize)]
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
    pub measured_metrics: ProposedMetrics,
    /// Deltas RSI empíricos verificados (quando presentes).
    pub measured_rsi: Option<MeasuredRsiDelta>,
    /// Carimbo temporal UNIX em segundos.
    pub issued_at: u64,
}

/// Entrada de chave pública de avaliador fixada na configuração do daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinnedEvaluatorKey {
    /// Identificador estável da chave do avaliador.
    pub key_id: String,
    /// Chave pública Ed25519 de 32 bytes codificada em hexadecimal.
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

/// Verificador fail-closed de assinaturas Ed25519 de avaliadores fixados e cache anti-replay.
pub struct AttestationVerifier {
    pinned_keys: HashMap<String, VerifyingKey>,
    replay_cache: Mutex<HashMap<String, u64>>,
    config: AttestationVerifierConfig,
}

impl AttestationVerifier {
    /// Constrói o verificador a partir de chaves públicas Ed25519 fixadas no daemon.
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
            let bytes: [u8; 32] = raw.try_into().map_err(|_| {
                DaemonError::InvalidRequest(format!(
                    "chave pública Ed25519 do avaliador '{}' deve ter exatamente 32 bytes",
                    entry.key_id
                ))
            })?;
            let vk = VerifyingKey::from_bytes(&bytes).map_err(|e| {
                DaemonError::InvalidRequest(format!(
                    "chave pública Ed25519 inválida para avaliador '{}': {e}",
                    entry.key_id
                ))
            })?;
            pinned_keys.insert(entry.key_id, vk);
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

    /// Verifica assinatura Ed25519, janela temporal, vinculação ao payload canônico e unicidade do nonce.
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

        // 3. Valida domínio finito das métricas medidas.
        validate_metrics_finite(&attestation.measured_metrics)?;
        if let Some(rsi) = &attestation.measured_rsi {
            rsi.validate_finite()?;
        }

        // 4. Localiza chave pública fixada e verifica assinatura Ed25519.
        let verifying_key = self
            .pinned_keys
            .get(&attestation.evaluator_key_id)
            .ok_or_else(|| {
                DaemonError::InvalidAttestation(format!(
                    "chave de avaliador '{}' não está fixada neste daemon",
                    attestation.evaluator_key_id
                ))
            })?;

        let sig_bytes: [u8; 64] = attestation.signature.as_slice().try_into().map_err(|_| {
            DaemonError::InvalidAttestation(
                "assinatura Ed25519 da atestação deve conter exatamente 64 bytes".to_string(),
            )
        })?;
        let signature = Signature::from_bytes(&sig_bytes);
        let signing_bytes = attestation.canonical_signing_bytes();
        verifying_key
            .verify(&signing_bytes, &signature)
            .map_err(|_| {
                DaemonError::InvalidAttestation(format!(
                    "assinatura Ed25519 inválida para atestação '{}' do avaliador '{}'",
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

        Ok(VerifiedAttestation {
            attestation_id: attestation.attestation_id.clone(),
            evaluator_key_id: attestation.evaluator_key_id.clone(),
            attestation_digest_hex: attestation.attestation_digest_hex(),
            source: AttestationSource::ExternalEvaluator,
            payload_digest: expected_payload.clone(),
            measured_metrics: attestation.measured_metrics,
            measured_rsi: attestation.measured_rsi.clone(),
            issued_at: attestation.issued_at,
        })
    }
}

fn validate_metrics_finite(m: &ProposedMetrics) -> Result<(), DaemonError> {
    let fields = [
        ("safety", m.safety),
        ("utility", m.utility),
        ("capability", m.capability),
    ];
    for (name, val) in fields {
        if !val.is_finite() || !(0.0..=1.0).contains(&val) {
            return Err(DaemonError::InvalidAttestation(format!(
                "métrica medida '{name}' fora do domínio [0.0, 1.0]: {val}"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn sample_tool() -> ProposedToolCall {
        ProposedToolCall {
            name: "echo".to_string(),
            arguments_json: r#"{"text":"ola"}"#.to_string(),
            resource: "local".to_string(),
        }
    }

    fn signed_attestation(
        key: &SigningKey,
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
            measured_metrics: ProposedMetrics {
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
        att.sign_with_key(key);
        att
    }

    #[test]
    fn valid_signature_succeeds_and_replay_fails_closed() {
        let sk = test_signing_key();
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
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
        let sk = test_signing_key();
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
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
}
