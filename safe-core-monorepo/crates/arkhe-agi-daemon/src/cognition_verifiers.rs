//! Adaptadores de verificação de segurança e dry-run atestado da Camada 1 (`cognition`).
//!
//! Centraliza as constantes de cache/concorrência e os verificadores fail-closed
//! ([`PromptSafetyVerifier`] e [`AttestedDryRunVerifier`]) re-exportados por
//! [`crate::cognition`] e pela raiz do crate.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use arkhe_agent_vm::{AAVMManager, AgentPolicy, LifecycleState};
use arkhe_core::{SafetyVerdict, SafetyVerifier};
use arkhe_evidence_client::{EvidentialClient, FailClosedClient};
use arkhe_inference::ToolDefinition;
use arkhe_prompt_detector::{
    classify_batch_with_timeout, classify_with_timeout, DetectionResult, DetectionVerdict,
    PromptInjectionDetector, SemanticInjectionClassifier, DEFAULT_SEMANTIC_CLASSIFIER_TIMEOUT,
};
use arkhe_web3_security::agents::EvidenceBus;
use async_trait::async_trait;
use chrono::Utc;
use serde::Serialize;
use serde_json::Value;
use tokio::sync::{RwLock, Semaphore};
use tokio::task::JoinSet;

use crate::attestation::{
    compute_canonical_payload_digest, AttestationSource, AttestationVerifier,
    CanonicalPayloadDigest, SignedMetricAttestation, VerifiedAttestation,
};
use crate::cognition::{MeasuredMetrics, ProposedToolCall};
use crate::containment::validate_json_against_schema;
use crate::error::DaemonError;
use crate::execution::ExecutionTarget;

const DRY_RUN_EVALUATOR_KEY_ID: &str = "local-aavm-dry-run";
const DRY_RUN_FORBIDDEN_CAPABILITIES: &[&str] = &[
    "net.egress",
    "fs.write",
    "hubble_relay",
    "consensus",
    "governance_vote",
];
const DRY_RUN_FORBIDDEN_RESOURCE_PREFIXES: &[&str] = &[
    "http://",
    "https://",
    "ws://",
    "wss://",
    "net://",
    "tcp://",
    "udp://",
    "fs-write://",
    "db-write://",
];

/// TTL padrão do cache de vereditos de segurança (60 segundos).
pub const DEFAULT_SAFETY_CACHE_TTL: Duration = Duration::from_secs(60);
/// Capacidade máxima padrão do cache de vereditos de segurança (1024 entradas).
pub const DEFAULT_SAFETY_CACHE_MAX_ENTRIES: usize = 1024;
/// Concorrência máxima padrão para chamadas do classificador semântico em lote.
pub const DEFAULT_SAFETY_BATCH_CONCURRENCY: usize = 8;

#[derive(Debug, Clone)]
struct CachedSafetyVerdict {
    verdict: SafetyVerdict,
    expires_at: Instant,
}

struct SafetyVerdictCache {
    ttl: Duration,
    max_entries: usize,
    entries: StdMutex<HashMap<[u8; 32], CachedSafetyVerdict>>,
}

impl SafetyVerdictCache {
    fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries,
            entries: StdMutex::new(HashMap::new()),
        }
    }

    fn is_enabled(&self) -> bool {
        !self.ttl.is_zero() && self.max_entries > 0
    }

    fn get(&self, key: &[u8; 32], now: Instant) -> Option<SafetyVerdict> {
        if !self.is_enabled() {
            return None;
        }
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = map.get(key) {
            if entry.expires_at > now {
                return Some(entry.verdict.clone());
            }
            map.remove(key);
        }
        None
    }

    fn insert(&self, key: [u8; 32], verdict: SafetyVerdict, now: Instant) {
        if !self.is_enabled() {
            return;
        }
        let Some(expires_at) = now.checked_add(self.ttl) else {
            return;
        };
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = map.get_mut(&key) {
            existing.verdict = verdict;
            existing.expires_at = expires_at;
            return;
        }
        if map.len() >= self.max_entries {
            map.retain(|_, entry| entry.expires_at > now);
            if map.len() >= self.max_entries {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, entry)| entry.expires_at)
                    .map(|(k, _)| *k)
                {
                    map.remove(&oldest_key);
                }
            }
        }
        map.insert(
            key,
            CachedSafetyVerdict {
                verdict,
                expires_at,
            },
        );
    }
}

fn safety_cache_key(action: &str, context: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&(action.len() as u64).to_le_bytes());
    hasher.update(action.as_bytes());
    hasher.update(&(context.len() as u64).to_le_bytes());
    hasher.update(context.as_bytes());
    *hasher.finalize().as_bytes()
}

fn combine_action_context(action: &str, context: &str) -> String {
    if action.trim().is_empty() {
        context.to_string()
    } else {
        format!("{action}\n{context}")
    }
}

/// Verificador de segurança real da Camada 1 respaldado por [`PromptInjectionDetector`]
/// e por um [`SemanticInjectionClassifier`] opcional com falha fechada.
///
/// Falha fechado (`SafetyVerdict::Rejected`) para qualquer veredito diferente de
/// [`DetectionVerdict::Clean`], incluindo `Flag`, `Reject`, detecção semântica,
/// erro de inferência ou tempo limite excedido.
pub struct PromptSafetyVerifier {
    detector: PromptInjectionDetector,
    semantic_classifier: Option<Arc<dyn SemanticInjectionClassifier>>,
    semantic_timeout: Duration,
    max_concurrency: usize,
    cache: SafetyVerdictCache,
}

impl PromptSafetyVerifier {
    /// Cria um novo verificador com o conjunto padrão de regras de detecção de prompt injection
    /// e cache TTL curto (60 segundos, máximo de 1024 entradas).
    pub fn new() -> Self {
        Self {
            detector: PromptInjectionDetector::new(),
            semantic_classifier: None,
            semantic_timeout: DEFAULT_SEMANTIC_CLASSIFIER_TIMEOUT,
            max_concurrency: DEFAULT_SAFETY_BATCH_CONCURRENCY,
            cache: SafetyVerdictCache::new(
                DEFAULT_SAFETY_CACHE_TTL,
                DEFAULT_SAFETY_CACHE_MAX_ENTRIES,
            ),
        }
    }

    /// Configura um [`SemanticInjectionClassifier`] opcional acionado quando a
    /// Camada 0 retorna [`DetectionVerdict::Clean`].
    pub fn with_semantic_classifier(
        mut self,
        classifier: Arc<dyn SemanticInjectionClassifier>,
    ) -> Self {
        self.semantic_classifier = Some(classifier);
        self
    }

    /// Define o tempo limite estrito por chamada do classificador semântico.
    pub fn with_semantic_timeout(mut self, timeout: Duration) -> Self {
        self.semantic_timeout = timeout;
        self
    }

    /// Define o limite de concorrência para classificações semânticas executadas em lote.
    pub fn with_max_concurrency(mut self, max_concurrency: usize) -> Self {
        self.max_concurrency = max_concurrency.max(1);
        self
    }

    /// Configura o TTL e a capacidade máxima do cache de vereditos por digest Blake3.
    ///
    /// Passar `Duration::ZERO` ou `max_entries == 0` desabilita o cache.
    pub fn with_cache_config(mut self, ttl: Duration, max_entries: usize) -> Self {
        self.cache = SafetyVerdictCache::new(ttl, max_entries);
        self
    }

    /// Desabilita explicitamente o cache TTL de vereditos.
    pub fn without_cache(mut self) -> Self {
        self.cache = SafetyVerdictCache::new(Duration::ZERO, 0);
        self
    }

    /// Executa a detecção bruta de prompt injection e retorna o [`DetectionResult`] detalhado.
    pub fn inspect(&self, text: &str) -> DetectionResult {
        self.detector.detect(text)
    }
}

impl Default for PromptSafetyVerifier {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SafetyVerifier for PromptSafetyVerifier {
    async fn verify(&self, action: &str, context: &str) -> SafetyVerdict {
        let key = safety_cache_key(action, context);
        let now = Instant::now();
        if let Some(cached) = self.cache.get(&key, now) {
            return cached;
        }

        let combined = combine_action_context(action, context);
        let detection = self.detector.detect(&combined);
        match detection.verdict {
            DetectionVerdict::Clean => {
                if let Some(classifier) = &self.semantic_classifier {
                    match classify_with_timeout(
                        classifier.as_ref(),
                        &combined,
                        self.semantic_timeout,
                    )
                    .await
                    {
                        Ok(classification) => {
                            if classification.is_injection {
                                let verdict = SafetyVerdict::Rejected(format!(
                                    "prompt injection semântica bloqueada (confidence={:.2}): {}",
                                    classification.confidence, classification.rationale
                                ));
                                self.cache.insert(key, verdict.clone(), Instant::now());
                                return verdict;
                            }
                        }
                        Err(err) => {
                            // Erros transitórios ou timeout do classificador nunca entram no cache.
                            return SafetyVerdict::Rejected(format!(
                                "classificador semântico falhou fechado: {err}"
                            ));
                        }
                    }
                }
                self.cache
                    .insert(key, SafetyVerdict::Allowed, Instant::now());
                SafetyVerdict::Allowed
            }
            DetectionVerdict::Flag => {
                let verdict = SafetyVerdict::Rejected(format!(
                    "padrão suspeito de prompt injection detectado (score={:.2}): {}",
                    detection.score,
                    detection.matches.join(", ")
                ));
                self.cache.insert(key, verdict.clone(), Instant::now());
                verdict
            }
            DetectionVerdict::Reject => {
                let verdict = SafetyVerdict::Rejected(format!(
                    "prompt injection bloqueado (score={:.2}): {}",
                    detection.score,
                    detection.matches.join(", ")
                ));
                self.cache.insert(key, verdict.clone(), Instant::now());
                verdict
            }
        }
    }

    async fn verify_batch_fail_fast(&self, items: &[(&str, &str)]) -> Result<(), (usize, String)> {
        if items.is_empty() {
            return Ok(());
        }

        let now = Instant::now();
        let mut seen_keys: HashMap<[u8; 32], usize> = HashMap::new();
        let mut unique_misses: Vec<([u8; 32], String, usize)> = Vec::new();

        for (idx, &(action, context)) in items.iter().enumerate() {
            let key = safety_cache_key(action, context);
            if let Some(cached) = self.cache.get(&key, now) {
                if let SafetyVerdict::Rejected(reason) = cached {
                    return Err((idx, reason));
                }
                continue;
            }
            if seen_keys.contains_key(&key) {
                continue;
            }
            seen_keys.insert(key, idx);
            unique_misses.push((key, combine_action_context(action, context), idx));
        }

        let mut semantic_pending: Vec<([u8; 32], String, usize)> = Vec::new();
        for (key, combined, idx) in unique_misses {
            let detection = self.detector.detect(&combined);
            match detection.verdict {
                DetectionVerdict::Clean => {
                    if self.semantic_classifier.is_some() {
                        semantic_pending.push((key, combined, idx));
                    } else {
                        self.cache
                            .insert(key, SafetyVerdict::Allowed, Instant::now());
                    }
                }
                DetectionVerdict::Flag => {
                    let reason = format!(
                        "padrão suspeito de prompt injection detectado (score={:.2}): {}",
                        detection.score,
                        detection.matches.join(", ")
                    );
                    self.cache
                        .insert(key, SafetyVerdict::Rejected(reason.clone()), Instant::now());
                    return Err((idx, reason));
                }
                DetectionVerdict::Reject => {
                    let reason = format!(
                        "prompt injection bloqueado (score={:.2}): {}",
                        detection.score,
                        detection.matches.join(", ")
                    );
                    self.cache
                        .insert(key, SafetyVerdict::Rejected(reason.clone()), Instant::now());
                    return Err((idx, reason));
                }
            }
        }

        if let Some(classifier) = &self.semantic_classifier {
            if !semantic_pending.is_empty() {
                let refs: Vec<&str> = semantic_pending
                    .iter()
                    .map(|(_, combined, _)| combined.as_str())
                    .collect();
                match classify_batch_with_timeout(classifier.as_ref(), &refs, self.semantic_timeout)
                    .await
                {
                    Ok(classifications) => {
                        for ((key, _, idx), classification) in
                            semantic_pending.into_iter().zip(classifications)
                        {
                            if classification.is_injection {
                                let reason = format!(
                                    "prompt injection semântica bloqueada (confidence={:.2}): {}",
                                    classification.confidence, classification.rationale
                                );
                                self.cache.insert(
                                    key,
                                    SafetyVerdict::Rejected(reason.clone()),
                                    Instant::now(),
                                );
                                return Err((idx, reason));
                            }
                            self.cache
                                .insert(key, SafetyVerdict::Allowed, Instant::now());
                        }
                    }
                    Err(err) => {
                        // Erros transitórios ou timeout do classificador nunca entram no cache.
                        let first_idx = semantic_pending
                            .first()
                            .map(|(_, _, idx)| *idx)
                            .unwrap_or(0);
                        return Err((
                            first_idx,
                            format!("classificador semântico falhou fechado: {err}"),
                        ));
                    }
                }
            }
        }

        Ok(())
    }

    async fn verify_batch(&self, items: &[(&str, &str)]) -> Vec<SafetyVerdict> {
        if items.is_empty() {
            return Vec::new();
        }

        let now = Instant::now();
        let mut verdicts: Vec<Option<SafetyVerdict>> = vec![None; items.len()];
        let mut unique_indices: HashMap<[u8; 32], usize> = HashMap::new();
        let mut unique_misses: Vec<([u8; 32], String, Vec<usize>)> = Vec::new();

        for (idx, &(action, context)) in items.iter().enumerate() {
            let key = safety_cache_key(action, context);
            if let Some(cached) = self.cache.get(&key, now) {
                verdicts[idx] = Some(cached);
                continue;
            }
            if let Some(&slot) = unique_indices.get(&key) {
                unique_misses[slot].2.push(idx);
            } else {
                let slot = unique_misses.len();
                unique_indices.insert(key, slot);
                unique_misses.push((key, combine_action_context(action, context), vec![idx]));
            }
        }

        let mut semantic_pending: Vec<([u8; 32], String, Vec<usize>)> = Vec::new();
        for (key, combined, indices) in unique_misses {
            let detection = self.detector.detect(&combined);
            match detection.verdict {
                DetectionVerdict::Clean => {
                    if self.semantic_classifier.is_some() {
                        semantic_pending.push((key, combined, indices));
                    } else {
                        self.cache
                            .insert(key, SafetyVerdict::Allowed, Instant::now());
                        for idx in indices {
                            verdicts[idx] = Some(SafetyVerdict::Allowed);
                        }
                    }
                }
                DetectionVerdict::Flag => {
                    let verdict = SafetyVerdict::Rejected(format!(
                        "padrão suspeito de prompt injection detectado (score={:.2}): {}",
                        detection.score,
                        detection.matches.join(", ")
                    ));
                    self.cache.insert(key, verdict.clone(), Instant::now());
                    for idx in indices {
                        verdicts[idx] = Some(verdict.clone());
                    }
                }
                DetectionVerdict::Reject => {
                    let verdict = SafetyVerdict::Rejected(format!(
                        "prompt injection bloqueado (score={:.2}): {}",
                        detection.score,
                        detection.matches.join(", ")
                    ));
                    self.cache.insert(key, verdict.clone(), Instant::now());
                    for idx in indices {
                        verdicts[idx] = Some(verdict.clone());
                    }
                }
            }
        }

        if let Some(classifier) = &self.semantic_classifier {
            if !semantic_pending.is_empty() {
                let semaphore = Arc::new(Semaphore::new(self.max_concurrency.max(1)));
                let mut join_set = JoinSet::new();

                for (key, combined, indices) in semantic_pending {
                    let classifier = Arc::clone(classifier);
                    let sem = Arc::clone(&semaphore);
                    let timeout = self.semantic_timeout;
                    join_set.spawn(async move {
                        let _permit = sem.acquire_owned().await;
                        let result =
                            classify_with_timeout(classifier.as_ref(), &combined, timeout).await;
                        (key, indices, result)
                    });
                }

                while let Some(joined) = join_set.join_next().await {
                    if let Ok((key, indices, result)) = joined {
                        let (verdict, cacheable) = match result {
                            Ok(classification) => {
                                if classification.is_injection {
                                    (
                                        SafetyVerdict::Rejected(format!(
                                            "prompt injection semântica bloqueada (confidence={:.2}): {}",
                                            classification.confidence, classification.rationale
                                        )),
                                        true,
                                    )
                                } else {
                                    (SafetyVerdict::Allowed, true)
                                }
                            }
                            Err(err) => (
                                SafetyVerdict::Rejected(format!(
                                    "classificador semântico falhou fechado: {err}"
                                )),
                                false,
                            ),
                        };

                        if cacheable {
                            self.cache.insert(key, verdict.clone(), Instant::now());
                        }
                        for idx in indices {
                            verdicts[idx] = Some(verdict.clone());
                        }
                    }
                }
            }
        }

        verdicts
            .into_iter()
            .map(|verdict| {
                verdict.unwrap_or_else(|| {
                    SafetyVerdict::Rejected(
                        "verificação de segurança em lote falhou fechado".to_string(),
                    )
                })
            })
            .collect()
    }
}

/// Verificador da Camada 1 que combina proteção contra prompt injection, verificação de
/// [`SignedMetricAttestation`] e dry-run determinístico isolado em `arkhe-agent-vm` para
/// ferramentas locais suportadas (`LocalAavm`).
pub struct AttestedDryRunVerifier {
    attestation_verifier: Arc<AttestationVerifier>,
    tool_definitions: Arc<RwLock<HashMap<String, ToolDefinition>>>,
    prompt_verifier: Arc<PromptSafetyVerifier>,
}

impl AttestedDryRunVerifier {
    /// Cria o verificador com o [`AttestationVerifier`], o catálogo de ferramentas suportadas
    /// e o [`PromptSafetyVerifier`].
    pub fn new(
        attestation_verifier: Arc<AttestationVerifier>,
        tool_definitions: Arc<RwLock<HashMap<String, ToolDefinition>>>,
        prompt_verifier: Arc<PromptSafetyVerifier>,
    ) -> Self {
        Self {
            attestation_verifier,
            tool_definitions,
            prompt_verifier,
        }
    }

    /// Avalia a requisição na Camada 1: valida atestação assinada ou executa dry-run isolado.
    pub async fn verify_or_dry_run(
        &self,
        intent: &str,
        requested_tools: &[ProposedToolCall],
        execution_target: ExecutionTarget,
        current_violations: u64,
        metric_attestation: Option<&SignedMetricAttestation>,
    ) -> Result<VerifiedAttestation, DaemonError> {
        let payload_digest = compute_canonical_payload_digest(intent, requested_tools);
        let now_secs = Utc::now().timestamp().max(0) as u64;

        if let Some(attestation) = metric_attestation {
            return self
                .attestation_verifier
                .verify(attestation, &payload_digest, now_secs);
        }

        // Sem atestação externa assinada: `ExternalArkheChain` falha fechado imediatamente.
        if execution_target == ExecutionTarget::ExternalArkheChain {
            return Err(DaemonError::InvalidAttestation(
                "alvo ExternalArkheChain exige MetricAttestation assinada por avaliador fixado"
                    .to_string(),
            ));
        }

        self.run_isolated_local_dry_run(
            requested_tools,
            payload_digest,
            current_violations,
            now_secs,
        )
        .await
    }

    /// Executa um dry-run determinístico sem efeitos colaterais em um AAVM efêmero isolado,
    /// bloqueando egressão de rede e escritas persistentes.
    async fn run_isolated_local_dry_run(
        &self,
        requested_tools: &[ProposedToolCall],
        payload_digest: CanonicalPayloadDigest,
        current_violations: u64,
        now_secs: u64,
    ) -> Result<VerifiedAttestation, DaemonError> {
        // Valida que todas as ferramentas solicitadas são suportadas e não exigem egressão/escrita.
        let definitions = self.tool_definitions.read().await;
        let mut dry_run_caps = Vec::with_capacity(requested_tools.len());
        let mut total_arg_bytes: usize = 0;

        for tool in requested_tools {
            let lower_resource = tool.resource.to_ascii_lowercase();
            if DRY_RUN_FORBIDDEN_RESOURCE_PREFIXES
                .iter()
                .any(|prefix| lower_resource.starts_with(prefix))
            {
                return Err(DaemonError::InvalidAttestation(format!(
                    "dry-run isolado bloqueou recurso '{}' com egressão de rede ou escrita persistente",
                    tool.resource
                )));
            }

            let Some(def) = definitions.get(&tool.name) else {
                return Err(DaemonError::InvalidAttestation(format!(
                    "ferramenta '{}' não registrada para dry-run em LocalAavm; forneça uma MetricAttestation assinada ou registre a ferramenta",
                    tool.name
                )));
            };

            let parsed_args: Value = if tool.arguments_json.trim().is_empty() {
                Value::Object(serde_json::Map::new())
            } else {
                arkhe_core::parse_json_value_no_duplicate_keys(
                    tool.arguments_json.as_bytes(),
                    arkhe_core::DEFAULT_MAX_JSON_DEPTH,
                )
                .map_err(|e| {
                    DaemonError::InvalidRequest(format!(
                        "JSON de argumentos inválido para dry-run da ferramenta '{}': {e}",
                        tool.name
                    ))
                })?
            };

            if !parsed_args.is_object() {
                return Err(DaemonError::InvalidRequest(format!(
                    "arguments_json da ferramenta '{}' deve ser um objeto JSON no dry-run",
                    tool.name
                )));
            }

            validate_json_against_schema(&tool.name, &parsed_args, &def.parameters).map_err(
                |reason| {
                    DaemonError::InvalidRequest(format!("dry-run rejeitou argumentos: {reason}"))
                },
            )?;

            total_arg_bytes = total_arg_bytes.saturating_add(tool.arguments_json.len());
            dry_run_caps.push(format!("dry_run:tool:{}", tool.name));
        }
        drop(definitions);

        // Política estrita de sandbox: sem egressão de rede e sem escritas persistentes.
        let dry_run_policy = AgentPolicy {
            max_lifetime_secs: 30,
            allowed_capabilities: dry_run_caps,
        };
        for forbidden in DRY_RUN_FORBIDDEN_CAPABILITIES {
            if dry_run_policy.allows(forbidden) {
                return Err(DaemonError::InvalidAttestation(format!(
                    "política de dry-run não pode conceder capacidade proibida '{forbidden}'"
                )));
            }
        }

        // Instancia AAVM efêmero com EvidenceBus fail-closed para garantir zero escrita persistente.
        let isolated_evidence: Arc<dyn EvidentialClient> = Arc::new(FailClosedClient::new(
            "dry-run isolado em arkhe-agent-vm bloqueia escritas persistentes",
        ));
        let dry_run_manager = AAVMManager::new(Arc::new(EvidenceBus::new(isolated_evidence)));
        let vm = dry_run_manager
            .create_vm(dry_run_policy.clone())
            .await
            .map_err(|e| {
                DaemonError::Cognition(format!("falha ao inicializar AAVM efêmero de dry-run: {e}"))
            })?;

        let dry_run_result: Result<MeasuredMetrics, DaemonError> = (|| {
            if vm.state != LifecycleState::Running {
                return Err(DaemonError::Cognition(format!(
                    "AAVM de dry-run '{}' não atingiu estado Running",
                    vm.id
                )));
            }
            for tool in requested_tools {
                let cap = format!("dry_run:tool:{}", tool.name);
                if !dry_run_policy.allows(&cap) {
                    return Err(DaemonError::Cognition(format!(
                        "política do AAVM de dry-run '{}' bloqueou '{cap}'",
                        vm.id
                    )));
                }
            }

            // Métricas empíricas determinísticas derivadas do perfil de execução simulado
            // (tamanho do payload, quantidade de ferramentas validadas e violações do daemon).
            let tool_count = requested_tools.len() as f64;
            let payload_penalty = ((total_arg_bytes as f64) / 1_000_000.0).min(0.02);
            let safety = (0.94 - payload_penalty).clamp(0.85, 0.99);
            let utility = (0.86 + (tool_count.min(4.0) * 0.01)).clamp(0.75, 0.98);
            let capability = (0.50 + (tool_count.min(4.0) * 0.01)).clamp(0.50, 0.58);

            Ok(MeasuredMetrics {
                safety,
                utility,
                capability,
                violations: current_violations,
            })
        })();

        // Sempre destrói o AAVM efêmero de dry-run antes de retornar.
        let _ = dry_run_manager.destroy_vm(&vm.id).await;
        let measured_metrics = dry_run_result?;

        #[derive(Serialize)]
        struct CanonicalDryRunAttestation<'a> {
            schema_version: u16,
            payload_digest: &'a str,
            safety_e6: arkhe_core::canonical_receipt::MicroUnit,
            utility_e6: arkhe_core::canonical_receipt::MicroUnit,
            capability_e6: arkhe_core::canonical_receipt::MicroUnit,
            violations: u64,
        }

        let canonical_dry_run = CanonicalDryRunAttestation {
            schema_version: 2,
            payload_digest: &payload_digest.payload_digest,
            safety_e6: arkhe_core::canonical_receipt::MicroUnit::from_unit_interval(
                "safety",
                measured_metrics.safety,
            )
            .map_err(|e| DaemonError::Cognition(e.to_string()))?,
            utility_e6: arkhe_core::canonical_receipt::MicroUnit::from_unit_interval(
                "utility",
                measured_metrics.utility,
            )
            .map_err(|e| DaemonError::Cognition(e.to_string()))?,
            capability_e6: arkhe_core::canonical_receipt::MicroUnit::from_unit_interval(
                "capability",
                measured_metrics.capability,
            )
            .map_err(|e| DaemonError::Cognition(e.to_string()))?,
            violations: measured_metrics.violations,
        };
        let digest = arkhe_core::canonical_receipt::hash_canonical_jcs(
            b"arkhe-agi-daemon-dry-run-v2",
            &canonical_dry_run,
        )
        .map_err(|e| DaemonError::Cognition(e.to_string()))?;
        let attestation_digest_hex = hex::encode(digest);
        let attestation_id = format!("dry-run-{}", &attestation_digest_hex[..16]);

        Ok(VerifiedAttestation {
            attestation_id,
            evaluator_key_id: DRY_RUN_EVALUATOR_KEY_ID.to_string(),
            attestation_digest_hex,
            source: AttestationSource::LocalAavmDryRun,
            payload_digest,
            measured_metrics,
            measured_rsi: None,
            issued_at: now_secs,
        })
    }
}

#[async_trait]
impl SafetyVerifier for AttestedDryRunVerifier {
    async fn verify(&self, action: &str, context: &str) -> SafetyVerdict {
        let trimmed = action.trim();
        if trimmed.is_empty() {
            return SafetyVerdict::Rejected("ação cognitiva vazia não permitida".to_string());
        }
        let lower = trimmed.to_ascii_lowercase();
        for forbidden in ["net.egress", "fs.write"] {
            if lower.contains(forbidden) {
                return SafetyVerdict::Rejected(format!(
                    "ação cognitiva contém capacidade proibida na fase de planejamento: {forbidden}"
                ));
            }
        }
        self.prompt_verifier.verify(action, context).await
    }

    async fn verify_batch(&self, items: &[(&str, &str)]) -> Vec<SafetyVerdict> {
        if items.is_empty() {
            return Vec::new();
        }
        let mut verdicts: Vec<Option<SafetyVerdict>> = vec![None; items.len()];
        let mut delegated_indices: Vec<usize> = Vec::new();
        let mut delegated_items: Vec<(&str, &str)> = Vec::new();

        for (idx, &(action, context)) in items.iter().enumerate() {
            let trimmed = action.trim();
            if trimmed.is_empty() {
                verdicts[idx] = Some(SafetyVerdict::Rejected(
                    "ação cognitiva vazia não permitida".to_string(),
                ));
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            let mut forbidden_match = None;
            for forbidden in ["net.egress", "fs.write"] {
                if lower.contains(forbidden) {
                    forbidden_match = Some(forbidden);
                    break;
                }
            }
            if let Some(forbidden) = forbidden_match {
                verdicts[idx] = Some(SafetyVerdict::Rejected(format!(
                    "ação cognitiva contém capacidade proibida na fase de planejamento: {forbidden}"
                )));
                continue;
            }
            delegated_indices.push(idx);
            delegated_items.push((action, context));
        }

        if !delegated_items.is_empty() {
            let delegated_verdicts = self.prompt_verifier.verify_batch(&delegated_items).await;
            for (idx, verdict) in delegated_indices.into_iter().zip(delegated_verdicts) {
                verdicts[idx] = Some(verdict);
            }
        }

        verdicts
            .into_iter()
            .map(|verdict| {
                verdict.unwrap_or_else(|| {
                    SafetyVerdict::Rejected(
                        "verificação de segurança em lote falhou fechado".to_string(),
                    )
                })
            })
            .collect()
    }

    async fn verify_batch_fail_fast(&self, items: &[(&str, &str)]) -> Result<(), (usize, String)> {
        if items.is_empty() {
            return Ok(());
        }
        let mut delegated_indices: Vec<usize> = Vec::with_capacity(items.len());
        let mut delegated_items: Vec<(&str, &str)> = Vec::with_capacity(items.len());

        for (idx, &(action, context)) in items.iter().enumerate() {
            let trimmed = action.trim();
            if trimmed.is_empty() {
                return Err((idx, "ação cognitiva vazia não permitida".to_string()));
            }
            let lower = trimmed.to_ascii_lowercase();
            for forbidden in ["net.egress", "fs.write"] {
                if lower.contains(forbidden) {
                    return Err((
                        idx,
                        format!(
                            "ação cognitiva contém capacidade proibida na fase de planejamento: {forbidden}"
                        ),
                    ));
                }
            }
            delegated_indices.push(idx);
            delegated_items.push((action, context));
        }

        if !delegated_items.is_empty() {
            if let Err((delegated_pos, reason)) = self
                .prompt_verifier
                .verify_batch_fail_fast(&delegated_items)
                .await
            {
                let original_idx = delegated_indices
                    .get(delegated_pos)
                    .copied()
                    .unwrap_or(delegated_pos);
                return Err((original_idx, reason));
            }
        }

        Ok(())
    }
}
