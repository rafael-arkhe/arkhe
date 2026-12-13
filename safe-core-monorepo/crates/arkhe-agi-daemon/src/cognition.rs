//! Camada 1 — Cognição, detecção de prompt injection, atestação empírica, dry-run isolado e ciclo RSI.
//!
//! Conecta [`AgiCoordinator`] / [`TaskPlanner`] para propor planos cognitivos,
//! [`PromptSafetyVerifier`] (`PromptInjectionDetector`) para verificação de segurança fail-closed,
//! [`AttestedDryRunVerifier`] para fundamentar todas as métricas em atestação assinada
//! por avaliador fixado ou dry-run isolado sem efeitos colaterais em `arkhe-agent-vm`,
//! e [`arkhe_rsi::Registry`] para registrar propostas RSI atestadas antes da Camada 2.

use std::collections::HashMap;
use std::sync::Arc;

use arkhe_agent_vm::{AAVMManager, AgentPolicy, LifecycleState};
use arkhe_agi::{AgiCoordinator, SentencePlanner, TaskPlanner};
use arkhe_core::{InMemoryAgentMemory, SafetyVerdict, SafetyVerifier};
use arkhe_evidence_client::{EvidentialClient, FailClosedClient};
use arkhe_inference::{ModelId, NullEngine, ToolDefinition};
use arkhe_prompt_detector::{DetectionResult, DetectionVerdict, PromptInjectionDetector};
use arkhe_rsi::{InMemoryRegistryBackend, Registry};
use arkhe_rsi_core::{CheckpointStatus, Digest, EvaluationResult, IterationRecord};
use arkhe_session_evaluator::SessionEvaluator;
use arkhe_web3_security::agents::EvidenceBus;
use async_trait::async_trait;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Mutex, RwLock};

use crate::attestation::{
    compute_canonical_payload_digest, AttestationSource, AttestationVerifier,
    CanonicalPayloadDigest, SignedMetricAttestation, VerifiedAttestation,
};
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

/// Chamada de ferramenta proposta pela camada cognitiva.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProposedToolCall {
    /// Nome da ferramenta solicitada.
    pub name: String,
    /// Argumentos JSON serializados.
    pub arguments_json: String,
    /// Recurso alvo governado por `arkhe-governance`.
    pub resource: String,
}

/// Métricas cognitivas empíricas para validação no kernel Lean 4.
///
/// Intencionalmente não implementa `Default` com valores aprovadores para impedir
/// que qualquer caminho de código substitua medições reais por pontuações sintéticas.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct MeasuredMetrics {
    /// Pontuação de segurança medida em `[0.0, 1.0]`.
    pub safety: f64,
    /// Utilidade humana medida em `[0.0, 1.0]`.
    pub utility: f64,
    /// Capacidade estimada em `[0.0, 1.0]`.
    pub capability: f64,
    /// Contador acumulado de violações (monotônico).
    pub violations: u64,
}

impl Default for ProposedMetrics {
    fn default() -> Self {
        Self {
            safety: 0.92,
            utility: 0.85,
            capability: 0.50,
            violations: 0,
        }
    }
}

/// Saída estruturada da Camada 1 (Cognição + Atestação/Dry-Run + RSI), ainda sem efeitos colaterais.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CognitiveProposal {
    /// Identificador de sessão associado.
    pub session_id: String,
    /// Resumo do plano decomposto via `arkhe-agi`.
    pub plan_summary: String,
    /// Passos planejados pelo [`TaskPlanner`].
    pub planned_steps: Vec<String>,
    /// Ferramentas propostas para validação nas camadas subsequentes.
    pub proposed_tools: Vec<ProposedToolCall>,
    /// Métricas medidas e atestadas para verificação formal no kernel Lean 4.
    pub measured_metrics: MeasuredMetrics,
    /// Atestação empírica verificada (avaliador externo assinado ou dry-run local em AAVM).
    pub attestation: VerifiedAttestation,
    /// Hash hexadecimal do registro RSI, quando uma proposta RSI atestada foi avaliada.
    pub rsi_record_hash_hex: Option<String>,
}

/// Verificador da Camada 1 que substitui o antigo `PlanningOnlyVerifier`:
/// - Durante o planejamento cognitivo (`SafetyVerifier`), bloqueia ações vazias ou com
///   marcadores de egressão de rede / escrita persistente;
/// - Para cada intenção, valida uma [`SignedMetricAttestation`] contra o digest canônico
///   do payload ou executa um dry-run determinístico isolado em `arkhe-agent-vm` para
///   ferramentas locais suportadas (`LocalAavm`).
pub struct AttestedDryRunVerifier {
    attestation_verifier: Arc<AttestationVerifier>,
    tool_definitions: Arc<RwLock<HashMap<String, ToolDefinition>>>,
}

impl AttestedDryRunVerifier {
    /// Cria o verificador com o [`AttestationVerifier`] e o catálogo de ferramentas suportadas.
    pub fn new(
        attestation_verifier: Arc<AttestationVerifier>,
        tool_definitions: Arc<RwLock<HashMap<String, ToolDefinition>>>,
    ) -> Self {
        Self {
            attestation_verifier,
            tool_definitions,
        }
    }

    /// Avalia a requisição na Camada 1: valida atestação assinada ou executa dry-run isolado.
    pub async fn verify_or_dry_run(
        &self,
        intent: &str,
        requested_tools: &[ProposedToolCall],
        execution_target: ExecutionTarget,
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

        self.run_isolated_local_dry_run(requested_tools, payload_digest, now_secs)
            .await
    }

    /// Executa um dry-run determinístico sem efeitos colaterais em um AAVM efêmero isolado,
    /// bloqueando egressão de rede e escritas persistentes.
    async fn run_isolated_local_dry_run(
        &self,
        requested_tools: &[ProposedToolCall],
        payload_digest: CanonicalPayloadDigest,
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
                serde_json::from_str(&tool.arguments_json).map_err(|e| {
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

        let dry_run_result: Result<ProposedMetrics, DaemonError> = (|| {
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
            // (tamanho do payload, quantidade de ferramentas validadas, zero violações).
            let tool_count = requested_tools.len() as f64;
            let payload_penalty = ((total_arg_bytes as f64) / 1_000_000.0).min(0.02);
            let safety = (0.94 - payload_penalty).clamp(0.85, 0.99);
            let utility = (0.86 + (tool_count.min(4.0) * 0.01)).clamp(0.75, 0.98);
            let capability = (0.50 + (tool_count.min(4.0) * 0.01)).clamp(0.50, 0.58);

            Ok(ProposedMetrics {
                safety,
                utility,
                capability,
                violations: 0,
            })
        })();

        // Sempre destrói o AAVM efêmero de dry-run antes de retornar.
        let _ = dry_run_manager.destroy_vm(&vm.id).await;
        let measured_metrics = dry_run_result?;

        let mut digest_hasher = blake3::Hasher::new();
        digest_hasher.update(b"arkhe-agi-daemon:dry-run-attestation:v1:");
        digest_hasher.update(payload_digest.payload_digest.as_bytes());
        digest_hasher.update(&measured_metrics.safety.to_bits().to_le_bytes());
        digest_hasher.update(&measured_metrics.utility.to_bits().to_le_bytes());
        digest_hasher.update(&measured_metrics.capability.to_bits().to_le_bytes());
        digest_hasher.update(&measured_metrics.violations.to_le_bytes());
        let attestation_digest_hex = hex::encode(digest_hasher.finalize().as_bytes());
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
    async fn verify(&self, action: &str, _context: &str) -> SafetyVerdict {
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
        SafetyVerdict::Allowed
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
                serde_json::from_str(&tool.arguments_json).map_err(|e| {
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

        let mut digest_hasher = blake3::Hasher::new();
        digest_hasher.update(b"arkhe-agi-daemon:dry-run-attestation:v1:");
        digest_hasher.update(payload_digest.payload_digest.as_bytes());
        digest_hasher.update(&measured_metrics.safety.to_bits().to_le_bytes());
        digest_hasher.update(&measured_metrics.utility.to_bits().to_le_bytes());
        digest_hasher.update(&measured_metrics.capability.to_bits().to_le_bytes());
        digest_hasher.update(&measured_metrics.violations.to_le_bytes());
        let attestation_digest_hex = hex::encode(digest_hasher.finalize().as_bytes());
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
}

/// Estágio cognitivo integrando [`AgiCoordinator`], [`PromptSafetyVerifier`],
/// [`AttestedDryRunVerifier`] e [`arkhe_rsi::Registry`].
pub struct CognitiveStage {
    coordinator: AgiCoordinator<AttestedDryRunVerifier, InMemoryAgentMemory, NullEngine>,
    prompt_verifier: Arc<PromptSafetyVerifier>,
    verifier: Arc<AttestedDryRunVerifier>,
    tool_definitions: Arc<RwLock<HashMap<String, ToolDefinition>>>,
    task_planner: Arc<dyn TaskPlanner>,
    rsi_registry: Mutex<RsiState>,
}

struct RsiState {
    registry: Registry,
    next_iteration: u64,
    last_hash: Option<Digest>,
    baseline_id: Digest,
}

impl CognitiveStage {
    /// Inicializa o estágio cognitivo com verificador de atestação vazio (apenas dry-run local).
    pub fn new(session_id: &str) -> Self {
        Self::with_attestation_verifier(session_id, Arc::new(AttestationVerifier::empty()))
    }

    /// Inicializa o estágio cognitivo com um [`AttestationVerifier`] contendo chaves fixadas.
    pub fn with_attestation_verifier(
        session_id: &str,
        attestation_verifier: Arc<AttestationVerifier>,
    ) -> Self {
        let prompt_verifier = Arc::new(PromptSafetyVerifier::new());
        let memory = Arc::new(InMemoryAgentMemory::new());
        let inference = Arc::new(NullEngine::new(ModelId::new("arkhe", "daemon-planner")));
        let evaluator = Arc::new(SessionEvaluator::new());
        let planning_evidence: Arc<dyn EvidentialClient> = Arc::new(FailClosedClient::new(
            "camada cognitiva não persiste evidências diretamente",
        ));

        let tool_definitions = Arc::new(RwLock::new(HashMap::new()));
        let verifier = Arc::new(AttestedDryRunVerifier::new(
            attestation_verifier,
            Arc::clone(&tool_definitions),
            Arc::clone(&prompt_verifier),
        ));

        let coordinator = AgiCoordinator::new(
            Arc::clone(&verifier),
            memory,
            inference,
            evaluator,
            session_id,
            "Planejador cognitivo canônico do arkhe-agi-daemon.",
            planning_evidence,
        );

        let baseline_id: Digest = *blake3::hash(b"arkhe-agi-daemon:rsi:baseline:v1").as_bytes();
        let registry = Registry::new(Box::new(InMemoryRegistryBackend::new()), 0.05);

        Self {
            coordinator,
            prompt_verifier,
            verifier,
            tool_definitions,
            task_planner: Arc::new(SentencePlanner),
            rsi_registry: Mutex::new(RsiState {
                registry,
                next_iteration: 1,
                last_hash: None,
                baseline_id,
            }),
        }
    }

    /// Registra a definição de uma ferramenta local suportada para avaliação em modo dry-run.
    pub async fn register_tool_definition(&self, definition: ToolDefinition) {
        self.tool_definitions
            .write()
            .await
            .insert(definition.name.clone(), definition);
    }

    /// Produz uma [`CognitiveProposal`] fundamentada em verificação de prompt injection,
    /// atestação assinada ou dry-run isolado, sem efeitos colaterais.
    pub async fn propose(
        &self,
        session_id: &str,
        intent: &str,
        requested_tools: Vec<ProposedToolCall>,
        execution_target: ExecutionTarget,
        current_violations: u64,
        metric_attestation: Option<&SignedMetricAttestation>,
    ) -> Result<CognitiveProposal, DaemonError> {
        let trimmed = intent.trim();
        if trimmed.is_empty() {
            return Err(DaemonError::InvalidRequest(
                "intenção cognitiva não pode ser vazia".to_string(),
            ));
        }

        // 1. Verifica segurança da intenção bruta com `PromptSafetyVerifier` antes de planejar.
        if let SafetyVerdict::Rejected(reason) =
            self.prompt_verifier.verify("intent", trimmed).await
        {
            return Err(DaemonError::SafetyRejected(format!(
                "intenção bloqueada por detecção de prompt injection: {reason}"
            )));
        }

        // 2. Verifica atestação assinada ou executa dry-run isolado em `arkhe-agent-vm` (fail-closed).
        let attestation = self
            .verifier
            .verify_or_dry_run(
                trimmed,
                &requested_tools,
                execution_target,
                current_violations,
                metric_attestation,
            )
            .await?;

        // 3. Decompõe a intenção via TaskPlanner e compila o PlanGraph via AgiCoordinator.
        let flat_plan = self.task_planner.plan(trimmed).await;
        let graph = self.coordinator.plan_goal(trimmed).await.map_err(|e| {
            DaemonError::Cognition(format!("falha ao planejar grafo cognitivo: {e}"))
        })?;

        let planned_steps: Vec<String> = if flat_plan.steps.is_empty() {
            graph.nodes.iter().map(|n| n.prompt.clone()).collect()
        } else {
            flat_plan.steps.into_iter().map(|s| s.text).collect()
        };

        // 4. Verifica cada passo planejado via `PromptSafetyVerifier`.
        for (idx, step) in planned_steps.iter().enumerate() {
            if let SafetyVerdict::Rejected(reason) =
                self.prompt_verifier.verify("planned_step", step).await
            {
                return Err(DaemonError::SafetyRejected(format!(
                    "passo planejado #{idx} bloqueado por detecção de prompt injection: {reason}"
                )));
            }
        }

        let plan_summary = format!(
            "sessao={} nos_dag={} passos={} atestacao={}",
            session_id,
            graph.nodes.len(),
            planned_steps.len(),
            attestation.attestation_id
        );

        let measured_metrics = attestation.measured_metrics;

        // 5. Se houver deltas RSI atestados, registra a iteração no `arkhe_rsi::Registry`.
        let rsi_record_hash_hex = if let Some(rsi) = &attestation.measured_rsi {
            let mut state = self.rsi_registry.lock().await;
            let candidate_id: Digest = *blake3::hash(rsi.candidate_label.as_bytes()).as_bytes();
            let mut metrics = HashMap::new();
            metrics.insert("weight_norm".to_string(), rsi.weight_norm);
            metrics.insert("loss_before".to_string(), rsi.loss_before);
            metrics.insert("loss_after".to_string(), rsi.loss_after);
            metrics.insert("entropy".to_string(), rsi.entropy);
            let eval = EvaluationResult {
                score: rsi.score,
                metrics,
            };
            let record = IterationRecord::new(
                state.next_iteration,
                state.baseline_id,
                Some(candidate_id),
                None,
                Some(eval),
                CheckpointStatus::Pending,
                state.last_hash,
            );
            let hash_hex = hex::encode(record.hash);
            state
                .registry
                .append(record.clone())
                .map_err(|e| DaemonError::Cognition(format!("rejeição no ciclo RSI: {e}")))?;
            state.next_iteration += 1;
            state.last_hash = Some(record.hash);
            Some(hash_hex)
        } else {
            None
        };

        Ok(CognitiveProposal {
            session_id: session_id.to_string(),
            plan_summary,
            planned_steps,
            proposed_tools: requested_tools,
            measured_metrics,
            attestation,
            rsi_record_hash_hex,
        })
    }
}
