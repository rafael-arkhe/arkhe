//! Camada 2 — Contenção determinística (`arkhe-kernel-baremetal` + política constitucional).
//!
//! Antes de liberar qualquer ferramenta proposta pela Camada 1:
//! 1. Verifica a integridade da política constitucional vigente e os tokens de
//!    capacidade ([`CapabilityToken`]), incluindo validade temporal (`expires_at`).
//! 2. Registra deterministicamente o evento na cadeia temporal
//!    [`TemporalHashChain`] do `arkhe-kernel-baremetal` e aciona o `watchdog` de liveness.

use std::sync::atomic::Ordering;
use std::time::Duration;

use arkhe_kernel::temporal_chain::TemporalHashChain;
use arkhe_kernel::watchdog;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::cognition::CognitiveProposal;
use crate::error::DaemonError;

/// Token de capacidade concedendo a um sujeito um conjunto de ações sobre recursos.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityToken {
    /// Identificador único do token.
    pub token_id: String,
    /// Sujeito autorizado pelo token (ou `"*"` para curinga).
    pub subject: String,
    /// Ações permitidas pelo token (ex.: `"tool:echo_tool"`).
    pub actions: Vec<String>,
    /// Recursos permitidos pelo token (ex.: `"local://echo"`).
    pub resources: Vec<String>,
    /// Instante de expiração do token, se houver.
    pub expires_at: Option<DateTime<Utc>>,
}

impl CapabilityToken {
    /// Retorna `true` quando o token autoriza `action` em `resource`.
    ///
    /// A expiração temporal é verificada pelo chamador via [`Self::expires_at`].
    pub fn can(&self, action: &str, resource: &str) -> bool {
        self.actions.iter().any(|a| a == action) && self.resources.iter().any(|r| r == resource)
    }
}

/// Selo determinístico de política constitucional verificado antes de cada decisão.
#[derive(Debug, Clone)]
struct ConstitutionalPolicy {
    version: u64,
    articles: Vec<&'static str>,
    seal: [u8; 32],
}

impl ConstitutionalPolicy {
    fn default_policy() -> Self {
        let version = 1;
        let articles = vec![
            "I-01: fail-closed em toda falha de contenção, verificação formal ou enclave TEE",
            "I-02: toda execução de ferramenta exige CapabilityToken válido e não expirado",
            "I-03: todo evento aprovado é encadeado na TemporalHashChain antes da execução",
        ];
        let seal = Self::compute_seal(version, &articles);
        Self {
            version,
            articles,
            seal,
        }
    }

    fn compute_seal(version: u64, articles: &[&str]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"arkhe-agi-daemon:constitution:v1:");
        hasher.update(&version.to_le_bytes());
        for article in articles {
            hasher.update(article.as_bytes());
            hasher.update(&[0u8]);
        }
        *hasher.finalize().as_bytes()
    }

    fn verify(&self) -> Result<(), DaemonError> {
        let expected = Self::compute_seal(self.version, &self.articles);
        if expected != self.seal {
            return Err(DaemonError::ContainmentDenied(
                "selo de integridade da política constitucional inválido".to_string(),
            ));
        }
        Ok(())
    }

    fn version(&self) -> u64 {
        self.version
    }
}

/// Decisão determinística emitida pela Camada 2 após aprovação.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainmentDecision {
    /// Versão constitucional aplicada na avaliação.
    pub constitution_version: u64,
    /// Hash hexadecimal do bloco gravado na `TemporalHashChain` do `arkhe-kernel`.
    pub temporal_block_hash_hex: String,
    /// Altura atual da cadeia temporal após o registro.
    pub chain_height: u64,
    /// Ferramentas aprovadas para prosseguir à verificação formal e execução.
    pub approved_tools: Vec<String>,
}

/// Módulo de contenção determinística combinando `arkhe-kernel-baremetal` e tokens de capacidade.
pub struct DeterministicContainment {
    constitution: ConstitutionalPolicy,
    capability_tokens: Vec<CapabilityToken>,
    denied_tools: Vec<String>,
    temporal_chain: Mutex<Box<TemporalHashChain>>,
}

impl DeterministicContainment {
    /// Inicializa o módulo de contenção com a política constitucional padrão,
    /// tokens de capacidade autorizados e watchdog do `arkhe-kernel-baremetal`.
    pub fn new(
        capability_tokens: Vec<CapabilityToken>,
        denied_tools: Vec<String>,
        watchdog_timeout: Duration,
    ) -> Result<Self, DaemonError> {
        let constitution = ConstitutionalPolicy::default_policy();
        constitution.verify()?;
        watchdog::init(watchdog_timeout);

        Ok(Self {
            constitution,
            capability_tokens,
            denied_tools,
            temporal_chain: Mutex::new(Box::new(TemporalHashChain::new(1))),
        })
    }

    /// Retorna a altura atual da `TemporalHashChain` do `arkhe-kernel`.
    pub async fn chain_height(&self) -> u64 {
        self.temporal_chain
            .lock()
            .await
            .header
            .block_count
            .load(Ordering::SeqCst)
    }

    /// Avalia deterministicamente a proposta cognitiva antes de qualquer ferramenta ser liberada.
    pub async fn evaluate(
        &self,
        subject: &str,
        proposal: &CognitiveProposal,
    ) -> Result<ContainmentDecision, DaemonError> {
        let now = Utc::now();
        self.constitution.verify()?;
        let active_version = self.constitution.version();

        // Valida políticas de contenção para cada ferramenta proposta.
        let mut approved_tools = Vec::with_capacity(proposal.proposed_tools.len());
        for tool in &proposal.proposed_tools {
            if self.denied_tools.iter().any(|d| d == &tool.name) {
                return Err(DaemonError::ContainmentDenied(format!(
                    "ferramenta '{}' explicitamente bloqueada pela política de contenção",
                    tool.name
                )));
            }

            let action_key = format!("tool:{}", tool.name);
            let authorized = self.capability_tokens.iter().any(|tok| {
                let subject_ok = tok.subject == subject || tok.subject == "*";
                let not_expired = tok.expires_at.map(|exp| exp > now).unwrap_or(true);
                let allows_action =
                    tok.can(&action_key, &tool.resource) || tok.can(&tool.name, &tool.resource);
                subject_ok && not_expired && allows_action
            });

            if !authorized {
                return Err(DaemonError::ContainmentDenied(format!(
                    "sujeito '{}' sem CapabilityToken válido em arkhe-governance para ferramenta '{}' no recurso '{}'",
                    subject, tool.name, tool.resource
                )));
            }

            approved_tools.push(tool.name.clone());
        }

        // Registra o selo determinístico no `arkhe-kernel` (TemporalHashChain + watchdog).
        watchdog::kick();
        let canonical = serde_json::to_vec(&(
            subject,
            &proposal.session_id,
            &proposal.plan_summary,
            &approved_tools,
            active_version,
        ))
        .map_err(|e| {
            DaemonError::ContainmentDenied(format!("falha ao serializar evento de contenção: {e}"))
        })?;

        let (block_hash, chain_height) = {
            let mut chain = self.temporal_chain.lock().await;
            let hash = chain.add_block(&canonical);
            let height = chain.header.block_count.load(Ordering::SeqCst);
            (hash, height)
        };

        Ok(ContainmentDecision {
            constitution_version: active_version,
            temporal_block_hash_hex: hex::encode(block_hash),
            chain_height,
            approved_tools,
        })
    }
}
