//! Camada 2 — Contenção determinística (`arkhe-kernel` + `arkhe-governance`).
//!
//! Antes de liberar qualquer ferramenta proposta pela Camada 1:
//! 1. Verifica a constituição vigente em [`ConstitutionStore`] e os tokens de
//!    capacidade ([`CapabilityToken`]) de `arkhe-governance`, incluindo
//!    validade temporal (`expires_at`).
//! 2. Registra deterministicamente o evento na cadeia temporal
//!    [`TemporalHashChain`] do `arkhe-kernel` e aciona o `watchdog` de liveness.

use std::sync::atomic::Ordering;
use std::time::Duration;

use arkhe_governance::capability::CapabilityToken;
use arkhe_governance::{paper_defaults, ConstitutionStore};
use arkhe_kernel::temporal_chain::TemporalHashChain;
use arkhe_kernel::watchdog;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::cognition::CognitiveProposal;
use crate::error::DaemonError;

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

/// Módulo de contenção determinística combinando `arkhe-kernel` e `arkhe-governance`.
pub struct DeterministicContainment {
    constitution_store: ConstitutionStore,
    capability_tokens: Vec<CapabilityToken>,
    denied_tools: Vec<String>,
    temporal_chain: Mutex<Box<TemporalHashChain>>,
}

impl DeterministicContainment {
    /// Inicializa o módulo de contenção com a constituição padrão (`paper_defaults()`),
    /// tokens de capacidade autorizados e watchdog do `arkhe-kernel`.
    pub fn new(
        capability_tokens: Vec<CapabilityToken>,
        denied_tools: Vec<String>,
        watchdog_timeout: Duration,
    ) -> Result<Self, DaemonError> {
        let constitution_store =
            ConstitutionStore::new(paper_defaults(), Utc::now()).map_err(|e| {
                DaemonError::ContainmentDenied(format!("falha ao carregar constituição: {e}"))
            })?;
        watchdog::init(watchdog_timeout);

        Ok(Self {
            constitution_store,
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
        self.constitution_store.verify().map_err(|e| {
            DaemonError::ContainmentDenied(format!(
                "cadeia de auditoria constitucional inválida em arkhe-governance: {e}"
            ))
        })?;
        let active_version = self
            .constitution_store
            .history()
            .last()
            .map(|v| u64::from(v.version()))
            .unwrap_or(1);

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
