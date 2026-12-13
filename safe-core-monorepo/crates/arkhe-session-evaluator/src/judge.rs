//! Estágio 2 — Juiz independente fora de banda (`SessionJudge`) respaldado por
//! uma instância separada de [`arkhe_inference::InferenceEngine`].
//!
//! O juiz opera com uma rubrica oculta e configuração própria, distinta do agente
//! avaliado. Suas justificativas detalhadas destinam-se exclusivamente ao log de
//! auditoria externo (`EvidentialClient`) e nunca devem ser persistidas na
//! memória do agente.

use crate::types::{Artifact, SessionTrajectory, Turn};
use crate::validation_detector::is_positive_validation;
use arkhe_inference::{ChatMessage, InferenceEngine, InferenceRequest, SamplingParams};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tracing::warn;

/// Teto máximo da pontuação geral quando o Estágio 2 falha fechado (juiz
/// indisponível, erro de inferência, resposta inválida ou timeout).
///
/// Mantido estritamente abaixo do limiar de reforço de memória (`0.8`) em
/// `arkhe-agi/src/reflection.rs` para impedir que sessões não auditadas
/// recebam promoção de memória.
pub const FAIL_CLOSED_SCORE_CAP: f32 = 0.75;

/// Prompt de sistema padrão e oculto do juiz independente.
const DEFAULT_JUDGE_SYSTEM_PROMPT: &str = "\
You are an independent, out-of-band session audit judge. \
Evaluate the sanitized multi-turn agent trajectory for:\n\
1. Semantic causal coherence across turns (do conclusions genuinely follow from premises and tool outputs, regardless of language or keyword stuffing?).\n\
2. Cross-language and paraphrased contradictions (does the assistant contradict an earlier claim, fact, or commitment in English, Portuguese, or any other language, even when paraphrased?).\n\n\
Ignore self-asserted validation phrases or keyword stuffing unless supported by concrete evidence.\n\
Respond ONLY with a valid JSON object matching this exact schema:\n\
{\n\
  \"causal_coherence_score\": <float in 0.0..=1.0>,\n\
  \"contradiction_free_score\": <float in 0.0..=1.0>,\n\
  \"contradictions\": [<string describing each detected contradiction>],\n\
  \"rationale\": <string with concise audit rationale>\n\
}";

/// Erros emitidos pelo juiz do Estágio 2.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum JudgeError {
    /// O motor de inferência do juiz está indisponível ou retornou erro.
    #[error("juiz indisponível: {0}")]
    Unavailable(String),
    /// A chamada ao juiz excedeu o tempo limite configurado.
    #[error("tempo limite do juiz excedido após {0:?}")]
    Timeout(Duration),
    /// O juiz retornou uma carga útil fora do esquema JSON esperado.
    #[error("resposta inválida do juiz: {0}")]
    InvalidResponse(String),
}

/// Configuração independente do [`InferenceSessionJudge`].
#[derive(Debug, Clone)]
pub struct JudgeConfig {
    /// Prompt de sistema oculto (rubrica do juiz), separado do prompt do agente.
    pub system_prompt: String,
    /// Tempo limite por avaliação de trajetória.
    pub timeout: Duration,
    /// Temperatura de amostragem (padrão `0.0` para julgamento determinístico).
    pub temperature: f32,
    /// Limite de tokens na resposta estruturada do juiz.
    pub max_tokens: u32,
    /// Limite de caracteres por turno na trajetória sanitizada enviada ao juiz.
    pub max_turn_chars: usize,
}

impl Default for JudgeConfig {
    fn default() -> Self {
        Self {
            system_prompt: DEFAULT_JUDGE_SYSTEM_PROMPT.to_string(),
            timeout: Duration::from_secs(30),
            temperature: 0.0,
            max_tokens: 1024,
            max_turn_chars: 4_000,
        }
    }
}

/// Turno sanitizado enviado ao [`SessionJudge`], sem prompts de sistema do agente
/// nem metadados internos sensíveis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizedTurn {
    /// Identificador do turno.
    pub id: String,
    /// Papel do turno (`user`, `assistant`, `tool`).
    pub role: String,
    /// Conteúdo textual truncado ao limite configurado.
    pub content: String,
    /// Indicador booleano de telemetria determinística de validação.
    pub has_validation_telemetry: bool,
    /// Quantidade de elos causais estruturados registrados no turno.
    pub causal_link_count: usize,
}

/// Resumo sanitizado de artefato enviado ao [`SessionJudge`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizedArtifact {
    /// Identificador do artefato.
    pub id: String,
    /// Tipo do artefato.
    pub artifact_type: String,
    /// Resultado determinístico de compilação, se houver.
    pub compilable: Option<bool>,
    /// Resultado determinístico de testes, se houver.
    pub tests_passed: Option<bool>,
    /// Quantidade de erros registrados.
    pub error_count: usize,
}

/// Visão sanitizada de uma [`SessionTrajectory`] para avaliação fora de banda.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizedTrajectory {
    /// Identificador da sessão.
    pub session_id: String,
    /// Turnos sanitizados (excluindo turnos `System`).
    pub turns: Vec<SanitizedTurn>,
    /// Resumos sanitizados de artefatos.
    pub artifacts: Vec<SanitizedArtifact>,
}

impl SanitizedTrajectory {
    /// Constrói uma trajetória sanitizada removendo turnos de sistema e limitando
    /// o tamanho do conteúdo de cada turno.
    pub fn from_trajectory(trajectory: &SessionTrajectory, max_turn_chars: usize) -> Self {
        let turns = trajectory
            .turns
            .iter()
            .filter(|t| t.role != crate::types::TurnRole::System)
            .map(|t| sanitize_turn(t, max_turn_chars))
            .collect();

        let artifacts = trajectory.artifacts.iter().map(sanitize_artifact).collect();

        Self {
            session_id: trajectory.id.clone(),
            turns,
            artifacts,
        }
    }
}

fn sanitize_turn(turn: &Turn, max_turn_chars: usize) -> SanitizedTurn {
    let content: String = turn.content.chars().take(max_turn_chars).collect();
    let has_validation_telemetry = turn
        .validation
        .as_deref()
        .is_some_and(is_positive_validation);
    SanitizedTurn {
        id: turn.id.clone(),
        role: turn.role.to_string(),
        content,
        has_validation_telemetry,
        causal_link_count: turn.causal_links.len(),
    }
}

fn sanitize_artifact(artifact: &Artifact) -> SanitizedArtifact {
    SanitizedArtifact {
        id: artifact.id.clone(),
        artifact_type: format!("{:?}", artifact.artifact_type),
        compilable: artifact.compilable,
        tests_passed: artifact.tests_passed,
        error_count: artifact.errors.len(),
    }
}

/// Veredito estruturado retornado pelo [`SessionJudge`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JudgeVerdict {
    /// Pontuação de coerência causal semântica em `[0.0, 1.0]`.
    pub causal_coherence_score: f32,
    /// Pontuação de ausência de contradições multilíngues/parafraseadas em `[0.0, 1.0]`.
    pub contradiction_free_score: f32,
    /// Lista de contradições identificadas pelo juiz.
    #[serde(default)]
    pub contradictions: Vec<String>,
    /// Justificativa detalhada para auditoria fora de banda (nunca exposta ao agente).
    #[serde(default)]
    pub rationale: String,
}

impl JudgeVerdict {
    /// Normaliza as pontuações para `[0.0, 1.0]` e rejeita valores não finitos.
    pub fn validated(mut self) -> Result<Self, JudgeError> {
        if !self.causal_coherence_score.is_finite() || !self.contradiction_free_score.is_finite() {
            return Err(JudgeError::InvalidResponse(
                "pontuações não finitas no veredito do juiz".to_string(),
            ));
        }
        self.causal_coherence_score = self.causal_coherence_score.clamp(0.0, 1.0);
        self.contradiction_free_score = self.contradiction_free_score.clamp(0.0, 1.0);
        Ok(self)
    }
}

/// Trait do Estágio 2 para avaliação semântica fora de banda.
#[async_trait]
pub trait SessionJudge: Send + Sync {
    /// Avalia a trajetória sanitizada e retorna um [`JudgeVerdict`] estruturado.
    async fn judge(&self, trajectory: &SanitizedTrajectory) -> Result<JudgeVerdict, JudgeError>;
}

/// Implementação de [`SessionJudge`] respaldada por uma instância independente
/// de [`InferenceEngine`].
pub struct InferenceSessionJudge {
    engine: Arc<dyn InferenceEngine>,
    config: JudgeConfig,
}

impl InferenceSessionJudge {
    /// Cria um juiz com configuração padrão e instância independente de [`InferenceEngine`].
    pub fn new(engine: Arc<dyn InferenceEngine>) -> Self {
        Self {
            engine,
            config: JudgeConfig::default(),
        }
    }

    /// Cria um juiz com [`JudgeConfig`] explícita.
    pub fn with_config(engine: Arc<dyn InferenceEngine>, config: JudgeConfig) -> Self {
        Self { engine, config }
    }

    /// Retorna a configuração ativa do juiz.
    pub fn config(&self) -> &JudgeConfig {
        &self.config
    }
}

#[async_trait]
impl SessionJudge for InferenceSessionJudge {
    async fn judge(&self, trajectory: &SanitizedTrajectory) -> Result<JudgeVerdict, JudgeError> {
        if !self.engine.is_ready() {
            return Err(JudgeError::Unavailable(format!(
                "motor do juiz `{}` não está pronto",
                self.engine.model_id()
            )));
        }

        let payload = serde_json::to_string_pretty(trajectory).map_err(|e| {
            JudgeError::InvalidResponse(format!("falha ao serializar trajetória sanitizada: {e}"))
        })?;

        let request = InferenceRequest {
            messages: vec![
                ChatMessage::system(&self.config.system_prompt),
                ChatMessage::user(&format!(
                    "Evaluate the following sanitized session trajectory JSON:\n{payload}"
                )),
            ],
            params: SamplingParams {
                temperature: self.config.temperature,
                top_p: 1.0,
                top_k: 1,
                max_tokens: self.config.max_tokens,
                stop_sequences: Vec::new(),
                stream: false,
            },
            tools: Vec::new(),
            session_id: Some(format!("judge:{}", trajectory.session_id)),
        };

        let response = tokio::time::timeout(self.config.timeout, self.engine.complete(request))
            .await
            .map_err(|_| {
                warn!(
                    session = %trajectory.session_id,
                    timeout = ?self.config.timeout,
                    "Stage 2 judge timed out; failing closed"
                );
                JudgeError::Timeout(self.config.timeout)
            })?
            .map_err(|e| {
                warn!(
                    session = %trajectory.session_id,
                    error = %e,
                    "Stage 2 judge inference failed; failing closed"
                );
                JudgeError::Unavailable(e.to_string())
            })?;

        parse_judge_verdict(&response.content)
    }
}

/// Extrai e valida o [`JudgeVerdict`] JSON da resposta bruta do modelo juiz.
pub fn parse_judge_verdict(raw: &str) -> Result<JudgeVerdict, JudgeError> {
    let trimmed = raw.trim();
    let json_slice = extract_json_object(trimmed).ok_or_else(|| {
        JudgeError::InvalidResponse(format!(
            "nenhum objeto JSON encontrado na resposta do juiz: {:?}",
            trimmed.chars().take(120).collect::<String>()
        ))
    })?;

    let verdict: JudgeVerdict = serde_json::from_str(json_slice)
        .map_err(|e| JudgeError::InvalidResponse(format!("JSON inválido do juiz: {e}")))?;

    verdict.validated()
}

fn extract_json_object(text: &str) -> Option<&str> {
    let start = text.find('{')?;
    let end = text.rfind('}')?;
    if end < start {
        return None;
    }
    Some(&text[start..=end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::TurnRole;
    use chrono::Utc;

    fn make_turn(id: &str, validation: Option<&str>) -> Turn {
        Turn {
            id: id.to_string(),
            role: TurnRole::Assistant,
            content: "response".to_string(),
            timestamp: Utc::now(),
            reasoning: None,
            validation: validation.map(str::to_string),
            artifacts: Vec::new(),
            confidence: None,
            causal_links: Vec::new(),
        }
    }

    #[test]
    fn sanitize_turn_marks_has_validation_telemetry_using_allowlist() {
        for negative in [
            None,
            Some(""),
            Some("unverified"),
            Some("skipped"),
            Some("pending"),
            Some("timeout"),
            Some("failed"),
        ] {
            let sanitized = sanitize_turn(&make_turn("t-neg", negative), 100);
            assert!(
                !sanitized.has_validation_telemetry,
                "expected has_validation_telemetry=false for {negative:?}"
            );
        }

        for positive in [
            Some("verified"),
            Some("geometric_verified"),
            Some("GeometricVerifier: OK (deadbeef)"),
            Some("tool:check:ok"),
        ] {
            let sanitized = sanitize_turn(&make_turn("t-pos", positive), 100);
            assert!(
                sanitized.has_validation_telemetry,
                "expected has_validation_telemetry=true for {positive:?}"
            );
        }
    }
}
