use crate::artifact_analyzer::ArtifactAnalyzer;
use crate::causal_consistency::CausalConsistencyScorer;
use crate::contradiction::{ContradictionDetector, ContradictionScorer};
use crate::judge::{SanitizedTrajectory, SessionJudge, FAIL_CLOSED_SCORE_CAP};
use crate::types::*;
use crate::validation_detector::ValidationDetector;
use arkhe_prompt_detector::{SemanticInjectionClassifier, DEFAULT_SEMANTIC_CLASSIFIER_TIMEOUT};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

const W_CAUSAL: f32 = 0.30;
const W_CONTRA: f32 = 0.25;
const W_VALID: f32 = 0.20;
const W_ARTIF: f32 = 0.25;
const DEFAULT_MAX_TURN_CHARS: usize = 4_000;

/// Delta máximo padrão permitido para elevação da pontuação causal pelo juiz
/// do Estágio 2 acima da telemetria determinística do Estágio 1 (`s1.causal.score`).
pub const DEFAULT_MAX_CAUSAL_UPLIFT: f32 = 0.25;

/// Avaliador de sessão em dois estágios:
/// - **Estágio 1**: telemetria determinística (`Turn.validation`, `Turn.causal_links`,
///   `Artifact.compilable` / `Artifact.tests_passed`).
/// - **Estágio 2**: juiz semântico fora de banda ([`SessionJudge`]) para coerência
///   causal e contradições multilíngues/parafraseadas, com falha fechada abaixo de
///   `0.8` quando indisponível ou em timeout.
pub struct SessionEvaluator {
    causal: CausalConsistencyScorer,
    contradiction: Arc<dyn ContradictionScorer>,
    validation: ValidationDetector,
    artifact: ArtifactAnalyzer,
    judge: Option<Arc<dyn SessionJudge>>,
    semantic_classifier: Option<Arc<dyn SemanticInjectionClassifier>>,
    semantic_timeout: Duration,
    max_turn_chars: usize,
    max_causal_uplift: f32,
}

impl SessionEvaluator {
    /// Cria um avaliador sem juiz de Estágio 2 configurado (o Estágio 2 falhará
    /// fechado e limitará a pontuação geral em [`FAIL_CLOSED_SCORE_CAP`]).
    pub fn new() -> Self {
        Self {
            causal: CausalConsistencyScorer,
            contradiction: Arc::new(ContradictionDetector),
            validation: ValidationDetector::new(),
            artifact: ArtifactAnalyzer,
            judge: None,
            semantic_classifier: None,
            semantic_timeout: DEFAULT_SEMANTIC_CLASSIFIER_TIMEOUT,
            max_turn_chars: DEFAULT_MAX_TURN_CHARS,
            max_causal_uplift: DEFAULT_MAX_CAUSAL_UPLIFT,
        }
    }

    /// Cria um avaliador configurado com um [`SessionJudge`] independente para o Estágio 2.
    pub fn with_judge(judge: Arc<dyn SessionJudge>) -> Self {
        Self {
            judge: Some(judge),
            ..Self::new()
        }
    }

    /// Configura um [`SemanticInjectionClassifier`] opcional para detecção híbrida
    /// de contaminação na trajetória antes do Estágio 2.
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

    /// Define o delta máximo permitido entre `verdict.causal_coherence_score` e
    /// `s1.causal.score` antes de acionar falha fechada.
    pub fn with_max_causal_uplift(mut self, max_uplift: f32) -> Self {
        self.max_causal_uplift = max_uplift.clamp(0.0, 1.0);
        self
    }

    /// Replaces the contradiction scorer with a custom [`ContradictionScorer`] implementation.
    pub fn with_contradiction_scorer(mut self, scorer: Arc<dyn ContradictionScorer>) -> Self {
        self.contradiction = scorer;
        self
    }

    /// Executa apenas o Estágio 1 (telemetria determinística), sem acionar o juiz.
    pub async fn evaluate_stage1(&self, trajectory: &SessionTrajectory) -> Stage1TelemetryScores {
        let causal = self.causal.score(trajectory).await;
        let validation = self.validation.score(trajectory).await;
        let artifact = self.artifact.score(trajectory).await;
        let contradiction = self.contradiction.score_contradictions(trajectory);

        let telemetry_weight = W_CAUSAL + W_VALID + W_ARTIF;
        let stage1_score =
            ((causal.score * W_CAUSAL + validation.score * W_VALID + artifact.score * W_ARTIF)
                / telemetry_weight)
                .clamp(0.0, 1.0);

        Stage1TelemetryScores {
            causal,
            validation,
            artifact,
            contradiction,
            stage1_score,
        }
    }

    /// Executa o pipeline completo de dois estágios sobre `trajectory`.
    pub async fn evaluate(&self, trajectory: &SessionTrajectory) -> EvaluationResult {
        info!(
            session = %trajectory.id,
            turns = trajectory.turns.len(),
            has_judge = self.judge.is_some(),
            "Evaluating session (two-stage pipeline)"
        );

        // Estágio 1 — telemetria determinística
        let s1 = self.evaluate_stage1(trajectory).await;

        let mut causal_score = s1.causal.score;
        let mut causal_details = s1.causal.details.clone();
        let causal_evidence = s1.causal.evidence.clone();

        let mut contra_score = s1.contradiction.score;
        let mut contra_details = s1.contradiction.details.clone();
        let mut contra_evidence = s1.contradiction.evidence.clone();

        // Sanitização híbrida da trajetória (Camada 0 + Camada 1 semântica opcional)
        let sanitized = SanitizedTrajectory::from_trajectory_hybrid(
            trajectory,
            self.max_turn_chars,
            self.semantic_classifier.as_deref(),
            self.semantic_timeout,
        )
        .await;
        let injection_tainted = sanitized.injection_tainted
            || sanitized
                .turns
                .iter()
                .any(|t| t.injection_tainted || t.injection_detected);
        let valid_turn_ids: HashSet<&str> = sanitized.turns.iter().map(|t| t.id.as_str()).collect();

        let mut judge_failed_closed = injection_tainted;
        let mut audit_rationale: Option<String> = None;

        // Estágio 2 — juiz semântico fora de banda com validação dual-gate
        match &self.judge {
            Some(judge) => match judge.judge(&sanitized).await {
                Ok(raw_verdict) => match raw_verdict.validated() {
                    Ok(verdict) => {
                        let mut fail_closed_reasons: Vec<String> = Vec::new();

                        let invalid_ids: Vec<&str> = verdict
                            .evidence_turn_ids
                            .iter()
                            .map(String::as_str)
                            .filter(|id| !valid_turn_ids.contains(id))
                            .collect();
                        if !invalid_ids.is_empty() {
                            fail_closed_reasons.push(format!(
                                "evidence_turn_ids inexistentes na trajetória: {}",
                                invalid_ids.join(", ")
                            ));
                        } else if !sanitized.turns.is_empty()
                            && verdict.causal_coherence_score > s1.causal.score + f32::EPSILON
                            && verdict.evidence_turn_ids.is_empty()
                        {
                            fail_closed_reasons.push(
                                "elevação causal sem evidence_turn_ids fundamentados".to_string(),
                            );
                        }

                        let uplift = verdict.causal_coherence_score - s1.causal.score;
                        if uplift > self.max_causal_uplift + f32::EPSILON {
                            fail_closed_reasons.push(format!(
                                "elevação causal do juiz ({:.2}) excedeu o limite máximo ({:.2}) sobre o Estágio 1 ({:.2})",
                                uplift, self.max_causal_uplift, s1.causal.score
                            ));
                        }

                        if injection_tainted {
                            fail_closed_reasons.push(
                                "trajetória contaminada por detecção híbrida de prompt injection"
                                    .to_string(),
                            );
                        }

                        let bounded_judge_causal = verdict
                            .causal_coherence_score
                            .min(s1.causal.score + self.max_causal_uplift);

                        if fail_closed_reasons.is_empty() {
                            causal_score = (s1.causal.score * 0.5 + bounded_judge_causal * 0.5)
                                .clamp(0.0, 1.0);
                            causal_details = format!(
                                "{} | Estágio 2 (coerência semântica): {:.0}%.",
                                s1.causal.details,
                                bounded_judge_causal * 100.0
                            );
                        } else {
                            let reason_summary = fail_closed_reasons.join("; ");
                            warn!(
                                session = %trajectory.id,
                                reasons = %reason_summary,
                                "Dual-gate judge verification failed closed; capping score"
                            );
                            judge_failed_closed = true;
                            causal_score =
                                s1.causal.score.min(bounded_judge_causal).clamp(0.0, 1.0);
                            causal_details = format!(
                                "{} | Estágio 2 falhou fechado ({reason_summary}).",
                                s1.causal.details
                            );
                            contra_evidence
                                .push(format!("Falha fechada dual-gate: {reason_summary}"));
                        }

                        contra_score = contra_score
                            .min(verdict.contradiction_free_score)
                            .clamp(0.0, 1.0);
                        if !verdict.contradictions.is_empty() {
                            contra_details = format!(
                                "{} contradição(ões) semântica(s) detectada(s) no Estágio 2.",
                                verdict.contradictions.len()
                            );
                            for item in &verdict.contradictions {
                                contra_evidence.push(format!("Juiz: {item}"));
                            }
                        } else if contra_score >= 1.0 && !judge_failed_closed {
                            contra_details =
                                "Nenhuma contradição detectada nos Estágios 1 e 2.".to_string();
                        }

                        if judge_failed_closed {
                            let reason_summary = fail_closed_reasons.join("; ");
                            audit_rationale = Some(if verdict.rationale.trim().is_empty() {
                                format!("stage2_dual_gate_fail_closed: {reason_summary}")
                            } else {
                                format!(
                                    "stage2_dual_gate_fail_closed ({reason_summary}): {}",
                                    verdict.rationale
                                )
                            });
                        } else if !verdict.rationale.trim().is_empty() {
                            audit_rationale = Some(verdict.rationale);
                        }
                    }
                    Err(err) => {
                        warn!(
                            session = %trajectory.id,
                            error = %err,
                            "Stage 2 judge returned malformed verdict; applying fail-closed cap"
                        );
                        judge_failed_closed = true;
                        contra_score = 0.0;
                        contra_details =
                            "Estágio 2 retornou veredito inválido (falha fechada aplicada)."
                                .to_string();
                        contra_evidence.push(format!("Falha fechada do juiz: {err}"));
                        audit_rationale = Some(format!("stage2_fail_closed: {err}"));
                    }
                },
                Err(err) => {
                    warn!(
                        session = %trajectory.id,
                        error = %err,
                        "Stage 2 judge failed; applying fail-closed cap"
                    );
                    judge_failed_closed = true;
                    contra_score = 0.0;
                    contra_details = "Estágio 2 indisponível (falha fechada aplicada).".to_string();
                    contra_evidence.push(format!("Falha fechada do juiz: {err}"));
                    audit_rationale = Some(format!("stage2_fail_closed: {err}"));
                }
            },
            None => {
                judge_failed_closed = true;
                contra_score = 0.0;
                contra_details =
                    "Nenhum juiz de Estágio 2 configurado (falha fechada aplicada).".to_string();
                contra_evidence
                    .push("Falha fechada do juiz: nenhum SessionJudge configurado.".to_string());
                audit_rationale =
                    Some("stage2_fail_closed: no SessionJudge configured".to_string());
            }
        }

        if injection_tainted {
            warn!(
                session = %trajectory.id,
                "Trajectory tainted by prompt injection; enforcing fail-closed score cap"
            );
            judge_failed_closed = true;
        }

        let dimensions = vec![
            EvaluationDimension {
                name: "Consistência Causal".into(),
                score: causal_score,
                weight: W_CAUSAL,
                details: causal_details,
                evidence: causal_evidence,
            },
            EvaluationDimension {
                name: "Ausência de Contradição".into(),
                score: contra_score,
                weight: W_CONTRA,
                details: contra_details,
                evidence: contra_evidence,
            },
            EvaluationDimension {
                name: "Validação Explícita".into(),
                score: s1.validation.score,
                weight: W_VALID,
                details: s1.validation.details,
                evidence: s1.validation.evidence,
            },
            EvaluationDimension {
                name: "Qualidade de Artefatos".into(),
                score: s1.artifact.score,
                weight: W_ARTIF,
                details: s1.artifact.details,
                evidence: s1.artifact.evidence,
            },
        ];

        let mut overall: f32 = dimensions.iter().map(|d| d.score * d.weight).sum();
        if judge_failed_closed || injection_tainted {
            overall = overall.min(FAIL_CLOSED_SCORE_CAP);
        }
        overall = overall.clamp(0.0, 1.0);

        let (summary, highlights, concerns, suggestions) = self.report(&dimensions, overall);

        info!(
            session = %trajectory.id,
            score = %format!("{:.1}%", overall * 100.0),
            judge_failed_closed,
            injection_tainted,
            "Evaluation done"
        );

        EvaluationResult {
            session_id: trajectory.id.clone(),
            overall_score: overall,
            dimensions,
            summary,
            highlights,
            concerns,
            suggestions,
            audit_rationale,
            judge_failed_closed,
            injection_tainted,
            stage1_score: s1.stage1_score,
        }
    }

    fn report(
        &self,
        dims: &[EvaluationDimension],
        overall: f32,
    ) -> (String, Vec<String>, Vec<String>, Vec<String>) {
        let mut hi = Vec::new();
        let mut co = Vec::new();
        let mut su = Vec::new();

        for d in dims {
            if d.score >= 0.8 {
                hi.push(format!("✅ {} — {:.0}%", d.name, d.score * 100.0));
            } else if d.score < 0.5 {
                co.push(format!(
                    "⚠️ {} — {:.0}%: {}",
                    d.name,
                    d.score * 100.0,
                    d.details
                ));
                su.push(
                    match d.name.as_str() {
                        "Consistência Causal" => {
                            "Déficit de cobertura causal: registre vínculos causais estruturados na trajetória."
                        }
                        "Ausência de Contradição" => {
                            "Inconsistência factual detectada: reconcilie resultados de ferramentas e estados de artefatos."
                        }
                        "Validação Explícita" => {
                            "Déficit de verificação: associe respostas a validações estruturadas ou resultados de ferramentas."
                        }
                        "Qualidade de Artefatos" => {
                            "Déficit de verificação de artefatos: execute compilação e suíte de testes para registrar telemetria."
                        }
                        _ => "Déficit na dimensão avaliada: revise a telemetria da sessão.",
                    }
                    .to_string(),
                );
            }
        }

        let summary = match overall {
            s if s >= 0.8 => format!("Alta qualidade ({:.0}%).", s * 100.0),
            s if s >= 0.5 => format!(
                "Qualidade moderada ({:.0}%). {} preocupação(ões).",
                s * 100.0,
                co.len()
            ),
            _ => format!(
                "Baixa qualidade ({:.0}%). Revisão urgente.",
                overall * 100.0
            ),
        };

        if co.is_empty() && hi.len() == dims.len() {
            hi.push("🏆 Todas as dimensões ≥ 80%.".to_string());
        }

        (summary, hi, co, su)
    }
}

impl Default for SessionEvaluator {
    fn default() -> Self {
        Self::new()
    }
}
