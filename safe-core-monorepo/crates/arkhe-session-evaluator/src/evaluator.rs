use crate::artifact_analyzer::ArtifactAnalyzer;
use crate::causal_consistency::CausalConsistencyScorer;
use crate::contradiction::{ContradictionDetector, ContradictionScorer};
use crate::types::*;
use crate::validation_detector::ValidationDetector;
use std::sync::Arc;
use tracing::info;

const W_CAUSAL: f32 = 0.30;
const W_CONTRA: f32 = 0.25;
const W_VALID: f32 = 0.20;
const W_ARTIF: f32 = 0.25;
const DEFAULT_MAX_TURN_CHARS: usize = 4_000;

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
    max_turn_chars: usize,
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
            max_turn_chars: DEFAULT_MAX_TURN_CHARS,
        }
    }

    /// Replaces the contradiction scorer with a custom [`ContradictionScorer`] implementation.
    pub fn with_contradiction_scorer(mut self, scorer: Arc<dyn ContradictionScorer>) -> Self {
        self.contradiction = scorer;
        self
    }

    /// Method `evaluate`.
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

        let cs = self.causal.score(trajectory).await;
        let ct = self.contradiction.score_contradictions(trajectory);
        let vd = self.validation.score(trajectory).await;
        let aa = self.artifact.score(trajectory).await;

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
        if judge_failed_closed {
            overall = overall.min(FAIL_CLOSED_SCORE_CAP);
        }
        overall = overall.clamp(0.0, 1.0);

        let (summary, highlights, concerns, suggestions) = self.report(&dimensions, overall);

        info!(
            session = %trajectory.id,
            score = %format!("{:.1}%", overall * 100.0),
            judge_failed_closed,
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
