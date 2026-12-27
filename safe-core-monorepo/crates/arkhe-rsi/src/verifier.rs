//! Verificador de invariantes sobre o histórico de `IterationRecord`.

use crate::agi_params;
use arkhe_rsi_core::{CheckpointStatus, Digest, IterationRecord, RsiError};
use std::collections::HashSet;

/// Verifica a cadeia de `IterationRecord`s e aplica os invariantes do RSI:
///
/// - a cadeia de hashes nunca pode quebrar;
/// - um checkpoint `RolledBack` sempre tem um `rollback_id`;
/// - o mesmo artefato candidato nunca é registrado duas vezes;
/// - o score final nunca cai mais que `max_score_drop` em relação à iteração anterior.
///
/// Em caso de erro, `push` não altera o estado do `Verifier` — o histórico e o
/// conjunto de candidatos vistos permanecem exatamente como estavam antes da chamada.
pub struct Verifier {
    history: Vec<IterationRecord>,
    seen_candidates: HashSet<Digest>,
    max_score_drop: f64,
}

impl Verifier {
    pub fn new(max_score_drop: f64) -> Self {
        Self {
            history: Vec::new(),
            seen_candidates: HashSet::new(),
            max_score_drop,
        }
    }

    /// Constrói um `Verifier` usando `agi_params::RSI_MAX_SCORE_DROP` sincronizado
    /// com `agi_params.json` e `lean-llm-agi/AGI.lean`.
    pub fn with_agi_defaults() -> Self {
        Self::new(agi_params::RSI_MAX_SCORE_DROP)
    }

    /// Verifica se o escore satisfaz o piso constitucional `agi_params::SAFETY_FLOOR`.
    pub fn meets_agi_safety_floor(score: f64) -> bool {
        score.is_finite() && score >= agi_params::SAFETY_FLOOR
    }

    /// Verifica se uma perturbação escalar permanece dentro do orçamento L∞
    /// `agi_params::PERTURBATION_BUDGET`.
    pub fn within_agi_perturbation_budget(delta: f64) -> bool {
        delta.is_finite() && delta.abs() <= agi_params::PERTURBATION_BUDGET
    }

    /// Valida todos os invariantes para o próximo registro sem mutar o estado
    /// interno do `Verifier` (`O(1)` esperado em tempo).
    pub fn validate_next(&self, record: &IterationRecord) -> Result<(), RsiError> {
        if !self.max_score_drop.is_finite() || self.max_score_drop < 0.0 {
            return Err(RsiError::InvalidThreshold {
                field: "max_score_drop",
            });
        }

        if !record.final_score.is_finite() {
            return Err(RsiError::NonFiniteScore {
                field: "final_score",
            });
        }

        let computed = record.try_compute_hash()?;
        if record.hash != computed {
            return Err(RsiError::RecordHashMismatch {
                declared: record.hash,
                computed,
            });
        }

        if let Some(last) = self.history.last() {
            if record.iteration <= last.iteration {
                return Err(RsiError::NonMonotonicIteration {
                    previous: last.iteration,
                    current: record.iteration,
                });
            }

            record.verify_chain(last)?;

            if !last.final_score.is_finite() {
                return Err(RsiError::NonFiniteScore {
                    field: "previous.final_score",
                });
            }

            // Um rollback é, por definição, uma correção para uma queda de score
            // anterior — não faz sentido bloqueá-lo pelo próprio invariante que
            // ele existe para remediar.
            let is_rollback = record.checkpoint_status == CheckpointStatus::RolledBack;
            if !is_rollback
                && score_drop_exceeds(last.final_score, record.final_score, self.max_score_drop)?
            {
                return Err(RsiError::ScoreDropExceeded {
                    drop: last.final_score - record.final_score,
                    threshold: self.max_score_drop,
                });
            }
        }

        if record.checkpoint_status == CheckpointStatus::RolledBack && record.rollback_id.is_none()
        {
            return Err(RsiError::RollbackMissingId);
        }

        if let Some(candidate_id) = record.candidate_id {
            if self.seen_candidates.contains(&candidate_id) {
                return Err(RsiError::DuplicateCandidate(candidate_id));
            }
        }

        Ok(())
    }

    /// Efetiva em memória um registro previamente aprovado por [`Self::validate_next`].
    pub(crate) fn commit_validated(&mut self, record: IterationRecord) {
        if let Some(candidate_id) = record.candidate_id {
            self.seen_candidates.insert(candidate_id);
        }
        self.history.push(record);
    }

    /// Adiciona um novo registro ao histórico, rejeitando-o se algum invariante falhar.
    pub fn push(&mut self, record: IterationRecord) -> Result<(), RsiError> {
        self.validate_next(&record)?;
        self.commit_validated(record);
        Ok(())
    }

    /// Replay determinístico: percorre o histórico em ordem.
    pub fn replay(&self) -> impl Iterator<Item = &IterationRecord> {
        self.history.iter()
    }

    pub fn last(&self) -> Option<&IterationRecord> {
        self.history.last()
    }

    /// Reconstrói um `Verifier` a partir de um histórico carregado do disco
    /// (ex: um `Registry` restaurado), validando todos os registros em sequência.
    ///
    /// Diferente de `push`, que valida incrementalmente no caminho crítico de
    /// escrita, isto serve para auditoria pós-hoc de um histórico já existente
    /// (ex: em testes de propriedade que geram históricos aleatórios).
    #[cfg(test)]
    pub fn from_history(
        history: Vec<IterationRecord>,
        max_score_drop: f64,
    ) -> Result<Self, RsiError> {
        let mut verifier = Self::new(max_score_drop);
        for record in history {
            verifier.push(record)?;
        }
        Ok(verifier)
    }
}

/// `Ok(true)` se a queda de score entre iterações consecutivas ultrapassa o limite permitido.
/// Falha em modo *fail-closed* caso qualquer operando, o limiar ou a diferença seja não finito.
fn score_drop_exceeds(
    previous_score: f64,
    current_score: f64,
    max_drop: f64,
) -> Result<bool, RsiError> {
    if !max_drop.is_finite() || max_drop < 0.0 {
        return Err(RsiError::InvalidThreshold {
            field: "max_score_drop",
        });
    }
    if !previous_score.is_finite() {
        return Err(RsiError::NonFiniteScore {
            field: "previous.final_score",
        });
    }
    if !current_score.is_finite() {
        return Err(RsiError::NonFiniteScore {
            field: "final_score",
        });
    }
    let drop = previous_score - current_score;
    if !drop.is_finite() {
        return Err(RsiError::NonFiniteScore {
            field: "score_drop",
        });
    }
    Ok(drop > max_drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_rsi_core::{Artifact, ArtifactKind, EvaluationResult};

    fn record(
        iteration: u64,
        content: &str,
        score: f64,
        previous_hash: Option<Digest>,
    ) -> IterationRecord {
        let artifact = Artifact::new(ArtifactKind::Code, content);
        IterationRecord::new(
            iteration,
            artifact.id,
            None,
            Some(artifact.id),
            Some(EvaluationResult::new(score)),
            CheckpointStatus::Validated,
            previous_hash,
        )
    }

    #[test]
    fn rejects_tampered_hash() {
        let mut rec = record(1, "fn main() {}", 0.9, None);
        rec.hash = Digest::default(); // simula corrupção/adulteração

        let mut verifier = Verifier::new(0.5);
        let err = verifier.push(rec).unwrap_err();
        assert!(matches!(err, RsiError::RecordHashMismatch { .. }));
    }

    #[test]
    fn rollback_is_exempt_from_score_drop_check() {
        let rec1 = record(1, "fn main() {}", 0.95, None);
        let rollback = IterationRecord::new(
            2,
            rec1.applied_id.unwrap(),
            None,
            None,
            None, // sem evaluation -> final_score cai para 0.0
            CheckpointStatus::RolledBack,
            Some(rec1.hash),
        )
        .with_rollback(rec1.hash);

        let mut verifier = Verifier::new(0.1); // threshold apertado
        verifier.push(rec1).unwrap();
        verifier.push(rollback).unwrap();
    }

    #[test]
    fn accepts_good_chain() {
        let rec1 = record(1, "fn main() {}", 0.9, None);
        let rec2 = record(2, "fn main() { println!(\"hi\"); }", 0.85, Some(rec1.hash));

        let mut verifier = Verifier::new(0.5);
        verifier.push(rec1).unwrap();
        verifier.push(rec2).unwrap();
        assert_eq!(verifier.replay().count(), 2);
    }

    #[test]
    fn rejects_broken_chain() {
        let rec1 = record(1, "fn main() {}", 0.9, None);
        let rec2 = record(2, "fn main() { println!(\"hi\"); }", 0.85, Some(rec1.hash));
        let rec3 = record(3, "fn main() { loop {} }", 0.95, Some(Digest::default()));

        let mut verifier = Verifier::new(0.5);
        verifier.push(rec1).unwrap();
        verifier.push(rec2).unwrap();
        let err = verifier.push(rec3).unwrap_err();
        assert!(matches!(err, RsiError::HashChainBroken { .. }));
    }

    #[test]
    fn rejects_excessive_score_drop() {
        let rec1 = record(1, "fn main() {}", 0.95, None);
        let rec2 = record(2, "fn main() { loop {} }", 0.3, Some(rec1.hash));

        let mut verifier = Verifier::new(0.1);
        verifier.push(rec1).unwrap();
        let err = verifier.push(rec2).unwrap_err();
        assert!(matches!(err, RsiError::ScoreDropExceeded { .. }));
    }

    #[test]
    fn rejects_duplicate_candidate() {
        let artifact = Artifact::new(ArtifactKind::Code, "fn main() {}");
        let rec1 = IterationRecord::new(
            1,
            artifact.id,
            Some(artifact.id),
            None,
            Some(EvaluationResult::new(0.9)),
            CheckpointStatus::Validated,
            None,
        );
        let rec2 = IterationRecord::new(
            2,
            artifact.id,
            Some(artifact.id),
            None,
            Some(EvaluationResult::new(0.9)),
            CheckpointStatus::Validated,
            Some(rec1.hash),
        );

        let mut verifier = Verifier::new(1.0);
        verifier.push(rec1).unwrap();
        let err = verifier.push(rec2).unwrap_err();
        assert!(matches!(err, RsiError::DuplicateCandidate(_)));
    }

    #[test]
    fn rejects_rollback_without_id() {
        let artifact = Artifact::new(ArtifactKind::Code, "fn main() {}");
        let rec = IterationRecord::new(
            1,
            artifact.id,
            None,
            Some(artifact.id),
            Some(EvaluationResult::new(0.9)),
            CheckpointStatus::RolledBack,
            None,
        );

        let mut verifier = Verifier::new(1.0);
        let err = verifier.push(rec).unwrap_err();
        assert!(matches!(err, RsiError::RollbackMissingId));
    }

    #[test]
    fn from_history_replays_and_validates() {
        let rec1 = record(1, "fn main() {}", 0.9, None);
        let rec2 = record(2, "fn main() { println!(\"hi\"); }", 0.85, Some(rec1.hash));

        let verifier = Verifier::from_history(vec![rec1, rec2], 0.5).unwrap();
        assert_eq!(verifier.replay().count(), 2);
    }

    #[test]
    fn agi_defaults_enforce_synced_score_drop_and_thresholds() {
        let mut verifier = Verifier::with_agi_defaults();
        let rec1 = record(1, "fn main() {}", 0.95, None);
        let rec2 = record(
            2,
            "fn main() { let _ = 1; }",
            0.95 - (agi_params::RSI_MAX_SCORE_DROP * 0.5),
            Some(rec1.hash),
        );
        let rec3 = record(
            3,
            "fn main() { let _ = 2; }",
            0.95 - (agi_params::RSI_MAX_SCORE_DROP * 2.0),
            Some(rec2.hash),
        );

        verifier.push(rec1).unwrap();
        verifier.push(rec2).unwrap();
        let err = verifier.push(rec3).unwrap_err();
        assert!(matches!(err, RsiError::ScoreDropExceeded { .. }));

        assert!(Verifier::meets_agi_safety_floor(agi_params::SAFETY_FLOOR));
        assert!(!Verifier::meets_agi_safety_floor(
            agi_params::SAFETY_FLOOR - 0.01
        ));
        assert!(Verifier::within_agi_perturbation_budget(
            agi_params::PERTURBATION_BUDGET
        ));
        assert!(!Verifier::within_agi_perturbation_budget(
            agi_params::PERTURBATION_BUDGET + 0.01
        ));
    }
}
