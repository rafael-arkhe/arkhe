use crate::{CheckpointStatus, Digest, EvaluationResult, RsiError};
use arkhe_core::canonical_receipt::{hash_canonical_jcs, CanonicalReceiptPayload, MicroUnit};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Contexto de domínio canônico para registros de iteração RSI (`serde_jcs` + BLAKE3).
pub const ITERATION_RECORD_DOMAIN: &[u8] = b"arkhe-rsi-iteration-record-v2";

/// Payload canônico em ponto fixo (×10⁶) serializado via RFC 8785 (`serde_jcs`) para
/// o cálculo determinístico de [`IterationRecord::hash`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalIterationRecordPayload {
    pub schema_version: u16,
    pub iteration: u64,
    pub baseline_id_hex: String,
    pub candidate_id_hex: Option<String>,
    pub applied_id_hex: Option<String>,
    pub final_score_e6: MicroUnit,
    pub was_applied: bool,
    pub checkpoint_status: CheckpointStatus,
    pub previous_hash_hex: Option<String>,
    pub timestamp_secs: u64,
    pub rollback_id_hex: Option<String>,
}

impl CanonicalReceiptPayload for CanonicalIterationRecordPayload {
    const SCHEMA_VERSION: u16 = 2;
    const DOMAIN_CONTEXT: &'static [u8] = ITERATION_RECORD_DOMAIN;
}

/// Registro imutável de uma iteração do loop RSI.
///
/// Auto-suficiente para replay: dado o histórico completo de `IterationRecord`s,
/// é possível reconstruir a sequência de artefatos aplicados sem outra fonte de dados.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IterationRecord {
    pub iteration: u64,
    pub baseline_id: Digest,
    pub candidate_id: Option<Digest>,
    pub applied_id: Option<Digest>,
    pub evaluation: Option<EvaluationResult>,
    pub final_score: f64,
    /// Reflete apenas se um artefato foi de fato aplicado.
    /// Não é gateado por score — essa decisão é do `Verifier`, não do registro.
    pub was_applied: bool,
    pub checkpoint_status: CheckpointStatus,
    pub previous_hash: Option<Digest>,
    pub hash: Digest,
    pub timestamp_secs: u64,
    pub rollback_id: Option<Digest>,
}

impl IterationRecord {
    /// `candidate_id`/`applied_id` são identificadores de conteúdo (`Artifact::id`),
    /// não o `Artifact` inteiro — o registro nunca precisou do conteúdo, só do id,
    /// o que também é o que torna um rollback possível sem reconstruir o artefato
    /// original (só o `Digest` do checkpoint é necessário).
    pub fn new(
        iteration: u64,
        baseline_id: Digest,
        candidate_id: Option<Digest>,
        applied_id: Option<Digest>,
        evaluation: Option<EvaluationResult>,
        checkpoint_status: CheckpointStatus,
        previous_hash: Option<Digest>,
    ) -> Self {
        Self::try_new(
            iteration,
            baseline_id,
            candidate_id,
            applied_id,
            evaluation,
            checkpoint_status,
            previous_hash,
        )
        .expect(
            "final_score do IterationRecord deve ser finito e dentro do intervalo de ponto fixo",
        )
    }

    /// Constrói um [`IterationRecord`] validando em modo *fail-closed* que o
    /// `final_score` é finito e representável em ponto fixo canônico.
    pub fn try_new(
        iteration: u64,
        baseline_id: Digest,
        candidate_id: Option<Digest>,
        applied_id: Option<Digest>,
        evaluation: Option<EvaluationResult>,
        checkpoint_status: CheckpointStatus,
        previous_hash: Option<Digest>,
    ) -> Result<Self, RsiError> {
        let final_score = evaluation.as_ref().map(|e| e.score).unwrap_or(0.0);
        if !final_score.is_finite() {
            return Err(RsiError::NonFiniteScore {
                field: "final_score",
            });
        }
        let was_applied = applied_id.is_some();

        let mut record = Self {
            iteration,
            baseline_id,
            candidate_id,
            applied_id,
            evaluation,
            final_score,
            was_applied,
            checkpoint_status,
            previous_hash,
            hash: Digest::default(),
            timestamp_secs: now_secs(),
            rollback_id: None,
        };
        record.hash = record.try_compute_hash()?;
        Ok(record)
    }

    /// Constrói o payload canônico em ponto fixo ([`MicroUnit`]) deste registro.
    pub fn canonical_payload(&self) -> CanonicalIterationRecordPayload {
        self.try_canonical_payload().expect(
            "final_score do IterationRecord deve ser finito e dentro do intervalo de ponto fixo",
        )
    }

    /// Versão falível de [`Self::canonical_payload`] sem `expect` em caminhos de produção.
    pub fn try_canonical_payload(&self) -> Result<CanonicalIterationRecordPayload, RsiError> {
        if !self.final_score.is_finite() {
            return Err(RsiError::NonFiniteScore {
                field: "final_score",
            });
        }
        let final_score_e6 =
            MicroUnit::from_f64_checked("final_score", self.final_score).map_err(|_| {
                RsiError::NonFiniteScore {
                    field: "final_score",
                }
            })?;
        Ok(CanonicalIterationRecordPayload {
            schema_version: CanonicalIterationRecordPayload::SCHEMA_VERSION,
            iteration: self.iteration,
            baseline_id_hex: hex::encode(self.baseline_id),
            candidate_id_hex: self.candidate_id.map(hex::encode),
            applied_id_hex: self.applied_id.map(hex::encode),
            final_score_e6,
            was_applied: self.was_applied,
            checkpoint_status: self.checkpoint_status,
            previous_hash_hex: self.previous_hash.map(hex::encode),
            timestamp_secs: self.timestamp_secs,
            rollback_id_hex: self.rollback_id.map(hex::encode),
        })
    }

    /// Hash BLAKE3 canônico sobre a serialização RFC 8785 (`serde_jcs`) em ponto fixo.
    pub fn compute_hash(&self) -> Digest {
        self.try_compute_hash()
            .expect("serialização JCS canônica de IterationRecord é infalível para campos válidos")
    }

    /// Versão falível de [`Self::compute_hash`] sem `expect` em caminhos de produção.
    pub fn try_compute_hash(&self) -> Result<Digest, RsiError> {
        let payload = self.try_canonical_payload()?;
        hash_canonical_jcs(ITERATION_RECORD_DOMAIN, &payload)
            .map_err(|e| RsiError::Backend(format!("falha na serialização canônica JCS: {e}")))
    }

    /// Marca este registro como resultado de um rollback, associando-o ao
    /// registro do checkpoint revertido e recomputando o hash para refletir
    /// essa mudança — `rollback_id` participa do hash, então setá-lo depois
    /// de `new()` exige recomputar, ou o registro fica com um hash que não
    /// corresponde ao seu próprio conteúdo.
    pub fn with_rollback(self, rollback_id: Digest) -> Self {
        self.try_with_rollback(rollback_id).expect(
            "final_score do IterationRecord deve ser finito e dentro do intervalo de ponto fixo",
        )
    }

    /// Versão falível de [`Self::with_rollback`], recomputando o hash canônico
    /// sem entrar em panic sob `final_score` inválido.
    pub fn try_with_rollback(mut self, rollback_id: Digest) -> Result<Self, RsiError> {
        self.rollback_id = Some(rollback_id);
        self.hash = self.try_compute_hash()?;
        Ok(self)
    }

    /// Verifica se este registro encadeia corretamente a partir de `previous`.
    pub fn verify_chain(&self, previous: &Self) -> Result<(), RsiError> {
        match self.previous_hash {
            Some(h) if h == previous.hash => Ok(()),
            actual => Err(RsiError::HashChainBroken {
                expected: previous.hash,
                actual,
            }),
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Artifact, ArtifactKind};

    #[test]
    fn was_applied_reflects_application_not_score() {
        let artifact = Artifact::new(ArtifactKind::Code, "fn main() {}");
        let low_score_but_applied = IterationRecord::new(
            1,
            artifact.id,
            None,
            Some(artifact.id),
            Some(EvaluationResult::new(0.1)),
            CheckpointStatus::Validated,
            None,
        );
        assert!(low_score_but_applied.was_applied);
    }

    #[test]
    fn chain_verification_detects_break() {
        let a1 = Artifact::new(ArtifactKind::Code, "fn main() {}");
        let a2 = Artifact::new(ArtifactKind::Code, "fn main() { println!(\"hi\"); }");

        let rec1 = IterationRecord::new(
            1,
            a1.id,
            None,
            Some(a1.id),
            Some(EvaluationResult::new(0.9)),
            CheckpointStatus::Validated,
            None,
        );
        let rec2 = IterationRecord::new(
            2,
            a2.id,
            None,
            Some(a2.id),
            Some(EvaluationResult::new(0.85)),
            CheckpointStatus::Validated,
            Some(rec1.hash),
        );

        assert!(rec2.verify_chain(&rec1).is_ok());
        assert!(rec1.verify_chain(&rec2).is_err());
    }

    #[test]
    fn canonical_jcs_hash_is_deterministic_and_normalizes_signed_zero() {
        let a = Artifact::new(ArtifactKind::Code, "fn main() {}");
        let mut r_pos = IterationRecord::new(
            1,
            a.id,
            None,
            Some(a.id),
            Some(EvaluationResult::new(0.0_f64)),
            CheckpointStatus::Validated,
            None,
        );
        r_pos.timestamp_secs = 1_700_000_000;
        r_pos.hash = r_pos.compute_hash();

        let mut r_neg = r_pos.clone();
        r_neg.final_score = -0.0_f64;
        r_neg.hash = r_neg.compute_hash();

        assert_eq!(
            r_pos.canonical_payload().canonical_jcs_bytes().unwrap(),
            r_neg.canonical_payload().canonical_jcs_bytes().unwrap()
        );
        assert_eq!(r_pos.hash, r_neg.hash);

        let jcs =
            String::from_utf8(r_pos.canonical_payload().canonical_jcs_bytes().unwrap()).unwrap();
        assert!(jcs.contains(r#""final_score_e6":0"#));

        // Alterar final_score altera o hash.
        r_neg.final_score = 0.000_001;
        assert_ne!(r_pos.hash, r_neg.compute_hash());
    }
}
