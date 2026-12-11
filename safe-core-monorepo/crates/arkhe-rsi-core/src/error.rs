use crate::Digest;
use thiserror::Error;

/// Erros do loop RSI e do verificador de invariantes.
#[derive(Debug, Error)]
pub enum RsiError {
    #[error("cadeia de hash quebrada: esperado previous_hash {expected:?}, obtido {actual:?}")]
    HashChainBroken {
        expected: Digest,
        actual: Option<Digest>,
    },

    #[error("checkpoint marcado como RolledBack sem um rollback_id")]
    RollbackMissingId,

    #[error("artefato candidato {0:?} já foi registrado em uma iteração anterior")]
    DuplicateCandidate(Digest),

    #[error("queda de pontuação de {drop:.4} excede max_score_drop de {threshold:.4}")]
    ScoreDropExceeded { drop: f64, threshold: f64 },

    #[error("erro no backend de registro: {0}")]
    Backend(String),

    #[error("nenhum checkpoint estável disponível para reversão")]
    NoStableCheckpoint,

    #[error("candidato {0:?} foi vetado por um revisor")]
    ApprovalVetoed(Digest),

    #[error("candidato {0:?} ainda não atingiu o quórum de aprovação")]
    ApprovalPending(Digest),

    #[error(
        "o hash do registro não corresponde ao seu conteúdo — declarado {declared:?}, calculado {computed:?}"
    )]
    RecordHashMismatch { declared: Digest, computed: Digest },
}
