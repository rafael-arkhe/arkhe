//! Os relatórios estruturados que a casca nativa devolve.
//!
//! A casca `#[wasm_bindgen]` de `arkhe-verify-wasm` devolve `bool` (ou uma
//! `String` JSON) porque é o que o JavaScript consome. A casca nativa devolve
//! estes tipos: o mesmo veredito, com os **dados contra os quais** o veredito
//! foi produzido.
//!
//! A diferença não é cosmética. Um `false` obriga quem chama a refazer a
//! comparação — recalcular o digest, recontar os witnesses — para descobrir *o
//! que* não bateu; e no caso do quórum, o número de witnesses válidos não é
//! recuperável a partir do `bool` de forma nenhuma. Aqui ele vem no relatório.
//!
//! Nenhum destes tipos falha: uma entrada malformada produz um relatório com
//! `ok: false` e a causa em `error`, nunca um `Err`. O `Err` existe apenas em
//! [`crate::RekorError`], para o que **impede** a verificação de acontecer
//! (rede, resposta, formato).

use serde::{Deserialize, Serialize};

/// O veredito de `verify_blake3`: o digest calculado e o declarado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Blake3Report {
    /// `true` se `BLAKE3(data)` é igual ao digest declarado.
    pub ok: bool,
    /// O digest que o chamador declarou, como veio.
    pub expected_hex: String,
    /// O digest efetivamente calculado de `data`, em hex minúsculo.
    pub computed_hex: String,
    /// A causa da falha, ou `None` se passou.
    pub error: Option<String>,
}

/// O veredito de `verify_consistency` ou `verify_mmr_consistency`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConsistencyReport {
    /// `true` se a árvore de tamanho `second_size` estende consistentemente a de `first_size`.
    pub ok: bool,
    /// Tamanho da árvore anterior.
    pub first_size: u64,
    /// Tamanho da árvore posterior.
    pub second_size: u64,
    /// Raiz da árvore anterior, em hex.
    pub first_root_hex: String,
    /// Raiz da árvore posterior, em hex.
    pub second_root_hex: String,
    /// A causa da falha, ou `None` se passou.
    pub error: Option<String>,
}

/// O veredito de `verify_rekor_set`: assinatura `signedEntryTimestamp` do log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SetReport {
    /// `true` se a assinatura SET é válida e a chave do log está no trust root.
    pub ok: bool,
    /// Identificador do log.
    pub log_id: String,
    /// Posição da entrada no log.
    pub log_index: u64,
    /// A causa da falha, ou `None` se passou.
    pub error: Option<String>,
}

/// O veredito de `verify_sha256`: o digest calculado e o declarado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Sha256Report {
    /// `true` se `SHA-256(data)` é igual ao digest declarado.
    pub ok: bool,
    /// O digest que o chamador declarou, como veio.
    pub expected_hex: String,
    /// O digest efetivamente calculado de `data`, em hex minúsculo.
    pub computed_hex: String,
    /// A causa da falha, ou `None` se passou.
    pub error: Option<String>,
}

/// O veredito de `verify_signature`: se a assinatura confere **e** se a chave
/// está no trust root.
///
/// Os dois campos separados são o ponto: uma assinatura criptograficamente
/// válida por uma chave fora do trust root é uma falha, e o relatório diz que
/// foi *isso* — não que a assinatura é inválida, o que seria falso.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignatureReport {
    /// `true` somente se a assinatura confere e a chave é confiável.
    pub ok: bool,
    /// A chave pública apresentada, como veio.
    pub public_key_hex: String,
    /// `true` se a chave apresentada está no trust root, independentemente de a
    /// assinatura conferir.
    pub trusted: bool,
    /// A causa da falha, ou `None` se passou.
    pub error: Option<String>,
}

/// O veredito de `verify_inclusion`: a prova contra a raiz declarada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InclusionReport {
    /// `true` se a prova reconstrói a raiz declarada.
    pub ok: bool,
    /// A posição da folha verificada (0-based).
    pub leaf_index: u64,
    /// O número de folhas da árvore a que a raiz pertence.
    pub tree_size: u64,
    /// A raiz declarada, como veio.
    pub root_hex: String,
    /// A causa da falha, ou `None` se passou.
    pub error: Option<String>,
}

/// O veredito de `verify_witness_quorum`: quantos witnesses distintos e
/// confiáveis assinaram, e quantos eram exigidos.
///
/// `valid_witnesses` é reportado mesmo quando `ok` é `true` (é a margem do
/// quórum) e mesmo quando o limiar pedido é inválido — nos dois casos é
/// informação que o `bool` da casca wasm descarta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QuorumReport {
    /// `true` se ao menos `required` witnesses distintos e confiáveis
    /// assinaram.
    pub ok: bool,
    /// Quantos witnesses distintos, confiáveis e com assinatura válida.
    pub valid_witnesses: u32,
    /// O limiar pedido pelo chamador.
    pub required: u32,
    /// A causa da falha, ou `None` se passou.
    pub error: Option<String>,
}

/// Certificado formal de abstenção calibrada sob conflito de objetivos em tempo real.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalibratedAbstentionProof {
    /// Identificador do invariante formal vinculado (prefixo `INV-ARKHE-`).
    pub invariant_id: String,
    /// Nome do teorema formal correspondente ao invariante.
    pub formal_theorem: String,
    /// Digest criptográfico de 32 bytes da evidência em hexadecimal (prefixo `0x` opcional).
    pub evidence_digest_hex: String,
    /// Rótulo epistêmico `tau` que fundamenta a abstenção (`CONFIRMED`/`REPORTED` ou `CONFIRMADO`/`REPORTADO`).
    pub tau_label: String,
}

/// Veredito tipado de verificação para decisões sob conflito de objetivos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum VerificationVerdict {
    /// Execução aprovada sem conflito de objetivos pendente.
    Approved,
    /// Abstenção calibrada sustentada por certificado formal válido.
    CalibratedAbstentionProof(CalibratedAbstentionProof),
    /// Verificação rejeitada de forma *fail-closed* com a causa explícita.
    Rejected {
        /// Causa explícita da rejeição.
        reason: String,
    },
}

/// O veredito de `verify_goal_conflict_abstention`: indica se um conflito de
/// objetivos em tempo real está respaldado por um certificado formal válido de
/// abstenção calibrada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalConflictAbstentionReport {
    /// `true` somente quando a verificação é aceita (sem conflito ou com certificado válido).
    pub ok: bool,
    /// Indica se há conflito de objetivos em tempo real na avaliação.
    pub goal_conflict: bool,
    /// Veredito tipado resultante da verificação.
    pub verdict: VerificationVerdict,
    /// A causa explícita da falha, ou `None` se passou.
    pub error: Option<String>,
}

/// Entrada para verificação do vínculo formal (`formal_commit_hash` e artefato
/// Lean) de um pacote de replicação independente.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicationBindingInput {
    /// Hash hexadecimal de 40 caracteres do commit formal esperado pelo manifesto.
    pub expected_formal_commit_hash: String,
    /// Hash hexadecimal de 40 caracteres do commit formal declarado no pacote ou recibo.
    pub bundle_formal_commit_hash: String,
    /// Digest SHA-256 hexadecimal (64 caracteres) esperado para o artefato Lean.
    pub expected_lean_artifact_sha256: String,
    /// Digest SHA-256 hexadecimal (64 caracteres) declarado no pacote para o artefato Lean.
    pub bundle_lean_artifact_sha256: String,
    /// Bytes opcionais do artefato Lean; quando fornecidos, seu SHA-256 é recalculado
    /// via `arkhe-verify-wasm` e deve coincidir com os digests esperado e declarado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lean_artifact_bytes: Option<Vec<u8>>,
}

/// O veredito de `verify_replication_bundle`: vínculo entre `formal_commit_hash`
/// e o digest SHA-256 do artefato Lean em um pacote de replicação independente.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicationBindingReport {
    /// `true` somente quando `formal_commit_hash` e `lean_artifact_sha256` são
    /// válidos (não vazios, formato hex exato) e coincidem com o manifesto esperado
    /// (incluindo o digest recalculado de `lean_artifact_bytes`, se fornecido).
    pub ok: bool,
    /// `true` se o `formal_commit_hash` do pacote é hex de 40 caracteres e coincide
    /// exatamente com o esperado.
    pub formal_commit_matched: bool,
    /// `true` se o `lean_artifact_sha256` do pacote (e os bytes, quando presentes)
    /// é SHA-256 hex de 64 caracteres e coincide com o esperado.
    pub lean_artifact_matched: bool,
    /// Commit formal esperado pelo manifesto, como veio.
    pub expected_formal_commit_hash: String,
    /// Commit formal declarado no pacote, como veio.
    pub bundle_formal_commit_hash: String,
    /// SHA-256 do artefato Lean esperado pelo manifesto, como veio.
    pub expected_lean_artifact_sha256: String,
    /// SHA-256 do artefato Lean declarado no pacote, como veio.
    pub bundle_lean_artifact_sha256: String,
    /// SHA-256 calculado a partir de `lean_artifact_bytes`, quando fornecidos.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub computed_lean_artifact_sha256: Option<String>,
    /// A causa explícita da falha, ou `None` se passou.
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reports_serialize_to_the_documented_shape() {
        let report = Sha256Report {
            ok: true,
            expected_hex: "ab".to_string(),
            computed_hex: "ab".to_string(),
            error: None,
        };
        let value: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&report).expect("serializa"))
                .expect("parse");
        assert_eq!(value["ok"], true);
        assert_eq!(value["expected_hex"], "ab");
        assert!(value["error"].is_null());
    }

    #[test]
    fn a_failed_report_carries_the_stage_and_the_cause() {
        let report = SignatureReport {
            ok: false,
            public_key_hex: "1f8f".to_string(),
            trusted: false,
            error: Some("chave pública apresentada não está no trust root".to_string()),
        };
        let value: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&report).expect("serializa"))
                .expect("parse");
        assert_eq!(value["ok"], false);
        assert_eq!(value["trusted"], false);
        assert!(value["error"]
            .as_str()
            .expect("string")
            .contains("trust root"));
    }
}
