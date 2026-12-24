//! Traits de memória para integração com arkhe-agi.
//!
//! arkhe-agi usa estas traits em vez de depender de arkhe-memory diretamente.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

/// Escopo canônico de `Candidate Act` para transições de estado de working memory do ASM.
pub const ASM_ACTION_SCOPE: &str = "asm.state_transition";

/// Operações permitidas de transição de estado de working memory do ASM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AsmTransitionOp {
    /// Retém explicitamente um slot de working memory sob incerteza.
    #[serde(rename = "ASM_RETAIN")]
    AsmRetain,
    /// Comprime o conteúdo de um slot de working memory preservando proveniência.
    #[serde(rename = "ASM_COMPRESS")]
    AsmCompress,
    /// Aposenta um slot sem deleção destrutiva de histórico.
    #[serde(rename = "ASM_RETIRE")]
    AsmRetire,
    /// Repondera retroativamente scores de relevância na memória.
    #[serde(rename = "ASM_RETRO_REWEIGHT")]
    AsmRetroReweight,
}

impl AsmTransitionOp {
    /// Retorna o identificador canônico da operação ASM.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AsmRetain => "ASM_RETAIN",
            Self::AsmCompress => "ASM_COMPRESS",
            Self::AsmRetire => "ASM_RETIRE",
            Self::AsmRetroReweight => "ASM_RETRO_REWEIGHT",
        }
    }
}

/// Veredito emitido pelo [`AsmActionGate`] para um [`AsmGateCandidateAct`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AsmGateVerdict {
    /// Transição explicitamente autorizada com recibo verificável.
    #[serde(rename = "ALLOW")]
    Allow,
    /// Transição negada em modo fail-closed.
    #[serde(rename = "DENY")]
    Deny,
}

/// Erros fail-closed de validação ou mediação de [`AsmGateCandidateAct`] no [`AsmActionGate`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AsmGateError {
    /// O `AsmGateCandidateAct` é inválido ou possui campos obrigatórios vazios.
    #[error("AsmGateCandidateAct inválido: {0}")]
    InvalidCandidateAct(String),
    /// O `action_scope` diverge de [`ASM_ACTION_SCOPE`].
    #[error("action_scope inválido: esperado `{expected}`, obtido `{actual}`")]
    ScopeMismatch {
        /// Escopo esperado.
        expected: String,
        /// Escopo recebido.
        actual: String,
    },
    /// O digest canônico `UTF-8 -> NFC -> RFC 8785 JCS` não corresponde ao payload do ato.
    #[error("proposal_digest_jcs divergente do digest canônico NFC+JCS")]
    DigestMismatch,
    /// O recibo tentou declarar `global_agi_validated = true` (proibido por F0-I02).
    #[error("F0-I02: AsmGateReceipt nunca pode emitir global_agi_validated=true")]
    GlobalAgiFlagForbidden,
    /// O `ActionGate` negou a transição em modo fail-closed.
    #[error("ActionGate negou transição ASM: {0}")]
    Denied(String),
    /// O `ActionGate` está indisponível ou não configurado (fail-closed).
    #[error("ActionGate indisponível (fail-closed): {0}")]
    Unavailable(String),
    /// O recibo fornecido é inválido, vazio ou não vincula o `AsmGateCandidateAct`.
    #[error("AsmGateReceipt inválido: {0}")]
    InvalidReceipt(String),
    /// Falha ao persistir a mutação autorizada no backend de memória.
    #[error("falha ao aplicar transição ASM na memória: {0}")]
    MemoryError(String),
}

/// Candidate Act canônico para transições de estado de working memory do ASM mediadas por [`AsmActionGate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsmGateCandidateAct {
    /// Escopo canônico da ação (`"asm.state_transition"`).
    pub action_scope: String,
    /// Operação ASM solicitada.
    pub op: AsmTransitionOp,
    /// Identificador do slot ou grupo alvo da transição.
    pub target_slot_id: String,
    /// Chaves de memória alvo afetadas pela transição (ex.: `ASM_RETRO_REWEIGHT`).
    #[serde(default)]
    pub target_keys: Vec<String>,
    /// Delta em ponto fixo (`× 10^6`) para reponderação determinística RFC 8785 JCS.
    #[serde(default)]
    pub delta_micros: i64,
    /// Digest canônico (`UTF-8 -> NFC -> RFC 8785 JCS -> BLAKE3 hex`) da proposta.
    pub proposal_digest_jcs: String,
    /// Racional epistêmico `tau` justificando a transição.
    pub rationale_tau: String,
}

#[derive(Serialize)]
struct CanonicalAsmProposal<'a> {
    action_scope: &'a str,
    delta_micros: i64,
    op: &'static str,
    rationale_tau: String,
    target_keys: Vec<String>,
    target_slot_id: String,
}

impl AsmGateCandidateAct {
    /// Constrói um [`AsmGateCandidateAct`] normalizando strings via NFC e calculando
    /// `proposal_digest_jcs` via serialização RFC 8785 (`serde_jcs`).
    pub fn new(
        op: AsmTransitionOp,
        target_slot_id: impl Into<String>,
        target_keys: Vec<String>,
        delta_micros: i64,
        rationale_tau: impl Into<String>,
    ) -> Result<Self, AsmGateError> {
        let target_slot_id: String = target_slot_id.into().nfc().collect();
        let rationale_tau: String = rationale_tau.into().nfc().collect();
        let normalized_keys: Vec<String> = target_keys
            .into_iter()
            .map(|k| k.nfc().collect::<String>())
            .collect();

        if target_slot_id.trim().is_empty() {
            return Err(AsmGateError::InvalidCandidateAct(
                "target_slot_id não pode ser vazio".into(),
            ));
        }
        if rationale_tau.trim().is_empty() {
            return Err(AsmGateError::InvalidCandidateAct(
                "rationale_tau não pode ser vazio".into(),
            ));
        }

        let mut act = Self {
            action_scope: ASM_ACTION_SCOPE.to_string(),
            op,
            target_slot_id,
            target_keys: normalized_keys,
            delta_micros,
            proposal_digest_jcs: String::new(),
            rationale_tau,
        };
        act.proposal_digest_jcs = act.compute_proposal_digest_jcs()?;
        Ok(act)
    }

    /// Calcula o digest canônico `UTF-8 -> NFC -> RFC 8785 JCS` da proposta.
    pub fn compute_proposal_digest_jcs(&self) -> Result<String, AsmGateError> {
        let payload = CanonicalAsmProposal {
            action_scope: &self.action_scope,
            delta_micros: self.delta_micros,
            op: self.op.as_str(),
            rationale_tau: self.rationale_tau.nfc().collect(),
            target_keys: self
                .target_keys
                .iter()
                .map(|k| k.nfc().collect::<String>())
                .collect(),
            target_slot_id: self.target_slot_id.nfc().collect(),
        };
        let jcs = serde_jcs::to_string(&payload)
            .map_err(|e| AsmGateError::InvalidCandidateAct(format!("erro JCS: {e}")))?;
        Ok(blake3::hash(jcs.as_bytes()).to_hex().to_string())
    }

    /// Verifica integridade estrutural e criptográfica do `AsmGateCandidateAct` em modo fail-closed.
    pub fn verify_integrity(&self) -> Result<(), AsmGateError> {
        if self.action_scope != ASM_ACTION_SCOPE {
            return Err(AsmGateError::ScopeMismatch {
                expected: ASM_ACTION_SCOPE.to_string(),
                actual: self.action_scope.clone(),
            });
        }
        if self.target_slot_id.trim().is_empty() {
            return Err(AsmGateError::InvalidCandidateAct(
                "target_slot_id não pode ser vazio".into(),
            ));
        }
        if self.rationale_tau.trim().is_empty() {
            return Err(AsmGateError::InvalidCandidateAct(
                "rationale_tau não pode ser vazio".into(),
            ));
        }
        let expected = self.compute_proposal_digest_jcs()?;
        if self.proposal_digest_jcs.trim().to_ascii_lowercase() != expected {
            return Err(AsmGateError::DigestMismatch);
        }
        Ok(())
    }
}

/// Recibo verificável emitido por [`AsmActionGate`] autorizando ou negando um [`AsmGateCandidateAct`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsmGateReceipt {
    /// Identificador determinístico da decisão emitida pelo gate.
    pub decision_id: String,
    /// Veredito do gate (`ALLOW` ou `DENY`).
    pub verdict: AsmGateVerdict,
    /// Hash criptográfico do recibo emitido pelo gate.
    pub receipt_hash: String,
    /// Digest NFC+JCS do [`AsmGateCandidateAct`] vinculado a este recibo.
    pub proposal_digest_jcs: String,
    /// Escopo da ação (`"asm.state_transition"`).
    pub action_scope: String,
    /// Operação ASM vinculada.
    pub op: AsmTransitionOp,
    /// Slot alvo vinculado.
    pub target_slot_id: String,
    /// Invariante F0-I02: nunca pode ser `true`.
    pub global_agi_validated: bool,
}

impl AsmGateReceipt {
    /// Valida em modo fail-closed que este recibo autoriza exatamente `act`.
    pub fn verify_for(&self, act: &AsmGateCandidateAct) -> Result<(), AsmGateError> {
        if self.global_agi_validated {
            return Err(AsmGateError::GlobalAgiFlagForbidden);
        }
        act.verify_integrity()?;
        if self.verdict != AsmGateVerdict::Allow {
            return Err(AsmGateError::Denied(format!(
                "veredito {:?} para decisão {}",
                self.verdict, self.decision_id
            )));
        }
        if self.decision_id.trim().is_empty() {
            return Err(AsmGateError::InvalidReceipt(
                "decision_id não pode ser vazio".into(),
            ));
        }
        if self.action_scope != ASM_ACTION_SCOPE || self.action_scope != act.action_scope {
            return Err(AsmGateError::ScopeMismatch {
                expected: ASM_ACTION_SCOPE.to_string(),
                actual: self.action_scope.clone(),
            });
        }
        if self.op != act.op || self.target_slot_id != act.target_slot_id {
            return Err(AsmGateError::InvalidReceipt(
                "op ou target_slot_id do recibo diverge do AsmGateCandidateAct".into(),
            ));
        }
        let expected_digest = act.compute_proposal_digest_jcs()?;
        if self.proposal_digest_jcs.trim().to_ascii_lowercase() != expected_digest {
            return Err(AsmGateError::DigestMismatch);
        }
        let hash_trimmed = self.receipt_hash.trim().to_ascii_lowercase();
        let hash_body = hash_trimmed.strip_prefix("0x").unwrap_or(&hash_trimmed);
        if hash_body.is_empty() || hash_body.chars().all(|c| c == '0') {
            return Err(AsmGateError::InvalidReceipt(
                "receipt_hash ausente ou zerado".into(),
            ));
        }
        Ok(())
    }
}

/// Trait fail-closed que media toda transição de estado de working memory do ASM.
#[async_trait]
pub trait AsmActionGate: Send + Sync {
    /// Avalia um [`AsmGateCandidateAct`] e retorna um [`AsmGateReceipt`] verificável.
    ///
    /// Qualquer erro ou veredito [`AsmGateVerdict::Deny`] aborta a mutação de memória.
    async fn evaluate_asm_candidate_act(
        &self,
        act: &AsmGateCandidateAct,
    ) -> Result<AsmGateReceipt, AsmGateError>;
}

/// Gate fail-closed que nega toda transição ASM (usado quando o gate está bloqueado ou ausente).
#[derive(Debug, Clone, Default)]
pub struct FailClosedDenyAsmGate {
    reason: String,
}

impl FailClosedDenyAsmGate {
    /// Cria um gate que nega todas as transições com o motivo informado.
    #[must_use]
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

#[async_trait]
impl AsmActionGate for FailClosedDenyAsmGate {
    async fn evaluate_asm_candidate_act(
        &self,
        act: &AsmGateCandidateAct,
    ) -> Result<AsmGateReceipt, AsmGateError> {
        let reason = if self.reason.trim().is_empty() {
            "action_gate_denied".to_string()
        } else {
            self.reason.clone()
        };
        Err(AsmGateError::Denied(format!(
            "{} (slot={})",
            reason, act.target_slot_id
        )))
    }
}

/// Gate determinístico local que valida integridade NFC+JCS e emite [`AsmGateReceipt`] verificável.
#[derive(Debug, Default)]
pub struct LocalAsmActionGate {
    sequence: std::sync::atomic::AtomicU64,
}

impl LocalAsmActionGate {
    /// Cria uma nova instância do gate determinístico local.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl AsmActionGate for LocalAsmActionGate {
    async fn evaluate_asm_candidate_act(
        &self,
        act: &AsmGateCandidateAct,
    ) -> Result<AsmGateReceipt, AsmGateError> {
        act.verify_integrity()?;
        let seq = self
            .sequence
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        let decision_id = format!("asm-gate-local-{seq}");
        let receipt_preimage = format!(
            "arkhe.asm.receipt.v1|{}|{}|{}|{}",
            decision_id,
            act.action_scope,
            act.op.as_str(),
            act.proposal_digest_jcs
        );
        let receipt_hash = format!("0x{}", blake3::hash(receipt_preimage.as_bytes()).to_hex());
        Ok(AsmGateReceipt {
            decision_id,
            verdict: AsmGateVerdict::Allow,
            receipt_hash,
            proposal_digest_jcs: act.proposal_digest_jcs.clone(),
            action_scope: act.action_scope.clone(),
            op: act.op,
            target_slot_id: act.target_slot_id.clone(),
            global_agi_validated: false,
        })
    }
}

/// Entrada de memória genérica.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryEntry {
    /// Chave de identidade da entrada, única por loja. É por ela que
    /// [`AgentMemory::get`] procura, com correspondência exata — sem prefixos
    /// nem padrões. O `AgiCoordinator` compõe-na como
    /// `{session_id}:turn-{millis}` para a camada de trabalho e
    /// `{session_id}:ep:{uuid}` para o episódio.
    pub key: String,
    /// Conteúdo textual da entrada, e o único campo que
    /// [`AgentMemory::search`] compara com a consulta (substring, insensível a
    /// maiúsculas). O `AgiCoordinator` guarda aqui o turno completo
    /// (`User: …\nAssistant: …`) na camada de trabalho, e só a pergunta
    /// (`Query: …`) no episódio.
    pub value: String,
    /// Relevância da entrada, por convenção em `[0,1]` — maior é mais
    /// relevante. Ordena os resultados de [`AgentMemory::search`], por ordem
    /// descendente, e é o peso mostrado por nó no grafo de memória de
    /// `arkhe-geometric-verifier`. Não é validado: nada impede um valor fora
    /// do intervalo, e a ordenação trata `NaN` como empatado.
    pub score: f32,
    /// Camada cognitiva a que a entrada pertence. É metadado de classificação,
    /// não critério de procura: a [`InMemoryAgentMemory`] guarda todas as
    /// camadas no mesmo mapa, e nem `get` nem `search` filtram por ela. Quem a
    /// interpreta são os consumidores — por exemplo o grafo de memória, que
    /// distingue o turno ([`MemoryLayer::Working`]) do episódio que o originou
    /// ([`MemoryLayer::Episodic`]).
    pub layer: MemoryLayer,
    /// Instante UTC em que a entrada foi produzida — não o da escrita: o
    /// `AgiCoordinator` reutiliza o mesmo `now` do turno para todas as entradas
    /// que dele derivam. Serve para datar e ordenar a evidência.
    pub timestamp: DateTime<Utc>,
    /// Indica se a entrada tem proveniência contaminada (por exemplo, derivada
    /// de saída de ferramenta externa ou entrada não confiável) e não pode ser
    /// promovida diretamente para [`MemoryLayer::Semantic`] ou
    /// [`MemoryLayer::Procedural`] sem verificação de conteúdo.
    #[serde(default)]
    pub tainted: bool,
}

/// Camada de memória.
///
/// A taxonomia é a clássica dos agentes cognitivos: o que está em curso, o que
/// aconteceu, o que se sabe, e o que se sabe fazer. O `arkhe-core` transporta-a
/// como rótulo; a política de retenção e de promoção entre camadas é de quem
/// implementa [`AgentMemory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryLayer {
    /// Memória de trabalho: o turno corrente, com pedido e resposta, tal como
    /// aconteceram. É a camada que o `AgiCoordinator` escreve a cada
    /// `process()`.
    Working,
    /// Memória episódica: o registo por episódio — no `AgiCoordinator`, só a
    /// pergunta que originou o turno. Ligada ao turno correspondente pelo grafo
    /// de memória (FI-124).
    Episodic,
    /// Memória semântica: conhecimento destilado, independente do episódio em
    /// que foi aprendido — factos, definições, relações. Nenhum consumidor do
    /// workspace escreve atualmente nesta camada.
    Semantic,
    /// Memória procedural: saber-fazer — como executar uma tarefa ou uma
    /// sequência de passos. Nenhum consumidor do workspace escreve atualmente
    /// nesta camada.
    Procedural,
}

/// Trait para memória do agente.
///
/// Implementado por `EvolutionaryMemory` do arkhe-memory,
/// mas arkhe-agi só conhece esta interface.
#[async_trait]
pub trait AgentMemory: Send + Sync {
    /// Armazena uma entrada na memória.
    async fn store(&self, entry: MemoryEntry) -> Result<(), String>;

    /// Recupera entradas por chave (exata).
    async fn get(&self, key: &str) -> Option<MemoryEntry>;

    /// Busca entradas por relevância.
    async fn search(&self, query: &str, limit: usize) -> Vec<MemoryEntry>;

    /// Busca entradas filtradas por uma ou mais [`MemoryLayer`]s, ordenadas por
    /// relevância descendente.
    ///
    /// Se `layers` for vazio, equivale a [`Self::search`]. A implementação
    /// padrão filtra em memória o resultado de [`Self::search`] para preservar
    /// compatibilidade com implementadores existentes.
    async fn search_by_layer(
        &self,
        query: &str,
        layers: &[MemoryLayer],
        limit: usize,
    ) -> Vec<MemoryEntry> {
        if layers.is_empty() {
            return self.search(query, limit).await;
        }
        let expanded_limit = limit.saturating_mul(4).max(limit);
        self.search(query, expanded_limit)
            .await
            .into_iter()
            .filter(|entry| layers.contains(&entry.layer))
            .take(limit)
            .collect()
    }

    /// Busca entradas em uma ou mais [`MemoryLayer`]s que correspondam a
    /// qualquer consulta em `queries`, ordenadas por relevância descendente e
    /// deduplicadas por chave.
    ///
    /// Se `queries` for vazio ou `limit == 0`, retorna vetor vazio.
    /// Se `layers` for vazio, busca em todas as camadas. A implementação padrão
    /// delega para [`Self::search_by_layer`] por consulta para preservar
    /// compatibilidade com implementadores existentes.
    async fn search_by_layer_any(
        &self,
        queries: &[&str],
        layers: &[MemoryLayer],
        limit: usize,
    ) -> Vec<MemoryEntry> {
        if limit == 0 || queries.is_empty() {
            return Vec::new();
        }
        let mut seen = std::collections::HashSet::new();
        let mut hits = Vec::new();
        for query in queries {
            for entry in self.search_by_layer(query, layers, limit).await {
                if seen.insert(entry.key.clone()) {
                    hits.push(entry);
                }
            }
        }
        hits.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        hits.truncate(limit);
        hits
    }

    /// Atualiza o `score` de relevância de uma entrada existente, limitado ao
    /// intervalo `[0.0, 1.0]`.
    ///
    /// A implementação padrão busca a entrada via [`Self::get`] e a regrava via
    /// [`Self::store`], retornando erro se a chave não existir.
    async fn update_score(&self, key: &str, new_score: f32) -> Result<(), String> {
        let Some(mut entry) = self.get(key).await else {
            return Err(format!("memory entry not found: {key}"));
        };
        entry.score = if new_score.is_nan() {
            0.0
        } else {
            new_score.clamp(0.0, 1.0)
        };
        self.store(entry).await
    }
}

struct StoredEntry {
    entry: MemoryEntry,
    value_lower: String,
    tokens: Vec<String>,
}

#[derive(Default)]
struct InMemoryStore {
    entries: HashMap<String, StoredEntry>,
    layer_keys: [HashSet<String>; 4],
    token_index: [HashMap<String, HashSet<String>>; 4],
}

#[inline]
const fn layer_index(layer: MemoryLayer) -> usize {
    match layer {
        MemoryLayer::Working => 0,
        MemoryLayer::Episodic => 1,
        MemoryLayer::Semantic => 2,
        MemoryLayer::Procedural => 3,
    }
}

fn layer_mask(layers: &[MemoryLayer]) -> [bool; 4] {
    if layers.is_empty() {
        return [true; 4];
    }
    let mut mask = [false; 4];
    for &layer in layers {
        mask[layer_index(layer)] = true;
    }
    mask
}

fn is_token_delimiter(c: char) -> bool {
    !c.is_alphanumeric() && c != '_' && c != '-'
}

fn is_clean_token(query_lower: &str) -> bool {
    !query_lower.is_empty() && !query_lower.chars().any(is_token_delimiter)
}

fn tokenize_lower(value_lower: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut tokens = Vec::new();
    for raw in value_lower.split(is_token_delimiter) {
        if !raw.is_empty() && seen.insert(raw) {
            tokens.push(raw.to_string());
        }
        if raw.contains(['_', '-']) {
            for sub in raw.split(|c: char| !c.is_alphanumeric()) {
                if !sub.is_empty() && seen.insert(sub) {
                    tokens.push(sub.to_string());
                }
            }
        }
    }
    tokens
}

/// Extrai tokens estritamente internos (delimitados em ambos os lados por um
/// delimitador de token) para podar consultas multi-palavra com exatidão.
fn extract_interior_tokens(query_lower: &str) -> Vec<&str> {
    let mut interior = Vec::new();
    let mut token_start: Option<usize> = None;
    let mut preceded_by_delim = false;

    for (idx, ch) in query_lower.char_indices() {
        if is_token_delimiter(ch) {
            if let Some(start) = token_start.take() {
                if preceded_by_delim && idx > start {
                    interior.push(&query_lower[start..idx]);
                }
            }
            preceded_by_delim = true;
        } else if token_start.is_none() {
            token_start = Some(idx);
        }
    }
    interior
}

/// Memória em memória com índice invertido por camada — útil para testes,
/// desenvolvimento e sessões longas do `arkhe-agi-daemon`.
#[derive(Default)]
pub struct InMemoryAgentMemory {
    store: tokio::sync::RwLock<InMemoryStore>,
}

impl InMemoryAgentMemory {
    /// Cria uma memória vazia.
    ///
    /// Equivale a `Self::default()`. Existe como construtor explícito porque o
    /// sítio de chamada costuma ler-se melhor assim — o `AgiCoordinator` e os
    /// seus testes instanciam-no como
    /// `Arc::new(InMemoryAgentMemory::new())`.
    pub fn new() -> Self {
        Self::default()
    }

    fn collect_matches_for_query<'a>(
        store: &'a InMemoryStore,
        query_lower: &str,
        mask: [bool; 4],
        allow_partial_word_fallback: bool,
        candidate_keys: &mut HashSet<&'a str>,
    ) {
        if query_lower.is_empty() {
            for (idx, enabled) in mask.into_iter().enumerate() {
                if enabled {
                    for key in &store.layer_keys[idx] {
                        candidate_keys.insert(key.as_str());
                    }
                }
            }
            return;
        }

        if is_clean_token(query_lower) {
            let mut matched_any = false;
            for (idx, enabled) in mask.into_iter().enumerate() {
                if !enabled {
                    continue;
                }
                if let Some(postings) = store.token_index[idx].get(query_lower) {
                    matched_any = true;
                    for key in postings {
                        candidate_keys.insert(key.as_str());
                    }
                }
            }
            if !matched_any && allow_partial_word_fallback {
                for (idx, enabled) in mask.into_iter().enumerate() {
                    if !enabled {
                        continue;
                    }
                    for key in &store.layer_keys[idx] {
                        if let Some(stored) = store.entries.get(key) {
                            if stored.value_lower.contains(query_lower) {
                                candidate_keys.insert(key.as_str());
                            }
                        }
                    }
                }
            }
            return;
        }

        // Consulta com delimitadores (ex.: frase multi-palavra ou pontuação como "60.0Hz").
        // Se existirem tokens estritamente internos, qualquer entrada correspondente
        // precisa conter todos eles no índice invertido — escolhemos a menor lista de
        // postings por camada para evitar varreduras completas sem perder exatidão.
        let interior_tokens = extract_interior_tokens(query_lower);
        if !interior_tokens.is_empty() {
            for (idx, enabled) in mask.into_iter().enumerate() {
                if !enabled {
                    continue;
                }
                let mut smallest_postings: Option<&HashSet<String>> = None;
                let mut missing_required_token = false;
                for token in &interior_tokens {
                    match store.token_index[idx].get(*token) {
                        Some(postings) => {
                            if smallest_postings.is_none_or(|cur| postings.len() < cur.len()) {
                                smallest_postings = Some(postings);
                            }
                        }
                        None => {
                            missing_required_token = true;
                            break;
                        }
                    }
                }
                if missing_required_token {
                    continue;
                }
                if let Some(postings) = smallest_postings {
                    for key in postings {
                        if let Some(stored) = store.entries.get(key) {
                            if stored.value_lower.contains(query_lower) {
                                candidate_keys.insert(key.as_str());
                            }
                        }
                    }
                }
            }
            return;
        }

        // Fallback exato contra `value_lower` apenas nas camadas solicitadas.
        for (idx, enabled) in mask.into_iter().enumerate() {
            if !enabled {
                continue;
            }
            for key in &store.layer_keys[idx] {
                if let Some(stored) = store.entries.get(key) {
                    if stored.value_lower.contains(query_lower) {
                        candidate_keys.insert(key.as_str());
                    }
                }
            }
        }
    }

    async fn search_internal(
        &self,
        queries: &[&str],
        layers: &[MemoryLayer],
        limit: usize,
        allow_partial_word_fallback: bool,
    ) -> Vec<MemoryEntry> {
        if limit == 0 || queries.is_empty() {
            return Vec::new();
        }
        let mask = layer_mask(layers);
        let store = self.store.read().await;
        let mut candidate_keys: HashSet<&str> = HashSet::new();
        for query in queries {
            let query_lower = query.to_lowercase();
            Self::collect_matches_for_query(
                &store,
                &query_lower,
                mask,
                allow_partial_word_fallback,
                &mut candidate_keys,
            );
        }
        let mut results: Vec<&MemoryEntry> = candidate_keys
            .into_iter()
            .filter_map(|key| store.entries.get(key).map(|stored| &stored.entry))
            .collect();
        results.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        results.into_iter().take(limit).cloned().collect()
    }
}

#[async_trait]
impl AgentMemory for InMemoryAgentMemory {
    async fn store(&self, entry: MemoryEntry) -> Result<(), String> {
        let mut store = self.store.write().await;
        if let Some(prev) = store.entries.remove(&entry.key) {
            let prev_layer_idx = layer_index(prev.entry.layer);
            store.layer_keys[prev_layer_idx].remove(&entry.key);
            let prev_index = &mut store.token_index[prev_layer_idx];
            for token in &prev.tokens {
                if let Some(postings) = prev_index.get_mut(token) {
                    postings.remove(&entry.key);
                    if postings.is_empty() {
                        prev_index.remove(token);
                    }
                }
            }
        }

        let new_layer_idx = layer_index(entry.layer);
        let value_lower = entry.value.to_lowercase();
        let tokens = tokenize_lower(&value_lower);
        let key = entry.key.clone();
        store.layer_keys[new_layer_idx].insert(key.clone());
        let new_index = &mut store.token_index[new_layer_idx];
        for token in &tokens {
            new_index
                .entry(token.clone())
                .or_default()
                .insert(key.clone());
        }
        store.entries.insert(
            key,
            StoredEntry {
                entry,
                value_lower,
                tokens,
            },
        );
        Ok(())
    }

    async fn get(&self, key: &str) -> Option<MemoryEntry> {
        let store = self.store.read().await;
        store.entries.get(key).map(|stored| stored.entry.clone())
    }

    async fn search(&self, query: &str, limit: usize) -> Vec<MemoryEntry> {
        self.search_internal(&[query], &[], limit, true).await
    }

    async fn search_by_layer(
        &self,
        query: &str,
        layers: &[MemoryLayer],
        limit: usize,
    ) -> Vec<MemoryEntry> {
        self.search_internal(&[query], layers, limit, true).await
    }

    async fn search_by_layer_any(
        &self,
        queries: &[&str],
        layers: &[MemoryLayer],
        limit: usize,
    ) -> Vec<MemoryEntry> {
        self.search_internal(queries, layers, limit, false).await
    }

    async fn update_score(&self, key: &str, new_score: f32) -> Result<(), String> {
        let mut store = self.store.write().await;
        let Some(stored) = store.entries.get_mut(key) else {
            return Err(format!("memory entry not found: {key}"));
        };
        stored.entry.score = if new_score.is_nan() {
            0.0
        } else {
            new_score.clamp(0.0, 1.0)
        };
        Ok(())
    }
}

/// Estado explícito do ciclo de vida de um slot de *working memory* sob
/// gerenciamento autônomo de estado (ASM, `ASM-G1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AsmLifecycleState {
    /// Slot ativo e elegível para raciocínio no turno corrente.
    Active,
    /// Slot retido explicitamente devido à incerteza epistêmica acima do limiar.
    UncertainRetained,
    /// Slot condensado a partir de múltiplos slots anteriores com proveniência rastreável.
    Compressed,
    /// Slot aposentado de forma não destrutiva (permanece consultável para auditoria).
    Retired,
}

/// Tipo canônico de transição de estado de *working memory* que emite um
/// `Candidate Act` verificável (`ASM-G3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AsmTransitionKind {
    /// Admissão de um novo slot ativo em *working memory*.
    Admit,
    /// Retenção explícita de um slot sob incerteza epistêmica.
    RetainUncertain,
    /// Retropropagação de relevância para slots predecessores causais.
    BackpropagateRelevance,
    /// Compressão de múltiplos slots preservando proveniência criptográfica.
    Compress,
    /// Aposentadoria não destrutiva de um slot ativo.
    Retire,
}

/// Erro fail-closed para violações de invariantes de *working memory* ASM.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AsmError {
    /// Relevância inválida (`NaN`, infinito ou fora do intervalo `[0.0, 1.0]`).
    #[error("relevância ASM inválida (esperado valor finito em [0.0, 1.0]): {0}")]
    InvalidScore(String),
    /// Incerteza inválida (`NaN`, infinito ou fora do intervalo `[0.0, 1.0]`).
    #[error("incerteza ASM inválida (esperado valor finito em [0.0, 1.0]): {0}")]
    InvalidUncertainty(String),
    /// Identificador de slot vazio ou composto apenas por espaços.
    #[error("slot_id ASM não pode ser vazio")]
    EmptySlotId,
    /// Motivo de transição vazio quando exigido pelo contrato auditável.
    #[error("motivo de transição ASM não pode ser vazio")]
    EmptyReason,
    /// Slot solicitado não existe no controlador ASM.
    #[error("slot ASM não encontrado: {0}")]
    SlotNotFound(String),
    /// Tentativa de aposentar novamente um slot já aposentado.
    #[error("slot ASM já está aposentado: {0}")]
    AlreadyRetired(String),
    /// Tentativa de compressão com menos de dois slots válidos.
    #[error("compressão ASM requer pelo menos 2 slots elegíveis, recebidos: {0}")]
    InsufficientSlotsForCompression(usize),
    /// Tentativa explícita de deleção destrutiva (proibida por `ASM-G1`).
    #[error("deleção destrutiva de working memory ASM é proibida: {0}")]
    DestructiveDeletionForbidden(String),
}

/// Slot auditável de *working memory* gerenciado por [`AutonomousStateController`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AsmSlot {
    /// Identificador único do slot na *working memory*.
    pub slot_id: String,
    /// Conteúdo textual armazenado no slot.
    pub value: String,
    /// Relevância validada (finita em `[0.0, 1.0]`).
    pub relevance: f32,
    /// Incerteza epistêmica explícita (finita em `[0.0, 1.0]`).
    pub uncertainty: f32,
    /// Estado atual no ciclo de vida ASM.
    pub state: AsmLifecycleState,
    /// Carimbo temporal UTC da última transição de estado.
    pub timestamp: DateTime<Utc>,
    /// Digest criptográfico determinístico da proveniência do slot.
    pub provenance_hash: String,
    /// Identificadores de slots predecessores usados na retropropagação de relevância.
    #[serde(default)]
    pub causal_parents: Vec<String>,
    /// Identificadores de slots originais condensados quando `state == AsmLifecycleState::Compressed`.
    #[serde(default)]
    pub source_slot_ids: Vec<String>,
    /// Motivo auditável registrado quando `state == AsmLifecycleState::Retired`.
    #[serde(default)]
    pub retired_reason: Option<String>,
    /// Indica se o conteúdo possui proveniência contaminada.
    #[serde(default)]
    pub tainted: bool,
}

/// `Candidate Act` verificável emitido a cada transição de estado da *working memory* (`ASM-G3`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AsmCandidateAct {
    /// Identificador único e determinístico do `Candidate Act`.
    pub act_id: String,
    /// Tipo de transição executada.
    pub transition: AsmTransitionKind,
    /// Slots de entrada afetados pela transição.
    pub target_slot_ids: Vec<String>,
    /// Slot resultante (quando aplicável, como admissão ou compressão).
    pub resulting_slot_id: Option<String>,
    /// Estados anteriores dos slots afetados.
    pub from_states: Vec<AsmLifecycleState>,
    /// Estado de destino da transição.
    pub to_state: AsmLifecycleState,
    /// Motivo auditável da decisão de estado.
    pub reason: String,
    /// Relevância associada à decisão (finita em `[0.0, 1.0]`).
    pub relevance: f32,
    /// Incerteza associada à decisão (finita em `[0.0, 1.0]`).
    pub uncertainty: f32,
    /// Digest de proveniência vinculado aos dados afetados.
    pub provenance_hash: String,
    /// Recibo determinístico verificável (hex prefixado com `0x`) para auditoria no `ActionGate`.
    pub receipt_hash: String,
    /// Garantia explícita de que a transição foi não destrutiva.
    pub non_destructive: bool,
    /// Instante UTC de emissão do `Candidate Act`.
    pub timestamp: DateTime<Utc>,
}

/// Fotografia imutável do estado atual da *working memory* ASM.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AsmWorkingMemorySnapshot {
    /// Slots ativos (estados `Active`, `UncertainRetained` e `Compressed`).
    pub active_slots: Vec<AsmSlot>,
    /// Slots aposentados de forma não destrutiva (`Retired`).
    pub retired_slots: Vec<AsmSlot>,
    /// Histórico append-only de `Candidate Act`s emitidos.
    pub candidate_acts: Vec<AsmCandidateAct>,
}

/// Contrato canônico para o controlador autônomo de estado de *working memory* (`ASM-G1..G3`).
///
/// Implementações devem garantir:
/// - validação fail-closed de `relevance` e `uncertainty` finitos em `[0.0, 1.0]`;
/// - retenção explícita sob incerteza;
/// - retropropagação de relevância para predecessores causais;
/// - compressão com proveniência criptográfica;
/// - aposentadoria estritamente não destrutiva com emissão de [`AsmCandidateAct`].
pub trait AutonomousStateController: Send + Sync {
    /// Admite um novo slot na *working memory*, aplicando retenção sob incerteza
    /// e aposentadoria não destrutiva de excedentes quando necessário.
    #[allow(clippy::too_many_arguments)]
    fn admit(
        &mut self,
        slot_id: String,
        value: String,
        relevance: f32,
        uncertainty: f32,
        causal_parents: Vec<String>,
        tainted: bool,
        timestamp: DateTime<Utc>,
    ) -> Result<(AsmSlot, Vec<AsmCandidateAct>), AsmError>;

    /// Retropropaga ajuste de relevância (`delta`) do slot alvo para seus
    /// predecessores causais, emitindo `Candidate Act`s correspondentes.
    fn backpropagate_relevance(
        &mut self,
        target_slot_id: &str,
        delta: f32,
        reason: &str,
        timestamp: DateTime<Utc>,
    ) -> Result<Vec<AsmCandidateAct>, AsmError>;

    /// Comprime múltiplos slots em um slot [`AsmLifecycleState::Compressed`] com
    /// proveniência rastreável, aposentando os originais sem deleção.
    fn compress(
        &mut self,
        slot_ids: &[String],
        summary_slot_id: String,
        summary_value: String,
        reason: &str,
        timestamp: DateTime<Utc>,
    ) -> Result<(AsmSlot, Vec<AsmCandidateAct>), AsmError>;

    /// Aposenta um slot de forma estritamente não destrutiva emitindo [`AsmCandidateAct`].
    fn retire(
        &mut self,
        slot_id: &str,
        reason: &str,
        timestamp: DateTime<Utc>,
    ) -> Result<(AsmSlot, AsmCandidateAct), AsmError>;

    /// Recupera um slot por identificador, incluindo slots aposentados ou comprimidos.
    fn get_slot(&self, slot_id: &str) -> Option<AsmSlot>;

    /// Lista os slots atualmente ativos (`Active`, `UncertainRetained`, `Compressed`).
    fn active_slots(&self) -> Vec<AsmSlot>;

    /// Lista os slots aposentados de forma não destrutiva (`Retired`).
    fn retired_slots(&self) -> Vec<AsmSlot>;

    /// Retorna todos os `Candidate Act`s emitidos até o momento.
    fn candidate_acts(&self) -> Vec<AsmCandidateAct>;

    /// Retorna uma fotografia consolidada do estado atual da *working memory*.
    fn snapshot(&self) -> AsmWorkingMemorySnapshot {
        AsmWorkingMemorySnapshot {
            active_slots: self.active_slots(),
            retired_slots: self.retired_slots(),
            candidate_acts: self.candidate_acts(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(key: &str, value: &str, score: f32) -> MemoryEntry {
        entry_in_layer(key, value, score, MemoryLayer::Working)
    }

    fn entry_in_layer(key: &str, value: &str, score: f32, layer: MemoryLayer) -> MemoryEntry {
        MemoryEntry {
            key: key.to_string(),
            value: value.to_string(),
            score,
            layer,
            timestamp: Utc::now(),
            tainted: false,
        }
    }

    #[test]
    fn legacy_memory_entry_deserializes_with_tainted_false() {
        let json = r#"{
            "key": "k1",
            "value": "hello",
            "score": 0.8,
            "layer": "Working",
            "timestamp": "2026-01-01T00:00:00Z"
        }"#;
        let parsed: MemoryEntry = serde_json::from_str(json).expect("deserialização legada");
        assert!(!parsed.tainted);
    }

    #[tokio::test]
    async fn store_then_get_roundtrips() {
        let mem = InMemoryAgentMemory::new();
        mem.store(entry("k1", "hello world", 0.9)).await.unwrap();
        let got = mem.get("k1").await.expect("present");
        assert_eq!(got.value, "hello world");
        assert!(mem.get("missing").await.is_none());
    }

    #[tokio::test]
    async fn search_filters_by_value_and_respects_limit() {
        let mem = InMemoryAgentMemory::new();
        mem.store(entry("a", "climate data east africa", 0.5))
            .await
            .unwrap();
        mem.store(entry("b", "climate model output", 0.9))
            .await
            .unwrap();
        mem.store(entry("c", "unrelated note", 0.1)).await.unwrap();
        let hits = mem.search("climate", 10).await;
        assert_eq!(hits.len(), 2);
        assert!(hits[0].score >= hits[1].score);
        assert_eq!(mem.search("climate", 1).await.len(), 1);
    }

    #[tokio::test]
    async fn search_by_layer_filters_and_orders_descending() {
        let mem = InMemoryAgentMemory::new();
        mem.store(entry_in_layer(
            "w1",
            "arkhe protocol notes",
            0.95,
            MemoryLayer::Working,
        ))
        .await
        .unwrap();
        mem.store(entry_in_layer(
            "s1",
            "arkhe protocol fact",
            0.7,
            MemoryLayer::Semantic,
        ))
        .await
        .unwrap();
        mem.store(entry_in_layer(
            "p1",
            "arkhe protocol procedure",
            0.9,
            MemoryLayer::Procedural,
        ))
        .await
        .unwrap();

        let semantic_only = mem
            .search_by_layer("arkhe", &[MemoryLayer::Semantic], 10)
            .await;
        assert_eq!(semantic_only.len(), 1);
        assert_eq!(semantic_only[0].key, "s1");

        let distilled = mem
            .search_by_layer(
                "arkhe",
                &[MemoryLayer::Semantic, MemoryLayer::Procedural],
                10,
            )
            .await;
        assert_eq!(distilled.len(), 2);
        assert_eq!(distilled[0].key, "p1");
        assert_eq!(distilled[1].key, "s1");
    }

    #[tokio::test]
    async fn update_score_clamps_and_errors_on_missing_key() {
        let mem = InMemoryAgentMemory::new();
        mem.store(entry_in_layer("s1", "fact", 0.8, MemoryLayer::Semantic))
            .await
            .unwrap();

        mem.update_score("s1", 0.35).await.unwrap();
        assert!((mem.get("s1").await.unwrap().score - 0.35).abs() < f32::EPSILON);

        mem.update_score("s1", -5.0).await.unwrap();
        assert_eq!(mem.get("s1").await.unwrap().score, 0.0);

        mem.update_score("s1", 3.0).await.unwrap();
        assert_eq!(mem.get("s1").await.unwrap().score, 1.0);

        assert!(mem.update_score("missing", 0.5).await.is_err());
    }

    #[tokio::test]
    async fn search_by_layer_any_deduplicates_orders_and_filters_layers() {
        let mem = InMemoryAgentMemory::new();
        mem.store(entry_in_layer(
            "s1",
            "climate telemetry report",
            0.7,
            MemoryLayer::Semantic,
        ))
        .await
        .unwrap();
        mem.store(entry_in_layer(
            "s2",
            "telemetry gateway status",
            0.9,
            MemoryLayer::Semantic,
        ))
        .await
        .unwrap();
        mem.store(entry_in_layer(
            "p1",
            "climate playbook",
            0.95,
            MemoryLayer::Procedural,
        ))
        .await
        .unwrap();

        let hits = mem
            .search_by_layer_any(&["climate", "telemetry"], &[MemoryLayer::Semantic], 10)
            .await;
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].key, "s2");
        assert_eq!(hits[1].key, "s1");

        assert!(mem
            .search_by_layer_any(&[], &[MemoryLayer::Semantic], 10)
            .await
            .is_empty());
        assert!(mem
            .search_by_layer_any(&["climate"], &[MemoryLayer::Semantic], 0)
            .await
            .is_empty());
    }

    #[tokio::test]
    async fn overwrite_cleans_stale_tokens_and_handles_layer_migration() {
        let mem = InMemoryAgentMemory::new();
        mem.store(entry_in_layer(
            "k1",
            "legacy_alpha obsolete_token",
            0.9,
            MemoryLayer::Semantic,
        ))
        .await
        .unwrap();

        // Sobrescreve na mesma chave migrando para Procedural com novos tokens.
        mem.store(entry_in_layer(
            "k1",
            "modern_beta fetch_url 60.0Hz",
            0.8,
            MemoryLayer::Procedural,
        ))
        .await
        .unwrap();

        assert!(mem
            .search_by_layer_any(
                &["legacy_alpha", "obsolete_token"],
                &[MemoryLayer::Semantic, MemoryLayer::Procedural],
                10
            )
            .await
            .is_empty());
        assert!(mem
            .search_by_layer_any(&["modern_beta"], &[MemoryLayer::Semantic], 10)
            .await
            .is_empty());

        let proc_hits = mem
            .search_by_layer_any(
                &["modern_beta", "fetch_url"],
                &[MemoryLayer::Procedural],
                10,
            )
            .await;
        assert_eq!(proc_hits.len(), 1);
        assert_eq!(proc_hits[0].key, "k1");

        // Consultas com pontuação ou substring parcial continuam correspondendo.
        let hz_hits = mem
            .search_by_layer("60.0Hz", &[MemoryLayer::Procedural], 10)
            .await;
        assert_eq!(hz_hits.len(), 1);
        assert_eq!(hz_hits[0].key, "k1");

        let partial_hits = mem
            .search_by_layer("modern", &[MemoryLayer::Procedural], 10)
            .await;
        assert_eq!(partial_hits.len(), 1);
        assert_eq!(partial_hits[0].key, "k1");
    }

    #[tokio::test]
    async fn store_overwrite_across_layers_updates_bucket_membership() {
        let mem = InMemoryAgentMemory::new();
        mem.store(entry_in_layer(
            "k1",
            "Turbine Telemetry 60.0Hz",
            0.7,
            MemoryLayer::Working,
        ))
        .await
        .unwrap();

        assert_eq!(
            mem.search_by_layer("60.0Hz", &[MemoryLayer::Working], 5)
                .await
                .len(),
            1
        );
        assert!(mem
            .search_by_layer("60.0Hz", &[MemoryLayer::Semantic], 5)
            .await
            .is_empty());

        // Sobrescreve a mesma chave em outra camada e com outro texto.
        mem.store(entry_in_layer(
            "k1",
            "Verified fetch_url procedure at 60.0Hz",
            0.95,
            MemoryLayer::Procedural,
        ))
        .await
        .unwrap();

        assert!(mem
            .search_by_layer("60.0Hz", &[MemoryLayer::Working], 5)
            .await
            .is_empty());
        let proc_hits = mem
            .search_by_layer("fetch_url", &[MemoryLayer::Procedural], 5)
            .await;
        assert_eq!(proc_hits.len(), 1);
        assert_eq!(proc_hits[0].key, "k1");
        assert!((proc_hits[0].score - 0.95).abs() < f32::EPSILON);
    }

    #[tokio::test]
    async fn search_by_layer_any_preserves_edge_cases_and_nan_ordering() {
        let mem = InMemoryAgentMemory::new();
        mem.store(entry_in_layer(
            "s-high",
            "Grid Frequency 60.0Hz nominal",
            0.9,
            MemoryLayer::Semantic,
        ))
        .await
        .unwrap();
        mem.store(entry_in_layer(
            "s-low",
            "Tool fetch_url succeeded",
            0.4,
            MemoryLayer::Semantic,
        ))
        .await
        .unwrap();
        mem.store(entry_in_layer(
            "s-nan",
            "Partial token FETCH_URL telemetry",
            f32::NAN,
            MemoryLayer::Semantic,
        ))
        .await
        .unwrap();

        // limit == 0 e queries vazio retornam vazio.
        assert!(mem
            .search_by_layer_any(&["60.0hz"], &[MemoryLayer::Semantic], 0)
            .await
            .is_empty());
        assert!(mem
            .search_by_layer_any(&[], &[MemoryLayer::Semantic], 10)
            .await
            .is_empty());

        // Consulta com pontuação, case-insensitive, camadas duplicadas não duplicam resultado.
        let hits = mem
            .search_by_layer_any(
                &["60.0HZ", "fetch_url"],
                &[MemoryLayer::Semantic, MemoryLayer::Semantic],
                10,
            )
            .await;
        assert_eq!(hits.len(), 3);
        let keys: std::collections::HashSet<&str> = hits.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(keys.len(), 3);

        // Consulta vazia casa todas as entradas da camada e respeita limit.
        let all = mem
            .search_by_layer_any(&[""], &[MemoryLayer::Semantic], 2)
            .await;
        assert_eq!(all.len(), 2);
    }

    #[tokio::test]
    async fn default_search_by_layer_any_delegates_and_deduplicates() {
        struct LegacyMemory(InMemoryAgentMemory);

        #[async_trait]
        impl AgentMemory for LegacyMemory {
            async fn store(&self, entry: MemoryEntry) -> Result<(), String> {
                self.0.store(entry).await
            }
            async fn get(&self, key: &str) -> Option<MemoryEntry> {
                self.0.get(key).await
            }
            async fn search(&self, query: &str, limit: usize) -> Vec<MemoryEntry> {
                self.0.search(query, limit).await
            }
        }

        let mem = LegacyMemory(InMemoryAgentMemory::new());
        mem.store(entry_in_layer(
            "a",
            "alpha beta telemetry",
            0.9,
            MemoryLayer::Semantic,
        ))
        .await
        .unwrap();
        mem.store(entry_in_layer(
            "b",
            "beta only telemetry",
            0.6,
            MemoryLayer::Semantic,
        ))
        .await
        .unwrap();

        let hits = mem
            .search_by_layer_any(&["alpha", "beta"], &[MemoryLayer::Semantic], 5)
            .await;
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].key, "a");
        assert_eq!(hits[1].key, "b");
    }
}
