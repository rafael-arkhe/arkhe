//! Traits de memória para integração com arkhe-agi.
//!
//! arkhe-agi usa estas traits em vez de depender de arkhe-memory diretamente.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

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
    /// qualquer consulta em `queries`, deduplicadas por chave e ordenadas por
    /// relevância descendente.
    ///
    /// Retorna vazio se `limit == 0` ou `queries` estiver vazio. Se `layers`
    /// for vazio, busca em todas as camadas. A implementação padrão delega
    /// cada consulta a [`Self::search_by_layer`] e deduplica por `key` para
    /// preservar compatibilidade com implementadores existentes.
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

#[inline]
fn byte_presence_mask(s: &str) -> u128 {
    let mut mask = 0u128;
    for &b in s.as_bytes() {
        mask |= 1u128 << (b & 127);
    }
    mask
}

struct IndexedMemoryEntry {
    entry: MemoryEntry,
    value_lower: String,
    byte_mask: u128,
}

#[derive(Default)]
struct InMemoryState {
    /// Mapeia chave -> `(bucket_idx, slot_idx)` para acesso e atualização em O(1).
    index: std::collections::HashMap<String, (usize, usize)>,
    /// Entradas particionadas de forma contígua por [`MemoryLayer`].
    buckets: [Vec<IndexedMemoryEntry>; 4],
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

/// Memória em memória — útil para testes e desenvolvimento.
#[derive(Default)]
pub struct InMemoryAgentMemory {
    store: tokio::sync::RwLock<InMemoryState>,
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
}

#[async_trait]
impl AgentMemory for InMemoryAgentMemory {
    async fn store(&self, entry: MemoryEntry) -> Result<(), String> {
        let value_lower = entry.value.to_lowercase();
        let byte_mask = byte_presence_mask(&value_lower);
        let new_bucket = layer_index(entry.layer);
        let key = entry.key.clone();
        let indexed = IndexedMemoryEntry {
            entry,
            value_lower,
            byte_mask,
        };

        let mut state = self.store.write().await;
        if let Some(&(old_bucket, old_slot)) = state.index.get(&key) {
            if old_bucket == new_bucket {
                state.buckets[old_bucket][old_slot] = indexed;
            } else {
                state.buckets[old_bucket].swap_remove(old_slot);
                if old_slot < state.buckets[old_bucket].len() {
                    let moved_key = state.buckets[old_bucket][old_slot].entry.key.clone();
                    state.index.insert(moved_key, (old_bucket, old_slot));
                }
                let new_slot = state.buckets[new_bucket].len();
                state.buckets[new_bucket].push(indexed);
                state.index.insert(key, (new_bucket, new_slot));
            }
        } else {
            let new_slot = state.buckets[new_bucket].len();
            state.buckets[new_bucket].push(indexed);
            state.index.insert(key, (new_bucket, new_slot));
        }
        Ok(())
    }

    async fn get(&self, key: &str) -> Option<MemoryEntry> {
        let state = self.store.read().await;
        let &(bucket, slot) = state.index.get(key)?;
        Some(state.buckets[bucket][slot].entry.clone())
    }

    async fn search(&self, query: &str, limit: usize) -> Vec<MemoryEntry> {
        self.search_by_layer_any(&[query], &[], limit).await
    }

    async fn search_by_layer(
        &self,
        query: &str,
        layers: &[MemoryLayer],
        limit: usize,
    ) -> Vec<MemoryEntry> {
        self.search_by_layer_any(&[query], layers, limit).await
    }

    async fn search_by_layer_any(
        &self,
        queries: &[&str],
        layers: &[MemoryLayer],
        limit: usize,
    ) -> Vec<MemoryEntry> {
        if limit == 0 || queries.is_empty() {
            return Vec::new();
        }

        let match_all = queries.iter().any(|q| q.is_empty());
        let queries_lower: Vec<(String, u128)> = if match_all {
            Vec::new()
        } else {
            queries
                .iter()
                .map(|q| {
                    let lower = q.to_lowercase();
                    let mask = byte_presence_mask(&lower);
                    (lower, mask)
                })
                .collect()
        };

        let selected = if layers.is_empty() {
            [true; 4]
        } else {
            let mut mask = [false; 4];
            for &layer in layers {
                mask[layer_index(layer)] = true;
            }
            mask
        };

        let state = self.store.read().await;
        let mut results: Vec<&MemoryEntry> = Vec::new();

        for (idx, is_selected) in selected.into_iter().enumerate() {
            if !is_selected {
                continue;
            }
            for indexed in &state.buckets[idx] {
                let matched = match_all
                    || queries_lower.iter().any(|(q, q_mask)| {
                        (indexed.byte_mask & *q_mask) == *q_mask
                            && indexed.value_lower.contains(q.as_str())
                    });
                if matched {
                    results.push(&indexed.entry);
                }
            }
        }

        results.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        results.into_iter().take(limit).cloned().collect()
    }

    async fn update_score(&self, key: &str, new_score: f32) -> Result<(), String> {
        let mut state = self.store.write().await;
        let Some(&(bucket, slot)) = state.index.get(key) else {
            return Err(format!("memory entry not found: {key}"));
        };
        let entry = &mut state.buckets[bucket][slot].entry;
        entry.score = if new_score.is_nan() {
            0.0
        } else {
            new_score.clamp(0.0, 1.0)
        };
        Ok(())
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
