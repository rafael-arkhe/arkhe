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

/// Memória em memória — útil para testes e desenvolvimento.
#[derive(Default)]
pub struct InMemoryAgentMemory {
    store: tokio::sync::RwLock<std::collections::HashMap<String, MemoryEntry>>,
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
        let mut store = self.store.write().await;
        store.insert(entry.key.clone(), entry);
        Ok(())
    }

    async fn get(&self, key: &str) -> Option<MemoryEntry> {
        let store = self.store.read().await;
        store.get(key).cloned()
    }

    async fn search(&self, query: &str, limit: usize) -> Vec<MemoryEntry> {
        let store = self.store.read().await;
        let query_lower = query.to_lowercase();
        let mut results: Vec<&MemoryEntry> = store
            .values()
            .filter(|e| query_lower.is_empty() || e.value.to_lowercase().contains(&query_lower))
            .collect();
        results.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        results.into_iter().take(limit).cloned().collect()
    }

    async fn search_by_layer(
        &self,
        query: &str,
        layers: &[MemoryLayer],
        limit: usize,
    ) -> Vec<MemoryEntry> {
        if layers.is_empty() {
            return self.search(query, limit).await;
        }
        let store = self.store.read().await;
        let query_lower = query.to_lowercase();
        let mut results: Vec<&MemoryEntry> = store
            .values()
            .filter(|e| {
                layers.contains(&e.layer)
                    && (query_lower.is_empty() || e.value.to_lowercase().contains(&query_lower))
            })
            .collect();
        results.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        results.into_iter().take(limit).cloned().collect()
    }

    async fn update_score(&self, key: &str, new_score: f32) -> Result<(), String> {
        let mut store = self.store.write().await;
        let Some(entry) = store.get_mut(key) else {
            return Err(format!("memory entry not found: {key}"));
        };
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
}
