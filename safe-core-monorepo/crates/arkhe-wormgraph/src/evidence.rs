//! Grafo evidencial dedicado ([`EvidentialWormGraph`]) com separação estrita de tipos.
//!
//! Diferente do [`WormGraph`] operacional genérico, um [`EvidentialWormGraph`]
//! aceita **exclusivamente** nós `evidence.record` derivados de [`EvidentialReceipt`]s
//! verificados (assinatura `ML-DSA-65` fixada + atestação de hardware TEE + quórum
//! de testemunhas) ou de registros verificados vindos de um [`EvidentialClient`].
//!
//! Não existe filtragem em tempo de execução sobre um grafo misto (a antiga função
//! `evidence_nodes(&WormGraph)` foi eliminada): nós operacionais genéricos são
//! rejeitados em **tempo de compilação**.

use arkhe_core::hash::hash_to_hex;
use arkhe_core::ArkheHash;
use arkhe_evidence_client::{
    EvidenceRecord, EvidentialClient, EvidentialReceipt, PinnedEnclaveTrust, GENESIS_HASH,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::error::WormGraphError;
use crate::types::{Edge, Node};
use crate::WormGraph;

/// O `node_type` exclusivo dos nós que representam um registro de evidência.
pub const EVIDENCE_NODE_TYPE: &str = "evidence.record";

/// O `edge_type` exclusivo das arestas que ligam um registro de evidência ao seguinte.
pub const EVIDENCE_EDGE_TYPE: &str = "follows";

/// O `id` canônico do nó que representa o registro `index`.
pub fn node_id_for(index: u64) -> String {
    format!("evidence/{index}")
}

fn index_of_node_id(id: &str) -> Option<u64> {
    id.strip_prefix("evidence/")?.parse().ok()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RecordPayload {
    index: u64,
    hash: String,
    prev_hash: String,
    record_hash: String,
    payload_len: u64,
}

/// Erros de construção e verificação do [`EvidentialWormGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EvidenceBridgeError {
    /// A sequência de registros evidenciais não está íntegra.
    #[error("a cadeia de evidências não está íntegra: {reason}")]
    ChainNotIntact {
        /// Causa reportada pela verificação da cadeia.
        reason: String,
    },

    /// O recibo evidencial falhou na verificação de atestação TEE, chave fixada ou quórum.
    #[error("recibo evidencial inválido ou não verificado: {reason}")]
    UnverifiedReceipt {
        /// Motivo da rejeição criptográfica.
        reason: String,
    },

    /// Falha ao consultar o serviço evidencial remoto.
    #[error("falha no cliente evidencial remoto: {reason}")]
    ClientError {
        /// Mensagem do cliente.
        reason: String,
    },

    /// O wormgraph interno não verifica.
    #[error("o wormgraph evidencial não está íntegro: {reason}")]
    GraphNotIntact {
        /// Erro do wormgraph subjacente.
        reason: String,
    },

    /// Erro ao anexar nó ou aresta no wormgraph subjacente.
    #[error("falha ao anexar ao grafo evidencial: {0}")]
    GraphBuild(#[from] WormGraphError),

    /// Contaminação detectada: nó não evidencial encontrado no grafo evidencial.
    #[error("nó não evidencial proibido encontrado no grafo evidencial: tipo '{node_type}'")]
    NonEvidentialNode {
        /// Tipo do nó indevido.
        node_type: String,
    },

    /// Contaminação detectada: aresta não evidencial encontrada no grafo evidencial.
    #[error("aresta não evidencial proibida encontrada no grafo evidencial: tipo '{edge_type}'")]
    NonEvidentialEdge {
        /// Tipo da aresta indevida.
        edge_type: String,
    },

    /// Quantidade de nós diverge da quantidade de registros.
    #[error("o grafo tem {graph_nodes} nós de evidência, mas há {chain_records} registros")]
    RecordCountMismatch {
        /// Nós no grafo evidencial.
        graph_nodes: usize,
        /// Registros esperados.
        chain_records: usize,
    },

    /// Payload JSON do nó malformado.
    #[error("payload inválido no nó do índice {index}: {reason}")]
    MalformedPayload {
        /// Índice do nó.
        index: u64,
        /// Erro de desserialização.
        reason: String,
    },

    /// O índice declarado pelo nó diverge de sua posição.
    #[error("o nó na posição {position} declara index {index}")]
    MisplacedIndex {
        /// Posição real.
        position: usize,
        /// Índice declarado.
        index: u64,
    },

    /// O índice declarado pelo registro diverge de sua posição.
    #[error("o registro na posição {position} declara index {index}")]
    RecordIndexMismatch {
        /// Posição real.
        position: usize,
        /// Índice declarado.
        index: u64,
    },

    /// Carimbo de tempo diverge entre nó e registro.
    #[error("o carimbo do índice {index} diverge entre o nó e o registro")]
    TimestampMismatch {
        /// Índice divergente.
        index: u64,
    },

    /// Hash de catálogo diverge entre nó e registro.
    #[error("o hash do índice {index} diverge entre o nó e o registro")]
    HashMismatch {
        /// Índice divergente.
        index: u64,
    },

    /// `prev_hash` diverge entre nó e registro.
    #[error("o prev_hash do índice {index} diverge entre o nó e o registro")]
    PrevHashMismatch {
        /// Índice divergente.
        index: u64,
    },

    /// `record_hash` diverge entre nó e registro.
    #[error("o record_hash do índice {index} diverge entre o nó e o registro")]
    RecordHashMismatch {
        /// Índice divergente.
        index: u64,
    },

    /// Comprimento de payload diverge entre nó e registro.
    #[error("o comprimento de payload do índice {index} diverge entre o nó e o registro")]
    PayloadLenMismatch {
        /// Índice divergente.
        index: u64,
    },

    /// Quantidade de arestas `follows` diverge de `registros - 1`.
    #[error("o grafo tem {graph_edges} arestas de evidência, esperava {expected_edges}")]
    EdgeCountMismatch {
        /// Arestas presentes.
        graph_edges: usize,
        /// Arestas esperadas.
        expected_edges: usize,
    },

    /// Aresta liga índices inesperados.
    #[error(
        "a aresta na posição {position} deveria ligar {from} a {to}, mas liga {found_from} a {found_to}"
    )]
    EdgeMismatch {
        /// Posição da aresta.
        position: usize,
        /// Origem esperada.
        from: u64,
        /// Destino esperado.
        to: u64,
        /// Origem encontrada.
        found_from: u64,
        /// Destino encontrado.
        found_to: u64,
    },

    /// Uma aresta aponta para um `id` fora do domínio `evidence/<n>`.
    #[error("aresta na posição {position} aponta para ponta não evidencial '{endpoint}'")]
    InvalidEdgeEndpoint {
        /// Posição da aresta.
        position: usize,
        /// Identificador inválido.
        endpoint: String,
    },
}

/// Grafo causal evidencial dedicado que aceita **exclusivamente** registros de
/// evidência verificados (`evidence.record`), rejeitando nós operacionais genéricos
/// em tempo de compilação.
///
/// # Separação em tempo de compilação
///
/// Um nó operacional genérico (`Node`) não pode ser inserido em [`EvidentialWormGraph`]:
///
/// ```compile_fail
/// use arkhe_wormgraph::{EvidentialWormGraph, Node};
///
/// let mut graph = EvidentialWormGraph::new();
/// let operational_node = Node {
///     id: "ops/1".to_string(),
///     node_type: "agent.thought".to_string(),
///     payload: serde_json::json!({"msg": "operational"}),
///     timestamp: 1,
///     signer: None,
///     invariants: vec![],
/// };
/// // Erro de compilação: `EvidentialWormGraph` não expõe `append_node`.
/// let _ = graph.append_node(operational_node);
/// ```
///
/// Tampouco é possível passar um `Node` genérico para [`EvidentialWormGraph::append_verified_receipt`]:
///
/// ```compile_fail
/// use arkhe_wormgraph::{EvidentialWormGraph, Node};
/// use arkhe_evidence_client::PinnedEnclaveTrust;
///
/// fn reject_generic(graph: &mut EvidentialWormGraph, node: &Node, trust: &PinnedEnclaveTrust) {
///     // Erro de compilação: esperado `&EvidentialReceipt`, encontrado `&Node`.
///     let _ = graph.append_verified_receipt(node, trust);
/// }
/// ```
///
/// E `EvidenceChain` não existe no crate cliente:
///
/// ```compile_fail
/// use arkhe_evidence_client::EvidenceChain;
/// let _ = EvidenceChain::new();
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidentialWormGraph {
    #[serde(deserialize_with = "deserialize_evidential_inner")]
    inner: WormGraph,
    last_record_hash: Option<ArkheHash>,
    last_timestamp: u64,
    count: u64,
}

fn deserialize_evidential_inner<'de, D>(deserializer: D) -> Result<WormGraph, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(WormGraph::deserialize(deserializer)?.allow_unsigned_legacy())
}

impl Default for EvidentialWormGraph {
    fn default() -> Self {
        Self::new()
    }
}

impl EvidentialWormGraph {
    /// Cria um grafo evidencial vazio.
    pub fn new() -> Self {
        Self {
            inner: WormGraph::new().allow_unsigned_legacy(),
            last_record_hash: None,
            last_timestamp: 0,
            count: 0,
        }
    }

    /// Anexa um único [`EvidentialReceipt`] após verificar:
    /// 1. Atestação de hardware TEE, chave `ML-DSA-65` fixada e quórum de testemunhas
    ///    (`receipt.checkpoint.verify_pinned(trust)`).
    /// 2. Integridade do [`EvidenceRecord`] (`hash`, `record_hash`, encadeamento `prev_hash`,
    ///    índice sequencial e carimbo monotônico do enclave).
    pub fn append_verified_receipt(
        &mut self,
        receipt: &EvidentialReceipt,
        trust: &PinnedEnclaveTrust,
    ) -> Result<(), EvidenceBridgeError> {
        receipt.checkpoint.verify_pinned(trust).map_err(|e| {
            EvidenceBridgeError::UnverifiedReceipt {
                reason: e.to_string(),
            }
        })?;

        let rec = &receipt.record;
        if rec.index != self.count {
            return Err(EvidenceBridgeError::RecordIndexMismatch {
                position: self.count as usize,
                index: rec.index,
            });
        }
        let expected_prev = self.last_record_hash.unwrap_or(GENESIS_HASH);
        if rec.prev_hash != expected_prev {
            return Err(EvidenceBridgeError::PrevHashMismatch { index: rec.index });
        }
        if rec.timestamp == 0 || rec.timestamp <= self.last_timestamp {
            return Err(EvidenceBridgeError::ChainNotIntact {
                reason: format!(
                    "carimbo do enclave não monotônico no índice {}: {} <= {}",
                    rec.index, rec.timestamp, self.last_timestamp
                ),
            });
        }
        if EvidenceRecord::compute_hash(&rec.prev_hash, &rec.payload) != rec.hash {
            return Err(EvidenceBridgeError::HashMismatch { index: rec.index });
        }
        if EvidenceRecord::compute_record_hash(
            rec.index,
            rec.timestamp,
            &rec.prev_hash,
            &rec.payload,
        ) != rec.record_hash
        {
            return Err(EvidenceBridgeError::RecordHashMismatch { index: rec.index });
        }

        // Garante que o recibo corresponde ao checkpoint assinado.
        if receipt.checkpoint.latest_record_hash_hex != hash_to_hex(&rec.hash) {
            return Err(EvidenceBridgeError::UnverifiedReceipt {
                reason: "hash do registro no recibo diverge do checkpoint assinado".to_string(),
            });
        }

        self.push_verified_record(rec)
    }

    /// Constrói um [`EvidentialWormGraph`] a partir de uma sequência de recibos verificados.
    pub fn from_verified_receipts(
        receipts: &[EvidentialReceipt],
        trust: &PinnedEnclaveTrust,
    ) -> Result<Self, EvidenceBridgeError> {
        let mut graph = Self::new();
        for receipt in receipts {
            graph.append_verified_receipt(receipt, trust)?;
        }
        graph.verify_integrity()?;
        Ok(graph)
    }

    /// Constrói um [`EvidentialWormGraph`] consultando o cliente evidencial remoto.
    pub async fn build_from_evidential_client(
        client: &dyn EvidentialClient,
    ) -> Result<Self, EvidenceBridgeError> {
        let records = client
            .all_records()
            .await
            .map_err(|e| EvidenceBridgeError::ClientError {
                reason: e.to_string(),
            })?;
        Self::from_verified_records(&records)
    }

    /// Constrói um [`EvidentialWormGraph`] a partir de registros já verificados.
    pub fn from_verified_records(records: &[EvidenceRecord]) -> Result<Self, EvidenceBridgeError> {
        EvidenceRecord::verify_slice(records).map_err(|e| EvidenceBridgeError::ChainNotIntact {
            reason: e.to_string(),
        })?;

        let mut graph = Self::new();
        for (pos, rec) in records.iter().enumerate() {
            if rec.index != pos as u64 {
                return Err(EvidenceBridgeError::RecordIndexMismatch {
                    position: pos,
                    index: rec.index,
                });
            }
            graph.push_verified_record(rec)?;
        }
        graph.verify_integrity()?;
        Ok(graph)
    }

    fn push_verified_record(&mut self, rec: &EvidenceRecord) -> Result<(), EvidenceBridgeError> {
        let payload = serde_json::json!({
            "index": rec.index,
            "hash": hash_to_hex(&rec.hash),
            "prev_hash": hash_to_hex(&rec.prev_hash),
            "record_hash": hash_to_hex(&rec.record_hash),
            "payload_len": rec.payload.len() as u64,
        });
        let node = Node {
            id: node_id_for(rec.index),
            node_type: EVIDENCE_NODE_TYPE.to_string(),
            payload,
            timestamp: rec.timestamp,
            signer: None,
            invariants: Vec::new(),
        };
        self.inner.append_node(node)?;

        if rec.index > 0 {
            let edge = Edge {
                from: node_id_for(rec.index - 1),
                to: node_id_for(rec.index),
                edge_type: EVIDENCE_EDGE_TYPE.to_string(),
                timestamp: rec.timestamp,
            };
            self.inner.append_edge(edge)?;
        }

        self.last_record_hash = Some(rec.hash);
        self.last_timestamp = rec.timestamp;
        self.count += 1;
        Ok(())
    }

    /// Verifica a integridade interna do grafo evidencial e garante que **nenhum**
    /// nó ou aresta operacional contaminou o grafo.
    pub fn verify_integrity(&self) -> Result<(), EvidenceBridgeError> {
        self.inner
            .verify_chain()
            .map_err(|e| EvidenceBridgeError::GraphNotIntact {
                reason: e.to_string(),
            })?;

        for node in self.inner.nodes() {
            if node.node_type != EVIDENCE_NODE_TYPE {
                return Err(EvidenceBridgeError::NonEvidentialNode {
                    node_type: node.node_type.clone(),
                });
            }
        }
        for edge in self.inner.edges() {
            if edge.edge_type != EVIDENCE_EDGE_TYPE {
                return Err(EvidenceBridgeError::NonEvidentialEdge {
                    edge_type: edge.edge_type.clone(),
                });
            }
        }
        Ok(())
    }

    /// Cruza a verificação deste [`EvidentialWormGraph`] contra uma sequência de
    /// [`EvidenceRecord`]s.
    pub fn verify_against_records(
        &self,
        records: &[EvidenceRecord],
    ) -> Result<(), EvidenceBridgeError> {
        self.verify_integrity()?;
        EvidenceRecord::verify_slice(records).map_err(|e| EvidenceBridgeError::ChainNotIntact {
            reason: e.to_string(),
        })?;

        let graph_nodes: Vec<&Node> = self.inner.nodes().collect();
        if graph_nodes.len() != records.len() {
            return Err(EvidenceBridgeError::RecordCountMismatch {
                graph_nodes: graph_nodes.len(),
                chain_records: records.len(),
            });
        }

        for (position, (node, rec)) in graph_nodes.iter().zip(records.iter()).enumerate() {
            let parsed: RecordPayload =
                serde_json::from_value(node.payload.clone()).map_err(|e| {
                    EvidenceBridgeError::MalformedPayload {
                        index: position as u64,
                        reason: e.to_string(),
                    }
                })?;

            if parsed.index != position as u64 {
                return Err(EvidenceBridgeError::MisplacedIndex {
                    position,
                    index: parsed.index,
                });
            }
            if rec.index != position as u64 {
                return Err(EvidenceBridgeError::RecordIndexMismatch {
                    position,
                    index: rec.index,
                });
            }
            if node.timestamp != rec.timestamp {
                return Err(EvidenceBridgeError::TimestampMismatch { index: rec.index });
            }
            if parsed.hash != hash_to_hex(&rec.hash) {
                return Err(EvidenceBridgeError::HashMismatch { index: rec.index });
            }
            if parsed.prev_hash != hash_to_hex(&rec.prev_hash) {
                return Err(EvidenceBridgeError::PrevHashMismatch { index: rec.index });
            }
            if parsed.record_hash != hash_to_hex(&rec.record_hash) {
                return Err(EvidenceBridgeError::RecordHashMismatch { index: rec.index });
            }
            if parsed.payload_len != rec.payload.len() as u64 {
                return Err(EvidenceBridgeError::PayloadLenMismatch { index: rec.index });
            }
        }

        let graph_edges: Vec<&Edge> = self.inner.edges().collect();
        let expected_edges = records.len().saturating_sub(1);
        if graph_edges.len() != expected_edges {
            return Err(EvidenceBridgeError::EdgeCountMismatch {
                graph_edges: graph_edges.len(),
                expected_edges,
            });
        }

        for (position, edge) in graph_edges.iter().enumerate() {
            let found_from = index_of_node_id(&edge.from).ok_or_else(|| {
                EvidenceBridgeError::InvalidEdgeEndpoint {
                    position,
                    endpoint: edge.from.clone(),
                }
            })?;
            let found_to = index_of_node_id(&edge.to).ok_or_else(|| {
                EvidenceBridgeError::InvalidEdgeEndpoint {
                    position,
                    endpoint: edge.to.clone(),
                }
            })?;
            let expected_from = position as u64;
            let expected_to = (position + 1) as u64;
            if found_from != expected_from || found_to != expected_to {
                return Err(EvidenceBridgeError::EdgeMismatch {
                    position,
                    from: expected_from,
                    to: expected_to,
                    found_from,
                    found_to,
                });
            }
        }

        Ok(())
    }

    /// Cruza a verificação deste [`EvidentialWormGraph`] contra o serviço evidencial remoto.
    pub async fn verify_against_client(
        &self,
        client: &dyn EvidentialClient,
    ) -> Result<(), EvidenceBridgeError> {
        let records = client
            .all_records()
            .await
            .map_err(|e| EvidenceBridgeError::ClientError {
                reason: e.to_string(),
            })?;
        self.verify_against_records(&records)
    }

    /// Quantidade de nós de evidência no grafo.
    pub fn len(&self) -> usize {
        self.count as usize
    }

    /// Indica se o grafo evidencial está vazio.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterador somente-leitura sobre os nós `evidence.record`.
    pub fn nodes(&self) -> impl Iterator<Item = &Node> {
        self.inner.nodes()
    }

    /// Iterador somente-leitura sobre as arestas `follows`.
    pub fn edges(&self) -> impl Iterator<Item = &Edge> {
        self.inner.edges()
    }

    /// Hash encadeado atual do wormgraph evidencial.
    pub fn chain_hash(&self) -> ArkheHash {
        self.inner.head_hash()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_evidence_client::LocalDevSimulatorClient;

    #[tokio::test]
    async fn evidential_wormgraph_builds_from_verified_receipts_and_verifies() {
        let sim = LocalDevSimulatorClient::new();
        let trust = sim.pinned_trust();

        let r0 = sim.append(b"evidencia-0".to_vec()).await.expect("append 0");
        let r1 = sim.append(b"evidencia-1".to_vec()).await.expect("append 1");
        let r2 = sim.append(b"evidencia-2".to_vec()).await.expect("append 2");

        let graph = EvidentialWormGraph::from_verified_receipts(&[r0, r1, r2], trust)
            .expect("construir grafo evidencial");

        assert_eq!(graph.len(), 3);
        assert_eq!(graph.edges().count(), 2);
        assert!(graph.nodes().all(|n| n.node_type == EVIDENCE_NODE_TYPE));
        assert!(graph.edges().all(|e| e.edge_type == EVIDENCE_EDGE_TYPE));

        graph
            .verify_against_client(&sim)
            .await
            .expect("verificação cruzada");
    }

    #[tokio::test]
    async fn evidential_wormgraph_rejects_unverified_or_tampered_receipt() {
        let sim = LocalDevSimulatorClient::new();
        let trust = sim.pinned_trust();

        let mut receipt = sim.append(b"evidencia-0".to_vec()).await.expect("append 0");
        receipt.checkpoint.witness_cosignatures.clear();

        let mut graph = EvidentialWormGraph::new();
        let err = graph
            .append_verified_receipt(&receipt, trust)
            .expect_err("recibo sem quórum deve ser rejeitado");
        assert!(matches!(err, EvidenceBridgeError::UnverifiedReceipt { .. }));
        assert!(graph.is_empty());
    }

    #[tokio::test]
    async fn evidential_wormgraph_rejects_deserialized_operational_contamination() {
        let sim = LocalDevSimulatorClient::new();
        let _ = sim.append(b"evidencia-0".to_vec()).await.expect("append 0");
        let graph = EvidentialWormGraph::build_from_evidential_client(&sim)
            .await
            .expect("build");

        // Simula contaminação via desserialização com nó não evidencial.
        let mut raw = serde_json::to_value(&graph).expect("serialize");
        let mut polluted_inner = WormGraph::new().allow_unsigned_legacy();
        polluted_inner
            .append_node(Node {
                id: "ops/99".to_string(),
                node_type: "agent.thought".to_string(),
                payload: serde_json::json!({"op": true}),
                timestamp: 10,
                signer: None,
                invariants: vec![],
            })
            .expect("append op node");
        raw["inner"] = serde_json::to_value(&polluted_inner).expect("serialize inner");

        let polluted: EvidentialWormGraph = serde_json::from_value(raw).expect("deserialize");
        let err = polluted
            .verify_integrity()
            .expect_err("nó operacional contaminando EvidentialWormGraph deve ser rejeitado");
        assert!(matches!(err, EvidenceBridgeError::NonEvidentialNode { .. }));
    }
}
