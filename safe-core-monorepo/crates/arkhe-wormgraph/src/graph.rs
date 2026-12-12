//! O grafo causal append-only e a sua cadeia de hashes.

use std::collections::HashMap;

use arkhe_core::hash::blake3_hash;
use arkhe_core::ArkheHash;
use serde::{Deserialize, Deserializer, Serialize};

use crate::error::WormGraphError;
use crate::types::{Edge, Entry, Node, TrustRoot, WormEntry};

/// O `prev_hash` da primeira entrada de uma cadeia — sentinela de zeros.
///
/// Não é uma saída real do BLAKE3 (BLAKE3 nunca produz o digest todo-zero
/// para uma entrada real, com probabilidade esmagadora), mas isto é uma
/// convenção fixa de formatação, **não** uma propriedade de segurança em que
/// o código se apoie.
pub const GENESIS_HASH: ArkheHash = [0u8; 32];

/// Separador de domínio do wormgraph.
///
/// Impede que um hash calculado aqui seja confundido com um hash da mesma
/// forma calculado por outro protocolo (ou por outra versão deste): mudar o
/// domínio muda todos os hashes, então o formato da cadeia é versionado.
const ENTRY_DOMAIN: &[u8] = b"arkhe-wormgraph/entry/v1";

/// Tag de tipo de entrada, para que nós e arestas nunca colidam.
const TAG_NODE: u8 = 0x00;
/// Tag de tipo de entrada, para que nós e arestas nunca colidam.
const TAG_EDGE: u8 = 0x01;

/// Anexa uma string com prefixo de comprimento.
///
/// Sem o prefixo, `("ab", "c")` e `("a", "bc")` produziriam os mesmos bytes e
/// portanto o mesmo hash — dois nós distintos que a cadeia não conseguiria
/// separar.
fn put_str(buf: &mut Vec<u8>, value: &str) {
    buf.extend_from_slice(&(value.len() as u64).to_be_bytes());
    buf.extend_from_slice(value.as_bytes());
}

/// Filtro conjuntivo para [`WormGraph::query_nodes`].
///
/// Um campo em `None` não restringe; campos preenchidos são combinados com
/// **E** lógico.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeFilter {
    /// Restringe a nós deste `node_type`.
    pub node_type: Option<String>,
    /// Restringe a nós assinados exatamente por este signatário.
    pub signer: Option<String>,
    /// Restringe a nós que declaram este ID de invariante.
    pub invariant: Option<String>,
}

impl NodeFilter {
    /// Um filtro sem restrições (casa com todo nó).
    pub fn new() -> Self {
        Self::default()
    }

    /// Restringe pelo tipo do nó.
    pub fn of_type(mut self, node_type: impl Into<String>) -> Self {
        self.node_type = Some(node_type.into());
        self
    }

    /// Restringe pelo signatário.
    pub fn by_signer(mut self, signer: impl Into<String>) -> Self {
        self.signer = Some(signer.into());
        self
    }

    /// Restringe por invariante referenciado.
    pub fn with_invariant(mut self, invariant: impl Into<String>) -> Self {
        self.invariant = Some(invariant.into());
        self
    }

    /// `true` se `node` satisfaz todas as restrições preenchidas.
    pub fn matches(&self, node: &Node) -> bool {
        if let Some(node_type) = &self.node_type {
            if &node.node_type != node_type {
                return false;
            }
        }
        if let Some(signer) = &self.signer {
            if node.signer_id() != Some(signer.as_str()) {
                return false;
            }
        }
        if let Some(invariant) = &self.invariant {
            if !node.references_invariant(invariant) {
                return false;
            }
        }
        true
    }
}

/// Um grafo causal append-only, com hash encadeado.
///
/// Não há remoção nem edição: [`WormGraph::append_node`] e
/// [`WormGraph::append_edge`] são as únicas formas de acrescentar entradas,
/// cada entrada compromete-se ao hash da anterior via `prev_hash`, e
/// [`WormGraph::verify_chain`] recomputa a cadeia inteira.
///
/// O campo `entries` é privado de propósito: não existe `&mut` para o vetor
/// de entradas. Como em `arkhe-governance`, [`WormGraph::from_entries`] e
/// `Deserialize` constroem sem validar — a integridade de uma cadeia é
/// estabelecida por verificação, não pelo construtor, e é justamente isso que
/// torna a adulteração *detectável* em vez de apenas impossível de escrever
/// por esta API.
#[derive(Debug, Clone, Default, Serialize)]
pub struct WormGraph {
    entries: Vec<WormEntry>,
    #[serde(skip)]
    node_index: HashMap<String, usize>,
    #[serde(skip)]
    mmr: arkhe_mmr::Mmr,
    #[serde(skip)]
    trust_root: TrustRoot,
    #[serde(skip)]
    allow_unsigned_legacy: bool,
}

impl PartialEq for WormGraph {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
    }
}

#[derive(Deserialize)]
struct WormGraphRepr {
    entries: Vec<WormEntry>,
}

impl<'de> Deserialize<'de> for WormGraph {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let repr = WormGraphRepr::deserialize(deserializer)?;
        Ok(Self::from_entries(repr.entries))
    }
}

impl WormGraph {
    /// Cria um grafo vazio com trust root vazio (fail-closed: rejeita nós sem
    /// assinatura e qualquer chave não fixada).
    pub fn new() -> Self {
        Self::default()
    }

    /// Cria um grafo vazio configurado com um [`TrustRoot`] fixado.
    pub fn with_trust_root(trust_root: TrustRoot) -> Self {
        Self {
            trust_root,
            ..Self::default()
        }
    }

    /// Configura o [`TrustRoot`] fixado deste grafo (útil após desserialização
    /// ou [`WormGraph::from_entries`]).
    pub fn with_pinned_trust_root(mut self, trust_root: TrustRoot) -> Self {
        self.trust_root = trust_root;
        self
    }

    /// Atualiza o [`TrustRoot`] fixado deste grafo.
    pub fn set_trust_root(&mut self, trust_root: TrustRoot) {
        self.trust_root = trust_root;
    }

    /// Retorna o [`TrustRoot`] fixado configurado neste grafo.
    pub fn trust_root(&self) -> &TrustRoot {
        &self.trust_root
    }

    /// Modo explícito de compatibilidade apenas para fixtures/pontes legadas
    /// que produzem nós sem assinatura (`signer: None`).
    ///
    /// Mesmo com este modo ativo, qualquer nó que carregue `signer: Some(...)`
    /// continua sendo validado contra [`WormGraph::trust_root`].
    pub fn allow_unsigned_legacy(mut self) -> Self {
        self.allow_unsigned_legacy = true;
        self
    }

    /// Reconstroi um grafo a partir de entradas já existentes.
    ///
    /// Não valida nada — configure o trust root (se aplicável) e chame
    /// [`WormGraph::verify_chain`] em seguida. Ver a nota de integridade em
    /// [`WormGraph`].
    pub fn from_entries(entries: Vec<WormEntry>) -> Self {
        Self::from_entries_with_trust_root(entries, TrustRoot::default())
    }

    /// Reconstroi um grafo a partir de entradas já existentes com um
    /// [`TrustRoot`] fixado.
    pub fn from_entries_with_trust_root(entries: Vec<WormEntry>, trust_root: TrustRoot) -> Self {
        let mut node_index = HashMap::new();
        let mut mmr = arkhe_mmr::Mmr::new();
        for (index, entry) in entries.iter().enumerate() {
            if let Some(node) = entry.as_node() {
                node_index.entry(node.id.clone()).or_insert(index);
            }
            mmr.append(entry.hash);
        }
        Self {
            entries,
            node_index,
            mmr,
            trust_root,
            allow_unsigned_legacy: false,
        }
    }

    fn verify_node_signer(&self, node: &Node) -> Result<(), WormGraphError> {
        if node.signer.is_none() && self.allow_unsigned_legacy {
            return Ok(());
        }
        if let Err(reason) = node.verify_signer(&self.trust_root) {
            return Err(WormGraphError::InvalidNodeSignature {
                id: node.id.clone(),
                reason,
            });
        }
        Ok(())
    }

    /// Anexa um nó e devolve o hash da nova entrada.
    ///
    /// Rejeita um `id` já presente com
    /// [`WormGraphError::DuplicateNode`].
    pub fn append_node(&mut self, node: Node) -> Result<ArkheHash, WormGraphError> {
        if self.has_node(&node.id) {
            return Err(WormGraphError::DuplicateNode(node.id));
        }
        self.verify_node_signer(&node)?;
        self.append(Entry::Node(node))
    }

    /// Anexa uma aresta e devolve o hash da nova entrada.
    ///
    /// Ambas as pontas precisam existir como nós já anexados, senão
    /// [`WormGraphError::UnknownNode`]: numa cadeia causal uma aresta que
    /// aponta para um nó inexistente é uma referência pendente, e a cadeia é
    /// append-only — não haveria como consertá-la depois.
    pub fn append_edge(&mut self, edge: Edge) -> Result<ArkheHash, WormGraphError> {
        for endpoint in [&edge.from, &edge.to] {
            if !self.has_node(endpoint) {
                return Err(WormGraphError::UnknownNode(endpoint.clone()));
            }
        }
        self.append(Entry::Edge(edge))
    }

    /// Anexa uma entrada e devolve o seu hash.
    ///
    /// Se o hash não puder ser computado, nada é anexado: a operação é
    /// tudo-ou-nada, então uma falha de serialização não deixa uma entrada
    /// sem hash válido na cadeia.
    fn append(&mut self, entry: Entry) -> Result<ArkheHash, WormGraphError> {
        let index = self.entries.len();
        let sequence = index as u64;
        let prev_hash = self.head_hash();
        let hash = Self::chain_hash(sequence, &prev_hash, &entry)?;
        self.entries.push(WormEntry {
            sequence,
            prev_hash,
            hash,
            entry,
        });
        if let Some(node) = self.entries[index].as_node() {
            self.node_index.entry(node.id.clone()).or_insert(index);
        }
        self.mmr.append(hash);
        Ok(hash)
    }

    /// Hash de uma entrada: `BLAKE3(domínio ∥ sequence ∥ prev_hash ∥ conteúdo)`.
    ///
    /// Estável para a mesma `(sequence, prev_hash, entry)` e sensível a
    /// qualquer mudança em qualquer um deles. O conteúdo é codificado de
    /// forma canônica — strings com prefixo de comprimento, inteiros em
    /// big-endian, tag de tipo explícita — e o `payload`, por ser JSON livre,
    /// entra como JSON canônico (`serde_json` ordena as chaves de objeto, de
    /// modo que a mesma estrutura lógica produz os mesmos bytes).
    pub fn chain_hash(
        sequence: u64,
        prev_hash: &ArkheHash,
        entry: &Entry,
    ) -> Result<ArkheHash, WormGraphError> {
        let mut buf = Vec::new();
        buf.extend_from_slice(ENTRY_DOMAIN);
        buf.extend_from_slice(&sequence.to_be_bytes());
        buf.extend_from_slice(prev_hash);

        match entry {
            Entry::Node(node) => {
                buf.push(TAG_NODE);
                put_str(&mut buf, &node.id);
                put_str(&mut buf, &node.node_type);
                buf.extend_from_slice(&node.timestamp.to_be_bytes());
                match &node.signer {
                    Some(signer) => {
                        buf.push(0x01);
                        put_str(&mut buf, &signer.key_id);
                        put_str(&mut buf, signer.algorithm.as_str());
                        put_str(&mut buf, &signer.public_key_hex);
                        put_str(&mut buf, &signer.signature_hex);
                    }
                    // O signatário ausente é marcado por um byte distinto do
                    // prefixo de um signatário presente, para que `None` e
                    // `Some(...)` não colidam.
                    None => buf.push(0x00),
                }
                buf.extend_from_slice(&(node.invariants.len() as u64).to_be_bytes());
                for invariant in &node.invariants {
                    put_str(&mut buf, invariant);
                }
                let payload = serde_json::to_string(&node.payload)
                    .map_err(|err| WormGraphError::Serialization(err.to_string()))?;
                put_str(&mut buf, &payload);
            }
            Entry::Edge(edge) => {
                buf.push(TAG_EDGE);
                put_str(&mut buf, &edge.from);
                put_str(&mut buf, &edge.to);
                put_str(&mut buf, &edge.edge_type);
                buf.extend_from_slice(&edge.timestamp.to_be_bytes());
            }
        }

        Ok(blake3_hash(&buf))
    }

    /// Recomputa a cadeia inteira e devolve a **primeira** posição que não
    /// verifica.
    ///
    /// Um `payload` adulterado, um `node_type` trocado, um `timestamp`
    /// reescrito, uma entrada reordenada ou uma entrada removida falham aqui.
    ///
    /// A ordem das checagens é ligação, depois `sequence`, depois hash. A
    /// ligação vem primeiro porque uma remoção ou uma troca de posição deixa
    /// a entrada internamente coerente mas apontando para o predecessor
    /// errado — é isso que está quebrado, e reportá-lo como
    /// [`WormGraphError::LinkBroken`] diz o que de fato aconteceu. Checar
    /// `sequence` antes mascararia os dois casos como
    /// [`WormGraphError::SequenceMismatch`], que é o diagnóstico correto
    /// apenas quando o campo `sequence` foi forjado sem mexer na ligação.
    pub fn verify_chain(&self) -> Result<(), WormGraphError> {
        let mut expected_prev = GENESIS_HASH;
        for (position, entry) in self.entries.iter().enumerate() {
            let position = position as u64;
            if entry.prev_hash != expected_prev {
                return Err(WormGraphError::LinkBroken { index: position });
            }
            if entry.sequence != position {
                return Err(WormGraphError::SequenceMismatch { index: position });
            }
            let recomputed = Self::chain_hash(entry.sequence, &entry.prev_hash, &entry.entry)?;
            if recomputed != entry.hash {
                return Err(WormGraphError::HashMismatch { index: position });
            }
            if let Entry::Node(node) = &entry.entry {
                self.verify_node_signer(node)?;
            }
            expected_prev = entry.hash;
        }
        Ok(())
    }

    /// Todas as entradas, da mais antiga para a mais nova.
    pub fn entries(&self) -> &[WormEntry] {
        &self.entries
    }

    /// Número de entradas (nós mais arestas).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` se o grafo não tem nenhuma entrada.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Hash da entrada mais nova, ou [`GENESIS_HASH`] se o grafo estiver
    /// vazio.
    pub fn head_hash(&self) -> ArkheHash {
        self.entries.last().map_or(GENESIS_HASH, |entry| entry.hash)
    }

    /// Raiz `AKG-MMR-v2` atual sobre os hashes das entradas anexadas.
    ///
    /// Para um grafo vazio devolve `BLAKE3("")` (conforme `spec/mmr-profile-v2.md`).
    pub fn mmr_root(&self) -> ArkheHash {
        self.mmr.root()
    }

    /// Gera uma prova de inclusão `AKG-MMR-v2` O(log N) para a entrada na posição `index`.
    pub fn mmr_inclusion_proof(
        &self,
        index: usize,
    ) -> Result<arkhe_mmr::InclusionProof, WormGraphError> {
        Ok(self.mmr.generate_proof(index)?)
    }

    /// Gera uma prova de consistência `AKG-MMR-v2` O(log N) de `old_size` (M) para
    /// `self.len()` (N), demonstrando extensão estritamente append-only.
    pub fn mmr_consistency_proof(
        &self,
        old_size: usize,
    ) -> Result<arkhe_mmr::ConsistencyProof, WormGraphError> {
        Ok(self.mmr.generate_consistency_proof(old_size)?)
    }

    /// Verifica uma prova de inclusão `AKG-MMR-v2` para `entry_hash` contra `expected_root`.
    pub fn verify_mmr_inclusion(
        entry_hash: &ArkheHash,
        proof: &arkhe_mmr::InclusionProof,
        expected_root: &ArkheHash,
    ) -> Result<(), arkhe_mmr::MmrError> {
        arkhe_mmr::verify_inclusion_proof_checked(entry_hash, proof, expected_root)
    }

    /// Verifica uma prova de consistência `AKG-MMR-v2` entre `old_root` (M) e `new_root` (N).
    pub fn verify_mmr_consistency(
        old_root: &ArkheHash,
        new_root: &ArkheHash,
        proof: &arkhe_mmr::ConsistencyProof,
    ) -> Result<(), arkhe_mmr::MmrError> {
        arkhe_mmr::verify_consistency_proof_checked(old_root, new_root, proof)
    }

    /// `true` se existe um nó com este `id`.
    pub fn has_node(&self, id: &str) -> bool {
        self.node_index.contains_key(id)
    }

    /// O nó com este `id`, se existir.
    pub fn node(&self, id: &str) -> Option<&Node> {
        self.node_index
            .get(id)
            .and_then(|&index| self.entries.get(index))
            .and_then(WormEntry::as_node)
    }

    /// Itera sobre todos os nós, na ordem em que foram anexados.
    pub fn nodes(&self) -> impl Iterator<Item = &Node> + '_ {
        self.entries.iter().filter_map(WormEntry::as_node)
    }

    /// Itera sobre todas as arestas, na ordem em que foram anexadas.
    pub fn edges(&self) -> impl Iterator<Item = &Edge> + '_ {
        self.entries.iter().filter_map(WormEntry::as_edge)
    }

    /// Consulta por `node_type`. Devolve um iterador (sem alocação).
    pub fn nodes_by_type<'g, 't: 'g>(
        &'g self,
        node_type: &'t str,
    ) -> impl Iterator<Item = &'g Node> + 'g {
        self.nodes().filter(move |node| node.node_type == node_type)
    }

    /// Consulta por signatário — apenas nós assinados por exatamente
    /// `signer` (um nó não assinado nunca casa).
    pub fn nodes_by_signer<'g, 't: 'g>(
        &'g self,
        signer: &'t str,
    ) -> impl Iterator<Item = &'g Node> + 'g {
        self.nodes()
            .filter(move |node| node.signer_id() == Some(signer))
    }

    /// Consulta por invariante referenciado.
    pub fn nodes_by_invariant<'g, 't: 'g>(
        &'g self,
        invariant: &'t str,
    ) -> impl Iterator<Item = &'g Node> + 'g {
        self.nodes()
            .filter(move |node| node.references_invariant(invariant))
    }

    /// Consulta por `edge_type`. Devolve um iterador (sem alocação).
    pub fn edges_by_type<'g, 't: 'g>(
        &'g self,
        edge_type: &'t str,
    ) -> impl Iterator<Item = &'g Edge> + 'g {
        self.edges().filter(move |edge| edge.edge_type == edge_type)
    }

    /// Arestas que saem de `from`.
    pub fn edges_from<'g, 't: 'g>(&'g self, from: &'t str) -> impl Iterator<Item = &'g Edge> + 'g {
        self.edges().filter(move |edge| edge.from == from)
    }

    /// Arestas que chegam a `to`.
    pub fn edges_to<'g, 't: 'g>(&'g self, to: &'t str) -> impl Iterator<Item = &'g Edge> + 'g {
        self.edges().filter(move |edge| edge.to == to)
    }

    /// Consulta conjuntiva por tipo, signatário e invariante.
    ///
    /// Devolve um iterador (sem alocação); ver [`NodeFilter`] para as
    /// combinações e para os métodos de conveniência de filtro único.
    pub fn query_nodes<'g>(
        &'g self,
        filter: &'g NodeFilter,
    ) -> impl Iterator<Item = &'g Node> + 'g {
        self.nodes().filter(move |node| filter.matches(node))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_signing_key(seed: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
    }

    fn sample_trust_root() -> TrustRoot {
        TrustRoot::new()
            .with_ed25519_verifying_key(&test_signing_key(1).verifying_key())
            .with_ed25519_verifying_key(&test_signing_key(2).verifying_key())
    }

    fn signed_test_node(id: &str, node_type: &str, timestamp: u64) -> Node {
        let sk = test_signing_key(1);
        Node::new(id, node_type, timestamp)
            .sign_ed25519("witness-a", &sk)
            .expect("assina nó de teste")
    }

    /// Grafo com dois nós e uma aresta entre eles — base da maioria dos
    /// testes de consulta e de cadeia.
    fn sample_graph() -> WormGraph {
        let mut graph = WormGraph::with_trust_root(sample_trust_root());
        let sk_a = test_signing_key(1);
        let sk_b = test_signing_key(2);
        let alpha = Node::new("alpha", "invariant.check", 1_000)
            .with_invariant("INV-009")
            .sign_ed25519("witness-a", &sk_a)
            .expect("assina alpha");
        let beta = Node::new("beta", "artifact", 2_000)
            .sign_ed25519("witness-b", &sk_b)
            .expect("assina beta");
        graph.append_node(alpha).expect("alpha deve ser anexável");
        graph.append_node(beta).expect("beta deve ser anexável");
        graph
            .append_edge(Edge::new("alpha", "beta", "depends_on", 3_000))
            .expect("aresta deve ser anexável");
        graph
    }

    // --- cadeia / imutabilidade -------------------------------------------

    #[test]
    fn empty_graph_verifies() {
        let graph = WormGraph::new();
        assert!(graph.is_empty());
        assert_eq!(graph.head_hash(), GENESIS_HASH);
        assert_eq!(graph.verify_chain(), Ok(()));
    }

    #[test]
    fn first_entry_links_to_genesis() {
        let mut graph = WormGraph::with_trust_root(sample_trust_root());
        graph
            .append_node(signed_test_node("alpha", "artifact", 1))
            .expect("anexável");
        let first = &graph.entries()[0];
        assert_eq!(first.sequence, 0);
        assert_eq!(first.prev_hash, GENESIS_HASH);
        assert_eq!(graph.head_hash(), first.hash);
    }

    #[test]
    fn each_entry_links_to_its_predecessor() {
        let graph = sample_graph();
        assert_eq!(graph.len(), 3);
        assert_eq!(graph.verify_chain(), Ok(()));
        assert_eq!(graph.entries()[1].prev_hash, graph.entries()[0].hash);
        assert_eq!(graph.entries()[2].prev_hash, graph.entries()[1].hash);
    }

    #[test]
    fn append_returns_the_hash_of_the_stored_entry() {
        let mut graph = WormGraph::with_trust_root(sample_trust_root());
        let returned = graph
            .append_node(signed_test_node("alpha", "artifact", 1))
            .expect("anexável");
        assert_eq!(returned, graph.entries()[0].hash);
    }

    #[test]
    fn tampering_node_payload_is_detected() {
        let mut graph = sample_graph();
        let sk_a = test_signing_key(1);
        graph.entries[0].entry = Entry::Node(
            Node::new("alpha", "invariant.check", 1_000)
                .with_invariant("INV-009")
                .with_payload(serde_json::json!({ "verdict": "tampered" }))
                .sign_ed25519("witness-a", &sk_a)
                .expect("assina"),
        );
        assert_eq!(
            graph.verify_chain(),
            Err(WormGraphError::HashMismatch { index: 0 })
        );
    }

    #[test]
    fn tampering_the_signer_is_detected() {
        let mut graph = sample_graph();
        let sk_z = test_signing_key(9);
        if let Entry::Node(node) = &mut graph.entries[1].entry {
            let forged = node
                .clone()
                .sign_ed25519("witness-z", &sk_z)
                .expect("assina");
            node.signer = forged.signer;
        }
        assert_eq!(
            graph.verify_chain(),
            Err(WormGraphError::HashMismatch { index: 1 })
        );
    }

    #[test]
    fn ingesting_node_with_forged_signature_is_rejected() {
        let sk_attacker = test_signing_key(3);
        let mut graph = WormGraph::with_trust_root(
            TrustRoot::new().with_ed25519_verifying_key(&sk_attacker.verifying_key()),
        );
        let forged = Node::new("forged", "artifact", 1_000).with_signer_envelope(
            crate::types::SignerEnvelope {
                key_id: "attacker".to_string(),
                algorithm: crate::types::SignerAlgorithm::Ed25519,
                public_key_hex: hex::encode(sk_attacker.verifying_key().to_bytes()),
                signature_hex: "00".repeat(64),
            },
        );
        let err = graph
            .append_node(forged)
            .expect_err("assinatura forjada deve ser rejeitada na ingestão");
        assert!(matches!(err, WormGraphError::InvalidNodeSignature { id, .. } if id == "forged"));
    }

    #[test]
    fn unsigned_node_is_rejected_by_default() {
        let mut graph = WormGraph::with_trust_root(sample_trust_root());
        let err = graph
            .append_node(Node::new("unsigned-default", "artifact", 1_000))
            .expect_err("nó sem assinatura deve ser rejeitado por padrão");
        assert!(matches!(
            err,
            WormGraphError::InvalidNodeSignature { id, .. } if id == "unsigned-default"
        ));
        assert!(graph.is_empty());
    }

    #[test]
    fn node_signed_by_unpinned_key_or_empty_trust_root_is_rejected() {
        let sk_untrusted = test_signing_key(99);
        let node = Node::new("unpinned", "artifact", 1_000)
            .sign_ed25519("rogue-witness", &sk_untrusted)
            .expect("assina");

        // Trust root vazio rejeita deterministicamente
        let mut empty_graph = WormGraph::new();
        let err_empty = empty_graph
            .append_node(node.clone())
            .expect_err("trust root vazio deve rejeitar toda assinatura");
        assert!(matches!(
            err_empty,
            WormGraphError::InvalidNodeSignature { id, .. } if id == "unpinned"
        ));

        // Trust root populado sem a chave do signatário também rejeita
        let mut pinned_graph = WormGraph::with_trust_root(sample_trust_root());
        let err_unpinned = pinned_graph
            .append_node(node)
            .expect_err("chave fora do trust root deve ser rejeitada");
        assert!(matches!(
            err_unpinned,
            WormGraphError::InvalidNodeSignature { id, .. } if id == "unpinned"
        ));
    }

    #[test]
    fn pinned_ed25519_and_ml_dsa_65_nodes_are_accepted_and_verified() {
        let sk_ed = test_signing_key(42);
        let (pk_pqc, sk_pqc) = fips204::ml_dsa_65::try_keygen().expect("keygen ml-dsa-65");
        let trust_root = TrustRoot::new()
            .with_ed25519_verifying_key(&sk_ed.verifying_key())
            .with_ml_dsa_65_public_key(&pk_pqc);

        let mut graph = WormGraph::with_trust_root(trust_root.clone());
        let ed_node = Node::new("ed-1", "artifact", 1_000)
            .sign_ed25519("ed-witness", &sk_ed)
            .expect("assina ed25519");
        let pqc_node = Node::new("pqc-1", "attestation", 2_000)
            .sign_ml_dsa_65("pqc-witness", &pk_pqc, &sk_pqc)
            .expect("assina ml-dsa-65");

        graph.append_node(ed_node).expect("aceita Ed25519 fixado");
        graph.append_node(pqc_node).expect("aceita ML-DSA-65 fixado");
        assert_eq!(graph.verify_chain(), Ok(()));

        // Mesmo grafo verificado contra trust root vazio falha
        let untrusted_rebuilt = WormGraph::from_entries(graph.entries().to_vec());
        assert!(matches!(
            untrusted_rebuilt.verify_chain(),
            Err(WormGraphError::InvalidNodeSignature { .. })
        ));
        // E passa quando o trust root fixado é restaurado
        assert_eq!(
            untrusted_rebuilt
                .with_pinned_trust_root(trust_root)
                .verify_chain(),
            Ok(())
        );
    }

    #[test]
    fn tampering_an_invariant_list_is_detected() {
        let mut graph = sample_graph();
        if let Entry::Node(node) = &mut graph.entries[0].entry {
            node.invariants.push("INV-999".to_string());
        }
        assert_eq!(
            graph.verify_chain(),
            Err(WormGraphError::HashMismatch { index: 0 })
        );
    }

    #[test]
    fn tampering_a_timestamp_is_detected() {
        let mut graph = sample_graph();
        if let Entry::Edge(edge) = &mut graph.entries[2].entry {
            edge.timestamp = 999_999;
        }
        assert_eq!(
            graph.verify_chain(),
            Err(WormGraphError::HashMismatch { index: 2 })
        );
    }

    #[test]
    fn removing_an_entry_breaks_the_link() {
        let mut graph = sample_graph();
        graph.entries.remove(1);
        // A entrada que era a terceira agora ocupa a posição 1 e aponta para
        // o hash da entrada removida, não para a nova predecessora.
        assert_eq!(
            graph.verify_chain(),
            Err(WormGraphError::LinkBroken { index: 1 })
        );
    }

    #[test]
    fn reordering_entries_breaks_the_link() {
        let mut graph = sample_graph();
        graph.entries.swap(0, 1);
        assert_eq!(
            graph.verify_chain(),
            Err(WormGraphError::LinkBroken { index: 0 })
        );
    }

    #[test]
    fn forging_the_sequence_field_is_detected() {
        let mut graph = sample_graph();
        graph.entries[2].sequence = 7;
        assert_eq!(
            graph.verify_chain(),
            Err(WormGraphError::SequenceMismatch { index: 2 })
        );
    }

    // --- consultas ---------------------------------------------------------

    #[test]
    fn query_by_node_type() {
        let graph = sample_graph();
        let checks: Vec<&str> = graph
            .nodes_by_type("invariant.check")
            .map(|node| node.id.as_str())
            .collect();
        assert_eq!(checks, vec!["alpha"]);

        let artifacts: Vec<&str> = graph
            .nodes_by_type("artifact")
            .map(|node| node.id.as_str())
            .collect();
        assert_eq!(artifacts, vec!["beta"]);
        assert_eq!(graph.nodes_by_type("não-existe").count(), 0);
    }

    #[test]
    fn query_by_edge_type() {
        let graph = sample_graph();
        let deps: Vec<&str> = graph
            .edges_by_type("depends_on")
            .map(|edge| edge.from.as_str())
            .collect();
        assert_eq!(deps, vec!["alpha"]);
        assert_eq!(graph.edges_by_type("supersedes").count(), 0);
    }

    #[test]
    fn query_by_signer() {
        let graph = sample_graph();
        let signed: Vec<&str> = graph
            .nodes_by_signer("witness-a")
            .map(|node| node.id.as_str())
            .collect();
        assert_eq!(signed, vec!["alpha"]);
        assert_eq!(graph.nodes_by_signer("ninguém").count(), 0);
    }

    #[test]
    fn query_by_signer_does_not_match_unsigned_nodes() {
        let mut graph = WormGraph::new().allow_unsigned_legacy();
        graph
            .append_node(Node::new("unsigned", "artifact", 1))
            .expect("anexável em modo legado explícito");
        assert_eq!(graph.nodes_by_signer("").count(), 0);
        assert!(graph.node("unsigned").expect("existe").signer.is_none());
    }

    #[test]
    fn query_by_invariant() {
        let graph = sample_graph();
        let inv: Vec<&str> = graph
            .nodes_by_invariant("INV-009")
            .map(|node| node.id.as_str())
            .collect();
        assert_eq!(inv, vec!["alpha"]);
        assert_eq!(graph.nodes_by_invariant("INV-000").count(), 0);
    }

    #[test]
    fn combined_filter_is_a_conjunction() {
        let graph = sample_graph();

        let both = NodeFilter::new()
            .of_type("invariant.check")
            .by_signer("witness-a")
            .with_invariant("INV-009");
        assert_eq!(graph.query_nodes(&both).count(), 1);

        // Cada restrição individualmente correta, mas incompatíveis entre si.
        let contradictory = NodeFilter::new()
            .of_type("invariant.check")
            .by_signer("witness-b");
        assert_eq!(graph.query_nodes(&contradictory).count(), 0);

        // Filtro vazio casa com todos os nós (mas não com arestas).
        assert_eq!(graph.query_nodes(&NodeFilter::new()).count(), 2);
    }

    #[test]
    fn edge_endpoints_queries() {
        let graph = sample_graph();
        assert_eq!(graph.edges_from("alpha").count(), 1);
        assert_eq!(graph.edges_to("beta").count(), 1);
        assert_eq!(graph.edges_from("beta").count(), 0);
    }

    #[test]
    fn node_lookup_by_id() {
        let graph = sample_graph();
        assert_eq!(graph.node("beta").expect("existe").node_type, "artifact");
        assert!(graph.node("gama").is_none());
        assert!(graph.has_node("alpha"));
        assert!(!graph.has_node("gama"));
    }

    // --- invariantes de integridade da inserção ---------------------------

    #[test]
    fn duplicate_node_id_is_rejected() {
        let mut graph = WormGraph::with_trust_root(sample_trust_root());
        graph
            .append_node(signed_test_node("alpha", "artifact", 1))
            .expect("primeira inserção");
        assert_eq!(
            graph.append_node(signed_test_node("alpha", "artifact", 2)),
            Err(WormGraphError::DuplicateNode("alpha".to_string()))
        );
        assert_eq!(graph.len(), 1);
    }

    #[test]
    fn edge_with_unknown_endpoint_is_rejected() {
        let mut graph = WormGraph::with_trust_root(sample_trust_root());
        graph
            .append_node(signed_test_node("alpha", "artifact", 1))
            .expect("anexável");

        assert_eq!(
            graph.append_edge(Edge::new("alpha", "fantasma", "depends_on", 2)),
            Err(WormGraphError::UnknownNode("fantasma".to_string()))
        );
        assert_eq!(
            graph.append_edge(Edge::new("fantasma", "alpha", "depends_on", 2)),
            Err(WormGraphError::UnknownNode("fantasma".to_string()))
        );
        assert_eq!(graph.len(), 1);
    }

    #[test]
    fn a_rejected_insert_does_not_touch_the_chain() {
        let mut graph = sample_graph();
        let head_before = graph.head_hash();
        let len_before = graph.len();

        assert!(graph
            .append_node(Node::new("alpha", "artifact", 9))
            .is_err());
        assert!(graph
            .append_edge(Edge::new("alpha", "fantasma", "depends_on", 9))
            .is_err());

        assert_eq!(graph.len(), len_before);
        assert_eq!(graph.head_hash(), head_before);
        assert_eq!(graph.verify_chain(), Ok(()));
    }

    // --- hash da cadeia ----------------------------------------------------

    #[test]
    fn chain_hash_is_deterministic() {
        let node = Node::new("alpha", "artifact", 1);
        let entry = Entry::Node(node);
        let a = WormGraph::chain_hash(0, &GENESIS_HASH, &entry).expect("hash");
        let b = WormGraph::chain_hash(0, &GENESIS_HASH, &entry).expect("hash");
        assert_eq!(a, b);
    }

    #[test]
    fn chain_hash_is_sensitive_to_every_input() {
        let entry = Entry::Node(Node::new("alpha", "artifact", 1));
        let base = WormGraph::chain_hash(0, &GENESIS_HASH, &entry).expect("hash");

        let other_sequence = WormGraph::chain_hash(1, &GENESIS_HASH, &entry).expect("hash");
        assert_ne!(base, other_sequence);

        let other_prev = WormGraph::chain_hash(0, &[1u8; 32], &entry).expect("hash");
        assert_ne!(base, other_prev);

        let other_entry = Entry::Node(Node::new("beta", "artifact", 1));
        assert_ne!(
            base,
            WormGraph::chain_hash(0, &GENESIS_HASH, &other_entry).expect("hash")
        );
    }

    #[test]
    fn chain_hash_separates_node_from_edge_with_the_same_payload() {
        // Nó e aresta com os mesmos bytes de string não podem colidir.
        let node = Entry::Node(Node::new("a", "b", 0));
        let edge = Entry::Edge(Edge::new("a", "b", "", 0));
        assert_ne!(
            WormGraph::chain_hash(0, &GENESIS_HASH, &node).expect("hash"),
            WormGraph::chain_hash(0, &GENESIS_HASH, &edge).expect("hash")
        );
    }

    #[test]
    fn chain_hash_length_prefixes_prevent_field_boundary_collisions() {
        let a = Entry::Node(Node::new("ab", "c", 0));
        let b = Entry::Node(Node::new("a", "bc", 0));
        assert_ne!(
            WormGraph::chain_hash(0, &GENESIS_HASH, &a).expect("hash"),
            WormGraph::chain_hash(0, &GENESIS_HASH, &b).expect("hash")
        );
    }

    // --- serialização ------------------------------------------------------

    #[test]
    fn graph_round_trips_through_json_and_still_verifies() {
        let graph = sample_graph();
        let json = serde_json::to_string(&graph).expect("serializa");
        let restored: WormGraph = serde_json::from_str::<WormGraph>(&json)
            .expect("desserializa")
            .with_pinned_trust_root(sample_trust_root());
        assert_eq!(restored, graph);
        assert_eq!(restored.verify_chain(), Ok(()));
    }

    #[test]
    fn a_json_edit_that_keeps_hashes_is_caught_on_verify() {
        // Adultera o JSON de um nó sem tocar nos hashes — o round-trip
        // desserializa com sucesso, e ainda assim a verificação falha.
        let graph = sample_graph();
        let mut value = serde_json::to_value(&graph).expect("para Value");
        let tampered = value["entries"][0]["entry"]["Node"]["node_type"]
            .as_str()
            .expect("campo presente")
            .to_string();
        assert_eq!(tampered, "invariant.check");
        value["entries"][0]["entry"]["Node"]["node_type"] =
            serde_json::Value::String("artifact".to_string());

        let restored: WormGraph = serde_json::from_value(value).expect("desserializa");
        assert_eq!(
            restored.verify_chain(),
            Err(WormGraphError::HashMismatch { index: 0 })
        );
    }

    // --- índice de nós -----------------------------------------------------

    #[test]
    fn from_entries_indexes_nodes_for_lookup() {
        let original = sample_graph();
        let rebuilt = WormGraph::from_entries(original.entries().to_vec());

        assert!(rebuilt.has_node("alpha"));
        assert!(rebuilt.has_node("beta"));
        assert!(!rebuilt.has_node("gama"));
        assert_eq!(rebuilt.node("alpha"), original.node("alpha"));
        assert_eq!(rebuilt.node("beta"), original.node("beta"));
        assert!(rebuilt.node("gama").is_none());
        assert_eq!(rebuilt, original);
    }

    #[test]
    fn json_round_trip_rebuilds_node_index_without_changing_wire_format() {
        let graph = sample_graph();
        let value = serde_json::to_value(&graph).expect("para Value");
        let obj = value.as_object().expect("objeto JSON");
        assert_eq!(obj.len(), 1);
        assert!(obj.contains_key("entries"));

        let restored: WormGraph = serde_json::from_value(value).expect("desserializa");
        assert!(restored.has_node("alpha"));
        assert!(restored.has_node("beta"));
        assert!(!restored.has_node("gama"));
        assert_eq!(restored.node("alpha"), graph.node("alpha"));
        assert_eq!(restored.node("beta"), graph.node("beta"));
        assert!(restored.node("gama").is_none());
    }

    #[test]
    fn rejected_appends_do_not_mutate_node_index() {
        let mut graph = sample_graph();
        let original_alpha = graph.node("alpha").expect("alpha existe").clone();

        assert_eq!(
            graph.append_node(Node::new("alpha", "artifact", 9_999)),
            Err(WormGraphError::DuplicateNode("alpha".to_string()))
        );
        assert_eq!(
            graph.append_edge(Edge::new("alpha", "fantasma", "depends_on", 9_999)),
            Err(WormGraphError::UnknownNode("fantasma".to_string()))
        );

        assert!(graph.has_node("alpha"));
        assert!(!graph.has_node("fantasma"));
        assert_eq!(graph.node("alpha"), Some(&original_alpha));
        assert!(graph.node("fantasma").is_none());
    }

    #[test]
    fn duplicate_node_ids_in_unvalidated_entries_keep_first_match() {
        let first = Node::new("dup", "first.type", 1_000);
        let second = Node::new("dup", "second.type", 2_000);

        let entry0 = WormEntry {
            sequence: 0,
            prev_hash: GENESIS_HASH,
            hash: WormGraph::chain_hash(0, &GENESIS_HASH, &Entry::Node(first.clone()))
                .expect("hash"),
            entry: Entry::Node(first.clone()),
        };
        let entry1 = WormEntry {
            sequence: 1,
            prev_hash: entry0.hash,
            hash: WormGraph::chain_hash(1, &entry0.hash, &Entry::Node(second.clone()))
                .expect("hash"),
            entry: Entry::Node(second),
        };

        let from_entries = WormGraph::from_entries(vec![entry0, entry1]);
        assert!(from_entries.has_node("dup"));
        assert_eq!(from_entries.node("dup"), Some(&first));

        let json = serde_json::to_string(&from_entries).expect("serializa");
        let restored: WormGraph = serde_json::from_str(&json).expect("desserializa");
        assert!(restored.has_node("dup"));
        assert_eq!(restored.node("dup"), Some(&first));
    }

    // --- MMR (AKG-MMR-v2) -------------------------------------------------

    #[test]
    fn mmr_inclusion_and_consistency_proofs_work_and_survive_json_roundtrip() {
        let mut graph = WormGraph::with_trust_root(sample_trust_root());
        assert_eq!(graph.mmr_root(), arkhe_mmr::empty_root());

        let h0 = graph
            .append_node(signed_test_node("n0", "artifact", 10))
            .expect("n0");
        let h1 = graph
            .append_node(signed_test_node("n1", "artifact", 20))
            .expect("n1");
        let h2 = graph
            .append_edge(Edge::new("n0", "n1", "depends_on", 30))
            .expect("e0");
        let root_3 = graph.mmr_root();

        let h3 = graph
            .append_node(signed_test_node("n2", "artifact", 40))
            .expect("n2");
        let h4 = graph
            .append_node(signed_test_node("n3", "artifact", 50))
            .expect("n3");
        let root_5 = graph.mmr_root();

        for (idx, h) in [h0, h1, h2, h3, h4].iter().enumerate() {
            let proof = graph.mmr_inclusion_proof(idx).expect("prova");
            assert_eq!(proof.profile, arkhe_mmr::PROFILE_ID);
            assert_eq!(
                WormGraph::verify_mmr_inclusion(h, &proof, &root_5),
                Ok(())
            );
        }

        let cons = graph.mmr_consistency_proof(3).expect("consistência");
        assert_eq!(cons.profile, arkhe_mmr::PROFILE_ID);
        assert_eq!(
            WormGraph::verify_mmr_consistency(&root_3, &root_5, &cons),
            Ok(())
        );

        // Persisted JSON logs rebuild the exact same MMR root without changing wire format
        let json = serde_json::to_string(&graph).expect("serializa");
        let restored: WormGraph = serde_json::from_str(&json).expect("desserializa");
        assert_eq!(restored.mmr_root(), root_5);
        let restored_proof = restored.mmr_inclusion_proof(2).expect("prova restaurada");
        assert_eq!(
            WormGraph::verify_mmr_inclusion(&h2, &restored_proof, &root_5),
            Ok(())
        );
    }
}
