//! Os tipos de dado do grafo causal: [`Node`], [`Edge`] e o envelope de
//! cadeia [`WormEntry`].
//!
//! [`Node`] e [`Edge`] são dados puros — não carregam hash nem posição. O
//! encadeamento vive em [`WormEntry`], para que um nó possa ser serializado,
//! comparado e transportado sem arrastar consigo a posição que ocupava numa
//! cadeia específica.

use std::collections::BTreeSet;

use arkhe_core::ArkheHash;
use arkhe_verify_primitives::ml_dsa_65::{
    verify_ml_dsa_65, MlDsa65Error, ML_DSA_65_PUBLIC_KEY_LEN,
};
use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, SigningKey, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer as _};
use serde::{Deserialize, Serialize};

const NODE_SIGNING_DOMAIN: &[u8] = b"arkhe-wormgraph/node-sign/v1";
const ML_DSA_65_CTX: &[u8] = arkhe_verify_primitives::signature::FIPS204_CTX_WORMGRAPH_V1;

/// Algoritmo criptográfico usado no envelope de assinatura de um [`Node`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignerAlgorithm {
    /// Post-quantum FIPS 204 ML-DSA-65 (canônico).
    MlDsa65,
    /// Clássico Ed25519 (compatibilidade v1-classic).
    Ed25519,
}

impl SignerAlgorithm {
    /// Rótulo estável do algoritmo para codificação canônica.
    pub fn as_str(&self) -> &'static str {
        match self {
            SignerAlgorithm::MlDsa65 => "ml-dsa-65",
            SignerAlgorithm::Ed25519 => "ed25519",
        }
    }
}

/// Conjunto de chaves públicas confiáveis (trust root fixado) aceitas pelo
/// [`crate::WormGraph`] ao verificar assinaturas de [`Node`].
///
/// Um [`TrustRoot`] vazio rejeita **todas** as assinaturas de forma determinística
/// (fail-closed): nenhuma chave auto-declarada em `public_key_hex` é aceita sem
/// estar explicitamente fixada aqui.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustRoot {
    ed25519_keys: BTreeSet<[u8; 32]>,
    ml_dsa_65_keys: BTreeSet<Vec<u8>>,
}

impl TrustRoot {
    /// Cria um trust root vazio (rejeita todas as assinaturas).
    pub fn new() -> Self {
        Self::default()
    }

    /// Fixa uma chave pública Ed25519 (32 bytes) no trust root.
    pub fn with_ed25519_key(mut self, key: [u8; 32]) -> Self {
        self.ed25519_keys.insert(key);
        self
    }

    /// Fixa uma [`VerifyingKey`] Ed25519 no trust root.
    pub fn with_ed25519_verifying_key(self, key: &VerifyingKey) -> Self {
        self.with_ed25519_key(key.to_bytes())
    }

    /// Insere uma chave pública Ed25519 (32 bytes) no trust root.
    pub fn insert_ed25519_key(&mut self, key: [u8; 32]) {
        self.ed25519_keys.insert(key);
    }

    /// Fixa uma chave pública ML-DSA-65 (1952 bytes) no trust root.
    pub fn with_ml_dsa_65_key(mut self, key: &[u8]) -> Result<Self, String> {
        if key.len() != ml_dsa_65::PK_LEN {
            return Err(format!(
                "chave pública ML-DSA-65 deve ter {} bytes, recebeu {}",
                ml_dsa_65::PK_LEN,
                key.len()
            ));
        }
        self.ml_dsa_65_keys.insert(key.to_vec());
        Ok(self)
    }

    /// Fixa uma [`ml_dsa_65::PublicKey`] no trust root.
    pub fn with_ml_dsa_65_public_key(mut self, key: &ml_dsa_65::PublicKey) -> Self {
        self.ml_dsa_65_keys
            .insert(key.clone().into_bytes().to_vec());
        self
    }

    /// Insere uma chave pública ML-DSA-65 (1952 bytes) no trust root.
    pub fn insert_ml_dsa_65_key(&mut self, key: &[u8]) -> Result<(), String> {
        if key.len() != ml_dsa_65::PK_LEN {
            return Err(format!(
                "chave pública ML-DSA-65 deve ter {} bytes, recebeu {}",
                ml_dsa_65::PK_LEN,
                key.len()
            ));
        }
        self.ml_dsa_65_keys.insert(key.to_vec());
        Ok(())
    }

    /// `true` se a chave Ed25519 está fixada neste trust root.
    pub fn contains_ed25519(&self, key: &[u8; 32]) -> bool {
        self.ed25519_keys.contains(key)
    }

    /// `true` se a chave ML-DSA-65 está fixada neste trust root.
    pub fn contains_ml_dsa_65(&self, key: &[u8]) -> bool {
        key.len() == ml_dsa_65::PK_LEN && self.ml_dsa_65_keys.contains(key)
    }

    /// Número total de chaves fixadas (Ed25519 + ML-DSA-65).
    pub fn len(&self) -> usize {
        self.ed25519_keys.len() + self.ml_dsa_65_keys.len()
    }

    /// `true` se nenhuma chave está fixada neste trust root.
    pub fn is_empty(&self) -> bool {
        self.ed25519_keys.is_empty() && self.ml_dsa_65_keys.is_empty()
    }
}

/// Identidade criptográfica estruturada e envelope de assinatura de um [`Node`].
///
/// Substitui o antigo `Option<String>` não verificado por uma assinatura real
/// conferida na ingestão ([`crate::WormGraph::append_node`]) e na verificação
/// da cadeia ([`crate::WormGraph::verify_chain`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerEnvelope {
    /// Identificador lógico do signatário (ex.: DID ou label de testemunha).
    pub key_id: String,
    /// Algoritmo criptográfico da assinatura.
    pub algorithm: SignerAlgorithm,
    /// Chave pública em hexadecimal (32 bytes para Ed25519, 1952 bytes para ML-DSA-65).
    pub public_key_hex: String,
    /// Assinatura em hexadecimal (64 bytes para Ed25519, 3309 bytes para ML-DSA-65).
    pub signature_hex: String,
}

/// Um nó do grafo causal.
///
/// `id` é a chave estável do nó (única dentro de um grafo); `node_type`
/// classifica o nó para efeito de consulta; `invariants` são os IDs de
/// invariante que este nó reivindica satisfazer, e é sobre eles que a consulta
/// por invariante opera.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Node {
    /// Identificador único do nó dentro do grafo.
    pub id: String,
    /// Classificação do nó (ex.: `"invariant.check"`, `"artifact"`).
    pub node_type: String,
    /// Instante de criação, em milissegundos desde a época Unix.
    pub timestamp: u64,
    /// Envelope criptográfico de quem assina este nó. `None` significa nó não
    /// assinado; quando `Some`, a assinatura é verificada criptograficamente.
    pub signer: Option<SignerEnvelope>,
    /// IDs dos invariantes a que este nó se refere.
    pub invariants: Vec<String>,
    /// Conteúdo livre do nó, como JSON.
    pub payload: serde_json::Value,
}

impl Node {
    /// Cria um nó sem signatário, sem invariantes e com `payload` nulo.
    ///
    /// Os campos opcionais são preenchidos pelos construtores encadeados
    /// [`Node::with_signer_envelope`], [`Node::sign_ml_dsa_65`],
    /// [`Node::sign_ed25519`], [`Node::with_invariant`] e [`Node::with_payload`].
    pub fn new(id: impl Into<String>, node_type: impl Into<String>, timestamp: u64) -> Self {
        Self {
            id: id.into(),
            node_type: node_type.into(),
            timestamp,
            signer: None,
            invariants: Vec::new(),
            payload: serde_json::Value::Null,
        }
    }

    /// Define o envelope de signatário deste nó.
    pub fn with_signer_envelope(mut self, envelope: SignerEnvelope) -> Self {
        self.signer = Some(envelope);
        self
    }

    /// Retorna o `key_id` do signatário, se o nó estiver assinado.
    pub fn signer_id(&self) -> Option<&str> {
        self.signer.as_ref().map(|s| s.key_id.as_str())
    }

    /// Bytes canônicos assinados pelo envelope criptográfico (cobre todos os
    /// campos do nó exceto o próprio `signer`).
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, String> {
        let mut buf = Vec::new();
        buf.extend_from_slice(NODE_SIGNING_DOMAIN);
        for s in [&self.id, &self.node_type] {
            buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
            buf.extend_from_slice(s.as_bytes());
        }
        buf.extend_from_slice(&self.timestamp.to_be_bytes());
        buf.extend_from_slice(&(self.invariants.len() as u64).to_be_bytes());
        for inv in &self.invariants {
            buf.extend_from_slice(&(inv.len() as u64).to_be_bytes());
            buf.extend_from_slice(inv.as_bytes());
        }
        let payload = serde_json::to_string(&self.payload).map_err(|e| e.to_string())?;
        buf.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        buf.extend_from_slice(payload.as_bytes());
        Ok(buf)
    }

    /// Assina este nó com Ed25519 e preenche `self.signer`.
    pub fn sign_ed25519(
        mut self,
        key_id: impl Into<String>,
        signing_key: &SigningKey,
    ) -> Result<Self, String> {
        let key_id = key_id.into();
        if key_id.trim().is_empty() {
            return Err("key_id não pode ser vazio".to_string());
        }
        let msg = self.canonical_signing_bytes()?;
        let sig = signing_key.sign(&msg);
        self.signer = Some(SignerEnvelope {
            key_id,
            algorithm: SignerAlgorithm::Ed25519,
            public_key_hex: hex::encode(signing_key.verifying_key().to_bytes()),
            signature_hex: hex::encode(sig.to_bytes()),
        });
        Ok(self)
    }

    /// Assina este nó com FIPS 204 ML-DSA-65 e preenche `self.signer`.
    pub fn sign_ml_dsa_65(
        mut self,
        key_id: impl Into<String>,
        public_key: &ml_dsa_65::PublicKey,
        secret_key: &ml_dsa_65::PrivateKey,
    ) -> Result<Self, String> {
        let key_id = key_id.into();
        if key_id.trim().is_empty() {
            return Err("key_id não pode ser vazio".to_string());
        }
        let msg = self.canonical_signing_bytes()?;
        let sig = secret_key
            .try_sign(&msg, ML_DSA_65_CTX)
            .map_err(|e| format!("falha ao assinar com ML-DSA-65: {e}"))?;
        self.signer = Some(SignerEnvelope {
            key_id,
            algorithm: SignerAlgorithm::MlDsa65,
            public_key_hex: hex::encode(public_key.clone().into_bytes()),
            signature_hex: hex::encode(sig),
        });
        Ok(self)
    }

    /// Verifica criptograficamente `self.signer` em modo fail-closed contra um
    /// [`TrustRoot`] fixado.
    ///
    /// Rejeita nós sem assinatura (`signer: None`) e chaves públicas ausentes do
    /// `trust_root` antes de realizar a verificação criptográfica.
    pub fn verify_signer(&self, trust_root: &TrustRoot) -> Result<(), String> {
        let Some(env) = &self.signer else {
            return Err("nó sem assinatura: campo `signer` ausente".to_string());
        };
        if env.key_id.trim().is_empty() {
            return Err("key_id vazio no envelope de assinatura".to_string());
        }
        let msg = self.canonical_signing_bytes()?;
        let pk_bytes = hex::decode(&env.public_key_hex)
            .map_err(|e| format!("public_key_hex inválido: {e}"))?;
        let sig_bytes =
            hex::decode(&env.signature_hex).map_err(|e| format!("signature_hex inválido: {e}"))?;

        match env.algorithm {
            SignerAlgorithm::Ed25519 => {
                let pk_arr: [u8; 32] = pk_bytes
                    .try_into()
                    .map_err(|_| "chave pública Ed25519 deve ter 32 bytes".to_string())?;
                if !trust_root.contains_ed25519(&pk_arr) {
                    return Err("chave pública Ed25519 fora do trust root fixado".to_string());
                }
                let sig_arr: [u8; 64] = sig_bytes
                    .try_into()
                    .map_err(|_| "assinatura Ed25519 deve ter 64 bytes".to_string())?;
                let vk = VerifyingKey::from_bytes(&pk_arr)
                    .map_err(|e| format!("chave pública Ed25519 inválida: {e}"))?;
                let sig = Ed25519Signature::from_bytes(&sig_arr);
                vk.verify_strict(&msg, &sig)
                    .map_err(|e| format!("assinatura Ed25519 inválida: {e}"))
            }
            SignerAlgorithm::MlDsa65 => {
                if pk_bytes.len() != ML_DSA_65_PUBLIC_KEY_LEN {
                    return Err("chave pública ML-DSA-65 com comprimento inválido".to_string());
                }
                if !trust_root.contains_ml_dsa_65(&pk_bytes) {
                    return Err("chave pública ML-DSA-65 fora do trust root fixado".to_string());
                }
                verify_ml_dsa_65(&msg, &sig_bytes, &pk_bytes, ML_DSA_65_CTX).map_err(
                    |err| match err {
                        MlDsa65Error::WrongPublicKeyLength { .. } => {
                            "chave pública ML-DSA-65 com comprimento inválido".to_string()
                        }
                        MlDsa65Error::WrongSignatureLength { .. } => {
                            "assinatura ML-DSA-65 com comprimento inválido".to_string()
                        }
                        MlDsa65Error::InvalidPublicKey => {
                            format!("chave pública ML-DSA-65 inválida: {err}")
                        }
                        MlDsa65Error::InvalidSignature => {
                            "assinatura ML-DSA-65 inválida".to_string()
                        }
                    },
                )
            }
        }
    }

    /// Acrescenta um ID de invariante a este nó. Chamadas sucessivas acumulam.
    pub fn with_invariant(mut self, invariant: impl Into<String>) -> Self {
        self.invariants.push(invariant.into());
        self
    }

    /// Define o conteúdo deste nó.
    pub fn with_payload(mut self, payload: serde_json::Value) -> Self {
        self.payload = payload;
        self
    }

    /// `true` se este nó declara o invariante `invariant`.
    pub fn references_invariant(&self, invariant: &str) -> bool {
        self.invariants.iter().any(|known| known == invariant)
    }
}

/// Uma aresta dirigida do grafo causal, de [`Edge::from`] para [`Edge::to`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edge {
    /// `id` do nó de origem.
    pub from: String,
    /// `id` do nó de destino.
    pub to: String,
    /// Classificação da aresta (ex.: `"depends_on"`, `"supersedes"`).
    pub edge_type: String,
    /// Instante de criação, em milissegundos desde a época Unix.
    pub timestamp: u64,
}

impl Edge {
    /// Cria uma aresta entre dois `id` de nó.
    pub fn new(
        from: impl Into<String>,
        to: impl Into<String>,
        edge_type: impl Into<String>,
        timestamp: u64,
    ) -> Self {
        Self {
            from: from.into(),
            to: to.into(),
            edge_type: edge_type.into(),
            timestamp,
        }
    }
}

/// O que uma entrada da cadeia carrega: um nó ou uma aresta.
///
/// Nós e arestas compartilham uma única cadeia append-only, em vez de duas
/// cadeias separadas, porque a ordem causal entre um nó e a aresta que o
/// liga a outro é exatamente a informação que a cadeia precisa preservar.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Entry {
    /// Uma entrada de nó.
    Node(Node),
    /// Uma entrada de aresta.
    Edge(Edge),
}

impl Entry {
    /// Rótulo estável do tipo de entrada: `"node"` ou `"edge"`.
    pub fn kind(&self) -> &'static str {
        match self {
            Entry::Node(_) => "node",
            Entry::Edge(_) => "edge",
        }
    }

    /// Devolve o nó desta entrada, se ela for de nó.
    pub fn as_node(&self) -> Option<&Node> {
        match self {
            Entry::Node(node) => Some(node),
            Entry::Edge(_) => None,
        }
    }

    /// Devolve a aresta desta entrada, se ela for de aresta.
    pub fn as_edge(&self) -> Option<&Edge> {
        match self {
            Entry::Edge(edge) => Some(edge),
            Entry::Node(_) => None,
        }
    }
}

/// Uma entrada da cadeia: o conteúdo mais a sua posição e a sua ligação ao
/// predecessor.
///
/// Os campos são públicos para que a cadeia seja legível e consumível por
/// máquina, mas ela **não** é mutável por esta API — entradas só nascem de
/// [`crate::WormGraph::append_node`] / [`crate::WormGraph::append_edge`], e
/// qualquer edição de um campo invalida o hash, o que
/// [`crate::WormGraph::verify_chain`] detecta.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WormEntry {
    /// Posição na cadeia, começando em zero.
    pub sequence: u64,
    /// Hash da entrada anterior, ou [`crate::GENESIS_HASH`] para a raiz.
    pub prev_hash: ArkheHash,
    /// Hash sobre todos os outros campos desta entrada.
    pub hash: ArkheHash,
    /// O nó ou a aresta anexada.
    pub entry: Entry,
}

impl WormEntry {
    /// Devolve o nó desta entrada, se ela for de nó.
    pub fn as_node(&self) -> Option<&Node> {
        match &self.entry {
            Entry::Node(node) => Some(node),
            Entry::Edge(_) => None,
        }
    }

    /// Devolve a aresta desta entrada, se ela for de aresta.
    pub fn as_edge(&self) -> Option<&Edge> {
        match &self.entry {
            Entry::Edge(edge) => Some(edge),
            Entry::Node(_) => None,
        }
    }

    /// Rótulo estável do tipo de entrada: `"node"` ou `"edge"`.
    pub fn kind(&self) -> &'static str {
        self.entry.kind()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_round_trips_through_json() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let node = Node::new("alpha", "invariant.check", 1_700_000_000_000)
            .with_invariant("INV-009")
            .with_invariant("INV-011")
            .with_payload(serde_json::json!({ "verdict": "pass", "score": 1 }))
            .sign_ed25519("witness-a", &sk)
            .expect("assina ed25519");

        let json = serde_json::to_string(&node).expect("serializa");
        let restored: Node = serde_json::from_str(&json).expect("desserializa");

        let trust_root = TrustRoot::new().with_ed25519_verifying_key(&sk.verifying_key());
        assert_eq!(restored, node);
        assert_eq!(restored.id, "alpha");
        assert_eq!(restored.node_type, "invariant.check");
        assert_eq!(restored.timestamp, 1_700_000_000_000);
        assert_eq!(restored.signer_id(), Some("witness-a"));
        assert!(restored.verify_signer(&trust_root).is_ok());
        assert!(restored.verify_signer(&TrustRoot::new()).is_err());
        assert_eq!(restored.invariants, vec!["INV-009", "INV-011"]);
        assert_eq!(restored.payload["verdict"], "pass");
    }

    #[test]
    fn node_ml_dsa_65_signer_verifies_and_rejects_tampering() {
        let (pk, sk) = ml_dsa_65::try_keygen().expect("keygen");
        let trust_root = TrustRoot::new().with_ml_dsa_65_public_key(&pk);
        let mut node = Node::new("pqc-1", "attestation", 1_700_000_000_000)
            .with_payload(serde_json::json!({ "ok": true }))
            .sign_ml_dsa_65("did:arkhe:pqc-witness", &pk, &sk)
            .expect("sign ml-dsa-65");

        assert!(node.verify_signer(&trust_root).is_ok());
        assert!(node.verify_signer(&TrustRoot::new()).is_err());
        node.payload = serde_json::json!({ "ok": false });
        assert!(node.verify_signer(&trust_root).is_err());
    }

    #[test]
    fn unsigned_node_is_rejected_by_verify_signer() {
        let node = Node::new("unsigned", "artifact", 1);
        assert!(node.verify_signer(&TrustRoot::new()).is_err());
    }

    #[test]
    fn node_fields_are_public_in_the_json_shape() {
        let node = Node::new("alpha", "artifact", 5);
        let value = serde_json::to_value(&node).expect("para Value");
        for field in [
            "id",
            "node_type",
            "timestamp",
            "signer",
            "invariants",
            "payload",
        ] {
            assert!(value.get(field).is_some(), "campo `{field}` ausente");
        }
        // Sem signatário, o campo é `null` — não uma string vazia.
        assert!(value["signer"].is_null());
    }

    #[test]
    fn edge_round_trips_through_json() {
        let edge = Edge::new("alpha", "beta", "depends_on", 1_700_000_000_001);

        let json = serde_json::to_string(&edge).expect("serializa");
        let restored: Edge = serde_json::from_str(&json).expect("desserializa");

        assert_eq!(restored, edge);
        assert_eq!(restored.from, "alpha");
        assert_eq!(restored.to, "beta");
        assert_eq!(restored.edge_type, "depends_on");
        assert_eq!(restored.timestamp, 1_700_000_000_001);
    }

    #[test]
    fn entry_discriminates_node_from_edge() {
        let node = Entry::Node(Node::new("a", "artifact", 0));
        let edge = Entry::Edge(Edge::new("a", "b", "depends_on", 0));

        assert_eq!(node.kind(), "node");
        assert_eq!(edge.kind(), "edge");
        assert!(node.as_node().is_some());
        assert!(node.as_edge().is_none());
        assert!(edge.as_edge().is_some());
        assert!(edge.as_node().is_none());
    }

    #[test]
    fn references_invariant_matches_exactly() {
        let node = Node::new("a", "artifact", 0).with_invariant("INV-009");
        assert!(node.references_invariant("INV-009"));
        assert!(!node.references_invariant("INV-00"));
        assert!(!node.references_invariant("INV-0099"));
        assert!(!node.references_invariant(""));
    }
}
