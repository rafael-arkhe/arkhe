use std::path::Path;

use libp2p::autonat;
use libp2p::dcutr;
use libp2p::gossipsub::{Behaviour as Gossipsub, MessageAuthenticity};
use libp2p::identify::{Behaviour as Identify, Config as IdentifyConfig};
use libp2p::identity::Keypair;
use libp2p::kad::{Behaviour as KadBehaviour, Config as KadConfig, Mode, StoreInserts};
use libp2p::relay;
use libp2p::swarm::NetworkBehaviour;
use libp2p::PeerId;

use crate::kad_store::{PersistentKadStore, PersistentKadStoreConfig};
use crate::policy::PeerScorePolicy;

#[derive(NetworkBehaviour)]
pub struct Behaviour {
    pub kad: KadBehaviour<PersistentKadStore>,
    pub gossipsub: Gossipsub,
    pub identify: Identify,
    pub relay_client: relay::client::Behaviour,
    pub autonat: autonat::Behaviour,
    pub dcutr: dcutr::Behaviour,
}

impl Behaviour {
    pub fn new(
        key: &Keypair,
        relay_client: relay::client::Behaviour,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Self::with_score_policy_and_relay(key, &PeerScorePolicy::default(), relay_client)
    }

    pub fn with_score_policy_and_relay(
        key: &Keypair,
        score_policy: &PeerScorePolicy,
        relay_client: relay::client::Behaviour,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Self::with_persistent_store(
            key,
            score_policy,
            relay_client,
            None,
            PersistentKadStoreConfig::default(),
        )
    }

    /// Constrói o `Behaviour` com armazenamento Kademlia persistente em SQLite WAL (`P2P-AC06`).
    ///
    /// Quando `store_path` é `Some(path)`, abre o banco durável em disco para Full Nodes.
    /// Quando `None`, abre um banco SQLite WAL temporário isolado (sem fallback em memória).
    pub fn with_persistent_store(
        key: &Keypair,
        score_policy: &PeerScorePolicy,
        relay_client: relay::client::Behaviour,
        store_path: Option<&Path>,
        store_config: PersistentKadStoreConfig,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let peer_id = key.public().to_peer_id();
        let store = match store_path {
            Some(path) => PersistentKadStore::open(peer_id, path, store_config)?,
            None => PersistentKadStore::open_ephemeral(peer_id, store_config)?,
        };
        let mut kad_config = KadConfig::new(libp2p::kad::PROTOCOL_NAME);
        // Fail-closed: gravações DHT de entrada exigem autorização explícita de peer verificado.
        kad_config.set_record_filtering(StoreInserts::FilterBoth);
        let mut kad = KadBehaviour::with_config(peer_id, store, kad_config);
        kad.set_mode(Some(Mode::Server));

        let gossipsub_config = libp2p::gossipsub::Config::default();
        let mut gossipsub =
            Gossipsub::new(MessageAuthenticity::Signed(key.clone()), gossipsub_config)?;
        let (score_params, score_thresholds) = score_policy.to_gossipsub_params();
        gossipsub
            .with_peer_score(score_params, score_thresholds)
            .map_err(|e| format!("falha ao ativar peer scoring no GossipSub: {e}"))?;

        let identify_config = IdentifyConfig::new("arkhe/1.0".to_string(), key.public());
        let identify = Identify::new(identify_config);
        let autonat = autonat::Behaviour::new(peer_id, autonat::Config::default());
        let dcutr = dcutr::Behaviour::new(peer_id);
        Ok(Self {
            kad,
            gossipsub,
            identify,
            relay_client,
            autonat,
            dcutr,
        })
    }

    pub fn apply_peer_score(&mut self, peer_id: &PeerId, score: f64) {
        let _ = self.gossipsub.set_application_score(peer_id, score);
    }

    pub fn quarantine_peer(&mut self, peer_id: &PeerId, score: f64) {
        let _ = self.gossipsub.set_application_score(peer_id, score);
        self.gossipsub.blacklist_peer(peer_id);
    }

    pub fn unquarantine_peer(&mut self, peer_id: &PeerId) {
        self.gossipsub.remove_blacklisted_peer(peer_id);
    }

    pub fn gossipsub_peer_score(&self, peer_id: &PeerId) -> Option<f64> {
        self.gossipsub.peer_score(peer_id)
    }
}
