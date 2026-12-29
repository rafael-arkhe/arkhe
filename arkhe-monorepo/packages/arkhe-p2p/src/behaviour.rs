use libp2p::gossipsub::{Behaviour as Gossipsub, MessageAuthenticity};
use libp2p::identify::{Behaviour as Identify, Config as IdentifyConfig};
use libp2p::identity::Keypair;
use libp2p::kad::{
    store::MemoryStore, Behaviour as KadBehaviour, Config as KadConfig, Mode, StoreInserts,
};
use libp2p::swarm::NetworkBehaviour;
use libp2p::PeerId;

use crate::policy::PeerScorePolicy;

#[derive(NetworkBehaviour)]
pub struct Behaviour {
    pub kad: KadBehaviour<MemoryStore>,
    pub gossipsub: Gossipsub,
    pub identify: Identify,
}

impl Behaviour {
    pub fn new(key: &Keypair) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Self::with_score_policy(key, &PeerScorePolicy::default())
    }

    pub fn with_score_policy(
        key: &Keypair,
        score_policy: &PeerScorePolicy,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let peer_id = key.public().to_peer_id();
        let mut kad_config = KadConfig::new(libp2p::kad::PROTOCOL_NAME);
        // Fail-closed: gravações DHT de entrada exigem autorização explícita de peer verificado.
        kad_config.set_record_filtering(StoreInserts::FilterBoth);
        let mut kad = KadBehaviour::with_config(peer_id, MemoryStore::new(peer_id), kad_config);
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
        Ok(Self {
            kad,
            gossipsub,
            identify,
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
