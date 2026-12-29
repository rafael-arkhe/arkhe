use std::collections::HashMap;
use std::time::{Duration, Instant};

use libp2p::gossipsub::{IdentTopic, TopicHash};
use libp2p::identity::PublicKey;
use libp2p::kad::store::RecordStore;
use libp2p::kad::{InboundRequest, Record, RecordKey};
use libp2p::swarm::SwarmEvent;
use libp2p::{Multiaddr, PeerId, Swarm, SwarmBuilder};

use crate::behaviour::{Behaviour, BehaviourEvent};
use crate::identity::Identity;
use crate::policy::{
    BootstrapManifest, CriticalQuorum, P2pPolicyError, PeerScorePolicy, PeerStage,
    PeerVerificationGate, StagingPeerGate, TransportDowngradePolicy, TransportKind,
};

pub struct NetworkConfig {
    pub identity: Identity,
    pub listen_addrs: Vec<String>,
    pub critical_quorum: CriticalQuorum,
    pub peer_score_policy: PeerScorePolicy,
    pub transport_policy: TransportDowngradePolicy,
}

impl NetworkConfig {
    pub fn new(identity: Identity, listen_addrs: Vec<String>) -> Self {
        Self {
            identity,
            listen_addrs,
            critical_quorum: CriticalQuorum::default_quorum(),
            peer_score_policy: PeerScorePolicy::default(),
            transport_policy: TransportDowngradePolicy::strict_default(),
        }
    }

    pub fn with_critical_quorum(mut self, critical_quorum: CriticalQuorum) -> Self {
        self.critical_quorum = critical_quorum;
        self
    }

    pub fn with_peer_score_policy(mut self, peer_score_policy: PeerScorePolicy) -> Self {
        self.peer_score_policy = peer_score_policy;
        self
    }

    pub fn with_transport_policy(mut self, transport_policy: TransportDowngradePolicy) -> Self {
        self.transport_policy = transport_policy;
        self
    }
}

pub struct Network {
    swarm: Swarm<Behaviour>,
    critical_quorum: CriticalQuorum,
    transport_policy: TransportDowngradePolicy,
    peer_gate: StagingPeerGate,
    active_transport: Option<TransportKind>,
    bootstrap_manifest_applied: bool,
    dropped_work_messages: u64,
    dropped_dht_writes: u64,
    topic_names: HashMap<TopicHash, String>,
}

impl Network {
    pub fn new(config: NetworkConfig) -> Result<Self, String> {
        config
            .transport_policy
            .validate_policy()
            .map_err(|e| e.to_string())?;

        let keypair = config.identity.keypair().clone();
        let score_policy = config.peer_score_policy.clone();
        let builder = SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_tcp(
                libp2p::tcp::Config::default(),
                libp2p::noise::Config::new,
                libp2p::yamux::Config::default as fn() -> libp2p::yamux::Config,
            )
            .map_err(|e| e.to_string())?
            .with_dns()
            .map_err(|e| e.to_string())?;
        let mut swarm = builder
            .with_behaviour(move |key| Behaviour::with_score_policy(key, &score_policy))
            .map_err(|e| e.to_string())?
            .build();

        for address in &config.listen_addrs {
            let multiaddr: Multiaddr = address
                .parse()
                .map_err(|e| format!("multiaddr {address}: {e}"))?;
            config
                .transport_policy
                .validate_listen_addr(&multiaddr)
                .map_err(|e| e.to_string())?;
            swarm.listen_on(multiaddr).map_err(|e| e.to_string())?;
        }

        let peer_gate = StagingPeerGate::new(config.peer_score_policy);
        Ok(Self {
            swarm,
            critical_quorum: config.critical_quorum,
            transport_policy: config.transport_policy,
            peer_gate,
            active_transport: None,
            bootstrap_manifest_applied: false,
            dropped_work_messages: 0,
            dropped_dht_writes: 0,
            topic_names: HashMap::new(),
        })
    }

    pub fn local_peer_id(&self) -> PeerId {
        *self.swarm.local_peer_id()
    }

    pub fn critical_quorum(&self) -> CriticalQuorum {
        self.critical_quorum
    }

    pub fn transport_policy(&self) -> &TransportDowngradePolicy {
        &self.transport_policy
    }

    pub fn active_transport(&self) -> Option<TransportKind> {
        self.active_transport
    }

    pub fn dropped_work_messages(&self) -> u64 {
        self.dropped_work_messages
    }

    pub fn dropped_dht_writes(&self) -> u64 {
        self.dropped_dht_writes
    }

    pub fn listen_addrs(&self) -> Vec<Multiaddr> {
        self.swarm.listeners().cloned().collect()
    }

    pub async fn wait_for_listener(&mut self, timeout: Duration) -> bool {
        use libp2p::futures::StreamExt;
        let sleep = tokio::time::sleep(timeout);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                _ = &mut sleep => return false,
                event = self.swarm.next() => {
                    match event {
                        Some(SwarmEvent::NewListenAddr { .. }) => return true,
                        Some(_) => {}
                        None => return false,
                    }
                }
            }
        }
    }

    pub fn publish(&mut self, topic: &str, data: Vec<u8>) -> Result<(), String> {
        let topic_hash: TopicHash = IdentTopic::new(topic).hash();
        self.swarm
            .behaviour_mut()
            .gossipsub
            .publish(topic_hash, data)
            .map_err(|e| e.to_string())
            .map(|_| ())
    }

    pub fn subscribe(&mut self, topic: &str) -> Result<(), String> {
        let ident = IdentTopic::new(topic);
        self.topic_names.insert(ident.hash(), topic.to_string());
        self.swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&ident)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub fn behaviour_mut(&mut self) -> &mut Behaviour {
        self.swarm.behaviour_mut()
    }

    pub fn register_staging_peer(&mut self, peer_id: PeerId) {
        self.peer_gate.register_staging(peer_id);
        let score = self.peer_gate.score(&peer_id);
        self.swarm.behaviour_mut().apply_peer_score(&peer_id, score);
    }

    pub fn promote_verified_peer(
        &mut self,
        peer_id: PeerId,
        public_key: PublicKey,
    ) -> Result<(), P2pPolicyError> {
        self.peer_gate.promote_verified(peer_id, public_key)?;
        let score = self.peer_gate.score(&peer_id);
        self.swarm.behaviour_mut().unquarantine_peer(&peer_id);
        self.swarm.behaviour_mut().apply_peer_score(&peer_id, score);
        Ok(())
    }

    pub fn quarantine_peer(&mut self, peer_id: PeerId) {
        self.peer_gate.quarantine(peer_id);
        let score = self.peer_gate.score(&peer_id);
        self.swarm.behaviour_mut().quarantine_peer(&peer_id, score);
    }

    pub fn peer_stage(&self, peer_id: &PeerId) -> PeerStage {
        self.peer_gate.stage(peer_id)
    }

    pub fn peer_score(&self, peer_id: &PeerId) -> f64 {
        self.peer_gate.score(peer_id)
    }

    pub fn gossipsub_peer_score(&self, peer_id: &PeerId) -> Option<f64> {
        self.swarm.behaviour().gossipsub_peer_score(peer_id)
    }

    pub fn authorize_work_message(
        &mut self,
        peer_id: &PeerId,
        topic: &str,
    ) -> Result<(), P2pPolicyError> {
        let result = self
            .peer_gate
            .authorize_work_message(peer_id, topic, Instant::now());
        if result.is_err() {
            let score = self.peer_gate.score(peer_id);
            if self.peer_gate.stage(peer_id) == PeerStage::Quarantined {
                self.swarm.behaviour_mut().quarantine_peer(peer_id, score);
            } else {
                self.swarm.behaviour_mut().apply_peer_score(peer_id, score);
            }
        }
        result
    }

    pub fn authorize_dht_write(&mut self, peer_id: &PeerId) -> Result<(), P2pPolicyError> {
        match self.peer_gate.authorize_dht_write(peer_id) {
            Ok(()) => Ok(()),
            Err(err) => {
                let penalty = self.peer_gate.policy().invalid_message_penalty;
                let stage = self.peer_gate.penalize(peer_id, penalty);
                let score = self.peer_gate.score(peer_id);
                if stage == PeerStage::Quarantined {
                    self.swarm.behaviour_mut().quarantine_peer(peer_id, score);
                } else {
                    self.swarm.behaviour_mut().apply_peer_score(peer_id, score);
                }
                Err(err)
            }
        }
    }

    /// Aplica um manifesto de bootstrap multi-autoridade assinado (`>= 3` sementes independentes).
    pub fn apply_bootstrap_manifest(
        &mut self,
        manifest: &BootstrapManifest,
        trusted_authorities: &[PublicKey],
    ) -> Result<usize, P2pPolicyError> {
        let validated_seeds = manifest.validate(trusted_authorities, &self.transport_policy)?;
        let local_peer = self.local_peer_id();
        for (peer_id, address) in &validated_seeds {
            if *peer_id != local_peer {
                self.swarm
                    .behaviour_mut()
                    .kad
                    .add_address(peer_id, address.clone());
            }
        }
        self.bootstrap_manifest_applied = true;
        Ok(validated_seeds.len())
    }

    /// Inicia o bootstrap Kademlia exigindo manifesto multi-autoridade previamente validado (fail-closed).
    pub fn bootstrap_kademlia(&mut self) -> Result<(), P2pPolicyError> {
        if !self.bootstrap_manifest_applied {
            return Err(P2pPolicyError::BootstrapManifestRequired);
        }
        let _ = self.swarm.behaviour_mut().kad.bootstrap();
        Ok(())
    }

    /// Grava um registro crítico no DHT usando `CriticalQuorum` (`>= 2`, nunca `Quorum::One`).
    pub fn put_record(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<(), String> {
        self.put_record_with_quorum(key, value, self.critical_quorum)
    }

    /// Grava um registro crítico no DHT com um `CriticalQuorum` explícito (`>= 2`).
    pub fn put_record_with_quorum(
        &mut self,
        key: Vec<u8>,
        value: Vec<u8>,
        quorum: CriticalQuorum,
    ) -> Result<(), String> {
        let record = Record::new(RecordKey::new(&key), value);
        self.swarm
            .behaviour_mut()
            .kad
            .put_record(record, quorum.to_kad_quorum())
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Valida e aplica uma solicitação de escrita DHT atribuída a um peer remoto (fail-closed).
    pub fn put_record_from_peer(
        &mut self,
        source_peer: &PeerId,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> Result<(), P2pPolicyError> {
        if let Err(err) = self.authorize_dht_write(source_peer) {
            self.dropped_dht_writes += 1;
            return Err(err);
        }
        let record = Record::new(RecordKey::new(&key), value);
        let _ = self.swarm.behaviour_mut().kad.store_mut().put(record);
        Ok(())
    }

    pub fn get_record(&mut self, key: Vec<u8>) -> Result<(), String> {
        let _ = self
            .swarm
            .behaviour_mut()
            .kad
            .get_record(RecordKey::new(&key));
        Ok(())
    }

    /// Registra explicitamente o transporte ativo validando contra downgrade silencioso.
    pub fn set_active_transport(&mut self, transport: TransportKind) -> Result<(), P2pPolicyError> {
        self.transport_policy.validate_policy()?;
        if let Some(current) = self.active_transport {
            self.transport_policy
                .validate_transition(current, transport)?;
        } else if !self.transport_policy.declared_order.contains(&transport) {
            return Err(P2pPolicyError::TransportNotAllowed {
                transport: format!("{transport:?}"),
                reason: "transporte fora da ordem declarada".to_string(),
            });
        }
        self.active_transport = Some(transport);
        Ok(())
    }

    /// Disca um endereço remoto impondo política anti-downgrade e rejeição de transporte não autenticado/plaintext.
    pub fn dial_checked(&mut self, address: Multiaddr) -> Result<TransportKind, P2pPolicyError> {
        let candidate = self.transport_policy.validate_dial_addr(&address)?;
        if let Some(current) = self.active_transport {
            self.transport_policy
                .validate_transition(current, candidate)?;
        }
        self.swarm
            .dial(address.clone())
            .map_err(|e| P2pPolicyError::TransportNotAllowed {
                transport: address.to_string(),
                reason: e.to_string(),
            })?;
        self.active_transport = Some(candidate);
        Ok(candidate)
    }

    pub fn dial(&mut self, address: Multiaddr) -> Result<(), String> {
        self.dial_checked(address)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub async fn next_event(&mut self, timeout: Duration) -> Option<SwarmEvent<BehaviourEvent>> {
        use libp2p::futures::StreamExt;
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let event = match tokio::time::timeout(remaining, self.swarm.next()).await {
                Ok(Some(ev)) => ev,
                _ => return None,
            };

            match &event {
                SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                    if self.peer_gate.stage(peer_id) == PeerStage::Staging {
                        self.register_staging_peer(*peer_id);
                    }
                    return Some(event);
                }
                SwarmEvent::Behaviour(BehaviourEvent::Gossipsub(
                    libp2p::gossipsub::Event::Message {
                        propagation_source,
                        message,
                        ..
                    },
                )) => {
                    let topic_name = self
                        .topic_names
                        .get(&message.topic)
                        .cloned()
                        .unwrap_or_else(|| message.topic.as_str().to_string());
                    let source_peer = message.source.unwrap_or(*propagation_source);
                    if self
                        .authorize_work_message(&source_peer, &topic_name)
                        .is_err()
                    {
                        self.dropped_work_messages += 1;
                        continue;
                    }
                    return Some(event);
                }
                SwarmEvent::Behaviour(BehaviourEvent::Kad(
                    libp2p::kad::Event::InboundRequest {
                        request: InboundRequest::PutRecord { source, .. },
                    },
                )) => {
                    let source_peer = *source;
                    if let SwarmEvent::Behaviour(BehaviourEvent::Kad(
                        libp2p::kad::Event::InboundRequest {
                            request:
                                InboundRequest::PutRecord {
                                    record: Some(record),
                                    ..
                                },
                        },
                    )) = event
                    {
                        if self.authorize_dht_write(&source_peer).is_ok() {
                            let _ = self.swarm.behaviour_mut().kad.store_mut().put(record);
                        } else {
                            self.dropped_dht_writes += 1;
                        }
                        continue;
                    }
                    return Some(event);
                }
                _ => return Some(event),
            }
        }
    }
}
