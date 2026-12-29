use std::time::{Duration, Instant};

use libp2p::kad::store::RecordStore;
use libp2p::kad::{Quorum, RecordKey};
use libp2p::multiaddr::Protocol;
use libp2p::Multiaddr;

use arkhe_cathedral_p2p::behaviour::BehaviourEvent;
use arkhe_cathedral_p2p::identity::Identity;
use arkhe_cathedral_p2p::messages::{P2PMessage, Payload, Transaction};
use arkhe_cathedral_p2p::network::{Network, NetworkConfig};
use arkhe_cathedral_p2p::policy::{
    BootstrapManifest, BootstrapSeed, CriticalQuorum, P2pPolicyError, PeerScorePolicy, PeerStage,
    TransportDowngradePolicy, TransportKind, MIN_BOOTSTRAP_SEEDS, MIN_CRITICAL_QUORUM,
};

const WORK_TOPIC: &str = "/arkhe/blocks/1";

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("post-epoch")
        .as_secs()
}

fn build_local_node() -> (Network, Identity) {
    let identity = Identity::generate_ed25519();
    let network = Network::new(NetworkConfig::new(
        identity.clone(),
        vec!["/ip4/127.0.0.1/tcp/0".to_string()],
    ))
    .expect("network builds");
    (network, identity)
}

#[tokio::test]
async fn neg_p1_single_untrusted_bootstrap_or_quorum_one_must_reject() {
    // 1) Quórum 0, 1 ou Quorum::One devem falhar fechado.
    assert_eq!(
        CriticalQuorum::new(0),
        Err(P2pPolicyError::QuorumTooLow {
            requested: 0,
            minimum: MIN_CRITICAL_QUORUM,
        })
    );
    assert_eq!(
        CriticalQuorum::new(1),
        Err(P2pPolicyError::QuorumTooLow {
            requested: 1,
            minimum: MIN_CRITICAL_QUORUM,
        })
    );
    assert_eq!(
        CriticalQuorum::from_kad_quorum(Quorum::One),
        Err(P2pPolicyError::QuorumTooLow {
            requested: 1,
            minimum: MIN_CRITICAL_QUORUM,
        })
    );

    // 2) Bootstrap Kademlia sem manifesto multi-autoridade aplicado deve falhar fechado.
    let (mut node, _) = build_local_node();
    assert_eq!(
        node.bootstrap_kademlia(),
        Err(P2pPolicyError::BootstrapManifestRequired)
    );

    // 3) Manifesto com apenas 1 semente (fonte única) deve falhar fechado.
    let auth1 = Identity::generate_ed25519();
    let auth2 = Identity::generate_ed25519();
    let auth3 = Identity::generate_ed25519();
    let untrusted_auth = Identity::generate_ed25519();
    let trusted_keys = vec![
        auth1.keypair().public(),
        auth2.keypair().public(),
        auth3.keypair().public(),
    ];

    let seed1 = BootstrapSeed::sign_with(
        "authority-br-1",
        Identity::generate_ed25519().peer_id(),
        "/ip4/127.0.0.1/tcp/4001".parse().unwrap(),
        &auth1,
    )
    .expect("seed1 signs");

    let single_manifest = BootstrapManifest::new(1, vec![seed1.clone()]);
    assert_eq!(
        node.apply_bootstrap_manifest(&single_manifest, &trusted_keys),
        Err(P2pPolicyError::InsufficientBootstrapSeeds {
            found: 1,
            minimum: MIN_BOOTSTRAP_SEEDS,
        })
    );

    // 4) Manifesto com 3 sementes onde 1 vem de autoridade não confiável deve falhar fechado.
    let seed2 = BootstrapSeed::sign_with(
        "authority-eu-2",
        Identity::generate_ed25519().peer_id(),
        "/ip4/127.0.0.1/tcp/4002".parse().unwrap(),
        &auth2,
    )
    .expect("seed2 signs");
    let untrusted_seed3 = BootstrapSeed::sign_with(
        "authority-rogue-3",
        Identity::generate_ed25519().peer_id(),
        "/ip4/127.0.0.1/tcp/4003".parse().unwrap(),
        &untrusted_auth,
    )
    .expect("untrusted seed signs");

    let untrusted_manifest =
        BootstrapManifest::new(1, vec![seed1.clone(), seed2.clone(), untrusted_seed3]);
    assert_eq!(
        node.apply_bootstrap_manifest(&untrusted_manifest, &trusted_keys),
        Err(P2pPolicyError::UntrustedBootstrapAuthority {
            authority_id: "authority-rogue-3".to_string(),
        })
    );

    // 5) Manifesto com 3 sementes de autoridades confiáveis mas assinatura adulterada deve falhar fechado.
    let mut tampered_seed3 = BootstrapSeed::sign_with(
        "authority-us-3",
        Identity::generate_ed25519().peer_id(),
        "/ip4/127.0.0.1/tcp/4003".parse().unwrap(),
        &auth3,
    )
    .expect("seed3 signs");
    tampered_seed3.signature[0] ^= 0xFF;

    let tampered_manifest =
        BootstrapManifest::new(1, vec![seed1.clone(), seed2.clone(), tampered_seed3]);
    assert_eq!(
        node.apply_bootstrap_manifest(&tampered_manifest, &trusted_keys),
        Err(P2pPolicyError::InvalidBootstrapSignature {
            authority_id: "authority-us-3".to_string(),
        })
    );

    // 6) Manifesto com autoridade duplicada deve falhar fechado.
    let dup_auth_seed3 = BootstrapSeed::sign_with(
        "authority-br-1",
        Identity::generate_ed25519().peer_id(),
        "/ip4/127.0.0.1/tcp/4004".parse().unwrap(),
        &auth1,
    )
    .expect("dup seed signs");
    let dup_manifest = BootstrapManifest::new(1, vec![seed1, seed2, dup_auth_seed3]);
    assert_eq!(
        node.apply_bootstrap_manifest(&dup_manifest, &trusted_keys),
        Err(P2pPolicyError::DuplicateBootstrapAuthority {
            authority_id: "authority-br-1".to_string(),
        })
    );

    // Como nenhum manifesto válido foi aplicado, bootstrap_kademlia segue bloqueado.
    assert_eq!(
        node.bootstrap_kademlia(),
        Err(P2pPolicyError::BootstrapManifestRequired)
    );
}

#[tokio::test]
async fn neg_p1_unverified_peer_gossip_or_dht_write_must_drop() {
    let (mut receiver, _) = build_local_node();
    assert!(
        receiver.wait_for_listener(Duration::from_secs(10)).await,
        "receiver should obtain listener"
    );
    let (mut unverified_sender, sender_id) = build_local_node();

    receiver.subscribe(WORK_TOPIC).expect("receiver subscribes");
    unverified_sender
        .subscribe(WORK_TOPIC)
        .expect("sender subscribes");

    let receiver_peer = receiver.local_peer_id();
    let sender_peer = unverified_sender.local_peer_id();
    let mut dial_addr = receiver.listen_addrs()[0].clone();
    dial_addr.push(Protocol::P2p(receiver_peer));
    unverified_sender.dial(dial_addr).expect("sender dials");

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sender_subscribed_seen = false;
    let mut receiver_subscribed_seen = false;
    while Instant::now() < deadline && !(sender_subscribed_seen && receiver_subscribed_seen) {
        tokio::select! {
            ev = receiver.next_event(Duration::from_millis(100)) => {
                if let Some(libp2p::swarm::SwarmEvent::Behaviour(BehaviourEvent::Gossipsub(
                    libp2p::gossipsub::Event::Subscribed { peer_id, .. }
                ))) = ev {
                    if peer_id == sender_peer {
                        sender_subscribed_seen = true;
                    }
                }
            }
            ev = unverified_sender.next_event(Duration::from_millis(100)) => {
                if let Some(libp2p::swarm::SwarmEvent::Behaviour(BehaviourEvent::Gossipsub(
                    libp2p::gossipsub::Event::Subscribed { peer_id, .. }
                ))) = ev {
                    if peer_id == receiver_peer {
                        receiver_subscribed_seen = true;
                    }
                }
            }
        }
    }
    assert!(
        sender_subscribed_seen && receiver_subscribed_seen,
        "both peers should observe topic subscription before publishing"
    );
    assert_eq!(receiver.peer_stage(&sender_peer), PeerStage::Staging);

    // Peer em staging publica mensagem de trabalho P0 — deve ser descartada pelo receiver.
    let work_msg = P2PMessage::new(
        &sender_peer.to_bytes(),
        now_secs(),
        Payload::Transaction(Transaction {
            tx_data: vec![0xDE, 0xAD],
            chain: "ethereum".to_string(),
        }),
    )
    .sign(&sender_id);
    unverified_sender
        .publish(WORK_TOPIC, serde_json::to_vec(&work_msg).unwrap())
        .expect("sender publishes");

    let mut delivered_work_messages = 0u64;
    let poll_until = Instant::now() + Duration::from_millis(800);
    while Instant::now() < poll_until {
        tokio::select! {
            ev = receiver.next_event(Duration::from_millis(100)) => {
                if let Some(libp2p::swarm::SwarmEvent::Behaviour(BehaviourEvent::Gossipsub(
                    libp2p::gossipsub::Event::Message { .. }
                ))) = ev {
                    delivered_work_messages += 1;
                }
            }
            _ = unverified_sender.next_event(Duration::from_millis(100)) => {}
        }
    }

    assert_eq!(
        delivered_work_messages, 0,
        "work messages from unverified peer in staging must be dropped"
    );
    assert!(
        receiver.dropped_work_messages() >= 1,
        "receiver must record dropped work message"
    );
    assert!(
        receiver.peer_score(&sender_peer) < PeerScorePolicy::default().initial_staging_score,
        "unverified peer must be penalized in peer scoring"
    );

    // Tentativa de escrita DHT de peer não verificado deve ser descartada (fail-closed) e não persistida.
    let dht_key = b"critical-state-root-unverified".to_vec();
    let dht_val = b"forged-value".to_vec();
    let dht_res = receiver.put_record_from_peer(&sender_peer, dht_key.clone(), dht_val);
    assert!(
        matches!(
            dht_res,
            Err(P2pPolicyError::PeerNotVerified { .. } | P2pPolicyError::PeerQuarantined { .. })
        ),
        "DHT write from unverified peer must fail closed, got: {dht_res:?}"
    );
    assert_eq!(receiver.dropped_dht_writes(), 1);
    assert!(
        receiver
            .behaviour_mut()
            .kad
            .store_mut()
            .get(&RecordKey::new(&dht_key))
            .is_none(),
        "rejected DHT record must never enter local Kademlia store"
    );
}

#[tokio::test]
async fn neg_p2_silent_transport_downgrade_or_plaintext_relay_must_fail() {
    let target_peer = Identity::generate_ed25519().peer_id();
    let relay_peer = Identity::generate_ed25519().peer_id();

    // 1) Política que tente habilitar downgrade silencioso ou relay plaintext falha fechado.
    let mut unsafe_policy = TransportDowngradePolicy::strict_default();
    unsafe_policy.allow_silent_downgrade = true;
    assert!(matches!(
        unsafe_policy.validate_policy(),
        Err(P2pPolicyError::TransportPolicyInvalid { .. })
    ));

    let mut unsafe_relay_policy = TransportDowngradePolicy::strict_default();
    unsafe_relay_policy.allow_plaintext_relay = true;
    assert!(matches!(
        unsafe_relay_policy.validate_policy(),
        Err(P2pPolicyError::TransportPolicyInvalid { .. })
    ));

    // 2) Escuta em transporte plaintext (/ws) falha fechado na construção da rede.
    let ws_listen = Network::new(NetworkConfig::new(
        Identity::generate_ed25519(),
        vec!["/ip4/127.0.0.1/tcp/0/ws".to_string()],
    ));
    assert!(
        ws_listen.is_err(),
        "plaintext /ws listener must fail closed"
    );

    // 3) Dial via /p2p-circuit (relay plaintext/não autorizado) falha fechado.
    let (mut node, _) = build_local_node();
    let relay_addr: Multiaddr =
        format!("/ip4/127.0.0.1/tcp/4001/p2p/{relay_peer}/p2p-circuit/p2p/{target_peer}")
            .parse()
            .unwrap();
    assert!(matches!(
        node.dial_checked(relay_addr),
        Err(P2pPolicyError::PlaintextRelayRejected { .. })
    ));

    // 4) Dial sem /p2p/<PeerId> (transporte não autenticado) falha fechado.
    let unauth_addr: Multiaddr = "/ip4/127.0.0.1/tcp/4001".parse().unwrap();
    assert!(matches!(
        node.dial_checked(unauth_addr),
        Err(P2pPolicyError::UnauthenticatedTransport { .. })
    ));

    // 5) Downgrade silencioso de QuicV1 -> TcpNoiseYamux falha fechado.
    node.set_active_transport(TransportKind::QuicV1)
        .expect("QuicV1 is highest declared transport");
    let tcp_addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/4001/p2p/{target_peer}")
        .parse()
        .unwrap();
    assert_eq!(
        node.dial_checked(tcp_addr),
        Err(P2pPolicyError::SilentTransportDowngrade {
            from: TransportKind::QuicV1,
            to: TransportKind::TcpNoiseYamux,
        })
    );
}

#[tokio::test]
async fn pos_multi_authority_bootstrap_manifest_and_quorum_two_accepted() {
    let (mut node, _) = build_local_node();
    let auth1 = Identity::generate_ed25519();
    let auth2 = Identity::generate_ed25519();
    let auth3 = Identity::generate_ed25519();
    let trusted_keys = vec![
        auth1.keypair().public(),
        auth2.keypair().public(),
        auth3.keypair().public(),
    ];

    let manifest = BootstrapManifest::new(
        1,
        vec![
            BootstrapSeed::sign_with(
                "authority-br-1",
                Identity::generate_ed25519().peer_id(),
                "/ip4/127.0.0.1/tcp/4101".parse().unwrap(),
                &auth1,
            )
            .unwrap(),
            BootstrapSeed::sign_with(
                "authority-eu-2",
                Identity::generate_ed25519().peer_id(),
                "/ip4/127.0.0.1/tcp/4102".parse().unwrap(),
                &auth2,
            )
            .unwrap(),
            BootstrapSeed::sign_with(
                "authority-us-3",
                Identity::generate_ed25519().peer_id(),
                "/ip4/127.0.0.1/tcp/4103".parse().unwrap(),
                &auth3,
            )
            .unwrap(),
        ],
    );

    let applied = node
        .apply_bootstrap_manifest(&manifest, &trusted_keys)
        .expect("valid 3-authority manifest accepted");
    assert_eq!(applied, 3);
    node.bootstrap_kademlia()
        .expect("bootstrap allowed after valid manifest");

    let quorum = CriticalQuorum::new(2).expect("quorum 2 valid");
    assert_eq!(quorum.get(), 2);
}

#[tokio::test]
async fn pos_verified_peer_work_message_and_rate_limit_quarantine() {
    let score_policy = PeerScorePolicy {
        max_messages_per_window: 2,
        rate_window: Duration::from_secs(10),
        verified_base_score: 5.0,
        rate_limit_penalty: -15.0,
        quarantine_threshold: -20.0,
        ..PeerScorePolicy::default()
    };
    let mut node = Network::new(
        NetworkConfig::new(
            Identity::generate_ed25519(),
            vec!["/ip4/127.0.0.1/tcp/0".to_string()],
        )
        .with_peer_score_policy(score_policy),
    )
    .expect("network builds");

    let peer_id_owner = Identity::generate_ed25519();
    let peer_id = peer_id_owner.peer_id();

    node.promote_verified_peer(peer_id, peer_id_owner.keypair().public())
        .expect("verified peer promoted");
    assert_eq!(node.peer_stage(&peer_id), PeerStage::Verified);

    // Dentro do rate-limit: permitido.
    assert!(node.authorize_work_message(&peer_id, WORK_TOPIC).is_ok());
    assert!(node.authorize_work_message(&peer_id, WORK_TOPIC).is_ok());

    // Excede rate-limit repetidamente: penalizado até quarentena.
    assert!(matches!(
        node.authorize_work_message(&peer_id, WORK_TOPIC),
        Err(P2pPolicyError::RateLimitExceeded { .. })
    ));
    assert!(matches!(
        node.authorize_work_message(&peer_id, WORK_TOPIC),
        Err(P2pPolicyError::RateLimitExceeded { .. })
    ));
    assert_eq!(node.peer_stage(&peer_id), PeerStage::Quarantined);
    assert!(matches!(
        node.authorize_work_message(&peer_id, WORK_TOPIC),
        Err(P2pPolicyError::PeerQuarantined { .. })
    ));
}

#[tokio::test]
async fn pos_transport_upgrade_allowed_within_declared_order() {
    let (mut node, _) = build_local_node();
    node.set_active_transport(TransportKind::TcpNoiseYamux)
        .expect("TcpNoiseYamux is allowed");
    node.set_active_transport(TransportKind::QuicV1)
        .expect("upgrade TcpNoiseYamux -> QuicV1 is allowed");
    assert_eq!(node.active_transport(), Some(TransportKind::QuicV1));
}
