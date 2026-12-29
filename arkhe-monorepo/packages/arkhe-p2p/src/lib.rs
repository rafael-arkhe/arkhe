#![deny(unsafe_code)]

pub mod behaviour;
pub mod identity;
pub mod messages;
pub mod network;
pub mod policy;

pub use behaviour::{Behaviour, BehaviourEvent};
pub use identity::{Identity, PeerInfo};
pub use messages::{Handshake, P2PMessage, Payload, Query, Response, Transaction};
pub use network::{Network, NetworkConfig};
pub use policy::{
    BootstrapManifest, BootstrapSeed, CriticalQuorum, P2pPolicyError, PeerScorePolicy, PeerStage,
    PeerVerificationGate, StagingPeerGate, TransportDowngradePolicy, TransportKind,
    MIN_BOOTSTRAP_SEEDS, MIN_CRITICAL_QUORUM, STAGING_TOPIC_PREFIX,
};
