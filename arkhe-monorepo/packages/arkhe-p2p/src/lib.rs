#![deny(unsafe_code)]

pub mod behaviour;
pub mod identity;
pub mod kad_store;
pub mod messages;
pub mod network;
pub mod policy;

pub use behaviour::{Behaviour, BehaviourEvent};
pub use identity::{Identity, PeerInfo};
pub use kad_store::{KadStoreError, PersistentKadStore, PersistentKadStoreConfig};
pub use messages::{Handshake, P2PMessage, Payload, Query, Response, Transaction};
pub use network::{Network, NetworkConfig};
pub use policy::{
    ActiveTransportRoute, BootstrapManifest, BootstrapSeed, BrowserTransportError,
    BrowserTransportPolicy, CriticalQuorum, ExplicitNatRelayRecord, NatReachability, NatRelayMode,
    P2pPolicyError, PeerScorePolicy, PeerStage, PeerVerificationGate, StagingPeerGate,
    StrictBrowserTransportPolicy, TransportDowngradePolicy, TransportKind, MIN_BOOTSTRAP_SEEDS,
    MIN_CRITICAL_QUORUM, STAGING_TOPIC_PREFIX,
};
