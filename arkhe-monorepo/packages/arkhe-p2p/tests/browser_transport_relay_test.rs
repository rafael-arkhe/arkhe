use std::time::Duration;

use arkhe_cathedral_p2p::{
    ActiveTransportRoute, BrowserTransportError, BrowserTransportPolicy, Identity, NatReachability,
    NatRelayMode, Network, NetworkConfig, StrictBrowserTransportPolicy,
};
use libp2p::multiaddr::Protocol;
use libp2p::swarm::SwarmEvent;
use libp2p::Multiaddr;

#[tokio::test]
async fn connects_cathedral_peers_via_webrtc_direct_and_records_explicit_route() {
    let mut server = Network::new(NetworkConfig::new(
        Identity::generate_ed25519(),
        vec!["/ip4/127.0.0.1/udp/0/webrtc-direct".to_string()],
    ))
    .expect("Network deve escutar WebRTC direto");

    assert!(
        server.wait_for_listener(Duration::from_secs(5)).await,
        "servidor WebRTC deve anunciar endereço com /certhash/..."
    );

    let server_peer_id = server.local_peer_id();
    let mut webrtc_addr = server
        .listen_addrs()
        .into_iter()
        .find(|addr| {
            addr.iter().any(|p| matches!(p, Protocol::WebRTCDirect))
                && addr.iter().any(|p| matches!(p, Protocol::Certhash(_)))
        })
        .expect("endereço WebRTC com /certhash/... deve estar disponível");
    webrtc_addr.push(Protocol::P2p(server_peer_id));

    let mut client = Network::new(NetworkConfig::new(
        Identity::generate_ed25519(),
        vec!["/ip4/127.0.0.1/udp/0/webrtc-direct".to_string()],
    ))
    .expect("cliente WebRTC deve iniciar com listener UDP");
    assert!(
        client.wait_for_listener(Duration::from_secs(5)).await,
        "cliente WebRTC deve ativar listener antes de discar"
    );

    let record = client
        .dial_browser_checked(webrtc_addr, false)
        .expect("discagem WebRTC autenticada deve ser aceita pela política");
    assert_eq!(record.route, ActiveTransportRoute::DirectWebRtc);
    assert_eq!(record.mode, NatRelayMode::PublicDirect);

    let mut server_connected = false;
    let mut client_connected = false;
    for _ in 0..40 {
        if server_connected && client_connected {
            break;
        }
        tokio::select! {
            ev = server.next_event(Duration::from_millis(200)) => {
                if matches!(ev, Some(SwarmEvent::ConnectionEstablished { .. })) {
                    server_connected = true;
                }
            }
            ev = client.next_event(Duration::from_millis(200)) => {
                if matches!(ev, Some(SwarmEvent::ConnectionEstablished { .. })) {
                    client_connected = true;
                }
            }
        }
    }

    assert!(server_connected, "servidor WebRTC deve estabelecer conexão");
    assert!(client_connected, "cliente WebRTC deve estabelecer conexão");
    assert_eq!(
        client.active_browser_route(),
        Some(ActiveTransportRoute::DirectWebRtc)
    );
}

#[tokio::test]
async fn rejects_silent_downgrade_unauthenticated_relay_and_nat_spoofing() {
    let policy = StrictBrowserTransportPolicy::strict_default();
    let relay_peer = Identity::generate_ed25519().peer_id();
    let target_peer = Identity::generate_ed25519().peer_id();

    let plaintext_ws: Multiaddr = format!("/ip4/127.0.0.1/tcp/8080/ws/p2p/{target_peer}")
        .parse()
        .unwrap();
    assert!(matches!(
        policy.validate_dial_addr(&plaintext_ws),
        Err(BrowserTransportError::PlaintextTransportRejected { .. })
    ));

    let unauth_circuit: Multiaddr =
        format!("/ip4/127.0.0.1/tcp/4001/p2p-circuit/p2p/{target_peer}")
            .parse()
            .unwrap();
    assert!(matches!(
        policy.validate_dial_addr(&unauth_circuit),
        Err(BrowserTransportError::UnauthenticatedCircuitRelayRejected { .. })
    ));

    assert!(matches!(
        policy.validate_route_transition(
            ActiveTransportRoute::DirectWebTransport,
            ActiveTransportRoute::DirectWebRtc,
            false,
        ),
        Err(BrowserTransportError::SilentDowngradeRejected {
            from: ActiveTransportRoute::DirectWebTransport,
            to: ActiveTransportRoute::DirectWebRtc,
        })
    ));

    let auth_circuit: Multiaddr =
        format!("/ip4/127.0.0.1/tcp/4001/p2p/{relay_peer}/p2p-circuit/p2p/{target_peer}")
            .parse()
            .unwrap();
    assert!(matches!(
        policy.verify_nat_relay_mode(
            ActiveTransportRoute::DirectWebTransport,
            &auth_circuit,
            NatReachability::Private,
            false,
        ),
        Err(BrowserTransportError::NatRelaySpoofingRejected { .. })
    ));

    let record = policy
        .verify_nat_relay_mode(
            ActiveTransportRoute::AuthenticatedCircuitRelayV2,
            &auth_circuit,
            NatReachability::Private,
            false,
        )
        .expect("Circuit Relay v2 autenticado deve registrar modo PrivateRelayed");
    assert_eq!(
        record.mode,
        NatRelayMode::PrivateRelayed {
            relay_peer: relay_peer.to_string(),
        }
    );
}
