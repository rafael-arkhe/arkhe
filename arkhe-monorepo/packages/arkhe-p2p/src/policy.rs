use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use libp2p::gossipsub::{PeerScoreParams, PeerScoreThresholds};
use libp2p::identity::PublicKey;
use libp2p::kad::Quorum;
use libp2p::multiaddr::Protocol;
use libp2p::{Multiaddr, PeerId};
use serde::{Deserialize, Serialize};

use crate::identity::Identity;

/// Quórum mínimo obrigatório para gravações críticas no DHT Kademlia (I-03 / P2P-AC05).
pub const MIN_CRITICAL_QUORUM: usize = 2;

/// Número mínimo de sementes independentes assinadas no manifesto de bootstrap (I-04 / P2P-AC06).
pub const MIN_BOOTSTRAP_SEEDS: usize = 3;

/// Prefixo de tópicos reservados à fase de staging/handshake antes da verificação do peer.
pub const STAGING_TOPIC_PREFIX: &str = "/arkhe/staging/";

/// Erros fechados (fail-closed) para contratos de segurança da camada P2P.
#[derive(Debug, Clone, PartialEq)]
pub enum P2pPolicyError {
    QuorumTooLow {
        requested: usize,
        minimum: usize,
    },
    InsufficientBootstrapSeeds {
        found: usize,
        minimum: usize,
    },
    DuplicateBootstrapSeed {
        peer_id: String,
    },
    DuplicateBootstrapAuthority {
        authority_id: String,
    },
    InvalidBootstrapSignature {
        authority_id: String,
    },
    UntrustedBootstrapAuthority {
        authority_id: String,
    },
    InvalidBootstrapAddress {
        address: String,
        reason: String,
    },
    BootstrapManifestRequired,
    PeerNotVerified {
        peer_id: String,
        stage: PeerStage,
    },
    PeerQuarantined {
        peer_id: String,
        score: f64,
    },
    PeerIdentityMismatch {
        expected: String,
        derived: String,
    },
    RateLimitExceeded {
        peer_id: String,
        max_per_window: u32,
    },
    TransportPolicyInvalid {
        reason: String,
    },
    TransportNotAllowed {
        transport: String,
        reason: String,
    },
    SilentTransportDowngrade {
        from: TransportKind,
        to: TransportKind,
    },
    UnauthenticatedTransport {
        address: String,
    },
    PlaintextRelayRejected {
        address: String,
    },
}

impl fmt::Display for P2pPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::QuorumTooLow { requested, minimum } => write!(
                f,
                "quórum crítico inválido ({requested}): mínimo obrigatório é {minimum}"
            ),
            Self::InsufficientBootstrapSeeds { found, minimum } => write!(
                f,
                "manifesto de bootstrap insuficiente: {found} semente(s), mínimo obrigatório é {minimum}"
            ),
            Self::DuplicateBootstrapSeed { peer_id } => {
                write!(f, "semente de bootstrap duplicada para o peer {peer_id}")
            }
            Self::DuplicateBootstrapAuthority { authority_id } => write!(
                f,
                "autoridade de bootstrap duplicada no manifesto: {authority_id}"
            ),
            Self::InvalidBootstrapSignature { authority_id } => write!(
                f,
                "assinatura criptográfica inválida para a autoridade de bootstrap {authority_id}"
            ),
            Self::UntrustedBootstrapAuthority { authority_id } => write!(
                f,
                "autoridade de bootstrap não confiável ou ausente da lista raiz: {authority_id}"
            ),
            Self::InvalidBootstrapAddress { address, reason } => {
                write!(f, "endereço de bootstrap rejeitado ({address}): {reason}")
            }
            Self::BootstrapManifestRequired => write!(
                f,
                "bootstrap Kademlia bloqueado (fail-closed): aplique antes um manifesto multi-autoridade válido"
            ),
            Self::PeerNotVerified { peer_id, stage } => write!(
                f,
                "peer {peer_id} não verificado (estágio atual: {stage:?}): operação descartada"
            ),
            Self::PeerQuarantined { peer_id, score } => write!(
                f,
                "peer {peer_id} em quarentena (score={score:.2}): operação bloqueada"
            ),
            Self::PeerIdentityMismatch { expected, derived } => write!(
                f,
                "chave pública não corresponde ao PeerId esperado (esperado={expected}, derivado={derived})"
            ),
            Self::RateLimitExceeded {
                peer_id,
                max_per_window,
            } => write!(
                f,
                "limite de taxa excedido para o peer {peer_id} (máximo={max_per_window} mensagens/janela)"
            ),
            Self::TransportPolicyInvalid { reason } => {
                write!(f, "política de transporte inválida (fail-closed): {reason}")
            }
            Self::TransportNotAllowed { transport, reason } => {
                write!(f, "transporte não permitido ({transport}): {reason}")
            }
            Self::SilentTransportDowngrade { from, to } => write!(
                f,
                "downgrade silencioso de transporte rejeitado (fail-closed): {from:?} -> {to:?}"
            ),
            Self::UnauthenticatedTransport { address } => write!(
                f,
                "transporte não autenticado rejeitado (fail-closed): {address}"
            ),
            Self::PlaintextRelayRejected { address } => write!(
                f,
                "relay em plaintext ou não autenticado rejeitado (fail-closed): {address}"
            ),
        }
    }
}

impl std::error::Error for P2pPolicyError {}

/// Quórum validado para gravações críticas no DHT Kademlia (garante `>= 2`, nunca `Quorum::One`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CriticalQuorum(NonZeroUsize);

impl CriticalQuorum {
    /// Cria um quórum crítico validando `quorum >= MIN_CRITICAL_QUORUM` (fail-closed).
    pub fn new(quorum: usize) -> Result<Self, P2pPolicyError> {
        if quorum < MIN_CRITICAL_QUORUM {
            return Err(P2pPolicyError::QuorumTooLow {
                requested: quorum,
                minimum: MIN_CRITICAL_QUORUM,
            });
        }
        let non_zero = NonZeroUsize::new(quorum).ok_or(P2pPolicyError::QuorumTooLow {
            requested: quorum,
            minimum: MIN_CRITICAL_QUORUM,
        })?;
        Ok(Self(non_zero))
    }

    /// Converte um `libp2p::kad::Quorum` falhando fechado para `Quorum::One` ou `N < 2`.
    pub fn from_kad_quorum(quorum: Quorum) -> Result<Self, P2pPolicyError> {
        match quorum {
            Quorum::One => Err(P2pPolicyError::QuorumTooLow {
                requested: 1,
                minimum: MIN_CRITICAL_QUORUM,
            }),
            Quorum::N(n) => Self::new(n.get()),
            Quorum::Majority | Quorum::All => Ok(Self::default_quorum()),
        }
    }

    /// Quórum padrão seguro (`2`).
    pub fn default_quorum() -> Self {
        Self(NonZeroUsize::new(MIN_CRITICAL_QUORUM).expect("MIN_CRITICAL_QUORUM >= 2"))
    }

    pub fn get(self) -> usize {
        self.0.get()
    }

    pub fn as_non_zero(self) -> NonZeroUsize {
        self.0
    }

    pub fn to_kad_quorum(self) -> Quorum {
        Quorum::N(self.0)
    }
}

impl Default for CriticalQuorum {
    fn default() -> Self {
        Self::default_quorum()
    }
}

/// Classe de transporte suportada/avaliada pela política anti-downgrade (I-05 / I-14 / P2P-AC09..AC12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransportKind {
    WebTransport,
    WebRtcDirect,
    QuicV1,
    TcpNoiseYamux,
    CircuitRelayAuthenticated,
    PlaintextRelay,
    UnauthenticatedTcp,
}

impl TransportKind {
    pub fn is_forbidden(self) -> bool {
        matches!(self, Self::PlaintextRelay | Self::UnauthenticatedTcp)
    }
}

/// Política explícita anti-downgrade de transporte com ordem declarada e validação fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportDowngradePolicy {
    /// Ordem de preferência decrescente (índice 0 = transporte mais forte).
    pub declared_order: Vec<TransportKind>,
    /// Deve permanecer `false`; tentativas de habilitar downgrade silencioso falham fechado.
    pub allow_silent_downgrade: bool,
    /// Deve permanecer `false`; relays em plaintext são sempre rejeitados.
    pub allow_plaintext_relay: bool,
    /// Exige `/p2p/<PeerId>` no endereço de discagem para autenticação criptográfica do peer.
    pub require_peer_id_on_dial: bool,
}

impl TransportDowngradePolicy {
    /// Política padrão estrita: `QuicV1 > TcpNoiseYamux`, sem downgrade silencioso, sem relay plaintext.
    pub fn strict_default() -> Self {
        Self {
            declared_order: vec![TransportKind::QuicV1, TransportKind::TcpNoiseYamux],
            allow_silent_downgrade: false,
            allow_plaintext_relay: false,
            require_peer_id_on_dial: true,
        }
    }

    /// Valida a própria política de forma fail-closed.
    pub fn validate_policy(&self) -> Result<(), P2pPolicyError> {
        if self.declared_order.is_empty() {
            return Err(P2pPolicyError::TransportPolicyInvalid {
                reason: "ordem declarada de transportes não pode ser vazia".to_string(),
            });
        }
        if self.allow_silent_downgrade {
            return Err(P2pPolicyError::TransportPolicyInvalid {
                reason: "downgrade silencioso não pode ser habilitado".to_string(),
            });
        }
        if self.allow_plaintext_relay {
            return Err(P2pPolicyError::TransportPolicyInvalid {
                reason: "relay em plaintext não pode ser habilitado".to_string(),
            });
        }
        let mut seen = HashSet::new();
        for &kind in &self.declared_order {
            if kind.is_forbidden() {
                return Err(P2pPolicyError::TransportPolicyInvalid {
                    reason: format!("transporte proibido presente na ordem declarada: {kind:?}"),
                });
            }
            if !seen.insert(kind) {
                return Err(P2pPolicyError::TransportPolicyInvalid {
                    reason: format!("transporte duplicado na ordem declarada: {kind:?}"),
                });
            }
        }
        Ok(())
    }

    /// Classifica o transporte representado por um `Multiaddr`.
    pub fn classify_multiaddr(addr: &Multiaddr) -> Result<TransportKind, P2pPolicyError> {
        let mut has_tcp = false;
        let mut has_quic_v1 = false;
        let mut has_webtransport = false;
        let mut has_webrtc_direct = false;
        let mut has_certhash = false;
        let mut has_circuit = false;
        let mut has_plaintext_proto = false;
        let mut relay_peer_before_circuit = false;
        let mut target_peer_after_circuit = false;

        for proto in addr.iter() {
            match proto {
                Protocol::P2p(_) if !has_circuit => relay_peer_before_circuit = true,
                Protocol::P2pCircuit => has_circuit = true,
                Protocol::P2p(_) if has_circuit => target_peer_after_circuit = true,
                Protocol::Ws(_) | Protocol::Http => has_plaintext_proto = true,
                Protocol::QuicV1 => has_quic_v1 = true,
                Protocol::WebTransport => has_webtransport = true,
                Protocol::WebRTCDirect => has_webrtc_direct = true,
                Protocol::Certhash(_) => has_certhash = true,
                Protocol::Tcp(_) => has_tcp = true,
                _ => {}
            }
        }

        if has_plaintext_proto {
            return Err(P2pPolicyError::PlaintextRelayRejected {
                address: addr.to_string(),
            });
        }
        if has_circuit {
            if relay_peer_before_circuit && target_peer_after_circuit {
                return Ok(TransportKind::CircuitRelayAuthenticated);
            }
            return Ok(TransportKind::PlaintextRelay);
        }
        if has_webtransport {
            if !has_quic_v1 || !has_certhash {
                return Err(P2pPolicyError::UnauthenticatedTransport {
                    address: addr.to_string(),
                });
            }
            return Ok(TransportKind::WebTransport);
        }
        if has_webrtc_direct {
            if !has_certhash {
                return Err(P2pPolicyError::UnauthenticatedTransport {
                    address: addr.to_string(),
                });
            }
            return Ok(TransportKind::WebRtcDirect);
        }
        if has_quic_v1 {
            return Ok(TransportKind::QuicV1);
        }
        if has_tcp {
            return Ok(TransportKind::TcpNoiseYamux);
        }

        Err(P2pPolicyError::TransportNotAllowed {
            transport: addr.to_string(),
            reason: "nenhum transporte autenticado suportado encontrado no multiaddr".to_string(),
        })
    }

    /// Valida um endereço de escuta (bind local).
    pub fn validate_listen_addr(&self, addr: &Multiaddr) -> Result<TransportKind, P2pPolicyError> {
        self.validate_policy()?;
        let kind = Self::classify_multiaddr(addr)?;
        if matches!(kind, TransportKind::PlaintextRelay)
            || (matches!(kind, TransportKind::CircuitRelayAuthenticated)
                && !self.declared_order.contains(&kind))
        {
            return Err(P2pPolicyError::PlaintextRelayRejected {
                address: addr.to_string(),
            });
        }
        if !self.declared_order.contains(&kind) {
            return Err(P2pPolicyError::TransportNotAllowed {
                transport: format!("{kind:?}"),
                reason: "transporte fora da ordem declarada".to_string(),
            });
        }
        Ok(kind)
    }

    /// Valida um endereço de discagem (dial remoto), exigindo autenticação criptográfica.
    pub fn validate_dial_addr(&self, addr: &Multiaddr) -> Result<TransportKind, P2pPolicyError> {
        self.validate_policy()?;
        let kind = Self::classify_multiaddr(addr)?;
        if matches!(kind, TransportKind::PlaintextRelay)
            || (matches!(kind, TransportKind::CircuitRelayAuthenticated)
                && !self.declared_order.contains(&kind))
        {
            return Err(P2pPolicyError::PlaintextRelayRejected {
                address: addr.to_string(),
            });
        }
        if self.require_peer_id_on_dial
            && !addr.iter().any(|proto| matches!(proto, Protocol::P2p(_)))
        {
            return Err(P2pPolicyError::UnauthenticatedTransport {
                address: addr.to_string(),
            });
        }
        if !self.declared_order.contains(&kind) {
            return Err(P2pPolicyError::TransportNotAllowed {
                transport: format!("{kind:?}"),
                reason: "transporte fora da ordem declarada".to_string(),
            });
        }
        Ok(kind)
    }

    /// Valida transição de transporte entre `active` e `candidate`, bloqueando downgrade silencioso.
    pub fn validate_transition(
        &self,
        active: TransportKind,
        candidate: TransportKind,
    ) -> Result<(), P2pPolicyError> {
        self.validate_policy()?;
        if candidate.is_forbidden() {
            return Err(P2pPolicyError::PlaintextRelayRejected {
                address: format!("{candidate:?}"),
            });
        }
        let active_rank = self
            .declared_order
            .iter()
            .position(|&k| k == active)
            .ok_or_else(|| P2pPolicyError::TransportNotAllowed {
                transport: format!("{active:?}"),
                reason: "transporte ativo fora da ordem declarada".to_string(),
            })?;
        let candidate_rank = self
            .declared_order
            .iter()
            .position(|&k| k == candidate)
            .ok_or_else(|| P2pPolicyError::TransportNotAllowed {
                transport: format!("{candidate:?}"),
                reason: "transporte candidato fora da ordem declarada".to_string(),
            })?;

        if candidate_rank > active_rank && !self.allow_silent_downgrade {
            return Err(P2pPolicyError::SilentTransportDowngrade {
                from: active,
                to: candidate,
            });
        }
        Ok(())
    }
}

impl Default for TransportDowngradePolicy {
    fn default() -> Self {
        Self::strict_default()
    }
}

/// Rota ativa de transporte browser-compatível no Domínio B (`I-05`, `P2P-AC09..AC12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ActiveTransportRoute {
    /// Conexão direta via QUIC + WebTransport com hash de certificado (`/certhash/...`).
    DirectWebTransport,
    /// Conexão direta via WebRTC (`libp2p-webrtc`, `/webrtc-direct/certhash/...`).
    DirectWebRtc,
    /// Conexão autenticada via `Circuit Relay v2` (`/p2p/<relay>/p2p-circuit/p2p/<destino>`).
    AuthenticatedCircuitRelayV2,
}

/// Alcançabilidade NAT observada via `AutoNAT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NatReachability {
    Unknown,
    Public,
    Private,
}

/// Modo explícito de NAT/relay registrado sem *spoofing*.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NatRelayMode {
    PublicDirect,
    PrivateRelayed { relay_peer: String },
    DirectUpgradedViaDcutr,
}

/// Registro auditável e anti-*spoofing* da rota ativa e do modo NAT/relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplicitNatRelayRecord {
    pub route: ActiveTransportRoute,
    pub nat_reachability: NatReachability,
    pub mode: NatRelayMode,
    pub observed_addr: String,
    pub relay_peer: Option<String>,
}

/// Erros fail-closed da política de transporte browser-compatível (`I-05`, `P2P-AC09..AC12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserTransportError {
    InvalidPolicy {
        reason: String,
    },
    PlaintextTransportRejected {
        address: String,
    },
    UnauthenticatedCircuitRelayRejected {
        address: String,
    },
    MissingCertificateHash {
        address: String,
    },
    SilentDowngradeRejected {
        from: ActiveTransportRoute,
        to: ActiveTransportRoute,
    },
    RouteNotAllowed {
        route: ActiveTransportRoute,
    },
    NatRelaySpoofingRejected {
        claimed_route: ActiveTransportRoute,
        observed_addr: String,
    },
    TransportNotSupported {
        address: String,
    },
}

impl fmt::Display for BrowserTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy { reason } => {
                write!(f, "política browser-compatível inválida (fail-closed): {reason}")
            }
            Self::PlaintextTransportRejected { address } => {
                write!(f, "transporte em plaintext rejeitado (fail-closed): {address}")
            }
            Self::UnauthenticatedCircuitRelayRejected { address } => write!(
                f,
                "Circuit Relay v2 sem autenticação mútua de PeerId rejeitado (fail-closed): {address}"
            ),
            Self::MissingCertificateHash { address } => write!(
                f,
                "hash de certificado (/certhash/...) obrigatório ausente (fail-closed): {address}"
            ),
            Self::SilentDowngradeRejected { from, to } => write!(
                f,
                "downgrade silencioso de transporte rejeitado (fail-closed): {from:?} -> {to:?}"
            ),
            Self::RouteNotAllowed { route } => write!(
                f,
                "rota de transporte fora da ordem declarada (fail-closed): {route:?}"
            ),
            Self::NatRelaySpoofingRejected {
                claimed_route,
                observed_addr,
            } => write!(
                f,
                "tentativa de spoofing de modo NAT/relay rejeitada (fail-closed): rota {claimed_route:?} incompatível com '{observed_addr}'"
            ),
            Self::TransportNotSupported { address } => {
                write!(f, "transporte browser-compatível não suportado: {address}")
            }
        }
    }
}

impl std::error::Error for BrowserTransportError {}

/// Contrato fail-closed de política de transporte browser-compatível (`I-05`, `P2P-AC09..AC12`).
pub trait BrowserTransportPolicy: Send + Sync {
    fn declared_fallback_order(&self) -> &[ActiveTransportRoute];
    fn allow_silent_downgrade(&self) -> bool;
    fn validate_policy(&self) -> Result<(), BrowserTransportError>;
    fn classify_multiaddr(
        &self,
        addr: &Multiaddr,
    ) -> Result<ActiveTransportRoute, BrowserTransportError>;
    fn validate_dial_addr(
        &self,
        addr: &Multiaddr,
    ) -> Result<ActiveTransportRoute, BrowserTransportError>;
    fn validate_route_transition(
        &self,
        current: ActiveTransportRoute,
        candidate: ActiveTransportRoute,
        explicit_fallback_authorized: bool,
    ) -> Result<(), BrowserTransportError>;
    fn verify_nat_relay_mode(
        &self,
        claimed_route: ActiveTransportRoute,
        observed_addr: &Multiaddr,
        nat_reachability: NatReachability,
        upgraded_via_dcutr: bool,
    ) -> Result<ExplicitNatRelayRecord, BrowserTransportError>;
}

/// Política padrão estrita browser-compatível:
/// `DirectWebTransport > DirectWebRtc > AuthenticatedCircuitRelayV2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictBrowserTransportPolicy {
    declared_order: Vec<ActiveTransportRoute>,
    allow_silent_downgrade: bool,
}

impl StrictBrowserTransportPolicy {
    pub fn strict_default() -> Self {
        Self {
            declared_order: vec![
                ActiveTransportRoute::DirectWebTransport,
                ActiveTransportRoute::DirectWebRtc,
                ActiveTransportRoute::AuthenticatedCircuitRelayV2,
            ],
            allow_silent_downgrade: false,
        }
    }

    pub fn extract_relay_peer(addr: &Multiaddr) -> Option<PeerId> {
        let mut last_peer: Option<PeerId> = None;
        for proto in addr.iter() {
            match proto {
                Protocol::P2p(peer) => last_peer = Some(peer),
                Protocol::P2pCircuit => return last_peer,
                _ => {}
            }
        }
        None
    }
}

impl Default for StrictBrowserTransportPolicy {
    fn default() -> Self {
        Self::strict_default()
    }
}

impl BrowserTransportPolicy for StrictBrowserTransportPolicy {
    fn declared_fallback_order(&self) -> &[ActiveTransportRoute] {
        &self.declared_order
    }

    fn allow_silent_downgrade(&self) -> bool {
        self.allow_silent_downgrade
    }

    fn validate_policy(&self) -> Result<(), BrowserTransportError> {
        if self.declared_order.is_empty() {
            return Err(BrowserTransportError::InvalidPolicy {
                reason: "ordem declarada não pode ser vazia".to_string(),
            });
        }
        if self.allow_silent_downgrade {
            return Err(BrowserTransportError::InvalidPolicy {
                reason: "downgrade silencioso não pode ser habilitado".to_string(),
            });
        }
        let mut seen = HashSet::new();
        for &route in &self.declared_order {
            if !seen.insert(route) {
                return Err(BrowserTransportError::InvalidPolicy {
                    reason: format!("rota duplicada na ordem declarada: {route:?}"),
                });
            }
        }
        Ok(())
    }

    fn classify_multiaddr(
        &self,
        addr: &Multiaddr,
    ) -> Result<ActiveTransportRoute, BrowserTransportError> {
        self.validate_policy()?;

        if addr
            .iter()
            .any(|p| matches!(p, Protocol::Ws(_) | Protocol::Http))
        {
            return Err(BrowserTransportError::PlaintextTransportRejected {
                address: addr.to_string(),
            });
        }

        let mut seen_circuit = false;
        let mut relay_peer = false;
        let mut target_peer = false;
        let mut has_quic = false;
        let mut has_wt = false;
        let mut has_webrtc_direct = false;
        let mut has_certhash = false;

        for proto in addr.iter() {
            match proto {
                Protocol::P2p(_) if !seen_circuit => relay_peer = true,
                Protocol::P2pCircuit => seen_circuit = true,
                Protocol::P2p(_) if seen_circuit => target_peer = true,
                Protocol::QuicV1 => has_quic = true,
                Protocol::WebTransport => has_wt = true,
                Protocol::WebRTCDirect => has_webrtc_direct = true,
                Protocol::Certhash(_) => has_certhash = true,
                _ => {}
            }
        }

        if seen_circuit {
            if relay_peer && target_peer {
                return Ok(ActiveTransportRoute::AuthenticatedCircuitRelayV2);
            }
            return Err(BrowserTransportError::UnauthenticatedCircuitRelayRejected {
                address: addr.to_string(),
            });
        }
        if has_wt {
            if !has_quic {
                return Err(BrowserTransportError::TransportNotSupported {
                    address: addr.to_string(),
                });
            }
            if !has_certhash {
                return Err(BrowserTransportError::MissingCertificateHash {
                    address: addr.to_string(),
                });
            }
            return Ok(ActiveTransportRoute::DirectWebTransport);
        }
        if has_webrtc_direct {
            if !has_certhash {
                return Err(BrowserTransportError::MissingCertificateHash {
                    address: addr.to_string(),
                });
            }
            return Ok(ActiveTransportRoute::DirectWebRtc);
        }
        Err(BrowserTransportError::TransportNotSupported {
            address: addr.to_string(),
        })
    }

    fn validate_dial_addr(
        &self,
        addr: &Multiaddr,
    ) -> Result<ActiveTransportRoute, BrowserTransportError> {
        let route = self.classify_multiaddr(addr)?;
        if !self.declared_order.contains(&route) {
            return Err(BrowserTransportError::RouteNotAllowed { route });
        }
        Ok(route)
    }

    fn validate_route_transition(
        &self,
        current: ActiveTransportRoute,
        candidate: ActiveTransportRoute,
        explicit_fallback_authorized: bool,
    ) -> Result<(), BrowserTransportError> {
        self.validate_policy()?;
        let current_rank = self
            .declared_order
            .iter()
            .position(|&r| r == current)
            .ok_or(BrowserTransportError::RouteNotAllowed { route: current })?;
        let candidate_rank = self
            .declared_order
            .iter()
            .position(|&r| r == candidate)
            .ok_or(BrowserTransportError::RouteNotAllowed { route: candidate })?;

        if candidate_rank > current_rank && !explicit_fallback_authorized {
            return Err(BrowserTransportError::SilentDowngradeRejected {
                from: current,
                to: candidate,
            });
        }
        Ok(())
    }

    fn verify_nat_relay_mode(
        &self,
        claimed_route: ActiveTransportRoute,
        observed_addr: &Multiaddr,
        nat_reachability: NatReachability,
        upgraded_via_dcutr: bool,
    ) -> Result<ExplicitNatRelayRecord, BrowserTransportError> {
        let observed_route = self.validate_dial_addr(observed_addr)?;
        if claimed_route != observed_route {
            return Err(BrowserTransportError::NatRelaySpoofingRejected {
                claimed_route,
                observed_addr: observed_addr.to_string(),
            });
        }

        let relay_peer = Self::extract_relay_peer(observed_addr).map(|peer| peer.to_string());
        let mode = match observed_route {
            ActiveTransportRoute::AuthenticatedCircuitRelayV2 => {
                let Some(relay) = relay_peer.clone() else {
                    return Err(BrowserTransportError::UnauthenticatedCircuitRelayRejected {
                        address: observed_addr.to_string(),
                    });
                };
                NatRelayMode::PrivateRelayed { relay_peer: relay }
            }
            ActiveTransportRoute::DirectWebTransport | ActiveTransportRoute::DirectWebRtc => {
                if relay_peer.is_some() {
                    return Err(BrowserTransportError::NatRelaySpoofingRejected {
                        claimed_route,
                        observed_addr: observed_addr.to_string(),
                    });
                }
                match nat_reachability {
                    NatReachability::Private if upgraded_via_dcutr => {
                        NatRelayMode::DirectUpgradedViaDcutr
                    }
                    NatReachability::Private => {
                        return Err(BrowserTransportError::NatRelaySpoofingRejected {
                            claimed_route,
                            observed_addr: observed_addr.to_string(),
                        });
                    }
                    NatReachability::Public | NatReachability::Unknown => {
                        NatRelayMode::PublicDirect
                    }
                }
            }
        };

        Ok(ExplicitNatRelayRecord {
            route: observed_route,
            nat_reachability,
            mode,
            observed_addr: observed_addr.to_string(),
            relay_peer,
        })
    }
}

/// Entrada individual de semente assinada por uma autoridade independente no manifesto de bootstrap.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapSeed {
    pub authority_id: String,
    pub peer_id: String,
    pub address: String,
    pub authority_public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

impl BootstrapSeed {
    /// Serialização canônica determinística usada na assinatura/verificação da semente.
    pub fn canonical_bytes(authority_id: &str, peer_id: &PeerId, address: &Multiaddr) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"arkhe-p2p-bootstrap-seed-v1|");
        out.extend_from_slice(authority_id.as_bytes());
        out.push(b'|');
        out.extend_from_slice(peer_id.to_base58().as_bytes());
        out.push(b'|');
        out.extend_from_slice(address.to_string().as_bytes());
        out
    }

    /// Constrói e assina uma semente com a identidade da autoridade fornecida.
    pub fn sign_with(
        authority_id: impl Into<String>,
        peer_id: PeerId,
        address: Multiaddr,
        authority: &Identity,
    ) -> Result<Self, P2pPolicyError> {
        let authority_id = authority_id.into();
        let canonical = Self::canonical_bytes(&authority_id, &peer_id, &address);
        let signature =
            authority
                .sign(&canonical)
                .map_err(|_| P2pPolicyError::InvalidBootstrapSignature {
                    authority_id: authority_id.clone(),
                })?;
        let authority_public_key = authority.keypair().public().encode_protobuf();
        Ok(Self {
            authority_id,
            peer_id: peer_id.to_base58(),
            address: address.to_string(),
            authority_public_key,
            signature,
        })
    }

    /// Converte e valida `peer_id` e `address` tipados da semente.
    pub fn parse_endpoint(&self) -> Result<(PeerId, Multiaddr), P2pPolicyError> {
        let peer_id: PeerId =
            self.peer_id
                .parse()
                .map_err(|e| P2pPolicyError::InvalidBootstrapAddress {
                    address: self.peer_id.clone(),
                    reason: format!("PeerId inválido: {e}"),
                })?;
        let address: Multiaddr =
            self.address
                .parse()
                .map_err(|e| P2pPolicyError::InvalidBootstrapAddress {
                    address: self.address.clone(),
                    reason: format!("Multiaddr inválido: {e}"),
                })?;
        Ok((peer_id, address))
    }
}

/// Manifesto de bootstrap multi-autoridade assinado (`>= 3` sementes independentes).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapManifest {
    pub manifest_version: u32,
    pub seeds: Vec<BootstrapSeed>,
}

impl BootstrapManifest {
    pub fn new(manifest_version: u32, seeds: Vec<BootstrapSeed>) -> Self {
        Self {
            manifest_version,
            seeds,
        }
    }

    /// Valida o manifesto de forma fail-closed contra as autoridades confiáveis e a política de transporte.
    pub fn validate(
        &self,
        trusted_authorities: &[PublicKey],
        transport_policy: &TransportDowngradePolicy,
    ) -> Result<Vec<(PeerId, Multiaddr)>, P2pPolicyError> {
        transport_policy.validate_policy()?;

        if self.seeds.len() < MIN_BOOTSTRAP_SEEDS {
            return Err(P2pPolicyError::InsufficientBootstrapSeeds {
                found: self.seeds.len(),
                minimum: MIN_BOOTSTRAP_SEEDS,
            });
        }

        let trusted_set: HashSet<Vec<u8>> = trusted_authorities
            .iter()
            .map(PublicKey::encode_protobuf)
            .collect();

        let mut seen_peers = HashSet::new();
        let mut seen_authorities = HashSet::new();
        let mut validated = Vec::with_capacity(self.seeds.len());

        for seed in &self.seeds {
            if seed.authority_id.trim().is_empty() {
                return Err(P2pPolicyError::UntrustedBootstrapAuthority {
                    authority_id: seed.authority_id.clone(),
                });
            }
            if !seen_authorities.insert(seed.authority_id.clone()) {
                return Err(P2pPolicyError::DuplicateBootstrapAuthority {
                    authority_id: seed.authority_id.clone(),
                });
            }
            if !trusted_set.contains(&seed.authority_public_key) {
                return Err(P2pPolicyError::UntrustedBootstrapAuthority {
                    authority_id: seed.authority_id.clone(),
                });
            }

            let authority_key = PublicKey::try_decode_protobuf(&seed.authority_public_key)
                .map_err(|_| P2pPolicyError::UntrustedBootstrapAuthority {
                    authority_id: seed.authority_id.clone(),
                })?;

            let (peer_id, address) = seed.parse_endpoint()?;
            if !seen_peers.insert(peer_id) {
                return Err(P2pPolicyError::DuplicateBootstrapSeed {
                    peer_id: peer_id.to_base58(),
                });
            }

            // Cada endereço de semente precisa obedecer à política anti-downgrade.
            let mut dial_check = address.clone();
            if !dial_check
                .iter()
                .any(|proto| matches!(proto, Protocol::P2p(_)))
            {
                dial_check.push(Protocol::P2p(peer_id));
            }
            transport_policy
                .validate_dial_addr(&dial_check)
                .map_err(|err| P2pPolicyError::InvalidBootstrapAddress {
                    address: address.to_string(),
                    reason: err.to_string(),
                })?;

            let canonical = BootstrapSeed::canonical_bytes(&seed.authority_id, &peer_id, &address);
            if !authority_key.verify(&canonical, &seed.signature) {
                return Err(P2pPolicyError::InvalidBootstrapSignature {
                    authority_id: seed.authority_id.clone(),
                });
            }

            validated.push((peer_id, address));
        }

        Ok(validated)
    }
}

/// Estágio de confiança do peer na malha (isolamento de staging e quarentena).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerStage {
    Staging,
    Verified,
    Quarantined,
}

/// Política de *peer scoring* e rate-limit aplicada ao GossipSub e ao portão de peers.
#[derive(Debug, Clone, PartialEq)]
pub struct PeerScorePolicy {
    pub initial_staging_score: f64,
    pub verified_base_score: f64,
    pub invalid_message_penalty: f64,
    pub rate_limit_penalty: f64,
    pub gossip_threshold: f64,
    pub publish_threshold: f64,
    pub quarantine_threshold: f64,
    pub max_messages_per_window: u32,
    pub rate_window: Duration,
}

impl PeerScorePolicy {
    /// Gera `PeerScoreParams` e `PeerScoreThresholds` reais para `libp2p::gossipsub::Behaviour::with_peer_score`.
    pub fn to_gossipsub_params(&self) -> (PeerScoreParams, PeerScoreThresholds) {
        let params = PeerScoreParams {
            app_specific_weight: 1.0,
            behaviour_penalty_weight: -10.0,
            ..PeerScoreParams::default()
        };
        let thresholds = PeerScoreThresholds {
            gossip_threshold: self.gossip_threshold,
            publish_threshold: self.publish_threshold,
            graylist_threshold: self.quarantine_threshold,
            accept_px_threshold: 0.0,
            opportunistic_graft_threshold: 0.0,
        };
        (params, thresholds)
    }
}

impl Default for PeerScorePolicy {
    fn default() -> Self {
        Self {
            initial_staging_score: -5.0,
            verified_base_score: 10.0,
            invalid_message_penalty: -8.0,
            rate_limit_penalty: -12.0,
            gossip_threshold: -10.0,
            publish_threshold: -15.0,
            quarantine_threshold: -20.0,
            max_messages_per_window: 100,
            rate_window: Duration::from_secs(10),
        }
    }
}

/// Contrato de portão de verificação, quarentena/staging e rate-limit de peers.
pub trait PeerVerificationGate: Send + Sync {
    fn stage(&self, peer_id: &PeerId) -> PeerStage;
    fn register_staging(&mut self, peer_id: PeerId);
    fn promote_verified(
        &mut self,
        peer_id: PeerId,
        public_key: PublicKey,
    ) -> Result<(), P2pPolicyError>;
    fn quarantine(&mut self, peer_id: PeerId);
    fn authorize_work_message(
        &mut self,
        peer_id: &PeerId,
        topic: &str,
        now: Instant,
    ) -> Result<(), P2pPolicyError>;
    fn authorize_dht_write(&self, peer_id: &PeerId) -> Result<(), P2pPolicyError>;
    fn penalize(&mut self, peer_id: &PeerId, delta: f64) -> PeerStage;
    fn score(&self, peer_id: &PeerId) -> f64;
    fn verified_public_key(&self, peer_id: &PeerId) -> Option<&PublicKey>;
}

#[derive(Debug, Clone)]
struct PeerEntry {
    stage: PeerStage,
    score: f64,
    public_key: Option<PublicKey>,
    recent_messages: VecDeque<Instant>,
}

/// Implementação padrão fail-closed de `PeerVerificationGate`.
#[derive(Debug, Clone)]
pub struct StagingPeerGate {
    policy: PeerScorePolicy,
    peers: HashMap<PeerId, PeerEntry>,
}

impl StagingPeerGate {
    pub fn new(policy: PeerScorePolicy) -> Self {
        Self {
            policy,
            peers: HashMap::new(),
        }
    }

    pub fn policy(&self) -> &PeerScorePolicy {
        &self.policy
    }

    fn is_staging_topic(topic: &str) -> bool {
        topic.starts_with(STAGING_TOPIC_PREFIX)
    }
}

impl Default for StagingPeerGate {
    fn default() -> Self {
        Self::new(PeerScorePolicy::default())
    }
}

impl PeerVerificationGate for StagingPeerGate {
    fn stage(&self, peer_id: &PeerId) -> PeerStage {
        self.peers
            .get(peer_id)
            .map(|entry| entry.stage)
            .unwrap_or(PeerStage::Staging)
    }

    fn register_staging(&mut self, peer_id: PeerId) {
        self.peers.entry(peer_id).or_insert_with(|| PeerEntry {
            stage: PeerStage::Staging,
            score: self.policy.initial_staging_score,
            public_key: None,
            recent_messages: VecDeque::new(),
        });
    }

    fn promote_verified(
        &mut self,
        peer_id: PeerId,
        public_key: PublicKey,
    ) -> Result<(), P2pPolicyError> {
        let derived = public_key.to_peer_id();
        if derived != peer_id {
            return Err(P2pPolicyError::PeerIdentityMismatch {
                expected: peer_id.to_base58(),
                derived: derived.to_base58(),
            });
        }
        if let Some(existing) = self.peers.get(&peer_id) {
            if existing.stage == PeerStage::Quarantined {
                return Err(P2pPolicyError::PeerQuarantined {
                    peer_id: peer_id.to_base58(),
                    score: existing.score,
                });
            }
        }
        self.peers.insert(
            peer_id,
            PeerEntry {
                stage: PeerStage::Verified,
                score: self.policy.verified_base_score,
                public_key: Some(public_key),
                recent_messages: VecDeque::new(),
            },
        );
        Ok(())
    }

    fn quarantine(&mut self, peer_id: PeerId) {
        let entry = self.peers.entry(peer_id).or_insert_with(|| PeerEntry {
            stage: PeerStage::Quarantined,
            score: self.policy.quarantine_threshold - 1.0,
            public_key: None,
            recent_messages: VecDeque::new(),
        });
        entry.stage = PeerStage::Quarantined;
        if entry.score > self.policy.quarantine_threshold {
            entry.score = self.policy.quarantine_threshold - 1.0;
        }
    }

    fn authorize_work_message(
        &mut self,
        peer_id: &PeerId,
        topic: &str,
        now: Instant,
    ) -> Result<(), P2pPolicyError> {
        let entry = self.peers.entry(*peer_id).or_insert_with(|| PeerEntry {
            stage: PeerStage::Staging,
            score: self.policy.initial_staging_score,
            public_key: None,
            recent_messages: VecDeque::new(),
        });

        match entry.stage {
            PeerStage::Quarantined => {
                return Err(P2pPolicyError::PeerQuarantined {
                    peer_id: peer_id.to_base58(),
                    score: entry.score,
                });
            }
            PeerStage::Staging => {
                if Self::is_staging_topic(topic) {
                    return Ok(());
                }
                entry.score += self.policy.invalid_message_penalty;
                if entry.score <= self.policy.quarantine_threshold {
                    entry.stage = PeerStage::Quarantined;
                }
                return Err(P2pPolicyError::PeerNotVerified {
                    peer_id: peer_id.to_base58(),
                    stage: entry.stage,
                });
            }
            PeerStage::Verified => {}
        }

        // Janela deslizante de rate-limit para peers verificados.
        let window = self.policy.rate_window;
        while let Some(&front) = entry.recent_messages.front() {
            if now.saturating_duration_since(front) > window {
                entry.recent_messages.pop_front();
            } else {
                break;
            }
        }

        if entry.recent_messages.len() >= self.policy.max_messages_per_window as usize {
            entry.score += self.policy.rate_limit_penalty;
            if entry.score <= self.policy.quarantine_threshold {
                entry.stage = PeerStage::Quarantined;
            }
            return Err(P2pPolicyError::RateLimitExceeded {
                peer_id: peer_id.to_base58(),
                max_per_window: self.policy.max_messages_per_window,
            });
        }

        entry.recent_messages.push_back(now);
        Ok(())
    }

    fn authorize_dht_write(&self, peer_id: &PeerId) -> Result<(), P2pPolicyError> {
        let Some(entry) = self.peers.get(peer_id) else {
            return Err(P2pPolicyError::PeerNotVerified {
                peer_id: peer_id.to_base58(),
                stage: PeerStage::Staging,
            });
        };
        match entry.stage {
            PeerStage::Verified => Ok(()),
            PeerStage::Staging => Err(P2pPolicyError::PeerNotVerified {
                peer_id: peer_id.to_base58(),
                stage: PeerStage::Staging,
            }),
            PeerStage::Quarantined => Err(P2pPolicyError::PeerQuarantined {
                peer_id: peer_id.to_base58(),
                score: entry.score,
            }),
        }
    }

    fn penalize(&mut self, peer_id: &PeerId, delta: f64) -> PeerStage {
        let penalty = if delta > 0.0 { -delta } else { delta };
        let entry = self.peers.entry(*peer_id).or_insert_with(|| PeerEntry {
            stage: PeerStage::Staging,
            score: self.policy.initial_staging_score,
            public_key: None,
            recent_messages: VecDeque::new(),
        });
        entry.score += penalty;
        if entry.score <= self.policy.quarantine_threshold {
            entry.stage = PeerStage::Quarantined;
        }
        entry.stage
    }

    fn score(&self, peer_id: &PeerId) -> f64 {
        self.peers
            .get(peer_id)
            .map(|entry| entry.score)
            .unwrap_or(self.policy.initial_staging_score)
    }

    fn verified_public_key(&self, peer_id: &PeerId) -> Option<&PublicKey> {
        self.peers
            .get(peer_id)
            .filter(|entry| entry.stage == PeerStage::Verified)
            .and_then(|entry| entry.public_key.as_ref())
    }
}
