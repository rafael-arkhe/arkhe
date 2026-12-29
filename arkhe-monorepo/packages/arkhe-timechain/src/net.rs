//! The P2P overlay and its UDP echo transport.
//!
//! Each node runs its **own** EvoField and shares an echo with its peers. The
//! [`Overlay`] models the peer graph; the UDP helpers exchange real
//! `postcard`-encoded versioned echoes over the wire.

use arkhe_mhd::{helicity, EvoField, PlasmaConfig};
use serde::{Deserialize, Serialize};

use crate::retro::{Dispersion, EchoSignal};

/// A peer identity — the network address of a node (a UDP `SocketAddr` fits).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PeerId(pub u64);

/// A network participant owning its own private EvoField.
pub struct Node {
    pub id: PeerId,
    pub field: EvoField,
    pub height: u64,
}

impl Node {
    /// Create a node with its own seeded phase field.
    pub fn new(id: u64, config: PlasmaConfig, seed: u64) -> Self {
        Self {
            id: PeerId(id),
            field: EvoField::with_noise(config, seed),
            height: 0,
        }
    }

    /// Evolve the node's field by `steps` explicit-Euler time steps.
    pub fn evolve_steps(&mut self, steps: usize, dt: f64) {
        for _ in 0..steps {
            self.field.advance(dt);
        }
        self.height += steps as u64;
    }

    /// The node's genuine topology invariant (the Chern–Simons helicity).
    pub fn helicity(&self, iterations: usize) -> f64 {
        helicity(
            (
                &self.field.omega_x,
                &self.field.omega_y,
                &self.field.omega_z,
            ),
            self.field.config.dx(),
            iterations,
        )
    }

    /// Emit a synthetic echo of the node's current topology.
    ///
    /// The echo phase is the wrapped helicity phase; the pattern is a trailing
    /// spectrum carried along the dispersion channel.
    pub fn emit_echo(&self, emitted_at: f64, wavenumber: f64, strength: f64) -> EchoSignal {
        let h = self.helicity(12);
        let phase = h.rem_euclid(std::f64::consts::TAU);
        EchoSignal::new(
            self.id.0,
            self.height,
            self.height,
            emitted_at,
            wavenumber,
            phase,
            h,
            strength,
            vec![strength, strength * 0.5, strength * 0.25],
        )
    }
}

/// An in-process peer topology that relays echoes between nodes.
pub struct Overlay {
    /// The shared dispersion relation.
    pub dispersion: Dispersion,
    /// Registered node identities.
    pub peers: Vec<PeerId>,
    /// Echoes received so far.
    echoes: Vec<EchoSignal>,
}

impl Overlay {
    /// An empty overlay bound to a `dispersion` relation.
    pub fn new(dispersion: Dispersion) -> Self {
        Self {
            dispersion,
            peers: Vec::new(),
            echoes: Vec::new(),
        }
    }

    /// Register a peer.
    pub fn register(&mut self, id: PeerId) {
        if !self.peers.contains(&id) {
            self.peers.push(id);
        }
    }

    /// Relay (gossip) one echo into the network store.
    pub fn relay(&mut self, echo: EchoSignal) {
        self.echoes.push(echo);
    }

    /// Everything received so far.
    pub fn echos(&self) -> &[EchoSignal] {
        &self.echoes
    }

    /// The subset of peers whose echo phase agrees with the network mean.
    pub fn coherent_peers(&self) -> Vec<PeerId> {
        if self.echoes.is_empty() {
            return Vec::new();
        }
        let mean = self.echoes.iter().map(|e| e.phase).sum::<f64>() / self.echoes.len() as f64;
        self.echoes
            .iter()
            .filter(|e| (e.phase - mean).cos() > 0.0)
            .map(|e| PeerId(e.node_id))
            .collect()
    }
}

/// Prefixo mágico do formato versionado de wire para [`EchoSignal`].
pub const ECHO_WIRE_MAGIC: [u8; 4] = *b"AKEC";

/// Versão atual do formato de wire para [`EchoSignal`].
pub const ECHO_WIRE_VERSION: u8 = 1;

const ECHO_WIRE_HEADER_LEN: usize = ECHO_WIRE_MAGIC.len() + 1;

/// Erros de codificação/decodificação de [`EchoSignal`] no transporte de rede.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EchoCodecError {
    /// Cabeçalho mágico ausente, truncado ou inválido.
    InvalidHeader,
    /// Versão do envelope de wire incompatível com o leitor atual.
    UnsupportedVersion { expected: u8, found: u8 },
    /// Falha ao desserializar o payload do eco (ou bytes excedentes).
    Decode(String),
}

impl std::fmt::Display for EchoCodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidHeader => write!(f, "cabeçalho de wire inválido para EchoSignal"),
            Self::UnsupportedVersion { expected, found } => write!(
                f,
                "versão de wire incompatível para EchoSignal: esperado v{expected}, recebido v{found}"
            ),
            Self::Decode(msg) => write!(f, "falha ao decodificar EchoSignal: {msg}"),
        }
    }
}

impl std::error::Error for EchoCodecError {}

/// Encode an echo for the wire with a versioned header (`ECHO_WIRE_MAGIC` + `ECHO_WIRE_VERSION`)
/// followed by `postcard`-encoded payload bytes.
pub fn encode_echo(echo: &EchoSignal) -> Vec<u8> {
    let payload = postcard::to_allocvec(echo).expect("an EchoSignal must be serialisable");
    let mut out = Vec::with_capacity(ECHO_WIRE_HEADER_LEN + payload.len());
    out.extend_from_slice(&ECHO_WIRE_MAGIC);
    out.push(ECHO_WIRE_VERSION);
    out.extend_from_slice(&payload);
    out
}

/// Decode a versioned wire echo, failing closed on invalid header, version mismatch,
/// malformed payload, or trailing bytes.
pub fn decode_echo(bytes: &[u8]) -> Result<EchoSignal, EchoCodecError> {
    if bytes.len() < ECHO_WIRE_HEADER_LEN || bytes[..4] != ECHO_WIRE_MAGIC {
        return Err(EchoCodecError::InvalidHeader);
    }
    let version = bytes[4];
    if version != ECHO_WIRE_VERSION {
        return Err(EchoCodecError::UnsupportedVersion {
            expected: ECHO_WIRE_VERSION,
            found: version,
        });
    }
    let (echo, rest) = postcard::take_from_bytes::<EchoSignal>(&bytes[ECHO_WIRE_HEADER_LEN..])
        .map_err(|e| EchoCodecError::Decode(e.to_string()))?;
    if !rest.is_empty() {
        return Err(EchoCodecError::Decode(format!(
            "trailing bytes after EchoSignal payload: {} byte(s)",
            rest.len()
        )));
    }
    Ok(echo)
}

/// Send a single encoded echo to a peer over UDP (best-effort).
pub async fn udp_send_echo(
    socket: &tokio::net::UdpSocket,
    peer: &std::net::SocketAddr,
    echo: &EchoSignal,
) -> std::io::Result<usize> {
    socket.send_to(&encode_echo(echo), *peer).await
}

/// Receive a single echo (and its origin) over UDP.
pub async fn udp_recv_echo(
    socket: &tokio::net::UdpSocket,
) -> std::io::Result<(EchoSignal, std::net::SocketAddr)> {
    let mut buf = [0u8; 4096];
    let (n, from) = socket.recv_from(&mut buf).await?;
    decode_echo(&buf[..n])
        .map(|e| (e, from))
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlay_echoes_form_a_coherent_network() {
        let mut overlay = Overlay::new(Dispersion::new(2.0, 4.0));
        let config = PlasmaConfig::new(10, 8, 1.0, 0.8, 1e-3).unwrap();
        let mut nodes: Vec<Node> = (0..5).map(|i| Node::new(i, config.clone(), i)).collect();
        for n in nodes.iter_mut() {
            n.evolve_steps(3, n.field.config.max_stable_dt() * 0.9);
            overlay.register(n.id);
        }
        for n in &nodes {
            overlay.relay(n.emit_echo(0.0, 8.0, 0.5));
        }
        assert_eq!(overlay.echos().len(), 5);
        assert_eq!(overlay.peers.len(), 5);
        assert!(overlay.coherent_peers().len() <= overlay.peers.len());
    }

    #[test]
    fn coherent_majority_reported() {
        // Deterministic phases: 4 share ~0, 1 is anti-phase.
        let mut overlay = Overlay::new(Dispersion::new(2.0, 4.0));
        for (id, phase) in [
            (1u64, 0.1),
            (2, 0.12),
            (3, 0.09),
            (4, 0.11),
            (5, std::f64::consts::PI),
        ] {
            let e = EchoSignal::new(id, 1, 1, 0.0, 4.0, phase, 0.2, 0.5, vec![]);
            overlay.register(PeerId(id));
            overlay.relay(e);
        }
        let coherent = overlay.coherent_peers();
        assert_eq!(coherent.len(), 4);
    }

    #[test]
    fn echo_wire_roundtrip_and_version_validation() {
        let echo = EchoSignal::new(
            42,
            10,
            9,
            1.25,
            6.5,
            0.75,
            -0.125,
            0.9,
            vec![0.9, 0.45, 0.225],
        );
        let encoded = encode_echo(&echo);
        assert_eq!(&encoded[..4], &ECHO_WIRE_MAGIC);
        assert_eq!(encoded[4], ECHO_WIRE_VERSION);

        let decoded = decode_echo(&encoded).expect("round-trip de EchoSignal deve ter sucesso");
        assert_eq!(decoded.node_id, echo.node_id);
        assert_eq!(decoded.height, echo.height);
        assert_eq!(decoded.origin_height, echo.origin_height);
        assert_eq!(decoded.emitted_at.to_bits(), echo.emitted_at.to_bits());
        assert_eq!(decoded.wavenumber.to_bits(), echo.wavenumber.to_bits());
        assert_eq!(decoded.phase.to_bits(), echo.phase.to_bits());
        assert_eq!(
            decoded.predicted_delta_h.to_bits(),
            echo.predicted_delta_h.to_bits()
        );
        assert_eq!(decoded.strength.to_bits(), echo.strength.to_bits());
        assert_eq!(decoded.pattern, echo.pattern);

        // Cabeçalho inválido ou truncado falha de forma fechada.
        assert_eq!(
            decode_echo(b"BAD").unwrap_err(),
            EchoCodecError::InvalidHeader
        );
        assert_eq!(
            decode_echo(b"XXXX\x01").unwrap_err(),
            EchoCodecError::InvalidHeader
        );

        // Versão incompatível falha de forma fechada.
        let mut wrong_version = encoded.clone();
        wrong_version[4] = ECHO_WIRE_VERSION + 1;
        assert_eq!(
            decode_echo(&wrong_version).unwrap_err(),
            EchoCodecError::UnsupportedVersion {
                expected: ECHO_WIRE_VERSION,
                found: ECHO_WIRE_VERSION + 1,
            }
        );

        // Bytes excedentes após o payload falham de forma fechada.
        let mut trailing = encoded;
        trailing.push(0xAA);
        assert!(matches!(
            decode_echo(&trailing),
            Err(EchoCodecError::Decode(_))
        ));
    }
}
