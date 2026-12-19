//! Implementação `no_std` do Teorema do No-Cloning no Kernel AQ2 (BLOCO 1195 — SASC-NO-CLONING-2026).
//!
//! Substitui o kernel C legado (`no_cloning.c`) com estado reentrante explícito
//! (`NoCloningState`), sem variáveis globais mutáveis e com reconstrução determinística única.

#![no_std]

#[cfg(test)]
extern crate std;

use core::fmt::{self, Write};

/// Tamanho do digest de estado (32 bytes).
pub const NO_CLONING_HASH_SIZE: usize = 32;
/// Capacidade máxima da tabela de estados únicos.
pub const NO_CLONING_MAX_STATES: usize = 1024;
/// Capacidade do histórico circular de operações.
pub const NO_CLONING_MAX_HISTORY: usize = 256;

/// Estado de handover registrado na tabela de unicidade.
#[derive(Debug, Clone, Copy, Default)]
pub struct HandoverState {
    pub hash: [u8; NO_CLONING_HASH_SIZE],
    pub phi_c: f32,
    pub phi_delta: f32,
    pub timestamp: u32,
    pub from_node: u16,
    pub to_node: u16,
    pub is_original: bool,
}

/// Entrada do histórico circular de operações.
#[derive(Debug, Clone, Copy, Default)]
pub struct HistoryEntry {
    /// `0 = ACCEPT`, `1 = RECONSTRUCT`.
    pub action: u8,
    pub hash_prefix: [u8; 8],
    pub timestamp: u32,
}

/// Estatísticas agregadas do módulo No-Cloning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoCloningStats {
    pub clone_attempts: u32,
    pub reconstruction_count: u32,
    pub accepted_count: u32,
    pub unique_states: u32,
}

/// Estado local reentrante do mecanismo No-Cloning.
#[derive(Debug, Clone)]
pub struct NoCloningState {
    pub states: [HandoverState; NO_CLONING_MAX_STATES],
    pub state_count: u32,
    pub clone_attempts: u32,
    pub reconstruction_count: u32,
    pub accepted_count: u32,
    pub history_ptr: u32,
    pub history: [HistoryEntry; NO_CLONING_MAX_HISTORY],
}

impl Default for NoCloningState {
    fn default() -> Self {
        Self::new()
    }
}

struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
    overflow: bool,
}

impl<'a> SliceWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            overflow: false,
        }
    }
}

impl Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if self.pos.saturating_add(bytes.len()) >= self.buf.len() {
            self.overflow = true;
            return Err(fmt::Error);
        }
        self.buf[self.pos..self.pos + bytes.len()].copy_from_slice(bytes);
        self.pos += bytes.len();
        Ok(())
    }
}

/// Função de hash determinística compatível com o contrato legado do kernel embarcado.
fn compute_digest(data: &[u8]) -> [u8; NO_CLONING_HASH_SIZE] {
    let mut out = [0u8; NO_CLONING_HASH_SIZE];
    for (i, &b) in data.iter().enumerate() {
        let idx = i % NO_CLONING_HASH_SIZE;
        out[idx] ^= b;
        out[idx] = out[idx].wrapping_add(((i * 7 + 13) & 0xFF) as u8);
    }
    out
}

fn compute_handover_hash(
    phi_c: f32,
    phi_delta: f32,
    timestamp: u32,
    from_node: u16,
    to_node: u16,
) -> [u8; NO_CLONING_HASH_SIZE] {
    let mut buffer = [0u8; 64];
    buffer[0..4].copy_from_slice(&phi_c.to_ne_bytes());
    buffer[4..8].copy_from_slice(&phi_delta.to_ne_bytes());
    buffer[8..12].copy_from_slice(&timestamp.to_ne_bytes());
    buffer[12..14].copy_from_slice(&from_node.to_ne_bytes());
    buffer[14..16].copy_from_slice(&to_node.to_ne_bytes());
    compute_digest(&buffer)
}

impl NoCloningState {
    /// Cria e inicializa um `NoCloningState` limpo.
    pub const fn new() -> Self {
        Self {
            states: [HandoverState {
                hash: [0u8; NO_CLONING_HASH_SIZE],
                phi_c: 0.0,
                phi_delta: 0.0,
                timestamp: 0,
                from_node: 0,
                to_node: 0,
                is_original: false,
            }; NO_CLONING_MAX_STATES],
            state_count: 0,
            clone_attempts: 0,
            reconstruction_count: 0,
            accepted_count: 0,
            history_ptr: 0,
            history: [HistoryEntry {
                action: 0,
                hash_prefix: [0u8; 8],
                timestamp: 0,
            }; NO_CLONING_MAX_HISTORY],
        }
    }

    fn find_hash(&self, hash: &[u8; NO_CLONING_HASH_SIZE]) -> Option<usize> {
        let count = (self.state_count as usize).min(NO_CLONING_MAX_STATES);
        self.states
            .iter()
            .take(count)
            .position(|st| &st.hash == hash)
    }

    fn add_state(&mut self, state: HandoverState) -> bool {
        let count = self.state_count as usize;
        if count >= NO_CLONING_MAX_STATES {
            return false;
        }
        self.states[count] = state;
        self.state_count += 1;
        true
    }

    fn log_operation(&mut self, action: u8, hash: &[u8; NO_CLONING_HASH_SIZE], timestamp: u32) {
        let ptr = (self.history_ptr as usize) % NO_CLONING_MAX_HISTORY;
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&hash[0..8]);
        self.history[ptr] = HistoryEntry {
            action,
            hash_prefix: prefix,
            timestamp,
        };
        self.history_ptr = self.history_ptr.wrapping_add(1);
    }

    /// Tenta processar um handover.
    ///
    /// Retorna `Ok(())` se o estado for novo e aceito, ou `Err((reconstructed_phi_c, reconstructed_phi_delta))`
    /// se um clone for detectado e reconstruído com perturbação determinística única.
    pub fn attempt_clone(
        &mut self,
        phi_c: f32,
        phi_delta: f32,
        timestamp: u32,
        from_node: u16,
        to_node: u16,
    ) -> Result<(), (f32, f32)> {
        let hash = compute_handover_hash(phi_c, phi_delta, timestamp, from_node, to_node);

        if self.find_hash(&hash).is_some() {
            self.clone_attempts = self.clone_attempts.saturating_add(1);
            let reconstructed = self.reconstruct(phi_c, phi_delta);
            self.log_operation(1, &hash, timestamp);
            return Err(reconstructed);
        }

        let new_state = HandoverState {
            hash,
            phi_c,
            phi_delta,
            timestamp,
            from_node,
            to_node,
            is_original: true,
        };
        self.add_state(new_state);
        self.accepted_count = self.accepted_count.saturating_add(1);
        self.log_operation(0, &hash, timestamp);
        Ok(())
    }

    /// Reconstrói um handover a partir do contexto com perturbação determinística crescente
    /// para garantir unicidade entre reconstruções sucessivas.
    pub fn reconstruct(&mut self, phi_c: f32, phi_delta: f32) -> (f32, f32) {
        self.reconstruction_count = self.reconstruction_count.saturating_add(1);
        let delta = 0.0001_f32 * (self.reconstruction_count as f32);
        (phi_c + delta, phi_delta + delta)
    }

    /// Retorna estatísticas consolidadas.
    pub fn get_stats(&self) -> NoCloningStats {
        NoCloningStats {
            clone_attempts: self.clone_attempts,
            reconstruction_count: self.reconstruction_count,
            accepted_count: self.accepted_count,
            unique_states: self.state_count,
        }
    }

    /// Verifica se o sistema está protegido (taxa de clone < 1%).
    pub fn is_protected(&self) -> bool {
        let total = self.clone_attempts.saturating_add(self.accepted_count);
        if total == 0 {
            return true;
        }
        let clone_rate = (self.clone_attempts as f32) / (total as f32);
        clone_rate < 0.01_f32
    }

    /// Exporta estatísticas em JSON para o Protocolo V3.0.
    pub fn export_to_protocol(&self, buffer: &mut [u8]) -> usize {
        if buffer.is_empty() {
            return 0;
        }
        let stats = self.get_stats();
        let total = stats.clone_attempts.saturating_add(stats.accepted_count);
        let clone_rate = if total > 0 {
            (stats.clone_attempts as f32) / (total as f32)
        } else {
            0.0_f32
        };
        let mut writer = SliceWriter::new(buffer);
        let res = write!(
            writer,
            "{{\"clone_attempts\": {}, \"reconstruction_count\": {}, \"accepted_count\": {}, \"unique_states\": {}, \"clone_rate\": {:.6}, \"protected\": {}}}",
            stats.clone_attempts,
            stats.reconstruction_count,
            stats.accepted_count,
            stats.unique_states,
            clone_rate,
            if self.is_protected() { "true" } else { "false" },
        );
        if res.is_err() || writer.overflow {
            buffer[0] = 0;
            return 0;
        }
        let written = writer.pos;
        buffer[written] = 0;
        written
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_init() {
        let nc = NoCloningState::new();
        assert_eq!(nc.state_count, 0);
        assert_eq!(nc.clone_attempts, 0);
        assert_eq!(nc.reconstruction_count, 0);
        assert_eq!(nc.accepted_count, 0);
    }

    #[test]
    fn test_accept_new_state() {
        let mut nc = NoCloningState::new();
        assert!(nc.attempt_clone(0.70, 1.00, 1000, 0, 1).is_ok());
        assert_eq!(nc.accepted_count, 1);
        assert_eq!(nc.state_count, 1);
    }

    #[test]
    fn test_block_clone() {
        let mut nc = NoCloningState::new();
        assert!(nc.attempt_clone(0.70, 1.00, 1000, 0, 1).is_ok());
        assert!(nc.attempt_clone(0.70, 1.00, 1000, 0, 1).is_err());
        assert_eq!(nc.clone_attempts, 1);
        assert_eq!(nc.reconstruction_count, 1);
    }

    #[test]
    fn test_reconstruction_uniqueness() {
        let mut nc = NoCloningState::new();
        assert!(nc.attempt_clone(0.70, 1.00, 1000, 0, 1).is_ok());
        let (rc1, rd1) = nc.attempt_clone(0.70, 1.00, 1000, 0, 1).unwrap_err();
        let (rc2, rd2) = nc.attempt_clone(0.70, 1.00, 1000, 0, 1).unwrap_err();
        assert!((rc1 != rc2) || (rd1 != rd2));
    }

    #[test]
    fn test_stats() {
        let mut nc = NoCloningState::new();
        for i in 0..10u32 {
            assert!(
                nc.attempt_clone(0.70 + (i as f32) * 0.01, 1.00, 1000 + i, 0, 1)
                    .is_ok()
            );
        }
        let stats = nc.get_stats();
        assert_eq!(stats.accepted_count, 10);
        assert_eq!(stats.unique_states, 10);
        assert_eq!(stats.clone_attempts, 0);
        assert!(nc.is_protected());

        let mut buf = [0u8; 256];
        assert!(nc.export_to_protocol(&mut buf) > 0);
    }
}
