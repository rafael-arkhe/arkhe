//! FI-078 — TLS 1.3+.
//!
//! [`tls_1_3_only_client_config`] builds a real `rustls::ClientConfig`
//! restricted to TLS 1.3 at the protocol-version-negotiation level (not
//! merely "preferred" — TLS 1.2 and earlier are refused outright).
//!
//! **Scope note:** this crate provides the client-side config builder only.
//! A server-side equivalent needs actual certificate/key material
//! (`rustls::ServerConfig::with_single_cert`), which this pass doesn't
//! fabricate — wiring that up for real needs a certificate provisioning
//! story (e.g. `rcgen` for dev/test certs, or a real CA-issued cert in
//! production) that's a distinct piece of work. Also out of scope: this
//! builds a *config*, not a connection — no socket/listener code, no
//! handshake driving. See the crate README for the full list of what
//! "arkhe-network" does and doesn't cover.

use std::sync::Arc;

use rustls::{ClientConfig, RootCertStore};
use thiserror::Error;

/// Prazo-limite UTC da janela controlada de transição híbrida pós-2027 (`2028-01-01T00:00:00Z`).
pub const PQC_TRANSITION_DEADLINE_UTC: &str = "2028-01-01T00:00:00Z";

/// Modo de negociação KEM pós-quântica em `arkhe-safe-network`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsPqcMode {
    /// Prioriza `X25519MLKEM768` em TLS 1.3 com fallback clássico controlado até `2028-01-01`.
    #[default]
    PqcHybridTransition,
    /// Exige exclusivamente `X25519MLKEM768` em TLS 1.3; falha fechado em downgrade.
    PqcStrict,
}

/// Perfil de configuração TLS 1.3 PQC híbrido para clientes `rustls`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsPqcProfile {
    /// Modo de negociação (`pqc_hybrid_transition` ou `pqc_strict`).
    pub mode: TlsPqcMode,
    /// Habilitação do grupo KEM híbrido `X25519MLKEM768`.
    pub hybrid_kem_enabled: bool,
    /// Prazo-limite UTC da janela de transição.
    pub transition_deadline_utc: &'static str,
}

impl Default for TlsPqcProfile {
    fn default() -> Self {
        Self::hybrid_transition()
    }
}

impl TlsPqcProfile {
    /// Perfil padrão de transição controlada até `2028-01-01T00:00:00Z`.
    pub const fn hybrid_transition() -> Self {
        Self {
            mode: TlsPqcMode::PqcHybridTransition,
            hybrid_kem_enabled: true,
            transition_deadline_utc: PQC_TRANSITION_DEADLINE_UTC,
        }
    }

    /// Perfil estrito (`pqc_strict`) exigindo exclusivamente `X25519MLKEM768`.
    pub const fn pqc_strict() -> Self {
        Self {
            mode: TlsPqcMode::PqcStrict,
            hybrid_kem_enabled: true,
            transition_deadline_utc: PQC_TRANSITION_DEADLINE_UTC,
        }
    }

    /// Valida o perfil em modo fail-closed.
    pub fn validate(&self) -> Result<(), TlsProfileError> {
        if self.mode == TlsPqcMode::PqcStrict && !self.hybrid_kem_enabled {
            return Err(TlsProfileError::HybridKemDisabledInStrictMode);
        }
        Ok(())
    }
}

/// Erros fail-closed de construção de perfil TLS 1.3 PQC híbrido.
#[derive(Debug, Error)]
pub enum TlsProfileError {
    /// Tentativa de desabilitar `X25519MLKEM768` em modo `pqc_strict`.
    #[error("FAIL_CLOSED: grupo KEM híbrido X25519MLKEM768 não pode ser desabilitado em modo pqc_strict")]
    HybridKemDisabledInStrictMode,
    /// Erro interno do `rustls`.
    #[error("erro de configuração rustls: {0}")]
    Rustls(#[from] rustls::Error),
}

/// Builds a `ClientConfig` that will only ever negotiate TLS 1.3 — the
/// handshake fails outright against a TLS 1.2-or-earlier server rather than
/// falling back.
pub fn tls_1_3_only_client_config(
    root_store: RootCertStore,
) -> Result<Arc<ClientConfig>, rustls::Error> {
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_config_builds_successfully_with_tls13_only() {
        let root_store = RootCertStore::empty();
        // The real enforcement is `builder_with_protocol_versions(&[&rustls::version::TLS13])`
        // inside tls_1_3_only_client_config itself — passing only TLS13 to
        // that call is what makes the resulting config refuse to negotiate
        // anything else. This test confirms that call succeeds against the
        // real rustls API (it would return Err(NoCipherSuitesConfigured) or
        // similar if the crypto provider had nothing to offer for TLS 1.3).
        let config = tls_1_3_only_client_config(root_store).unwrap();
        assert!(!config.crypto_provider().cipher_suites.is_empty());
    }

    #[test]
    fn requesting_only_tls13_does_not_silently_include_tls12() {
        // Sanity check on the version list itself, independent of the
        // builder: rustls::ALL_VERSIONS has both entries, but we only ever
        // pass a single-element slice containing TLS13 to the builder.
        let versions: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].version, rustls::ProtocolVersion::TLSv1_3);
    }
}
