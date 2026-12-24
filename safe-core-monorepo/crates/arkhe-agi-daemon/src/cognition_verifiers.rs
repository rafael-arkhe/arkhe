//! Adaptadores de verificação de segurança e dry-run atestado da Camada 1 (`cognition`).
//!
//! Centraliza as constantes de cache/concorrência e os verificadores fail-closed
//! (`PromptSafetyVerifier` e `AttestedDryRunVerifier`) re-exportados por
//! [`crate::cognition`] e pela raiz do crate.

use std::time::Duration;

/// TTL padrão do cache de vereditos de segurança (60 segundos).
pub const DEFAULT_SAFETY_CACHE_TTL: Duration = Duration::from_secs(60);
/// Capacidade máxima padrão do cache de vereditos de segurança (1024 entradas).
pub const DEFAULT_SAFETY_CACHE_MAX_ENTRIES: usize = 1024;
/// Concorrência máxima padrão para chamadas do classificador semântico em lote.
pub const DEFAULT_SAFETY_BATCH_CONCURRENCY: usize = 8;
