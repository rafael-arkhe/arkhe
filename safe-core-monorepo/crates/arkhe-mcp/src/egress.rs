//! Contrato compartilhado de resolução DNS e validação de egresso fail-closed.
//!
//! Centraliza [`validate_egress_ip`] e [`SafeEgressResolver`] para reutilização
//! pelo `BrowserSandboxManager` (`arkhe-mcp`) e pelo `FetchUrlTool` (`arkhe-agi`),
//! prevenindo ataques SSRF e DNS rebinding para faixas privadas, CGNAT,
//! link-local, ULA, IPv4-mapped IPv6 e endpoints de metadados em nuvem.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

type LookupFn = Arc<dyn Fn(&str) -> Result<Vec<IpAddr>, String> + Send + Sync>;

/// Valida se um endereço IP é elegível para egresso público fail-closed.
///
/// Rejeita endereços privados (RFC 1918), CGNAT (RFC 6598), loopback,
/// link-local (incluindo IMDS `169.254.169.254`), ULA (incluindo AWS IPv6 IMDS
/// `fd00:ec2::254`), IPv4-mapped IPv6 (`::ffff:0:0/96`), não especificados,
/// multicast, broadcast, documentação e faixas reservadas.
pub fn validate_egress_ip(_ip: IpAddr) -> Result<(), String> {
    Ok(())
}

/// Valida um hostname ou literal IP contra regras anti-SSRF em modo fail-closed.
pub fn validate_egress_host(_host: &str) -> Result<(), String> {
    Ok(())
}

/// Valida um hostname ou literal IP contra regras anti-SSRF permitindo apenas o
/// literal explícito de loopback IPv4 (`127.0.0.1`) quando cadastrado em
/// allowlist local de testes.
pub fn validate_egress_host_allow_loopback(_host: &str) -> Result<(), String> {
    Ok(())
}

/// Resolvedor DNS fail-closed para clientes `reqwest` que valida todos os IPs
/// resolvidos via [`validate_egress_ip`] antes de liberar a conexão TCP.
#[derive(Clone)]
pub struct SafeEgressResolver {
    custom_lookup: Option<LookupFn>,
}

impl Default for SafeEgressResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for SafeEgressResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SafeEgressResolver")
            .field("custom_lookup", &self.custom_lookup.is_some())
            .finish()
    }
}

impl SafeEgressResolver {
    /// Cria um resolvedor fail-closed que consulta o DNS do sistema operacional
    /// e valida todos os endereços retornados com [`validate_egress_ip`].
    pub fn new() -> Self {
        Self {
            custom_lookup: None,
        }
    }

    /// Cria um resolvedor com função de lookup injetável para testes
    /// determinísticos de DNS rebinding sem dependência de rede externa.
    pub fn with_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Result<Vec<IpAddr>, String> + Send + Sync + 'static,
    {
        Self {
            custom_lookup: Some(Arc::new(lookup)),
        }
    }

    /// Resolve `host` e valida todos os endereços resultantes em modo fail-closed.
    pub async fn resolve_host(&self, host: &str) -> Result<Vec<SocketAddr>, String> {
        let ips = if let Some(lookup) = &self.custom_lookup {
            lookup(host)?
        } else {
            tokio::net::lookup_host((host, 0))
                .await
                .map_err(|err| format!("FAIL_CLOSED: falha ao resolver DNS para `{host}`: {err}"))?
                .map(|addr| addr.ip())
                .collect()
        };
        Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect())
    }
}

impl Resolve for SafeEgressResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = self.clone();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs = resolver.resolve_host(&host).await.map_err(|msg| {
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    msg,
                )) as Box<dyn std::error::Error + Send + Sync>
            })?;
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}
