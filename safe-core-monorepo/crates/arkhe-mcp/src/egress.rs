//! Contrato compartilhado de resolução DNS e validação de egresso fail-closed.
//!
//! Centraliza [`validate_egress_ip`] e [`SafeEgressResolver`] para reutilização
//! pelo `BrowserSandboxManager` (`arkhe-mcp`) e pelo `FetchUrlTool` (`arkhe-agi`),
//! prevenindo ataques SSRF e DNS rebinding para faixas privadas, CGNAT,
//! link-local, ULA, IPv4-mapped IPv6 e endpoints de metadados em nuvem.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

type LookupFn = Arc<dyn Fn(&str) -> Result<Vec<IpAddr>, String> + Send + Sync>;

fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.trim_end_matches('.').to_ascii_lowercase()
}

fn is_cloud_metadata_domain(normalized: &str) -> bool {
    matches!(
        normalized,
        "metadata.google.internal"
            | "metadata.goog"
            | "metadata"
            | "instance-data"
            | "metadata.azure.internal"
            | "metadata.azure.com"
            | "metadata.aws.internal"
    ) || normalized.ends_with(".metadata.google.internal")
        || normalized.ends_with(".metadata.goog")
}

fn validate_egress_ipv4(ip: Ipv4Addr) -> Result<(), String> {
    let [a, b, c, _d] = ip.octets();
    let reason = if a == 0 {
        Some("faixa não especificada 0.0.0.0/8")
    } else if ip.is_loopback() {
        Some("faixa loopback 127.0.0.0/8")
    } else if ip.is_private() {
        Some("faixa privada RFC 1918")
    } else if a == 100 && (b & 0b1100_0000) == 64 {
        Some("faixa CGNAT RFC 6598 (100.64.0.0/10)")
    } else if ip.is_link_local() {
        Some("faixa link-local/IMDS (169.254.0.0/16)")
    } else if a == 192 && b == 0 && c == 0 {
        Some("faixa reservada IETF (192.0.0.0/24)")
    } else if ip.is_documentation() {
        Some("faixa de documentação TEST-NET")
    } else if a == 198 && (b & 0xfe) == 18 {
        Some("faixa de benchmarking RFC 2544 (198.18.0.0/15)")
    } else if ip.is_multicast() {
        Some("faixa multicast (224.0.0.0/4)")
    } else if a >= 240 {
        Some("faixa reservada/broadcast (240.0.0.0/4)")
    } else {
        None
    };

    if let Some(cause) = reason {
        return Err(format!(
            "FAIL_CLOSED: IP de egresso `{ip}` bloqueado ({cause})"
        ));
    }
    Ok(())
}

fn validate_egress_ipv6(ip: Ipv6Addr) -> Result<(), String> {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return validate_egress_ipv4(v4)
            .map_err(|err| format!("FAIL_CLOSED: IPv4-mapped IPv6 `{ip}` bloqueado ({err})"));
    }

    let segments = ip.segments();
    // NAT64 well-known prefix 64:ff9b::/96 carrega um IPv4 embutido nos últimos 32 bits.
    if segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2..6] == [0, 0, 0, 0] {
        let embedded = Ipv4Addr::new(
            (segments[6] >> 8) as u8,
            (segments[6] & 0xff) as u8,
            (segments[7] >> 8) as u8,
            (segments[7] & 0xff) as u8,
        );
        return validate_egress_ipv4(embedded)
            .map_err(|err| format!("FAIL_CLOSED: NAT64 IPv6 `{ip}` bloqueado ({err})"));
    }

    let reason = if ip.is_unspecified() {
        Some("endereço não especificado ::")
    } else if ip.is_loopback() {
        Some("endereço loopback ::1")
    } else if segments[0..6] == [0, 0, 0, 0, 0, 0] {
        Some("endereço IPv4-compatible IPv6 legado (::/96)")
    } else if segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001 {
        Some("faixa NAT64 de uso local (64:ff9b:1::/48)")
    } else if (segments[0] & 0xfe00) == 0xfc00 {
        Some("faixa ULA / AWS IPv6 IMDS (fc00::/7)")
    } else if (segments[0] & 0xffc0) == 0xfe80 {
        Some("faixa link-local IPv6 (fe80::/10)")
    } else if (segments[0] & 0xffc0) == 0xfec0 {
        Some("faixa site-local IPv6 depreciada (fec0::/10)")
    } else if ip.is_multicast() {
        Some("faixa multicast IPv6 (ff00::/8)")
    } else if segments[0] == 0x2001 && segments[1] == 0x0db8 {
        Some("faixa de documentação IPv6 (2001:db8::/32)")
    } else if segments[0] == 0x0100 && segments[1..4] == [0, 0, 0] {
        Some("faixa discard-only IPv6 (100::/64)")
    } else {
        None
    };

    if let Some(cause) = reason {
        return Err(format!(
            "FAIL_CLOSED: IP de egresso `{ip}` bloqueado ({cause})"
        ));
    }
    Ok(())
}

/// Valida se um endereço IP é elegível para egresso público fail-closed.
///
/// Rejeita endereços privados (RFC 1918), CGNAT (RFC 6598), loopback,
/// link-local (incluindo IMDS `169.254.169.254`), ULA (incluindo AWS IPv6 IMDS
/// `fd00:ec2::254`), IPv4-mapped IPv6 (`::ffff:0:0/96`), não especificados,
/// multicast, broadcast, documentação e faixas reservadas.
pub fn validate_egress_ip(ip: IpAddr) -> Result<(), String> {
    match ip {
        IpAddr::V4(v4) => validate_egress_ipv4(v4),
        IpAddr::V6(v6) => validate_egress_ipv6(v6),
    }
}

/// Valida um hostname ou literal IP contra regras anti-SSRF em modo fail-closed.
pub fn validate_egress_host(host: &str) -> Result<(), String> {
    let normalized = normalize_host(host);
    if normalized.is_empty() {
        return Err("FAIL_CLOSED: host de egresso vazio".to_string());
    }
    if is_cloud_metadata_domain(&normalized) {
        return Err(format!(
            "FAIL_CLOSED: host `{host}` bloqueado pela proteção anti-SSRF"
        ));
    }
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        validate_egress_ip(ip)?;
    }
    Ok(())
}

/// Valida um hostname ou literal IP contra regras anti-SSRF permitindo apenas o
/// literal explícito de loopback IPv4 (`127.0.0.1`) quando cadastrado em
/// allowlist local de testes.
pub fn validate_egress_host_allow_loopback(host: &str) -> Result<(), String> {
    let normalized = normalize_host(host);
    if normalized.is_empty() {
        return Err("FAIL_CLOSED: host de egresso vazio".to_string());
    }
    if is_cloud_metadata_domain(&normalized) {
        return Err(format!(
            "FAIL_CLOSED: host `{host}` bloqueado pela proteção anti-SSRF"
        ));
    }
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        if ip != IpAddr::V4(Ipv4Addr::LOCALHOST) {
            validate_egress_ip(ip)?;
        }
    }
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
    ///
    /// Falha fechado se o hostname for de metadados, se a resolução falhar ou
    /// retornar vazia, ou se **qualquer** endereço retornado violar
    /// [`validate_egress_ip`].
    pub async fn resolve_host(&self, host: &str) -> Result<Vec<SocketAddr>, String> {
        validate_egress_host(host)?;

        let ips: Vec<IpAddr> = if let Some(lookup) = &self.custom_lookup {
            lookup(host)?
        } else {
            tokio::net::lookup_host((host, 0))
                .await
                .map_err(|err| format!("FAIL_CLOSED: falha ao resolver DNS para `{host}`: {err}"))?
                .map(|addr| addr.ip())
                .collect()
        };

        if ips.is_empty() {
            return Err(format!("FAIL_CLOSED: resolução DNS vazia para `{host}`"));
        }

        let mut validated = Vec::with_capacity(ips.len());
        for ip in ips {
            validate_egress_ip(ip)?;
            validated.push(SocketAddr::new(ip, 0));
        }
        Ok(validated)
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
