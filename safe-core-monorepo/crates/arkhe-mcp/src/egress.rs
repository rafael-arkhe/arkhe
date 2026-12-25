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
            | "instance-data.ec2.internal"
            | "metadata.azure.internal"
            | "metadata.azure.com"
            | "metadata.aws.internal"
    ) || normalized.ends_with(".metadata.google.internal")
        || normalized.ends_with(".metadata.goog")
}

fn validate_egress_ipv4(ip: Ipv4Addr, allow_loopback: bool) -> Result<(), String> {
    if ip.is_loopback() {
        return if allow_loopback {
            Ok(())
        } else {
            Err(format!(
                "FAIL_CLOSED: IP de egresso `{ip}` bloqueado (faixa loopback 127.0.0.0/8)"
            ))
        };
    }

    let [a, b, c, _d] = ip.octets();
    let reason = if a == 0 {
        Some("faixa não especificada 0.0.0.0/8")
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

fn validate_egress_ipv6(ip: Ipv6Addr, allow_loopback: bool) -> Result<(), String> {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return validate_egress_ipv4(v4, allow_loopback)
            .map_err(|err| format!("FAIL_CLOSED: IPv4-mapped IPv6 `{ip}` bloqueado ({err})"));
    }

    if ip.is_loopback() {
        return if allow_loopback {
            Ok(())
        } else {
            Err(format!(
                "FAIL_CLOSED: IP de egresso `{ip}` bloqueado (endereço loopback ::1)"
            ))
        };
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
        return validate_egress_ipv4(embedded, allow_loopback)
            .map_err(|err| format!("FAIL_CLOSED: NAT64 IPv6 `{ip}` bloqueado ({err})"));
    }

    let reason = if ip.is_unspecified() {
        Some("endereço não especificado ::")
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

/// Valida um endereço IP contra a política anti-SSRF permitindo loopback apenas
/// quando `allow_loopback == true` (uso explícito em testes locais).
pub fn validate_egress_ip_with_loopback(ip: IpAddr, allow_loopback: bool) -> Result<(), String> {
    match ip {
        IpAddr::V4(v4) => validate_egress_ipv4(v4, allow_loopback),
        IpAddr::V6(v6) => validate_egress_ipv6(v6, allow_loopback),
    }
}

/// Valida se um endereço IP é elegível para egresso público fail-closed.
///
/// Rejeita endereços privados (RFC 1918), CGNAT (RFC 6598), loopback,
/// link-local (incluindo IMDS `169.254.169.254`), ULA (incluindo AWS IPv6 IMDS
/// `fd00:ec2::254`), IPv4-mapped IPv6 (`::ffff:0:0/96`), não especificados,
/// multicast, broadcast, documentação e faixas reservadas.
pub fn validate_egress_ip(ip: IpAddr) -> Result<(), String> {
    validate_egress_ip_with_loopback(ip, false)
}

/// Valida um hostname ou literal IP contra regras anti-SSRF permitindo loopback
/// apenas quando `allow_loopback == true`.
pub fn validate_egress_host_with_loopback(host: &str, allow_loopback: bool) -> Result<(), String> {
    let normalized = normalize_host(host);
    if normalized.is_empty() {
        return Err("FAIL_CLOSED: host de egresso vazio".to_string());
    }
    if is_cloud_metadata_domain(&normalized) {
        return Err(format!(
            "FAIL_CLOSED: host `{host}` bloqueado pela proteção anti-SSRF"
        ));
    }
    if normalized == "localhost" || normalized.ends_with(".localhost") {
        return if allow_loopback {
            Ok(())
        } else {
            Err(format!(
                "FAIL_CLOSED: host loopback `{normalized}` bloqueado pela proteção anti-SSRF"
            ))
        };
    }
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        return validate_egress_ip_with_loopback(ip, allow_loopback);
    }
    if let Ok(parsed_host) = url::Host::parse(&normalized) {
        match parsed_host {
            url::Host::Ipv4(v4) => {
                return validate_egress_ip_with_loopback(IpAddr::V4(v4), allow_loopback);
            }
            url::Host::Ipv6(v6) => {
                return validate_egress_ip_with_loopback(IpAddr::V6(v6), allow_loopback);
            }
            url::Host::Domain(_) => {}
        }
    }
    Ok(())
}

/// Valida um hostname ou literal IP contra regras anti-SSRF em modo fail-closed.
pub fn validate_egress_host(host: &str) -> Result<(), String> {
    validate_egress_host_with_loopback(host, false)
}

/// Resolvedor DNS fail-closed para clientes `reqwest` que valida todos os IPs
/// resolvidos via [`validate_egress_ip`] antes de liberar a conexão TCP.
#[derive(Clone)]
pub struct SafeEgressResolver {
    custom_lookup: Option<LookupFn>,
    allow_loopback_for_tests: bool,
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
            .field("allow_loopback_for_tests", &self.allow_loopback_for_tests)
            .finish()
    }
}

impl SafeEgressResolver {
    /// Cria um resolvedor fail-closed que consulta o DNS do sistema operacional
    /// e valida todos os endereços retornados com [`validate_egress_ip`].
    pub fn new() -> Self {
        Self {
            custom_lookup: None,
            allow_loopback_for_tests: false,
        }
    }

    /// Cria um resolvedor fail-closed com controle explícito de loopback para testes locais.
    pub fn with_allow_loopback(allow_loopback_for_tests: bool) -> Self {
        Self {
            custom_lookup: None,
            allow_loopback_for_tests,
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
            allow_loopback_for_tests: false,
        }
    }

    /// Valida uma lista de `SocketAddr` resolvidos em modo fail-closed.
    ///
    /// Falha fechado se a lista estiver vazia ou se qualquer IP violar a política anti-SSRF.
    pub fn validate_resolved_addrs(
        &self,
        addrs: Vec<SocketAddr>,
    ) -> Result<Vec<SocketAddr>, String> {
        if addrs.is_empty() {
            return Err(
                "FAIL_CLOSED: resolução DNS não retornou nenhum endereço IP válido".to_string(),
            );
        }
        for addr in &addrs {
            validate_egress_ip_with_loopback(addr.ip(), self.allow_loopback_for_tests)?;
        }
        Ok(addrs)
    }

    /// Resolve `host` e valida todos os endereços resultantes em modo fail-closed.
    ///
    /// Falha fechado se o hostname for de metadados, se a resolução falhar ou
    /// retornar vazia, ou se **qualquer** endereço retornado violar
    /// [`validate_egress_ip`].
    pub async fn resolve_host(&self, host: &str) -> Result<Vec<SocketAddr>, String> {
        validate_egress_host_with_loopback(host, self.allow_loopback_for_tests)?;

        let addrs: Vec<SocketAddr> = if let Some(lookup) = &self.custom_lookup {
            lookup(host)?
                .into_iter()
                .map(|ip| SocketAddr::new(ip, 0))
                .collect()
        } else {
            tokio::net::lookup_host((host, 0))
                .await
                .map_err(|err| format!("FAIL_CLOSED: falha ao resolver DNS para `{host}`: {err}"))?
                .collect()
        };

        self.validate_resolved_addrs(addrs)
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
