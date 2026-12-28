//! Política canônica de egresso HTTP fail-closed contra SSRF e DNS rebinding.
//!
//! Centraliza [`validate_outbound_ip`], [`validate_egress_ip`] e [`SafeEgressResolver`]
//! para compartilhamento entre todos os clientes HTTP do `safe-core-monorepo`
//! (`arkhe-mcp`, `arkhe-agi`, `arkhe-agi-daemon`, `arkhe-verify` e `arkhe-orcid`),
//! prevenindo ataques SSRF e DNS rebinding para faixas privadas RFC 1918, CGNAT,
//! loopback, link-local, ULA, IPv4-mapped IPv6, NAT64 e endpoints de metadados em nuvem.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

#[cfg(feature = "egress")]
use std::time::Duration;

#[cfg(feature = "egress")]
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

/// Retorna `true` se o hostname normalizado (minúsculo, sem ponto final) corresponde
/// a um endpoint conhecido de metadata de nuvem.
pub fn is_metadata_hostname(host_lower: &str) -> bool {
    let normalized = normalize_host(host_lower);
    matches!(
        normalized.as_str(),
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "metadata.azure.internal"
            | "metadata.azure.com"
            | "metadata.aws.internal"
    ) || normalized.ends_with(".metadata.google.internal")
        || normalized.ends_with(".metadata.goog")
}

/// Retorna `true` se o endereço IP é loopback (incluindo IPv4 mapeado em IPv6 `::ffff:127.0.0.0/104`).
pub fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| mapped.is_loopback())
        }
    }
}

/// Retorna `true` se `host` representa um destino de loopback (`localhost` ou literal IP de loopback).
pub fn is_loopback_host(host: &str) -> bool {
    let normalized = normalize_host(host);
    if normalized == "localhost" {
        return true;
    }
    normalized.parse::<IpAddr>().is_ok_and(is_loopback_ip)
}

fn validate_outbound_ipv4(ip: Ipv4Addr, allow_loopback: bool) -> Result<(), String> {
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

fn validate_outbound_ipv6(ip: Ipv6Addr, allow_loopback: bool) -> Result<(), String> {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return validate_outbound_ipv4(v4, allow_loopback)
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
        return validate_outbound_ipv4(embedded, allow_loopback)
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

/// Valida um endereço IP de saída contra SSRF (fail-closed).
///
/// Rejeita sempre (mesmo quando `allow_loopback == true`):
/// - endereços não especificados (`0.0.0.0/8`, `::`), broadcast e multicast;
/// - endereços link-local e metadata de nuvem (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`);
/// - redes privadas RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`),
///   CGNAT (`100.64.0.0/10`), faixas reservadas/documentação/benchmarking e IPv6 ULA (`fc00::/7`);
/// - equivalentes IPv4 mapeados em IPv6 (`::ffff:...`) e NAT64 (`64:ff9b::/96`).
///
/// Quando `allow_loopback == false` (modo estrito/produção), também rejeita loopback
/// (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`).
pub fn validate_outbound_ip(ip: IpAddr, allow_loopback: bool) -> Result<(), String> {
    match ip {
        IpAddr::V4(v4) => validate_outbound_ipv4(v4, allow_loopback),
        IpAddr::V6(v6) => validate_outbound_ipv6(v6, allow_loopback),
    }
}

/// Alias compatível para [`validate_outbound_ip`], permitindo loopback apenas
/// quando `allow_loopback == true` (uso explícito em testes locais).
pub fn validate_egress_ip_with_loopback(ip: IpAddr, allow_loopback: bool) -> Result<(), String> {
    validate_outbound_ip(ip, allow_loopback)
}

/// Valida se um endereço IP é elegível para egresso público fail-closed
/// (`allow_loopback = false`).
pub fn validate_egress_ip(ip: IpAddr) -> Result<(), String> {
    validate_outbound_ip(ip, false)
}

/// Valida um hostname ou literal IP contra regras anti-SSRF permitindo loopback
/// apenas quando `allow_loopback == true`.
pub fn validate_egress_host_with_loopback(host: &str, allow_loopback: bool) -> Result<(), String> {
    let normalized = normalize_host(host);
    if normalized.is_empty() {
        return Err("FAIL_CLOSED: host de egresso vazio".to_string());
    }
    if is_metadata_hostname(&normalized) {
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
        return validate_outbound_ip(ip, allow_loopback);
    }
    #[cfg(feature = "egress")]
    if let Ok(parsed_host) = url::Host::parse(&normalized) {
        match parsed_host {
            url::Host::Ipv4(v4) => {
                return validate_outbound_ip(IpAddr::V4(v4), allow_loopback);
            }
            url::Host::Ipv6(v6) => {
                return validate_outbound_ip(IpAddr::V6(v6), allow_loopback);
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

/// Resolvedor DNS fail-closed canônico para clientes `reqwest` no `safe-core-monorepo`.
///
/// Rejeita IPs privados, loopback (quando `allow_loopback == false`), CGNAT,
/// link-local, ULA, IPv4-mapped IPv6 e endereços de metadata no momento da resolução
/// DNS, mitigando ataques de SSRF e DNS rebinding.
#[derive(Clone)]
pub struct SafeEgressResolver {
    custom_lookup: Option<LookupFn>,
    allow_loopback: bool,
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
            .field("allow_loopback", &self.allow_loopback)
            .finish()
    }
}

impl SafeEgressResolver {
    /// Cria um resolvedor fail-closed estrito (`allow_loopback = false`) que consulta
    /// o DNS do sistema operacional e valida todos os endereços com [`validate_outbound_ip`].
    pub fn new() -> Self {
        Self {
            custom_lookup: None,
            allow_loopback: false,
        }
    }

    /// Cria um resolvedor fail-closed com controle explícito de loopback para dev/testes locais.
    pub fn with_allow_loopback(allow_loopback: bool) -> Self {
        Self {
            custom_lookup: None,
            allow_loopback,
        }
    }

    /// Cria um resolvedor com função de lookup injetável para testes determinísticos
    /// de DNS rebinding sem dependência de rede externa.
    pub fn with_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Result<Vec<IpAddr>, String> + Send + Sync + 'static,
    {
        Self {
            custom_lookup: Some(Arc::new(lookup)),
            allow_loopback: false,
        }
    }

    /// Indica se endereços de loopback locais são permitidos (apenas dev/teste).
    pub const fn allow_loopback(&self) -> bool {
        self.allow_loopback
    }

    /// Valida todos os `SocketAddr` retornados por resolução DNS em modo fail-closed.
    ///
    /// Rejeita a resposta inteira se a lista estiver vazia ou se qualquer endereço
    /// violar [`validate_outbound_ip`].
    pub fn validate_addrs(&self, addrs: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, String> {
        if addrs.is_empty() {
            return Err(
                "FAIL_CLOSED: resolução DNS não retornou nenhum endereço IP válido".to_string(),
            );
        }
        for addr in &addrs {
            validate_outbound_ip(addr.ip(), self.allow_loopback)?;
        }
        Ok(addrs)
    }

    /// Alias compatível para [`Self::validate_addrs`].
    pub fn validate_resolved_addrs(
        &self,
        addrs: Vec<SocketAddr>,
    ) -> Result<Vec<SocketAddr>, String> {
        self.validate_addrs(addrs)
    }

    /// Resolve `host` e valida todos os endereços resultantes em modo fail-closed.
    ///
    /// Falha fechado se o hostname for de metadados, se a resolução falhar ou
    /// retornar vazia, ou se **qualquer** endereço retornado violar
    /// [`validate_outbound_ip`].
    #[cfg(feature = "egress")]
    pub async fn resolve_host(&self, host: &str) -> Result<Vec<SocketAddr>, String> {
        validate_egress_host_with_loopback(host, self.allow_loopback)?;

        let addrs: Vec<SocketAddr> = if let Some(lookup) = &self.custom_lookup {
            lookup(host)?
                .into_iter()
                .map(|ip| SocketAddr::new(ip, 0))
                .collect()
        } else {
            let normalized = normalize_host(host);
            if let Ok(ip) = normalized.parse::<IpAddr>() {
                vec![SocketAddr::new(ip, 0)]
            } else {
                tokio::net::lookup_host((host, 0))
                    .await
                    .map_err(|err| {
                        format!("FAIL_CLOSED: falha ao resolver DNS para `{host}`: {err}")
                    })?
                    .collect()
            }
        };

        self.validate_addrs(addrs)
    }
}

#[cfg(feature = "egress")]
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

/// Constrói um [`reqwest::ClientBuilder`] endurecido para egresso HTTP fail-closed.
///
/// Aplica o contrato canônico de egresso:
/// - `.no_proxy()` para impedir bypass via variáveis de ambiente (`HTTP_PROXY`/`HTTPS_PROXY`);
/// - `reqwest::redirect::Policy::none()` para não seguir redirecionamentos automaticamente;
/// - `SafeEgressResolver::with_allow_loopback(allow_loopback)` para validação CIDR `O(k)`
///   e proteção contra SSRF e DNS rebinding no momento da conexão.
///
/// Os chamadores devem configurar timeouts explícitos (`connect_timeout` / `timeout`)
/// adequados ao seu contrato antes de chamar `.build()`.
#[cfg(feature = "egress")]
pub fn hardened_http_client_builder(allow_loopback: bool) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(SafeEgressResolver::with_allow_loopback(
            allow_loopback,
        )))
}

/// Constrói um [`reqwest::ClientBuilder`] endurecido para egresso HTTP fail-closed
/// já configurado com `timeout` explícito de requisição.
///
/// Delega integralmente a [`hardened_http_client_builder`], preservando `.no_proxy()`,
/// `reqwest::redirect::Policy::none()` e [`SafeEgressResolver`], e aplicando `.timeout(timeout)`
/// antes que o chamador adicione configurações complementares (como `.connect_timeout(...)`)
/// e invoque `.build()`.
#[cfg(feature = "egress")]
pub fn hardened_http_client_builder_with_timeout(
    timeout: Duration,
    allow_loopback: bool,
) -> reqwest::ClientBuilder {
    hardened_http_client_builder(allow_loopback).timeout(timeout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_outbound_ip_blocks_private_metadata_cgnat_ula_and_loopback() {
        for always_blocked in [
            "0.0.0.0",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.169.254",
            "192.0.0.1",
            "198.18.0.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd00:ec2::254",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "100::1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::10.0.0.1",
            "64:ff9b::169.254.169.254",
        ] {
            let ip: IpAddr = always_blocked.parse().expect("IP sintaticamente válido");
            assert!(
                validate_outbound_ip(ip, false).is_err(),
                "modo estrito deve rejeitar {always_blocked}"
            );
            assert!(
                validate_outbound_ip(ip, true).is_err(),
                "mesmo com allow_loopback=true deve rejeitar {always_blocked}"
            );
            assert!(
                validate_egress_ip(ip).is_err(),
                "validate_egress_ip deve rejeitar {always_blocked}"
            );
        }

        for loopback in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            let ip: IpAddr = loopback.parse().expect("IP loopback válido");
            assert!(is_loopback_ip(ip));
            assert!(
                validate_outbound_ip(ip, false).is_err(),
                "modo estrito deve rejeitar loopback {loopback}"
            );
            assert!(
                validate_outbound_ip(ip, true).is_ok(),
                "modo dev/teste deve permitir loopback {loopback}"
            );
        }

        assert!(validate_outbound_ip("93.184.216.34".parse().unwrap(), false).is_ok());
        assert!(
            validate_outbound_ip("2606:2800:220:1:248:1893:25c8:1946".parse().unwrap(), false)
                .is_ok()
        );
    }

    #[test]
    fn metadata_and_loopback_host_classifiers_enforced() {
        for meta in [
            "metadata",
            "metadata.google.internal",
            "metadata.google.internal.",
            "sub.metadata.google.internal",
            "metadata.goog",
            "instance-data",
            "instance-data.ec2.internal",
            "metadata.aws.internal",
            "metadata.azure.internal",
            "metadata.azure.com",
        ] {
            assert!(is_metadata_hostname(meta), "deve detectar metadata: {meta}");
            assert!(
                validate_egress_host_with_loopback(meta, true).is_err(),
                "metadata deve ser rejeitado mesmo com allow_loopback=true: {meta}"
            );
        }

        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("LOCALHOST."));
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("[::1]"));
        assert!(!is_loopback_host("localhost.evil.com"));
        assert!(!is_loopback_host("10.0.0.1"));
        assert!(!is_loopback_host("169.254.169.254"));
    }

    #[test]
    fn safe_egress_resolver_rejects_empty_and_mixed_rebinding_lists() {
        let resolver = SafeEgressResolver::new();
        assert!(!resolver.allow_loopback());
        assert!(resolver.validate_addrs(vec![]).is_err());
        assert!(resolver
            .validate_addrs(vec![
                "93.184.216.34:443".parse().unwrap(),
                "169.254.169.254:80".parse().unwrap(),
            ])
            .is_err());
        assert!(resolver
            .validate_addrs(vec![
                "93.184.216.34:443".parse().unwrap(),
                "10.0.0.1:80".parse().unwrap(),
            ])
            .is_err());
        assert!(resolver
            .validate_addrs(vec!["93.184.216.34:443".parse().unwrap()])
            .is_ok());

        let local_resolver = SafeEgressResolver::with_allow_loopback(true);
        assert!(local_resolver.allow_loopback());
        assert!(local_resolver
            .validate_addrs(vec!["127.0.0.1:8080".parse().unwrap()])
            .is_ok());
        assert!(local_resolver
            .validate_addrs(vec!["169.254.169.254:80".parse().unwrap()])
            .is_err());
    }

    #[cfg(feature = "egress")]
    #[tokio::test]
    async fn safe_egress_resolver_blocks_dns_rebinding_and_metadata_via_reqwest_trait() {
        let rebind = SafeEgressResolver::with_lookup(|host| match host {
            "imds.example" => Ok(vec!["169.254.169.254".parse().unwrap()]),
            "mixed.example" => Ok(vec![
                "93.184.216.34".parse().unwrap(),
                "10.0.0.5".parse().unwrap(),
            ]),
            "public.example" => Ok(vec!["93.184.216.34".parse().unwrap()]),
            _ => Ok(vec![]),
        });

        assert!(rebind.resolve_host("imds.example").await.is_err());
        assert!(rebind.resolve_host("mixed.example").await.is_err());
        assert!(rebind
            .resolve_host("metadata.google.internal")
            .await
            .is_err());
        assert!(rebind.resolve_host("empty.example").await.is_err());
        assert!(rebind.resolve_host("public.example").await.is_ok());

        let name: Name = "imds.example".parse().expect("hostname válido");
        assert!(rebind.resolve(name).await.is_err());

        let ok_name: Name = "public.example".parse().expect("hostname válido");
        let resolved: Vec<SocketAddr> = rebind
            .resolve(ok_name)
            .await
            .expect("IP público deve resolver")
            .collect();
        assert_eq!(resolved, vec!["93.184.216.34:0".parse().unwrap()]);
    }

    #[cfg(feature = "egress")]
    #[tokio::test]
    async fn hardened_http_client_builder_blocks_loopback_in_strict_mode() {
        let strict = hardened_http_client_builder(false)
            .timeout(std::time::Duration::from_secs(2))
            .build()
            .expect("hardened_http_client_builder(false) deve construir cliente válido");
        let err = strict
            .get("http://localhost:1/")
            .send()
            .await
            .expect_err("modo estrito deve bloquear loopback via SafeEgressResolver");
        assert!(
            err.is_connect() || err.is_request(),
            "esperado erro de conexão/requisição, obtido: {err:?}"
        );
    }

    #[cfg(feature = "egress")]
    #[tokio::test]
    async fn hardened_http_client_builder_ignores_env_proxy_and_blocks_loopback() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct ProxyEnvGuard {
            saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
        }

        impl ProxyEnvGuard {
            fn set(proxy_url: &str) -> Self {
                let vars = [
                    "HTTP_PROXY",
                    "http_proxy",
                    "HTTPS_PROXY",
                    "https_proxy",
                    "ALL_PROXY",
                    "all_proxy",
                    "NO_PROXY",
                    "no_proxy",
                ];
                let saved = vars
                    .iter()
                    .map(|&k| (k, std::env::var_os(k)))
                    .collect::<Vec<_>>();
                for k in [
                    "HTTP_PROXY",
                    "http_proxy",
                    "HTTPS_PROXY",
                    "https_proxy",
                    "ALL_PROXY",
                    "all_proxy",
                ] {
                    std::env::set_var(k, proxy_url);
                }
                std::env::remove_var("NO_PROXY");
                std::env::remove_var("no_proxy");
                Self { saved }
            }
        }

        impl Drop for ProxyEnvGuard {
            fn drop(&mut self) {
                for (k, v) in &self.saved {
                    match v {
                        Some(val) => std::env::set_var(k, val),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy sentinela");
        listener
            .set_nonblocking(true)
            .expect("nonblocking proxy sentinela");
        let proxy_addr = listener.local_addr().expect("local_addr proxy sentinela");
        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let hits_clone = Arc::clone(&proxy_hits);
        let stop_clone = Arc::clone(&stop);

        let proxy_thread = std::thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        hits_clone.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        let mut buf = [0u8; 1024];
                        let _ = stream.read(&mut buf);
                        let resp =
                            "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nproxied";
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let _env_guard = ProxyEnvGuard::set(&format!("http://{proxy_addr}"));

        let strict = hardened_http_client_builder_with_timeout(Duration::from_secs(2), false)
            .build()
            .expect("hardened_http_client_builder_with_timeout deve construir cliente válido");
        let err = strict
            .get("http://localhost:1/")
            .send()
            .await
            .expect_err("modo estrito deve ignorar HTTP_PROXY e bloquear loopback");

        stop.store(true, Ordering::Relaxed);
        let _ = proxy_thread.join();

        assert!(
            err.is_connect() || err.is_request(),
            "esperado erro de conexão/requisição, obtido: {err:?}"
        );
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "cliente endurecido não deve rotear requisições pelo HTTP_PROXY de ambiente"
        );
    }
}
