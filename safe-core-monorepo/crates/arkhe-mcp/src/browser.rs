//! Motor de sessões DOM sandboxed para as ferramentas MCP `browser.*`.
//!
//! Executa operações determinísticas (`browser.navigate`, `browser.click`,
//! `browser.fill`, `browser.extract_dom`) sob a política fail-closed
//! [`BrowserSandboxConfig`], aplicando:
//! - Allowlist obrigatória de domínios e regras anti-SSRF alinhadas ao `FetchUrlTool`;
//! - Bloqueio de redirecionamentos HTTP 3xx (`reqwest::redirect::Policy::none()`);
//! - Teto de bytes por resposta (`max_response_bytes`);
//! - Limite rígido de sessões concorrentes (`max_concurrent_sessions`);
//! - Expiração automática por TTL (`session_ttl_ms`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;

use crate::egress::{hardened_http_client_builder_with_timeout, SafeEgressResolver};
use crate::tools::{
    BrowserClickArgs, BrowserExtractDomArgs, BrowserFillArgs, BrowserNavigateArgs,
    BrowserSandboxConfig, ToolOutcome,
};

/// Resolvedor DNS fail-closed para o cliente HTTP do sidecar `browser.*`.
///
/// Delega ao resolvedor compartilhado [`SafeEgressResolver`], validando todos
/// os `SocketAddr` retornados pela resolução DNS contra a política anti-SSRF e
/// mitigando ataques de DNS rebinding.
#[derive(Debug, Clone)]
pub struct BrowserEgressResolver {
    inner: SafeEgressResolver,
}

impl BrowserEgressResolver {
    /// Cria um resolvedor DNS fail-closed para o sidecar `browser.*`.
    pub fn new(allow_loopback_for_tests: bool) -> Self {
        Self {
            inner: SafeEgressResolver::with_allow_loopback(allow_loopback_for_tests),
        }
    }

    /// Valida uma lista de endereços `SocketAddr` resolvidos em modo fail-closed.
    ///
    /// Falha fechado se a lista estiver vazia ou se qualquer IP violar a política anti-SSRF.
    pub fn validate_resolved_addrs(
        &self,
        addrs: Vec<SocketAddr>,
    ) -> Result<Vec<SocketAddr>, String> {
        self.inner.validate_resolved_addrs(addrs)
    }
}

impl reqwest::dns::Resolve for BrowserEgressResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        self.inner.resolve(name)
    }
}

const MAX_EXPIRED_TOMBSTONES: usize = 256;

/// Elemento DOM simplificado e determinístico extraído de documentos HTML.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DomElement {
    tag: String,
    id: Option<String>,
    name: Option<String>,
    href: Option<String>,
    value: String,
    text: String,
}

/// Estado isolado de uma sessão DOM sandboxed com expiração por TTL.
#[derive(Debug, Clone)]
struct BrowserSession {
    url: String,
    title: String,
    raw_html: String,
    elements: Vec<DomElement>,
    clicks: Vec<String>,
    expires_at: Instant,
}

#[derive(Debug, Default)]
struct BrowserSessionStore {
    active: HashMap<String, BrowserSession>,
    expired: HashSet<String>,
}

impl BrowserSessionStore {
    /// Remove todas as sessões cujo TTL já expirou, registrando tombstones para erro determinístico.
    fn purge_expired(&mut self, now: Instant) -> usize {
        let expired_ids: Vec<String> = self
            .active
            .iter()
            .filter_map(|(id, session)| (now >= session.expires_at).then_some(id.clone()))
            .collect();
        let count = expired_ids.len();
        for id in expired_ids {
            self.active.remove(&id);
            if self.expired.len() >= MAX_EXPIRED_TOMBSTONES {
                self.expired.clear();
            }
            self.expired.insert(id);
        }
        count
    }
}

/// Gerenciador sandboxed de sessões DOM para o servidor MCP sidecar.
#[derive(Debug, Clone)]
pub struct BrowserSandboxManager {
    config: Option<BrowserSandboxConfig>,
    http: Option<reqwest::Client>,
    store: Arc<Mutex<BrowserSessionStore>>,
}

impl BrowserSandboxManager {
    /// Instância fail-closed sem allowlist configurada: bloqueia todas as chamadas `browser.*`.
    pub fn disabled() -> Self {
        Self {
            config: None,
            http: None,
            store: Arc::new(Mutex::new(BrowserSessionStore::default())),
        }
    }

    /// Constrói um gerenciador ativo a partir de uma política [`BrowserSandboxConfig`] validada.
    pub fn new(config: BrowserSandboxConfig) -> Result<Self, String> {
        let validated = config.validated()?;
        let http = hardened_http_client_builder_with_timeout(
            Duration::from_millis(validated.request_timeout_ms),
            validated.allow_loopback_for_tests,
        )
        .build()
        .map_err(|err| format!("FAIL_CLOSED: erro ao construir cliente HTTP sandboxed: {err}"))?;
        Ok(Self {
            config: Some(validated),
            http: Some(http),
            store: Arc::new(Mutex::new(BrowserSessionStore::default())),
        })
    }

    /// Retorna a política de sandbox ativa, quando configurada.
    pub fn config(&self) -> Option<&BrowserSandboxConfig> {
        self.config.as_ref()
    }

    /// Retorna o número de sessões atualmente ativas (após expiração automática por TTL).
    pub fn active_session_count(&self) -> usize {
        let mut guard = self
            .store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.purge_expired(Instant::now());
        guard.active.len()
    }

    fn require_configured(&self) -> Result<(&BrowserSandboxConfig, &reqwest::Client), ToolOutcome> {
        match (&self.config, &self.http) {
            (Some(cfg), Some(client)) => Ok((cfg, client)),
            _ => Err(browser_error(
                "browser_sandbox_not_configured",
                "FAIL_CLOSED: sidecar browser.* desabilitado sem BrowserSandboxConfig e allowlist obrigatória",
            )),
        }
    }

    async fn fetch_html(
        &self,
        cfg: &BrowserSandboxConfig,
        client: &reqwest::Client,
        url: &url::Url,
    ) -> Result<(u16, String), ToolOutcome> {
        let mut response = client.get(url.clone()).send().await.map_err(|err| {
            browser_error(
                "navigation_failed",
                &format!("FAIL_CLOSED: falha ao buscar `{url}`: {err}"),
            )
        })?;

        let status = response.status();
        if status.is_redirection() {
            return Err(browser_error(
                "http_redirect_blocked",
                &format!(
                    "FAIL_CLOSED: redirecionamento HTTP {} bloqueado pela proteção anti-SSRF",
                    status.as_u16()
                ),
            ));
        }

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|err| {
            browser_error(
                "navigation_failed",
                &format!("FAIL_CLOSED: erro ao ler corpo HTTP de `{url}`: {err}"),
            )
        })? {
            if body.len().saturating_add(chunk.len()) > cfg.max_response_bytes {
                return Err(browser_error(
                    "response_too_large",
                    &format!(
                        "FAIL_CLOSED: corpo HTTP excedeu max_response_bytes ({})",
                        cfg.max_response_bytes
                    ),
                ));
            }
            body.extend_from_slice(&chunk);
        }

        let html = String::from_utf8_lossy(&body).into_owned();
        Ok((status.as_u16(), html))
    }

    /// Executa `browser.navigate` respeitando allowlist, anti-SSRF, limite de sessões e TTL.
    pub async fn navigate(&self, args: BrowserNavigateArgs) -> ToolOutcome {
        let (cfg, client) = match self.require_configured() {
            Ok(pair) => pair,
            Err(outcome) => return outcome,
        };

        let session_id = args.session_id.trim().to_string();
        if session_id.is_empty() {
            return browser_error(
                "invalid_session_id",
                "FAIL_CLOSED: session_id não pode ser vazio",
            );
        }

        let validated_url = match cfg.validate_url(&args.url) {
            Ok(url) => url,
            Err(cause) => return browser_error("allowlist_or_ssrf_blocked", &cause),
        };

        // Verifica limite de sessões concorrentes ANTES de realizar a requisição de rede.
        {
            let mut guard = self
                .store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let now = Instant::now();
            guard.purge_expired(now);
            if !guard.active.contains_key(&session_id)
                && guard.active.len() >= cfg.max_concurrent_sessions
            {
                return browser_error(
                    "max_concurrent_sessions_exceeded",
                    &format!(
                        "FAIL_CLOSED: limite de sessões concorrentes atingido ({})",
                        cfg.max_concurrent_sessions
                    ),
                );
            }
        }

        let (status_code, html) = match self.fetch_html(cfg, client, &validated_url).await {
            Ok(res) => res,
            Err(outcome) => return outcome,
        };

        let title = extract_title(&html);
        let elements = parse_dom_elements(&html);
        let element_count = elements.len();
        let now = Instant::now();
        let expires_at = now + Duration::from_millis(cfg.session_ttl_ms);

        let active_sessions = {
            let mut guard = self
                .store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.purge_expired(now);
            if !guard.active.contains_key(&session_id)
                && guard.active.len() >= cfg.max_concurrent_sessions
            {
                return browser_error(
                    "max_concurrent_sessions_exceeded",
                    &format!(
                        "FAIL_CLOSED: limite de sessões concorrentes atingido ({})",
                        cfg.max_concurrent_sessions
                    ),
                );
            }
            guard.expired.remove(&session_id);
            guard.active.insert(
                session_id.clone(),
                BrowserSession {
                    url: validated_url.to_string(),
                    title: title.clone(),
                    raw_html: html,
                    elements,
                    clicks: Vec::new(),
                    expires_at,
                },
            );
            guard.active.len()
        };

        ToolOutcome::Report(json!({
            "ok": true,
            "session_id": session_id,
            "url": validated_url.as_str(),
            "status_code": status_code,
            "title": title,
            "element_count": element_count,
            "ttl_ms": cfg.session_ttl_ms,
            "active_sessions": active_sessions,
        }))
    }

    /// Executa `browser.fill` em uma sessão ativa (não expirada).
    pub fn fill(&self, args: BrowserFillArgs) -> ToolOutcome {
        if let Err(outcome) = self.require_configured() {
            return outcome;
        }
        let session_id = args.session_id.trim();
        let selector = args.selector.trim();
        if session_id.is_empty() || selector.is_empty() {
            return browser_error(
                "invalid_arguments",
                "FAIL_CLOSED: session_id e selector são obrigatórios",
            );
        }

        let mut guard = self
            .store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.purge_expired(Instant::now());

        let Some(session) = guard.active.get_mut(session_id) else {
            return missing_session_error(&guard, session_id);
        };

        let Some(elem) = find_element_mut(
            &mut session.elements,
            selector,
            Some(&["input", "textarea"]),
        ) else {
            return browser_error(
                "element_not_found",
                &format!("FAIL_CLOSED: campo `{selector}` não encontrado na sessão `{session_id}`"),
            );
        };

        elem.value = args.value.clone();
        let element_id = elem.id.clone().or_else(|| elem.name.clone());

        ToolOutcome::Report(json!({
            "ok": true,
            "session_id": session_id,
            "selector": selector,
            "element_id": element_id,
            "value": elem.value,
        }))
    }

    /// Executa `browser.click` em uma sessão ativa (navegando links dentro da allowlist se houver `href`).
    pub async fn click(&self, args: BrowserClickArgs) -> ToolOutcome {
        let (cfg, client) = match self.require_configured() {
            Ok(pair) => pair,
            Err(outcome) => return outcome,
        };
        let session_id = args.session_id.trim().to_string();
        let selector = args.selector.trim().to_string();
        if session_id.is_empty() || selector.is_empty() {
            return browser_error(
                "invalid_arguments",
                "FAIL_CLOSED: session_id e selector são obrigatórios",
            );
        }

        let (clicked_tag, clicked_text, target_href, current_url, click_count) = {
            let mut guard = self
                .store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.purge_expired(Instant::now());

            let Some(session) = guard.active.get_mut(&session_id) else {
                return missing_session_error(&guard, &session_id);
            };

            let Some(elem) = find_element(&session.elements, &selector, None) else {
                return browser_error(
                    "element_not_found",
                    &format!(
                        "FAIL_CLOSED: elemento `{selector}` não encontrado na sessão `{session_id}`"
                    ),
                );
            };

            let tag = elem.tag.clone();
            let text = elem.text.clone();
            let href = elem.href.clone();
            let click_label = elem
                .id
                .clone()
                .or_else(|| elem.name.clone())
                .unwrap_or_else(|| selector.clone());
            session.clicks.push(click_label);
            (tag, text, href, session.url.clone(), session.clicks.len())
        };

        let mut final_url = current_url.clone();
        if let Some(href) = target_href {
            let resolved = match url::Url::parse(&current_url).and_then(|base| base.join(&href)) {
                Ok(u) => u,
                Err(err) => {
                    return browser_error(
                        "invalid_href",
                        &format!("FAIL_CLOSED: link `{href}` inválido: {err}"),
                    );
                }
            };
            let validated_url = match cfg.validate_url(resolved.as_str()) {
                Ok(url) => url,
                Err(cause) => return browser_error("allowlist_or_ssrf_blocked", &cause),
            };
            let (_, html) = match self.fetch_html(cfg, client, &validated_url).await {
                Ok(res) => res,
                Err(outcome) => return outcome,
            };

            let mut guard = self
                .store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.purge_expired(Instant::now());
            let Some(session) = guard.active.get_mut(&session_id) else {
                return missing_session_error(&guard, &session_id);
            };
            session.url = validated_url.to_string();
            session.title = extract_title(&html);
            session.elements = parse_dom_elements(&html);
            session.raw_html = html;
            final_url = session.url.clone();
        }

        ToolOutcome::Report(json!({
            "ok": true,
            "session_id": session_id,
            "selector": selector,
            "clicked_tag": clicked_tag,
            "clicked_text": clicked_text,
            "url": final_url,
            "click_count": click_count,
        }))
    }

    /// Executa `browser.extract_dom` em uma sessão ativa (falha fechado após expiração do TTL).
    pub fn extract_dom(&self, args: BrowserExtractDomArgs) -> ToolOutcome {
        if let Err(outcome) = self.require_configured() {
            return outcome;
        }
        let session_id = args.session_id.trim();
        if session_id.is_empty() {
            return browser_error(
                "invalid_session_id",
                "FAIL_CLOSED: session_id não pode ser vazio",
            );
        }

        let mut guard = self
            .store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.purge_expired(Instant::now());

        let Some(session) = guard.active.get(session_id) else {
            return missing_session_error(&guard, session_id);
        };

        let mut inputs = BTreeMap::new();
        for elem in &session.elements {
            if matches!(elem.tag.as_str(), "input" | "textarea") {
                if let Some(key) = elem.id.as_ref().or(elem.name.as_ref()) {
                    inputs.insert(key.clone(), elem.value.clone());
                }
            }
        }

        let selected = if let Some(sel) = args
            .selector
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let Some(elem) = find_element(&session.elements, sel, None) else {
                return browser_error(
                    "element_not_found",
                    &format!(
                        "FAIL_CLOSED: seletor `{sel}` não encontrado na sessão `{session_id}`"
                    ),
                );
            };
            Some(json!({
                "tag": elem.tag,
                "id": elem.id,
                "name": elem.name,
                "text": elem.text,
                "value": elem.value,
                "href": elem.href,
            }))
        } else {
            None
        };

        let text = strip_html_text(&session.raw_html);
        ToolOutcome::Report(json!({
            "ok": true,
            "session_id": session_id,
            "url": session.url,
            "title": session.title,
            "text": text,
            "inputs": inputs,
            "clicks": session.clicks,
            "selected": selected,
        }))
    }
}

fn browser_error(code: &str, message: &str) -> ToolOutcome {
    ToolOutcome::Invalid(json!({
        "ok": false,
        "stage": "browser_sandbox",
        "error": code,
        "message": message,
    }))
}

fn missing_session_error(store: &BrowserSessionStore, session_id: &str) -> ToolOutcome {
    if store.expired.contains(session_id) {
        browser_error(
            "session_expired",
            &format!("FAIL_CLOSED: sessão `{session_id}` expirada automaticamente pelo TTL"),
        )
    } else {
        browser_error(
            "session_not_found",
            &format!("FAIL_CLOSED: sessão `{session_id}` inexistente"),
        )
    }
}

fn matches_selector(elem: &DomElement, selector: &str, allowed_tags: Option<&[&str]>) -> bool {
    if let Some(tags) = allowed_tags {
        if !tags.contains(&elem.tag.as_str()) {
            return false;
        }
    }
    if let Some(id_target) = selector.strip_prefix('#') {
        return elem.id.as_deref() == Some(id_target);
    }
    if let Some(name_target) = selector.strip_prefix("name=") {
        return elem.name.as_deref() == Some(name_target.trim_matches(['"', '\'']));
    }
    if selector.eq_ignore_ascii_case(&elem.tag) {
        return true;
    }
    if elem.id.as_deref() == Some(selector) || elem.name.as_deref() == Some(selector) {
        return true;
    }
    !elem.text.is_empty() && elem.text.eq_ignore_ascii_case(selector)
}

fn find_element<'a>(
    elements: &'a [DomElement],
    selector: &str,
    allowed_tags: Option<&[&str]>,
) -> Option<&'a DomElement> {
    elements
        .iter()
        .find(|elem| matches_selector(elem, selector, allowed_tags))
}

fn find_element_mut<'a>(
    elements: &'a mut [DomElement],
    selector: &str,
    allowed_tags: Option<&[&str]>,
) -> Option<&'a mut DomElement> {
    elements
        .iter_mut()
        .find(|elem| matches_selector(elem, selector, allowed_tags))
}

fn extract_title(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let Some(start) = lower.find("<title") else {
        return String::new();
    };
    let Some(open_end) = lower[start..].find('>') else {
        return String::new();
    };
    let content_start = start + open_end + 1;
    let Some(close_rel) = lower[content_start..].find("</title>") else {
        return String::new();
    };
    html[content_start..content_start + close_rel]
        .trim()
        .to_string()
}

fn parse_attr(tag_slice: &str, attr_name: &str) -> Option<String> {
    let lower = tag_slice.to_ascii_lowercase();
    let needle = format!("{attr_name}=");
    let mut search_from = 0;
    while let Some(rel) = lower[search_from..].find(&needle) {
        let idx = search_from + rel;
        let preceded_by_boundary = idx == 0
            || tag_slice[..idx]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_whitespace() || c == '<');
        if preceded_by_boundary {
            let after = &tag_slice[idx + needle.len()..];
            let trimmed = after.trim_start();
            if let Some(rest) = trimmed.strip_prefix('"') {
                if let Some(end) = rest.find('"') {
                    return Some(rest[..end].to_string());
                }
            } else if let Some(rest) = trimmed.strip_prefix('\'') {
                if let Some(end) = rest.find('\'') {
                    return Some(rest[..end].to_string());
                }
            } else {
                let end = trimmed
                    .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
                    .unwrap_or(trimmed.len());
                return Some(trimmed[..end].to_string());
            }
        }
        search_from = idx + needle.len();
    }
    None
}

fn parse_dom_elements(html: &str) -> Vec<DomElement> {
    let mut elements = Vec::new();
    let bytes = html.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let Some(lt_rel) = html[i..].find('<') else {
            break;
        };
        let tag_start = i + lt_rel;
        let Some(gt_rel) = html[tag_start..].find('>') else {
            break;
        };
        let tag_end = tag_start + gt_rel;
        let inner = html[tag_start + 1..tag_end].trim();
        i = tag_end + 1;

        if inner.is_empty()
            || inner.starts_with('/')
            || inner.starts_with('!')
            || inner.starts_with('?')
        {
            continue;
        }

        let tag_name_end = inner
            .find(|c: char| c.is_whitespace() || c == '/')
            .unwrap_or(inner.len());
        let tag = inner[..tag_name_end].to_ascii_lowercase();
        if !matches!(
            tag.as_str(),
            "input" | "textarea" | "button" | "a" | "div" | "p" | "span" | "h1" | "h2" | "h3"
        ) {
            continue;
        }

        let id = parse_attr(inner, "id");
        let name = parse_attr(inner, "name");
        let href = parse_attr(inner, "href");
        let value = parse_attr(inner, "value").unwrap_or_default();

        let text = if tag == "input" || inner.ends_with('/') {
            String::new()
        } else {
            let close_tag = format!("</{tag}>");
            let lower_rest = html[i..].to_ascii_lowercase();
            if let Some(close_rel) = lower_rest.find(&close_tag) {
                strip_html_text(&html[i..i + close_rel])
            } else {
                String::new()
            }
        };

        elements.push(DomElement {
            tag,
            id,
            name,
            href,
            value,
            text,
        });
    }

    elements
}

fn strip_html_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => {
                in_tag = true;
                out.push(' ');
            }
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_local_html_server() -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind servidor HTML local");
        let addr = listener.local_addr().expect("local_addr");
        let base_url = format!("http://{addr}");

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");

                    let response = match path {
                        "/redirect-evil" => concat!(
                            "HTTP/1.1 302 Found\r\n",
                            "Location: https://evil.example.com/steal\r\n",
                            "Content-Length: 0\r\n",
                            "Connection: close\r\n\r\n"
                        )
                        .to_string(),
                        "/done" => {
                            let body = "<!doctype html><html lang=\"pt-BR\"><head><title>Concluído</title></head><body><h1 id=\"heading\">Ação confirmada</h1></body></html>";
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            )
                        }
                        _ => {
                            let body = "<!doctype html><html lang=\"pt-BR\"><head><title>Portal Local Arkhe</title></head><body><h1 id=\"heading\">Formulário Determinístico</h1><input id=\"ticket\" name=\"ticket\" value=\"\" /><button id=\"submit-btn\">Enviar</button><a id=\"next-link\" href=\"/done\">Continuar</a></body></html>";
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            )
                        }
                    };
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        (base_url, handle)
    }

    #[tokio::test]
    async fn browser_sandbox_executes_dom_flow_and_enforces_allowlist_concurrency_and_ttl() {
        let (base_url, server_handle) = spawn_local_html_server().await;
        let cfg = BrowserSandboxConfig {
            allowed_domains: vec!["127.0.0.1".to_string()],
            max_concurrent_sessions: 1,
            session_ttl_ms: 120,
            max_response_bytes: crate::tools::DEFAULT_BROWSER_MAX_RESPONSE_BYTES,
            request_timeout_ms: crate::tools::DEFAULT_BROWSER_REQUEST_TIMEOUT_MS,
            allow_loopback_for_tests: false,
        }
        .with_allow_loopback_for_tests(true)
        .expect("config válida");
        let manager = BrowserSandboxManager::new(cfg).expect("gerenciador válido");

        // 1. Navegar para domínio fora da allowlist falha fechado.
        let blocked = manager
            .navigate(BrowserNavigateArgs {
                session_id: "sess-blocked".to_string(),
                url: "https://evil.example.com/steal".to_string(),
            })
            .await;
        assert!(!blocked.ran());
        assert_eq!(blocked.value()["error"], "allowlist_or_ssrf_blocked");
        assert_eq!(manager.active_session_count(), 0);

        // 2. Redirecionamento 3xx (anti-SSRF) falha fechado.
        let redir = manager
            .navigate(BrowserNavigateArgs {
                session_id: "sess-redir".to_string(),
                url: format!("{base_url}/redirect-evil"),
            })
            .await;
        assert!(!redir.ran());
        assert_eq!(redir.value()["error"], "http_redirect_blocked");

        // 3. Fluxo DOM completo na página HTML local determinística.
        let nav = manager
            .navigate(BrowserNavigateArgs {
                session_id: "sess-1".to_string(),
                url: format!("{base_url}/"),
            })
            .await;
        assert!(nav.ran(), "navigate deve suceder: {}", nav.value());
        assert_eq!(nav.value()["title"], "Portal Local Arkhe");
        assert_eq!(manager.active_session_count(), 1);

        // 4. Limite de sessões concorrentes (max=1) bloqueia segunda sessão simultânea.
        let overflow = manager
            .navigate(BrowserNavigateArgs {
                session_id: "sess-2".to_string(),
                url: format!("{base_url}/"),
            })
            .await;
        assert!(!overflow.ran());
        assert_eq!(
            overflow.value()["error"],
            "max_concurrent_sessions_exceeded"
        );

        // 5. Fill + Click + Extract DOM na sessão ativa.
        let filled = manager.fill(BrowserFillArgs {
            session_id: "sess-1".to_string(),
            selector: "#ticket".to_string(),
            value: "N1-42".to_string(),
        });
        assert!(filled.ran(), "fill deve suceder: {}", filled.value());
        assert_eq!(filled.value()["value"], "N1-42");

        let clicked = manager
            .click(BrowserClickArgs {
                session_id: "sess-1".to_string(),
                selector: "#submit-btn".to_string(),
            })
            .await;
        assert!(clicked.ran(), "click deve suceder: {}", clicked.value());
        assert_eq!(clicked.value()["click_count"], 1);

        let extracted = manager.extract_dom(BrowserExtractDomArgs {
            session_id: "sess-1".to_string(),
            selector: Some("#heading".to_string()),
        });
        assert!(
            extracted.ran(),
            "extract_dom deve suceder: {}",
            extracted.value()
        );
        assert_eq!(extracted.value()["inputs"]["ticket"], "N1-42");
        assert_eq!(
            extracted.value()["selected"]["text"],
            "Formulário Determinístico"
        );

        // 6. Após expiração do TTL (120ms), a sessão é encerrada automaticamente e falha fechado.
        tokio::time::sleep(Duration::from_millis(160)).await;
        let expired = manager.extract_dom(BrowserExtractDomArgs {
            session_id: "sess-1".to_string(),
            selector: None,
        });
        assert!(!expired.ran());
        assert_eq!(expired.value()["error"], "session_expired");
        assert_eq!(manager.active_session_count(), 0);

        // 7. Após expiração, o slot fica livre para uma nova sessão.
        let renewed = manager
            .navigate(BrowserNavigateArgs {
                session_id: "sess-2".to_string(),
                url: format!("{base_url}/done"),
            })
            .await;
        assert!(
            renewed.ran(),
            "nova sessão após TTL deve suceder: {}",
            renewed.value()
        );
        assert_eq!(renewed.value()["title"], "Concluído");

        server_handle.abort();
    }

    #[tokio::test]
    async fn browser_egress_resolver_rejects_dns_rebinding_private_and_metadata_ips() {
        use reqwest::dns::Resolve;
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        use std::str::FromStr;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::egress::{validate_egress_ip, SafeEgressResolver};

        // 1. validate_egress_ip deve rejeitar faixas RFC 1918, CGNAT, loopback,
        //    link-local/IMDS, ULA/AWS IPv6 IMDS, IPv4-mapped IPv6 e não especificados.
        let forbidden_ips = [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.10",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "::",
            "::1",
            "fc00::1",
            "fd00:ec2::254",
            "fe80::1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
        ];
        for raw in forbidden_ips {
            let ip = IpAddr::from_str(raw).expect("IP sintaticamente válido");
            assert!(
                validate_egress_ip(ip).is_err(),
                "validate_egress_ip deveria bloquear `{raw}`"
            );
        }

        // IP público legítimo deve ser aceito.
        assert!(validate_egress_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))).is_ok());
        assert!(validate_egress_ip(IpAddr::V6(
            Ipv6Addr::from_str("2606:2800:220:1:248:1893:25c8:1946").expect("IPv6 público válido")
        ))
        .is_ok());

        // 2. BrowserSandboxConfig deve rejeitar literais privados/CGNAT/ULA/IMDS/IPv4-mapped,
        //    loopback padrão e hostnames de metadados com ponto final.
        for bad_host in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "127.0.0.1",
            "localhost",
            "169.254.169.254",
            "metadata.google.internal",
            "metadata.google.internal.",
            "0.0.0.0",
            "::",
            "[::]",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
        ] {
            assert!(
                BrowserSandboxConfig::new(vec![bad_host.to_string()], 2, 5_000).is_err(),
                "BrowserSandboxConfig deveria rejeitar host proibido `{bad_host}`"
            );
        }

        // 3. SafeEgressResolver deve rejeitar DNS rebinding mesmo quando há IP público misturado.
        let rebind_resolver = SafeEgressResolver::with_lookup(|host| match host {
            "rebind-imds.example" => Ok(vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))]),
            "rebind-rfc1918.example" => Ok(vec![
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            ]),
            "rebind-imds6.example" => {
                Ok(vec![IpAddr::from_str("fd00:ec2::254").expect("IPv6 IMDS")])
            }
            "rebind-mapped.example" => Ok(vec![
                IpAddr::from_str("::ffff:169.254.169.254").expect("IPv4-mapped IPv6")
            ]),
            _ => Ok(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]),
        });
        for host in [
            "rebind-imds.example",
            "rebind-rfc1918.example",
            "rebind-imds6.example",
            "rebind-mapped.example",
            "metadata.google.internal.",
        ] {
            assert!(
                rebind_resolver.resolve_host(host).await.is_err(),
                "SafeEgressResolver deveria bloquear DNS rebinding para `{host}`"
            );
        }

        // 4. BrowserEgressResolver deve validar listas de endereços e rejeitar DNS rebinding e listas vazias.
        let resolver = BrowserEgressResolver::new(false);
        assert!(
            resolver.validate_resolved_addrs(vec![]).is_err(),
            "resolução DNS vazia deve falhar fechado"
        );

        let rebind_targets: [SocketAddr; 12] = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 80),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 80),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)), 80),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 80),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), 80),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1)), 80),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 80),
            SocketAddr::new(
                IpAddr::V6("fd00:ec2::254".parse().expect("aws imds v6")),
                80,
            ),
            SocketAddr::new(IpAddr::V6("fe80::1".parse().expect("link-local v6")), 80),
            SocketAddr::new(IpAddr::V6("fc00::1".parse().expect("ula v6")), 80),
            SocketAddr::new(
                IpAddr::V6("::ffff:169.254.169.254".parse().expect("v4-mapped imds")),
                80,
            ),
        ];

        for addr in rebind_targets {
            assert!(
                resolver.validate_resolved_addrs(vec![addr]).is_err(),
                "DNS rebinding para {addr} deve ser rejeitado"
            );
            let mixed = vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443),
                addr,
            ];
            assert!(
                resolver.validate_resolved_addrs(mixed).is_err(),
                "resposta DNS mista contendo {addr} deve falhar fechado"
            );
        }

        let localhost_name: reqwest::dns::Name = "localhost".parse().expect("nome localhost");
        assert!(
            resolver.resolve(localhost_name).await.is_err(),
            "resolução de localhost deve falhar quando allow_loopback_for_tests == false"
        );

        let public = vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            443,
        )];
        assert_eq!(
            resolver
                .validate_resolved_addrs(public.clone())
                .expect("IP público válido deve passar"),
            public
        );

        // 5. Cliente HTTP com SafeEgressResolver deve bloquear `localhost` antes de abrir conexão TCP.
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind servidor sentinela");
        let port = listener.local_addr().expect("local_addr").port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let sentinel = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                hits_clone.fetch_add(1, Ordering::SeqCst);
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        let client = crate::egress::hardened_http_client_builder(false)
            .build()
            .expect("cliente HTTP com SafeEgressResolver");
        let err = client
            .get(format!("http://localhost:{port}/secret"))
            .send()
            .await;
        assert!(
            err.is_err(),
            "SafeEgressResolver deveria bloquear resolução DNS de `localhost` para loopback"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "nenhuma conexão TCP deve alcançar o servidor local quando o DNS resolve para loopback"
        );

        sentinel.abort();
    }

    #[tokio::test]
    async fn browser_egress_ignores_env_proxy_and_blocks_private_targets() {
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
                        let body = "<html><title>Proxied</title></html>";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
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

        // 1. Alvo loopback recusado (porta 1) não pode ser roteado ao HTTP_PROXY sentinela.
        let loopback_cfg = BrowserSandboxConfig {
            allowed_domains: vec!["127.0.0.1".to_string()],
            max_concurrent_sessions: 2,
            session_ttl_ms: 5_000,
            max_response_bytes: crate::tools::DEFAULT_BROWSER_MAX_RESPONSE_BYTES,
            request_timeout_ms: 2_000,
            allow_loopback_for_tests: false,
        }
        .with_allow_loopback_for_tests(true)
        .expect("config válida");
        let loopback_manager =
            BrowserSandboxManager::new(loopback_cfg).expect("gerenciador válido");
        let refused = loopback_manager
            .navigate(BrowserNavigateArgs {
                session_id: "sess-proxy-refused".to_string(),
                url: "http://127.0.0.1:1/secret".to_string(),
            })
            .await;

        // 2. Modo estrito bloqueia destino privado/metadata sem tocar no proxy.
        let strict_cfg = BrowserSandboxConfig {
            allowed_domains: vec!["example.invalid".to_string()],
            max_concurrent_sessions: 2,
            session_ttl_ms: 5_000,
            max_response_bytes: crate::tools::DEFAULT_BROWSER_MAX_RESPONSE_BYTES,
            request_timeout_ms: 2_000,
            allow_loopback_for_tests: false,
        };
        let strict_manager = BrowserSandboxManager::new(strict_cfg).expect("gerenciador estrito");
        let blocked_private = strict_manager
            .navigate(BrowserNavigateArgs {
                session_id: "sess-proxy-private".to_string(),
                url: "https://169.254.169.254/latest/meta-data".to_string(),
            })
            .await;

        stop.store(true, Ordering::Relaxed);
        let _ = proxy_thread.join();

        assert!(
            !refused.ran(),
            "BrowserSandboxManager deve ignorar HTTP_PROXY e falhar em conexão recusada"
        );
        assert!(
            !blocked_private.ran(),
            "BrowserSandboxManager deve bloquear alvo privado/metadata em modo estrito"
        );
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "BrowserSandboxManager não deve contatar o HTTP_PROXY de ambiente"
        );
    }
}
