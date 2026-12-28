#!/usr/bin/env python3
"""
cluster_http.py — Camada HTTP fail-closed, anti-SSRF/DNS rebinding e ClusterConfig
================================================================================
Extraída de `tools/governance_py/cluster_client.py` para isolar a superfície de
segurança de egress (anti-SSRF/IMDS/DNS rebinding), o transporte HTTP stdlib
(`_StdlibHttpResponse`, `_StdlibHttpSession`) e `ClusterConfig`.
"""

import http.client
import ipaddress
import json
import os
import socket
import ssl
import urllib.parse
from collections.abc import Callable, Iterator
from typing import Any

try:
    import requests
except ImportError:  # pragma: no cover - permite validação offline sem requests
    requests = None  # type: ignore[assignment]

DEFAULT_MODEL = "llama-3.3-70b-instruct"
DEFAULT_BASE_URL = "https://api.clusterprotocol.ai"
MAX_CLUSTER_RESPONSE_BYTES: int = 2 * 1024 * 1024
DEFAULT_MAX_RESPONSE_BYTES: int = MAX_CLUSTER_RESPONSE_BYTES
_READ_CHUNK_BYTES: int = 8192

_ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "instance-data",
        "instance-data.ec2.internal",
    }
)
_FORBIDDEN_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("169.254.0.0/16"),  # link-local / IMDSv1/v2
    ipaddress.IPv4Network("0.0.0.0/8"),  # não especificado
    ipaddress.IPv4Network("10.0.0.0/8"),  # RFC 1918
    ipaddress.IPv4Network("172.16.0.0/12"),  # RFC 1918
    ipaddress.IPv4Network("192.168.0.0/16"),  # RFC 1918
    ipaddress.IPv4Network("100.64.0.0/10"),  # CGNAT (RFC 6598)
    ipaddress.IPv4Network("224.0.0.0/4"),  # multicast
    ipaddress.IPv4Network("240.0.0.0/4"),  # reservado / broadcast
)
_FORBIDDEN_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("fd00:ec2::254/128"),  # AWS IPv6 IMDS
    ipaddress.IPv6Network("fc00::/7"),  # ULA (RFC 4193)
    ipaddress.IPv6Network("fe80::/10"),  # link-local
    ipaddress.IPv6Network("::/128"),  # não especificado
    ipaddress.IPv6Network("ff00::/8"),  # multicast
)
_LOOPBACK_IPV4_NETWORK = ipaddress.IPv4Network("127.0.0.0/8")
_LOOPBACK_IPV6_NETWORK = ipaddress.IPv6Network("::1/128")

__all__ = [
    "DEFAULT_BASE_URL",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DEFAULT_MODEL",
    "MAX_CLUSTER_RESPONSE_BYTES",
    "_READ_CHUNK_BYTES",
    "ClusterConfig",
    "ClusterConfigError",
    "_StdlibHttpResponse",
    "_StdlibHttpSession",
    "_assert_safe_ip",
    "_is_loopback_ip",
    "_iter_ip_candidates",
    "_network_exceptions",
    "json_lib_dumps",
    "validate_cluster_base_url",
]


class ClusterConfigError(ValueError):
    """Erro fail-closed de configuração inválida do cliente Cluster Protocol."""


def _network_exceptions() -> tuple[type[BaseException], ...]:
    """Retorna a tupla de exceções de rede ativas (compatível com monkeypatch em testes)."""
    if requests is not None and hasattr(requests, "exceptions"):
        return (requests.exceptions.RequestException, OSError, http.client.HTTPException)
    return (OSError, http.client.HTTPException)


def _iter_ip_candidates(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Desembrulha endereços IPv6 mapeados/tunelados (IPv4-mapped, 6to4, Teredo) em O(1)."""
    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            candidates.append(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            candidates.append(ip.sixtofour)
        if ip.teredo is not None:
            candidates.extend(ip.teredo)
    return candidates


def _is_loopback_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Retorna True se o IP (ou sua forma desembrulhada) for estritamente loopback."""
    for candidate in _iter_ip_candidates(ip):
        if isinstance(candidate, ipaddress.IPv4Address):
            if candidate in _LOOPBACK_IPV4_NETWORK or candidate.is_loopback:
                return True
        elif candidate in _LOOPBACK_IPV6_NETWORK or candidate.is_loopback:
            return True
    return False


def _assert_safe_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_loopback: bool,
) -> None:
    """Valida um endereço IP em O(1), bloqueando IMDS/privados sempre e loopback por padrão."""
    for candidate in _iter_ip_candidates(ip):
        if isinstance(candidate, ipaddress.IPv4Address):
            if candidate in _LOOPBACK_IPV4_NETWORK or candidate.is_loopback:
                if not allow_loopback:
                    raise ClusterConfigError(
                        f"FAIL_CLOSED: endereço de loopback bloqueado ({candidate}); "
                        "habilite allow_loopback=True apenas para localhost em testes."
                    )
                continue
            if (
                any(candidate in net for net in _FORBIDDEN_IPV4_NETWORKS)
                or candidate.is_private
                or candidate.is_link_local
                or candidate.is_unspecified
                or candidate.is_multicast
                or candidate.is_reserved
            ):
                raise ClusterConfigError(
                    f"FAIL_CLOSED: endereço IPv4 proibido (IMDS/privado/CGNAT/reservado): {candidate}."
                )
        else:
            if candidate in _LOOPBACK_IPV6_NETWORK or candidate.is_loopback:
                if not allow_loopback:
                    raise ClusterConfigError(
                        f"FAIL_CLOSED: endereço IPv6 de loopback bloqueado ({candidate}); "
                        "habilite allow_loopback=True apenas para localhost em testes."
                    )
                continue
            if (
                any(candidate in net for net in _FORBIDDEN_IPV6_NETWORKS)
                or candidate.is_private
                or candidate.is_link_local
                or candidate.is_unspecified
                or candidate.is_multicast
                or candidate.is_reserved
            ):
                raise ClusterConfigError(
                    f"FAIL_CLOSED: endereço IPv6 proibido (IMDS/ULA/link-local/reservado): {candidate}."
                )


def validate_cluster_base_url(
    url: str,
    *,
    allow_loopback: bool = False,
    resolver: Callable[..., Any] | None = None,
    resolve_dns: bool = True,
) -> str:
    """Valida `base_url` em modo fail-closed (HTTPS, sem userinfo, anti-SSRF/IMDS e DNS)."""
    if not isinstance(url, str) or not url.strip():
        raise ClusterConfigError("FAIL_CLOSED: base_url ausente ou vazio.")
    if any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise ClusterConfigError(
            "FAIL_CLOSED: base_url contém caracteres de controle ou espaços proibidos."
        )

    normalized = url.strip()
    parsed = urllib.parse.urlsplit(normalized)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise ClusterConfigError(
            f"FAIL_CLOSED: esquema de URL não permitido para ClusterClient: {parsed.scheme!r}."
        )
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ClusterConfigError(
            "FAIL_CLOSED: credenciais embutidas (userinfo '@') na URL são proibidas."
        )
    if parsed.query or parsed.fragment:
        raise ClusterConfigError("FAIL_CLOSED: base_url não pode conter query ou fragmento.")

    raw_host = parsed.hostname
    if not raw_host:
        raise ClusterConfigError("FAIL_CLOSED: base_url sem hostname válido.")

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise ClusterConfigError(f"FAIL_CLOSED: porta inválida em base_url: {exc}") from exc

    host = raw_host.lower().rstrip(".")
    if host in _BLOCKED_METADATA_HOSTS:
        raise ClusterConfigError(
            f"FAIL_CLOSED: destino de metadados de nuvem bloqueado ({raw_host!r})."
        )

    ip_literal = host.split("%", 1)[0]
    try:
        ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(
            ip_literal
        )
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        _assert_safe_ip(ip_obj, allow_loopback=allow_loopback)
        if scheme == "http" and not (allow_loopback and _is_loopback_ip(ip_obj)):
            raise ClusterConfigError(
                "FAIL_CLOSED: HTTPS é obrigatório fora de loopback explicitamente autorizado."
            )
    else:
        is_localhost = host == "localhost" or host.endswith(".localhost")
        if is_localhost and not allow_loopback:
            raise ClusterConfigError(
                f"FAIL_CLOSED: loopback ({raw_host!r}) bloqueado sem allow_loopback=True."
            )
        if scheme == "http" and not (allow_loopback and is_localhost):
            raise ClusterConfigError(
                "FAIL_CLOSED: HTTPS é obrigatório para endpoints públicos da Cluster Protocol."
            )
        if resolve_dns:
            active_resolver = resolver or socket.getaddrinfo
            try:
                addrinfos = active_resolver(host, port)
            except OSError as exc:
                raise ClusterConfigError(
                    f"FAIL_CLOSED: falha ao resolver DNS para endpoint '{host}': {exc}"
                ) from exc
            if not addrinfos:
                raise ClusterConfigError(
                    f"FAIL_CLOSED: DNS não retornou endereços para endpoint '{host}'."
                )
            for entry in addrinfos:
                try:
                    raw_addr = entry if isinstance(entry, str) else str(entry[4][0])
                    resolved_ip = ipaddress.ip_address(raw_addr.split("%", 1)[0])
                except (IndexError, TypeError, ValueError) as exc:
                    raise ClusterConfigError(
                        f"FAIL_CLOSED: registro DNS inválido para endpoint '{host}'."
                    ) from exc
                _assert_safe_ip(resolved_ip, allow_loopback=allow_loopback)
                if scheme == "http" and not (allow_loopback and _is_loopback_ip(resolved_ip)):
                    raise ClusterConfigError(
                        "FAIL_CLOSED: HTTP em texto claro bloqueado para destino público via DNS."
                    )

    return normalized.rstrip("/")


class _StdlibHttpResponse:
    """Resposta HTTP mínima compatível com `requests.Response` quando `requests` não está instalado."""

    def __init__(
        self,
        conn: http.client.HTTPConnection,
        resp: http.client.HTTPResponse,
    ) -> None:
        self._conn = conn
        self._resp = resp
        self.status_code: int = resp.status
        self.headers = resp.headers

    def iter_content(self, chunk_size: int = _READ_CHUNK_BYTES) -> Iterator[bytes]:
        size = max(1, int(chunk_size))
        while True:
            chunk = self._resp.read(size)
            if not chunk:
                break
            yield chunk

    def close(self) -> None:
        try:
            self._resp.close()
        finally:
            self._conn.close()

    def __enter__(self) -> "_StdlibHttpResponse":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        del exc_type, exc_val, exc_tb
        self.close()


class _StdlibHttpSession:
    """Sessão HTTP/HTTPS fail-closed sobre `http.client` (ignora `HTTP_PROXY` e não segue redirects)."""

    def __init__(self) -> None:
        self.headers: dict[str, str] = {}
        self.trust_env: bool = False

    def post(
        self,
        url: str,
        *,
        json: Any = None,
        headers: dict[str, str] | None = None,
        timeout: float = 30,
        allow_redirects: bool = False,
        stream: bool = True,
    ) -> _StdlibHttpResponse:
        del allow_redirects, stream
        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        if not host:
            raise ClusterConfigError("FAIL_CLOSED: URL sem hostname válido.")
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        body = json_lib_dumps(json) if json is not None else b""
        req_headers: dict[str, str] = dict(self.headers)
        if headers:
            req_headers.update(headers)
        if not any(k.lower() == "content-type" for k in req_headers):
            req_headers["Content-Type"] = "application/json"
        req_headers["Content-Length"] = str(len(body))

        conn: http.client.HTTPConnection
        if scheme == "https":
            conn = http.client.HTTPSConnection(
                host,
                port=port,
                timeout=timeout,
                context=ssl.create_default_context(),
            )
        else:
            conn = http.client.HTTPConnection(host, port=port, timeout=timeout)

        try:
            conn.request("POST", path, body=body, headers=req_headers)
            resp = conn.getresponse()
        except Exception:
            conn.close()
            raise
        return _StdlibHttpResponse(conn, resp)


def json_lib_dumps(payload: Any) -> bytes:
    """Serializa payload JSON em UTF-8 para envio HTTP."""
    return json.dumps(payload).encode("utf-8")


class ClusterConfig:
    """Configuração do cliente Cluster Protocol."""

    def __init__(
        self,
        base_url: str = DEFAULT_BASE_URL,
        api_key: str | None = None,
        default_model: str = DEFAULT_MODEL,
        default_provider: str = "venice",
        max_retries: int = 3,
        retry_delay: float = 1.0,
        timeout: int = 30,
        use_x402: bool = False,
        private_key: str | None = None,
        x402_payment_header: str | None = None,
        allow_loopback: bool = False,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        resolver: Callable[..., Any] | None = None,
    ) -> None:
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or max_response_bytes <= 0
        ):
            raise ClusterConfigError(
                "FAIL_CLOSED: max_response_bytes deve ser um inteiro estritamente positivo."
            )
        self.allow_loopback = bool(allow_loopback)
        self.max_response_bytes = max_response_bytes
        self.resolver = resolver
        self.base_url = validate_cluster_base_url(
            base_url,
            allow_loopback=self.allow_loopback,
            resolver=self.resolver,
            resolve_dns=self.resolver is not None,
        )
        self.api_key = api_key or os.environ.get("CLUSTER_API_KEY")
        self.default_model = default_model
        self.default_provider = default_provider
        self.max_retries = max_retries
        self.retry_delay = retry_delay
        self.timeout = timeout
        self.use_x402 = use_x402
        # Chave privada usada SOMENTE para assinatura off-chain de testes
        # (x402 em produção exige carteira Base + EIP-3009 — ver _sign_payment)
        self.private_key = private_key
        # Cabeçalho X-PAYMENT pré-assinado (teste/homologação, sem carteira)
        self.x402_payment_header = x402_payment_header

    @classmethod
    def from_env(cls) -> "ClusterConfig":
        allow_loopback = os.environ.get("CLUSTER_ALLOW_LOOPBACK", "").strip().lower() in {
            "1",
            "true",
            "yes",
        }
        return cls(
            api_key=os.environ.get("CLUSTER_API_KEY"),
            default_model=os.environ.get("CLUSTER_DEFAULT_MODEL", DEFAULT_MODEL),
            default_provider=os.environ.get("CLUSTER_DEFAULT_PROVIDER", "venice"),
            base_url=os.environ.get("CLUSTER_BASE_URL", DEFAULT_BASE_URL),
            timeout=int(os.environ.get("CLUSTER_TIMEOUT", "30")),
            allow_loopback=allow_loopback,
            max_response_bytes=int(
                os.environ.get("CLUSTER_MAX_RESPONSE_BYTES", str(DEFAULT_MAX_RESPONSE_BYTES))
            ),
        )
