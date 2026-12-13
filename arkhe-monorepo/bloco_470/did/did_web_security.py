# =============================================================================
# BLOCO 470 — Validação de alvos outbound para resolução did:web
# did_web_security.py
#
# Protege contra SSRF, DNS rebinding, injeção de path/query/userinfo,
# redirecionamentos inseguros e respostas excessivamente grandes.
# =============================================================================
from __future__ import annotations

import ipaddress
import json
import re
import socket
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import requests
from requests.adapters import BaseAdapter, HTTPAdapter
from urllib3.connection import HTTPSConnection
from urllib3.connectionpool import HTTPSConnectionPool
from urllib3.exceptions import ConnectTimeoutError, NewConnectionError

MAX_DID_DOCUMENT_BYTES: int = 1 * 1024 * 1024  # 1 MiB
DEFAULT_ALLOWED_PORTS: tuple[int, ...] = (443,)

_DID_WEB_PREFIX = "did:web:"
_FORBIDDEN_CHARS = frozenset("/\\?#@")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_PATH_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._~-]+$")
_RESERVED_TLDS = frozenset({"localhost", "local", "internal", "arpa", "localdomain"})


class DIDTargetValidationError(ValueError):
    """Raised when a did:web target fails syntax, host, port, or IP validation."""


class DIDResolutionError(RuntimeError):
    """Raised when DNS lookup for a syntactically valid did:web host fails."""


class DIDResponseSizeError(ValueError):
    """Raised when a fetched DID document exceeds the configured size limit."""


@dataclass(frozen=True)
class ValidatedDIDTarget:
    """Validated outbound HTTPS target for W3C did:web resolution."""

    did: str
    hostname: str
    port: int
    path: str
    url: str
    resolved_ips: tuple[str, ...]


def is_global_unicast_ip(ip_str: str) -> bool:
    """Return True only if *ip_str* is a globally routable unicast IP address.

    Explicitly rejects loopback, private, link-local, multicast, unspecified,
    reserved, and IPv4-mapped IPv6 addresses.
    """
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return False

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
    ):
        return False

    return bool(addr.is_global)


def _is_ip_literal(value: str) -> bool:
    candidate = value.strip("[]")
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def parse_and_validate_did_web(
    did: str,
    *,
    allowed_ports: Sequence[int] = DEFAULT_ALLOWED_PORTS,
) -> tuple[str, int, str, str]:
    """Parse and validate a W3C ``did:web`` identifier without network I/O.

    Returns ``(hostname, port, path, url)`` or raises ``DIDTargetValidationError``.
    """
    if not isinstance(did, str) or not did:
        raise DIDTargetValidationError("DID must be a non-empty string")

    if not did.isascii():
        raise DIDTargetValidationError("DID must contain only ASCII characters")

    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in did):
        raise DIDTargetValidationError("DID must not contain whitespace or control characters")

    if any(ch in _FORBIDDEN_CHARS for ch in did):
        raise DIDTargetValidationError(
            "DID must not contain slashes, backslashes, query strings, fragments, or userinfo"
        )

    if not did.startswith(_DID_WEB_PREFIX):
        raise DIDTargetValidationError("DID must start with 'did:web:'")

    method_specific = did[len(_DID_WEB_PREFIX) :]
    if not method_specific:
        raise DIDTargetValidationError("DID missing domain component")

    parts = method_specific.split(":")
    domain_raw = parts[0]
    path_parts = parts[1:]

    if not domain_raw:
        raise DIDTargetValidationError("DID domain must not be empty")

    # Handle percent-encoded port (%3A / %3a) explicitly; reject all other percent-encoding in domain.
    port = 443
    domain_lower = domain_raw.lower()
    if "%3a" in domain_lower:
        host_and_port = re.split(r"%3[aA]", domain_raw)
        if len(host_and_port) != 2:
            raise DIDTargetValidationError("Malformed percent-encoded port in DID domain")
        hostname_raw, port_str = host_and_port
        if (
            not port_str
            or not port_str.isdigit()
            or (len(port_str) > 1 and port_str.startswith("0"))
        ):
            raise DIDTargetValidationError("Invalid port in DID domain")
        port = int(port_str)
        if port < 1 or port > 65535:
            raise DIDTargetValidationError("Port out of valid TCP range")
        if port not in allowed_ports:
            raise DIDTargetValidationError(f"Port {port} is not allowed for did:web resolution")
    else:
        hostname_raw = domain_raw

    if "%" in hostname_raw:
        raise DIDTargetValidationError("Percent-encoding is not permitted in DID hostname")

    hostname = hostname_raw.lower()

    if _is_ip_literal(hostname):
        raise DIDTargetValidationError("Raw IP literals are not permitted in did:web domains")

    if (
        len(hostname) > 253
        or hostname.startswith(".")
        or hostname.endswith(".")
        or ".." in hostname
    ):
        raise DIDTargetValidationError("Invalid hostname length or dot placement")

    labels = hostname.split(".")
    if len(labels) < 2:
        raise DIDTargetValidationError("DID domain must be a fully-qualified public hostname")

    for label in labels:
        if not _DNS_LABEL_RE.match(label):
            raise DIDTargetValidationError(f"Invalid DNS label in DID domain: {label!r}")

    tld = labels[-1]
    if tld.isdigit() or tld in _RESERVED_TLDS:
        raise DIDTargetValidationError(f"Disallowed top-level domain: {tld!r}")

    # Validate optional W3C did:web path segments
    for segment in path_parts:
        if not segment:
            raise DIDTargetValidationError("Empty path segment in DID")
        if segment in (".", ".."):
            raise DIDTargetValidationError("Dot path segments are not permitted in DID")
        if not _PATH_SEGMENT_RE.match(segment):
            raise DIDTargetValidationError(f"Malformed path segment in DID: {segment!r}")

    path = f"/{'/'.join(path_parts)}/did.json" if path_parts else "/.well-known/did.json"
    port_suffix = "" if port == 443 else f":{port}"
    url = f"https://{hostname}{port_suffix}{path}"

    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query != ""
        or parsed.fragment != ""
        or parsed.hostname != hostname
        or (parsed.port or 443) != port
    ):
        raise DIDTargetValidationError("Constructed did:web URL failed integrity validation")

    return hostname, port, path, url


def resolve_and_validate_host_ips(hostname: str, port: int = 443) -> tuple[str, ...]:
    """Resolve *hostname* via ``socket.getaddrinfo`` and verify all returned IPs are global."""
    try:
        addrinfo = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise DIDResolutionError(f"DNS lookup failed for {hostname}: {exc}") from exc

    resolved_ips: list[str] = []
    seen: set[str] = set()
    for _family, _socktype, _proto, _canonname, sockaddr in addrinfo:
        ip_str = sockaddr[0]
        if ip_str not in seen:
            seen.add(ip_str)
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise DIDTargetValidationError(f"No IP addresses resolved for {hostname}")

    for ip_str in resolved_ips:
        if not is_global_unicast_ip(ip_str):
            raise DIDTargetValidationError(
                f"Host {hostname} resolved to non-global IP address: {ip_str}"
            )

    return tuple(resolved_ips)


def validate_did_web_target(
    did: str,
    *,
    allowed_ports: Sequence[int] = DEFAULT_ALLOWED_PORTS,
) -> ValidatedDIDTarget:
    """Validate a ``did:web`` identifier and resolve + verify all target IP addresses."""
    hostname, port, path, url = parse_and_validate_did_web(did, allowed_ports=allowed_ports)
    resolved_ips = resolve_and_validate_host_ips(hostname, port)
    return ValidatedDIDTarget(
        did=did,
        hostname=hostname,
        port=port,
        path=path,
        url=url,
        resolved_ips=resolved_ips,
    )


class _BlockedHTTPAdapter(BaseAdapter):
    """Adapter that unconditionally blocks plain HTTP requests."""

    def send(self, request, **kwargs):  # pragma: no cover - defense in depth
        raise DIDTargetValidationError(
            "Plain HTTP requests are not permitted for did:web resolution"
        )

    def close(self) -> None:
        return None


def _make_pinned_pool_cls(
    expected_hostname: str,
    expected_port: int,
    pinned_ips: tuple[str, ...],
):
    """Build a urllib3 HTTPSConnectionPool subclass pinned to *pinned_ips*.

    Connects directly to the validated IP addresses without performing a second
    DNS lookup while keeping ``self.host`` set to *expected_hostname* so TLS SNI,
    certificate hostname verification, and the HTTP Host header remain intact.
    """

    class _PinnedHTTPSConnection(HTTPSConnection):
        def _new_conn(self) -> socket.socket:
            if self.host.lower() != expected_hostname.lower() or self.port != expected_port:
                raise DIDTargetValidationError(
                    f"Unexpected connection target {self.host}:{self.port}"
                )

            last_err: OSError | None = None
            for ip_str in pinned_ips:
                family = socket.AF_INET6 if ":" in ip_str else socket.AF_INET
                sock: socket.socket | None = None
                try:
                    sock = socket.socket(family, socket.SOCK_STREAM)
                    if self.socket_options:
                        for opt in self.socket_options:
                            sock.setsockopt(*opt)
                    if self.timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                        sock.settimeout(self.timeout)
                    if self.source_address:
                        sock.bind(self.source_address)
                    sock.connect((ip_str, self.port))
                    sys.audit("http.client.connect", self, self.host, self.port)
                    return sock
                except TimeoutError as exc:
                    last_err = exc
                    if sock is not None:
                        sock.close()
                except OSError as exc:
                    last_err = exc
                    if sock is not None:
                        sock.close()

            if isinstance(last_err, TimeoutError):
                raise ConnectTimeoutError(
                    self,
                    f"Connection to {self.host} timed out. (connect timeout={self.timeout})",
                ) from last_err
            raise NewConnectionError(
                self, f"Failed to establish a new connection to {self.host}: {last_err}"
            ) from last_err

    class _PinnedHTTPSConnectionPool(HTTPSConnectionPool):
        ConnectionCls = _PinnedHTTPSConnection

    return _PinnedHTTPSConnectionPool


class PinnedHTTPSAdapter(HTTPAdapter):
    """requests HTTPAdapter that pins connections to pre-validated IP addresses."""

    def __init__(
        self,
        expected_hostname: str,
        expected_port: int,
        pinned_ips: tuple[str, ...],
        **kwargs: Any,
    ) -> None:
        self._expected_hostname = expected_hostname
        self._expected_port = expected_port
        self._pinned_ips = pinned_ips
        self._pool_cls = _make_pinned_pool_cls(expected_hostname, expected_port, pinned_ips)
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs) -> None:
        super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)
        self.poolmanager.pool_classes_by_scheme = {"https": self._pool_cls}

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        raise DIDTargetValidationError("Proxies are not permitted for did:web resolution")


def _read_bounded_json(response: requests.Response, max_bytes: int) -> dict[str, Any] | None:
    """Read response body up to *max_bytes* and parse as a JSON object."""
    content_length = response.headers.get("Content-Length")
    if content_length is not None:
        try:
            parsed_length = int(content_length)
        except ValueError:
            parsed_length = None
        if parsed_length is not None and parsed_length > max_bytes:
            raise DIDResponseSizeError(
                f"DID document Content-Length {content_length} exceeds limit of {max_bytes} bytes"
            )

    chunks: list[bytes] = []
    total_bytes = 0
    for chunk in response.iter_content(chunk_size=8192):
        if not chunk:
            continue
        total_bytes += len(chunk)
        if total_bytes > max_bytes:
            raise DIDResponseSizeError(
                f"DID document body exceeded maximum allowed size of {max_bytes} bytes"
            )
        chunks.append(chunk)

    raw_body = b"".join(chunks)
    document = json.loads(raw_body.decode("utf-8"))
    if not isinstance(document, dict):
        raise ValueError("DID document JSON root must be an object")
    return document


def fetch_did_document(
    target: ValidatedDIDTarget,
    *,
    timeout: float = 10.0,
    max_bytes: int = MAX_DID_DOCUMENT_BYTES,
) -> dict[str, Any] | None:
    """Fetch a validated ``did:web`` document over pinned HTTPS without redirects."""
    adapter = PinnedHTTPSAdapter(target.hostname, target.port, target.resolved_ips)
    with requests.Session() as session:
        session.trust_env = False
        session.mount("https://", adapter)
        session.mount("http://", _BlockedHTTPAdapter())
        with session.get(
            target.url,
            timeout=timeout,
            verify=True,
            allow_redirects=False,
            stream=True,
        ) as response:
            if response.is_redirect or 300 <= response.status_code < 400:
                return None
            if response.status_code != 200:
                return None
            return _read_bounded_json(response, max_bytes)
