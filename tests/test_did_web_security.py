"""Unit tests for outbound target validation in W3C did:web resolution."""

from __future__ import annotations

import json
import os
import socket
import sys
from unittest.mock import MagicMock, patch

import pytest

_DID_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "arkhe-monorepo", "bloco_470", "did")
)
if _DID_DIR not in sys.path:
    sys.path.insert(0, _DID_DIR)

import did_cache_v13  # noqa: E402
import did_cache_v15  # noqa: E402
import did_web_server_v13  # noqa: E402
from did_web_security import (  # noqa: E402
    DIDResponseSizeError,
    DIDTargetValidationError,
    PinnedHTTPSAdapter,
    ValidatedDIDTarget,
    fetch_did_document,
    is_global_unicast_ip,
    parse_and_validate_did_web,
    resolve_and_validate_host_ips,
)


def _addrinfo_for(*ips: str, port: int = 443):
    results = []
    for ip in ips:
        if ":" in ip:
            results.append((socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ip, port, 0, 0)))
        else:
            results.append((socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)))
    return results


def _mock_response(
    status_code: int = 200, body: bytes = b'{"id": "did:web:example.com"}', headers=None
):
    resp = MagicMock()
    resp.status_code = status_code
    resp.is_redirect = 300 <= status_code < 400
    resp.headers = dict(headers or {})
    resp.iter_content.return_value = [body]
    resp.__enter__.return_value = resp
    resp.__exit__.return_value = False
    return resp


class TestParseAndValidateDidWeb:
    def test_valid_root_did(self):
        hostname, port, path, url = parse_and_validate_did_web("did:web:example.com")
        assert hostname == "example.com"
        assert port == 443
        assert path == "/.well-known/did.json"
        assert url == "https://example.com/.well-known/did.json"

    def test_valid_path_did_and_uppercase_host(self):
        hostname, port, path, url = parse_and_validate_did_web(
            "did:web:Example.COM:users:alice-1_2.3"
        )
        assert hostname == "example.com"
        assert port == 443
        assert path == "/users/alice-1_2.3/did.json"
        assert url == "https://example.com/users/alice-1_2.3/did.json"

    def test_percent_encoded_port_443_allowed(self):
        hostname, port, path, url = parse_and_validate_did_web("did:web:example.com%3A443")
        assert hostname == "example.com"
        assert port == 443
        assert url == "https://example.com/.well-known/did.json"

    def test_percent_encoded_custom_port_rejected_by_default_and_allowed_via_allowlist(self):
        with pytest.raises(DIDTargetValidationError):
            parse_and_validate_did_web("did:web:example.com%3A8443")

        hostname, port, path, url = parse_and_validate_did_web(
            "did:web:example.com%3a8443:u:a", allowed_ports=(443, 8443)
        )
        assert hostname == "example.com"
        assert port == 8443
        assert path == "/u/a/did.json"
        assert url == "https://example.com:8443/u/a/did.json"

    @pytest.mark.parametrize(
        "bad_did",
        [
            "",
            "example.com",
            "did:key:z6Mkexample",
            "did:web:",
            "did:web:localhost",
            "did:web:sub.localhost",
            "did:web:service.local",
            "did:web:metadata.internal",
            "did:web:127.0.0.1",
            "did:web:10.0.0.1",
            "did:web:169.254.169.254",
            "did:web:192.168.1.1",
            "did:web:0177.0.0.1",
            "did:web:2130706433",
            "did:web:[::1]",
            "did:web:example.com/admin",
            "did:web:example.com\\admin",
            "did:web:example.com?foo=bar",
            "did:web:example.com#frag",
            "did:web:user@example.com",
            "did:web:user:pass@example.com",
            "did:web:example.com%2Fadmin",
            "did:web:example.com%40evil.com",
            "did:web:example.com%3Ffoo=1",
            "did:web:example.com%3A8080",
            "did:web:example.com%3A0443",
            "did:web:example.com%3A99999",
            "did:web:example.com%3Aabc",
            "did:web:example.com:..",
            "did:web:example.com:.",
            "did:web:example.com::a",
            "did:web:example.com:a:",
            "did:web:example.com:café",
            "did:web:exämple.com",
            "did:web:example.com:a%2fb",
            "did:web:example.com\n",
            "did:web:example.com ",
        ],
    )
    def test_rejects_malformed_and_injected_dids(self, bad_did):
        with pytest.raises(DIDTargetValidationError):
            parse_and_validate_did_web(bad_did)


class TestIpValidationAndDnsRebinding:
    @pytest.mark.parametrize(
        "ip_str,expected",
        [
            ("93.184.216.34", True),
            ("1.1.1.1", True),
            ("2606:2800:220:1:248:1893:25c8:1946", True),
            # Loopback
            ("127.0.0.1", False),
            ("127.255.255.254", False),
            ("::1", False),
            # RFC1918 private
            ("10.0.0.1", False),
            ("172.16.0.1", False),
            ("192.168.1.1", False),
            # Cloud metadata & link-local
            ("169.254.169.254", False),
            ("fe80::1", False),
            ("fd00:ec2::254", False),
            # Multicast, unspecified, reserved, CGNAT
            ("224.0.0.1", False),
            ("ff02::1", False),
            ("0.0.0.0", False),
            ("::", False),
            ("240.0.0.1", False),
            ("100.64.0.1", False),
            # IPv4-mapped IPv6 (both private and public mapped)
            ("::ffff:127.0.0.1", False),
            ("::ffff:169.254.169.254", False),
            ("::ffff:93.184.216.34", False),
        ],
    )
    def test_is_global_unicast_ip(self, ip_str, expected):
        assert is_global_unicast_ip(ip_str) is expected

    @pytest.mark.parametrize(
        "ips",
        [
            ("127.0.0.1",),
            ("10.0.0.1",),
            ("172.16.5.4",),
            ("192.168.0.10",),
            ("169.254.169.254",),
            ("::1",),
            ("fe80::1",),
            ("fd00:ec2::254",),
            ("::ffff:93.184.216.34",),
            # Dual-stack: one public IPv4 + one private/loopback IPv6 -> must reject
            ("93.184.216.34", "fd00::1"),
            ("93.184.216.34", "::1"),
            ("93.184.216.34", "169.254.169.254"),
        ],
    )
    def test_rejects_non_global_and_dual_stack_private_dns(self, ips):
        with patch("did_web_security.socket.getaddrinfo", return_value=_addrinfo_for(*ips)):
            with pytest.raises(DIDTargetValidationError):
                resolve_and_validate_host_ips("example.com", 443)

    def test_accepts_all_global_dual_stack_dns(self):
        with patch(
            "did_web_security.socket.getaddrinfo",
            return_value=_addrinfo_for("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"),
        ):
            ips = resolve_and_validate_host_ips("example.com", 443)
            assert ips == ("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946")

    def test_pinned_https_connection_connects_to_validated_ip_without_second_dns_lookup(self):
        adapter = PinnedHTTPSAdapter("example.com", 443, ("93.184.216.34",))
        conn_cls = adapter._pool_cls.ConnectionCls
        conn = conn_cls("example.com", port=443)

        mock_sock = MagicMock()
        with (
            patch("did_web_security.socket.socket", return_value=mock_sock) as sock_ctor,
            patch(
                "did_web_security.socket.getaddrinfo",
                side_effect=AssertionError("Second DNS lookup must not occur"),
            ),
        ):
            result = conn._new_conn()

        assert result is mock_sock
        sock_ctor.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
        mock_sock.connect.assert_called_once_with(("93.184.216.34", 443))
        # Hostname preserved on HTTPSConnection for TLS SNI and cert verification
        assert conn.host == "example.com"


class TestFetchDidDocument:
    def _target(self) -> ValidatedDIDTarget:
        return ValidatedDIDTarget(
            did="did:web:example.com",
            hostname="example.com",
            port=443,
            path="/.well-known/did.json",
            url="https://example.com/.well-known/did.json",
            resolved_ips=("93.184.216.34",),
        )

    def test_fetches_valid_document_with_verify_true_and_no_redirects(self):
        expected_doc = {"id": "did:web:example.com"}
        resp = _mock_response(200, json.dumps(expected_doc).encode("utf-8"))

        with patch("did_web_security.requests.Session.get", return_value=resp) as mock_get:
            doc = fetch_did_document(self._target(), timeout=7)

        assert doc == expected_doc
        mock_get.assert_called_once_with(
            "https://example.com/.well-known/did.json",
            timeout=7,
            verify=True,
            allow_redirects=False,
            stream=True,
        )

    @pytest.mark.parametrize("status_code", [301, 302, 303, 307, 308])
    def test_rejects_http_redirects(self, status_code):
        resp = _mock_response(
            status_code, b"", headers={"Location": "http://169.254.169.254/latest/meta-data/"}
        )
        with patch("did_web_security.requests.Session.get", return_value=resp):
            assert fetch_did_document(self._target()) is None

    def test_enforces_max_response_body_size_via_content_length(self):
        resp = _mock_response(200, b"{}", headers={"Content-Length": "2048"})
        with patch("did_web_security.requests.Session.get", return_value=resp):
            with pytest.raises(DIDResponseSizeError):
                fetch_did_document(self._target(), max_bytes=1024)

    def test_enforces_max_response_body_size_when_streaming(self):
        resp = _mock_response(200, b'{"a": "' + (b"x" * 2048) + b'"}')
        with patch("did_web_security.requests.Session.get", return_value=resp):
            with pytest.raises(DIDResponseSizeError):
                fetch_did_document(self._target(), max_bytes=1024)


class TestDIDWebManagerAndFlaskRoute:
    def test_dns_txt_indirection_blocks_private_target(self):
        mock_answer = MagicMock()
        mock_answer.strings = [b"did:web:127.0.0.1"]
        mock_resolver = MagicMock()
        mock_resolver.resolve.return_value = [mock_answer]

        with (
            patch("did_web_server_v13.dns.resolver.Resolver", return_value=mock_resolver),
            patch("did_web_security.requests.Session.get") as mock_get,
        ):
            with pytest.raises(DIDTargetValidationError):
                did_web_server_v13.DIDWebManager.resolve_did_web(
                    "did:web:example.com", use_dns=True
                )
            mock_get.assert_not_called()

    def test_dns_txt_indirection_blocks_hostname_resolving_to_rfc1918(self):
        mock_answer = MagicMock()
        mock_answer.strings = [b"did:web:internal.corp.example"]
        mock_resolver = MagicMock()
        mock_resolver.resolve.return_value = [mock_answer]

        with (
            patch("did_web_server_v13.dns.resolver.Resolver", return_value=mock_resolver),
            patch("did_web_security.socket.getaddrinfo", return_value=_addrinfo_for("10.0.0.5")),
            patch("did_web_security.requests.Session.get") as mock_get,
        ):
            with pytest.raises(DIDTargetValidationError):
                did_web_server_v13.DIDWebManager.resolve_did_web(
                    "did:web:example.com", use_dns=True
                )
            mock_get.assert_not_called()

    def test_dns_txt_indirection_allows_valid_public_target(self):
        mock_answer = MagicMock()
        mock_answer.strings = [b"did:web:target.example.com"]
        mock_resolver = MagicMock()
        mock_resolver.resolve.return_value = [mock_answer]
        expected_doc = {"id": "did:web:target.example.com"}

        with (
            patch("did_web_server_v13.dns.resolver.Resolver", return_value=mock_resolver),
            patch(
                "did_web_security.socket.getaddrinfo", return_value=_addrinfo_for("93.184.216.34")
            ),
            patch(
                "did_web_security.requests.Session.get",
                return_value=_mock_response(200, json.dumps(expected_doc).encode("utf-8")),
            ),
        ):
            doc = did_web_server_v13.DIDWebManager.resolve_did_web(
                "did:web:example.com", use_dns=True
            )
            assert doc == expected_doc

    @pytest.mark.parametrize(
        "route_did",
        [
            "did:web:127.0.0.1",
            "did:web:169.254.169.254",
            "did:web:10.0.0.1",
            "did:web:localhost",
            "did:web:example.com/evil",
            "did:web:user@example.com",
            "did:web:example.com%253A8080",
            "127.0.0.1",
        ],
    )
    def test_flask_route_returns_400_for_rejected_targets(self, route_did):
        client = did_web_server_v13.app.test_client()
        with patch("did_web_security.requests.Session.get") as mock_get:
            response = client.get(f"/api/did/web/resolve/{route_did}")
            assert response.status_code == 400
            assert "error" in response.get_json()
            mock_get.assert_not_called()

    def test_flask_route_returns_400_when_domain_resolves_to_private_ip(self):
        client = did_web_server_v13.app.test_client()
        mock_resolver = MagicMock()
        mock_resolver.resolve.return_value = []

        with (
            patch("did_web_server_v13.dns.resolver.Resolver", return_value=mock_resolver),
            patch(
                "did_web_security.socket.getaddrinfo", return_value=_addrinfo_for("192.168.1.50")
            ),
            patch("did_web_security.requests.Session.get") as mock_get,
        ):
            response = client.get("/api/did/web/resolve/did:web:internal.example.com")
            assert response.status_code == 400
            mock_get.assert_not_called()

    def test_flask_route_returns_200_for_valid_public_did(self):
        client = did_web_server_v13.app.test_client()
        mock_resolver = MagicMock()
        mock_resolver.resolve.return_value = []
        expected_doc = {"id": "did:web:example.com"}

        with (
            patch("did_web_server_v13.dns.resolver.Resolver", return_value=mock_resolver),
            patch(
                "did_web_security.socket.getaddrinfo", return_value=_addrinfo_for("93.184.216.34")
            ),
            patch(
                "did_web_security.requests.Session.get",
                return_value=_mock_response(200, json.dumps(expected_doc).encode("utf-8")),
            ),
        ):
            response = client.get("/api/did/web/resolve/did:web:example.com")
            assert response.status_code == 200
            assert response.get_json() == expected_doc

    def test_flask_route_returns_404_when_valid_public_did_not_found(self):
        client = did_web_server_v13.app.test_client()
        mock_resolver = MagicMock()
        mock_resolver.resolve.return_value = []

        with (
            patch("did_web_server_v13.dns.resolver.Resolver", return_value=mock_resolver),
            patch(
                "did_web_security.socket.getaddrinfo", return_value=_addrinfo_for("93.184.216.34")
            ),
            patch("did_web_security.requests.Session.get", return_value=_mock_response(404, b"")),
        ):
            response = client.get("/api/did/web/resolve/did:web:example.com")
            assert response.status_code == 404


class TestCacheResolvers:
    def test_v15_cache_resolver_rejects_private_and_malformed_targets(self):
        resolver = did_cache_v15.DIDResolverWithCacheV15(cache=MagicMock())

        with patch("did_web_security.requests.Session.get") as mock_get:
            with pytest.raises(DIDTargetValidationError):
                resolver._resolve_did_web("did:web:169.254.169.254")
            with pytest.raises(DIDTargetValidationError):
                resolver._resolve_did_web("did:web:example.com/admin")
            mock_get.assert_not_called()

        with (
            patch("did_web_security.socket.getaddrinfo", return_value=_addrinfo_for("10.0.0.2")),
            patch("did_web_security.requests.Session.get") as mock_get,
        ):
            with pytest.raises(DIDTargetValidationError):
                resolver._resolve_did_web("did:web:private.example.com")
            mock_get.assert_not_called()

    def test_v15_cache_resolver_resolves_valid_public_did_and_blocks_redirect(self):
        resolver = did_cache_v15.DIDResolverWithCacheV15(cache=MagicMock())
        expected_doc = {"id": "did:web:example.com:u:a"}

        with (
            patch(
                "did_web_security.socket.getaddrinfo", return_value=_addrinfo_for("93.184.216.34")
            ),
            patch(
                "did_web_security.requests.Session.get",
                return_value=_mock_response(200, json.dumps(expected_doc).encode("utf-8")),
            ) as mock_get,
        ):
            doc = resolver._resolve_did_web("did:web:example.com:u:a")
            assert doc == expected_doc
            mock_get.assert_called_once_with(
                "https://example.com/u/a/did.json",
                timeout=10,
                verify=True,
                allow_redirects=False,
                stream=True,
            )

        with (
            patch(
                "did_web_security.socket.getaddrinfo", return_value=_addrinfo_for("93.184.216.34")
            ),
            patch(
                "did_web_security.requests.Session.get",
                return_value=_mock_response(
                    302, b"", headers={"Location": "http://127.0.0.1/secret"}
                ),
            ),
        ):
            assert resolver._resolve_did_web("did:web:example.com") is None

    def test_v13_cache_resolver_delegates_validation(self):
        resolver = did_cache_v13.DIDResolverWithCache(cache=MagicMock())
        with patch("did_web_security.requests.Session.get") as mock_get:
            with pytest.raises(DIDTargetValidationError):
                resolver._resolve_did_web("did:web:127.0.0.1")
            mock_get.assert_not_called()
