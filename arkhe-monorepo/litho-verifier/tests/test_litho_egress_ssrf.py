#!/usr/bin/env python3
"""Testes de consumidor/integração anti-SSRF e limite de leitura para fetch_url e notify_slack."""

import email.message
import io
import logging
import socket
import sys
import urllib.request
from pathlib import Path
from typing import Any

import pytest

LITHO_DIR = Path(__file__).resolve().parent.parent
if str(LITHO_DIR) not in sys.path:
    sys.path.insert(0, str(LITHO_DIR))

import litho_batch  # noqa: E402
import litho_updater  # noqa: E402


class _FakeHTTPResponse:
    """Resposta HTTP simulada compatível com urllib.request.OpenerDirector e context manager."""

    def __init__(
        self,
        body: bytes,
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
        url: str = "https://www.nanoscribe.com/quantum-x-shape",
    ) -> None:
        self._stream = io.BytesIO(body)
        self.code = status
        self.status = status
        self.msg = "OK" if status == 200 else "Found"
        self.url = url
        self.closed = False
        self.entered = False
        self.exited = False
        msg = email.message.Message()
        for k, v in (headers or {}).items():
            msg[k] = v
        self.headers = msg

    def info(self) -> email.message.Message:
        return self.headers

    def geturl(self) -> str:
        return self.url

    def getcode(self) -> int:
        return self.code

    def read(self, amt: int | None = None) -> bytes:
        if amt is None:
            return self._stream.read()
        return self._stream.read(amt)

    def close(self) -> None:
        self.closed = True
        self._stream.close()

    def __enter__(self) -> "_FakeHTTPResponse":
        self.entered = True
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.exited = True
        self.close()


def _fake_addrinfo(ip: str, port: int = 443) -> list[tuple[Any, ...]]:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sockaddr = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
    return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)]


def test_fetch_url_rejects_file_imds_private_redirect_and_oversized_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """fetch_url bloqueia file://, IMDS IPv4/IPv6, IPs privados, 302 e corpo > MAX_RESPONSE_BYTES."""
    socket_attempts: list[Any] = []

    def _forbid_socket(*args: Any, **kwargs: Any) -> Any:
        socket_attempts.append((args, kwargs))
        raise AssertionError("Nenhum socket deveria ser aberto para URL bloqueada")

    monkeypatch.setattr(socket, "create_connection", _forbid_socket)

    # 1. file://, IMDS IPv4, IMDS IPv6 ULA, loopback e RFC1918 são bloqueados antes do socket
    blocked_urls = [
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "https://[fd00:ec2::254]/",
        "https://127.0.0.1/",
        "https://[::1]/",
        "https://10.0.0.1/internal",
        "https://172.16.0.1/internal",
        "https://192.168.1.1/internal",
        "http://www.nanoscribe.com/quantum-x-shape",
    ]
    for bad_url in blocked_urls:
        assert litho_updater.fetch_url(bad_url) is None, f"URL deveria ser rejeitada: {bad_url}"
    assert socket_attempts == []

    # 2. DNS resolvendo para IP privado/loopback/IMDS também é bloqueado antes do socket
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: _fake_addrinfo("169.254.169.254", int(port)),
    )
    assert litho_updater.fetch_url("https://rebind.example.com/spec") is None
    assert socket_attempts == []

    # 3. Redirecionamento 302 é rejeitado pelo NoRedirectHandler real sem seguir Location
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: _fake_addrinfo("93.184.216.34", int(port)),
    )
    redirect_calls: list[str] = []

    def _fake_https_open_redirect(
        self: urllib.request.HTTPSHandler, req: urllib.request.Request
    ) -> _FakeHTTPResponse:
        redirect_calls.append(req.full_url)
        return _FakeHTTPResponse(
            b"Found",
            status=302,
            headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            url=req.full_url,
        )

    monkeypatch.setattr(urllib.request.HTTPSHandler, "https_open", _fake_https_open_redirect)
    assert litho_updater.fetch_url("https://www.nanoscribe.com/quantum-x-shape") is None
    assert redirect_calls == ["https://www.nanoscribe.com/quantum-x-shape"]

    # 4. Corpo acima de MAX_RESPONSE_BYTES (sem Content-Length — streaming chunked) é rejeitado
    oversized_response = _FakeHTTPResponse(
        b"A" * (litho_updater.MAX_RESPONSE_BYTES + 1),
        status=200,
    )
    monkeypatch.setattr(
        urllib.request.HTTPSHandler,
        "https_open",
        lambda self, req: oversized_response,
    )
    assert litho_updater.fetch_url("https://www.nanoscribe.com/quantum-x-shape") is None
    assert oversized_response.entered is True
    assert oversized_response.exited is True

    # 5. Corpo com Content-Length acima de MAX_RESPONSE_BYTES é rejeitado antecipadamente
    oversized_cl_response = _FakeHTTPResponse(
        b"ok",
        status=200,
        headers={"Content-Length": str(litho_updater.MAX_RESPONSE_BYTES + 1024)},
    )
    monkeypatch.setattr(
        urllib.request.HTTPSHandler,
        "https_open",
        lambda self, req: oversized_cl_response,
    )
    assert litho_updater.fetch_url("https://www.nanoscribe.com/quantum-x-shape") is None
    assert oversized_cl_response.exited is True

    # 6. Resposta HTTPS pública válida dentro do limite é retornada e fechada via with
    valid_response = _FakeHTTPResponse(
        b"<html>resolution 100 nm</html>",
        status=200,
        headers={"Content-Length": "30"},
    )
    monkeypatch.setattr(
        urllib.request.HTTPSHandler,
        "https_open",
        lambda self, req: valid_response,
    )
    html = litho_updater.fetch_url("https://www.nanoscribe.com/quantum-x-shape")
    assert html == "<html>resolution 100 nm</html>"
    assert valid_response.entered is True
    assert valid_response.exited is True


def test_notify_slack_requires_https_hooks_slack_com_and_blocks_ssrf(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """notify_slack exige https://hooks.slack.com e bloqueia file://, IMDS e hosts arbitrários antes do socket."""
    socket_attempts: list[Any] = []
    opener_attempts: list[Any] = []

    def _forbid_socket(*args: Any, **kwargs: Any) -> Any:
        socket_attempts.append((args, kwargs))
        raise AssertionError("Nenhum socket deveria ser aberto para webhook bloqueado")

    def _forbid_build_opener(*args: Any, **kwargs: Any) -> Any:
        opener_attempts.append((args, kwargs))
        raise AssertionError("Nenhum opener deveria ser criado para webhook bloqueado")

    monkeypatch.setattr(socket, "create_connection", _forbid_socket)
    monkeypatch.setattr(urllib.request, "build_opener", _forbid_build_opener)

    blocked_webhooks = [
        "file:///etc/passwd",
        "http://169.254.169.254/",
        "https://[fd00:ec2::254]/services/T/B/X",
        "http://hooks.slack.com/services/T000/B000/XXXX",
        "https://evil.example.com/services/T000/B000/XXXX",
        "https://hooks.slack.com.evil.example/services/T000/B000/XXXX",
        "https://hooks.slack.com@evil.example/services/T000/B000/XXXX",
    ]
    with caplog.at_level(logging.WARNING):
        for bad_webhook in blocked_webhooks:
            litho_batch.notify_slack(bad_webhook, [])

    assert socket_attempts == []
    assert opener_attempts == []
    assert "anti-SSRF" in caplog.text

    # Também bloqueia se hooks.slack.com resolver via DNS para IP privado/loopback
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: _fake_addrinfo("127.0.0.1", int(port)),
    )
    litho_batch.notify_slack("https://hooks.slack.com/services/T000/B000/XXXX", [])
    assert socket_attempts == []
    assert opener_attempts == []

    # Restaura build_opener real para testar 302, resposta > 64 KiB e caminho válido com `with`
    monkeypatch.undo()
    monkeypatch.setattr(socket, "create_connection", _forbid_socket)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: _fake_addrinfo("54.230.1.1", int(port)),
    )

    # Redirecionamento 302 no Slack é bloqueado
    redirect_calls: list[str] = []

    def _fake_slack_redirect(
        self: urllib.request.HTTPSHandler, req: urllib.request.Request
    ) -> _FakeHTTPResponse:
        redirect_calls.append(req.full_url)
        return _FakeHTTPResponse(
            b"redirect",
            status=302,
            headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            url=req.full_url,
        )

    monkeypatch.setattr(urllib.request.HTTPSHandler, "https_open", _fake_slack_redirect)
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        litho_batch.notify_slack("https://hooks.slack.com/services/T000/B000/XXXX", [])
    assert redirect_calls == ["https://hooks.slack.com/services/T000/B000/XXXX"]
    assert "Erro ao notificar Slack" in caplog.text

    # Corpo acima de MAX_SLACK_RESPONSE_BYTES (64 KiB) é rejeitado e fechado via with
    oversized_slack_resp = _FakeHTTPResponse(
        b"X" * (litho_updater.MAX_SLACK_RESPONSE_BYTES + 1),
        status=200,
    )
    monkeypatch.setattr(
        urllib.request.HTTPSHandler,
        "https_open",
        lambda self, req: oversized_slack_resp,
    )
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        litho_batch.notify_slack("https://hooks.slack.com/services/T000/B000/XXXX", [])
    assert oversized_slack_resp.entered is True
    assert oversized_slack_resp.exited is True
    assert "anti-SSRF" in caplog.text

    # Caminho válido: https://hooks.slack.com com IP global e resposta <= 64 KiB fechada via with
    ok_slack_resp = _FakeHTTPResponse(b"ok", status=200, headers={"Content-Length": "2"})
    monkeypatch.setattr(
        urllib.request.HTTPSHandler,
        "https_open",
        lambda self, req: ok_slack_resp,
    )
    caplog.clear()
    with caplog.at_level(logging.INFO):
        litho_batch.notify_slack("https://hooks.slack.com/services/T000/B000/XXXX", [])
    assert ok_slack_resp.entered is True
    assert ok_slack_resp.exited is True
    assert "Notificação Slack enviada." in caplog.text


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "https://[::ffff:169.254.169.254]/",
        "https://[::ffff:127.0.0.1]/",
        "https://hooks.slack.com:99999/services/T/B/X",
        "https://hooks.slack.com/services/T/B/X\r\nX-Injected: 1",
    ],
)
def test_validate_outbound_https_url_rejects_smuggling_and_ipv4_mapped_ipv6(
    bad_url: str,
) -> None:
    """Validador rejeita IPv4-mapped IPv6 privado, portas inválidas e caracteres de controle."""
    with pytest.raises(litho_updater.OutboundEgressError):
        litho_updater.validate_outbound_https_url(bad_url)
