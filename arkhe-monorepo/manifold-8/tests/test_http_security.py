"""Testes de autenticação Bearer, limite de corpo e hardening HTTP no Manifold-8."""

import asyncio
import importlib
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
import requests

MANIFOLD_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if MANIFOLD_ROOT not in sys.path:
    sys.path.insert(0, MANIFOLD_ROOT)

from simulators.http_security import (  # noqa: E402
    DEFAULT_MAX_BODY_BYTES,
    InvalidContentLengthError,
    PayloadTooLargeError,
    parse_content_length,
    verify_bearer_token,
)
from src.arkhe_bridge import ArkheBridge, ArkhePriority  # noqa: E402
from src.config import Settings  # noqa: E402


def _start_server(handler_cls) -> tuple[HTTPServer, int, threading.Thread]:
    server = HTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, thread


def _raw_http_request(
    port: int,
    method: str,
    path: str,
    headers: dict[str, str],
    body: bytes = b"",
) -> tuple[int, str]:
    """Envia requisição HTTP crua via socket sem aguardar envio de corpo excessivo."""
    lines = [f"{method} {path} HTTP/1.1", f"Host: 127.0.0.1:{port}"]
    for key, value in headers.items():
        lines.append(f"{key}: {value}")
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body

    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(raw)
        sock.settimeout(5)
        chunks = []
        while True:
            try:
                data = sock.recv(4096)
            except TimeoutError:
                break
            if not data:
                break
            chunks.append(data)
            if b"\r\n\r\n" in b"".join(chunks):
                break
    response = b"".join(chunks).decode("latin-1")
    status_line = response.splitlines()[0]
    status_code = int(status_line.split(" ")[1])
    return status_code, response


class TestHttpSecurityHelpers:
    def test_verify_bearer_fails_closed_when_key_missing_or_empty(self, monkeypatch):
        monkeypatch.delenv("ARKHE_API_KEY", raising=False)
        assert not verify_bearer_token("Bearer anything")
        monkeypatch.setenv("ARKHE_API_KEY", "")
        assert not verify_bearer_token("Bearer anything")
        monkeypatch.setenv("ARKHE_API_KEY", "   ")
        assert not verify_bearer_token("Bearer    ")

    def test_verify_bearer_checks_scheme_and_token(self, monkeypatch):
        monkeypatch.setenv("ARKHE_API_KEY", "secret-token-123")
        assert verify_bearer_token("Bearer secret-token-123")
        assert verify_bearer_token("bearer secret-token-123")
        assert not verify_bearer_token(None)
        assert not verify_bearer_token("")
        assert not verify_bearer_token("Basic secret-token-123")
        assert not verify_bearer_token("Bearer ")
        assert not verify_bearer_token("Bearer wrong-token")

    def test_parse_content_length_bounds_and_validation(self):
        assert parse_content_length(None, 1024) == 0
        assert parse_content_length("0", 1024) == 0
        assert parse_content_length("512", 1024) == 512
        assert parse_content_length("1024", 1024) == 1024

        for bad in ("", "-1", "-100", "abc", "12.3", "+10", "10 20"):
            with pytest.raises(InvalidContentLengthError):
                parse_content_length(bad, 1024)

        with pytest.raises(PayloadTooLargeError):
            parse_content_length("1025", 1024)


class TestDefaultsAndConfig:
    def test_config_has_no_hardcoded_api_key(self, monkeypatch):
        monkeypatch.delenv("ARKHE_API_KEY", raising=False)
        assert Settings().ARKHE_API_KEY == ""
        assert Settings.from_env().ARKHE_API_KEY == ""

    def test_config_ca_bundle_defaults_empty_and_loads_from_env(self, monkeypatch):
        monkeypatch.delenv("ARKHE_CA_BUNDLE", raising=False)
        assert Settings().ARKHE_CA_BUNDLE == ""
        assert Settings.from_env().ARKHE_CA_BUNDLE == ""

        monkeypatch.setenv("ARKHE_CA_BUNDLE", "/etc/ssl/certs/arkhe-ca.pem")
        assert Settings.from_env().ARKHE_CA_BUNDLE == "/etc/ssl/certs/arkhe-ca.pem"

    def test_simulators_default_host_to_loopback(self, monkeypatch):
        monkeypatch.delenv("HOST", raising=False)
        import simulators.glass5d_sim as glass5d_sim
        import simulators.roquo_sim as roquo_sim
        import simulators.sqc_sim as sqc_sim

        importlib.reload(glass5d_sim)
        importlib.reload(roquo_sim)
        importlib.reload(sqc_sim)

        assert glass5d_sim.HOST == "127.0.0.1"
        assert roquo_sim.HOST == "127.0.0.1"
        assert sqc_sim.HOST == "127.0.0.1"


class TestSimulatorHttpHardening:
    @pytest.fixture
    def glass5d_server(self, tmp_path: Path, monkeypatch):
        import simulators.glass5d_sim as glass5d_sim

        store_path = tmp_path / "records.json"
        monkeypatch.setattr(glass5d_sim, "STORE_PATH", str(store_path))
        monkeypatch.setattr(glass5d_sim, "RECORDS", {})
        server, port, _ = _start_server(glass5d_sim.Glass5DHandler)
        yield port, store_path
        server.shutdown()
        server.server_close()

    @pytest.fixture
    def roquo_server(self, monkeypatch):
        import simulators.roquo_sim as roquo_sim

        monkeypatch.setattr(roquo_sim, "JOBS", {})
        server, port, _ = _start_server(roquo_sim.RoquoHandler)
        yield port
        server.shutdown()
        server.server_close()

    @pytest.fixture
    def sqc_server(self):
        import simulators.sqc_sim as sqc_sim

        server, port, _ = _start_server(sqc_sim.SQCHandler)
        yield port
        server.shutdown()
        server.server_close()

    def test_health_endpoints_are_minimal_and_unauthenticated(
        self, glass5d_server, roquo_server, sqc_server, monkeypatch
    ):
        monkeypatch.delenv("ARKHE_API_KEY", raising=False)
        glass_port, _ = glass5d_server

        for port in (glass_port, roquo_server, sqc_server):
            resp = requests.get(f"http://127.0.0.1:{port}/health", timeout=5)
            assert resp.status_code == 200
            assert resp.json() == {"status": "ok"}

    def test_unauthenticated_requests_rejected_and_store_untouched(
        self, glass5d_server, roquo_server, monkeypatch
    ):
        monkeypatch.setenv("ARKHE_API_KEY", "test-secret-key")
        glass_port, store_path = glass5d_server

        r_write = requests.post(
            f"http://127.0.0.1:{glass_port}/write",
            json={"dataset": "probe", "data": {"marker": "unauth-write"}},
            timeout=5,
        )
        r_datasets = requests.get(f"http://127.0.0.1:{glass_port}/datasets", timeout=5)
        r_read = requests.get(f"http://127.0.0.1:{glass_port}/read/fake-id", timeout=5)
        r_job_post = requests.post(
            f"http://127.0.0.1:{roquo_server}/jobs",
            json={"priority": "normal", "payload": {"marker": "unauth-job"}},
            timeout=5,
        )
        r_job_get = requests.get(f"http://127.0.0.1:{roquo_server}/jobs/fake-job", timeout=5)

        for resp in (r_write, r_datasets, r_read, r_job_post, r_job_get):
            assert resp.status_code == 401
            assert resp.headers.get("WWW-Authenticate") == "Bearer"

        assert not store_path.exists()

    def test_fail_closed_when_api_key_unset(self, glass5d_server, roquo_server, monkeypatch):
        monkeypatch.delenv("ARKHE_API_KEY", raising=False)
        glass_port, store_path = glass5d_server
        headers = {"Authorization": "Bearer any-token"}

        assert (
            requests.post(
                f"http://127.0.0.1:{glass_port}/write",
                headers=headers,
                json={"dataset": "probe", "data": {}},
                timeout=5,
            ).status_code
            == 401
        )
        assert (
            requests.post(
                f"http://127.0.0.1:{roquo_server}/jobs",
                headers=headers,
                json={"payload": {}},
                timeout=5,
            ).status_code
            == 401
        )
        assert not store_path.exists()

    def test_content_length_validation_and_size_cap_before_read(
        self, glass5d_server, roquo_server, monkeypatch
    ):
        monkeypatch.setenv("ARKHE_API_KEY", "test-secret-key")
        glass_port, store_path = glass5d_server
        auth = {"Authorization": "Bearer test-secret-key"}

        for port, path in ((glass_port, "/write"), (roquo_server, "/jobs")):
            for bad_cl in ("-5", "not-an-int"):
                code, _ = _raw_http_request(port, "POST", path, {**auth, "Content-Length": bad_cl})
                assert code == 400

            oversized = str(DEFAULT_MAX_BODY_BYTES + 1)
            # Envia apenas cabeçalhos sem corpo: prova que 413 retorna antes de ler do socket
            code, _ = _raw_http_request(port, "POST", path, {**auth, "Content-Length": oversized})
            assert code == 413

        assert not store_path.exists()

    def test_authorized_arkhe_bridge_end_to_end(
        self, glass5d_server, roquo_server, sqc_server, monkeypatch
    ):
        monkeypatch.setenv("ARKHE_API_KEY", "bridge-secret-key")
        glass_port, store_path = glass5d_server

        import src.arkhe_bridge as bridge_mod
        from src.config import settings

        monkeypatch.setattr(settings, "GLASS5D_API_URL", f"http://127.0.0.1:{glass_port}")
        monkeypatch.setattr(settings, "ROQUO_API_URL", f"http://127.0.0.1:{roquo_server}")
        monkeypatch.setattr(settings, "SQC_API_URL", f"http://127.0.0.1:{sqc_server}")
        monkeypatch.setattr(settings, "SIMULATION_MODE", False)
        bridge_mod._LAST_CONNECT_CHECK.clear()

        bridge = ArkheBridge()
        assert bridge.status["glass5d_connected"] is True
        assert bridge.status["roquo_connected"] is True
        assert bridge.status["sqc_connected"] is True

        job = bridge.submit_job_to_roquo({"x": 1}, priority=ArkhePriority.HIGH)
        assert job["status"] == "queued"
        assert job["job_id"].startswith("roquo-sim-")

        job_status = bridge.get_job_status(job["job_id"])
        assert job_status["status"] == "completed"

        write_res = bridge.write_to_glass5d({"msg": "ok"}, dataset_name="auth_ds")
        assert write_res["status"] == "archived"
        record_id = write_res["record_id"]
        assert store_path.exists()

        # Limpa cache local para forçar GET /read/{id} autenticado no servidor
        bridge._glass5d_cache.clear()
        read_res = bridge.read_from_glass5d(record_id)
        assert read_res["record_id"] == record_id
        assert read_res["data"] == {"msg": "ok"}

        datasets_res = bridge.glass5d_list_datasets()
        assert any(d["record_id"] == record_id for d in datasets_res["datasets"])


class TestEventProcessorHardening:
    @pytest.fixture
    def event_processor_module(self):
        app_dir = os.path.join(MANIFOLD_ROOT, "event-processor", "app")
        if app_dir not in sys.path:
            sys.path.insert(0, app_dir)
        import main as ep_main

        return ep_main

    def test_health_unauthenticated_and_minimal(self, event_processor_module, monkeypatch):
        from fastapi.testclient import TestClient

        monkeypatch.delenv("ARKHE_API_KEY", raising=False)
        client = TestClient(event_processor_module.app)
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json() == {"status": "ok"}

    def test_all_protected_routes_require_valid_bearer(self, event_processor_module, monkeypatch):
        from fastapi.testclient import TestClient

        monkeypatch.setenv("ARKHE_API_KEY", "ep-secret")
        client = TestClient(event_processor_module.app)

        assert client.post("/events", json={"payload": {"a": 1}}).status_code == 401
        assert client.post("/verbal/analyze", json={"text": "hello"}).status_code == 401
        assert client.get("/metrics").status_code == 401
        assert client.get("/status").status_code == 401

        bad_headers = {"Authorization": "Bearer wrong"}
        assert client.get("/status", headers=bad_headers).status_code == 401

        monkeypatch.delenv("ARKHE_API_KEY", raising=False)
        assert (
            client.get("/status", headers={"Authorization": "Bearer ep-secret"}).status_code == 401
        )

    def test_authorized_routes_succeed_with_expected_schema(
        self, event_processor_module, monkeypatch
    ):
        from fastapi.testclient import TestClient

        monkeypatch.setenv("ARKHE_API_KEY", "ep-secret")
        client = TestClient(event_processor_module.app)
        headers = {"Authorization": "Bearer ep-secret"}

        r_analyze = client.post(
            "/verbal/analyze", json={"text": "I am healing and strong"}, headers=headers
        )
        assert r_analyze.status_code == 200
        assert "biochemical_impact" in r_analyze.json()

        r_events = client.post(
            "/events",
            json={"source": "test", "event_type": "generic", "payload": {"k": "v"}},
            headers=headers,
        )
        assert r_events.status_code == 200
        assert "event_id" in r_events.json()

        r_metrics = client.get("/metrics", headers=headers)
        assert r_metrics.status_code == 200

        r_status = client.get("/status", headers=headers)
        assert r_status.status_code == 200
        assert "session_id" in r_status.json()

    def test_verbal_analyze_500_does_not_leak_exception(self, event_processor_module, monkeypatch):
        from fastapi.testclient import TestClient

        monkeypatch.setenv("ARKHE_API_KEY", "ep-secret")

        def boom(_text: str):
            raise RuntimeError("secret-db-password-leak")

        monkeypatch.setattr(event_processor_module.VerbalStatement, "from_text", staticmethod(boom))
        client = TestClient(event_processor_module.app)
        resp = client.post(
            "/verbal/analyze",
            json={"text": "trigger error"},
            headers={"Authorization": "Bearer ep-secret"},
        )
        assert resp.status_code == 500
        assert resp.headers.get("content-language") == "pt-BR"
        assert resp.headers.get("vary") == "Accept-Language"
        assert resp.json() == {
            "code": "INTERNAL_SERVER_ERROR",
            "detail": "Erro interno do servidor.",
            "message": "Erro interno do servidor.",
        }
        assert "secret-db-password-leak" not in resp.text

    def test_http_error_contract_pt_br_default_and_en_us_negotiation(
        self, event_processor_module, monkeypatch
    ):
        from fastapi.testclient import TestClient

        monkeypatch.setenv("ARKHE_API_KEY", "ep-secret")

        def boom(_text: str):
            raise RuntimeError("boom")

        monkeypatch.setattr(event_processor_module.VerbalStatement, "from_text", staticmethod(boom))
        client = TestClient(event_processor_module.app)

        # 401 default pt-BR
        r401_pt = client.get("/status")
        assert r401_pt.status_code == 401
        assert r401_pt.headers.get("content-language") == "pt-BR"
        assert r401_pt.headers.get("vary") == "Accept-Language"
        assert r401_pt.json() == {
            "code": "UNAUTHORIZED",
            "detail": "Não autorizado.",
            "message": "Não autorizado.",
        }

        # 401 negotiated en-US
        r401_en = client.get("/status", headers={"Accept-Language": "en-US"})
        assert r401_en.status_code == 401
        assert r401_en.headers.get("content-language") == "en-US"
        assert r401_en.headers.get("vary") == "Accept-Language"
        assert r401_en.json() == {
            "code": "UNAUTHORIZED",
            "detail": "Unauthorized.",
            "message": "Unauthorized.",
        }

        # 500 negotiated en-US
        r500_en = client.post(
            "/verbal/analyze",
            json={"text": "trigger error"},
            headers={"Authorization": "Bearer ep-secret", "Accept-Language": "en-US"},
        )
        assert r500_en.status_code == 500
        assert r500_en.headers.get("content-language") == "en-US"
        assert r500_en.headers.get("vary") == "Accept-Language"
        assert r500_en.json() == {
            "code": "INTERNAL_SERVER_ERROR",
            "detail": "Internal server error.",
            "message": "Internal server error.",
        }

        # 400 and 413 via ASGI middleware (pt-BR default and en-US negotiated)
        asgi_app = event_processor_module.app

        async def call_asgi(headers):
            sent = []

            async def fail_if_called():
                raise AssertionError("receive() must not be called")

            async def send(message: dict[str, Any]):
                sent.append(message)

            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": "/events",
                "raw_path": b"/events",
                "query_string": b"",
                "headers": headers,
                "client": ("127.0.0.1", 12345),
                "server": ("127.0.0.1", 8000),
            }
            await asgi_app(scope, fail_if_called, send)
            resp_headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in sent[0]["headers"]}
            return sent[0]["status"], resp_headers, json.loads(sent[1]["body"].decode("utf-8"))

        st, hdrs, body = asyncio.run(
            call_asgi([(b"authorization", b"Bearer ep-secret"), (b"content-length", b"abc")])
        )
        assert st == 400
        assert hdrs["content-language"] == "pt-BR"
        assert hdrs["vary"] == "Accept-Language"
        assert body == {
            "code": "INVALID_CONTENT_LENGTH",
            "detail": "Cabeçalho Content-Length inválido.",
            "message": "Cabeçalho Content-Length inválido.",
        }

        st, hdrs, body = asyncio.run(
            call_asgi(
                [
                    (b"authorization", b"Bearer ep-secret"),
                    (b"content-length", b"abc"),
                    (b"accept-language", b"en-US"),
                ]
            )
        )
        assert st == 400
        assert hdrs["content-language"] == "en-US"
        assert hdrs["vary"] == "Accept-Language"
        assert body == {
            "code": "INVALID_CONTENT_LENGTH",
            "detail": "Invalid Content-Length header.",
            "message": "Invalid Content-Length header.",
        }

        big_cl = str(DEFAULT_MAX_BODY_BYTES + 1).encode("ascii")
        st, hdrs, body = asyncio.run(
            call_asgi([(b"authorization", b"Bearer ep-secret"), (b"content-length", big_cl)])
        )
        assert st == 413
        assert hdrs["content-language"] == "pt-BR"
        assert hdrs["vary"] == "Accept-Language"
        assert body == {
            "code": "PAYLOAD_TOO_LARGE",
            "detail": "Corpo da requisição excede o limite permitido.",
            "message": "Corpo da requisição excede o limite permitido.",
        }

        st, hdrs, body = asyncio.run(
            call_asgi(
                [
                    (b"authorization", b"Bearer ep-secret"),
                    (b"content-length", big_cl),
                    (b"accept-language", b"en-US"),
                ]
            )
        )
        assert st == 413
        assert hdrs["content-language"] == "en-US"
        assert hdrs["vary"] == "Accept-Language"
        assert body == {
            "code": "PAYLOAD_TOO_LARGE",
            "detail": "Request payload exceeds the allowed limit.",
            "message": "Request payload exceeds the allowed limit.",
        }

    def test_asgi_middleware_rejects_bad_and_oversized_content_length_before_receive(
        self, event_processor_module, monkeypatch
    ):
        monkeypatch.setenv("ARKHE_API_KEY", "ep-secret")
        asgi_app = event_processor_module.app

        async def call_asgi(headers):
            sent = []

            async def fail_if_called():
                raise AssertionError("receive() must not be called for rejected Content-Length")

            async def send(message: dict[str, Any]):
                sent.append(message)

            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": "/events",
                "raw_path": b"/events",
                "query_string": b"",
                "headers": headers,
                "client": ("127.0.0.1", 12345),
                "server": ("127.0.0.1", 8000),
            }
            await asgi_app(scope, fail_if_called, send)
            return sent[0]["status"], json.loads(sent[1]["body"].decode("utf-8"))

        status_neg, _ = asyncio.run(
            call_asgi(
                [
                    (b"authorization", b"Bearer ep-secret"),
                    (b"content-length", b"-10"),
                ]
            )
        )
        assert status_neg == 400

        status_nan, _ = asyncio.run(
            call_asgi(
                [
                    (b"authorization", b"Bearer ep-secret"),
                    (b"content-length", b"abc"),
                ]
            )
        )
        assert status_nan == 400

        status_big, _ = asyncio.run(
            call_asgi(
                [
                    (b"authorization", b"Bearer ep-secret"),
                    (b"content-length", str(DEFAULT_MAX_BODY_BYTES + 1).encode("ascii")),
                ]
            )
        )
        assert status_big == 413

    def test_asgi_middleware_rejects_oversized_streamed_body(
        self, event_processor_module, monkeypatch
    ):
        monkeypatch.setenv("ARKHE_API_KEY", "ep-secret")
        monkeypatch.setenv("ARKHE_MAX_BODY_BYTES", "64")
        asgi_app = event_processor_module.app

        async def call_streamed():
            sent = []
            chunks = [
                {"type": "http.request", "body": b"x" * 40, "more_body": True},
                {"type": "http.request", "body": b"y" * 40, "more_body": False},
            ]

            async def receive():
                return chunks.pop(0)

            async def send(message: dict[str, Any]):
                sent.append(message)

            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": "/events",
                "raw_path": b"/events",
                "query_string": b"",
                "headers": [
                    (b"authorization", b"Bearer ep-secret"),
                    (b"content-type", b"application/json"),
                ],
                "client": ("127.0.0.1", 12345),
                "server": ("127.0.0.1", 8000),
            }
            await asgi_app(scope, receive, send)
            return sent[0]["status"]

        assert asyncio.run(call_streamed()) == 413


class TestArkheBridgeTlsAndHealthAuth:
    @pytest.fixture
    def self_signed_cert(self, tmp_path: Path) -> tuple[Path, Path]:
        cert_path = tmp_path / "cert.pem"
        key_path = tmp_path / "key.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                str(key_path),
                "-out",
                str(cert_path),
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1,DNS:localhost",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,digitalSignature,keyCertSign",
            ],
            check=True,
            capture_output=True,
        )
        return cert_path, key_path

    @staticmethod
    def _make_recording_handler(recorded: list[dict[str, Any]]):
        class RecordingHandler(BaseHTTPRequestHandler):
            def _send(self, code: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                recorded.append(
                    {
                        "method": "GET",
                        "path": self.path,
                        "authorization": self.headers.get("Authorization"),
                        "session_id": self.headers.get("X-Session-Id"),
                    }
                )
                if self.path == "/health":
                    self._send(200, {"status": "ok"})
                    return
                self._send(404, {"error": "not found"})

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                if length > 0:
                    self.rfile.read(length)
                recorded.append(
                    {
                        "method": "POST",
                        "path": self.path,
                        "authorization": self.headers.get("Authorization"),
                        "session_id": self.headers.get("X-Session-Id"),
                    }
                )
                if self.path == "/jobs":
                    if not verify_bearer_token(self.headers.get("Authorization")):
                        self._send(401, {"error": "unauthorized"})
                        return
                    self._send(202, {"job_id": "roquo-tls-001", "status": "queued"})
                    return
                self._send(404, {"error": "not found"})

            def log_message(self, fmt: str, *args: Any) -> None:
                return None

        return RecordingHandler

    @staticmethod
    def _start_https_server(
        handler_cls, cert_path: Path, key_path: Path
    ) -> tuple[HTTPServer, int, threading.Thread]:
        server = HTTPServer(("127.0.0.1", 0), handler_cls)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, port, thread

    def test_rejects_self_signed_https_and_marks_disconnected(self, self_signed_cert, monkeypatch):
        cert_path, key_path = self_signed_cert
        recorded: list[dict[str, Any]] = []
        server, port, _ = self._start_https_server(
            self._make_recording_handler(recorded), cert_path, key_path
        )

        import src.arkhe_bridge as bridge_mod
        from src.config import settings

        try:
            monkeypatch.setenv("ARKHE_API_KEY", "tls-secret-token")
            monkeypatch.delenv("ARKHE_CA_BUNDLE", raising=False)
            monkeypatch.setattr(settings, "ARKHE_CA_BUNDLE", "")
            monkeypatch.setattr(settings, "ROQUO_API_URL", f"https://127.0.0.1:{port}")
            monkeypatch.setattr(settings, "GLASS5D_API_URL", f"https://127.0.0.1:{port}")
            monkeypatch.setattr(settings, "SQC_API_URL", f"https://127.0.0.1:{port}")
            monkeypatch.setattr(settings, "SIMULATION_MODE", True)
            bridge_mod._LAST_CONNECT_CHECK.clear()

            bridge = ArkheBridge()
            assert bridge._http.verify is True
            assert bridge.status["roquo_connected"] is False
            assert bridge.status["glass5d_connected"] is False
            assert bridge.status["sqc_connected"] is False
            assert bridge.status["last_error"] is not None
            assert recorded == []
        finally:
            server.shutdown()
            server.server_close()

    def test_custom_ca_bundle_allows_https_and_omits_auth_on_health(
        self, self_signed_cert, monkeypatch
    ):
        cert_path, key_path = self_signed_cert
        recorded: list[dict[str, Any]] = []
        server, port, _ = self._start_https_server(
            self._make_recording_handler(recorded), cert_path, key_path
        )

        import src.arkhe_bridge as bridge_mod
        from src.config import settings

        try:
            monkeypatch.setenv("ARKHE_API_KEY", "tls-secret-token")
            monkeypatch.setenv("ARKHE_CA_BUNDLE", str(cert_path))
            monkeypatch.setattr(settings, "ROQUO_API_URL", f"https://127.0.0.1:{port}")
            monkeypatch.setattr(settings, "GLASS5D_API_URL", f"https://127.0.0.1:{port}")
            monkeypatch.setattr(settings, "SQC_API_URL", f"https://127.0.0.1:{port}")
            monkeypatch.setattr(settings, "SIMULATION_MODE", False)
            bridge_mod._LAST_CONNECT_CHECK.clear()

            bridge = ArkheBridge()
            assert bridge._http.verify == str(cert_path)
            assert bridge.status["roquo_connected"] is True
            assert bridge.status["glass5d_connected"] is True
            assert bridge.status["sqc_connected"] is True

            health_reqs = [req for req in recorded if req["path"] == "/health"]
            assert len(health_reqs) == 3
            assert all(req["authorization"] is None for req in health_reqs)
            assert all(req["session_id"] == bridge.session_id for req in health_reqs)

            job = bridge.submit_job_to_roquo({"x": 42})
            assert job["job_id"] == "roquo-tls-001"

            job_reqs = [req for req in recorded if req["path"] == "/jobs"]
            assert len(job_reqs) == 1
            assert job_reqs[0]["authorization"] == "Bearer tls-secret-token"
        finally:
            server.shutdown()
            server.server_close()

    def test_http_health_probe_never_sends_authorization(self, monkeypatch):
        recorded: list[dict[str, Any]] = []
        server, port, _ = _start_server(self._make_recording_handler(recorded))

        import src.arkhe_bridge as bridge_mod
        from src.config import settings

        try:
            monkeypatch.setenv("ARKHE_API_KEY", "http-secret-token")
            monkeypatch.delenv("ARKHE_CA_BUNDLE", raising=False)
            monkeypatch.setattr(settings, "ARKHE_CA_BUNDLE", "")
            monkeypatch.setattr(settings, "ROQUO_API_URL", f"http://127.0.0.1:{port}")
            monkeypatch.setattr(settings, "GLASS5D_API_URL", f"http://127.0.0.1:{port}")
            monkeypatch.setattr(settings, "SQC_API_URL", f"http://127.0.0.1:{port}")
            monkeypatch.setattr(settings, "SIMULATION_MODE", False)
            bridge_mod._LAST_CONNECT_CHECK.clear()

            bridge = ArkheBridge()
            assert bridge.status["roquo_connected"] is True
            assert len(recorded) == 3
            assert all(req["path"] == "/health" for req in recorded)
            assert all(req["authorization"] is None for req in recorded)
        finally:
            server.shutdown()
            server.server_close()
