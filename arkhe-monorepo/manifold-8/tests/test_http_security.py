"""Testes de autenticação Bearer, limite de corpo e hardening HTTP no Manifold-8."""

import asyncio
import importlib
import json
import os
import socket
import sys
import threading
from http.server import HTTPServer
from pathlib import Path
from typing import Any, Dict, Tuple

import pytest
import requests

MANIFOLD_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if MANIFOLD_ROOT not in sys.path:
    sys.path.insert(0, MANIFOLD_ROOT)

from simulators.http_security import (
    DEFAULT_MAX_BODY_BYTES,
    InvalidContentLengthError,
    PayloadTooLargeError,
    parse_content_length,
    verify_bearer_token,
)
from src.arkhe_bridge import ArkheBridge, ArkhePriority
from src.config import Settings


def _start_server(handler_cls) -> Tuple[HTTPServer, int, threading.Thread]:
    server = HTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, thread


def _raw_http_request(
    port: int,
    method: str,
    path: str,
    headers: Dict[str, str],
    body: bytes = b"",
) -> Tuple[int, str]:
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
            except socket.timeout:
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
                code, _ = _raw_http_request(
                    port, "POST", path, {**auth, "Content-Length": bad_cl}
                )
                assert code == 400

            oversized = str(DEFAULT_MAX_BODY_BYTES + 1)
            # Envia apenas cabeçalhos sem corpo: prova que 413 retorna antes de ler do socket
            code, _ = _raw_http_request(
                port, "POST", path, {**auth, "Content-Length": oversized}
            )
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

    def test_all_protected_routes_require_valid_bearer(
        self, event_processor_module, monkeypatch
    ):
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
            client.get("/status", headers={"Authorization": "Bearer ep-secret"}).status_code
            == 401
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

    def test_verbal_analyze_500_does_not_leak_exception(
        self, event_processor_module, monkeypatch
    ):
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
        assert resp.json() == {"detail": "Internal server error"}
        assert "secret-db-password-leak" not in resp.text

    def test_asgi_middleware_rejects_bad_and_oversized_content_length_before_receive(
        self, event_processor_module, monkeypatch
    ):
        monkeypatch.setenv("ARKHE_API_KEY", "ep-secret")
        asgi_app = event_processor_module.app

        async def call_asgi(headers):
            sent = []

            async def fail_if_called():
                raise AssertionError("receive() must not be called for rejected Content-Length")

            async def send(message: Dict[str, Any]):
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

            async def send(message: Dict[str, Any]):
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
