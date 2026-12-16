"""Testes de middleware ASGI http_l10n para event-processor e litho-verifier."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import sys
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SHARED_DIR = ROOT / "arkhe-monorepo" / "shared"
LITHO_DIR = ROOT / "arkhe-monorepo" / "litho-verifier"
EVENT_PROC_APP_DIR = ROOT / "arkhe-monorepo" / "manifold-8" / "event-processor" / "app"

if str(SHARED_DIR) not in sys.path:
    sys.path.insert(0, str(SHARED_DIR))

import http_l10n  # noqa: E402


async def _asgi_request(
    app: Any,
    method: str,
    path: str,
    body: bytes = b"",
    headers: list[tuple[bytes, bytes]] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req_headers: list[tuple[bytes, bytes]] = list(headers or [])
    if body and not any(k.lower() == b"content-length" for k, _ in req_headers):
        req_headers.append((b"content-length", str(len(body)).encode("ascii")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": req_headers,
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 8000),
    }
    sent_body = False

    async def receive() -> dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    status = 0
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def send(message: dict[str, Any]) -> None:
        nonlocal status
        if message["type"] == "http.response.start":
            status = int(message["status"])
            for k, v in message.get("headers", []):
                resp_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))

    await app(scope, receive, send)
    return status, resp_headers, b"".join(chunks)


def _load_module(name: str, path: Path, extra_sys_paths: list[Path]) -> Any:
    for p in extra_sys_paths:
        sp = str(p)
        if sp not in sys.path:
            sys.path.insert(0, sp)
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestHttpL10nMiddleware(unittest.TestCase):
    def test_accept_language_rfc9110_negotiation(self) -> None:
        self.assertEqual(http_l10n.resolve_locale(None), "pt-BR")
        self.assertEqual(http_l10n.resolve_locale(""), "pt-BR")
        self.assertEqual(http_l10n.resolve_locale("*"), "pt-BR")
        self.assertEqual(http_l10n.resolve_locale("pt-BR"), "pt-BR")
        self.assertEqual(http_l10n.resolve_locale("en-US"), "en-US")
        self.assertEqual(http_l10n.resolve_locale("fr-FR, en-US;q=0.8, pt-BR;q=0.5"), "en-US")
        self.assertEqual(http_l10n.resolve_locale("en-US;q=0, pt-BR;q=0.5"), "pt-BR")
        self.assertEqual(http_l10n.resolve_locale("en-US;q=invalid, pt-BR;q=0.8"), "pt-BR")
        self.assertEqual(http_l10n.resolve_locale("de-DE, fr-FR;q=0.9"), "pt-BR")

    def test_event_processor_errors_emit_pt_br_and_vary_headers(self) -> None:
        stub_ctx: Any
        try:
            import numpy  # noqa: F401

            stub_ctx = mock.patch.dict(sys.modules, {})
        except ImportError:
            import types

            fake_bridge_mod = types.ModuleType("src.arkhe_bridge")

            class _FakeArkheBridge:
                def get_status(self) -> dict[str, Any]:
                    return {"status": "ok"}

            fake_bridge_mod.ArkheBridge = _FakeArkheBridge  # type: ignore[attr-defined]
            stub_ctx = mock.patch.dict(sys.modules, {"src.arkhe_bridge": fake_bridge_mod})

        with stub_ctx:
            mod = _load_module(
                "arkhe_event_processor_main",
                EVENT_PROC_APP_DIR / "main.py",
                [EVENT_PROC_APP_DIR.parents[1], EVENT_PROC_APP_DIR, SHARED_DIR],
            )
        app = mod.app

        # 200 /health untouched
        status, headers, raw = asyncio.run(_asgi_request(app, "GET", "/health"))
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw), {"status": "ok"})
        self.assertIn("application/json", headers.get("content-type", ""))

        # 400 invalid Content-Length
        status, headers, raw = asyncio.run(
            _asgi_request(
                app,
                "POST",
                "/verbal/analyze",
                headers=[(b"content-length", b"not-a-number")],
            )
        )
        self.assertEqual(status, 400)
        self.assertEqual(headers.get("content-language"), "pt-BR")
        self.assertIn("Accept-Language", headers.get("vary", ""))
        self.assertIn("Content-Length inválido", json.loads(raw)["detail"])

        # 401 unauthorized (pt-BR default and en-US negotiated)
        with mock.patch.dict(os.environ, {"ARKHE_API_KEY": "secret-token"}):
            status, headers, raw = asyncio.run(
                _asgi_request(
                    app,
                    "POST",
                    "/verbal/analyze",
                    body=b'{"text":"teste"}',
                    headers=[(b"content-type", b"application/json")],
                )
            )
            self.assertEqual(status, 401)
            self.assertEqual(headers.get("content-language"), "pt-BR")
            self.assertIn("Accept-Language", headers.get("vary", ""))
            self.assertIn("Não autorizado", json.loads(raw)["detail"])

            status_en, headers_en, raw_en = asyncio.run(
                _asgi_request(
                    app,
                    "POST",
                    "/verbal/analyze",
                    body=b'{"text":"teste"}',
                    headers=[
                        (b"content-type", b"application/json"),
                        (b"accept-language", b"en-US"),
                    ],
                )
            )
            self.assertEqual(status_en, 401)
            self.assertEqual(headers_en.get("content-language"), "en-US")
            self.assertIn("Accept-Language", headers_en.get("vary", ""))
            self.assertIn("Unauthorized", json.loads(raw_en)["detail"])

            # 413 payload too large
            status_413, headers_413, raw_413 = asyncio.run(
                _asgi_request(
                    app,
                    "POST",
                    "/verbal/analyze",
                    body=b"x",
                    headers=[
                        (b"content-length", b"999999999"),
                        (b"authorization", b"Bearer secret-token"),
                    ],
                )
            )
            self.assertEqual(status_413, 413)
            self.assertEqual(headers_413.get("content-language"), "pt-BR")
            self.assertIn("Accept-Language", headers_413.get("vary", ""))
            self.assertIn("excede o limite", json.loads(raw_413)["detail"])

            # 500 internal error
            with mock.patch.object(
                mod.VerbalStatement, "from_text", side_effect=RuntimeError("boom")
            ):
                status_500, headers_500, raw_500 = asyncio.run(
                    _asgi_request(
                        app,
                        "POST",
                        "/verbal/analyze",
                        body=b'{"text":"teste"}',
                        headers=[
                            (b"content-type", b"application/json"),
                            (b"authorization", b"Bearer secret-token"),
                        ],
                    )
                )
            self.assertEqual(status_500, 500)
            self.assertEqual(headers_500.get("content-language"), "pt-BR")
            self.assertIn("Accept-Language", headers_500.get("vary", ""))
            self.assertIn("Erro interno", json.loads(raw_500)["detail"])

    def test_litho_verifier_errors_emit_pt_br_and_vary_headers(self) -> None:
        mod = _load_module(
            "arkhe_litho_api",
            LITHO_DIR / "litho_api.py",
            [LITHO_DIR, SHARED_DIR],
        )
        app = mod.app

        # 200 /health untouched
        status, headers, raw = asyncio.run(_asgi_request(app, "GET", "/health"))
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["status"], "ok")

        # 413 payload too large (pt-BR default)
        oversized = json.dumps({"text": "a" * (mod.MAX_SPEC_BYTES + 10)}).encode("utf-8")
        status_413, headers_413, raw_413 = asyncio.run(
            _asgi_request(
                app,
                "POST",
                "/validate",
                body=oversized,
                headers=[(b"content-type", b"application/json")],
            )
        )
        self.assertEqual(status_413, 413)
        self.assertEqual(headers_413.get("content-language"), "pt-BR")
        self.assertIn("Accept-Language", headers_413.get("vary", ""))
        self.assertIn("excede o limite", json.loads(raw_413)["detail"])

        # 413 with Accept-Language: en-US
        status_en, headers_en, raw_en = asyncio.run(
            _asgi_request(
                app,
                "POST",
                "/validate",
                body=oversized,
                headers=[
                    (b"content-type", b"application/json"),
                    (b"accept-language", b"en-US"),
                ],
            )
        )
        self.assertEqual(status_en, 413)
        self.assertEqual(headers_en.get("content-language"), "en-US")
        self.assertIn("Accept-Language", headers_en.get("vary", ""))
        self.assertIn("too large", json.loads(raw_en)["detail"].lower())

        # 422 framework validation rejection (invalid JSON)
        status_422, headers_422, raw_422 = asyncio.run(
            _asgi_request(
                app,
                "POST",
                "/validate",
                body=b"{not-valid-json",
                headers=[(b"content-type", b"application/json")],
            )
        )
        self.assertEqual(status_422, 422)
        self.assertEqual(headers_422.get("content-language"), "pt-BR")
        self.assertIn("Accept-Language", headers_422.get("vary", ""))
        self.assertIn("validação", json.loads(raw_422)["detail"].lower())

        # 500 internal validation error
        with mock.patch.object(mod, "run", side_effect=RuntimeError("boom")):
            status_500, headers_500, raw_500 = asyncio.run(
                _asgi_request(
                    app,
                    "POST",
                    "/validate",
                    body=b'{"text":"Quantum X Shape: feature_size_xy = 100 nm"}',
                    headers=[(b"content-type", b"application/json")],
                )
            )
        self.assertEqual(status_500, 500)
        self.assertEqual(headers_500.get("content-language"), "pt-BR")
        self.assertIn("Accept-Language", headers_500.get("vary", ""))
        self.assertIn("Erro interno", json.loads(raw_500)["detail"])


if __name__ == "__main__":
    unittest.main()
