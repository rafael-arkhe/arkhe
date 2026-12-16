"""
Event Processor — serviço FastAPI do pipeline de dados Arkhe 8.1.

Endpoints:
  GET  /health               → health check
  POST /verbal/analyze       → análise verbal química
  POST /events               → ingere evento bruto (processa engrama)
  GET  /metrics              → métricas Prometheus
  GET  /status               → status do ArkheBridge
"""

import json
import os
import sys
from pathlib import Path

_APP_DIR = Path(__file__).resolve().parent
_SHARED_DIR = _APP_DIR.parents[2] / "shared"
for _p in (str(_APP_DIR), str(_SHARED_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from typing import Any

import http_l10n
from core.verbal_chemistry import VerbalStatement
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from simulators.http_security import (
    InvalidContentLengthError,
    PayloadTooLargeError,
    get_max_body_bytes,
    parse_content_length,
    verify_bearer_token,
)
from src.arkhe_bridge import ArkheBridge
from src.logger import get_logger
from src.metrics import metrics_manager
from src.models import Event
from verbal_events_processor import VerbalEventProcessor

logger = get_logger("event_processor")


class BodySizeLimitMiddleware:
    """ASGI middleware que valida Content-Length e limita tamanho do corpo."""

    def __init__(self, app: Any, max_body_bytes: int | None = None) -> None:
        self.app = app
        self._max_body_bytes = max_body_bytes

    @staticmethod
    async def _send_json_error(
        send: Any, status: int, detail_key: str, locale: str = http_l10n.DEFAULT_LOCALE
    ) -> None:
        localized = http_l10n.localized_detail(detail_key, locale)
        body = json.dumps(
            {"detail": localized, "message": localized}, ensure_ascii=False
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json; charset=utf-8"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"content-language", locale.encode("ascii")),
                    (b"vary", b"Accept-Language"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        locale = http_l10n.resolve_locale_from_scope(scope)
        max_bytes = (
            self._max_body_bytes if self._max_body_bytes is not None else get_max_body_bytes()
        )
        content_length_values = [
            value.decode("latin-1")
            for name, value in scope.get("headers", [])
            if name.lower() == b"content-length"
        ]
        if len(content_length_values) > 1:
            await self._send_json_error(send, 400, "http.invalid_content_length", locale)
            return
        if len(content_length_values) == 1:
            try:
                parse_content_length(content_length_values[0], max_bytes)
            except InvalidContentLengthError:
                await self._send_json_error(send, 400, "http.invalid_content_length", locale)
                return
            except PayloadTooLargeError:
                await self._send_json_error(send, 413, "http.payload_too_large", locale)
                return

        bytes_received = 0
        body_too_large = False
        response_started = False

        async def limited_receive() -> dict[str, Any]:
            nonlocal bytes_received, body_too_large
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                bytes_received += len(chunk)
                if bytes_received > max_bytes:
                    body_too_large = True
                    raise PayloadTooLargeError("Request body too large")
            return message

        async def tracked_send(message: dict[str, Any]) -> None:
            nonlocal response_started
            if body_too_large:
                return
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracked_send)
        except PayloadTooLargeError:
            body_too_large = True

        if body_too_large and not response_started:
            await self._send_json_error(send, 413, "http.payload_too_large", locale)


def require_bearer_auth(authorization: str | None = Header(default=None)) -> None:
    """Exige token Bearer válido configurado em ARKHE_API_KEY."""
    if not verify_bearer_token(authorization):
        raise HTTPException(
            status_code=401,
            detail=http_l10n.localized_detail("http.unauthorized"),
            headers={"WWW-Authenticate": "Bearer"},
        )


app = FastAPI(title="Arkhe Event Processor 8.1", version="8.1")
app.add_middleware(BodySizeLimitMiddleware)
http_l10n.install_http_l10n(app)

_bridge = ArkheBridge()
_processor = VerbalEventProcessor()


class AnalyzeRequest(BaseModel):
    text: str = Field(min_length=1)


class EventRequest(BaseModel):
    source: str = "client"
    event_type: str = "generic"
    payload: dict[str, Any] = Field(default_factory=dict)


@app.get("/health")
def health() -> dict[str, Any]:
    return {"status": "ok"}


@app.post("/verbal/analyze", dependencies=[Depends(require_bearer_auth)])
def verbal_analyze(req: AnalyzeRequest) -> dict[str, Any]:
    try:
        statement = VerbalStatement.from_text(req.text)
        result = statement.to_dict()
        result["biochemical_impact"] = statement.biochemical_impact
        metrics_manager.record_event_processed(
            event_type="verbal_analyze", status="success", duration=0.0
        )
        return result
    except Exception:
        logger.exception("Falha ao analisar texto")
        metrics_manager.record_error("verbal_analyze", "analysis")
        raise HTTPException(
            status_code=500, detail=http_l10n.localized_detail("http.internal_error")
        )


@app.post("/events", dependencies=[Depends(require_bearer_auth)])
def ingest_event(req: EventRequest) -> dict[str, Any]:
    event = Event(
        source=req.source,
        event_type=req.event_type,
        payload=req.payload,
    )
    processed = _processor.process_event(event)
    metrics_manager.record_event_processed(
        event_type="event_ingest", status="success", duration=0.0
    )
    return processed.to_dict()


@app.get("/metrics", dependencies=[Depends(require_bearer_auth)])
def prometheus_metrics() -> str:
    return metrics_manager.prometheus_text()


@app.get("/status", dependencies=[Depends(require_bearer_auth)])
def system_status() -> dict[str, Any]:
    return _bridge.get_status()
