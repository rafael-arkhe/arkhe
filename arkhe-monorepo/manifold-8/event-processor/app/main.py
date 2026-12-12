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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from typing import Any, Dict, Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from simulators.http_security import (
    InvalidContentLengthError,
    PayloadTooLargeError,
    get_max_body_bytes,
    parse_content_length,
    verify_bearer_token,
)
from src.config import settings
from src.logger import get_logger
from src.metrics import metrics_manager
from src.arkhe_bridge import ArkheBridge, ArkhePriority
from core.verbal_chemistry import VerbalStatement
from verbal_events_processor import VerbalEventProcessor
from src.models import Event

logger = get_logger("event_processor")


class BodySizeLimitMiddleware:
    """ASGI middleware que valida Content-Length e limita tamanho do corpo."""

    def __init__(self, app: Any, max_body_bytes: Optional[int] = None) -> None:
        self.app = app
        self._max_body_bytes = max_body_bytes

    @staticmethod
    async def _send_json_error(send: Any, status: int, detail: str) -> None:
        body = json.dumps({"detail": detail}).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        max_bytes = (
            self._max_body_bytes
            if self._max_body_bytes is not None
            else get_max_body_bytes()
        )
        content_length_values = [
            value.decode("latin-1")
            for name, value in scope.get("headers", [])
            if name.lower() == b"content-length"
        ]
        if len(content_length_values) > 1:
            await self._send_json_error(send, 400, "Invalid Content-Length header")
            return
        if len(content_length_values) == 1:
            try:
                parse_content_length(content_length_values[0], max_bytes)
            except InvalidContentLengthError:
                await self._send_json_error(send, 400, "Invalid Content-Length header")
                return
            except PayloadTooLargeError:
                await self._send_json_error(send, 413, "Request body too large")
                return

        bytes_received = 0
        body_too_large = False
        response_started = False

        async def limited_receive() -> Dict[str, Any]:
            nonlocal bytes_received, body_too_large
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                bytes_received += len(chunk)
                if bytes_received > max_bytes:
                    body_too_large = True
                    raise PayloadTooLargeError("Request body too large")
            return message

        async def tracked_send(message: Dict[str, Any]) -> None:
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
            await self._send_json_error(send, 413, "Request body too large")


def require_bearer_auth(authorization: Optional[str] = Header(default=None)) -> None:
    """Exige token Bearer válido configurado em ARKHE_API_KEY."""
    if not verify_bearer_token(authorization):
        raise HTTPException(
            status_code=401,
            detail="Unauthorized",
            headers={"WWW-Authenticate": "Bearer"},
        )


app = FastAPI(title="Arkhe Event Processor 8.1", version="8.1")
app.add_middleware(BodySizeLimitMiddleware)

_bridge = ArkheBridge()
_processor = VerbalEventProcessor()


class AnalyzeRequest(BaseModel):
    text: str = Field(min_length=1)


class EventRequest(BaseModel):
    source: str = "client"
    event_type: str = "generic"
    payload: Dict[str, Any] = Field(default_factory=dict)


@app.get("/health")
def health() -> Dict[str, Any]:
    return {"status": "ok"}


@app.post("/verbal/analyze", dependencies=[Depends(require_bearer_auth)])
def verbal_analyze(req: AnalyzeRequest) -> Dict[str, Any]:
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
        raise HTTPException(status_code=500, detail="Internal server error")


@app.post("/events", dependencies=[Depends(require_bearer_auth)])
def ingest_event(req: EventRequest) -> Dict[str, Any]:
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
def system_status() -> Dict[str, Any]:
    return _bridge.get_status()