"""
Event Processor — serviço FastAPI do pipeline de dados Arkhe 8.1.

Endpoints:
  GET  /health               → health check
  POST /verbal/analyze       → análise verbal química
  POST /events               → ingere evento bruto (processa engrama)
  GET  /metrics              → métricas Prometheus
  GET  /status               → status do ArkheBridge
"""

import os
import sys
from typing import Any

from fastapi import Depends, FastAPI, Header
from pydantic import BaseModel, Field

_APP_DIR = os.path.dirname(os.path.abspath(__file__))
_MONOREPO_DIR = os.path.abspath(os.path.join(_APP_DIR, "..", "..", ".."))
for _p in (_APP_DIR, _MONOREPO_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from arkhe_http_error import (  # noqa: E402
    LocalizedHttpError,
    extract_asgi_header,
    register_localized_error_handler,
    send_asgi_json_error,
)
from core.verbal_chemistry import VerbalStatement  # noqa: E402
from simulators.http_security import (  # noqa: E402
    InvalidContentLengthError,
    PayloadTooLargeError,
    get_max_body_bytes,
    parse_content_length,
    verify_bearer_token,
)
from src.arkhe_bridge import ArkheBridge  # noqa: E402
from src.logger import get_logger  # noqa: E402
from src.metrics import metrics_manager  # noqa: E402
from src.models import Event  # noqa: E402
from verbal_events_processor import VerbalEventProcessor  # noqa: E402

logger = get_logger("event_processor")


class BodySizeLimitMiddleware:
    """ASGI middleware que valida Content-Length e limita tamanho do corpo."""

    def __init__(self, app: Any, max_body_bytes: int | None = None) -> None:
        self.app = app
        self._max_body_bytes = max_body_bytes

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        accept_language = extract_asgi_header(scope, b"accept-language")
        max_bytes = (
            self._max_body_bytes if self._max_body_bytes is not None else get_max_body_bytes()
        )
        content_length_values = [
            value.decode("latin-1")
            for name, value in scope.get("headers", [])
            if name.lower() == b"content-length"
        ]
        if len(content_length_values) > 1:
            await send_asgi_json_error(
                send, 400, "INVALID_CONTENT_LENGTH", accept_language=accept_language
            )
            return
        if len(content_length_values) == 1:
            try:
                parse_content_length(content_length_values[0], max_bytes)
            except InvalidContentLengthError:
                await send_asgi_json_error(
                    send, 400, "INVALID_CONTENT_LENGTH", accept_language=accept_language
                )
                return
            except PayloadTooLargeError:
                await send_asgi_json_error(
                    send, 413, "PAYLOAD_TOO_LARGE", accept_language=accept_language
                )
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
            await send_asgi_json_error(
                send, 413, "PAYLOAD_TOO_LARGE", accept_language=accept_language
            )


def require_bearer_auth(authorization: str | None = Header(default=None)) -> None:
    """Exige token Bearer válido configurado em ARKHE_API_KEY."""
    if not verify_bearer_token(authorization):
        raise LocalizedHttpError(
            status_code=401,
            code="UNAUTHORIZED",
            headers={"WWW-Authenticate": "Bearer"},
        )


app = FastAPI(title="Arkhe Event Processor 8.1", version="8.1")
register_localized_error_handler(app)
app.add_middleware(BodySizeLimitMiddleware)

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
        raise LocalizedHttpError(status_code=500, code="INTERNAL_SERVER_ERROR")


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
