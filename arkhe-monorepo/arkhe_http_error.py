"""Módulo compartilhado de respostas de erro HTTP localizadas (pt-BR padrão, en-US negociável).

Emite sempre o envelope JSON `{ "code", "detail", "message" }` juntamente com os
cabeçalhos `Content-Language` e `Vary: Accept-Language`.
"""

from __future__ import annotations

import json
from typing import Any

DEFAULT_LOCALE = "pt-BR"

ERROR_CATALOG: dict[str, dict[str, str]] = {
    "INVALID_CONTENT_LENGTH": {
        "pt-BR": "Cabeçalho Content-Length inválido.",
        "en-US": "Invalid Content-Length header.",
    },
    "PAYLOAD_TOO_LARGE": {
        "pt-BR": "Corpo da requisição excede o limite permitido.",
        "en-US": "Request payload exceeds the allowed limit.",
    },
    "UNAUTHORIZED": {
        "pt-BR": "Não autorizado.",
        "en-US": "Unauthorized.",
    },
    "INTERNAL_SERVER_ERROR": {
        "pt-BR": "Erro interno do servidor.",
        "en-US": "Internal server error.",
    },
    "INTERNAL_VALIDATION_ERROR": {
        "pt-BR": "Erro interno de validação.",
        "en-US": "Internal validation error.",
    },
}


def _from_tag(raw: str) -> str | None:
    trimmed = raw.strip()
    if not trimmed:
        return None
    base = trimmed.split(".")[0].split("@")[0].strip().replace("_", "-").lower()
    if not base or base in ("c", "posix"):
        return None
    if base == "en" or base.startswith("en-"):
        return "en-US"
    if base == "pt" or base.startswith("pt-"):
        return "pt-BR"
    return None


def _parse_q_milli(raw: str) -> int | None:
    if not raw or len(raw) > 5:
        return None
    try:
        val = float(raw)
    except ValueError:
        return None
    if not (0.0 <= val <= 1.0):
        return None
    return round(val * 1000)


def resolve_locale(accept_language: str | None) -> str:
    """Negocia idioma a partir do cabeçalho HTTP `Accept-Language` (RFC 9110).

    Aplica fallback determinístico para `pt-BR` quando ausente, vazio ou malformado.
    """
    if not accept_language:
        return DEFAULT_LOCALE

    best: tuple[str, int, int] | None = None
    for idx, part in enumerate(accept_language.split(",")):
        trimmed = part.strip()
        if not trimmed:
            continue
        segments = trimmed.split(";")
        lang_range = segments[0].strip()
        if not lang_range:
            continue

        q_milli = 1000
        valid_q = True
        for param in segments[1:]:
            p = param.strip()
            if p.startswith(("q=", "Q=")):
                parsed = _parse_q_milli(p[2:].strip())
                if parsed is None:
                    valid_q = False
                    break
                q_milli = parsed

        if not valid_q or q_milli == 0:
            continue

        candidate = DEFAULT_LOCALE if lang_range == "*" else _from_tag(lang_range)
        if candidate is not None:
            if best is None or q_milli > best[1] or (q_milli == best[1] and idx < best[2]):
                best = (candidate, q_milli, idx)

    return best[0] if best is not None else DEFAULT_LOCALE


def lookup_message(code: str, locale: str) -> str:
    """Retorna a mensagem localizada para o código de erro informado."""
    entry = ERROR_CATALOG.get(code)
    if entry is None:
        return code
    return entry.get(locale) or entry.get(DEFAULT_LOCALE) or code


def build_error_payload(code: str, locale: str) -> dict[str, str]:
    """Constrói o envelope JSON padrão `{code, detail, message}`."""
    message = lookup_message(code, locale)
    return {
        "code": code,
        "detail": message,
        "message": message,
    }


def language_headers(
    locale: str, extra_headers: dict[str, str] | None = None
) -> dict[str, str]:
    """Retorna os cabeçalhos padrão de negociação de idioma."""
    headers: dict[str, str] = {
        "Content-Language": locale,
        "Vary": "Accept-Language",
    }
    if extra_headers:
        headers.update(extra_headers)
    return headers


def extract_asgi_header(scope: dict[str, Any], header_name: bytes) -> str | None:
    """Extrai o primeiro valor de um cabeçalho HTTP de um escopo ASGI."""
    target = header_name.lower()
    for name, value in scope.get("headers", []):
        if name.lower() == target:
            return value.decode("latin-1")
    return None


async def send_asgi_json_error(
    send: Any,
    status_code: int,
    code: str,
    accept_language: str | None = None,
    extra_headers: dict[str, str] | None = None,
) -> None:
    """Envia resposta JSON de erro localizado diretamente via protocolo ASGI."""
    locale = resolve_locale(accept_language)
    payload = build_error_payload(code, locale)
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    raw_headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json; charset=utf-8"),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"content-language", locale.encode("ascii")),
        (b"vary", b"Accept-Language"),
    ]
    if extra_headers:
        for k, v in extra_headers.items():
            raw_headers.append((k.lower().encode("ascii"), v.encode("latin-1")))
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": raw_headers,
        }
    )
    await send({"type": "http.response.body", "body": body})


class LocalizedHttpError(Exception):
    """Exceção HTTP localizada para rotas e dependências FastAPI."""

    def __init__(
        self,
        status_code: int,
        code: str,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(code)
        self.status_code = status_code
        self.code = code
        self.headers = headers


def register_localized_error_handler(app: Any) -> None:
    """Registra o handler FastAPI para emitir `LocalizedHttpError` com negociação de idioma."""
    from fastapi.responses import JSONResponse

    @app.exception_handler(LocalizedHttpError)
    async def _handle_localized_http_error(request: Any, exc: LocalizedHttpError) -> JSONResponse:
        locale = resolve_locale(request.headers.get("accept-language"))
        return JSONResponse(
            status_code=exc.status_code,
            content=build_error_payload(exc.code, locale),
            headers=language_headers(locale, exc.headers),
        )
