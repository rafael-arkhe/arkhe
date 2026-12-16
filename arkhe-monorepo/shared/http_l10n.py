"""Middleware ASGI compartilhado de negociação de idioma (RFC 9110) e erros HTTP localizados.

- Idioma padrão determinístico: ``pt-BR``.
- Idioma opcional suportado: ``en-US``.
- Sem chamadas de rede ou leitura de disco por requisição.
- Nunca altera ``Content-Type`` nem o corpo de respostas de sucesso ``2xx``.
- Degrada de forma segura mantendo o status HTTP original e ``Content-Language: pt-BR``.
"""

from __future__ import annotations

import json
from typing import Any

DEFAULT_LOCALE = "pt-BR"
SUPPORTED_LOCALES = ("pt-BR", "en-US")

# Catálogo embutido em memória (zero I/O em runtime).
ERROR_CATALOG: dict[str, dict[str, str]] = {
    "http.unauthorized": {
        "pt-BR": "Não autorizado.",
        "en-US": "Unauthorized.",
    },
    "http.invalid_content_length": {
        "pt-BR": "Cabeçalho Content-Length inválido.",
        "en-US": "Invalid Content-Length header.",
    },
    "http.payload_too_large": {
        "pt-BR": "Corpo da requisição excede o limite permitido.",
        "en-US": "Request body too large.",
    },
    "http.internal_error": {
        "pt-BR": "Erro interno do servidor.",
        "en-US": "Internal server error.",
    },
    "http.validation_error": {
        "pt-BR": "Falha na validação da requisição.",
        "en-US": "Request validation failed.",
    },
    "http.internal_validation_error": {
        "pt-BR": "Erro interno durante a validação.",
        "en-US": "Internal validation error.",
    },
    "http.bad_request": {
        "pt-BR": "Requisição inválida.",
        "en-US": "Bad request.",
    },
    "http.not_found": {
        "pt-BR": "Recurso não encontrado.",
        "en-US": "Not found.",
    },
    "http.method_not_allowed": {
        "pt-BR": "Método HTTP não permitido.",
        "en-US": "Method not allowed.",
    },
    "http.forbidden": {
        "pt-BR": "Acesso negado.",
        "en-US": "Forbidden.",
    },
}

_ENGLISH_TO_KEY: dict[str, str] = {
    "unauthorized": "http.unauthorized",
    "invalid content-length header": "http.invalid_content_length",
    "request body too large": "http.payload_too_large",
    "payload too large": "http.payload_too_large",
    "internal server error": "http.internal_error",
    "internal validation error": "http.internal_validation_error",
    "not found": "http.not_found",
    "method not allowed": "http.method_not_allowed",
    "forbidden": "http.forbidden",
    "bad request": "http.bad_request",
}
for _key, _translations in ERROR_CATALOG.items():
    for _text in _translations.values():
        _ENGLISH_TO_KEY[_text.strip().lower().rstrip(".")] = _key

_STATUS_DEFAULT_KEY: dict[int, str] = {
    400: "http.bad_request",
    401: "http.unauthorized",
    403: "http.forbidden",
    404: "http.not_found",
    405: "http.method_not_allowed",
    413: "http.payload_too_large",
    422: "http.validation_error",
    500: "http.internal_error",
}


def _from_tag(raw: str) -> str | None:
    trimmed = raw.strip()
    if not trimmed:
        return None
    base = trimmed.split(".", 1)[0].split("@", 1)[0].strip().replace("_", "-").lower()
    if not base or base in {"c", "posix"}:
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
    if val != val or val < 0.0 or val > 1.0:
        return None
    return round(val * 1000)


def resolve_locale(accept_language: str | None) -> str:
    """Negocia ``pt-BR`` ou ``en-US`` conforme RFC 9110 com fallback determinístico ``pt-BR``."""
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


def resolve_locale_from_scope(scope: dict[str, Any]) -> str:
    """Extrai e negocia ``Accept-Language`` a partir do ``scope`` ASGI."""
    try:
        for name, value in scope.get("headers", []):
            if name.lower() == b"accept-language":
                return resolve_locale(value.decode("latin-1"))
    except Exception:
        return DEFAULT_LOCALE
    return DEFAULT_LOCALE


def translate(key: str, locale: str = DEFAULT_LOCALE) -> str:
    """Traduz uma chave de erro conhecida para o idioma negociado (fallback ``pt-BR``)."""
    entry = ERROR_CATALOG.get(key)
    if entry is None:
        return key
    return entry.get(locale) or entry.get(DEFAULT_LOCALE) or key


def localized_detail(key: str, locale: str = DEFAULT_LOCALE) -> str:
    """Alias semântico para tradução de mensagens ``detail`` em ``HTTPException``."""
    return translate(key, locale)


def translate_error_text(status: int, detail: Any, locale: str = DEFAULT_LOCALE) -> str:
    """Localiza strings conhecidas de erro HTTP mantendo fallback seguro por código de status."""
    if isinstance(detail, str):
        norm = detail.strip().lower().rstrip(".")
        if norm in _ENGLISH_TO_KEY:
            return translate(_ENGLISH_TO_KEY[norm], locale)
        if detail in ERROR_CATALOG:
            return translate(detail, locale)
        return detail
    key = _STATUS_DEFAULT_KEY.get(status, "http.internal_error" if status >= 500 else "http.bad_request")
    return translate(key, locale)


def _merge_language_headers(
    headers: list[tuple[bytes, bytes]], locale: str
) -> list[tuple[bytes, bytes]]:
    result: list[tuple[bytes, bytes]] = []
    has_content_language = False
    has_vary = False
    for name, value in headers:
        lname = name.lower()
        if lname == b"content-language":
            has_content_language = True
            result.append((name, value))
        elif lname == b"vary":
            has_vary = True
            decoded = value.decode("latin-1")
            tokens = [t.strip().lower() for t in decoded.split(",") if t.strip()]
            if "accept-language" not in tokens:
                merged = f"{decoded}, Accept-Language" if decoded else "Accept-Language"
                result.append((name, merged.encode("latin-1")))
            else:
                result.append((name, value))
        else:
            result.append((name, value))
    if not has_content_language:
        result.append((b"content-language", locale.encode("ascii")))
    if not has_vary:
        result.append((b"vary", b"Accept-Language"))
    return result


class HttpL10nMiddleware:
    """Middleware ASGI que negocia ``Accept-Language`` e impõe ``Content-Language`` em erros."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        locale = resolve_locale_from_scope(scope)
        state = scope.setdefault("state", {})
        if isinstance(state, dict):
            state["locale"] = locale

        status_code = 200
        start_message: dict[str, Any] | None = None
        buffered_chunks: list[bytes] = []
        is_error_response = False

        async def l10n_send(message: dict[str, Any]) -> None:
            nonlocal status_code, start_message, is_error_response
            msg_type = message.get("type")

            if msg_type == "http.response.start":
                status_code = int(message.get("status", 200))
                if status_code < 400:
                    # Nunca altera Content-Type nem corpo de respostas 2xx/3xx.
                    await send(message)
                    return
                is_error_response = True
                start_message = dict(message)
                return

            if msg_type == "http.response.body" and is_error_response:
                buffered_chunks.append(message.get("body", b""))
                if message.get("more_body", False):
                    return

                raw_body = b"".join(buffered_chunks)
                raw_headers = list(start_message.get("headers", [])) if start_message else []
                out_body = raw_body
                out_headers = raw_headers
                effective_locale = locale

                try:
                    content_type = ""
                    for k, v in raw_headers:
                        if k.lower() == b"content-type":
                            content_type = v.decode("latin-1").lower()
                            break

                    if "application/json" in content_type and raw_body:
                        payload = json.loads(raw_body.decode("utf-8"))
                        if isinstance(payload, dict) and "detail" in payload:
                            detail_val = payload["detail"]
                            if isinstance(detail_val, str):
                                localized = translate_error_text(status_code, detail_val, locale)
                                payload["detail"] = localized
                                payload.setdefault("message", localized)
                            elif isinstance(detail_val, list):
                                localized = translate("http.validation_error", locale)
                                payload.setdefault("message", localized)
                            out_body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                    elif raw_body and "text/plain" in content_type:
                        text_val = raw_body.decode("utf-8", errors="replace").strip()
                        localized = translate_error_text(status_code, text_val, locale)
                        out_body = json.dumps(
                            {"detail": localized, "message": localized},
                            ensure_ascii=False,
                        ).encode("utf-8")
                        out_headers = [
                            (k, v) for k, v in out_headers if k.lower() != b"content-type"
                        ]
                        out_headers.append((b"content-type", b"application/json; charset=utf-8"))
                except Exception:
                    effective_locale = DEFAULT_LOCALE
                    out_body = raw_body
                    out_headers = raw_headers

                # Atualiza Content-Length e aplica Content-Language + Vary: Accept-Language.
                out_headers = [
                    (k, v) for k, v in out_headers if k.lower() != b"content-length"
                ]
                out_headers.append((b"content-length", str(len(out_body)).encode("ascii")))
                out_headers = _merge_language_headers(out_headers, effective_locale)

                await send(
                    {
                        "type": "http.response.start",
                        "status": status_code,
                        "headers": out_headers,
                    }
                )
                await send({"type": "http.response.body", "body": out_body})
                return

            await send(message)

        await self.app(scope, receive, l10n_send)


def install_http_l10n(app: Any) -> None:
    """Instala ``HttpL10nMiddleware`` e tratadores de ``HTTPException``/validação no FastAPI."""
    from fastapi import HTTPException, Request
    from fastapi.exceptions import RequestValidationError
    from fastapi.responses import JSONResponse

    app.add_middleware(HttpL10nMiddleware)

    @app.exception_handler(HTTPException)
    async def _http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        locale = getattr(request.state, "locale", None) or resolve_locale(
            request.headers.get("accept-language")
        )
        localized = translate_error_text(exc.status_code, exc.detail, locale)
        headers = dict(exc.headers or {})
        headers["Content-Language"] = locale
        headers["Vary"] = "Accept-Language"
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": localized, "message": localized},
            headers=headers,
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        locale = getattr(request.state, "locale", None) or resolve_locale(
            request.headers.get("accept-language")
        )
        localized = translate("http.validation_error", locale)
        return JSONResponse(
            status_code=422,
            content={
                "code": "validation_error",
                "detail": localized,
                "message": localized,
                "errors": exc.errors(),
            },
            headers={
                "Content-Language": locale,
                "Vary": "Accept-Language",
            },
        )
