#!/usr/bin/env python3
"""Codec JSON-RPC 2.0 estrito (F0.1) compartilhado para servidores MCP sobre stdio.

Fornece:
1. Leitura de frame limitada (`read_bounded_line`) com descarte seguro de linhas excedentes.
2. Parser JSON estrito F0.1 (`object_pairs_hook` + `parse_constant`), rejeitando chaves
   duplicadas, colisões Unicode NFC e constantes não padronizadas (`NaN`, `Infinity`, `-Infinity`).
3. Validação estrita de envelope JSON-RPC 2.0 (`parse_strict_jsonrpc_request`) para
   objeto raiz `dict`, `jsonrpc == "2.0"`, `method`, `params` e `id` / notificações.
4. Formatação de erros e resultados sanitizados (`format_jsonrpc_error`, `format_jsonrpc_result`)
   sem vazamento de detalhes internos nem emissão de `NaN`/`Infinity`.
"""

from __future__ import annotations

import json
import unicodedata
from dataclasses import dataclass
from typing import Any, BinaryIO, TextIO

JSONRPC_VERSION = "2.0"
DEFAULT_MAX_FRAME_BYTES = 1_048_576  # 1 MiB
MAX_ERROR_MESSAGE_CHARS = 256
_DRAIN_CHUNK_LIMIT = 65_536

JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603

JsonRpcId = str | int


class StrictJsonRpcError(ValueError):
    """Erro fail-closed emitido pelo codec JSON-RPC 2.0 estrito (F0.1)."""

    def __init__(
        self,
        code: int,
        message: str,
        *,
        req_id: JsonRpcId | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.req_id = req_id


class FrameTooLargeError(StrictJsonRpcError):
    """Erro emitido quando um frame stdio excede o limite configurado de bytes."""

    def __init__(
        self,
        message: str = "Frame JSON-RPC excede o limite máximo permitido",
    ) -> None:
        super().__init__(JSONRPC_INVALID_REQUEST, message, req_id=None)


@dataclass(frozen=True, slots=True)
class JsonRpcRequest:
    """Requisição ou notificação JSON-RPC 2.0 validada em modo estrito."""

    method: str
    params: dict[str, Any]
    req_id: JsonRpcId | None
    is_notification: bool


def _is_valid_jsonrpc_id(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, (str, int))


def _sanitize_error_message(message: str) -> str:
    if not isinstance(message, str):
        return "Erro JSON-RPC"
    cleaned_chars = [" " if (ord(ch) < 32 or ord(ch) == 127) else ch for ch in message]
    collapsed = " ".join("".join(cleaned_chars).split())
    if not collapsed:
        return "Erro JSON-RPC"
    if len(collapsed) > MAX_ERROR_MESSAGE_CHARS:
        return collapsed[: MAX_ERROR_MESSAGE_CHARS - 3].rstrip() + "..."
    return collapsed


def _validate_max_bytes(max_bytes: int) -> int:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes deve ser um inteiro positivo")
    return max_bytes


def _drain_until_newline(stream: TextIO | BinaryIO, chunk_limit: int) -> None:
    while True:
        chunk = stream.readline(chunk_limit)
        if not chunk:
            return
        if isinstance(chunk, bytes):
            if chunk.endswith(b"\n"):
                return
        elif chunk.endswith("\n"):
            return


def read_bounded_line(
    stream: TextIO | BinaryIO,
    max_bytes: int = DEFAULT_MAX_FRAME_BYTES,
) -> str | None:
    """Lê uma linha limitada a `max_bytes` UTF-8 de `stream`.

    Retorna `None` em EOF. Quando a linha excede `max_bytes`, descarta com segurança
    o restante da linha até `\\n` ou EOF sem acumular memória e levanta `FrameTooLargeError`.
    """
    limit = _validate_max_bytes(max_bytes)
    drain_limit = max(1, min(limit, _DRAIN_CHUNK_LIMIT))
    buf = bytearray()
    saw_data = False

    while True:
        remaining = limit - len(buf)
        read_size = max(1, min(remaining + 2, _DRAIN_CHUNK_LIMIT))
        chunk = stream.readline(read_size)
        if not chunk:
            if not saw_data:
                return None
            break
        saw_data = True

        if isinstance(chunk, bytes):
            ended = chunk.endswith(b"\n")
            chunk_bytes = chunk
        else:
            ended = chunk.endswith("\n")
            chunk_bytes = chunk.encode("utf-8")

        if ended:
            payload_bytes = chunk_bytes.rstrip(b"\r\n")
            if len(buf) + len(payload_bytes) > limit:
                raise FrameTooLargeError()
            buf.extend(payload_bytes)
            break

        if len(buf) + len(chunk_bytes) > limit:
            _drain_until_newline(stream, drain_limit)
            raise FrameTooLargeError()

        buf.extend(chunk_bytes)

    try:
        return buf.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StrictJsonRpcError(
            JSONRPC_PARSE_ERROR,
            "Frame JSON-RPC com codificação UTF-8 inválida",
        ) from exc


def _reject_json_constant(_token: str) -> Any:
    raise StrictJsonRpcError(
        JSONRPC_PARSE_ERROR,
        "Constante JSON não padronizada proibida (F0.1)",
    )


def _reject_duplicate_or_nfc_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    seen_nfc: dict[str, str] = {}
    for key, value in pairs:
        if key in result:
            raise StrictJsonRpcError(
                JSONRPC_PARSE_ERROR,
                "Chave JSON duplicada proibida (F0.1)",
            )
        normalized = unicodedata.normalize("NFC", key)
        if normalized in seen_nfc:
            raise StrictJsonRpcError(
                JSONRPC_PARSE_ERROR,
                "Colisão Unicode NFC de chaves JSON proibida (F0.1)",
            )
        seen_nfc[normalized] = key
        result[key] = value
    return result


def parse_strict_jsonrpc_request(raw: str) -> JsonRpcRequest:
    """Analisa e valida um frame JSON-RPC 2.0 em modo fail-closed (F0.1).

    Rejeita chaves duplicadas, colisões NFC, `NaN`/`Infinity`, raiz não-`dict`,
    `jsonrpc != "2.0"`, `method` inválido, `params` não-`dict` (incluindo `null`)
    e `id` inválido (booleano, `null`, float ou coleção).
    """
    if not isinstance(raw, str):
        raise StrictJsonRpcError(
            JSONRPC_PARSE_ERROR,
            "Frame JSON-RPC deve ser uma string UTF-8",
        )

    try:
        payload = json.loads(
            raw,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_or_nfc_keys,
        )
    except StrictJsonRpcError:
        raise
    except (json.JSONDecodeError, ValueError) as exc:
        raise StrictJsonRpcError(
            JSONRPC_PARSE_ERROR,
            "Erro de análise JSON no frame MCP",
        ) from exc

    if not isinstance(payload, dict):
        raise StrictJsonRpcError(
            JSONRPC_INVALID_REQUEST,
            "Envelope JSON-RPC deve ser um objeto JSON",
        )

    has_id = "id" in payload
    req_id: JsonRpcId | None = None
    if has_id:
        raw_id = payload["id"]
        if not _is_valid_jsonrpc_id(raw_id):
            raise StrictJsonRpcError(
                JSONRPC_INVALID_REQUEST,
                "Campo id JSON-RPC inválido; esperado string ou inteiro",
                req_id=None,
            )
        req_id = raw_id

    if payload.get("jsonrpc") != JSONRPC_VERSION:
        raise StrictJsonRpcError(
            JSONRPC_INVALID_REQUEST,
            "Campo jsonrpc inválido; esperado '2.0'",
            req_id=req_id,
        )

    method = payload.get("method")
    if not isinstance(method, str) or not method.strip():
        raise StrictJsonRpcError(
            JSONRPC_INVALID_REQUEST,
            "Campo method JSON-RPC inválido",
            req_id=req_id,
        )

    if "params" not in payload:
        params: dict[str, Any] = {}
    else:
        raw_params = payload["params"]
        if not isinstance(raw_params, dict):
            raise StrictJsonRpcError(
                JSONRPC_INVALID_PARAMS,
                "Campo params JSON-RPC deve ser um objeto JSON",
                req_id=req_id,
            )
        params = raw_params

    return JsonRpcRequest(
        method=method,
        params=params,
        req_id=req_id,
        is_notification=not has_id,
    )


def format_jsonrpc_error(
    code: int,
    message: str,
    *,
    req_id: JsonRpcId | None = None,
) -> str:
    """Serializa uma resposta de erro JSON-RPC 2.0 com mensagem sanitizada."""
    safe_id: JsonRpcId | None = req_id if _is_valid_jsonrpc_id(req_id) else None
    safe_message = _sanitize_error_message(message)
    return json.dumps(
        {
            "jsonrpc": JSONRPC_VERSION,
            "id": safe_id,
            "error": {"code": int(code), "message": safe_message},
        },
        allow_nan=False,
    )


def format_jsonrpc_result(req_id: JsonRpcId, result: Any) -> str:
    """Serializa uma resposta de sucesso JSON-RPC 2.0 em modo estrito (`allow_nan=False`)."""
    if not _is_valid_jsonrpc_id(req_id):
        raise StrictJsonRpcError(
            JSONRPC_INTERNAL_ERROR,
            "Identificador de resposta JSON-RPC inválido",
            req_id=None,
        )
    try:
        return json.dumps(
            {
                "jsonrpc": JSONRPC_VERSION,
                "id": req_id,
                "result": result,
            },
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise StrictJsonRpcError(
            JSONRPC_INTERNAL_ERROR,
            "Falha ao serializar resposta JSON-RPC estrita (F0.1)",
            req_id=req_id,
        ) from exc
