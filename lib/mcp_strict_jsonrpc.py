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

from dataclasses import dataclass
from typing import Any, BinaryIO, TextIO

JSONRPC_VERSION = "2.0"
DEFAULT_MAX_FRAME_BYTES = 1_048_576  # 1 MiB
MAX_ERROR_MESSAGE_CHARS = 256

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


def read_bounded_line(
    stream: TextIO | BinaryIO,
    max_bytes: int = DEFAULT_MAX_FRAME_BYTES,
) -> str | None:
    """Lê uma linha limitada a `max_bytes` UTF-8 de `stream`.

    Retorna `None` em EOF. Quando a linha excede `max_bytes`, descarta com segurança
    o restante da linha até `\\n` ou EOF sem acumular memória e levanta `FrameTooLargeError`.
    """
    raise NotImplementedError("read_bounded_line ainda não implementado")


def parse_strict_jsonrpc_request(raw: str) -> JsonRpcRequest:
    """Analisa e valida um frame JSON-RPC 2.0 em modo fail-closed (F0.1).

    Rejeita chaves duplicadas, colisões NFC, `NaN`/`Infinity`, raiz não-`dict`,
    `jsonrpc != "2.0"`, `method` inválido, `params` não-`dict` (incluindo `null`)
    e `id` inválido (booleano, `null`, float ou coleção).
    """
    raise NotImplementedError("parse_strict_jsonrpc_request ainda não implementado")


def format_jsonrpc_error(
    code: int,
    message: str,
    *,
    req_id: JsonRpcId | None = None,
) -> str:
    """Serializa uma resposta de erro JSON-RPC 2.0 com mensagem sanitizada."""
    raise NotImplementedError("format_jsonrpc_error ainda não implementado")


def format_jsonrpc_result(req_id: JsonRpcId, result: Any) -> str:
    """Serializa uma resposta de sucesso JSON-RPC 2.0 em modo estrito (`allow_nan=False`)."""
    raise NotImplementedError("format_jsonrpc_result ainda não implementado")
