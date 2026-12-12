"""Utilitários compartilhados de autenticação Bearer e limite de corpo HTTP."""

import hmac
import os
from typing import Optional

DEFAULT_MAX_BODY_BYTES = 1024 * 1024  # 1 MiB


class InvalidContentLengthError(ValueError):
    """Cabeçalho Content-Length ausente, negativo ou não inteiro."""


class PayloadTooLargeError(ValueError):
    """Corpo da requisição excede o limite máximo permitido."""


def get_max_body_bytes() -> int:
    """Retorna o limite máximo de corpo em bytes a partir do ambiente."""
    raw = os.environ.get("ARKHE_MAX_BODY_BYTES", "").strip()
    if not raw:
        return DEFAULT_MAX_BODY_BYTES
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_MAX_BODY_BYTES
    return value if value > 0 else DEFAULT_MAX_BODY_BYTES


def verify_bearer_token(
    auth_header: Optional[str], expected_key: Optional[str] = None
) -> bool:
    """Valida cabeçalho Authorization: Bearer <token> em tempo constante.

    Falha fechado (False) quando ARKHE_API_KEY está vazia ou não configurada.
    """
    key = os.environ.get("ARKHE_API_KEY", "") if expected_key is None else expected_key
    if not key or not key.strip():
        return False

    if not auth_header:
        return False

    parts = auth_header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return False

    token = parts[1].strip()
    if not token:
        return False

    return hmac.compare_digest(token.encode("utf-8"), key.encode("utf-8"))


def parse_content_length(
    raw_header: Optional[str], max_bytes: Optional[int] = None
) -> int:
    """Valida e converte o cabeçalho Content-Length antes da leitura do socket."""
    if raw_header is None:
        return 0

    cleaned = raw_header.strip()
    if not cleaned or not all("0" <= ch <= "9" for ch in cleaned):
        raise InvalidContentLengthError("invalid Content-Length header")

    length = int(cleaned)
    limit = get_max_body_bytes() if max_bytes is None else max_bytes
    if length > limit:
        raise PayloadTooLargeError("request body too large")

    return length
