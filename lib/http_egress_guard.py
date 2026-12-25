#!/usr/bin/env python3
"""Guarda compartilhada de egresso HTTP seguro e parsing JSON estrito F0.1.

Fornece validação fail-closed de URLs base de egresso, leitura limitada em bytes
para respostas `aiohttp`, parser JSON estrito F0.1 (rejeitando `NaN`/`Infinity`,
chaves duplicadas e colisões Unicode NFC) e validação estrita de floats finitos.
"""

from __future__ import annotations

import ipaddress
import json
import math
import unicodedata
from collections.abc import Mapping
from typing import Any
from unittest.mock import NonCallableMock
from urllib.parse import urlsplit

DEFAULT_MAX_JSON_BYTES: int = 1_048_576  # 1 MiB
DEFAULT_MAX_TEXT_BYTES: int = 16_384  # 16 KiB
_CHUNK_SIZE_BYTES: int = 8_192
_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset({"metadata.google.internal", "metadata.goog"})


class HttpEgressGuardError(ValueError):
    """Erro fail-closed emitido pela guarda de egresso HTTP."""


class StrictJsonError(HttpEgressGuardError):
    """Erro fail-closed emitido pelo parser JSON estrito F0.1."""


def _parse_ip(hostname: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        ip_obj = ipaddress.ip_address(hostname)
    except ValueError:
        return None
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def _is_loopback_hostname(hostname: str) -> bool:
    host = hostname.rstrip(".").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    ip_obj = _parse_ip(host)
    return ip_obj is not None and ip_obj.is_loopback


def validate_outbound_base_url(
    url: str,
    *,
    allow_http_loopback: bool = False,
) -> str:
    """Valida e normaliza uma URL base de egresso HTTP em modo fail-closed.

    Regras:
    - Exige string não vazia sem caracteres de controle, espaços ou contrabarras.
    - Rejeita credenciais embutidas (`userinfo`), `query` e `fragment`.
    - Aceita `https://` para hosts públicos; `http://` é aceito exclusivamente
      para loopback (`127.0.0.1`, `::1`, `localhost`) quando `allow_http_loopback=True`.
    - Rejeita hosts de metadata (`metadata.google.internal`, `metadata.goog`),
      IPs privados, link-local (incluindo metadata `169.254.169.254`),
      multicast, reservados, não especificados (`0.0.0.0`, `::`) e não-globais,
      bem como loopback quando `allow_http_loopback=False`.
    """
    if not isinstance(url, str):
        raise HttpEgressGuardError(
            f"FAIL_CLOSED: URL base deve ser str, recebido {type(url).__name__}"
        )

    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise HttpEgressGuardError("FAIL_CLOSED: URL base contém caracteres de controle proibidos")

    cleaned = url.strip()
    if not cleaned:
        raise HttpEgressGuardError("FAIL_CLOSED: URL base de egresso vazia")

    if any(ch.isspace() for ch in cleaned):
        raise HttpEgressGuardError(
            "FAIL_CLOSED: URL base contém caracteres de controle ou espaços proibidos"
        )

    if "\\" in cleaned:
        raise HttpEgressGuardError("FAIL_CLOSED: URL base contém contrabarra proibida")

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise HttpEgressGuardError(
            f"FAIL_CLOSED: esquema de URL não permitido para egresso HTTP: {scheme!r}"
        )

    if parsed.username is not None or parsed.password is not None:
        raise HttpEgressGuardError("FAIL_CLOSED: credenciais embutidas (userinfo) são proibidas")

    if parsed.query or parsed.fragment:
        raise HttpEgressGuardError(
            "FAIL_CLOSED: URL base não pode conter query string nem fragmento"
        )

    hostname = parsed.hostname
    if not hostname:
        raise HttpEgressGuardError("FAIL_CLOSED: URL base sem hostname válido")

    host_norm = hostname.rstrip(".").lower()
    if not host_norm or host_norm in _BLOCKED_METADATA_HOSTS:
        raise HttpEgressGuardError(
            f"FAIL_CLOSED: hostname de URL base proibido para egresso HTTP: {hostname!r}"
        )

    try:
        _ = parsed.port
    except ValueError as exc:
        raise HttpEgressGuardError("FAIL_CLOSED: porta inválida na URL base") from exc

    is_loopback = _is_loopback_hostname(host_norm)
    ip_obj = _parse_ip(host_norm)

    if ip_obj is not None:
        if ip_obj.is_loopback:
            if not allow_http_loopback:
                raise HttpEgressGuardError(
                    f"FAIL_CLOSED: endereço loopback bloqueado para egresso HTTP: {hostname!r}"
                )
        elif (
            ip_obj.is_private
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
            or not ip_obj.is_global
        ):
            raise HttpEgressGuardError(
                f"FAIL_CLOSED: endereço IP não público bloqueado para egresso HTTP: {hostname!r}"
            )
    elif is_loopback and not allow_http_loopback:
        raise HttpEgressGuardError(
            f"FAIL_CLOSED: host loopback bloqueado para egresso HTTP: {hostname!r}"
        )

    if scheme == "http" and not (allow_http_loopback and is_loopback):
        raise HttpEgressGuardError(
            f"FAIL_CLOSED: esquema HTTP sem TLS bloqueado para host não-loopback: {hostname!r}"
        )

    return cleaned.rstrip("/")


def _reject_json_constant(token: str) -> Any:
    raise StrictJsonError(f"FAIL_CLOSED: constante JSON não padronizada proibida: {token}")


def _reject_duplicate_or_nfc_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    seen_nfc: dict[str, str] = {}
    for key, value in pairs:
        if key in result:
            raise StrictJsonError(f"FAIL_CLOSED: chave JSON duplicada proibida: {key!r}")
        normalized = unicodedata.normalize("NFC", key)
        if normalized in seen_nfc:
            prev_key = seen_nfc[normalized]
            raise StrictJsonError(
                f"FAIL_CLOSED: colisão NFC de chaves JSON proibida: {prev_key!r} e {key!r} "
                f"(forma NFC: {normalized!r})"
            )
        seen_nfc[normalized] = key
        result[key] = value
    return result


def parse_strict_json(raw: str) -> Any:
    """Analisa JSON em modo fail-closed (F0.1).

    Rejeita `NaN`/`Infinity`/`-Infinity`, chaves duplicadas e colisões após
    normalização Unicode `NFC`.
    """
    if not isinstance(raw, str):
        raise StrictJsonError(
            f"FAIL_CLOSED: entrada JSON deve ser str, recebido {type(raw).__name__}"
        )
    try:
        return json.loads(
            raw,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_or_nfc_keys,
        )
    except StrictJsonError:
        raise
    except (json.JSONDecodeError, ValueError) as exc:
        raise StrictJsonError(f"FAIL_CLOSED: JSON inválido: {exc}") from exc


def _validate_max_bytes(max_bytes: int) -> int:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise HttpEgressGuardError(
            f"FAIL_CLOSED: max_bytes deve ser inteiro positivo, recebido {max_bytes!r}"
        )
    return max_bytes


def _check_content_length_header(resp: Any, max_bytes: int) -> None:
    headers = getattr(resp, "headers", None)
    if headers is None or isinstance(headers, NonCallableMock) or not isinstance(headers, Mapping):
        return
    raw_len: Any = None
    for key, val in headers.items():
        if isinstance(key, str) and key.lower() == "content-length":
            raw_len = val
            break
    if raw_len is None:
        return
    raw_str = str(raw_len).strip()
    if not raw_str:
        return
    try:
        content_length = int(raw_str)
    except (TypeError, ValueError) as exc:
        raise HttpEgressGuardError(
            f"FAIL_CLOSED: cabeçalho Content-Length inválido: {raw_len!r}"
        ) from exc
    if content_length < 0:
        raise HttpEgressGuardError(
            f"FAIL_CLOSED: cabeçalho Content-Length negativo: {content_length}"
        )
    if content_length > max_bytes:
        raise HttpEgressGuardError(
            f"FAIL_CLOSED: resposta HTTP excede o limite de {max_bytes} bytes "
            f"(Content-Length={content_length})"
        )


def _has_real_content_stream(resp: Any) -> bool:
    content = getattr(resp, "content", None)
    if content is None or isinstance(content, NonCallableMock):
        return False
    return hasattr(content, "iter_chunked") or hasattr(content, "read")


async def _read_bounded_stream_bytes(resp: Any, max_bytes: int) -> bytes:
    _check_content_length_header(resp, max_bytes)
    content = resp.content
    buffer = bytearray()

    if hasattr(content, "iter_chunked"):
        chunk_size = min(_CHUNK_SIZE_BYTES, max_bytes + 1)
        async for chunk in content.iter_chunked(chunk_size):
            if not isinstance(chunk, (bytes, bytearray, memoryview)):
                raise HttpEgressGuardError(
                    f"FAIL_CLOSED: chunk HTTP inválido do tipo {type(chunk).__name__}"
                )
            buffer.extend(chunk)
            if len(buffer) > max_bytes:
                raise HttpEgressGuardError(
                    f"FAIL_CLOSED: resposta HTTP excedeu o limite de {max_bytes} bytes"
                )
        return bytes(buffer)

    while True:
        remaining = max_bytes - len(buffer) + 1
        chunk = await content.read(min(_CHUNK_SIZE_BYTES, remaining))
        if not chunk:
            break
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            raise HttpEgressGuardError(
                f"FAIL_CLOSED: chunk HTTP inválido do tipo {type(chunk).__name__}"
            )
        buffer.extend(chunk)
        if len(buffer) > max_bytes:
            raise HttpEgressGuardError(
                f"FAIL_CLOSED: resposta HTTP excedeu o limite de {max_bytes} bytes"
            )
    return bytes(buffer)


async def read_bounded_aiohttp_text(
    resp: Any,
    *,
    max_bytes: int = DEFAULT_MAX_TEXT_BYTES,
    encoding: str = "utf-8",
) -> str:
    """Lê o corpo textual de uma resposta `aiohttp` respeitando `max_bytes`."""
    limit = _validate_max_bytes(max_bytes)
    if _has_real_content_stream(resp):
        raw_bytes = await _read_bounded_stream_bytes(resp, limit)
        return raw_bytes.decode(encoding, errors="replace")

    _check_content_length_header(resp, limit)
    text = await resp.text()
    if not isinstance(text, str):
        raise HttpEgressGuardError(
            f"FAIL_CLOSED: corpo textual esperado str, recebido {type(text).__name__}"
        )
    encoded = text.encode(encoding, errors="replace")
    if len(encoded) > limit:
        raise HttpEgressGuardError(f"FAIL_CLOSED: corpo textual excedeu o limite de {limit} bytes")
    return text


async def read_bounded_aiohttp_json(
    resp: Any,
    *,
    max_bytes: int = DEFAULT_MAX_JSON_BYTES,
) -> Any:
    """Lê e valida JSON estrito F0.1 de uma resposta `aiohttp` com limite de bytes."""
    limit = _validate_max_bytes(max_bytes)
    if _has_real_content_stream(resp):
        raw_bytes = await _read_bounded_stream_bytes(resp, limit)
        try:
            raw_text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise StrictJsonError(f"FAIL_CLOSED: resposta JSON não é UTF-8 válido: {exc}") from exc
        return parse_strict_json(raw_text)

    _check_content_length_header(resp, limit)
    payload = await resp.json()
    if isinstance(payload, str):
        if len(payload.encode("utf-8")) > limit:
            raise HttpEgressGuardError(
                f"FAIL_CLOSED: resposta JSON excedeu o limite de {limit} bytes"
            )
        return parse_strict_json(payload)

    try:
        serialized = json.dumps(payload, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise StrictJsonError(
            f"FAIL_CLOSED: payload JSON contém valor não serializável ou não finito: {exc}"
        ) from exc

    if len(serialized.encode("utf-8")) > limit:
        raise HttpEgressGuardError(f"FAIL_CLOSED: resposta JSON excedeu o limite de {limit} bytes")
    return parse_strict_json(serialized)


def parse_finite_float(
    value: Any,
    *,
    field_name: str = "value",
    min_value: float | None = None,
    max_value: float | None = None,
) -> float:
    """Converte `value` para `float` finito em modo fail-closed.

    Rejeita `bool`, `None`, strings vazias/não numéricas, `NaN`, `Infinity`,
    `-Infinity` e valores fora dos limites opcionais `[min_value, max_value]`.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise HttpEgressGuardError(
            f"FAIL_CLOSED: {field_name} deve ser numérico finito, recebido {type(value).__name__}"
        )

    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            raise HttpEgressGuardError(f"FAIL_CLOSED: {field_name} não pode ser string vazia")
        candidate: int | float | str = cleaned
    else:
        candidate = value

    try:
        parsed = float(candidate)
    except (TypeError, ValueError) as exc:
        raise HttpEgressGuardError(
            f"FAIL_CLOSED: {field_name} inválido para float finito: {value!r}"
        ) from exc

    if not math.isfinite(parsed):
        raise HttpEgressGuardError(
            f"FAIL_CLOSED: {field_name} deve ser número finito, recebido {value!r}"
        )

    if min_value is not None and parsed < min_value:
        raise HttpEgressGuardError(
            f"FAIL_CLOSED: {field_name} abaixo do mínimo permitido ({min_value}): {parsed}"
        )

    if max_value is not None and parsed > max_value:
        raise HttpEgressGuardError(
            f"FAIL_CLOSED: {field_name} acima do máximo permitido ({max_value}): {parsed}"
        )

    return 0.0 if parsed == 0.0 else parsed


__all__ = [
    "DEFAULT_MAX_JSON_BYTES",
    "DEFAULT_MAX_TEXT_BYTES",
    "HttpEgressGuardError",
    "StrictJsonError",
    "parse_finite_float",
    "parse_strict_json",
    "read_bounded_aiohttp_json",
    "read_bounded_aiohttp_text",
    "validate_outbound_base_url",
]
