#!/usr/bin/env python3
"""Parser JSON estrito F0.1 compartilhado pelos portões formais de `tools/scripts/`.

Rejeita em modo fail-closed:
1. Constantes JSON não padronizadas (`NaN`, `Infinity`, `-Infinity`) via `parse_constant`.
2. Chaves JSON duplicadas exatas em qualquer profundidade do objeto via `object_pairs_hook`.
3. Colisões de chaves JSON após normalização Unicode NFC (`unicodedata.normalize("NFC", key)`).

Usa exclusivamente a biblioteca padrão do Python 3.10+.
"""

from __future__ import annotations

import json
import unicodedata
from collections.abc import Callable
from typing import Any


class StrictJsonError(ValueError):
    """Erro fail-closed emitido pelo parser JSON estrito F0.1."""


def _reject_json_constant(token: str) -> Any:
    raise StrictJsonError(f"constante JSON não padronizada proibida: {token}")


def _reject_duplicate_or_nfc_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    seen_nfc: dict[str, str] = {}
    for key, value in pairs:
        if key in result:
            raise StrictJsonError(f"chave JSON duplicada proibida: {key!r}")
        normalized = unicodedata.normalize("NFC", key)
        if normalized in seen_nfc:
            prev_key = seen_nfc[normalized]
            raise StrictJsonError(
                f"colisão NFC de chaves JSON proibida: {prev_key!r} e {key!r} "
                f"(forma NFC: {normalized!r})"
            )
        seen_nfc[normalized] = key
        result[key] = value
    return result


def parse_strict_json(
    raw: str,
    *,
    parse_float: Callable[[str], Any] | None = None,
) -> Any:
    """Analisa JSON em modo fail-closed (F0.1).

    Rejeita `NaN`/`Infinity`/`-Infinity`, chaves duplicadas e colisões após
    normalização Unicode `NFC`. Aceita opcionalmente `parse_float` (ex.: `Decimal`).
    """
    if not isinstance(raw, str):
        raise StrictJsonError(f"entrada JSON deve ser str, recebido {type(raw).__name__}")
    return json.loads(
        raw,
        parse_float=parse_float,
        parse_constant=_reject_json_constant,
        object_pairs_hook=_reject_duplicate_or_nfc_keys,
    )
