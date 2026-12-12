# persistence/local_ledger.py
"""Ledger local da Catedral OS v294.0 — delega para catedral_shared.persistence."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

_MONOREPO_ROOT = str(Path(__file__).resolve().parents[2])
if _MONOREPO_ROOT not in sys.path:
    sys.path.insert(0, _MONOREPO_ROOT)

from catedral_shared.persistence.local_ledger import (  # noqa: E402
    LocalLedger as _SharedLocalLedger,
    sha256_hex,
)

LEDGER_ID = "catedral-os-v294"


class LocalLedger(_SharedLocalLedger):
    """Ledger local da Catedral OS v294.0."""

    def __init__(
        self,
        path: Optional[str] = None,
        persist: bool = True,
        ledger_id: str = LEDGER_ID,
    ):
        super().__init__(path=path, persist=persist, ledger_id=ledger_id)


__all__ = ["LocalLedger", "sha256_hex", "LEDGER_ID"]
