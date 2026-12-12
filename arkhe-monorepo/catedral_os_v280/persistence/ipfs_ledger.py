# persistence/ipfs_ledger.py
"""Ledger IPFS da Catedral OS v280.0 — delega para catedral_shared.persistence."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

_MONOREPO_ROOT = str(Path(__file__).resolve().parents[2])
if _MONOREPO_ROOT not in sys.path:
    sys.path.insert(0, _MONOREPO_ROOT)

from catedral_shared.persistence.ipfs_ledger import (  # noqa: E402
    IPFSLedger as _SharedIPFSLedger,
)

LEDGER_ID = "catedral-os-v280"


class IPFSLedger(_SharedIPFSLedger):
    """Ledger IPFS da Catedral OS v280.0."""

    def __init__(
        self,
        gateway: str = _SharedIPFSLedger.DEFAULT_GATEWAY,
        use_ipfs: bool = True,
        local_path: Optional[str] = None,
        timeout: float = 2.0,
        persist: bool = True,
        ledger_id: str = LEDGER_ID,
    ):
        super().__init__(
            gateway=gateway,
            use_ipfs=use_ipfs,
            local_path=local_path,
            timeout=timeout,
            persist=persist,
            ledger_id=ledger_id,
        )


__all__ = ["IPFSLedger", "LEDGER_ID"]
