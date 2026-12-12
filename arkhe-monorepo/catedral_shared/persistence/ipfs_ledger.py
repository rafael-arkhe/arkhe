"""
L1 — Ledger distribuído compartilhado no IPFS com fallback local.

Encadeia cada entrada por hash (mesmas regras do ledger local) e, quando um nó
IPFS está acessível, publica cada bloco como objeto imutável no IPFS via
`ipfshttpclient` (importado de forma preguiçosa).
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional, Tuple

from .local_ledger import LocalLedger

logger = logging.getLogger(__name__)


def _load_ipfshttpclient() -> Tuple[Optional[Any], bool]:
    """Importa `ipfshttpclient` sob demanda sem impor dependência de topo."""
    try:
        import ipfshttpclient  # type: ignore

        return ipfshttpclient, True
    except ImportError:  # pragma: no cover - ambiente sem binding
        return None, False


class IPFSLedger:
    """Ledger imutável distribuído com fallback local (I255)."""

    DEFAULT_GATEWAY = "/ip4/127.0.0.1/tcp/5001/http"

    def __init__(
        self,
        gateway: str = DEFAULT_GATEWAY,
        use_ipfs: bool = True,
        local_path: Optional[str] = None,
        timeout: float = 2.0,
        persist: bool = True,
        ledger_id: str = "catedral-os",
    ):
        self.gateway = gateway
        ipfs_mod, ipfs_available = _load_ipfshttpclient()
        self._ipfs_available = ipfs_available
        self.use_ipfs = use_ipfs and ipfs_available
        self.timeout = timeout
        self.client = None
        self.ipfs_ready = False

        self.local = LocalLedger(
            path=local_path or "ledger_chain.jsonl",
            persist=persist,
            ledger_id=ledger_id,
        )

        if self.use_ipfs and ipfs_mod is not None:
            try:
                self.client = ipfs_mod.connect(gateway)
                self.ipfs_ready = bool(self.client.id())
                logger.info("Conectado ao IPFS em %s", gateway)
            except Exception as exc:  # pragma: no cover - rede indisponível
                logger.warning("Falha ao conectar ao IPFS: %s. Modo local.", exc)
                self.use_ipfs = False

    # ------------------------------------------------------------------ #
    def append(self, entry: Dict) -> str:
        """Adiciona uma entrada; retorna o CID IPFS ou o hash local."""
        local_hash = self.local.append(entry)
        record = self.local.chain[-1]

        if self.ipfs_ready and self.client is not None:
            try:
                res = self.client.add_json(record)
                cid = res["Hash"]
                logger.debug("Bloco %s publicado no IPFS: %s", local_hash[:12], cid[:12])
                return cid
            except Exception as exc:  # pragma: no cover - daemon caiu
                logger.error("Falha ao publicar no IPFS: %s. Fallback local.", exc)
                self.ipfs_ready = False
                self.use_ipfs = False
                self.client = None

        return local_hash

    # ------------------------------------------------------------------ #
    def verify_chain(self) -> bool:
        return self.local.verify_chain()

    def is_chain_ok(self) -> bool:
        return self.local.is_chain_ok()

    def tamper(self, index: int, key: str, value: object) -> None:
        self.local.tamper(index, key, value)

    # ------------------------------------------------------------------ #
    def stats(self) -> Dict:
        stat = self.local.stats()
        stat["ipfs_available"] = self._ipfs_available
        stat["ipfs_ready"] = self.ipfs_ready
        stat["mode"] = "ipfs" if self.ipfs_ready else "local"
        return stat

    @property
    def last_cid(self) -> str:
        return self.local.last_hash


__all__ = ["IPFSLedger"]
