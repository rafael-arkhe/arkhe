"""Helpers compartilhados para orquestradores do Catedral OS (WormGraph e Prolog)."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from .prolog_utils import _escape_prolog_atom

logger = logging.getLogger(__name__)


class WormGraph:
    """Ledger imutável da Catedral (em memória ou persistido em JSONL)."""

    def __init__(
        self,
        db_file: Optional[str] = None,
        *,
        chain_prev_hash: bool = False,
        default_serializer: Optional[Callable[[Any], Any]] = None,
        log_commits: bool = False,
        commit_logger: Optional[logging.Logger] = None,
    ):
        self.db_file = db_file
        self._chain_prev_hash = chain_prev_hash
        self._default_serializer = default_serializer
        self._log_commits = log_commits
        self._logger = commit_logger or logger
        self.ledger: List[Dict] = []
        self._lock = threading.Lock()
        if self.db_file is not None:
            self._load()

    def _load(self) -> None:
        if self.db_file and os.path.exists(self.db_file):
            try:
                with open(self.db_file, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line:
                            try:
                                self.ledger.append(json.loads(line))
                            except json.JSONDecodeError:
                                pass
            except OSError:
                pass

    def commit(self, block: Dict) -> bool:
        with self._lock:
            block["index"] = len(self.ledger)
            block["timestamp"] = time.time()
            if self._chain_prev_hash:
                prev_hash = self.ledger[-1]["hash"] if self.ledger else "0"
                block["prev_hash"] = prev_hash
            dump_kwargs: Dict[str, Any] = {"sort_keys": True}
            if self._default_serializer is not None:
                dump_kwargs["default"] = self._default_serializer
            block["hash"] = hashlib.sha256(
                json.dumps(block, **dump_kwargs).encode()
            ).hexdigest()
            self.ledger.append(block)
            if self._log_commits:
                self._logger.info(f"WormGraph: Bloco #{block['index']} commitado")
            if self.db_file is not None:
                try:
                    with open(self.db_file, "a", encoding="utf-8") as f:
                        if self._default_serializer is not None:
                            f.write(
                                json.dumps(block, default=self._default_serializer) + "\n"
                            )
                        else:
                            f.write(json.dumps(block) + "\n")
                except OSError as e:
                    self._logger.warning(f"WormGraph persist falhou: {e}")
            return True

    def get_ledger(self) -> List[Dict]:
        with self._lock:
            return self.ledger.copy()


def query_prolog_think(
    prolog: Any,
    context: str,
    *,
    error_logger: Optional[logging.Logger] = None,
    error_prefix: str = "Erro no Prolog",
) -> Optional[Dict[str, Any]]:
    """Escapa `context` e consulta `think/3` no motor Prolog, se ativo.

    Sempre valida e escapa `context` via `_escape_prolog_atom` antes de consultar
    o Prolog para preservar `TypeError`/`ValueError` mesmo em modo simulação.
    Retorna `{"output": ..., "status": ...}` ou `None` para seguir ao fallback.
    """
    safe = _escape_prolog_atom(context)
    if prolog:
        try:
            results = list(prolog.query(f"think('{safe}', Output, Status)"))
            if results:
                return {
                    "output": str(results[0].get("Output", "")),
                    "status": str(results[0].get("Status", "error")),
                }
        except Exception as e:
            (error_logger or logger).error(f"{error_prefix}: {e}")
    return None


__all__ = ["WormGraph", "query_prolog_think"]
