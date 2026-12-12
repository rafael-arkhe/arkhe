#!/usr/bin/env python3
"""Catedral OS v9.8 — Entrypoint fino para o Veto de Anúbis compartilhado."""

import sys
from pathlib import Path

_MONOREPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _MONOREPO_ROOT not in sys.path:
    sys.path.insert(0, _MONOREPO_ROOT)

from catedral_shared.anubis_veto import (  # noqa: E402
    AnubisVeto,
    _q,
    build_module,
    main,
    smoke_test,
)

__version__ = "9.8"
__all__ = ["_q", "AnubisVeto", "build_module", "smoke_test", "main", "__version__"]

if __name__ == "__main__":
    main()
