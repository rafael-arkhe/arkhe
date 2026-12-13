#!/usr/bin/env python3
"""CLI entrypoint for the deterministic cross-repository adversarial harness."""

from __future__ import annotations

import sys
from pathlib import Path

HARNESS_ROOT = Path(__file__).resolve().parent
if str(HARNESS_ROOT) not in sys.path:
    sys.path.insert(0, str(HARNESS_ROOT))

from harness.runner import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
