"""Base definition for Catedral OS release profiles."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple


@dataclass(frozen=True)
class ReleaseProfile:
    """Declarative specification for a Catedral OS release profile."""

    name: str
    version: str
    description: str
    ledger_id: str
    invariants: Tuple[str, ...] = ()
    theorem_file: Optional[str] = None
    substrates: Tuple[str, ...] = ()
    http_routes: Tuple[str, ...] = ()
    default_port: Optional[int] = None
    use_tls: bool = False
    auth_mode: str = "none"
    prolog_file: Optional[str] = None
    dashboard_asset: Optional[str] = None
    runner: Optional[Callable[[List[str]], Any]] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "ledger_id": self.ledger_id,
            "invariants": list(self.invariants),
            "theorem_file": self.theorem_file,
            "substrates": list(self.substrates),
            "http_routes": list(self.http_routes),
            "default_port": self.default_port,
            "use_tls": self.use_tls,
            "auth_mode": self.auth_mode,
            "prolog_file": self.prolog_file,
            "dashboard_asset": self.dashboard_asset,
        }
