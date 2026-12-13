"""Repository-specific adapters for the cross-repo adversarial harness."""

from __future__ import annotations

from .arkhe_adapter import ArkheAdapter
from .arkhe_chain_adapter import ArkheChainAdapter
from .base import AdapterResult, BaseAdapter, load_repo_local_adapter
from .quadratic_agi_adapter import QuadraticAgiAdapter

__all__ = [
    "AdapterResult",
    "ArkheAdapter",
    "ArkheChainAdapter",
    "BaseAdapter",
    "QuadraticAgiAdapter",
    "get_adapter",
    "load_repo_local_adapter",
]


def get_adapter(repo_name: str, repo_root=None) -> BaseAdapter:
    """Return the repository-specific adapter, preferring a repo-local adapter if present."""
    if repo_root is not None:
        local = load_repo_local_adapter(repo_name, repo_root)
        if local is not None:
            return local
    if repo_name == "arkhe":
        return ArkheAdapter(repo_root=repo_root)
    if repo_name == "quadratic-agi":
        return QuadraticAgiAdapter(repo_root=repo_root)
    if repo_name == "arkhe-chain":
        return ArkheChainAdapter(repo_root=repo_root)
    raise ValueError(f"Unsupported target repository: {repo_name!r}")
