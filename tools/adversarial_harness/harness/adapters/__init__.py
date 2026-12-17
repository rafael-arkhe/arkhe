"""Unified subprocess runtime-probe adapter for the cross-repo adversarial harness."""

from __future__ import annotations

from pathlib import Path

from ..catalog import SUPPORTED_REPOS
from .base import (
    DEFAULT_PROBE_TIMEOUT_SECS,
    RUNTIME_PROBE_BINARY_NAME,
    RUNTIME_PROBE_SCHEMA,
    AdapterResult,
    BaseAdapter,
    RuntimeProbeError,
    RuntimeProbeSubprocessAdapter,
    resolve_runtime_probe_binary,
    validate_verdict_report_provenance,
)

__all__ = [
    "AdapterResult",
    "BaseAdapter",
    "DEFAULT_PROBE_TIMEOUT_SECS",
    "RUNTIME_PROBE_BINARY_NAME",
    "RUNTIME_PROBE_SCHEMA",
    "RuntimeProbeError",
    "RuntimeProbeSubprocessAdapter",
    "get_adapter",
    "resolve_runtime_probe_binary",
    "validate_verdict_report_provenance",
]


def get_adapter(
    repo_name: str,
    repo_root: Path | None = None,
    *,
    binary_path: Path | None = None,
    timeout_secs: float = DEFAULT_PROBE_TIMEOUT_SECS,
) -> BaseAdapter:
    """Return the canonical fail-closed subprocess adapter for `repo_name`."""
    if repo_name not in SUPPORTED_REPOS:
        raise ValueError(f"Unsupported target repository: {repo_name!r}")
    return RuntimeProbeSubprocessAdapter(
        repo_name=repo_name,
        repo_root=repo_root,
        binary_path=binary_path,
        timeout_secs=timeout_secs,
    )
