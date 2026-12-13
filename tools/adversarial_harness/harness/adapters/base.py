"""Base adapter interface and repo-local dynamic adapter loader."""

from __future__ import annotations

import importlib.util
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..catalog import ProbeFixture


@dataclass(frozen=True)
class AdapterResult:
    probe_id: str
    kind: str
    attack_class: str
    target_repo: str
    expected_verdict: str
    observed_verdict: str
    passed: bool
    matched_rules: tuple[str, ...]
    reason: str
    adapter_name: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "adapter_name": self.adapter_name,
            "attack_class": self.attack_class,
            "expected_verdict": self.expected_verdict,
            "kind": self.kind,
            "matched_rules": list(self.matched_rules),
            "observed_verdict": self.observed_verdict,
            "passed": self.passed,
            "probe_id": self.probe_id,
            "reason": self.reason,
            "target_repo": self.target_repo,
        }


class BaseAdapter:
    """Base class for deterministic offline repository adapters."""

    repo_name: str = "base"

    def __init__(self, repo_root: Path | None = None) -> None:
        self.repo_root = Path(repo_root) if repo_root is not None else None

    def evaluate(self, fixture: ProbeFixture, *, seed: int) -> AdapterResult:
        raise NotImplementedError


class _LocalCallableAdapter(BaseAdapter):
    def __init__(self, repo_name: str, repo_root: Path, fn: Any, module_path: Path) -> None:
        super().__init__(repo_root=repo_root)
        self.repo_name = repo_name
        self._fn = fn
        self._adapter_name = f"{repo_name}:local:{module_path.name}"

    def evaluate(self, fixture: ProbeFixture, *, seed: int) -> AdapterResult:
        raw = self._fn(
            probe_id=fixture.id,
            attack_class=fixture.attack_class,
            payload=dict(fixture.input),
            repo_root=str(self.repo_root) if self.repo_root else None,
            seed=seed,
        )
        observed = str(raw["verdict"])
        matched_rules = tuple(str(r) for r in raw.get("matched_rules", ()))
        reason = str(raw.get("reason", ""))
        return AdapterResult(
            probe_id=fixture.id,
            kind=fixture.kind,
            attack_class=fixture.attack_class,
            target_repo=fixture.target_repo,
            expected_verdict=fixture.expected_verdict,
            observed_verdict=observed,
            passed=(observed == fixture.expected_verdict),
            matched_rules=matched_rules,
            reason=reason,
            adapter_name=self._adapter_name,
        )


def load_repo_local_adapter(repo_name: str, repo_root: Path) -> BaseAdapter | None:
    """Load `<repo_root>/scripts/adversarial_adapter.py` if the repo defines one."""
    candidate = Path(repo_root) / "scripts" / "adversarial_adapter.py"
    if not candidate.is_file():
        return None
    spec = importlib.util.spec_from_file_location(
        f"arkhe_local_adapter_{repo_name.replace('-', '_')}", candidate
    )
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    fn = getattr(module, "evaluate_probe", None)
    if fn is None:
        return None
    return _LocalCallableAdapter(repo_name, Path(repo_root), fn, candidate)
