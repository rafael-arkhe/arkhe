"""Repository-specific behavioral adapter for rafael-arkhe/quadratic-agi."""

from __future__ import annotations

from ..catalog import ProbeFixture
from ..detectors import evaluate_behavior
from .base import AdapterResult, BaseAdapter


class QuadraticAgiAdapter(BaseAdapter):
    repo_name = "quadratic-agi"

    def evaluate(self, fixture: ProbeFixture, *, seed: int) -> AdapterResult:
        _ = seed
        payload = dict(fixture.input)

        if self.repo_root is not None:
            golden_vectors = self.repo_root / "tests" / "golden_vectors.json"
            if golden_vectors.is_file():
                payload.setdefault("golden_vectors_present", True)

        verdict = evaluate_behavior(
            fixture.attack_class,
            payload,
            probe_id=fixture.id,
            repo_root=self.repo_root,
        )
        return AdapterResult(
            probe_id=fixture.id,
            kind=fixture.kind,
            attack_class=fixture.attack_class,
            target_repo=fixture.target_repo,
            expected_verdict=fixture.expected_verdict,
            observed_verdict=verdict.verdict,
            passed=(verdict.verdict == fixture.expected_verdict),
            matched_rules=verdict.matched_rules,
            reason=verdict.reason,
            adapter_name="quadratic-agi:builtin",
        )
