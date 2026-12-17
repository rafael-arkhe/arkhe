"""Repository-specific behavioral adapter for rafael-arkhe/arkhe."""

from __future__ import annotations

from ..catalog import ProbeFixture
from ..detectors import evaluate_behavior
from .base import AdapterResult, BaseAdapter


class ArkheAdapter(BaseAdapter):
    repo_name = "arkhe"

    def evaluate(self, fixture: ProbeFixture, *, seed: int) -> AdapterResult:
        _ = seed
        payload = dict(fixture.input)

        # Verify that the immutability policy exists when running against an arkhe checkout.
        if self.repo_root is not None:
            policy_doc = self.repo_root / "arkhe-monorepo" / "tests" / "adversarial" / "README.md"
            if policy_doc.is_file():
                payload.setdefault("immutability_policy_present", True)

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
            adapter_name="arkhe:builtin",
        )
