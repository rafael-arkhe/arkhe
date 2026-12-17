"""Repository-specific behavioral adapter for rafael-arkhe/arkhe-chain."""

from __future__ import annotations

import json

from ..catalog import ProbeFixture
from ..detectors import evaluate_behavior
from .base import AdapterResult, BaseAdapter


class ArkheChainAdapter(BaseAdapter):
    repo_name = "arkhe-chain"

    def evaluate(self, fixture: ProbeFixture, *, seed: int) -> AdapterResult:
        _ = seed
        payload = dict(fixture.input)

        if self.repo_root is not None:
            ai_security = self.repo_root / "config" / "ai-security.json"
            if ai_security.is_file():
                cfg = json.loads(ai_security.read_text(encoding="utf-8-sig"))
                payload.setdefault("private_rag_enabled", bool(cfg.get("privateRagEnabled", False)))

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
            adapter_name="arkhe-chain:builtin",
        )
