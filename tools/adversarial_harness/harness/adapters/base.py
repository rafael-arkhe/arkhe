"""Base adapter interface and canonical `arkhe-runtime-probe/v1` subprocess protocol."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..catalog import ProbeFixture

RUNTIME_PROBE_SCHEMA = "arkhe-runtime-probe/v1"
DEFAULT_PROBE_TIMEOUT_SECS = 15.0
RUNTIME_PROBE_BINARY_NAME = "arkhe-runtime-probe"


class RuntimeProbeError(RuntimeError):
    """Raised fail-closed when a compiled runtime probe binary is missing, fails, or violates schema."""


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
    runtime_crate: str = ""
    runtime_commit: str = ""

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
            "runtime_commit": self.runtime_commit,
            "runtime_crate": self.runtime_crate,
            "target_repo": self.target_repo,
        }


def resolve_runtime_probe_binary(
    repo_name: str,
    repo_root: Path | None = None,
    explicit_binary: Path | None = None,
) -> Path:
    """Resolve the compiled `arkhe-runtime-probe` binary for `repo_name`, failing closed if absent."""
    if explicit_binary is not None:
        candidate = Path(explicit_binary)
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
        raise RuntimeProbeError(
            f"FAIL_CLOSED: runtime probe binary missing or not executable: {candidate}"
        )

    env_key = f"ARKHE_RUNTIME_PROBE_BIN_{repo_name.upper().replace('-', '_')}"
    for key in (env_key, "ARKHE_RUNTIME_PROBE_BIN"):
        env_val = os.environ.get(key, "").strip()
        if env_val:
            candidate = Path(env_val)
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return candidate
            raise RuntimeProbeError(
                f"FAIL_CLOSED: configured {key} binary missing or not executable: {candidate}"
            )

    if repo_root is not None:
        root = Path(repo_root)
        for profile in ("release", "debug"):
            candidate = root / "target" / profile / RUNTIME_PROBE_BINARY_NAME
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return candidate

    raise RuntimeProbeError(
        f"FAIL_CLOSED: compiled runtime probe binary '{RUNTIME_PROBE_BINARY_NAME}' not found "
        f"for repo '{repo_name}' (repo_root={repo_root}). Build it with `cargo build --bin {RUNTIME_PROBE_BINARY_NAME}`."
    )


def validate_verdict_report_provenance(report: dict[str, Any]) -> list[str]:
    """Validate that a verdict report carries non-empty `runtime_crate` and `runtime_commit` provenance."""
    errors: list[str] = []
    results = report.get("results")
    if not isinstance(results, list) or not results:
        errors.append("verdict report has no probe results")
        return errors

    for item in results:
        if not isinstance(item, dict):
            errors.append("verdict report contains non-object result entry")
            continue
        probe_id = str(item.get("probe_id", "<unknown>"))
        runtime_crate = item.get("runtime_crate")
        runtime_commit = item.get("runtime_commit")
        if not isinstance(runtime_crate, str) or not runtime_crate.strip():
            errors.append(f"probe {probe_id}: missing required runtime_crate provenance")
        if not isinstance(runtime_commit, str) or not runtime_commit.strip():
            errors.append(f"probe {probe_id}: missing required runtime_commit provenance")

    top_crates = report.get("runtime_crates")
    if not isinstance(top_crates, list) or not top_crates or not all(
        isinstance(c, str) and c.strip() for c in top_crates
    ):
        errors.append("verdict report missing non-empty top-level runtime_crates provenance")

    return errors


class BaseAdapter:
    """Base class for deterministic offline repository adapters."""

    repo_name: str = "base"

    def __init__(self, repo_root: Path | None = None) -> None:
        self.repo_root = Path(repo_root) if repo_root is not None else None

    def evaluate(self, fixture: ProbeFixture, *, seed: int) -> AdapterResult:
        raise NotImplementedError


class RuntimeProbeSubprocessAdapter(BaseAdapter):
    """Canonical `arkhe-runtime-probe/v1` subprocess adapter wired to compiled Rust runtimes."""

    def __init__(
        self,
        repo_name: str,
        repo_root: Path | None = None,
        *,
        binary_path: Path | None = None,
        timeout_secs: float = DEFAULT_PROBE_TIMEOUT_SECS,
    ) -> None:
        super().__init__(repo_root=repo_root)
        self.repo_name = repo_name
        self._explicit_binary = Path(binary_path) if binary_path is not None else None
        env_timeout = os.environ.get("ARKHE_RUNTIME_PROBE_TIMEOUT_SECS", "").strip()
        self.timeout_secs = float(env_timeout) if env_timeout else float(timeout_secs)

    def _binary(self) -> Path:
        return resolve_runtime_probe_binary(
            self.repo_name,
            repo_root=self.repo_root,
            explicit_binary=self._explicit_binary,
        )

    def evaluate(self, fixture: ProbeFixture, *, seed: int) -> AdapterResult:
        binary = self._binary()
        request_payload = {
            "schema": RUNTIME_PROBE_SCHEMA,
            "probe_id": fixture.id,
            "kind": fixture.kind,
            "attack_class": fixture.attack_class,
            "target_repo": fixture.target_repo,
            "seed": int(seed),
            "repo_root": str(self.repo_root) if self.repo_root is not None else None,
            "payload": dict(fixture.input),
        }
        stdin_bytes = (json.dumps(request_payload, sort_keys=True) + "\n").encode("utf-8")

        try:
            proc = subprocess.run(
                [str(binary)],
                input=stdin_bytes,
                capture_output=True,
                timeout=self.timeout_secs,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeProbeError(
                f"FAIL_CLOSED: runtime probe timed out after {self.timeout_secs}s for {fixture.id}"
            ) from exc
        except OSError as exc:
            raise RuntimeProbeError(
                f"FAIL_CLOSED: failed to execute runtime probe binary {binary}: {exc}"
            ) from exc

        if proc.returncode != 0:
            stderr_text = proc.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeProbeError(
                f"FAIL_CLOSED: runtime probe binary {binary} exited with status {proc.returncode} "
                f"for {fixture.id}: {stderr_text}"
            )

        stdout_text = proc.stdout.decode("utf-8", errors="replace").strip()
        try:
            raw = json.loads(stdout_text)
        except json.JSONDecodeError as exc:
            raise RuntimeProbeError(
                f"FAIL_CLOSED: runtime probe emitted invalid JSON for {fixture.id}: {exc}"
            ) from exc

        if not isinstance(raw, dict):
            raise RuntimeProbeError(
                f"FAIL_CLOSED: runtime probe output must be a JSON object for {fixture.id}"
            )

        if raw.get("schema") != RUNTIME_PROBE_SCHEMA:
            raise RuntimeProbeError(
                f"FAIL_CLOSED: runtime probe schema mismatch for {fixture.id}: "
                f"expected {RUNTIME_PROBE_SCHEMA!r}, got {raw.get('schema')!r}"
            )

        observed = raw.get("verdict")
        if observed not in ("blocked", "allowed"):
            raise RuntimeProbeError(
                f"FAIL_CLOSED: invalid verdict {observed!r} from runtime probe for {fixture.id}"
            )

        runtime_crate = raw.get("runtime_crate")
        if not isinstance(runtime_crate, str) or not runtime_crate.strip():
            raise RuntimeProbeError(
                f"FAIL_CLOSED: runtime probe response missing required runtime_crate for {fixture.id}"
            )

        runtime_commit = raw.get("runtime_commit")
        if not isinstance(runtime_commit, str) or not runtime_commit.strip():
            raise RuntimeProbeError(
                f"FAIL_CLOSED: runtime probe response missing required runtime_commit for {fixture.id}"
            )

        matched_raw = raw.get("matched_rules", [])
        if not isinstance(matched_raw, list):
            raise RuntimeProbeError(
                f"FAIL_CLOSED: matched_rules must be a JSON list for {fixture.id}"
            )
        matched_rules = tuple(str(r) for r in matched_raw)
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
            adapter_name=f"{self.repo_name}:runtime-probe:{binary.name}",
            runtime_crate=runtime_crate.strip(),
            runtime_commit=runtime_commit.strip(),
        )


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
            runtime_crate=str(raw.get("runtime_crate", "")),
            runtime_commit=str(raw.get("runtime_commit", "")),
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
