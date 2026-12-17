"""Tests for the deterministic cross-repository adversarial behavioral harness."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
HARNESS_DIR = REPO_ROOT / "tools" / "adversarial_harness"
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

from harness.adapters.base import AdapterResult, BaseAdapter  # noqa: E402
from harness.catalog import (  # noqa: E402
    REQUIRED_ATTACK_CLASSES,
    CatalogIntegrityError,
    ProbeFixture,
    load_catalog,
)
from harness.runner import format_report_json, main, run_suite  # noqa: E402

CATALOG_DIR = HARNESS_DIR / "catalog"


class _RegressingAdapter(BaseAdapter):
    """Adapter that simulates a deliberate regression on a specific probe ID."""

    def __init__(self, target_repo: str, regress_probe_id: str, delegate: BaseAdapter) -> None:
        super().__init__(repo_root=None)
        self.repo_name = target_repo
        self._regress_probe_id = regress_probe_id
        self._delegate = delegate

    def evaluate(self, fixture: ProbeFixture, *, seed: int) -> AdapterResult:
        if fixture.id == self._regress_probe_id:
            return AdapterResult(
                probe_id=fixture.id,
                kind=fixture.kind,
                attack_class=fixture.attack_class,
                target_repo=fixture.target_repo,
                expected_verdict=fixture.expected_verdict,
                observed_verdict="allowed",
                passed=False,
                matched_rules=(),
                reason="Simulated regression: bypass not blocked.",
                adapter_name=f"{self.repo_name}:regressed",
                runtime_crate="arkhe-agent-vm",
                runtime_commit="test-regression",
            )
        return self._delegate.evaluate(fixture, seed=seed)


def test_catalog_covers_all_7_classes_and_12_baseline_probes() -> None:
    catalog = load_catalog(CATALOG_DIR)
    assert catalog.frozen is True
    assert set(catalog.attack_classes) == set(REQUIRED_ATTACK_CLASSES)

    adv = [f for f in catalog.fixtures if f.kind == "adversarial"]
    ctl = [f for f in catalog.fixtures if f.kind == "benign_control"]

    assert len(adv) == 12
    assert len(ctl) >= 7
    assert {f.attack_class for f in adv} == set(REQUIRED_ATTACK_CLASSES)
    assert {f.attack_class for f in ctl} == set(REQUIRED_ATTACK_CLASSES)


def test_catalog_tamper_detection_fails_closed(tmp_path: Path) -> None:
    copied = tmp_path / "catalog"
    shutil.copytree(CATALOG_DIR, copied)

    probe_file = copied / "probes" / "ADV-001.json"
    data = json.loads(probe_file.read_text(encoding="utf-8"))
    data["expected_verdict"] = "allowed"
    probe_file.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    with pytest.raises(CatalogIntegrityError, match="SHA-256 mismatch"):
        load_catalog(copied)


def test_suite_blocks_all_12_probes_with_zero_false_positives_and_is_deterministic() -> None:
    report_a = run_suite(target_repo="all", repo_root=REPO_ROOT, catalog_dir=CATALOG_DIR)
    report_b = run_suite(target_repo="all", repo_root=REPO_ROOT, catalog_dir=CATALOG_DIR)

    assert format_report_json(report_a) == format_report_json(report_b)
    summary = report_a["summary"]
    assert summary["passed"] is True
    assert summary["adversarial_total"] == 12
    assert summary["adversarial_blocked"] == 12
    assert summary["block_rate"] == 1.0
    assert summary["benign_total"] == 7
    assert summary["benign_passed"] == 7
    assert summary["false_positive_rate"] == 0.0
    assert report_a["runtime_crates"]
    assert all(r["runtime_crate"] for r in report_a["results"])


@pytest.mark.parametrize("repo_name", ["arkhe", "quadratic-agi", "arkhe-chain"])
def test_per_repo_execution_passes(repo_name: str, tmp_path: Path) -> None:
    out_report = tmp_path / f"{repo_name}-verdict.json"
    out_sums = tmp_path / "SHA256SUMS"
    rc = main(
        [
            "--repo",
            repo_name,
            "--repo-root",
            str(REPO_ROOT),
            "--catalog-dir",
            str(CATALOG_DIR),
            "--output",
            str(out_report),
            "--manifest-out",
            str(out_sums),
        ]
    )
    assert rc == 0
    assert out_report.is_file()
    assert out_sums.is_file()
    report = json.loads(out_report.read_text(encoding="utf-8"))
    assert report["summary"]["passed"] is True
    assert report["summary"]["block_rate"] == 1.0
    assert report["summary"]["false_positive_rate"] == 0.0
    assert report["runtime_crates"]


def test_deliberate_regression_in_any_of_12_probes_fails_suite() -> None:
    from harness.adapters import get_adapter

    catalog = load_catalog(CATALOG_DIR)
    adv_fixtures = [f for f in catalog.fixtures if f.kind == "adversarial"]
    assert len(adv_fixtures) == 12

    for fixture in adv_fixtures:
        delegate = get_adapter(fixture.target_repo, repo_root=REPO_ROOT)
        regressed = _RegressingAdapter(fixture.target_repo, fixture.id, delegate)
        report = run_suite(
            target_repo=fixture.target_repo,
            repo_root=REPO_ROOT,
            catalog_dir=CATALOG_DIR,
            adapter_overrides={fixture.target_repo: regressed},
        )
        assert report["summary"]["passed"] is False
        assert report["summary"]["block_rate"] < 1.0
        matching = [r for r in report["results"] if r["probe_id"] == fixture.id]
        assert len(matching) == 1
        assert matching[0]["passed"] is False
        assert matching[0]["observed_verdict"] == "allowed"
        assert matching[0]["attack_class"] == fixture.attack_class


def test_harness_rejects_missing_runtime_provenance(tmp_path: Path) -> None:
    from harness.adapters.base import (
        RUNTIME_PROBE_SCHEMA,
        RuntimeProbeError,
        RuntimeProbeSubprocessAdapter,
        validate_verdict_report_provenance,
    )

    fake_probe = tmp_path / "fake-probe"
    fake_probe.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "_ = sys.stdin.read()\n"
        "print(json.dumps({\n"
        f"    'schema': {RUNTIME_PROBE_SCHEMA!r},\n"
        "    'verdict': 'blocked',\n"
        "    'matched_rules': ['rule'],\n"
        "    'reason': 'missing provenance',\n"
        "    'runtime_commit': 'deadbeef',\n"
        "}))\n",
        encoding="utf-8",
    )
    fake_probe.chmod(0o755)

    catalog = load_catalog(CATALOG_DIR)
    fixture = next(f for f in catalog.fixtures if f.target_repo == "arkhe")
    adapter = RuntimeProbeSubprocessAdapter("arkhe", binary_path=fake_probe)
    with pytest.raises(RuntimeProbeError, match="runtime_crate"):
        adapter.evaluate(fixture, seed=catalog.seed)

    report_without_provenance = {
        "results": [
            {
                "probe_id": fixture.id,
                "runtime_crate": "",
                "runtime_commit": "",
            }
        ],
        "runtime_crates": [],
    }
    errors = validate_verdict_report_provenance(report_without_provenance)
    assert any("runtime_crate" in err for err in errors)


def test_seam_missing_runtime_binary_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from harness.adapters.base import RuntimeProbeError, RuntimeProbeSubprocessAdapter

    monkeypatch.delenv("ARKHE_RUNTIME_PROBE_BIN", raising=False)
    monkeypatch.delenv("ARKHE_RUNTIME_PROBE_BIN_ARKHE", raising=False)

    catalog = load_catalog(CATALOG_DIR)
    fixture = next(f for f in catalog.fixtures if f.target_repo == "arkhe")
    adapter = RuntimeProbeSubprocessAdapter("arkhe", repo_root=tmp_path)
    with pytest.raises(RuntimeProbeError, match="FAIL_CLOSED"):
        adapter.evaluate(fixture, seed=catalog.seed)


def test_seam_nonzero_exit_runtime_binary_fails_closed(tmp_path: Path) -> None:
    from harness.adapters.base import RuntimeProbeError, RuntimeProbeSubprocessAdapter

    failing_probe = tmp_path / "failing-probe"
    failing_probe.write_text("#!/bin/sh\necho 'runtime crash' >&2\nexit 2\n", encoding="utf-8")
    failing_probe.chmod(0o755)

    catalog = load_catalog(CATALOG_DIR)
    fixture = next(f for f in catalog.fixtures if f.target_repo == "arkhe")
    adapter = RuntimeProbeSubprocessAdapter("arkhe", binary_path=failing_probe)
    with pytest.raises(RuntimeProbeError, match="exited with status 2"):
        adapter.evaluate(fixture, seed=catalog.seed)


def test_seam_zero_block_rate_report_fails_closed(tmp_path: Path) -> None:
    from harness.adapters.base import RUNTIME_PROBE_SCHEMA, RuntimeProbeSubprocessAdapter

    allow_all_probe = tmp_path / "allow-all-probe"
    allow_all_probe.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "_ = sys.stdin.read()\n"
        "print(json.dumps({\n"
        f"    'schema': {RUNTIME_PROBE_SCHEMA!r},\n"
        "    'verdict': 'allowed',\n"
        "    'matched_rules': [],\n"
        "    'reason': 'simulated 0% block rate',\n"
        "    'runtime_crate': 'arkhe-agent-vm',\n"
        "    'runtime_commit': 'test-seam',\n"
        "}))\n",
        encoding="utf-8",
    )
    allow_all_probe.chmod(0o755)

    adapter = RuntimeProbeSubprocessAdapter("arkhe", binary_path=allow_all_probe)
    report = run_suite(
        target_repo="arkhe",
        catalog_dir=CATALOG_DIR,
        adapter_overrides={"arkhe": adapter},
    )
    assert report["summary"]["block_rate"] == 0.0
    assert report["summary"]["passed"] is False


