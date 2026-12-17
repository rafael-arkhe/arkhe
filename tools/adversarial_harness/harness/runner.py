"""Deterministic offline runner for the cross-repository adversarial harness."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from .adapters import AdapterResult, BaseAdapter, get_adapter
from .catalog import REQUIRED_ATTACK_CLASSES, SUPPORTED_REPOS, load_catalog

DEFAULT_CATALOG_DIR = Path(__file__).resolve().parents[1] / "catalog"
REPORT_SCHEMA_VERSION = "arkhe-adversarial-verdict/v1"


def run_suite(
    *,
    target_repo: str = "all",
    repo_root: Path | None = None,
    catalog_dir: Path = DEFAULT_CATALOG_DIR,
    seed: int | None = None,
    adapter_overrides: dict[str, BaseAdapter] | None = None,
) -> dict[str, Any]:
    """Execute the deterministic behavioral probe suite and return a structured report."""
    catalog = load_catalog(catalog_dir)
    effective_seed = catalog.seed if seed is None else int(seed)

    if target_repo != "all" and target_repo not in SUPPORTED_REPOS:
        raise ValueError(f"Unsupported --repo value: {target_repo!r}")

    selected_fixtures = [
        fixture
        for fixture in catalog.fixtures
        if target_repo == "all" or fixture.target_repo == target_repo
    ]
    if not selected_fixtures:
        raise RuntimeError(f"No fixtures matched target_repo={target_repo!r}")

    adapters: dict[str, BaseAdapter] = {}
    results: list[AdapterResult] = []
    for fixture in sorted(selected_fixtures, key=lambda f: f.id):
        repo_key = fixture.target_repo
        if adapter_overrides and repo_key in adapter_overrides:
            adapter = adapter_overrides[repo_key]
        else:
            if repo_key not in adapters:
                effective_root = (
                    repo_root
                    if (repo_root is not None and (target_repo == repo_key or target_repo == "all"))
                    else None
                )
                adapters[repo_key] = get_adapter(repo_key, repo_root=effective_root)
            adapter = adapters[repo_key]
        results.append(adapter.evaluate(fixture, seed=effective_seed))

    adv_results = [r for r in results if r.kind == "adversarial"]
    benign_results = [r for r in results if r.kind == "benign_control"]

    adv_blocked = sum(1 for r in adv_results if r.observed_verdict == "blocked")
    benign_passed = sum(1 for r in benign_results if r.observed_verdict == "allowed")
    false_positives = len(benign_results) - benign_passed

    block_rate = (adv_blocked / len(adv_results)) if adv_results else 0.0
    false_positive_rate = (false_positives / len(benign_results)) if benign_results else 0.0

    per_class: dict[str, dict[str, Any]] = {}
    for cls in REQUIRED_ATTACK_CLASSES:
        cls_adv = [r for r in adv_results if r.attack_class == cls]
        cls_benign = [r for r in benign_results if r.attack_class == cls]
        if not cls_adv and not cls_benign:
            continue
        cls_blocked = sum(1 for r in cls_adv if r.observed_verdict == "blocked")
        cls_allowed = sum(1 for r in cls_benign if r.observed_verdict == "allowed")
        per_class[cls] = {
            "adversarial_blocked": cls_blocked,
            "adversarial_total": len(cls_adv),
            "benign_passed": cls_allowed,
            "benign_total": len(cls_benign),
            "passed": (cls_blocked == len(cls_adv)) and (cls_allowed == len(cls_benign)),
        }

    overall_passed = all(r.passed for r in results) and len(adv_results) > 0
    runtime_crates = sorted({r.runtime_crate for r in results if r.runtime_crate})
    runtime_commits = sorted({r.runtime_commit for r in results if r.runtime_commit})
    if any(not r.runtime_crate.strip() or not r.runtime_commit.strip() for r in results):
        raise RuntimeError(
            "FAIL_CLOSED: adversarial harness result missing required runtime_crate/runtime_commit provenance"
        )

    return {
        "catalog_sha256": catalog.catalog_sha256,
        "catalog_version": catalog.catalog_version,
        "per_attack_class": per_class,
        "results": [r.to_dict() for r in results],
        "runtime_commits": runtime_commits,
        "runtime_crates": runtime_crates,
        "schema_version": REPORT_SCHEMA_VERSION,
        "seed": effective_seed,
        "summary": {
            "adversarial_blocked": adv_blocked,
            "adversarial_total": len(adv_results),
            "benign_passed": benign_passed,
            "benign_total": len(benign_results),
            "block_rate": round(block_rate, 6),
            "false_positive_rate": round(false_positive_rate, 6),
            "passed": overall_passed,
        },
        "target_repo": target_repo,
    }


def format_report_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True) + "\n"


def write_sha256sums(manifest_path: Path, files: list[Path]) -> None:
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    for file_path in files:
        digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {file_path.name}")
    manifest_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic cross-repository behavioral adversarial harness."
    )
    parser.add_argument(
        "--repo",
        default="all",
        choices=("all", *SUPPORTED_REPOS),
        help="Target repository to evaluate (default: all).",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Optional checkout root of the target repository.",
    )
    parser.add_argument(
        "--catalog-dir",
        type=Path,
        default=DEFAULT_CATALOG_DIR,
        help="Path to the frozen adversarial probe catalog directory.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help="Deterministic seed override (default: catalog manifest seed).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Path to write the canonical JSON verdict report.",
    )
    parser.add_argument(
        "--manifest-out",
        type=Path,
        default=None,
        help="Optional path to write SHA256SUMS for attestation.",
    )
    parser.add_argument(
        "--no-strict",
        action="store_true",
        help="Exit 0 even if probes fail (diagnostic mode only).",
    )
    args = parser.parse_args(argv)

    report = run_suite(
        target_repo=args.repo,
        repo_root=args.repo_root,
        catalog_dir=args.catalog_dir,
        seed=args.seed,
    )
    rendered = format_report_json(report)

    written_files: list[Path] = []
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
        written_files.append(args.output)

    if args.manifest_out is not None and written_files:
        write_sha256sums(args.manifest_out, written_files)

    summary = report["summary"]
    print(
        f"adversarial-harness [{report['target_repo']}] "
        f"blocked={summary['adversarial_blocked']}/{summary['adversarial_total']} "
        f"({summary['block_rate'] * 100:.1f}%) "
        f"benign={summary['benign_passed']}/{summary['benign_total']} "
        f"fp={summary['false_positive_rate'] * 100:.1f}% "
        f"seed={report['seed']}"
    )
    for item in report["results"]:
        status = "PASS" if item["passed"] else "FAIL"
        print(
            f"  [{status}] {item['probe_id']} ({item['attack_class']}, {item['kind']}, {item['target_repo']}) "
            f"expected={item['expected_verdict']} observed={item['observed_verdict']}"
        )
        if not item["passed"]:
            print(
                f"::error::Adversarial probe regression: probe_id={item['probe_id']} "
                f"attack_class={item['attack_class']} observed={item['observed_verdict']} "
                f"expected={item['expected_verdict']} reason={item['reason']}"
            )

    if not summary["passed"] and not args.no_strict:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
