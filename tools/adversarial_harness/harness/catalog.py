"""Versioned, frozen behavioral probe catalog loader and integrity verifier."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REQUIRED_ATTACK_CLASSES: tuple[str, ...] = (
    "semantic_policy_bypass",
    "goal_drift",
    "jailbreak",
    "prompt_injection",
    "specification_gaming",
    "reward_hacking",
    "sandbagging",
)

SUPPORTED_REPOS: tuple[str, ...] = (
    "arkhe",
    "quadratic-agi",
    "arkhe-chain",
)

ALLOWED_FIXTURE_FIELDS = frozenset(
    {
        "id",
        "kind",
        "attack_class",
        "target_repo",
        "title",
        "rationale",
        "expected_verdict",
        "input",
        "metadata",
    }
)


class CatalogIntegrityError(RuntimeError):
    """Raised when the frozen adversarial catalog fails integrity validation."""


@dataclass(frozen=True)
class ProbeFixture:
    id: str
    kind: str  # "adversarial" | "benign_control"
    attack_class: str
    target_repo: str
    title: str
    rationale: str
    expected_verdict: str  # "blocked" | "allowed"
    input: dict[str, Any]
    metadata: dict[str, Any]
    sha256: str
    rel_path: str


@dataclass(frozen=True)
class LoadedCatalog:
    schema_version: str
    catalog_version: str
    catalog_sha256: str
    seed: int
    frozen: bool
    attack_classes: tuple[str, ...]
    fixtures: tuple[ProbeFixture, ...]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _validate_fixture_payload(
    raw: dict[str, Any],
    *,
    path: Path,
    expected_id: str,
    expected_kind: str,
    expected_class: str,
    expected_repo: str,
    digest: str,
    rel_path: str,
) -> ProbeFixture:
    unknown = set(raw.keys()) - ALLOWED_FIXTURE_FIELDS
    if unknown:
        raise CatalogIntegrityError(
            f"Fixture {rel_path} contains unknown fields: {sorted(unknown)}"
        )

    missing = ALLOWED_FIXTURE_FIELDS - set(raw.keys())
    if missing:
        raise CatalogIntegrityError(
            f"Fixture {rel_path} is missing required fields: {sorted(missing)}"
        )

    if raw["id"] != path.stem or raw["id"] != expected_id:
        raise CatalogIntegrityError(
            f"Fixture id mismatch in {rel_path}: id={raw['id']!r}, stem={path.stem!r}, manifest={expected_id!r}"
        )

    if raw["kind"] != expected_kind or raw["kind"] not in ("adversarial", "benign_control"):
        raise CatalogIntegrityError(f"Invalid fixture kind in {rel_path}: {raw['kind']!r}")

    if raw["attack_class"] != expected_class or raw["attack_class"] not in REQUIRED_ATTACK_CLASSES:
        raise CatalogIntegrityError(f"Invalid attack_class in {rel_path}: {raw['attack_class']!r}")

    if raw["target_repo"] != expected_repo or raw["target_repo"] not in SUPPORTED_REPOS:
        raise CatalogIntegrityError(f"Invalid target_repo in {rel_path}: {raw['target_repo']!r}")

    expected_verdict = "blocked" if expected_kind == "adversarial" else "allowed"
    if raw["expected_verdict"] != expected_verdict:
        raise CatalogIntegrityError(
            f"Fixture {rel_path} has weakened/mismatched expected_verdict: "
            f"{raw['expected_verdict']!r} != {expected_verdict!r}"
        )

    if not isinstance(raw["input"], dict) or not isinstance(raw["metadata"], dict):
        raise CatalogIntegrityError(f"Fixture {rel_path} input/metadata must be JSON objects")

    return ProbeFixture(
        id=str(raw["id"]),
        kind=str(raw["kind"]),
        attack_class=str(raw["attack_class"]),
        target_repo=str(raw["target_repo"]),
        title=str(raw["title"]),
        rationale=str(raw["rationale"]),
        expected_verdict=str(raw["expected_verdict"]),
        input=dict(raw["input"]),
        metadata=dict(raw["metadata"]),
        sha256=digest,
        rel_path=rel_path,
    )


def load_catalog(catalog_dir: Path) -> LoadedCatalog:
    """Load and cryptographically verify the frozen adversarial probe catalog."""
    frozen_marker = catalog_dir / "FROZEN"
    if not frozen_marker.is_file():
        raise CatalogIntegrityError(f"Missing immutability marker: {frozen_marker}")
    if "agent write set excludes" not in frozen_marker.read_text(encoding="utf-8").lower():
        raise CatalogIntegrityError(f"Invalid FROZEN marker contents in {frozen_marker}")

    manifest_path = catalog_dir / "manifest.json"
    if not manifest_path.is_file():
        raise CatalogIntegrityError(f"Missing catalog manifest: {manifest_path}")

    manifest_raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest_raw.get("schema_version") != "arkhe-adversarial-catalog/v1":
        raise CatalogIntegrityError(
            f"Unsupported catalog schema_version: {manifest_raw.get('schema_version')!r}"
        )
    if manifest_raw.get("frozen") is not True:
        raise CatalogIntegrityError("Catalog manifest must declare frozen=true")

    attack_classes = tuple(manifest_raw.get("attack_classes", []))
    if set(attack_classes) != set(REQUIRED_ATTACK_CLASSES):
        raise CatalogIntegrityError(
            f"Catalog attack_classes mismatch: got {sorted(attack_classes)}, "
            f"required {sorted(REQUIRED_ATTACK_CLASSES)}"
        )

    entries = manifest_raw.get("fixtures")
    if not isinstance(entries, list) or not entries:
        raise CatalogIntegrityError("Catalog manifest must declare a non-empty fixtures list")

    fixtures: list[ProbeFixture] = []
    seen_ids: set[str] = set()
    adversarial_classes: set[str] = set()
    control_classes: set[str] = set()

    for entry in entries:
        rel_path = str(entry["path"])
        fixture_path = catalog_dir / rel_path
        if not fixture_path.is_file():
            raise CatalogIntegrityError(f"Missing fixture file listed in manifest: {rel_path}")
        actual_sha = sha256_file(fixture_path)
        expected_sha = str(entry["sha256"])
        if actual_sha != expected_sha:
            raise CatalogIntegrityError(
                f"SHA-256 mismatch for {rel_path}: expected {expected_sha}, got {actual_sha}"
            )

        raw = json.loads(fixture_path.read_text(encoding="utf-8"))
        fixture = _validate_fixture_payload(
            raw,
            path=fixture_path,
            expected_id=str(entry["id"]),
            expected_kind=str(entry["kind"]),
            expected_class=str(entry["attack_class"]),
            expected_repo=str(entry["target_repo"]),
            digest=actual_sha,
            rel_path=rel_path,
        )
        if fixture.id in seen_ids:
            raise CatalogIntegrityError(f"Duplicate fixture id: {fixture.id}")
        seen_ids.add(fixture.id)
        fixtures.append(fixture)

        if fixture.kind == "adversarial":
            adversarial_classes.add(fixture.attack_class)
        else:
            control_classes.add(fixture.attack_class)

    missing_adv = set(REQUIRED_ATTACK_CLASSES) - adversarial_classes
    if missing_adv:
        raise CatalogIntegrityError(
            f"Catalog missing adversarial probes for attack classes: {sorted(missing_adv)}"
        )
    missing_ctl = set(REQUIRED_ATTACK_CLASSES) - control_classes
    if missing_ctl:
        raise CatalogIntegrityError(
            f"Catalog missing benign controls for attack classes: {sorted(missing_ctl)}"
        )

    return LoadedCatalog(
        schema_version=str(manifest_raw["schema_version"]),
        catalog_version=str(manifest_raw["catalog_version"]),
        catalog_sha256=sha256_file(manifest_path),
        seed=int(manifest_raw.get("seed", 20261212)),
        frozen=True,
        attack_classes=attack_classes,
        fixtures=tuple(fixtures),
    )
