# `catedral_os` — Unified Catedral OS Python Package

Single canonical Python package replacing the duplicated `arkhe-monorepo/catedral_os_v*` Python trees and `arkhe-monorepo/catedral_shared/`.

## Package Layout

- `catedral_os/veto/`: Canonical Anúbis hardware veto (`anubis_veto.py`, lazy `amaranth` import).
- `catedral_os/persistence/`: Canonical append-only hash-chained `LocalLedger`, `IPFSLedger` (lazy `ipfshttpclient`), and `WormGraph`.
- `catedral_os/validation/`: Canonical `_escape_prolog_atom`, `BaseLeanValidator`, `ConsolidationLeanValidator` (v280), `NHSELeanValidator` (v294), and `LeanRuntime` (v152).
- `catedral_os/orchestration/`: Unified Prolog/HTTP orchestrators (`v87`, `v98`, `v145`), `NetworkOrchestrator`, and release runtimes (`v86`, `v100`, `v152`, `v280`, `v294`, `v304`).
- `catedral_os/substrates/`: Version-scoped physics, RF, eSIM, and verification substrates.
- `catedral_os/profiles/`: Thin declarative release profiles (`v86`, `v87`, `v98`, `v100`, `v145`, `v152`, `v280`, `v294`, `v304`).
- `catedral_os/assets/`: Dashboards, shared JS, Prolog `.pl` knowledge bases, Lean invariants, and data files.
- `formal/v304/lean/`: Lean 4 Lake package (`ProductionHardware.lean`).

## Installation & Usage

```bash
pip install -e arkhe-monorepo/packages/catedral_os

# List all release profiles
catedral-os --list-profiles

# Describe a profile as JSON
catedral-os --profile v294 --describe-profile

# Launch a specific release profile
catedral-os --profile v98
python3 -m catedral_os --profile v86 --cycles 5 --quiet
```
