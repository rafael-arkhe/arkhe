# `catedral_os` — Pacote Python Unificado do Catedral OS

Pacote Python canônico único que substitui as árvores Python duplicadas `arkhe-monorepo/catedral_os_v*` e `arkhe-monorepo/catedral_shared/`.

## Estrutura do Pacote

- `catedral_os/veto/`: Veto de hardware Anúbis canônico (`anubis_veto.py`, importação preguiçosa de `amaranth`).
- `catedral_os/persistence/`: `LocalLedger` canônico somente acréscimo encadeado por hash, `IPFSLedger` (importação preguiçosa de `ipfshttpclient`) e `WormGraph`.
- `catedral_os/validation/`: `_escape_prolog_atom`, `BaseLeanValidator`, `ConsolidationLeanValidator` (v280), `NHSELeanValidator` (v294) e `LeanRuntime` (v152) canônicos.
- `catedral_os/orchestration/`: Orquestradores Prolog/HTTP unificados (`v87`, `v98`, `v145`), `NetworkOrchestrator` e runtimes de release (`v86`, `v100`, `v152`, `v280`, `v294`, `v304`).
- `catedral_os/substrates/`: Substratos versionados de física, RF, eSIM e verificação.
- `catedral_os/profiles/`: Perfis declarativos enxutos de release (`v86`, `v87`, `v98`, `v100`, `v145`, `v152`, `v280`, `v294`, `v304`).
- `catedral_os/assets/`: Painéis, JS compartilhado, bases de conhecimento Prolog `.pl`, invariantes Lean e arquivos de dados.
- `formal/v304/lean/`: Pacote Lean 4 Lake (`ProductionHardware.lean`).

## Instalação e Uso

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
