---
version: "1.0.0"
date: "2026-12-14"
status: "canonical-pointer"
canonical_repository: "rafael-arkhe/arkhe-chain"
canonical_document: "docs/humanoid/architecture-spec-v1.md"
spec_lock: "docs/humanoid/spec.lock.json"
---

# Especificação Arquitetural Humanóide v1 — Ponteiro Canônico (`arkhe`)

A fonte normativa única e canônica da especificação arquitetural humanóide Arkhe — incluindo todas as **26 invariantes** (`AAE-1..AAE-6`, `MG-1..MG-7`, `PC-1..PC-6`, `CG-1..CG-7`) e os **5 bloqueadores de release** (`MG-6`, `PC-3`, `PC-6`, `CG-3`, `CG-7`) — reside exclusivamente em:

- **Especificação canônica**: [`rafael-arkhe/arkhe-chain/docs/humanoid/architecture-spec-v1.md`](https://github.com/rafael-arkhe/arkhe-chain/blob/main/docs/humanoid/architecture-spec-v1.md)
- **Manifesto assinado de invariantes**: [`rafael-arkhe/arkhe-chain/docs/humanoid/humanoid-invariants-v1.json`](https://github.com/rafael-arkhe/arkhe-chain/blob/main/docs/humanoid/humanoid-invariants-v1.json)
- **Lock local verificado em CI (fail-closed)**: [`docs/humanoid/spec.lock.json`](./spec.lock.json)

> **Política anti-deriva (fail-closed):** Este repositório não mantém cópia paralela das tabelas de invariantes `AAE-1..AAE-6`. Qualquer divergência de digest SHA-256 entre `docs/humanoid/spec.lock.json` e o manifesto canônico de `rafael-arkhe/arkhe-chain` bloqueia o merge via `scripts/verify_spec_lock.py` na CI.
