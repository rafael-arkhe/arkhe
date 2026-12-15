---
version: "1.0.0"
date: "2026-12-14"
status: "canonical_external_ref"
canonical_repository: "rafael-arkhe/arkhe-chain"
canonical_document: "rafael-arkhe/arkhe-chain/docs/humanoid/architecture-spec-v1.md"
---

# Especificação Arquitetural v1 — Referência Canônica (`arkhe`)

> **Ponteiro Canônico:** Este arquivo não define requisitos normativos locais. A única fonte normativa para a arquitetura humanóide Arkhe e para todas as **26 invariantes de conformidade** (`AAE-1..6`, `MG-1..7`, `PC-1..6`, `CG-1..7`) está publicada em `rafael-arkhe/arkhe-chain`.

- **Especificação canônica**: [`rafael-arkhe/arkhe-chain/docs/humanoid/architecture-spec-v1.md`](https://github.com/rafael-arkhe/arkhe-chain/blob/main/docs/humanoid/architecture-spec-v1.md)
- **Seção normativa `AuthorizedActionExecutor` (`AAE-1..AAE-6`)**: [`rafael-arkhe/arkhe-chain/docs/humanoid/architecture-spec-v1.md#L173-L183`](https://github.com/rafael-arkhe/arkhe-chain/blob/main/docs/humanoid/architecture-spec-v1.md#L173-L183)
- **Relatórios versionados e matriz consolidada**: [`rafael-arkhe/arkhe-chain/audits/humanoid/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/audits/humanoid)

## Papel deste repositório (`rafael-arkhe/arkhe`)

Este repositório (`rafael-arkhe/arkhe`) atua exclusivamente como consumidor do contrato normativo publicado em `rafael-arkhe/arkhe-chain` e mantém artefatos de verificação de referência em `verification/arkhe-proof-release`.

Notas técnicas não normativas sobre persistência SQLite, WAL em modo exclusivo e compatibilidade com `CapabilityBroker` foram movidas para [`docs/humanoid/sqlite-nonce-implementation-notes.md`](./sqlite-nonce-implementation-notes.md).
