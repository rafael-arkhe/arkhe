# Conformidade da Arquitetura Humanóide Arkhe — Referência Canônica (`arkhe`)

A especificação canônica das **26 invariantes** (`AAE-1..6`, `MG-1..7`, `PC-1..6`, `CG-1..7`), dos **5 bloqueadores de release** (`MG-6`, `PC-3`, `PC-6`, `CG-3`, `CG-7`) e do gate consolidado de CI está publicada em:

- **Especificação canônica**: [`rafael-arkhe/arkhe-chain/docs/humanoid/architecture-spec-v1.md`](https://github.com/rafael-arkhe/arkhe-chain/blob/main/docs/humanoid/architecture-spec-v1.md)
- **Relatórios versionados e matriz consolidada**: [`rafael-arkhe/arkhe-chain/audits/humanoid/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/audits/humanoid)

## Papel deste repositório (`rafael-arkhe/arkhe`)

A certificação fail-closed do gate de conformidade humanóide opera sob **propriedade de dois repositórios**:

- **`rafael-arkhe/arkhe-chain`** (`ci-arkhe-chain-ed25519-v1`): proprietário canônico de `AuthorizedActionExecutor` (`AAE-1..AAE-6`, em `kernel/arkhe-kernel/src/authorized_action_executor.rs`), `MetacognitiveGate` (`MG-1..MG-7`), `PerceptionCore` (`PC-1..PC-6`, bancada Jetson Orin HIL) e `ContainmentGate` (`CG-1..CG-7`).
- **`rafael-arkhe/quadratic-agi`** (`ci-quadratic-agi-ed25519-v1`): proprietário da atestação secundária federada de contenção (`ContainmentGateSecondary`, `CG-3` e `CG-7`).

Este repositório (`rafael-arkhe/arkhe`) não emite mais atestações assinadas de `AuthorizedActionExecutor` para o gate consolidado; ele preserva o substrato histórico de referência em SQLite (`verification/arkhe-proof-release/kernel/arkhe-kernel/src/broker_sqlite.rs`) que originou os fundamentos duráveis de `AAE-2`, `AAE-3` e `AAE-5`.

## Guardrail de regressão de referência

Os testes históricos de durabilidade do broker SQLite permanecem como referência em `verification/arkhe-proof-release`:

```bash
cd verification/arkhe-proof-release
cargo test --locked -p arkhe-kernel --features sqlite-broker \
  --test authenticated_dispatch --test broker_durable --test action_broker
```
