# Conformidade da Arquitetura Humanóide Arkhe — Referência Canônica (`arkhe`)

A especificação canônica das **26 invariantes** (`AAE-1..6`, `MG-1..7`, `PC-1..6`, `CG-1..7`), dos **5 bloqueadores de release** (`MG-6`, `PC-3`, `PC-6`, `CG-3`, `CG-7`) e do gate consolidado de CI está publicada em:

- **Especificação canônica**: [`rafael-arkhe/arkhe-chain/docs/humanoid/architecture-spec-v1.md`](https://github.com/rafael-arkhe/arkhe-chain/blob/main/docs/humanoid/architecture-spec-v1.md)
- **Relatórios versionados e matriz consolidada**: [`rafael-arkhe/arkhe-chain/audits/humanoid/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/audits/humanoid)

## Papel deste repositório (`rafael-arkhe/arkhe`)

Este repositório fornece o substrato durável validado do `AuthorizedActionExecutor` em SQLite (`verification/arkhe-proof-release/kernel/arkhe-kernel/src/broker_sqlite.rs`), sustentando os fundamentos da **Onda 2**:

- **`AAE-2`**: Transações imediatas (`TransactionBehavior::Immediate`) e consumo atômico de nonce via `PRIMARY KEY(caller, nonce)` (`broker_sqlite.rs:L20-L88`, `L217-L248`).
- **`AAE-3`**: Preservação de estado `UNCERTAIN` e semântica de replay idempotente após falhas/reinícios sem redespacho duplicado.
- **`AAE-5`**: Isolamento concorrente `at-most-once` entre múltiplas conexões.
- **`AAE-6`** (meta da Onda 2): Otimização do caminho crítico de admissão/autorização para atingir o orçamento de **≤ 100 µs p99**.

## Guardrail de regressão obrigatório

Qualquer migração ou otimização na Onda 2 **não pode quebrar** os 16 testes de durabilidade do `arkhe-kernel`:

```bash
cd verification/arkhe-proof-release
cargo test --locked -p arkhe-kernel --features sqlite-broker \
  --test authenticated_dispatch --test broker_durable --test action_broker
```
