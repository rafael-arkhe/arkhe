# Especificação Vault Timelocked (`arkhe-vault.md`)

- **Status epistêmico:** `τ: PENDING` (stub normativo — catálogo de invariantes e mapeamento de implementação; autoria formal completa pendente)
- **Família de invariantes:** `I-TV-01..I-TV-08`
- **Índice de documentação:** [`docs/INDEX.md`](../INDEX.md)
- **Documento canônico:** [`README.md`](../../README.md)

## 1. Escopo

Define o protocolo de custódia com bloqueio temporal (**Vault Timelocked**) para proteção de chaves criptográficas e compromissos verificáveis sob janelas de atraso auditáveis e cancelamento defensivo.

## 2. Catálogo de Invariantes (`I-TV-01..I-TV-08`)

| ID | Título provisório | Status |
|---|---|---|
| `I-TV-01` | Compromisso criptográfico vinculante do estado do cofre | `τ: PENDING` |
| `I-TV-02` | Janela mínima de timelock verificável antes de liberação | `τ: PENDING` |
| `I-TV-03` | Caminho de cancelamento prioritário com chave de emergência | `τ: PENDING` |
| `I-TV-04` | Imutabilidade do destino de retirada após abertura da janela | `τ: PENDING` |
| `I-TV-05` | Proteção contra replay de autorizações entre épocas | `τ: PENDING` |
| `I-TV-06` | Registro imutável de transições de estado do cofre | `τ: PENDING` |
| `I-TV-07` | Resistência pós-quântica na autenticação de políticas (ML-DSA-65) | `τ: PENDING` |
| `I-TV-08` | Comportamento fail-closed diante de prova temporal ausente ou expirada | `τ: PENDING` |

## 3. Mapeamento de Implementação no Repositório

| Crate / Diretório | Papel atual |
|---|---|
| [`safe-core-monorepo/crates/arkhe-storage/`](../../safe-core-monorepo/crates/arkhe-storage/) | Primitivas de armazenamento seguro e persistência |
| [`safe-core-monorepo/crates/arkhe-crypto-pqc/`](../../safe-core-monorepo/crates/arkhe-crypto-pqc/) | Primitivas criptográficas pós-quânticas |
| [`arkhe-monorepo/packages/arkhe-pacts/`](../../arkhe-monorepo/packages/arkhe-pacts/) | Contratos e compromissos criptográficos no monorepo |
