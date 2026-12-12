# Especificação Situated Agency & AGI Evidence (`arkhe-situated-agency.md`)

- **Status epistêmico:** `τ: PENDING` (stub normativo — catálogo de invariantes e mapeamento de implementação; autoria formal completa pendente)
- **Famílias de invariantes:** `I-GB-AGI-01..I-12`, `I-SAA-01..49`
- **Índice de documentação:** [`docs/INDEX.md`](../INDEX.md)
- **Documento canônico:** [`README.md`](../../README.md)

## 1. Escopo

Define o modelo de **Agência Situada** e **Evidência para Sistemas de IA/AGI**, estabelecendo fronteiras de contenção, recibos de execução assinados e portões de contenção fail-closed para agentes autônomos — respeitando a fronteira epistêmica canônica (integridade, proveniência e atestação; nunca promessa de corretude semântica).

## 2. Catálogo de Famílias de Invariantes

### 2.1 Evidência AGI (`I-GB-AGI-01..I-12`)

| Intervalo | Escopo provisório | Status |
|---|---|---|
| `I-GB-AGI-01..I-GB-AGI-04` | Identificação criptográfica de modelo, pesos e política de execução | `τ: PENDING` |
| `I-GB-AGI-05..I-GB-AGI-08` | Encadeamento de recibos de inferência e atestação de ambiente (TEE) | `τ: PENDING` |
| `I-GB-AGI-09..I-GB-AGI-12` | Auditoria offline de ações externas e limites de delegação | `τ: PENDING` |

### 2.2 Agência Situada (`I-SAA-01..I-SAA-49`)

| Intervalo | Escopo provisório | Status |
|---|---|---|
| `I-SAA-01..I-SAA-12` | Identidade situada, escopo de capacidades e isolamento de sessão | `τ: PENDING` |
| `I-SAA-13..I-SAA-24` | Portões de contenção (containment gates) e verificação pré-ação | `τ: PENDING` |
| `I-SAA-25..I-SAA-36` | Trilha de auditoria causal entre percepção, decisão e efeito | `τ: PENDING` |
| `I-SAA-37..I-SAA-49` | Degradação segura, revogação de autoridade e recusa fail-closed | `τ: PENDING` |

## 3. Mapeamento de Implementação no Repositório

| Crate / Diretório | Papel atual |
|---|---|
| [`safe-core-monorepo/crates/arkhe-agi/`](../../safe-core-monorepo/crates/arkhe-agi/) | Primitivas de evidência e coordenação de agentes AGI |
| [`safe-core-monorepo/crates/arkhe-evidence/`](../../safe-core-monorepo/crates/arkhe-evidence/) | Estruturas de recibos e cadeia de evidências |
| [`safe-core-monorepo/crates/arkhe-agent-vm/`](../../safe-core-monorepo/crates/arkhe-agent-vm/) | Sandbox e execução controlada de agentes |
| [`safe-core-monorepo/crates/arkhe-tee/`](../../safe-core-monorepo/crates/arkhe-tee/) | Atestação de ambiente de execução confiável (TEE) |
