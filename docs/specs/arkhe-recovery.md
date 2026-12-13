# Especificação Account Recovery (`arkhe-recovery.md`)

- **Status epistêmico:** `τ: PENDING` (stub normativo — catálogo de invariantes e mapeamento de implementação; autoria formal completa pendente)
- **Família de invariantes:** `I-AR-01..I-AR-09`
- **Índice de documentação:** [`docs/INDEX.md`](../INDEX.md)
- **Documento canônico:** [`README.md`](../../README.md)

## 1. Escopo

Define o protocolo de recuperação de contas (**Account Recovery**) baseado em compartilhamento verificável de segredos (**VSS**) e quórum de guardiões, com janelas de contestação e proteção contra comprometimento unilateral.

## 2. Catálogo de Invariantes (`I-AR-01..I-AR-09`)

| ID | Título provisório | Status |
|---|---|---|
| `I-AR-01` | Limiar mínimo `t-de-n` obrigatório para reconstrução de chave | `τ: PENDING` |
| `I-AR-02` | Verificação pública das parcelas de segredo (VSS) sem exposição do segredo | `τ: PENDING` |
| `I-AR-03` | Independência entre guardiões e vedação de chaves duplicadas no quórum | `τ: PENDING` |
| `I-AR-04` | Janela obrigatória de atraso e contestação pelo titular original | `τ: PENDING` |
| `I-AR-05` | Revogação imediata de sessões de recuperação contestadas | `τ: PENDING` |
| `I-AR-06` | Rotação pós-recuperação com novo par de chaves ML-DSA-65 | `τ: PENDING` |
| `I-AR-07` | Proteção contra replay de aprovações de guardiões entre tentativas | `τ: PENDING` |
| `I-AR-08` | Trilha de auditoria verificável de todos os eventos de recuperação | `τ: PENDING` |
| `I-AR-09` | Recusa fail-closed quando o quórum ou a janela temporal não são satisfeitos | `τ: PENDING` |

## 3. Mapeamento de Implementação no Repositório

| Crate / Diretório | Papel atual |
|---|---|
| [`safe-core-monorepo/crates/arkhe-identity/`](../../safe-core-monorepo/crates/arkhe-identity/) | Gestão de identidades e chaves no `safe-core-monorepo` |
| [`arkhe-monorepo/packages/arkhe-vss/`](../../arkhe-monorepo/packages/arkhe-vss/) | Compartilhamento verificável de segredos (VSS) |
| [rafael-arkhe/arkhe-chain — governance/arkhe-governance/](https://github.com/rafael-arkhe/arkhe-chain/tree/main/governance/arkhe-governance) | Regras de quórum e governança (consolidada conforme `architecture-registry.toml`) |
