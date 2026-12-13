# Especificação Genesis (`arkhe-genesis.md`)

- **Status epistêmico:** `τ: PENDING` (stub normativo — catálogo de invariantes e mapeamento de implementação; autoria formal completa pendente)
- **Família de invariantes:** `I-GB-01..I-GB-05b`
- **Índice de documentação:** [`docs/INDEX.md`](../INDEX.md)
- **Documento canônico:** [`README.md`](../../README.md)

## 1. Escopo

Define o bloco e os compromissos iniciais de **Genesis** do ecossistema Arkhe, estabelecendo a raiz de confiança inicial, parâmetros imutáveis de protocolo e vínculo criptográfico verificável para cadeias de evidência subsequentes.

## 2. Catálogo de Invariantes (`I-GB-01..I-GB-05b`)

| ID | Título provisório | Status |
|---|---|---|
| `I-GB-01` | Unicidade e determinismo do digest do estado Genesis (BLAKE3) | `τ: PENDING` |
| `I-GB-02` | Fixação explícita da raiz de confiança inicial e versão do protocolo | `τ: PENDING` |
| `I-GB-03` | Imutabilidade dos parâmetros de constituição após ancoragem | `τ: PENDING` |
| `I-GB-04` | Verificabilidade independente do estado inicial sem acesso à rede | `τ: PENDING` |
| `I-GB-05a` | Separação de domínio criptográfico entre redes (mainnet, testnet, sandbox) | `τ: PENDING` |
| `I-GB-05b` | Rejeição fail-closed de cadeias sem vínculo verificável ao Genesis fixado | `τ: PENDING` |

## 3. Mapeamento de Implementação no Repositório

| Crate / Diretório | Papel atual |
|---|---|
| [`safe-core-monorepo/crates/arkhe-safe-core/`](../../safe-core-monorepo/crates/arkhe-safe-core/) | Tipos centrais e constantes de domínio do Arkhe OS (crate canônico [`arkhe-core`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/kernel/arkhe-core) consolidado em `rafael-arkhe/arkhe-chain`) |
| [`arkhe-monorepo/packages/arkhe-block-registry/`](../../arkhe-monorepo/packages/arkhe-block-registry/) | Registro de blocos e referências de constituição |
| [`arkhe-monorepo/packages/arkhe-invariant-registry/`](../../arkhe-monorepo/packages/arkhe-invariant-registry/) | Catálogo executável de invariantes do monorepo |
