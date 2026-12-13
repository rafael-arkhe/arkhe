# Especificação WormGraph (`wormgraph-spec.md`)

- **Status epistêmico:** `τ: PENDING` (stub normativo — catálogo de invariantes e mapeamento de implementação; autoria formal completa pendente)
- **Família de invariantes:** `I-WG-01..I-WG-08`
- **Índice de documentação:** [`docs/INDEX.md`](../INDEX.md)
- **Documento canônico:** [`README.md`](../../README.md)

## 1. Escopo

Define o grafo causal somente-acréscimo (**WormGraph**) apoiado em Merkle Mountain Range (**MMR**) e endereçamento por conteúdo com **BLAKE3**, garantindo proveniência verificável e detecção determinística de bifurcações ou adulteração de histórico.

## 2. Catálogo de Invariantes (`I-WG-01..I-WG-08`)

| ID | Título provisório | Status |
|---|---|---|
| `I-WG-01` | Semântica evidencial (grafo causal append-only vs. CRDT mutável) | `τ: PENDING` |
| `I-WG-02` | Encadeamento criptográfico determinístico por digest BLAKE3 | `τ: PENDING` |
| `I-WG-03` | Monotonicidade estrita de inclusão na MMR | `τ: PENDING` |
| `I-WG-04` | Verificabilidade offline de provas de inclusão e consistência | `τ: PENDING` |
| `I-WG-05` | Detecção determinística de equivocação e forks de ramo | `τ: PENDING` |
| `I-WG-06` | Serialização canônica CBOR determinístico (RFC 8949 §4.2) | `τ: PENDING` |
| `I-WG-07` | Ancoragem externa opcional em cabeçalhos Bitcoin (`OP_RETURN`) | `τ: PENDING` |
| `I-WG-08` | Fail-closed na ausência de prova de consistência válida | `τ: PENDING` |

## 3. Mapeamento de Implementação no Repositório

| Crate / Diretório | Papel atual |
|---|---|
| [`arkhe-chain/evidence/arkhe-wormgraph/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/evidence/arkhe-wormgraph) | Implementação do grafo causal WormGraph (consolidado em `rafael-arkhe/arkhe-chain`) |
| [`safe-core-monorepo/crates/arkhe-mmr/`](../../safe-core-monorepo/crates/arkhe-mmr/) | Estrutura MMR append-only e verificação de consistência |
| [`arkhe-chain/verification/crates/arkhe-verify-core/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/verification/crates/arkhe-verify-core) | Testes de produção da MMR (`mmr.rs`) e ancoragem Bitcoin (`btc_anchor.rs`) (consolidado em `rafael-arkhe/arkhe-chain`) |
