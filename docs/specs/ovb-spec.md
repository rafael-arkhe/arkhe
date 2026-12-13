# Especificação Offline Verification Bundle (`ovb-spec.md`)

- **Status epistêmico:** `τ: PENDING` (stub normativo — catálogo de invariantes e mapeamento de implementação; autoria formal completa pendente)
- **Família de invariantes:** `I-OVB-01..I-OVB-14`
- **Índice de documentação:** [`docs/INDEX.md`](../INDEX.md)
- **Documento canônico:** [`README.md`](../../README.md)

## 1. Escopo

Define o formato de pacote **Offline Verification Bundle (`.ovb`)**, permitindo a verificação criptográfica totalmente offline (no terminal ou no navegador via WebAssembly) de recibos pós-quânticos **ML-DSA-65**, digests **BLAKE3**, serialização **CBOR** determinística e consistência **MMR** em 10 fases canônicas.

## 2. Catálogo de Invariantes (`I-OVB-01..I-OVB-14`)

| ID | Descrição / Escopo | Status |
|---|---|---|
| `I-OVB-01` | Estrutura de contêiner ZIP determinística e limites de descompressão | `τ: PENDING` |
| `I-OVB-02` | Versão de schema explícita e rejeição fail-closed de versões desconhecidas | `τ: PENDING` |
| `I-OVB-03` | Integridade byte a byte de todos os arquivos listados no manifesto | `τ: PENDING` |
| `I-OVB-04` | Verificação de assinaturas pós-quânticas ML-DSA-65 (FIPS 204) | `τ: PENDING` |
| `I-OVB-05` | Encadeamento de recibos AFiR e prova de inclusão MMR | `τ: PENDING` |
| `I-OVB-06` | Detecção determinística de adulteração de 1 byte (tamper detection) | `τ: PENDING` |
| `I-OVB-07` | Paridade de veredito entre CLI nativo (`arkhe`) e verificador WASM (`arkhe-ui`) | `τ: PENDING` |
| `I-OVB-08` | Manifesto é a raiz de confiança do pacote (não `bundle.cbor`) | `τ: PENDING` (exercitado em Track 1) |
| `I-OVB-09` | `bundleId` excluído do próprio digest (evita dependência circular) | `τ: PENDING` (exercitado em Track 1) |
| `I-OVB-10` | Atestações incluídas como bytes brutos verificáveis | `τ: PENDING` (exercitado em Track 1) |
| `I-OVB-11` | Digest do artefato WASM fixado externamente | `τ: PENDING` (exercitado em Track 1) |
| `I-OVB-12` | Política validada antes das verificações condicionais | `τ: PENDING` (exercitado em Track 1) |
| `I-OVB-13` | Journal incluído e verificado quando exigido pela política | `τ: PENDING` (exercitado em Track 1) |
| `I-OVB-14` | Ausência de veredito tratada como recusa (fail-closed) | `τ: PENDING` |

## 3. Mapeamento de Implementação no Repositório

| Crate / Diretório | Papel atual |
|---|---|
| [`safe-core-monorepo/crates/arkhe-verify-wasm/`](../../safe-core-monorepo/crates/arkhe-verify-wasm/) | Verificador client-side `.ovb` compilado para WebAssembly (`pkg-web/`) |
| [`safe-core-monorepo/crates/arkhe-verify/`](../../safe-core-monorepo/crates/arkhe-verify/) | Fachada nativa compartilhada com o mesmo núcleo de verificação |
| [`safe-core-monorepo/crates/arkhe-cli/`](../../safe-core-monorepo/crates/arkhe-cli/) | Binário `arkhe` com `export-ovb`, `inspect-ovb`, `verify-ovb` e `tamper-ovb` |
| [rafael-arkhe/arkhe-chain — verification/crates/arkhe-verify-core/](https://github.com/rafael-arkhe/arkhe-chain/tree/main/verification/crates/arkhe-verify-core) | Biblioteca de verificação de produção (`afir_bundle.rs`, consolidada conforme `architecture-registry.toml`) |
| [`arkhe-ui/`](../../arkhe-ui/) | Interface web que consome `arkhe-verify-wasm` em Web Worker |
