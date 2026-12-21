# Índice de Documentação (`docs/`)

**Classificação epistêmica:** framework τ(א) — este índice lista exclusivamente artefatos verificados na árvore commitada deste repositório e distingue explicitamente especificações externas ou planejadas ainda não commitadas em `docs/`.

---

## 1. Documentos commitados em `docs/`

| Documento | Escopo | Status |
|---|---|---|
| [`arquitetura-reconciliacao.md`](./arquitetura-reconciliacao.md) | Medição e reconciliação entre a arquitetura declarada (`ARKHE-Documento-Mestre.md`) e a árvore real de crates/pacotes do repositório | Commitado (`τ: LEMMA`) |
| [`GLOSSARIO-PT-BR.md`](./GLOSSARIO-PT-BR.md) | Glossário canônico `pt-BR`, tabela de equivalências `pt-PT` → `pt-BR`, termos técnicos preservados em inglês e política de verificação local/CI | Commitado (`τ: LEMMA`) |
| [`TROUBLESHOOTING.md`](./TROUBLESHOOTING.md) | Guia de solução de problemas da interface Arkhe (WASM, atestações JSON legadas, modelos GGUF e atualizações desktop) com âncoras por categoria de erro | Commitado (`τ: LEMMA`) |
| [`onchain-memory/README.md`](./onchain-memory/README.md) | Registro histórico de mensagens assinadas on-chain pelo projeto Arkhe (2024–2026) | Commitado (`τ: LEMMA`) |
| [`humanoid/architecture-spec-v1.md`](./humanoid/architecture-spec-v1.md) | Ponteiro canônico para [rafael-arkhe/arkhe-chain: docs/humanoid/architecture-spec-v1.md](https://github.com/rafael-arkhe/arkhe-chain/blob/main/docs/humanoid/architecture-spec-v1.md) (contrato normativo único da arquitetura humanóide) | Commitado (`τ: LEMMA`) |
| [`humanoid/sqlite-nonce-implementation-notes.md`](./humanoid/sqlite-nonce-implementation-notes.md) | Notas não normativas de implementação SQLite WAL e compatibilidade com `CapabilityBroker` | Commitado (`τ: LEMMA`) |
| [`orbe/README.md`](./orbe/README.md) | Documentação técnica do **Orbe** (Substrato 156 — Dipolo de Arkhe, modelo ORB-01): conceituação, design, fabricação, operação e conformidade | Commitado (`τ: PROPOSAL` / hardware real) |

### Subdocumentos em `docs/onchain-memory/`

- [`onchain-memory/2024.md`](./onchain-memory/2024.md) — mensagens assinadas em 2024
- [`onchain-memory/2025.md`](./onchain-memory/2025.md) — mensagens assinadas em 2025
- [`onchain-memory/2026.md`](./onchain-memory/2026.md) — mensagens assinadas em 2026

### Subseções em `docs/orbe/`

O índice completo das 5 fases (Conceituação, Design, Fabricação, Operação e Conformidade) está em [`orbe/README.md`](./orbe/README.md), incluindo:

- Conceituação: [`orbe/01-conceituacao/PRD.md`](./orbe/01-conceituacao/PRD.md), [`orbe/01-conceituacao/PSD.md`](./orbe/01-conceituacao/PSD.md)
- Design: [`orbe/02-design/HDD.md`](./orbe/02-design/HDD.md), [`orbe/02-design/Schematics.md`](./orbe/02-design/Schematics.md), [`orbe/02-design/Mechanical_Drawings.md`](./orbe/02-design/Mechanical_Drawings.md), [`orbe/02-design/BOM.csv`](./orbe/02-design/BOM.csv), [`orbe/02-design/Firmware_Documentation.md`](./orbe/02-design/Firmware_Documentation.md)
- Fabricação: [`orbe/03-fabricacao/Manufacturing_Documentation.md`](./orbe/03-fabricacao/Manufacturing_Documentation.md), [`orbe/03-fabricacao/Manufacturing_Files.md`](./orbe/03-fabricacao/Manufacturing_Files.md)
- Operação: [`orbe/04-operacao/User_Manual.md`](./orbe/04-operacao/User_Manual.md), [`orbe/04-operacao/Maintenance_Manual.md`](./orbe/04-operacao/Maintenance_Manual.md)
- Conformidade: [`orbe/05-conformidade/Technical_File.md`](./orbe/05-conformidade/Technical_File.md), [`orbe/05-conformidade/DoC_CE.md`](./orbe/05-conformidade/DoC_CE.md), [`orbe/05-conformidade/Certificacoes.md`](./orbe/05-conformidade/Certificacoes.md)

---

## 2. Guias de entrada e implementação no repositório

| Guia / Diretório | Finalidade |
|---|---|
| [`../README.md`](../README.md) | Ponto de entrada canônico do Arkhe (tese, pilhas L1–L4, primitivas criptográficas, serviços, roadmap e errata) |
| [`../AGENTS.md`](../AGENTS.md) | Comandos de paridade de CI, guardrails de lint/formatação e testes locais por workspace |
| [`../arkhe-ui/README.md`](../arkhe-ui/README.md) | Guia da interface Arkhe UI (Fases 1–5: design system, aplicação web WASM, casco desktop Tauri e CI) |
| [`../arkhe-ui/src-tauri/README.md`](../arkhe-ui/src-tauri/README.md) | Documentação do casco desktop Tauri v2 (Fase 5: `inspect_gguf_model`, ícones e updater) |
| [rafael-arkhe/arkhe-chain: verification/crates/arkhe-verify-core/](https://github.com/rafael-arkhe/arkhe-chain/tree/main/verification/crates/arkhe-verify-core) | Crate biblioteca de verificação de produção (`arkhe-verify-core`, consolidado em `rafael-arkhe/arkhe-chain`, somente `lib.rs`, sem alvo binário) |
| [`../safe-core-monorepo/crates/arkhe-cli/`](../safe-core-monorepo/crates/arkhe-cli/) | CLI nativo `arkhe` (15 subcomandos de geração de chaves, exportação, inspeção e verificação offline) |
| [`../safe-core-monorepo/crates/arkhe-verify/`](../safe-core-monorepo/crates/arkhe-verify/) | Fachada nativa e binário CLI `arkhe-verify` (`safe-core-monorepo/crates/arkhe-verify/src/main.rs`) para verificação de modelos GGUF e atestações |
| [`../safe-core-monorepo/crates/arkhe-verify-wasm/`](../safe-core-monorepo/crates/arkhe-verify-wasm/) | Crate WebAssembly consumido pela aplicação web `arkhe-ui` |
| [`../tools/scripts/dev_bootstrap.py`](../tools/scripts/dev_bootstrap.py) | Script de preflight e bootstrap local (valida Rust, alvo WASM, `wasm-bindgen-cli`, Node.js e invoca `ensure-wasm.mjs`) |

---

## 3. Especificações de protocolo em `docs/specs/` (`τ: PENDING`)

As oito especificações abaixo são referenciadas no [`../README.md`](../README.md) (aviso de escopo e Apêndice A) e estão commitadas como **stubs normativos** em `docs/specs/` com catálogo de invariantes, status epistêmico `τ: PENDING` e mapeamento para os crates do repositório (aguardando autoria formal completa):

| Especificação | Família de invariantes | Status neste repositório | Crates / implementação ativa |
|---|---|---|---|
| [WormGraph (`specs/wormgraph-spec.md`)](./specs/wormgraph-spec.md) | `I-WG-01..I-WG-08` | Stub commitado em `docs/specs/` (`τ: PENDING`) | [`arkhe-wormgraph`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/evidence/arkhe-wormgraph), [`arkhe-mmr`](../safe-core-monorepo/crates/arkhe-mmr/), testes MMR em [`arkhe-verify-core`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/verification/crates/arkhe-verify-core) |
| [Offline Verification Bundle (`specs/ovb-spec.md`)](./specs/ovb-spec.md) | `I-OVB-01..I-OVB-14` | Stub commitado em `docs/specs/` (`τ: PENDING`) | [`arkhe-safe-cli`](../safe-core-monorepo/crates/arkhe-cli/), [`arkhe-verify`](../safe-core-monorepo/crates/arkhe-verify/), [`arkhe-verify-wasm`](../safe-core-monorepo/crates/arkhe-verify-wasm/), [`arkhe-verify-core`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/verification/crates/arkhe-verify-core) (`afir_bundle.rs`), [`arkhe-ui`](../arkhe-ui/) |
| [Vault timelocked (`specs/arkhe-vault.md`)](./specs/arkhe-vault.md) | `I-TV-01..I-TV-08` | Stub commitado em `docs/specs/` (`τ: PENDING`) | Não implementado integralmente (commitment placeholder); primitivas de base em [`arkhe-storage`](../safe-core-monorepo/crates/arkhe-storage/), [`arkhe-crypto-pqc`](../safe-core-monorepo/crates/arkhe-crypto-pqc/) e [`arkhe-pacts`](../arkhe-monorepo/packages/arkhe-pacts/) |
| [Account Recovery (`specs/arkhe-recovery.md`)](./specs/arkhe-recovery.md) | `I-AR-01..I-AR-09` | Stub commitado em `docs/specs/` (`τ: PENDING`) | Não implementado integralmente; primitivas de apoio em [`arkhe-identity`](../safe-core-monorepo/crates/arkhe-identity/), [`arkhe-governance`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/governance/arkhe-governance) e [`arkhe-vss`](../arkhe-monorepo/packages/arkhe-vss/) |
| [Genesis (`specs/arkhe-genesis.md`)](./specs/arkhe-genesis.md) | `I-GB-01..I-GB-05b` | Stub commitado em `docs/specs/` (`τ: PENDING`) | Não implementado integralmente; tipos e registros de apoio em [`arkhe-core`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/kernel/arkhe-core), [`arkhe-block-registry`](../arkhe-monorepo/packages/arkhe-block-registry/) e [`arkhe-invariant-registry`](../arkhe-monorepo/packages/arkhe-invariant-registry/) |
| [Situated Agency & AGI Evidence (`specs/arkhe-situated-agency.md`)](./specs/arkhe-situated-agency.md) | `I-GB-AGI-01..I-12`, `I-SAA-01..49` | Stub commitado em `docs/specs/` (`τ: PENDING`) | Não implementado integralmente; primitivas em [`arkhe-agi`](../safe-core-monorepo/crates/arkhe-agi/), [`arkhe-evidence`](../safe-core-monorepo/crates/arkhe-evidence/), [`arkhe-agent-vm`](../safe-core-monorepo/crates/arkhe-agent-vm/) e [`arkhe-tee`](../safe-core-monorepo/crates/arkhe-tee/) |
| [Transporte Tor (`specs/tor-arkhe.md`)](./specs/tor-arkhe.md) | `I-TOR-01..10` | Stub commitado em `docs/specs/` (`τ: PENDING`) | Não implementado integralmente; camadas de transporte de base em [`arkhe-network`](../safe-core-monorepo/crates/arkhe-network/) e [`arkhe-p2p`](../arkhe-monorepo/packages/arkhe-p2p/) |
| [ZK Identity (`specs/arkhe-verify-wasm-zk-identity.md`)](./specs/arkhe-verify-wasm-zk-identity.md) | `I-ZID-01..10` | Stub commitado em `docs/specs/` (`τ: PENDING`) | Não implementado integralmente; primitivas de apoio em [`arkhe-identity`](../safe-core-monorepo/crates/arkhe-identity/), [`arkhe-verify-wasm`](../safe-core-monorepo/crates/arkhe-verify-wasm/), [`arkhe-did`](../arkhe-monorepo/packages/arkhe-did/) e [`arkhe-stark`](../arkhe-monorepo/packages/arkhe-stark/) |
