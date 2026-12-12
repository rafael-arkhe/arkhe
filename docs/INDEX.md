# Índice de Documentação (`docs/`)

**Classificação epistêmica:** framework τ(א) — este índice lista exclusivamente artefatos verificados na árvore commitada deste repositório e distingue explicitamente especificações externas ou planejadas ainda não commitadas em `docs/`.

---

## 1. Documentos commitados em `docs/`

| Documento | Escopo | Status |
|---|---|---|
| [`arquitetura-reconciliacao.md`](./arquitetura-reconciliacao.md) | Medição e reconciliação entre a arquitetura declarada (`ARKHE-Documento-Mestre.md`) e a árvore real de crates/pacotes do repositório | Commitado (`τ: LEMMA`) |
| [`GLOSSARIO-PT-BR.md`](./GLOSSARIO-PT-BR.md) | Glossário canônico `pt-BR`, tabela de equivalências `pt-PT` → `pt-BR`, termos técnicos preservados em inglês e política de verificação local/CI | Commitado (`τ: LEMMA`) |
| [`onchain-memory/README.md`](./onchain-memory/README.md) | Registro histórico de mensagens assinadas on-chain pelo projeto Arkhe (2024–2026) | Commitado (`τ: LEMMA`) |
| [`humanoid/architecture-spec-v1.md`](./humanoid/architecture-spec-v1.md) | Especificação normativa v1 do `AuthorizedActionExecutor` híbrido (safety pré-token, vínculo de estado, WAL rápido e invariantes AAE-1..AAE-6) | Commitado (`τ: LEMMA`) |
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
| [`../verification/arkhe-proof-release/verification/crates/arkhe-verify-core/`](../verification/arkhe-proof-release/verification/crates/arkhe-verify-core/) | Crate de verificação de produção (`arkhe-verify-core`) |
| [`../safe-core-monorepo/crates/arkhe-verify-wasm/`](../safe-core-monorepo/crates/arkhe-verify-wasm/) | Crate WebAssembly consumido pela aplicação web `arkhe-ui` |

---

## 3. Especificações planejadas / externas (não commitadas em `docs/`)

As especificações abaixo são referenciadas no [`../README.md`](../README.md) (aviso de escopo e Apêndice A), mas **ainda não foram portadas nem commitadas em `docs/`** neste repositório. Conforme a regra epistêmica do corpus, são registradas explicitamente como externas / pendentes (`τ: PENDING`):

| Especificação | Família de invariantes | Status neste repositório |
|---|---|---|
| WormGraph (`wormgraph-spec.md`) | `I-WG-01..I-WG-08` | Externo / ainda não commitado em `docs/` (`τ: PENDING`) |
| Offline Verification Bundle (`ovb-spec.md`) | `I-OVB-01..I-OVB-14` | Externo / ainda não commitado em `docs/` (`τ: PENDING`) |
| Vault timelocked (`arkhe-vault.md`) | `I-TV-01..I-TV-08` | Externo / ainda não commitado em `docs/` (`τ: PENDING`) |
| Account Recovery (`arkhe-recovery.md`) | `I-AR-01..I-AR-09` | Externo / ainda não commitado em `docs/` (`τ: PENDING`) |
| Genesis (`arkhe-genesis.md`) | `I-GB-01..I-GB-05b` | Externo / ainda não commitado em `docs/` (`τ: PENDING`) |
| Situated Agency & AGI Evidence (`arkhe-situated-agency.md`) | `I-GB-AGI-01..I-12`, `I-SAA-01..49` | Externo / ainda não commitado em `docs/` (`τ: PENDING`) |
| Transporte Tor (`tor-arkhe.md`) | `I-TOR-01..10` | Externo / ainda não commitado em `docs/` (`τ: PENDING`) |
| ZK Identity (`arkhe-verify-wasm-zk-identity.md`) | `I-ZID-01..10` | Externo / ainda não commitado em `docs/` (`τ: PENDING`) |
