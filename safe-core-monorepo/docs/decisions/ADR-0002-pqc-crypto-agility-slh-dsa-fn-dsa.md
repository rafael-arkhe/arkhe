# ADR-0002: Agilidade Criptográfica PQC — Primário ML-DSA-65/ML-KEM, Trilha A (SLH-DSA) e Trilha B (FN-DSA)

**Status:** Aprovada
**Data:** 2026-12-15
**Última atualização de estado:** 2026-12-26
**Relacionada:** [ADR-0001](ADR-0001-two-pqc-crates.md), [`docs/FIPS-204-CONTEXTOS.md`](../../../docs/FIPS-204-CONTEXTOS.md), [`.github/workflows/release-arkhe-pqc-core.yml`](../../../.github/workflows/release-arkhe-pqc-core.yml)

<!-- arkhe-pqc-core-consumers: internal=14; pending-fips204-satellites=0 -->

## Contexto e Auditoria PQC (atualizada em 2026-12-26)

A auditoria pós-quântica inicial de 2026-12-15 e a verificação de entrega da Fase 1 da Trilha A em 2026-12-17 avaliaram toda a superfície PQC da pilha Arkhe, cobrindo o núcleo Rust compartilhado, os crates consumidores internos/externos e os contratos on-chain:

1. **Núcleo Rust (`arkhe-pqc-core` `0.2.0`) e crates consumidores:**
   - `safe-core-monorepo/crates/arkhe-pqc-core` (`0.2.0`) opera em Rust puro (`#![deny(unsafe_code)]`, `#![cfg_attr(not(feature = "std"), no_std)]`) sobre `fips204 = "=0.4.6"`, `fips203 = "0.4"` (opcional) e `fips205 = "0.4"` (opcional), com `ZeroizeOnDrop` herdado dos tipos de chave secreta, matriz completa de features (`std`, `verify-only`, `sign`, `kem`, `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa`, `legacy-fips204-context-audit`) e pipeline de empacotamento/release em [`.github/workflows/release-arkhe-pqc-core.yml`](../../../.github/workflows/release-arkhe-pqc-core.yml).
   - É consumido por **14 pacotes internos do workspace** (`arkhe-orchestrator-gate`, `arkhe-pqc`, `arkhe-pqc-identity`, `arkhe-agi-daemon`, `arkhe-crypto-pqc`, `arkhe-evidence-client`, `arkhe-evidence-service`, `arkhe-evidence-verify`, `arkhe-mcp`, `arkhe-safe-core`, `arkhe-verify`, `arkhe-verify-primitives`, `arkhe-safe-verify-wasm` e `arkhe-safe-verify-wasm-standalone`) e por 5 repositórios satélites externos após a conclusão da Onda 0 em todo o ecossistema (`arkhe-chain` com 11 crates migrados em `arkhe-chain#1306` além de consumidor direto de `slh-dsa`, `quadratic-agi` com 4 crates migrados diretamente para `arkhe-pqc-core` `0.2.0` em `quadratic-agi#556`, `arkhe-os` com `arkhe-os-verify` migrado em `arkhe-os#269`, `arkhe-solana` com `arkhe-attestation` migrado em `arkhe-solana#246` (`372c374`) além de consumidor direto de `slh-dsa`, e `rbb-arkhe` com `arkhe-rbb-core` migrado para `ml-dsa-44` além da remoção do espelho órfão `arkhe-agi-p2p` em `rbb-arkhe#11`), restando **0 crates satélites ainda em `fips204`** pendentes de migração.
   - `arkhe-verify-primitives` (`0.2.0`) centraliza o registro normativo `Fips204Context::ALL` e o envelope multi-suíte `ReceiptEnvelope` (`AKG-CBOR-v1` + `BLAKE3`, rejeição fail-closed de downgrade) com os rótulos canônicos de `SuiteId::as_str()`: `ml-dsa-65` (`SuiteId::MlDsa65 = 1`, padrão), `ml-dsa-44` (`SuiteId::MlDsa44 = 2`, legado RBB), `ed25519` (`SuiteId::Ed25519 = 3`, legado) e `slh-dsa-sha2-128s` (`SuiteId::SlhDsaSha2_128s = 4`, opt-in da Trilha A).
2. **Contratos on-chain auditados:**
   - **Solidity / EVM:** `PQCVerifier.sol` (verificação ECDSA on-chain combinada com atestação de oráculo off-chain, sem precompile ML-DSA inexistente), `SignatureVerifierRouter.sol` e `PqStarkVerifierAdapter.sol` (verificação indireta via provas STARK/zkVM).
   - **CosmWasm (`arkhe-chain`):** `receipt-anchor` e `proof-scheme-router` (roteamento declarativo por esquema de prova e ancoragem de compromissos/recibos).
   - **Solana (`arkhe-solana`):** `programs/arkhe-verify`, sujeito ao limite rígido de **1.232 B/tx** da rede Solana — o que impede verificação direta de chave pública + assinatura PQC em transação única tanto para ML-DSA-65 (`1.952 + 3.309 = 5.261 B`) quanto para SLH-DSA-SHA2-128s (`32 + 7.856 = 7.888 B`) e FN-DSA-512 (`897 + 666 = 1.563 B`).

Essa auditoria evidenciou dois pontos arquiteturais: (a) a pilha atual depende exclusivamente da família matemática de lattices (ML-DSA / ML-KEM) para segurança pós-quântica; (b) nenhuma suíte PQC padronizada viabiliza verificação direta com chave pública embutida dentro do limite de 1.232 B/tx da Solana ou sem precompile na EVM.

## Decisão Arquitetural

Adota-se uma arquitetura de agilidade criptográfica em três frentes explícitas:

### 1. Suíte Primária: `ML-DSA-65` (FIPS 204) + `ML-KEM-768/1024` (FIPS 203)

- **Assinatura primária:** `ML-DSA-65` (NIST FIPS 204; `PK = 1.952 B`, `SIG = 3.309 B`) para todas as emissões ativas de recibos, identidades, checkpoints e provas.
- **Encapsulamento de chaves (KEM):** `ML-KEM-768` e `ML-KEM-1024` (NIST FIPS 203) via `arkhe-pqc-core` (`feature = "kem"`).
- **Contexto FIPS 204 obrigatório (fail-closed):** toda assinatura e verificação ativa exige contexto não vazio (`1..=255 B`) registrado em `Fips204Context::ALL` (`docs/FIPS-204-CONTEXTOS.md`). Contexto vazio (`&[]`) ou divergente é rejeitado em modo fail-closed.

### 2. Trilha A — Fallback Conservador via `SLH-DSA` (NIST FIPS 205) — Fase 1 integrada

- **Algoritmo selecionado:** `SLH-DSA-SHA2-128s` (baseado exclusivamente em funções hash, independente de hipóteses sobre lattices; `PK = 32 B`, `SIG = 7.856 B`).
- **Status de entrega (Fase 1 integrada em 2026-12-17):** implementado por feature opt-in `slh-dsa` (`fips205 = "0.4"`) em `arkhe-pqc-core` `0.2.0` e discriminante explícito `SuiteId::SlhDsaSha2_128s = 4` (`slh-dsa-sha2-128s`) em `arkhe-verify-primitives` (`rafael-arkhe/arkhe#569`), com consumidores da Fase 1 integrados em `rafael-arkhe/arkhe-chain#788`, `rafael-arkhe/arkhe-solana#179` e `rafael-arkhe/quadratic-agi#411` (posteriormente `rafael-arkhe/quadratic-agi#422` removeu o crate duplicado `arkhe-agi-p2p`, mantendo `arkhe-chain` e `arkhe-solana` como consumidores externos diretos de `slh-dsa`).
- **Escopo opt-in:** habilitado sob demanda como suíte de contingência e alta durabilidade para:
  - chaves de raiz (*trust roots*) e chaves de recuperação;
  - governança L4;
  - assinatura de releases e firmware;
  - contingência em `ReceiptEnvelope` (`SuiteId::SlhDsaSha2_128s = 4`, `slh-dsa-sha2-128s`) contra eventual quebra criptanalítica de lattices.
- **Superfície de verificação:** verificação mantida **off-chain**, em **zkVM** ou via **STARK** (`PqStarkVerifierAdapter.sol` / `proof-scheme-router`). **Não** há verificação direta de SLH-DSA em EVM ou Solana.

### 3. Trilha B — Compactação via `FN-DSA` (Falcon / rascunho NIST FIPS 206)

- **Decisão:** **adiar** a adoção de `FN-DSA` até que duas pré-condições obrigatórias sejam atendidas simultaneamente:
  1. publicação final da norma **NIST FIPS 206**; e
  2. disponibilidade de crate em **Rust puro**, `no_std`, auditado e sem risco de canal lateral (*side-channel*) em ponto flutuante na amostragem gaussiana.
- **Justificativa técnica:**
  - `FN-DSA` pertence à família de lattices (NTRU) e, portanto, **não elimina a monocultura de lattices** coberta pela Trilha A (`SLH-DSA`).
  - Mesmo na variante compacta (`FN-DSA-512`), chave pública + assinatura (`897 + 666 = 1.563 B`) **excedem o limite de `1.232 B/tx` da Solana**, não eliminando a necessidade de verificação off-chain / zkVM / STARK ou ancoragem por compromisso.

## Comparativo Técnico das Trilhas

| Suíte | Norma | Família matemática | Chave pública (PK) | Assinatura (SIG) | Papel na pilha Arkhe | Superfície de verificação |
|---|---|---|---:|---:|---|---|
| `ML-DSA-65` | NIST FIPS 204 | Lattice (Module-LWE/SIS) | `1.952 B` | `3.309 B` | **Primário** (todas as emissões ativas; contexto não vazio fail-closed) | Rust (`no_std`/WASM), off-chain, zkVM/STARK, oráculo (`PQCVerifier.sol`) |
| `ML-KEM-768/1024` | NIST FIPS 203 | Lattice (Module-LWE) | `1.184 / 1.568 B` | `1.088 / 1.568 B` (CT) | **Primário** (estabelecimento de chaves) | Rust (`arkhe-pqc-core`, `arkhe-crypto-pqc`, `arkhe-pqc`) |
| `SLH-DSA-SHA2-128s` | NIST FIPS 205 | Baseada em hash (stateless) | `32 B` | `7.856 B` | **Trilha A (Fase 1 integrada, opt-in)** — `SuiteId::SlhDsaSha2_128s = 4`, raiz, recuperação, governança L4, releases/firmware, contingência `ReceiptEnvelope` | Off-chain / zkVM / STARK (nunca direta em EVM/Solana) |
| `FN-DSA-512` (Falcon) | Rascunho FIPS 206 | Lattice (NTRU) | `897 B` | `666 B` | **Trilha B (adiada)** — bloqueada até FIPS 206 final + crate Rust puro `no_std` auditado | N/A (não adotada; `897 + 666 = 1.563 B > 1.232 B/tx` Solana) |

## Evidências de Testes Verificados (2026-12-17)

Estado verificado localmente nos crates PQC do repositório `rafael-arkhe/arkhe`:

| Crate | Comando | Resultado verificado |
|---|---|---|
| `arkhe-pqc-core` | `cargo test --locked -p arkhe-pqc-core --all-features` | 8/8 testes aprovados (vetores determinísticos ML-DSA-44/65, SLH-DSA-SHA2-128s via `fips205`, rejeição fail-closed de contexto vazio e `> 255 B`, auditoria legada opt-in `legacy-fips204-context-audit`, ML-KEM-768/1024) |
| `arkhe-crypto-pqc` | `cargo test -p arkhe-crypto-pqc` | 18/18 testes aprovados (assinatura híbrida Ed25519 + ML-DSA-65, contexto obrigatório sem fallback vazio, ML-KEM-1024) |
| `arkhe-pqc` | `cargo test -p arkhe-pqc` | 12/12 testes aprovados (rejeição estrita de contexto legado, ML-DSA-65, ML-KEM-768, rotação/revogação) |
| `arkhe-pqc-identity` | `cargo test -p arkhe-pqc-identity` | 16/16 testes aprovados (1 unitário + 10 KAT + 5 testes de zeroização `miri_zeroize`) |
| `arkhe-verify-primitives` | `cargo test --locked -p arkhe-verify-primitives --all-features` | 39/39 testes aprovados (30 unitários + 4 `fips204_docs_conformance` + 4 `multi_suite_golden` + 1 `unified_golden_vectors`, cobrindo `SuiteId::SlhDsaSha2_128s = 4` e conformidade de ADRs) |

## Estado das Ações de Convergência e Entregas (2026-12-26)

- **Onda 0 — Consolidação `fips204` -> `arkhe-pqc-core` `0.2.0` nos satélites (CONCLUÍDA em 2026-12-26):** migração de 11 crates em `rafael-arkhe/arkhe-chain#1306`, 4 crates em `rafael-arkhe/quadratic-agi#556`, `arkhe-os-verify` em `rafael-arkhe/arkhe-os#269`, `arkhe-attestation` em `rafael-arkhe/arkhe-solana#246` (`372c374`), remoção do espelho órfão `arkhe-agi-p2p` em `rafael-arkhe/rbb-arkhe#11` e migração final de `arkhe-rbb-core` (`rbb-arkhe/arkhe/protocol`) para `arkhe-pqc-core` (`ml-dsa-44`), restando **0 crates satélites ainda em `fips204`**.
- **P0 `LegacyEmpty` (CONCLUÍDA em 2026-12-17):** todos os caminhos de aceitação em produção de `LegacyEmpty` foram removidos em `rafael-arkhe/arkhe-solana` (0 ocorrências em `arkhe-attestation`) e em `rafael-arkhe/arkhe-os` (restando apenas teste negativo de rejeição de downgrade em `arkhe-os-verify`). Todos os verificadores ativos do ecossistema aplicam exclusivamente a política fail-closed de contexto FIPS 204 não vazio.
- **Trilha A — Fase 1 `SLH-DSA-SHA2-128s` (ENTREGUE em 2026-12-17):** `arkhe-pqc-core` `0.2.0` (`feature = "slh-dsa"`, `fips205 = "0.4"`), `SuiteId::SlhDsaSha2_128s = 4` (`slh-dsa-sha2-128s`) em `arkhe-verify-primitives` e os consumidores da Fase 1 foram integrados nos PRs mesclados `rafael-arkhe/arkhe#569`, `rafael-arkhe/arkhe-chain#788`, `rafael-arkhe/arkhe-solana#179` e `rafael-arkhe/quadratic-agi#411` (com remoção subsequente de `arkhe-agi-p2p` em `rafael-arkhe/quadratic-agi#422`), mantendo `SuiteId::MlDsa65` como padrão.
- **Encerramento de auditoria legada (*sunset*, ativa até `2027-06-30`):** remover definitivamente as features opt-in `legacy-fips204-context-audit` e `legacy-empty-ctx-verify` após `2027-06-30` (ticket `ARKHE-FIPS204-LEGACY-SUNSET`), conforme [`docs/FIPS-204-CONTEXTOS.md`](../../../docs/FIPS-204-CONTEXTOS.md).
