# ADR-0002: Agilidade Criptográfica PQC — Primário ML-DSA-65/ML-KEM, Trilha A (SLH-DSA) e Trilha B (FN-DSA)

**Status:** Aprovada
**Data:** 2026-12-15
**Relacionada:** [ADR-0001](ADR-0001-two-pqc-crates.md), [`docs/FIPS-204-CONTEXTOS.md`](../../../docs/FIPS-204-CONTEXTOS.md)

## Contexto e Auditoria PQC (2026-12-15)

A auditoria pós-quântica de 2026-12-15 avaliou toda a superfície PQC da pilha Arkhe, cobrindo o núcleo Rust compartilhado, os crates consumidores e os contratos on-chain:

1. **Núcleo Rust (`arkhe-pqc-core`) e crates consumidores:**
   - `safe-core-monorepo/crates/arkhe-pqc-core` opera em Rust puro (`#![deny(unsafe_code)]`, `#![cfg_attr(not(feature = "std"), no_std)]`) sobre `fips204 = "=0.4.6"` e `fips203 = "0.4"`, com `ZeroizeOnDrop` herdado dos tipos de chave secreta e separação de features (`verify-only`, `sign`, `kem`, `ml-dsa-65`, `ml-dsa-44`).
   - É consumido por 12 crates do workspace: `arkhe-crypto-pqc`, `arkhe-pqc`, `arkhe-pqc-identity`, `arkhe-verify-primitives`, `arkhe-verify`, `arkhe-verify-wasm`, `arkhe-evidence-client`, `arkhe-evidence-service`, `arkhe-evidence-verify`, `arkhe-mcp`, `arkhe-agi-daemon` e `arkhe-proof-release`.
   - `arkhe-verify-primitives` centraliza o registro normativo `Fips204Context::ALL` e o envelope multi-suíte `ReceiptEnvelope` (`AKG-CBOR-v1` + `BLAKE3`, `SuiteId::MlDsa65` como padrão e rejeição fail-closed de downgrade).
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

### 2. Trilha A — Fallback Conservador via `SLH-DSA` (NIST FIPS 205)

- **Algoritmo selecionado:** `SLH-DSA-SHA2-128s` (baseado exclusivamente em funções hash, independente de hipóteses sobre lattices; `PK = 32 B`, `SIG = 7.856 B`).
- **Escopo opt-in:** habilitado sob demanda como suíte de contingência e alta durabilidade para:
  - chaves de raiz (*trust roots*) e chaves de recuperação;
  - governança L4;
  - assinatura de releases e firmware;
  - contingência em `ReceiptEnvelope` (`SuiteId` dedicado) contra eventual quebra criptanalítica de lattices.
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
| `SLH-DSA-SHA2-128s` | NIST FIPS 205 | Baseada em hash (stateless) | `32 B` | `7.856 B` | **Trilha A (opt-in)** — raiz, recuperação, governança L4, releases/firmware, contingência `ReceiptEnvelope` | Off-chain / zkVM / STARK (nunca direta em EVM/Solana) |
| `FN-DSA-512` (Falcon) | Rascunho FIPS 206 | Lattice (NTRU) | `897 B` | `666 B` | **Trilha B (adiada)** — bloqueada até FIPS 206 final + crate Rust puro `no_std` auditado | N/A (não adotada; `897 + 666 = 1.563 B > 1.232 B/tx` Solana) |

## Evidências de Testes Verificados (2026-12-15)

Estado verificado localmente nos crates PQC do repositório `rafael-arkhe/arkhe`:

| Crate | Comando | Resultado verificado |
|---|---|---|
| `arkhe-pqc-core` | `cargo test -p arkhe-pqc-core --all-features` | 5/5 testes aprovados (vetores determinísticos ML-DSA-44/65, rejeição fail-closed de contexto vazio e `> 255 B`, ML-KEM-768/1024) |
| `arkhe-crypto-pqc` | `cargo test -p arkhe-crypto-pqc` | 18/18 testes aprovados (assinatura híbrida Ed25519 + ML-DSA-65, contexto obrigatório sem fallback vazio, ML-KEM-1024) |
| `arkhe-pqc` | `cargo test -p arkhe-pqc` | 12/12 testes aprovados (rejeição estrita de contexto legado, ML-DSA-65, ML-KEM-768, rotação/revogação) |
| `arkhe-pqc-identity` | `cargo test -p arkhe-pqc-identity` | 16/16 testes aprovados (1 unitário + 10 KAT + 5 testes de zeroização `miri_zeroize`) |
| `arkhe-verify-primitives` | `cargo test -p arkhe-verify-primitives --all-features` | 34/34 testes aprovados (29 unitários + 2 `fips204_docs_conformance` + 2 `multi_suite_golden` + 1 `unified_golden_vectors`) |

## Pendências e Ações de Convergência

- **Pendência P0 (cross-repo):** remover o caminho legado `LegacyEmpty` em `rafael-arkhe/arkhe-solana` e `rafael-arkhe/arkhe-os` para que todos os verificadores do ecossistema apliquem exclusivamente a política fail-closed de contexto FIPS 204 não vazio.
- **Encerramento de auditoria legada (*sunset*):** remover definitivamente as features opt-in `legacy-fips204-context-audit` e `legacy-empty-ctx-verify` após `2027-06-30` (ticket `ARKHE-FIPS204-LEGACY-SUNSET`), conforme `docs/FIPS-204-CONTEXTOS.md`.
- **Implementação futura da Trilha A:** quando ativada, a integração de `SLH-DSA-SHA2-128s` deve entrar por feature opt-in dedicada em `arkhe-pqc-core` (Rust puro, `#![deny(unsafe_code)]`, `no_std`-ready) e novo discriminante explícito em `arkhe_verify_primitives::SuiteId`, mantendo `SuiteId::MlDsa65` como padrão.
