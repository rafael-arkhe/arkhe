# ADR-0001: Dois crates PQC independentes (`arkhe-crypto-pqc`, `arkhe-pqc-core`)

**Status:** Substituída — antiga versão em `pqcrypto-*` aposentada em 2026-12-10; `arkhe-pqc-core` recriado em Rust puro como núcleo PQC compartilhado do workspace (ver [ADR-0002](ADR-0002-pqc-crypto-agility-slh-dsa-fn-dsa.md)).
**Data:** 2026-07-11
**Data da aposentadoria da versão `pqcrypto-*`:** 2026-12-10
**Última atualização de estado:** 2026-12-17

> **Estado atual verificado (2026-12-17):** A decisão original de manter dois backends PQC independentes (Rust puro vs. bindings C `pqcrypto-*`) permanece encerrada: a antiga implementação de `arkhe-pqc-core` baseada em `pqcrypto-*` foi removida em 2026-12-10 por falta de `ZeroizeOnDrop` e dependência de toolchain C. Posteriormente, `arkhe-pqc-core` (`safe-core-monorepo/crates/arkhe-pqc-core`, versão `0.2.0`) foi **recriado em Rust puro** (`#![deny(unsafe_code)]`, `#![cfg_attr(not(feature = "std"), no_std)]`) sobre `fips204 = "=0.4.6"`, `fips203 = "0.4"` (opcional) e `fips205 = "0.4"` (opcional, via feature `slh-dsa`), herdando `ZeroizeOnDrop` diretamente dos tipos de chave secreta de `fips204`/`fips203` e com empacotamento e matriz de testes validados em `.github/workflows/release-arkhe-pqc-core.yml`. Hoje `arkhe-pqc-core` é o núcleo PQC compartilhado consumido por **12 crates internos do workspace** (`arkhe-crypto-pqc`, `arkhe-pqc`, `arkhe-pqc-identity`, `arkhe-verify-primitives`, `arkhe-verify`, `arkhe-verify-wasm`, `arkhe-evidence-client`, `arkhe-evidence-service`, `arkhe-evidence-verify`, `arkhe-mcp`, `arkhe-agi-daemon` e `arkhe-proof-release`) e por **3 repositórios satélites externos** (`rafael-arkhe/arkhe-chain`, `rafael-arkhe/arkhe-solana` e `rafael-arkhe/quadratic-agi` — com `arkhe-chain` e `arkhe-solana` como consumidores externos diretos de `slh-dsa`, e `quadratic-agi` consumindo `arkhe-verify-primitives` com `ml-dsa-65` e `[patch]` transitório para `arkhe-pqc-core` após a remoção de `arkhe-agi-p2p` em `rafael-arkhe/quadratic-agi#422`).

## Estado vigente (recriação de `arkhe-pqc-core` `0.2.0` em Rust puro)

| Propriedade | `arkhe-pqc-core` `0.2.0` (atual) | `arkhe-crypto-pqc` (atual) |
|---|---|---|
| Papel no workspace | Núcleo compartilhado de primitivas FIPS 204 (`ML-DSA-65`/`44`), FIPS 203 (`ML-KEM-768`/`1024`) e FIPS 205 (`SLH-DSA-SHA2-128s`, opt-in) | Camada de assinatura híbrida (`Ed25519 + ML-DSA-65`) e KEM (`ML-KEM-1024`) sobre `arkhe-pqc-core` |
| Backend | `fips204 = "=0.4.6"`, `fips203 = "0.4"` (opcional) e `fips205 = "0.4"` (opcional) em Rust puro | Delega operações PQC para `arkhe-pqc-core` (`features = ["sign", "kem", "ml-dsa-65"]`) |
| Features Cargo e suítes `SuiteId` | Features: `verify-only`, `sign`, `kem`, `ml-dsa-44`, `ml-dsa-65`, `slh-dsa` e `legacy-fips204-context-audit` (opt-in de auditoria); suítes registradas em `arkhe-verify-primitives`: `ml-dsa-65`, `ml-dsa-44`, `ed25519` e `slh-dsa-sha2-128s` (`SuiteId::SlhDsaSha2_128s = 4`) | Consome `ml-dsa-65`, `sign` e `kem` em modo estrito |
| Segurança de memória e alvo | `#![deny(unsafe_code)]`, `no_std`-ready, `verify-only` compatível com `wasm32-unknown-unknown` | `std`, integração com `ed25519-dalek`, `zeroize` e `arkhe-verify-primitives` |
| Zeroização de chave secreta | Herdada (`ZeroizeOnDrop` via `fips204::ml_dsa_65::PrivateKey` e tipos `fips203`/`fips205`) | Herdada de `arkhe-pqc-core` + `ZeroizeOnDrop` nos tipos híbridos |
| Contexto FIPS 204 | Contexto não vazio obrigatório (`1..=255 B`) em modo fail-closed (com auditoria legada restrita à feature opt-in `legacy-fips204-context-audit`) | Contextos registrados de `arkhe-verify-primitives::Fips204Context` |
| Pipeline de release e conformidade | `.github/workflows/release-arkhe-pqc-core.yml` (matriz de features, alvo `wasm32-unknown-unknown`, `cargo package --locked` e testes de conformidade de ADRs) | Validado em `.github/workflows/safe-core-monorepo.yml` |
| Consumidores diretos | 12 crates internos do workspace + 3 repositórios satélites externos (`rafael-arkhe/arkhe-chain`, `rafael-arkhe/arkhe-solana` e `rafael-arkhe/quadratic-agi`) | `arkhe-web3-security`, `arkhe-agent-vm` (AAVM) e consumidores de assinatura híbrida |

Para a decisão vigente de agilidade criptográfica (SLH-DSA / FIPS 205 e FN-DSA / rascunho FIPS 206), consulte [ADR-0002](ADR-0002-pqc-crypto-agility-slh-dsa-fn-dsa.md).

## Histórico de substituição (2026-12-10)

Em 2026-12-10, a versão original de `arkhe-pqc-core` baseada em `pqcrypto-dilithium`/`pqcrypto-mlkem` (bindings C do PQClean) foi aposentada porque nenhum crate do workspace dependia dela, seus tipos `SecretKey` não implementavam `Zeroize`/`ZeroizeOnDrop` e manter dois backends paralelos dobrava a superfície de auditoria criptográfica. O nome `arkhe-pqc-core` foi posteriormente reutilizado para o novo crate unificado em Rust puro descrito acima.

## Contexto histórico (2026-07-11)

`arkhe-crypto-pqc` (assinatura híbrida Ed25519 + ML-DSA-65 e KEM ML-KEM-1024) foi construído primeiro, usando os crates Rust puros `fips204`/`fips203`, como parte da correção dos achados de `ARKHE-CATHEDRAL-AUDITORIA-v1.0-2026-07-11` — 10/10 testes aprovados, com `wallets::hybrid_wallet` em `arkhe-web3-security` dependendo dele.

Um documento separado propôs então a mesma funcionalidade usando `pqcrypto-dilithium`/`pqcrypto-mlkem` (bindings C do PQClean). Em vez de escolher um e descartar o outro, a decisão explícita na época foi construir `arkhe-pqc-core` como um segundo crate independente.

## Decisão histórica (2026-07-11 — encerrada)

Ambos os crates permaneciam no workspace, mantidos de forma independente:

| | `arkhe-crypto-pqc` (2026-07-11) | `arkhe-pqc-core` (versão `pqcrypto-*`, removida em 2026-12-10) |
|---|---|---|
| Backend | `fips204`/`fips203` (Rust puro) | `pqcrypto-dilithium`/`pqcrypto-mlkem` (bindings C do PQClean) |
| Toolchain necessária | Nenhuma além de `rustc` | Um compilador C funcional |
| Zeroização de chave secreta | Nativa — `PrivateKey`/`DecapsKey` derivam `ZeroizeOnDrop` | **Indisponível** — tipos `SecretKey` não implementam `Zeroize`, expondo apenas `as_bytes()` imutável |
| Integrado a `arkhe-web3-security` | Sim (`wallets::hybrid_wallet`) | Não |
| Testes | 10/10 | 7/7 |

## Consequências históricas (2026-07-11)

- Qualquer componente que exigisse zeroização de chave secreta deveria usar `arkhe-crypto-pqc`, e não a versão `pqcrypto-*` de `arkhe-pqc-core` — requisito que guiou a integração inicial em `arkhe-agent-vm` (AAVM, `AAVMManager::create_vm`).
- A verificação cruzada inicial confirmou que ambas as implementações concordavam com o tamanho de assinatura ML-DSA-65 de `3.309` bytes (`fips204::ml_dsa_65::SIG_LEN` e `pqcrypto_dilithium::dilithium3::signature_bytes()`).
- Com a consolidação atual em `arkhe-pqc-core` `0.2.0` (Rust puro, `fips204`/`fips203`/`fips205`), todas as camadas do workspace e os repositórios satélites passaram a compartilhar uma única implementação auditada com `ZeroizeOnDrop`, suporte `no_std`/`verify-only` (WASM) e rejeição fail-closed de contexto FIPS 204 vazio.
