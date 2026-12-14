# ADR-0001: Dois crates PQC independentes (`arkhe-crypto-pqc`, `arkhe-pqc-core`)

**Status:** Substituída — `arkhe-pqc-core` aposentado; `arkhe-crypto-pqc` é agora o único crate PQC do workspace.
**Data:** 2026-07-11
**Data da substituição:** 2026-12-10

> **Decisão substitutiva:** `arkhe-pqc-core` foi removido de `safe-core-monorepo` porque nenhum crate do workspace dependia dele, seus tipos de chave secreta `pqcrypto-*` não possuíam `Zeroize`/`ZeroizeOnDrop` e manter um crate PQC paralelo dobrava a superfície de auditoria criptográfica. `arkhe-crypto-pqc` (`fips204`/`fips203` em Rust puro, com zeroização nativa de chaves secretas e sem dependência de toolchain C) é o único crate de criptografia pós-quântica do workspace.

## Contexto histórico (2026-07-11)

`arkhe-crypto-pqc` (assinatura híbrida Ed25519 + ML-DSA-65 e KEM ML-KEM-1024) foi construído primeiro, usando os crates Rust puros `fips204`/`fips203`, como parte da correção dos achados de `ARKHE-CATHEDRAL-AUDITORIA-v1.0-2026-07-11` — 10/10 testes aprovados, com `wallets::hybrid_wallet` em `arkhe-web3-security` dependendo dele.

Um documento separado propôs então a mesma funcionalidade usando `pqcrypto-dilithium`/`pqcrypto-mlkem` (bindings C do PQClean). Em vez de escolher um e descartar o outro, a decisão explícita na época foi construir `arkhe-pqc-core` como um segundo crate independente.

## Decisão

Ambos os crates permanecem no workspace, mantidos de forma independente:

| | `arkhe-crypto-pqc` | `arkhe-pqc-core` |
|---|---|---|
| Backend | `fips204`/`fips203` (Rust puro) | `pqcrypto-dilithium`/`pqcrypto-mlkem` (bindings C do PQClean) |
| Toolchain necessária | Nenhuma além de `rustc` | Um compilador C funcional (confirmado presente neste ambiente) |
| Zeroização de chave secreta | Nativa — `PrivateKey`/`DecapsKey` derivam `ZeroizeOnDrop` | **Indisponível** — tipos `SecretKey` não implementam `Zeroize`, e sua trait expõe apenas `as_bytes()` imutável; confirmado ao compilar o derive isoladamente |
| Integrado a `arkhe-web3-security` | Sim (`wallets::hybrid_wallet`) | Não |
| Testes | 10/10 | 7/7 |

## Consequências

- Qualquer componente que exija garantias de zeroização de chave secreta deve usar `arkhe-crypto-pqc`, e não `arkhe-pqc-core` — esta é uma diferença real e estrutural, não preferência de estilo. O README de `arkhe-pqc-core` declara isso claramente.
- Primeiro consumidor real desta decisão: `arkhe-agent-vm` (AAVM) utiliza `arkhe-crypto-pqc` especificamente para os pares de chaves de identidade de agentes, pois `AAVMManager::create_vm` mantém brevemente uma chave secreta de assinatura ativa em memória antes de descartá-la — exatamente o cenário tratado por esta ADR.
- Os dois crates precisarão acompanhar FIPS 204/203 e futuras orientações do NIST de forma independente; uma alteração na API pública de um deles não implica alteração correspondente no outro, pois não compartilham uma trait/interface comum neste momento.
- Caso uma interface comum seja desejada no futuro (por exemplo, para permitir troca de backends pelos chamadores), isso será uma nova decisão, não implicada por esta.
- Verificação cruzada obtida como efeito colateral de manter duas implementações: ambas concordam independentemente que assinaturas ML-DSA-65 têm 3309 bytes (`fips204::ml_dsa_65::SIG_LEN` e `pqcrypto_dilithium::dilithium3::signature_bytes()`) — evidência concreta de que nenhuma das duas implementações configurou o conjunto de parâmetros incorretamente.
