# arkhe-web3-security

Invariantes de segurança Web3 (`FI-W01`..`FI-W20`), mapeados para o OWASP Smart Contract Top 10 2026 — consulte `../../../web3-security-architecture.md` na raiz do repositório para a arquitetura completa, incluindo sua seção "Status de Implementação".

## Status

80/80 testes aprovados. Verificado em: `../docs/verification/README.md` (executado a partir de `safe-core-monorepo/`).

## Mapa de módulos

| Módulo | O que faz | Como é verificado |
|---|---|---|
| `contracts::reentrancy` | `ReentrancyGuard` em runtime + verificação de ordenação Checks-Effects-Interactions (SC08) | `cargo test` |
| `analyzers::reentrancy` | Detector de ciclos de reentrância baseado em trace (complementa a guarda de runtime) | `cargo test` |
| `wallets::signature` | Proteção contra replay por monotonicidade de nonce (FI-W07) | `cargo test` |
| `wallets::eip712` | Separação de domínio/nonce (FI-W06) — usa BLAKE3 como substituto explícito para keccak256, não fiel à primitiva de hash da especificação | `cargo test` |
| `wallets::hybrid_wallet` / `wallets::policy` | Carteira orientada por política (`HybridOnly`/`PqcOnly`/`StrictPqc`) envolvendo `arkhe-crypto-pqc` | `cargo test` |
| `agents::*` | Pipeline assíncrono de auditoria Recon→Hunting→Validation→GapFilling + barramento de evidências | `cargo test` |
| `web3_adapter` | Hooks `before_transaction`/`after_execution` produzindo `Web3Evidence` (`Blake3Hash`) | `cargo test` |
| `verify::kani_harness` (protegido por feature, `#[cfg(kani)]`) | Provas Kani para `ReentrancyGuard` | **Não executado** — sem `cargo-kani`/toolchain nightly compatível aqui; veja o comentário de documentação do próprio arquivo para a trilha exata de verificação (API real do `kani` confirmada via dependência git, bloqueada na `nightly-2025-04-03` fixada pelo Kani) |
| `proofs/lean/` | Formalização Lean 4 de SC08 + 2 invariantes adicionais | **Verificado por tipos** — `lake build`, 6/6 jobs, exit 0 (`../docs/verification/lake-build-web3-security-2026-07-11.txt`); veja `proofs/lean/README.md` para o que está e o que não está formalizado |
| `contracts/` (Solidity) | `PQCVerifier.sol` (ECDSA + atestação de oráculo off-chain, sem precompile ML-DSA on-chain fabricado) + teste de exploit de reentrância `ERC20Vulnerable` | **Não compilado/executado** — sem `forge`/`solc` aqui |

## Backend PQC

`wallets::hybrid_wallet` depende de `arkhe-crypto-pqc`, o único crate de criptografia pós-quântica neste workspace — consulte `../../docs/decisions/ADR-0001-two-pqc-crates.md`.
