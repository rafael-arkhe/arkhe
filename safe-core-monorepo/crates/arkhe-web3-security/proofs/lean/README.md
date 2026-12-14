# Web3Invariants — Formalização em Lean 4

Contrapartes formais de um subconjunto dos invariantes `FI-W##`/`SC##` já implementados e testados unitariamente em Rust em `../src/`. Este é o **primeiro** projeto Lake deste repositório — não havia `lakefile.lean` / `lakefile.toml` pré-existente para herdar convenções, e nenhum dos outros arquivos `.lean` espalhados pelo repositório (`arkhe-agi-ecosystem/lean/`, `substrates/substrate_286_bis/lean/`, etc.) está integrado a um build.

## O que está formalizado aqui

| Arquivo | Invariante | Espelha (Rust) |
|---|---|---|
| `Web3Invariants/Reentrancy.lean` | SC08 / FI-W03 / FI-W04 | `contracts::reentrancy` |
| `Web3Invariants/NonceMonotonic.lean` | FI-W07 | `wallets::signature::NonceTracker` |
| `Web3Invariants/DomainSeparation.lean` | FI-W06 | `wallets::eip712` |

## O que explicitamente **não** está formalizado

`SC01`, `SC02`, `SC03`, `SC04`, `SC05`, `SC06`, `SC07`, `SC09`, `SC10` e todos os demais invariantes `FI-W##` além dos três acima (há 20 no total, implementados em Rust em `analyzers/`, `blockchain/`, `dapps/`, `contracts/`, `wallets/`) ainda **não** possuem prova em Lean. Declarado explicitamente aqui em vez de omitido em silêncio — a auditoria que revisou a versão anterior apontou exatamente o padrão de omissão sem transparência, não a incompletude em si.

## Status de verificação

**Verificado por tipos de verdade.** `lean-toolchain` fixa `leanprover/lean4:v4.31.0`. O Elan e essa toolchain foram instalados na sessão e `lake build` foi executado a partir de um diretório `.lake` limpo: código de saída 0, "Build completed successfully (6 jobs)" — todos os arquivos listados acima mais a raiz `Web3Invariants.lean` compilam, e cada `theorem` é aceito pelo kernel real do Lean, sem `sorry`. Log: `../../../docs/verification/lake-build-web3-security-2026-07-11.txt` (executado a partir de `safe-core-monorepo/`). Para reproduzir:

```sh
curl https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh -sSf | sh
cd proofs/lean
lake build
```

## O que foi corrigido em relação à versão auditada anterior

A prova anterior de `SC08` era uma tautologia: definia a guarda de reentrância como "ativa" quando `lock = false` (invertido em relação à implementação real em Rust, onde `locked: bool` usa `true` para travado) e provava via `by simp` uma propriedade válida independentemente do que a guarda fizesse. `Web3Invariants/Reentrancy.lean` corrige a semântica (`lock = true` significa travado, espelhando exatamente `ReentrancyGuard.locked`) e prova ambas as direções (`guard_blocks_reentrant_enter` / `guard_allows_enter_when_free`) para que o modelo não satisfaça nenhum teorema por vacuidade.
