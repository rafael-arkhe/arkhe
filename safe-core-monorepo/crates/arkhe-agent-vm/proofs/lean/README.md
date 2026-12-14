# AgentVm — Formalização em Lean 4

Contrapartes formais de FI-A04 (`session::PolicyVerifier::verify`) e FI-A05 (`snapshot::AavmSnapshot`) em `../src/`. Segundo projeto Lake neste repositório, espelhando a estrutura de `../../arkhe-web3-security/proofs/lean/` (o primeiro).

## O que está formalizado

- `AgentVm/PolicyGate.lean` (FI-A04): "uma ação de agente só é permitida se `AgentPolicy::allows(action)` for verdadeira **e** o `Lifecycle` da VM estiver em `Running`" — provado como quatro teoremas cobrindo os quatro valores de `LifecycleState`, além de um que espelha o teste Rust `restrictive_policy_grants_no_capabilities`.
- `AgentVm/SnapshotIntegrity.lean` (FI-A05): determinismo da captura de snapshot e detecção de adulteração — **assumindo** que a função de hash seja injetiva (uma hipótese explícita, não uma afirmação provada sobre o próprio BLAKE3; veja o comentário de documentação daquele arquivo para entender por que esse limite de escopo é deliberado).

## O que não está formalizado

FI-A01 (autoatestação de identidade) e FI-A02 (boa formação de política) — ambos são verificações em nível Rust em `manager.rs::create_vm` com seus próprios testes unitários, não formalizados aqui. FI-A03 (encerramento gracioso) corresponde exatamente ao grafo de transição de `Lifecycle` já coberto pela abordagem geral de `arkhe-web3-security/proofs/lean/Web3Invariants/Reentrancy.lean`, mas ainda não foi formalizado separadamente para o grafo específico `Creating -> Running -> Terminating -> Destroyed` deste crate. FI-A06 não existe — não havia definição de "RVM"/domínios de coerência disponível para formalizar.

## Status de verificação

**Verificado por tipos de verdade — após corrigir um bug real.** A primeira versão de `PolicyGate.lean` usava `simp [policyGate]` nos quatro teoremas de `LifecycleState`, copiando o padrão de `Web3Invariants/Reentrancy.lean`. Quando uma toolchain Lean real ficou disponível, `lake build` falhou com `unsolved goals` nos quatro — `simp` sozinho não avaliava completamente a comparação `BEq` derivada sobre um construtor concreto de `LifecycleState`. Corrigido substituindo `by simp [policyGate]` por `rfl` simples nos quatro: como o argumento de estado é sempre um construtor concreto no ponto de chamada, `state == LifecycleState.running` e o `Bool.and` subsequente reduzem puramente por computação, sem busca de táticas. Recompilado limpo: código de saída 0, "Build completed successfully (5 jobs)" (4 apenas para `PolicyGate.lean` na época da correção; um 5º job, `SnapshotIntegrity.lean`, foi adicionado e verificado depois — veja seu próprio teorema para a falha real de build encontrada e como foi corrigida). Log: `../../../docs/verification/lake-build-agent-vm-2026-07-11.txt` (executado a partir de `safe-core-monorepo/`). Esse é exatamente o propósito da divulgação original de "não verificado" — a prova tinha um bug real, agora corrigido e confirmado, nunca assumido silenciosamente como correto antes ou depois. Para reproduzir:

```sh
curl https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh -sSf | sh
cd proofs/lean
lake build
```
