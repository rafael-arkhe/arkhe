# arkhe-rsi-core

FI-050 — tipos fundamentais e agnósticos de armazenamento para um laço de autoaperfeiçoamento recursivo (RSI): `Artifact`, `EvaluationResult`, `CheckpointStatus` e o `IterationRecord` encadeado por hash. Nenhuma política (aprovação, rollback, verificação) vive aqui — consulte `arkhe-rsi` para isso.

## Status

3/3 testes aprovados. Verificado em: `../docs/verification/README.md` (executado a partir de `safe-core-monorepo/`).

## O que realmente existe aqui

- **`Artifact`** — `id` é o BLAKE3 de `content`, de modo que conteúdo idêntico sempre produz o mesmo id (endereçado por conteúdo, deduplicável e verificável independentemente de contadores ou timestamps).
- **`IterationRecord`** — registro imutável de uma iteração de RSI: `baseline_id`/`candidate_id`/`applied_id` (IDs de conteúdo, não `Artifact`s completos — o registro nunca precisou do conteúdo em si, apenas de seu id, o que também viabiliza rollback sem reconstruir o artefato original), `final_score`, `was_applied` (reflete apenas se algo foi realmente aplicado — **não** condicionado à pontuação; essa decisão pertence a `arkhe-rsi::Verifier`, não a este tipo), `checkpoint_status` e o par `previous_hash`/`hash` formando uma cadeia BLAKE3. `verify_chain` valida um elo; `arkhe-rsi::Verifier` valida todo o histórico. `with_rollback` existe porque `rollback_id` participa do hash — defini-lo após `new()` exige recalcular o hash para não deixar o registro inconsistente com o próprio conteúdo.
- **`EvaluationResult`** — uma pontuação mais um mapa aberto `metrics` (veja `arkhe-rsi::CargoTestEvaluator` para um avaliador real: 1.0 se o candidato compila e seus testes passam, 0.5 se compila mas os testes falham, 0.0 se não compila).

## O que explicitamente não está aqui

- **Sem política de aprovação, rollback ou verificação.** Este crate apenas define o que *é* um registro; `arkhe-rsi` define o que torna válida uma *sequência* de registros e o que fazer quando um deles não deveria ter sido aplicado.
- **Sem backend de armazenamento.** `IterationRecord` implementa `Serialize`/`Deserialize` (`serde`), mas persisti-lo é responsabilidade de `arkhe-rsi::RegistryBackend`.
