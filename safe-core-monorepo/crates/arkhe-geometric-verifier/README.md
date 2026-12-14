# arkhe-geometric-verifier

FI-120–FI-125 — canoniza um turno de agente em bytes determinísticos, calcula o hash desses bytes em uma coordenada, executa todas as regras registradas contra o turno e constrói os grafos tipados de proveniência (FI-122) e memória (FI-124) a partir do resultado. Utilizado pelo `AgiCoordinator` de `arkhe-agi`.

## Verificando um registro

`GeometricVerifier::verify` é **síncrono**: `AgiCoordinator::process` o invoca no caminho crítico do turno, entre a chamada de inferência e o acréscimo de evidência, onde não há E/S para esconder atrás de uma máquina de estados assíncrona.

A forma canônica é uma codificação em ordem fixa e prefixada por comprimento de `user_input`, `response` e `attested_by` (uma tag `1` seguida do valor prefixado por comprimento quando presente, `0` quando ausente). Prefixos de comprimento eliminam ambiguidades — `("ab","c")` e `("a","bc")` não podem colidir — e, como a atestação faz parte da forma canônica, um turno atestado e um não atestado com texto idêntico geram hashes diferentes.

Regras são tipos, não closures:

```rust
use arkhe_geometric_verifier::{VerifiableRecord, VerificationRule};

impl VerificationRule for NonEmptyResponse {
    fn check(&self, record: &dyn VerifiableRecord) -> Result<(), String> {
        if record.response().trim().is_empty() {
            Err("the response is empty".to_string())
        } else {
            Ok(())
        }
    }
}
```

`Err` carrega apenas o motivo; o verificador anexa o nome do próprio tipo da regra ao reportar `GeometricError::RuleRejected`, de modo que uma regra não pode se autonomear incorretamente e duas regras não precisam compartilhar um esquema de nomenclatura. As regras executam na ordem de registro e a primeira falha interrompe o fluxo em curto-circuito.

## Grafos

`TypedGraph<N, E>` é um contêiner sem política: nós e arestas na ordem de inserção, endereçados por posição (`node_count`, `edges`, `node(i)`). As regras que tornam um grafo *válido* residem nos módulos que conhecem o significado dos nós.

- `memory_graph::build_from_memory(memory, links)` — um nó por entrada armazenada na memória e uma aresta por vínculo `(working_key, episodic_key, weight)`. Os nós são identificados por `key_node_id`, o BLAKE3 da chave, de modo que a mesma chave alcançada por dois vínculos é um único nó. Um vínculo que cite uma chave ausente na memória falha a construção (`UnknownKey`); o grafo descreve o que está armazenado, não o que o chamador afirmou.
- `provenance_graph::build_from_chain(chain)` — um nó por registro de evidência (a contagem de nós iguala a contagem de registros; nenhum nó representa a sentinela de gênese) e uma aresta por par adjacente. A cadeia é verificada primeiro com `EvidenceChain::verify_chain` e o grafo construído passa então por `validate`, de modo que `Ok` significa exatamente o que `AgiCoordinator::provenance_graph` documenta: acíclico, com o `prev_hash` de cada nó concordando com o `hash` do predecessor. `validate` é público porque um grafo também pode chegar desserializado ou montado manualmente.

## Testes

```
cargo test -p arkhe-geometric-verifier
```

40 testes unitários, 6 testes de integração sobre a API pública, 7 doctests e 7 testes em `tests/arkhe_agi_contract.rs`, que compila exatamente o bloco de importações usado em `arkhe-agi/src/coordinator.rs:18-23` e espelha os pontos de chamada desse coordenador — validando que a API realmente atende ao consumidor, algo que `cargo check -p arkhe-agi` não consegue fazer (os cinco módulos internos ausentes naquele crate abortam o `rustc` antes da resolução de nomes).

## Dependências

`arkhe-core` (hashing, `AgentMemory`), `arkhe-evidence` (`EvidenceChain`), `serde`, `thiserror`, `tracing`. O hashing passa por `arkhe_core::hash::blake3_hash` em vez de uma dependência direta de `blake3`, garantindo uma única versão do hash em uso. `tokio` é apenas dependência de desenvolvimento — nada na biblioteca usa tipos do `tokio`.
