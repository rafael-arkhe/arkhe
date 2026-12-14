# arkhe-reasoning

FI-031 — planos de execução acíclicos: um plano cujo grafo de dependências de ações contenha um ciclo é rejeitado antes da execução, detectado pelo algoritmo de Kahn (ordenação topológica). FI-032 — `PlanKind` distingue planos limitados de planos persistentes. FI-037 — grafos causais: afirmações acíclicas *e* temporalmente consistentes da forma "o nó N foi causado pelo nó C"; veja abaixo.

## Status

17/17 testes aprovados. Verificado em: `../docs/verification/README.md` (executado a partir de `safe-core-monorepo/`).

## O que realmente existe aqui

- **`validator.rs`** — `Action { id, name, depends_on }`, `Plan { actions }`, `PlanValidator::validate(&self, plan: &Plan) -> Result<Vec<ActionId>, PlanError>`. Um plano é acíclico se, e somente se, o algoritmo de Kahn consegue processar todas as ações (isto é, a ordenação topológica retornada tem o mesmo comprimento que a entrada). `PlanError` distingue `Cyclic(Vec<ActionId>)` (os IDs de ação remanescentes não processáveis) de `UnknownDependency { action, missing_dependency }` (uma dependência que não nomeia nenhuma ação presente no plano). Puro, síncrono, sem efeitos colaterais — sem dependência de `EvidenceBus` ou runtime assíncrono, permitindo que o chamador conecte o registro de evidências e a execução real ao redor dele.
- **`plan_kind.rs`** (FI-032) — `PlanKind::{Execution, Service}`, um enum `Copy` simples sem referência a `arkhe-agent-vm::Lifecycle` ou `arkhe-health-check`, mantendo este crate livre de dependências. A avaliação real de resultado contra um `Lifecycle` ativo (baseada em prazo para `Execution` e em health-check para `Service`) vive em `arkhe-agent-vm::plan`, que depende deste crate — e não o contrário.
- **`causal_graph.rs`** (FI-037, novo — não havia definição prévia deste invariante na base de código; trata-se de uma interpretação proposta e explicitamente declarada, não de uma especificação recuperada) — `CausalNode { id, timestamp_secs, caused_by }`, `CausalGraph { nodes }`, `CausalGraphValidator::validate(&self, graph: &CausalGraph) -> Result<Vec<NodeId>, CausalError>`. Reutiliza a checagem de aciclicidade por algoritmo de Kahn de `validator.rs` (um grafo causal precisa ser acíclico — nada pode ser causa de si mesmo, mesmo transitivamente), mas adiciona uma verificação que planos FI-031 não têm base para fazer: cada nó carrega um timestamp real, de modo que `CausalGraphValidator` também rejeita qualquer causa alegada com timestamp *posterior* ao efeito supostamente produzido (`CausalError::EffectPrecedesCause`) — uma verificação que só faz sentido porque nós causais descrevem eventos já ocorridos, ao contrário das ações ainda não executadas de um plano. Deliberadamente genérico sobre `NodeId`/timestamps em vez de acoplado a um tipo específico de registro (`arkhe-rsi-core::IterationRecord`, `arkhe-evidence::EvidenceRecord`, ...) — o chamador mapeia seus próprios registros encadeados por hash para `CausalNode`s.

## Um bug real corrigido em relação a um rascunho anterior

Um esboço anterior deste validador usava `plan.dependencies.get(&id).unwrap_or(&vec![])` para consultar os dependentes de uma ação. Isso não compila: `&vec![]` empresta um `Vec` temporário descartado ao fim da instrução (`E0716`, "temporary value dropped while borrowed"). A implementação real constrói `dependents: HashMap<ActionId, Vec<ActionId>>` uma única vez, antecipadamente, e empresta desse armazenamento próprio via `.get()` — sem temporário envolvido. Confirmado com `cargo test -p arkhe-reasoning` compilando e passando os 7 testes unitários originais (cadeias lineares, ciclos diretos e longos, grafos diamante, planos vazios, rejeição de dependência desconhecida e autodependência como ciclo).

## O que explicitamente não está aqui

- **Sem execução de planos.** Este crate valida e ordena um plano; não executa nada.
- **Sem integração com `EvidenceBus`.** Um chamador que deseje registros de evidência FI-031 envolve `PlanValidator::validate` e registra o resultado `Ok`/`Err` por conta própria (seguindo o padrão `AuditEvidence { invariant_id, verdict }` usado no restante do workspace) — não embutido aqui para manter o crate testável sem puxar `arkhe-web3-security`/`tokio`.
