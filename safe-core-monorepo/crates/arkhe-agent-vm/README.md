# arkhe-agent-vm

Arkhe Agent VM (AAVM): identidades de agentes com ciclo de vida gerenciado e restritas por política, integrando crates já verificados em vez de reinventá-los:

- **`arkhe-identity`** — cada AAVM recebe um [`Gdid`] derivado de um hash BLAKE3 truncado de sua chave pública ML-DSA-65 (marcado com `Gdid::VERSION_ML_DSA_65`).
- **`arkhe-crypto-pqc`** — a identidade de cada AAVM é um par de chaves híbrido Ed25519 + ML-DSA-65 (veja [ADR-0001](../../docs/decisions/ADR-0001-two-pqc-crates.md): a zeroização nativa de chave secreta importa aqui, pois `create_vm` mantém brevemente material secreto ativo).
- **`arkhe-web3-security`** — criação, destruição e verificações por ação são registradas em seu `EvidenceBus` sob os IDs de invariante `FI-A01`–`FI-A08`.
- **`arkhe-agi`** — `AAVMManager::spawn_agent_session` envolve um `AgiCoordinator` real (verificação de segurança → chamada de inferência → escrita em memória → atualização de histórico) de modo que toda chamada `process()` seja filtrada pela `AgentPolicy` e pelo `LifecycleState` *ativos* da AAVM proprietária. Veja "Ambiente de execução" abaixo.

## Status

63/63 testes aprovados. Verificado em: `../docs/verification/README.md` (executado a partir de `safe-core-monorepo/`).

## Certificados de capacidade (FI-A08)

Cada AAVM também recebe um `arkhe_identity::GdidCertificate` — um sistema de capacidades **separado** de `AgentPolicy`, usando o `CapabilityBitmap` fixo de 4 flags de `arkhe-identity` (`CONSENSUS`/`INFERENCE`/`GOVERNANCE_VOTE`/`HUBBLE_RELAY`) em vez das strings livres de ação de `AgentPolicy`. É emitido e autoassinado em `create_vm` usando a subchave Ed25519 da própria VM, autoverificado imediatamente (FI-A08) e recuperável via `AAVMManager::capability_certificate(id)`. `capability_bitmap_from_policy` mapeia o subconjunto de strings em `AgentPolicy.allowed_capabilities` que possui flag correspondente em nível de GDID (ex.: `"llm_inference"` → `INFERENCE`) — todo o restante da política continua sendo imposto no nível de `PolicyVerifier`/FI-A04. São dois vocabulários distintos para dois escopos distintos, não um bug.

Adicionar isso exigiu uma mudança real no próprio `arkhe-identity`: `GdidCertificate::issue` existia apenas como auxiliar privado restrito a testes e foi promovido a `pub fn`.

## Ambiente de execução: sessões de agente filtradas por política

`spawn_agent_session` é o que torna uma AAVM um ambiente real de execução, e não apenas um registro de identidade/ciclo de vida. Este é o padrão exato usado em `manager.rs::tests::spawned_agent_session_processes_when_llm_inference_is_allowed`:

```rust
use std::sync::Arc;
use arkhe_agent_vm::{AAVMManager, AgentPolicy};
use arkhe_core::InMemoryAgentMemory;
use arkhe_inference::{ModelId, NullEngine}; // or a real backend: MistralRsEngine, etc.
use arkhe_web3_security::agents::EvidenceBus;

let manager = AAVMManager::new(Arc::new(EvidenceBus::new()));

// AgiCoordinator's SafetyVerifier check always asks about the fixed action
// "llm_inference" (see arkhe-agi/src/coordinator.rs) — the policy must
// allow exactly that string, or every process() call will be rejected.
let policy = AgentPolicy {
    max_lifetime_secs: 3600,
    allowed_capabilities: vec!["llm_inference".to_string()],
};
let vm = manager.create_vm(policy).await?; // FI-A01 + FI-A02 checked and recorded here

let coordinator = manager
    .spawn_agent_session(
        &vm.id,
        Arc::new(InMemoryAgentMemory::new()),
        Arc::new(NullEngine::new(ModelId::new("test", "null"))), // swap for a real InferenceEngine in production
        "session-1",
        "You are helpful.",
    )
    .await?;

let response = coordinator.process("hello").await?; // gated by FI-A04, see below

manager.destroy_vm(&vm.id).await?; // FI-A03 recorded; next process() call on `coordinator` now fails
```

Toda chamada `process()` passa por [`session::PolicyVerifier`], que implementa `arkhe_core::SafetyVerifier` — exatamente o gancho que `AgiCoordinator` já invoca antes de cada requisição de inferência. Ele impõe **FI-A04**: uma ação só é permitida se `AgentPolicy::allows(action)` for verdadeira *e* o `LifecycleState` da VM estiver em `Running`. Ambos são lidos ao vivo por meio de `Arc<RwLock<Lifecycle>>` / `Arc<AgentPolicy>` compartilhados — logo, `destroy_vm`/`sweep_expired` sobre uma VM após a criação de uma sessão bloqueia a *próxima* chamada `process()` dessa sessão, comprovado em `manager.rs::tests::destroying_the_vm_blocks_further_process_calls_on_an_already_spawned_session`.

**O que isto não é:** trata-se de imposição de política em processo e em nível de sistema de tipos — não de sandboxing em nível de sistema operacional. Nada neste workspace faz isolamento de processos, limitação de recursos ou filtragem de syscalls ainda (os antigos stubs `arkhe-tool-sandbox` e `arkhe-syscall-bridge` eram placeholders não funcionais e foram removidos). Um `PolicyVerifier` impede que uma chamada `process()` não autorizada *inicie*; não restringe o que uma chamada autorizada faz depois que a inferência começa.

FI-A04 está formalizado em `proofs/lean/AgentVm/PolicyGate.lean` e **verificado por tipos** — `lake build`, 5/5 jobs, código de saída 0 (`../docs/verification/lake-build-agent-vm-2026-07-11.txt`).

## Snapshots (FI-A05)

`AAVMManager::snapshot(id)` captura um registro verificável por hash do estado público atual de uma VM (`gdid`, `LifecycleState`, `AgentPolicy`, timestamp), registra o veredito de integridade no `EvidenceBus` e retorna um `AavmSnapshot`. O escopo é deliberadamente restrito: trata-se de um hash de estado, não de um checkpoint resumível de processo. `Snapshot::verify_integrity()` confirma que o snapshot não foi adulterado desde a captura. Formalizado em `proofs/lean/AgentVm/SnapshotIntegrity.lean` e verificado por tipos.

## Falha fechada (FI-023) e prazos de execução (FI-055)

`Lifecycle` recebeu um quinto estado, `SafeClosed`, e um campo opcional `deadline: Option<u64>` — ambos **aditivos**, preservando todos os testes existentes e ambas as provas Lean sem modificação.

- **`Lifecycle::fault()`** (FI-023) força transição para `SafeClosed` a partir de *qualquer* estado não terminal (`Creating`, `Running` ou `Terminating`), pulando deliberadamente `Terminating` (parada de emergência). `SafeClosed` só pode avançar para `Destroyed` e nunca volta a `Running`. `AAVMManager::fault_vm(id)` envolve isso e registra **FI-A09**; o `PolicyVerifier` de uma VM em falha rejeita todas as chamadas `process()` subsequentes (`faulted_vm_rejects_further_agent_actions`).
- **`Lifecycle::set_deadline`/`is_past_deadline`** (FI-055) adicionam um prazo absoluto opcional por timestamp. `AAVMManager::set_deadline(id, Some(t))` define o prazo; `AAVMManager::sweep_timed_out()` localiza toda VM `Running` cujo prazo expirou, invoca `fault_vm` em cada uma (registrando FI-A09) e registra um veredito resumo **FI-A10**. Uma VM sem prazo nunca expira (`no_deadline_set_never_times_out`).

`sweep_timed_out(&self)` mantém o design existente de mutabilidade interior via `&self` e `Arc<RwLock<..>>`, coerente com `create_vm`, `destroy_vm` e `sweep_expired`.

## Tipos de plano: execução vs. serviço (FI-032)

`plan.rs` distingue dois tipos de `arkhe_reasoning::Plan` (o enum `PlanKind` vive em `arkhe-reasoning`, sem dependências):

- **`PlanKind::Execution`** — deve terminar. `evaluate_plan` valida primeiro que o plano é acíclico (FI-031) e depois consulta `Lifecycle::is_past_deadline()` (FI-055): prazo excedido retorna `PlanOutcome::Failed(PlanFailure::DeadlineExceeded)`; caso contrário, `PlanOutcome::Done`.
- **`PlanKind::Service`** — persistente, sem imposição de prazo. `evaluate_plan` retorna `PlanOutcome::Running` após validação; `evaluate_service_health` é um invólucro fino sobre `arkhe_health_check::HealthChecker::readiness`.

Construir isso exigiu corrigir o próprio `arkhe-health-check` (adicionando `serde_json` ao `Cargo.toml` e removendo uma linha morta que exigia `Ord` em `HealthStatus`).

## O que cada módulo faz

- **`lifecycle.rs`** — máquina de estados real (`Creating -> Running -> Terminating -> Destroyed`) que *rejeita* transições inválidas com `Err(InvalidTransition)`.
- **`policy.rs`** — `AgentPolicy` com campos concretos (`max_lifetime_secs`, `allowed_capabilities`) e checagem real `is_expired()`.
- **`manager.rs`** — `AAVMManager::create_vm`/`destroy_vm`/`sweep_expired`. `sweep_expired` encerra qualquer AAVM que tenha ultrapassado `max_lifetime_secs`. **FI-A07** registra evidências para cada transição individual de `Lifecycle` (`Creating -> Running`, `Running -> Terminating`, `Terminating -> Destroyed`).

## Logging

`create_vm`/`destroy_vm`/`snapshot` e `PolicyVerifier::verify` emitem eventos `tracing` (`info` para eventos normais de ciclo de vida, `warn` para rejeições e falhas) na mesma fachada `tracing` usada pelo restante do workspace.

## Custódia de segredos

`AAVMManager` **não** retém a chave de assinatura de uma VM durante sua vida útil. Ela é gerada, usada uma única vez (para autoassinar um desafio fixo e verificá-lo — FI-A01) e descartada — zeroizada via `ZeroizeOnDrop` nativo de `arkhe-crypto-pqc` — antes do retorno de `create_vm`. Apenas a `HybridVerifyingKey` pública é mantida.
