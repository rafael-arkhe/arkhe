# Integração AAVM: identidade, ciclo de vida, política e execução de agentes

**Nota de escopo:** este documento descreve o que `arkhe-agent-vm` efetivamente faz hoje — não uma arquitetura-alvo. Onde um documento anterior (uma especificação "Monorepo Completo") descrevia conceitos de AAVM que ainda não existem (`arkhe-cuda-guard`, `SectorLoop`/`SectorPolicy`, execução em nível de hardware com `seccomp`/`landlock`, políticas auto-modificáveis de agentes), eles estão intencionalmente ausentes aqui — consulte "Explicitamente fora de escopo" no final para entender por que cada item não aparece neste diagrama, e [ADR-0001](../decisions/ADR-0001-two-pqc-crates.md) para a única decisão arquitetural efetivamente tomada neste crate até agora.

## Mapa de componentes

```mermaid
flowchart TB
    subgraph identity["Identidade (existente, pré-sessão)"]
        GDID["arkhe-identity::Gdid"]
    end
    subgraph pqc["PQC (existente, esta sessão)"]
        PQC["arkhe-crypto-pqc::HybridKeyPair<br/>(fips204/fips203, ZeroizeOnDrop nativo)"]
    end
    subgraph evidence["Evidência (existente, esta sessão)"]
        EB["arkhe-web3-security::EvidenceBus<br/>(AuditEvidence: InvariantId + InvariantVerdict)"]
    end
    subgraph agi["Loop de agente (existente, pré-sessão)"]
        AGI["arkhe-agi::AgiCoordinator<br/>safety-check -> inference -> memory-write -> history-update"]
    end

    subgraph aavm["arkhe-agent-vm (esta sessão)"]
        MGR["AAVMManager"]
        LC["Lifecycle<br/>Creating -> Running -> Terminating -> Destroyed<br/>(qualquer não terminal -> SafeClosed -> Destroyed, FI-023)<br/>prazo opcional: u64, FI-055"]
        POL["AgentPolicy<br/>max_lifetime_secs, allowed_capabilities"]
        PV["PolicyVerifier<br/>implementa arkhe_core::SafetyVerifier"]
    end

    MGR -->|gera| PQC
    MGR -->|deriva Gdid do hash da chave pública| GDID
    MGR -->|emite GdidCertificate| GDID
    MGR -->|possui, compartilhado via Arc| LC
    MGR -->|possui, compartilhado via Arc| POL
    MGR -->|registra FI-A01,FI-A02,FI-A03,FI-A07,FI-A08| EB
    MGR -->|spawn_agent_session constrói| PV
    PV -->|lê em tempo real| LC
    PV -->|lê| POL
    PV -->|registra FI-A04| EB
    MGR -->|constrói, PV como SafetyVerifier| AGI
```

## Fluxo: `create_vm` → `spawn_agent_session` → `process` → `destroy_vm`

```mermaid
sequenceDiagram
    participant Caller
    participant Manager as AAVMManager
    participant PQC as arkhe-crypto-pqc
    participant GDID as arkhe-identity
    participant Bus as EvidenceBus
    participant PV as PolicyVerifier
    participant Coord as AgiCoordinator

    Caller->>Manager: create_vm(policy)
    Manager->>PQC: generate_hybrid_keypair()
    Manager->>GDID: Gdid::from_parts(hash(pubkey))
    Manager->>PQC: sign(CHALLENGE), verify(...)
    Manager->>Bus: store(FI-A01, verdict)
    Manager->>Bus: store(FI-A02, verdict)
    Note over PQC: chave secreta descartada aqui<br/>(ZeroizeOnDrop)
    Manager-->>Caller: AavmSummary { id, state: Running, ... }

    Caller->>Manager: spawn_agent_session(id, memory, inference, ...)
    Manager->>PV: new(policy, lifecycle, evidence_bus)
    Manager-->>Caller: AgiCoordinator<PolicyVerifier, M, I>

    Caller->>Coord: process("hello")
    Coord->>PV: verify("llm_inference", input)
    PV->>PV: verifica lifecycle == Running
    PV->>PV: verifica policy.allows("llm_inference")
    PV->>Bus: store(FI-A04, verdict)
    alt permitido
        PV-->>Coord: SafetyVerdict::Allowed
        Coord->>Coord: executa inferência, grava memória, atualiza histórico
        Coord-->>Caller: texto de resposta
    else rejeitado
        PV-->>Coord: SafetyVerdict::Rejected(reason)
        Coord-->>Caller: Err(PermissionDenied)
    end

    Caller->>Manager: destroy_vm(id)
    Manager->>Manager: lifecycle.begin_terminate(), .destroy()
    Manager->>Bus: store(FI-A03, verdict)
    Note over PV: O Arc<RwLock<Lifecycle>> de PV é o<br/>MESMO objeto que Manager acabou de alterar

    Caller->>Coord: process("ainda mantém o handle antigo")
    Coord->>PV: verify("llm_inference", input)
    PV->>PV: estado do ciclo de vida agora é Destroyed
    PV-->>Coord: SafetyVerdict::Rejected("not Running")
    Coord-->>Caller: Err(PermissionDenied)
```

As duas últimas interações representam a parte efetivamente testada de ponta a ponta (não apenas diagramada): `manager.rs::tests::destroying_the_vm_blocks_further_process_calls_on_an_already_spawned_session` instancia um `AgiCoordinator` real + `NullEngine`, executa `process()` uma vez com sucesso, destrói a VM e afirma que a próxima chamada `process()` no *mesmo* handle de coordenador falha — provando que o `Arc<RwLock<Lifecycle>>` compartilhado propaga a mudança de estado em vez de cada lado manter seu próprio snapshot.

## Invariantes registrados no `EvidenceBus`

| ID | Verificado em | Significado | Formalizado |
|---|---|---|---|
| FI-A01 | `create_vm` | A chave secreta da VM assina uma mensagem verificada por sua própria chave pública (auto-atestado) | Ainda não — somente Rust |
| FI-A02 | `create_vm` | `policy.max_lifetime_secs > 0` | Ainda não — somente Rust |
| FI-A03 | `destroy_vm` | O ciclo de vida transitou `Running -> Terminating -> Destroyed` sem erros | Sobrepõe-se à abordagem geral de grafo de transições em `arkhe-web3-security/proofs/lean/Web3Invariants/Reentrancy.lean`, sem prova separada para o grafo específico deste crate |
| FI-A04 | `PolicyVerifier::verify` (cada chamada `process()`) | Ação permitida somente se `policy.allows(action)` **e** `lifecycle == Running` | Sim — `crates/arkhe-agent-vm/proofs/lean/AgentVm/PolicyGate.lean`, **verificado por tipos** (`lake build`, 5/5 jobs, ver `docs/verification/lake-build-agent-vm-2026-07-11.txt`) |
| FI-A05 | `AAVMManager::snapshot` | Um snapshot capturado passa em sua própria checagem de integridade; um snapshot adulterado falha (dada injetividade do hash) | Sim — `crates/arkhe-agent-vm/proofs/lean/AgentVm/SnapshotIntegrity.lean`, **verificado por tipos**. Não prova propriedades do BLAKE3 em si — ver comentário do arquivo |
| FI-A07 | `create_vm`, `destroy_vm` (toda transição de `Lifecycle`) | Cada transição individual de estado (não apenas os resumos FI-A01–FI-A03) gera evidência | Ainda não — somente Rust |
| FI-A08 | `create_vm` | O `GdidCertificate` emitido (via `CapabilityBitmap` de `arkhe-identity`, vocabulário separado de `AgentPolicy`) é autoverificável | Ainda não — somente Rust |
| FI-A09 | `fault_vm` | Uma VM forçada a sair de `Running`/`Creating`/`Terminating` para `SafeClosed` (fail-closed, pulando `Terminating` intencionalmente) gera evidência, e seu `PolicyVerifier` rejeita chamadas futuras de `process()` | Ainda não — somente Rust |
| FI-A10 | `sweep_timed_out` (FI-055) | Toda VM `Running` cujo `Lifecycle.deadline` expirou passa por `fault_vm` e gera registro resumo próprio além de FI-A09 | Ainda não — somente Rust |

`FI-032` (`arkhe-agent-vm::plan::evaluate_plan`) está deliberadamente **fora** desta tabela — é uma função pura sobre `Plan`/`PlanKind`/`&Lifecycle`, sem escrita própria no `EvidenceBus`. Um chamador que deseje evidência do resultado de um plano registra-a da mesma forma que `arkhe-reasoning::PlanValidator` já espera dos chamadores (ver o README daquele crate): envolvendo a chamada e registrando o próprio `PlanOutcome`.

`FI-A06` não está listado: nenhuma definição de "RVM"/domínios de coerência estava disponível nesta base de código ou no contexto desta sessão para formalização.

## Explicitamente fora de escopo (e por quê)

- **Sandboxing em nível de SO / execução em hardware / `seccomp`/`landlock`** — ainda não existe isolamento de processos, limitação de recursos ou filtragem de syscalls neste workspace (`arkhe-tool-sandbox` não possui código-fonte; `arkhe-syscall-bridge` é uma tabela de mapeamento sem enforcement). `PolicyVerifier` é um portão em processo no nível do sistema de tipos — impede que uma chamada `process()` proibida inicie, não o que uma chamada permitida faz após o início da inferência. Construir sandboxing real é um projeto grande e crítico de segurança à parte, não uma adição incremental a este módulo.
- **`SectorLoop` / `SectorPolicy`** — todo o workspace `safe-core-monorepo` foi pesquisado por `SectorLoop`, `SectorPolicy` e `arkhe-sector`: zero ocorrências. Não há nada com que integrar ainda.
- **Domínios de coerência / "RVM" / reparticionamento controlado por prova** — nenhuma definição de "RVM" existe nesta base de código ou no contexto desta sessão; não foi tentado em vez de adivinhado.
- **Auto-evolução (agentes alterando sua própria política)** — trata-se de uma questão distinta de design (quanto um agente pode afrouxar suas próprias restrições e sob qual verificação) que exige uma discussão própria de escopo, não uma adição simultânea ao restante deste trabalho.
