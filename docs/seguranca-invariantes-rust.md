# Invariantes de Segurança em Rust (Substituição dos Kernels C Aposentados)

Este documento registra a cobertura de invariantes de segurança fornecida pelos
componentes canônicos em Rust no repositório `rafael-arkhe/arkhe-chain`, em
substituição aos kernels C desconectados anteriormente mantidos na raiz de
`rafael-arkhe/arkhe` (`zeno_veto.c`, `observador_primordial.c`, `no_cloning.c`,
`likelihood_kernel.c`, `metatron_unitary_kernel.c`, `thermodynamics_kernel.c`,
`arpa_randcast.c`, `cluster_client.c`, `coherence.h` e `zeno_params.h`).

Todos os arquivos `.c` e `.h` aposentados permanecem preservados integralmente
na tag git anotada `archive/root-c-kernels-2026-12-13` em `rafael-arkhe/arkhe`.

## 1. Barreira de Isolamento (`arkhe-chain/barrier/arkhe-barrier`)

O crate `arkhe-barrier` impõe a fronteira separada de processo e isolamento de
efeitos em Rust, substituindo os antigos vetos locais sem integração de build:

- **Retenção por padrão (*fail-closed*)**: todo canal inicia em
  `Release::Held(HoldReason::Unmediated)` até que uma vinculação de política
  assinada e qualificada conceda acesso mediado via `admit_mediated`.
- **Isolamento de host e contêiner (`host_isolation`, `container`, `preempt`)**:
  valida políticas de Landlock, Firecracker, `cgroup`, inventário de montagens,
  egresso TCP/UDP/DNS e canários fora de montagem, cobrindo os 23 vetores de
  qualificação (`QUALIFICATION_VECTORS`) com janela máxima de validade de 24h
  (`MAX_QUALIFICATION_WINDOW_SECS = 86_400`).
- **Atestação criptográfica**: verificação Ed25519 e resumo selado de
  qualificação (`verify_sealed_qualification_digest`).

## 2. Plano de Segurança Dedicado (`arkhe-chain/orchestration/arkhe-safety-daemon`)

O daemon dedicado fora de processo `arkhe-safety-daemon` substitui as funções
de observação contínua e veto de emergência antes prototipadas em `zeno_veto.c`
e `observador_primordial.c`, impondo os invariantes de contenção `CG-1` a `CG-7`:

- **CG-1 (Isolamento de processo e núcleo de CPU)**: afinidade dedicada via
  `sched_setaffinity` / `isolcpus` (`src/affinity.rs`).
- **CG-2 (Limitação determinística pré-token)**: saturação determinística de
  torque, velocidade e limites de junta antes da emissão de comandos
  (`src/clamp.rs`).
- **CG-3 (Autenticação na fronteira do SO)**: verificação `SO_PEERCRED` em IPC
  rejeitando `disable_safety` originado do processo Arkhe com
  `REJECTED_AUTHORITY_VIOLATION` (`src/ipc.rs`).
- **CG-4 (Watchdog hierárquico em relógio monotônico)**: escalonamento de
  `10 ms / 500 ms / 2 s` sem E/S de SQLite no caminho crítico
  (`src/watchdog.rs`).
- **CG-5 (E-stop qualitativo em 4 estados)**: transições determinísticas
  `Nominal -> ActiveStop -> StablePosture -> DeEnergized`
  (`src/active_stop.rs`).
- **CG-6 (Parada ativa auditável)**: convergência para `StablePosture` em
  `<= 500 ms` com telemetria auditável.
- **CG-7 (Sobrevivência fora de processo)**: manutenção das garantias de
  segurança mesmo sob encerramento abrupto (`SIGKILL`) do processo principal.

## 3. Paridade Formal em Lean 4

Os parâmetros canônicos de `zeno_params.json` continuam sincronizados com o
módulo formal `lean-llm-agi/ZenoParams.lean` (validado em CI por
`tools/scripts/sync_zeno_params.py --check` e `tools/scripts/sync_params.py --check`).
