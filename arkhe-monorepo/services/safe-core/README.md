# arkhe-safe-core

Colar de segurança executável para o ARKHE StateDaemon — um **watchdog gRPC** que converte o fluxo `WatchTickets` do daemon de recorrência em decisões de política `SetRegime`.

## Política

Cada ticket passa por `RecurrencyPolicy`, que calcula a métrica constitucional **vibe = broadcast × weak_closure** (Zheng et al., 2026, Tabela 2). Quando `vibe` cai abaixo do limiar, o watchdog emite uma `PolicyAction` e envia `SetRegime` (incluindo o colateral `DeepSleep`) de volta ao daemon.

## Runtime

O binário `safe_core` conecta todos os componentes:

- `run_watchdog_with_recorder` — laço principal de aplicação de política.
- `Fanout` → `TelemetrySink` (JSONL somente acréscimo, `safe-core-telemetry.jsonl`).
- `MetricsServer` (HTTP): `/api/v1/policy/metrics`, `/api/v1/policy/tickets`, `/healthz`.

### Configuração (variáveis de ambiente)

| Variável | Padrão | Finalidade |
|---|---|---|
| `RECURRENCY_GRPC_ADDR` | `http://127.0.0.1:50051` | endpoint do daemon de recorrência |
| `SAFE_CORE_TELEMETRY_PATH` | `safe-core-telemetry.jsonl` | log JSONL somente acréscimo |
| `SAFE_CORE_METRICS_ADDR` | `127.0.0.1:8080` | listener HTTP de métricas |

Constantes de runtime: `VIBE_THRESHOLD = 0.8`, `VIBE_WINDOW = 8`, `CLAMP_COOLDOWN = 12`.

> **Honestidade de escopo:** este é o *watchdog de aplicação*, não um "kernel de segurança comprovadamente infalível". Sua regra de decisão é pequena e testável em modo somente leitura; a formalização dessa regra é um item rastreado no núcleo Lean.

## Garantias

- `[lints.rust] unsafe_code = "deny"` — zero código `unsafe`.
- Ramos de observabilidade somente leitura: o watchdog apenas escreve decisões de política; os caminhos de métricas e telemetria nunca reinjetam estado.

## Licença

MIT OR Apache-2.0
