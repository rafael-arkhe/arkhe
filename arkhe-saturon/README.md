# arkhe-saturon

Orquestrador orientado a eventos para verificação de hipóteses físicas.

**Regra de design:** Rust orquestra; nunca faz a matemática. Equações extraídas de artigos do arXiv são transportadas como texto opaco e delegadas a um solver simbólico externo através de uma ponte isolada. O veredito do solver é dobrado de volta em um estado de redutor imutável.

```
  SaturonEvent ──▶ SaturonOrchestrator ──▶ ScriptRunner (external solver)
       ▲                   │                        │
       │                   ▼                        ▼
  (arXiv miner)      SaturonState.reduce      VERDICT:PASS / FAIL
                           │
                           ▼
                     SaturonCommand (to UI)
```

## Módulos

| Módulo | Responsabilidade |
|---|---|
| `types` | Dados simples de domínio: `Hypothesis`, `PhysicalVariable`, `VerificationResult`, status. |
| `event` | `SaturonEvent` (entrada) e `SaturonCommand` (saída). |
| `state` | `SaturonState` + `reduce(Action)` puro e determinístico. |
| `verify` | `build_check_script` / `parse_verdict` — formato do protocolo do solver. |
| `bridge` | Trait `ScriptRunner`; `SubprocessRunner` (real, isolado) + `MockRunner` (testes). |
| `orchestrator` | Laço assíncrono de consumidor único que integra tudo. |

## Isolamentos (`SubprocessRunner`)

1. **Limite de entrada** — scripts acima de `max_input_chars` (padrão 8 000) são rejeitados antes do spawn.
2. **Temporizador de encerramento** — uma execução que exceda `timeout` (padrão 180 s) é abortada e o processo filho é encerrado via `kill_on_drop`, sem deixar órfãos.
3. **Sem vazamento de stderr** — apenas stdout é retornado em caso de sucesso.

Exclusão mútua ("uma execução por vez") é estrutural: o orquestrador é um laço de consumidor único e nunca despacha dois scripts concorrentemente.

## Compilação e testes

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

24 testes (redutor de estado, análise de veredito, ponte de subprocesso incluindo temporizador de encerramento e falha de spawn, pipeline assíncrono completo). Apenas `tokio` + `async-trait`; nenhum solver externo é necessário para a suíte (`MockRunner`). Workspace independente.
