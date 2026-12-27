# ARKHE-RISK-REGISTER-v1.1

Anexo H atualizado — ARKHE OS v1.2 + Camada de Orquestração Externa (ADR-009)
Selo: ARKHE-RISK-REGISTER-v1.1-2026-08-11

| ID | Risco | Probabilidade | Impacto | Mitigação | Owner | Critério de Resolução | Estado |
|---|---|---|---|---|---|---|---|
| R1 | Sandbox não fica pronto na Semana 18 | 0.65 (Alta) | Alto | Design paralelo na Semana 4; prototipagem precoce | Domínio C | Ocorreu se a suíte de isolamento do sandbox não passar em CI até o fechamento da Semana 18 (milestone S18); Não ocorreu caso contrário | Aberto |
| R2 | Verilator gate não é alcançável | 0.45 (Média) | Alto | Buffer de 2 semanas (Semanas 15–16); golden model validado previamente | Domínio B | Ocorreu se o gate Verilator falhar em atingir 100% de paridade com o golden model ao final da Semana 16; Não ocorreu caso contrário | Aberto |
| R3 | PolyglotVerifier não atinge 75/100 | 0.70 (Alta) | Médio | Postergado para pós-Fase 3; não bloqueia integração | Domínio C | Ocorreu se a pontuação do PolyglotVerifier no benchmark da Fase 3 ficar < 75/100; Não ocorreu se >= 75/100 | Aberto |
| R4 | Qiskit API breaking change | 0.40 (Média) | Médio | BOM pinado (qiskit==1.2.0, qiskit-aer==0.14.2) | Domínio A | Ocorreu se atualização de Qiskit/qiskit-aer quebrar a suíte do Domínio A no ciclo das Fases 3–5; Não ocorreu se o BOM pinado passar sem quebra | Aberto |
| R5 | VE2602 timing closure a 100 MHz | 0.45 (Média) | Alto | Margem de DSP reservada (100 DSPs); fallback M=24,N=48 | Domínio B | Ocorreu se o build Vivado para VE2602 registrar WNS < 0 ns a 100 MHz no fechamento da Fase 3; Não ocorreu se WNS >= 0 ns | Aberto |
| R6 | Domínio A (Python) quebra workspace Rust | 0.60 (Alta) | Médio | CI separado (rust-ci + python-ci); justfile unificado | DevOps | Ocorreu se qualquer PR do Domínio A (Python) causar falha em `cargo test --workspace` na branch `main` durante o ciclo v1.2; Não ocorreu caso contrário | Aberto |
| R7 | Readout error do IBEX Q1 > 2.0% | 0.20 (Baixa) | Médio | Usar hipótese conservadora; validar em QPU real na Fase 5 | Domínio A | Ocorreu se a calibração medida em QPU real IBEX Q1 na Fase 5 apresentar readout error médio > 2.0%; Não ocorreu se <= 2.0% | Aberto |
| R8 | Detector de torção excede recursos VE2602 | 0.40 (Média) | Alto | Reserva de 100 DSPs + 2Mb BRAM; migração para VE2802 como plano B | Domínio B | Ocorreu se síntese/implementação do detector de torção exceder DSPs ou BRAM disponíveis no VE2602 exigindo migração para VE2802; Não ocorreu caso contrário | Aberto |
| R9 | Adoção de workflow engine como runtime | 0.65 (Alta; se não documentado) | Alto | ADR-009 obrigatória; code review rejeita qualquer PR que injete Windmill/Activepieces no runtime dos domínios | Arquiteto | Ocorreu se qualquer PR mesclado na `main` importar Windmill/Activepieces diretamente no runtime dos domínios violando ADR-009; Não ocorreu caso contrário | Aberto |
| R10 | Latência p95 < 100ms violada por overhead de fila PostgreSQL | 0.65 (Alta) | Médio | Medir no Integration Spike (Semana 18); fallback: bypass Windmill para EvidencePacket críticos, usar gRPC direto | DevOps | Ocorreu se o benchmark do Integration Spike (Semana 18) medir latência p95 >= 100 ms na fila PostgreSQL; Não ocorreu se p95 < 100 ms | Aberto |
| R11 | Windmill AGPLv3 + ARKHE MIT/Apache = incompatibilidade de licença em linking | 0.15 (Baixa) | Médio | Windmill executa como processo separado (webhook/gRPC), nunca como crate linkada; ADR-009 documenta boundary; aprovação Legal obrigatória antes de deploy | Legal/DevOps | Ocorreu se auditoria legal ou grafo de dependências detectar linking estático/dinâmico de componente AGPLv3 em artefato MIT/Apache antes do deploy; Não ocorreu caso contrário | Aberto |
| **R12** | **Privilege escalation via docker.sock no worker Windmill** | **0.40 (Média)** | **Alto** | **docker.sock removido do compose v1.1; se Docker-in-Docker for necessário no futuro, usar docker-socket-proxy (Tecnativa) com filtros de API read-only ou rootless Docker** | **DevOps** | **Ocorreu se revisão de compose/manifests ou auditoria de segurança detectar montagem de `/var/run/docker.sock` no worker Windmill em ambiente alvo; Não ocorreu caso contrário** | **Aberto** |
| **R13** | **Falha de reprodutibilidade por imagem Docker não pinada** | **0.65 (Alta)** | **Médio** | **Todas as imagens pinadas por digest SHA256 no docker-compose v1.1; BOM Docker versionado no repo; `cargo audit` análogo aplicado a imagens base via Trivy/Grype** | **DevOps** | **Ocorreu se verificação de compose/CI detectar imagem Docker sem digest SHA256 pinado ou falha de rebuild idempotente; Não ocorreu caso contrário** | **Aberto** |

## Política de Calibração Probabilística

- Cada risco (`R*`) deve declarar probabilidade numérica explícita `p ∈ [0.01, 0.99]` (ou equivalente percentual `1%`–`99%`), critério objetivo e verificável de resolução (`Critério de Resolução`) e estado (`Aberto` | `Ocorreu` | `Não ocorreu`).
- Rótulos exclusivamente verbais (`Alta`, `Média`, `Baixa`) sem âncora numérica são rejeitados em modo *fail-closed* por `tools/scripts/check_risk_register_calibration.py`.
- Quando houver riscos resolvidos (`Ocorreu` -> `y = 1`; `Não ocorreu` -> `y = 0`), a calibração é medida pelo **Brier Score**: `BS = (1 / N) * Σ (p_i - y_i)^2`.

## Notas de Revisão v1.0 → v1.1

- **R11:** Probabilidade reduzida de "Média" para "Baixa" após adoção da cláusula de processo separado no ADR-009 v1.1 e remoção de qualquer possibilidade de linking.
- **R12:** Adicionado. O docker-compose v1.0 montava `/var/run/docker.sock` no worker Windmill, criando vetor de privilege escalation. Removido na v1.1.
- **R13:** Adicionado. O docker-compose v1.0 usava tag `:main` mutável, violando o princípio de Reprodutibilidade do ARKHE v1.2. Corrigido na v1.1 com pinagem por digest SHA256.
