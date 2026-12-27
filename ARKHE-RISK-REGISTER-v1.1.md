# ARKHE-RISK-REGISTER-v1.1

Anexo H atualizado — ARKHE OS v1.2 + Camada de Orquestração Externa (ADR-009)
Selo: ARKHE-RISK-REGISTER-v1.1-2026-08-11

| ID | Risco | Probabilidade | Impacto | Mitigação | Owner | Critério de Resolução | Estado |
|---|---|---|---|---|---|---|---|
| R1 | Sandbox não fica pronto na Semana 18 | 0.65 (Alta) | Alto | Design paralelo na Semana 4; prototipagem precoce | Domínio C | Sandbox sem aprovação da suíte de isolamento em CI no fechamento da Semana 18 | Aberto |
| R2 | Verilator gate não é alcançável | 0.40 (Média) | Alto | Buffer de 2 semanas (Semanas 15–16); golden model validado previamente | Domínio B | Simulação Verilator falha em atingir 100% de paridade com o golden model até a Semana 16 | Aberto |
| R3 | PolyglotVerifier não atinge 75/100 | 0.60 (Alta) | Médio | Postergado para pós-Fase 3; não bloqueia integração | Domínio C | Score consolidado do PolyglotVerifier < 75/100 no benchmark de fechamento da Fase 3 | Aberto |
| R4 | Qiskit API breaking change | 0.35 (Média) | Médio | BOM pinado (qiskit==1.2.0, qiskit-aer==0.14.2) | Domínio A | Quebra de importação ou falha de teste em `qiskit`/`qiskit-aer` durante atualização de dependência até o fim da Fase 3 | Aberto |
| R5 | VE2602 timing closure a 100 MHz | 0.45 (Média) | Alto | Margem de DSP reservada (100 DSPs); fallback M=24,N=48 | Domínio B | Relatório Vivado registra WNS < 0 ns a 100 MHz no alvo VE2602 após síntese e place-and-route | Aberto |
| R6 | Domínio A (Python) quebra workspace Rust | 0.70 (Alta) | Médio | CI separado (rust-ci + python-ci); justfile unificado | DevOps | PR alterando apenas código Python do Domínio A causa falha de build ou teste no workspace Rust em CI | Aberto |
| R7 | Readout error do IBEX Q1 > 2.0% | 0.20 (Baixa) | Médio | Usar hipótese conservadora; validar em QPU real na Fase 5 | Domínio A | Taxa média de readout error medida > 2,0% na calibração oficial do IBEX Q1 na Fase 5 | Aberto |
| R8 | Detector de torção excede recursos VE2602 | 0.40 (Média) | Alto | Reserva de 100 DSPs + 2Mb BRAM; migração para VE2802 como plano B | Domínio B | Relatório pós-síntese excede 100% dos DSPs ou da BRAM disponíveis no VE2602 | Aberto |
| R9 | Adoção de workflow engine como runtime | 0.65 (Alta; se não documentado) | Alto | ADR-009 obrigatória; code review rejeita qualquer PR que injete Windmill/Activepieces no runtime dos domínios | Arquiteto | Merge em `main` introduz Windmill ou Activepieces no caminho crítico de execução de um domínio | Aberto |
| R10 | Latência p95 < 100ms violada por overhead de fila PostgreSQL | 0.60 (Alta) | Médio | Medir no Integration Spike (Semana 18); fallback: bypass Windmill para EvidencePacket críticos, usar gRPC direto | DevOps | Latência p95 >= 100 ms medida no Integration Spike (Semana 18) para `EvidencePacket` via fila PostgreSQL | Aberto |
| R11 | Windmill AGPLv3 + ARKHE MIT/Apache = incompatibilidade de licença em linking | 0.15 (Baixa) | Médio | Windmill executa como processo separado (webhook/gRPC), nunca como crate linkada; ADR-009 documenta boundary; aprovação Legal obrigatória antes de deploy | Legal/DevOps | Parecer jurídico negativo ou detecção de linking estático/dinâmico de artefato AGPLv3 antes do deploy de produção | Aberto |
| **R12** | **Privilege escalation via docker.sock no worker Windmill** | **0.35 (Média)** | **Alto** | **docker.sock removido do compose v1.1; se Docker-in-Docker for necessário no futuro, usar docker-socket-proxy (Tecnativa) com filtros de API read-only ou rootless Docker** | **DevOps** | **Montagem de `/var/run/docker.sock` detectada em manifesto compose/K8s ou incidente de escalonamento de privilégio no worker Windmill** | **Aberto** |
| **R13** | **Falha de reprodutibilidade por imagem Docker não pinada** | **0.60 (Alta)** | **Médio** | **Todas as imagens pinadas por digest SHA256 no docker-compose v1.1; BOM Docker versionado no repo; `cargo audit` análogo aplicado a imagens base via Trivy/Grype** | **DevOps** | **Imagem Docker sem digest `@sha256:` detectada em manifesto de produção ou divergência de build reproduzível em CI** | **Aberto** |

## Calibração Probabilística e Métrica de Resolução

- **Probabilidade numérica obrigatória:** cada linha `R*` deve declarar probabilidade calibrável `p ∈ [0.01, 0.99]` (ou equivalente em `%`, ex.: `65%`), acompanhada opcionalmente do rótulo verbal de referência entre parênteses (`0.65 (Alta)`). Rótulos exclusivamente verbais sem âncora numérica são rejeitados pelo validador `tools/scripts/check_risk_register_calibration.py`.
- **Critério de Resolução e Estado:** cada risco possui critério objetivo de verificação e estado canônico em `{Aberto, Ocorreu, Não ocorreu}`.
- **Brier Score:** para os `N` riscos resolvidos (`Ocorreu` ⇒ `y_i = 1`; `Não ocorreu` ⇒ `y_i = 0`), a calibração é medida por `BS = (1 / N) * Σ (p_i - y_i)^2` (menor é melhor; `0.00` indica calibração perfeita).

## Notas de Revisão v1.0 → v1.1

- **R11:** Probabilidade reduzida de "Média" para "Baixa" (`0.15`) após adoção da cláusula de processo separado no ADR-009 v1.1 e remoção de qualquer possibilidade de linking.
- **R12:** Adicionado. O docker-compose v1.0 montava `/var/run/docker.sock` no worker Windmill, criando vetor de privilege escalation. Removido na v1.1.
- **R13:** Adicionado. O docker-compose v1.0 usava tag `:main` mutável, violando o princípio de Reprodutibilidade do ARKHE v1.2. Corrigido na v1.1 com pinagem por digest SHA256.
