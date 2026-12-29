# 🌌 ARKHE MANIFOLD 8.1 — INTEGRAÇÃO COMPLETA COM O PIPELINE DE DADOS

Ecossistema integrado: **Verbal Chemistry → Event Processor → ROQUO (HPC) → Glass5D (WORM eterno)**, com validação topológica via **Skyrmions** e orquestração pela **SQC Interface**.

```
┌───────────────────────────────────────────────┐
│                ARKHE VERBAL CHEMISTRY          │
│         PALAVRAS → QUÍMICA → ESTADOS DE SCHMIDT│
└───────────────────────┬───────────────────────┘
                        │
                        ▼
┌───────────────────────────────────────────────┐
│                EVENT PROCESSOR (FastAPI)       │
│           /verbal/analyze · /events · /metrics │
└───────────────────────┬───────────────────────┘
                        │
                        ▼
┌───────────────────────────────────────────────┐
│                ARKHE BRIDGE (8.1)              │
│   SKYRMIONS → ROQUO HPC → GLASS5D (WORM)      │
└───────────────────────────────────────────────┘
```

## Estrutura

```
manifold-8/
├── src/                      # núcleo Python (pacote)
│   ├── arkhe_bridge.py       # ponte ROQUO/Glass5D/SQC/Skyrmions
│   ├── config.py             # settings (env + simulação)
│   ├── logger.py             # logger estruturado
│   ├── metrics.py            # métricas Prometheus-ready
│   └── models.py             # Event/ProcessedEvent/EngramRecord
├── core/verbal_chemistry.py  # biologia quântica das palavras
├── verbal_events_processor.py
├── event-processor/          # serviço FastAPI + Dockerfile
├── simulators/               # roquo-sim, glass5d-sim, sqc-sim
├── prometheus.yml
├── tests/                    # testes de integração
├── scripts/first_engram.py   # engrama genesis
└── docker-compose.integrated.yml
```

## Execução local (modo simulação, sem container)

```bash
pip install -r requirements.txt

# Testes
python tests/test_arkhe_bridge.py

# Primeiro engrama → genesis_result.json
python scripts/first_engram.py
```

Quando `ROQUO_API_URL`/`GLASS5D_API_URL` não respondem, `SIMULATION_MODE=true` faz o bridge degradar graciosamente com respostas sintéticas — o fluxo completa ponta a ponta.

## Execução com Docker

```bash
docker compose -f docker-compose.integrated.yml up --build
```

| Serviço         | Endereço (loopback) |
|-----------------|---------------------|
| Event Processor | `127.0.0.1:8000`    |
| ROQUO sim       | `127.0.0.1:8081`    |
| Glass5D sim     | `127.0.0.1:8082`    |
| SQC sim         | `127.0.0.1:8083`    |

## Descontinuação de protótipos de visualização

Os artefatos exploratórios `dashboard/app.py` (com métricas estáticas/simuladas, `dashboard/Dockerfile.streamlit`, `dashboard/requirements.txt`) e `grafana/dashboards/arkhe-manifold.json` (JSON sem painéis no nível raiz de provisionamento e sem serviço Grafana ativo no Compose) foram descontinuados e removidos após auditoria via `git grep` confirmar ausência de consumidores ativos em CI/Docker/Compose e ausência de testes. A camada de visualização com fonte real e testes permanece concentrada nas superfícies canônicas de `rafael-arkhe/arkhe-chain` (`catedral-os/dash_app.py` e `arkhe-rf/dashboard.py`).

## Testes de integração

`tests/test_arkhe_bridge.py` cobre: inicialização, health check, validação topológica, submissão de job no ROQUO, escrita/leitura no Glass5D, processamento de engrama, integração com verbal chemistry, rastreamento de status e reset de sessão.