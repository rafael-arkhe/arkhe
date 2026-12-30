# Arkhe Computer (`projects/arkhe-computer`)

Portal web oficial e APIs serverless de [`https://arkhe.computer/`](https://arkhe.computer/), migrados para `rafael-arkhe/arkhe` em diretório dedicado e alinhados ao estado atual (`2026-12-28`) dos **5 repositórios conectados aos loops do ecossistema Arkhe**.

## Repositórios Conectados

1. `rafael-arkhe/arkhe` (`main` @ `fbd2d3dd`, PR #1151) — núcleo constitucional, provas formais Lean 4, `@arkhe/ui`, USF P7 e contenção C fail-closed.
2. `rafael-arkhe/arkhe-chain` (`main` @ `6e05b732`, PR #3530) — blockchain/consenso, AGIEVM, PQC (`SignatureVerifierRouter`/`PqStarkVerifierAdapter`), Checklist AGI Verificável 48/48 (`100%`, `O-06: VERIFIED`, `freeze_gate: AUTHORIZED`), Rattle M1-A (`NOT_FROZEN` / `NOT_RUN`) e gates Firecracker/Landlock.
3. `rafael-arkhe/arkhe-os` (`main` @ `950215e4`, PR #437) — substrato soberano de sistema operacional, contenção e runtime.
4. `rafael-arkhe/quadratic-agi` (`create-quadratic-agi-repo-10910192364603196741` @ `70770de2`, PR #900) — arquitetura Quadratic-AGI, cognição e avaliação formal/empírica.
5. `rafael-arkhe/rbb-arkhe` (`master` @ `e0ecc1cb`, PR #71) — integração Rede Blockchain Brasil (RBB), governança institucional e conformidade.

## Endpoints Serverless (`api/*.js`)

- `GET /api/overview` (`arkhe.overview.v2`, incluindo registro `capabilities`)
- `GET /api/architecture` (`?layer=`, `?repo=`, `?view=summary|full`)
- `GET /api/chain` (`?gate=logged|pending|partial|open|scaffold`, `?skipLive=true`)
- `GET /api/usf` (`arkhe.usf.v1`; `?gate=AC-01..AC-16`, `?status=PASS|FAIL|INCONCLUSIVE|NOT_RUN|BLOCKED|INVALID`, `?lab=LAB-01..LAB-25`)
- `GET /api/spec` (`Cache-Control: public, max-age=300, s-maxage=3600`)
- `GET /api/status` (`arkhe.status.v2`; `?skipLive=true`, fail-closed: retorna `status: "ok" | "degraded"` quando `devnetRpc.reachable === false` e publica o Registro de Capacidades `capabilities` com os 6 estados canônicos)
- `POST /api/chain-inspect` (`maxBytes: 65536`; `kind`: `genesis`, `anchor`, `bundle`, `status`, `packet`, `lease`)
- `GET / POST /api/governance` (`maxBytes: 65536`; catálogo `arkhe.governance-catalog.v1` e validação estrutural determinística fail-closed `arkhe.governance-inspect.v1` para `aaca_claim`, `red_arkhe_probe` P9–P12 e `model_promotion` L2 com RFC 8785 JCS)
- `GET / POST /api/lab` (`arkhe.lab.catalog.v1` / `arkhe.lab.audit.v1`; auditoria determinística fail-closed para `ablation_protocol`, `asm_trace` e `foundry_lineage` com digest RFC 8785 JCS, `maxBytes: 65536`)
- `GET / POST /api/verify` (Solana Devnet fail-closed; aceita query string ou corpo JSON, `maxBytes: 4096`)
- `POST /api/rpc` (JSON-RPC 2.0 somente leitura restrito à Solana Devnet, máximo 12 KB)
- `POST /api/csp-report` (coletor fail-closed de telemetria CSP/Trusted Types com redação LGPD, `maxBytes: 16384`, HTTP 204)

## Comandos Locais

```bash
cd projects/arkhe-computer
npm install
npm test
npm run slop:gate
npm run check:types
npm run build
npm run test:e2e:lint
npm run test:e2e
```

## Deploy na Vercel (Pré-Compilado via GitHub Actions)

O projeto Vercel `arkhe-computer` (`prj_yCgE6y6zkqJEaU3OR9q6yqjfV4P3`, **Root Directory** `projects/arkhe-computer`) usa exclusivamente o modelo **100% GitHub Actions (`vercel deploy --prebuilt`)**, com o deploy automático pelo webhook Git de todo o monorepo desabilitado via `"git": { "deploymentEnabled": false }` em `projects/arkhe-computer/vercel.json` (sem `ignoreCommand`, evitando configuração contraditória e o esgotamento da cota diária da Vercel em PRs que não alteram o portal).

As publicações pré-compiladas em `.github/workflows/arkhe-computer-ci.yml` executam `vercel build` + `vercel deploy --prebuilt` somente quando caminhos em `projects/arkhe-computer/**` mudam e todos os gates (`test`, `slop:gate`, `check:types`, `build`, `test:e2e:lint`, `test:e2e`, `check:lhci`) passam:

- **Preview (`deploy-preview`, G6)**: acionado em PRs do mesmo repositório marcados com a label `deploy-preview` (ou `workflow_dispatch` com `deploy_target=preview`), usando o ambiente protegido `arkhe-computer-preview`.
- **Produção (`deploy-production`, G7)**: acionado exclusivamente via `workflow_dispatch` com `deploy_target=production` na branch `main`, sob aprovação manual humana explícita (*Required reviewers*) no ambiente protegido `arkhe-computer-production-g7`.
- **Provisionamento obrigatório no GitHub (*Settings → Environments*)**:
  - `arkhe-computer-preview`: cadastrar os segredos `VERCEL_TOKEN`, `VERCEL_ORG_ID` e `VERCEL_PROJECT_ID` (e opcionalmente `VERCEL_AUTOMATION_BYPASS_SECRET` para previews protegidos).
  - `arkhe-computer-production-g7`: cadastrar os segredos `VERCEL_TOKEN`, `VERCEL_ORG_ID` e `VERCEL_PROJECT_ID` e ativar **Required reviewers** para impor o portão de aprovação humana **G7** antes da promoção para produção.
- **Smoke HTTP pós-deploy**: executa `npm run smoke:post-deploy -- --url <URL>` contra `/api/usf`, `/api/governance`, `/api/lab` e `/api/status`, falhando fechado se `/api/usf` retornar `passed_ac_gates > 0` sob `FAIL_CLOSED_EXPIRED`.

Para executar o smoke localmente contra uma URL publicada:

```bash
cd projects/arkhe-computer
npm run smoke:post-deploy -- --url https://arkhe-computer.vercel.app
```
