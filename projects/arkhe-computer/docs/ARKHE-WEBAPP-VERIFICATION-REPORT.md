# Relatório Final de Verificação do Webapp Arkhe (`ARKHE-WEBAPP-VERIFICATION-REPORT`)

Evidência executável de fechamento da Fase 5 (verificação automatizada e critérios `AC01–AC20`) e preparação da Fase 6 (deploy preview + smoke pós-deploy) do portal `arkhe.computer` (`projects/arkhe-computer`).

## 1. Critério de Conclusão e Portões Executáveis

Critério aplicado: `Specified & Implemented & Integrated & Tested & Observable`. Nenhum item é marcado como verificado com base apenas em build ou screenshot.

| Portão / Comando Real | Escopo Verificado | Resultado Esperado |
| :--- | :--- | :--- |
| `npm test` | Testes unitários, integração API, contratos de capacidade, guarda `URL.createObjectURL`, paridade Rust `180/180` e guarda de relatórios `AC01–AC20` | `PASS` (0 falhas) |
| `npm run slop:gate` | `check-css-tokens.mjs --slop-gate --strict --target .` (tokens `@arkhe/tokens`, contraste, zero `em_dashes`, zero `aria_prohibited_attr`) | `PASS` (`tell_score=0`, `hard_gates_failed=[]`) |
| `npm run check:types` | Verificação estrita TypeScript (`tsc --noEmit`) cobrindo `lib/contracts.d.ts`, `src/**` e `e2e/**` | `PASS` (0 erros) |
| `npm run build` | Compilação de produção Vite 6 (`dist/`) sem segredos embutidos | `PASS` |
| `npm run test:e2e:lint` | Determinismo Playwright (`tests/playwright-determinism.test.mjs`: zero `networkidle`, `waitForTimeout`, `test.skip`, `test.fixme`) | `PASS` |
| `npm run test:e2e` | Suíte Playwright hermética (`e2e/smoke.spec.ts`, `e2e/verify.spec.ts`, `e2e/functional-truth.spec.ts`, `tests/p2p-network-panel.spec.ts`) com `axe-core` WCAG 2.2 AA, CSP e zero requisições externas | `PASS` |
| `npm run check:lhci` | Lighthouse CI (`lighthouserc.json`): `LCP <= 2500ms`, `CLS <= 0.1`, `SEO >= 0.90`, `Accessibility >= 0.95` | `PASS` |
| `npm run smoke:post-deploy` | `node scripts/post-deploy-smoke.mjs --url <PREVIEW_URL>` validando `/api/usf`, `/api/governance`, `/api/lab` e `/api/status` em preview Vercel | `PASS` em deploy preview (`deploy-preview` job em `.github/workflows/arkhe-computer-ci.yml`) |

## 2. Matriz Completa de Critérios de Aceitação (`AC01–AC20`)

| Critério | Descrição Normativa | Comando Executável | Evidência / Teste Consumer-Failing | Status |
| :--- | :--- | :--- | :--- | :--- |
| **AC01** | Verdade funcional (`DisplayedCapability = AvailableCapability`, `I-01`) com estados canônicos e zero claims inventados | `npm test` + `npm run test:e2e` | `tests/arkhe-computer.integration.test.mjs` (registro de capacidades + `creator_solana_devnet` live vs offline) + `e2e/functional-truth.spec.ts` | `VERIFIED_IN_SCOPE` |
| **AC02** | Navegação global resolve 100% das 13 rotas públicas (`ROUTE_SEO_ENTRIES`) sem links quebrados | `npm run test:e2e` | `e2e/smoke.spec.ts` (auditoria das 13 rotas públicas + menu disclosure desktop/mobile) | `VERIFIED_IN_SCOPE` |
| **AC03** | Rota 404 real com `noindex, nofollow`, sem `canonical` e ações de recuperação | `npm run test:e2e` | `e2e/smoke.spec.ts` + `e2e/functional-truth.spec.ts` | `VERIFIED_IN_SCOPE` |
| **AC04** | Zero dados fabricados em produção (`I-02`) e autoridade de backend (`I-07`) com degradação fail-closed para `UNAVAILABLE` | `npm test` + `npm run test:e2e` | `e2e/functional-truth.spec.ts` (cenário `failAllApis: true` -> `Backend UNAVAILABLE`) | `VERIFIED_IN_SCOPE` |
| **AC05** | Arkhe Verify calcula BLAKE3-256 real no navegador com vetores oficiais e limite fail-closed de 50 MiB | `npm test` + `npm run test:e2e` | `tests/arkhe-verify.unit.test.mjs` + `tests/blake3-and-schema-validation.test.mjs` + `e2e/verify.spec.ts` | `VERIFIED_IN_SCOPE` |
| **AC06** | Comparação determinística `MATCH` / `MISMATCH` / `INVALID_EXPECTED` com feedback visível | `npm test` + `npm run test:e2e` | `tests/blake3-and-schema-validation.test.mjs` + `e2e/verify.spec.ts` | `VERIFIED_IN_SCOPE` |
| **AC07** | Separação explícita das 5 camadas criptográficas em `/verify`, mantendo C2PA e MMR explicitamente `UNAVAILABLE` | `npm test` + `npm run test:e2e` | `tests/arkhe-verify.unit.test.mjs` (`createVerifyReceipt`) + `e2e/verify.spec.ts` | `VERIFIED_IN_SCOPE` |
| **AC08** | Persistência verificável de recibos após reload (`I-03`) sem armazenamento de segredos | `npm test` + `npm run test:e2e` | `tests/arkhe-verify.unit.test.mjs` + `e2e/verify.spec.ts` (`arkhe.computer.verify.receipts.v1`) + `e2e/functional-truth.spec.ts` (`arkhe.creator.receipts.v1`) | `VERIFIED_IN_SCOPE` |
| **AC09** | Exportação JSON fail-closed centralizada em `src/lib/blob-download.ts` (`triggerJsonBlobDownload`), bloqueando `URL.createObjectURL(` direto | `npm test` + `npm run test:e2e` | `tests/arkhe-computer.integration.test.mjs` (guarda estrutural de repositório) + `tests/arkhe-verify.unit.test.mjs` | `VERIFIED_IN_SCOPE` |
| **AC10** | Verificação Solana Devnet somente leitura (`POST /api/verify`, `POST /api/rpc`) com fallback offline `verified: false` (`HOLD`) | `npm test` + `npm run test:e2e` | `tests/arkhe-computer.integration.test.mjs` + `e2e/functional-truth.spec.ts` | `VERIFIED_IN_SCOPE` |
| **AC11** | Arkhe Creator (`/creator`) promovido para `AVAILABLE` quando Devnet RPC está acessível e `UNAVAILABLE` (fail-closed) quando offline, sem custódia server-side | `npm test` + `npm run test:e2e` | `tests/arkhe-computer.integration.test.mjs` (`creator_solana_devnet` + `arkhe-creator`) + `e2e/smoke.spec.ts` + `e2e/functional-truth.spec.ts` | `VERIFIED_IN_SCOPE` |
| **AC12** | Fluxo completo `/creator` em Solana Devnet: revisão pré-assinatura, trava `disabled={signing}`, Memo v2 (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`) via `getLatestBlockhash` + `window.solana` + confirmação obrigatória em `POST /api/verify` + recibo `OperationID + Status + Evidence` | `npm test` + `npm run test:e2e` | `tests/arkhe-computer.integration.test.mjs` (contrato `CreatorPanel.tsx`) + `e2e/functional-truth.spec.ts` (fluxo hermético completo + reload + exportação + rejeição fail-closed) | `VERIFIED_IN_SCOPE` |
| **AC13** | Chain Workbench (`/chain`) operacional para os 6 tipos de artefato (`POST /api/chain-inspect` RFC 8785 JCS + SHA-256) com rejeição de digests placeholder e `Rattle M1-A` honesto (`UNKNOWN`) | `npm test` + `npm run test:e2e` | `tests/arkhe-computer.integration.test.mjs` + `e2e/smoke.spec.ts` | `VERIFIED_IN_SCOPE` |
| **AC14** | Painel USF P7 (`/usf`), Governance (`/governance`), Experiment Lab (`/lab`) e Browser Node (`/network`) com disciplina epistêmica `tau` e limites explícitos (`PROPOSED` para cluster, `UNAVAILABLE` para treino GPU, `P2P-AC07`) | `npm test` + `npm run test:e2e` | `tests/arkhe-computer.integration.test.mjs` + `e2e/smoke.spec.ts` + `tests/p2p-network-panel.spec.ts` | `VERIFIED_IN_SCOPE` |
| **AC15** | Validação de schema em runtime (`src/lib/api-schemas.ts`) sem falhas silenciosas (`I-09`) para JSON malformado, HTTP 4xx/5xx e payloads fora do contrato | `npm test` + `npm run check:types` | `tests/arkhe-verify.unit.test.mjs` + `tests/blake3-and-schema-validation.test.mjs` | `VERIFIED_IN_SCOPE` |
| **AC16** | Fronteiras de segurança: same-origin HTTP 403, CSP estrita (`default-src 'self'`, `script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`), 0 violações de CSP, 0 requisições externas e bloqueio de Mainnet (`UNAVAILABLE`) | `npm test` + `npm run test:e2e` | `tests/arkhe-computer.integration.test.mjs` + `e2e/smoke.spec.ts` + `e2e/functional-truth.spec.ts` | `VERIFIED_IN_SCOPE` |
| **AC17** | Responsividade sem overflow horizontal (`scrollWidth <= innerWidth`) em `360px`, `390px`, `768px`, `1280px` e `1920px` | `npm run test:e2e` | `e2e/smoke.spec.ts` + `e2e/functional-truth.spec.ts` | `VERIFIED_IN_SCOPE` |
| **AC18** | Acessibilidade WCAG 2.2 AA (`axe-core` com 0 violações nas 13 rotas, contraste `>= 4.5:1` em light e dark, navegação por teclado e guarda ARIA 1.2) | `npm test` + `npm run test:e2e` + `npm run check:lhci` | `tests/arkhe-computer.integration.test.mjs` (guarda ARIA) + `e2e/smoke.spec.ts` + `lighthouserc.json` | `VERIFIED_IN_SCOPE` |
| **AC19** | Portão anti-slop (`slop:gate --strict`), verificação de tipos, build de produção e determinismo Playwright (`test:e2e:lint`) | `npm run slop:gate` + `npm run check:types` + `npm run build` + `npm run test:e2e:lint` | `arkhe-ui/scripts/check-css-tokens.mjs` + `tests/playwright-determinism.test.mjs` | `VERIFIED_IN_SCOPE` |
| **AC20** | Paridade semântica Rust para TypeScript (`180/180` testes Rust em `arkhe-verify-wasm` `150` + `arkhe-ui/src-tauri` `30`) e prontidão de preview com `smoke:post-deploy` | `npm test` + `npm run smoke:post-deploy` | `docs/RUST-TEST-INVENTORY.json` + `tests/arkhe-verify.unit.test.mjs` + `scripts/post-deploy-smoke.mjs` | `VERIFIED_IN_SCOPE` |

## 3. Fronteiras Explicitamente Não Promovidas (Transparência Epistêmica)

| Capacidade | Status Declarado | Justificativa Normativa |
| :--- | :--- | :--- |
| Manifestos C2PA (`c2pa_manifest`) | `UNAVAILABLE` | Validação C2PA/OCSP completa não executada no browser serverless; declarada explicitamente como `UNAVAILABLE` em `/verify`. |
| Provas de inclusão MMR (`mmr_inclusion_proof`) | `UNAVAILABLE` | Verificação de prova MMR completa pertence aos kernels Rust/WASM (`LOCAL_BUILD`), declarada como `UNAVAILABLE` no portal web. |
| Escrita em Mainnet / Custódia de chaves (`mainnet-write-rpc`) | `UNAVAILABLE` | Bloqueado por política fail-closed: o portal aceita somente leitura em Solana Devnet em `POST /api/rpc`. |
| Execução de treino / GPU em `/lab` | `UNAVAILABLE` | Deploy stateless sem aceleradores; apenas auditoria determinística de contratos está `AVAILABLE`. |
| Execução em cluster externo em `/governance` | `PROPOSED` | Validação estrutural RFC 8785 JCS está `AVAILABLE`; execução remota em cluster permanece `PROPOSED`. |
| Portão empírico `Rattle M1-A` | `UNKNOWN` | Reportado explicitamente como `NOT_FROZEN` / `NOT_RUN` até execução empírica dedicada. |

## 4. Prontidão de Fase 6 (Deploy Preview e Smoke)

- **Workflow CI/CD:** `.github/workflows/arkhe-computer-ci.yml` executa o job `verify` (`npm test`, `npm run slop:gate`, `npm run check:types`, `npm run build`, `npm run test:e2e:lint`, `npm run test:e2e`, `npm run check:lhci`) antes de liberar `deploy-preview`.
- **Smoke pós-deploy:** `npm run smoke:post-deploy -- --url <PREVIEW_URL>` (`scripts/post-deploy-smoke.mjs`) valida `GET /api/usf`, `GET /api/governance`, `GET /api/lab` e `GET /api/status` em modo fail-closed.
- **Política de promoção:** Nenhuma promoção para produção ocorre automaticamente neste PR; a promoção exige aprovação explícita via `workflow_dispatch` com `deploy_target=production` no ambiente `arkhe-computer-production-g7`.
