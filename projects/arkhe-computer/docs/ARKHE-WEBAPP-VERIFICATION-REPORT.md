# Relatório Final de Verificação e Portão Anti-Slop (`ARKHE-WEBAPP-VERIFICATION-REPORT`)

Documento normativo de encerramento da **Fase 5 (Verificação)** e **Fase 6 (Preparação de Preview)** do portal `arkhe.computer` (`projects/arkhe-computer`), consolidando a matriz executável de critérios **AC01 a AC20**, os resultados reais dos portões automatizados, o teste de remoção de consumidor e as condições de promoção de deploy.

## 1. Matriz de Critérios de Aceitação (`AC01–AC20`)

> Critério de conclusão: `Specified & Implemented & Integrated & Tested & Observable`. Nenhum build isolado ou teste mockado sem verificação real é contado como concluído.

| ID | Critério de Verificação | Status Honesto | Evidência Executável (Comando / Arquivo de Teste) |
| :--- | :--- | :--- | :--- |
| **AC01** | Navegação global 100% funcional, links válidos e rota 404 real com recuperação para `/` | `VERIFIED_IN_SCOPE` | `npm run test:e2e` -> `e2e/functional-truth.spec.ts` (navegação `/`, `/status`, `/chain`, `/verify`, `/creator`, `/developers`, `/docs` e `/rota-inexistente-ac01` -> 404 -> `/`) e `e2e/smoke.spec.ts`. |
| **AC02** | Zero dados fabricados, zero contadores inventados e hidratação autoritativa de backend (`I-02`, `I-07`) | `VERIFIED_IN_SCOPE` | `npm test` + `npm run test:e2e` -> `e2e/functional-truth.spec.ts` ("degrada fail-closed para UNAVAILABLE sem exibir números estáticos quando o backend retorna erro"). |
| **AC03** | Registro de Capacidades com 6 estados canônicos (`AVAILABLE`, `LOCAL_BUILD`, `PROPOSED`, `UNAVAILABLE`, `DEGRADED`, `UNKNOWN`) consistente entre API e UI (`I-01`) | `VERIFIED_IN_SCOPE` | `npm test` -> `tests/arkhe-computer.integration.test.mjs` (`consumer-failing (I-01)`) e `e2e/functional-truth.spec.ts` (`/status` exibe `data-capability-surface`). |
| **AC04** | Arkhe Verify: hashing local BLAKE3-256 em chunks no navegador com vetores oficiais e limite fail-closed de 50 MiB (`I-05`) | `VERIFIED_IN_SCOPE` | `npm test` -> `tests/arkhe-verify.unit.test.mjs`, `tests/blake3-and-schema-validation.test.mjs` e `e2e/verify.spec.ts`. |
| **AC05** | Arkhe Verify: comparação determinística `MATCH`/`MISMATCH`, separação das 5 camadas criptográficas (`blake3_local`, `digest_comparison`, `solana_devnet_signature`, `c2pa_manifest`, `mmr_inclusion_proof`), recibo `ARK-VRF-*` persistente e exportação JSON | `VERIFIED_IN_SCOPE` | `npm test` -> `tests/arkhe-verify.unit.test.mjs` + `npm run test:e2e` -> `e2e/verify.spec.ts` (upload `"abc"`, `MATCH`, `MISMATCH`, exportação JSON e `page.reload()`). |
| **AC06** | Arkhe Creator (`/creator`): detecção passiva de `window.solana`, preparação pré-assinatura, prova off-chain `signMessage`, emissão de recibo verificável (`OperationID + Status + Evidence`, `I-10`), persistência não-secreta em `localStorage` e exportação JSON fail-closed via `triggerJsonBlobDownload` | `VERIFIED_IN_SCOPE` (off-chain `signMessage` + recibo `I-10`) / `PROPOSED` (envio on-chain fora do escopo stateless) | `npm test` -> `tests/arkhe-computer.integration.test.mjs` (guarda `CreatorPanel.tsx` + `triggerJsonBlobDownload`) e `npm run test:e2e` -> `e2e/functional-truth.spec.ts` (teste hermético com `window.solana` injetado: conexão, revisão, rejeição de assinatura, `signMessage`, exportação JSON e reload). Envio on-chain Solana registrado formalmente como `PROPOSED` / fora do escopo stateless do portal web. |
| **AC07** | Chain Workbench (`/chain` + `POST /api/chain-inspect`): validação estrita por `kind` (`genesis`, `anchor`, `bundle`, `status`, `packet`, `lease`), canonicalização RFC 8785 JCS e rejeição de `PLACEHOLDER_DIGEST` com HTTP 422 | `VERIFIED_IN_SCOPE` | `npm test` -> `tests/arkhe-computer.integration.test.mjs` (testes positivos/negativos e `PLACEHOLDER_DIGEST`) e `e2e/functional-truth.spec.ts`. |
| **AC08** | Painel USF P7 (`/usf` + `GET /api/usf`): contrato `UsfAcMatrixTelemetryV1`, `jcs_sha256`, TTL fail-closed, rejeição de digests placeholder e banner `FREEZE_GATE: NOT_AUTHORIZED` | `VERIFIED_IN_SCOPE` | `npm test` -> `tests/arkhe-computer.integration.test.mjs` (`validateUsfSignedArtifact` / `buildUsfView`) e `e2e/smoke.spec.ts`. |
| **AC09** | Governance Workbench (`/governance` + `GET/POST /api/governance`): validação determinística AACA / RED-ARKHE / L2 com RFC 8785 JCS e execução em cluster externo declarada `PROPOSED` | `VERIFIED_IN_SCOPE` | `npm test` -> `tests/arkhe-computer.integration.test.mjs` (`GET/POST /api/governance` e exportação `triggerJsonBlobDownload`). |
| **AC10** | Experiment Lab (`/lab` + `GET/POST /api/lab`): auditoria determinística ACAL/ASM/Foundry e treino/GPU explicitamente declarado `UNAVAILABLE` (`I-08`) | `VERIFIED_IN_SCOPE` | `npm test` -> `tests/arkhe-computer.integration.test.mjs` (`GET/POST /api/lab`). |
| **AC11** | Browser Node P6 (`/network`): identidade DID:key Ed25519 não-extraível (`extractable: false` em `IndexedDB`), relays autenticados e limitações permanentes `P2P-AC07` explícitas | `VERIFIED_IN_SCOPE` | `npm test` -> `tests/browser-p2p-client.test.ts` + `npm run test:e2e` -> `tests/p2p-network-panel.spec.ts`. |
| **AC12** | Developer Portal (`/developers`) e Docs (`/docs`): contratos reais servidos por `GET /api/spec`, limites de confiança e validação runtime de JSON malformado | `VERIFIED_IN_SCOPE` | `npm test` -> `tests/arkhe-computer.integration.test.mjs` + `npm run test:e2e` -> `e2e/functional-truth.spec.ts` (`ApiExplorer` rejeita `{invalido` com `role="alert"`). |
| **AC13** | Cobertura de fluxos negativos fail-closed (Base58 inválido, SHA-256 inválido, JSON malformado, payload oversized HTTP 413, método proibido HTTP 405, cross-origin HTTP 403, rejeição de `signMessage`, schema corrompido) (`I-04`, `I-06`, `I-09`) | `VERIFIED_IN_SCOPE` | `npm test` (`tests/arkhe-computer.integration.test.mjs`, `tests/arkhe-verify.unit.test.mjs`, `tests/blake3-and-schema-validation.test.mjs`) + `npm run test:e2e` (`e2e/functional-truth.spec.ts`, `e2e/verify.spec.ts`). |
| **AC14** | Exportação JSON fail-closed centralizada em `src/lib/blob-download.ts` (`triggerBlobDownload` / `triggerJsonBlobDownload`) sem chamadas diretas a `URL.createObjectURL(` fora do utilitário | `VERIFIED_IN_SCOPE` | `npm test` -> `tests/arkhe-verify.unit.test.mjs` e `tests/arkhe-computer.integration.test.mjs` (guarda estrutural de repositório + consumidores `ArkheVerifyWorkbench`, `DevnetVerifyForm`, `GovernanceWorkbench`, `ExperimentLabWorkbench`, `CreatorPanel`). |
| **AC15** | CSP Enforce estrito (`script-src 'self'`, `trusted-types 'none'`, sem `unsafe-eval`), cabeçalhos de segurança HTTP e zero violações de CSP em runtime | `VERIFIED_IN_SCOPE` | `npm test` -> validação de `vercel.json` e `POST /api/csp-report`; `npm run test:e2e` -> coletores `securitypolicyviolation` com `expect(cspViolations).toEqual([])` em todas as suítes. |
| **AC16** | Responsividade sem overflow horizontal em viewports mobile, tablet e desktop (`360px`, `768px`, `1280px`, `1920px`) | `VERIFIED_IN_SCOPE` | `npm run test:e2e` -> `e2e/functional-truth.spec.ts` ("preserva layout responsivo sem overflow horizontal em 360px, 768px, 1280px e 1920px"). |
| **AC17** | Acessibilidade WCAG 2.2 AA e conformidade ARIA 1.2 (incluindo bloqueio de `aria-prohibited-attr` e navegação por teclado) | `VERIFIED_IN_SCOPE` | `npm test` -> `consumer-failing (ARIA 1.2 / WCAG 2.2 AA)`; `npm run slop:gate` (`aria_prohibited_attr: 0`); `npm run test:e2e` -> auditoria `@axe-core/playwright` em `e2e/smoke.spec.ts`. |
| **AC18** | Portão anti-slop (`slop:gate --strict`), design tokens canônicos (`@arkhe/tokens`) e SEO on-page / PWA em `pt-BR` | `VERIFIED_IN_SCOPE` | `npm run slop:gate` (`status=PASS`, `tell_score=0`, `hard_gates_failed=[]`) e `npm test` (`checkHtmlApp` em `tests/arkhe-computer.integration.test.mjs`). |
| **AC19** | Paridade diferencial Rust->TS 100% (`177/177` testes Rust inventariados em `docs/RUST-TEST-INVENTORY.json`) e determinismo E2E sem `networkidle`/`waitForTimeout`/`test.skip`/`test.fixme` | `VERIFIED_IN_SCOPE` | `npm test` -> `tests/arkhe-verify.unit.test.mjs` (`177/177` Rust->TS) e `npm run test:e2e:lint` -> `tests/playwright-determinism.test.mjs`. |
| **AC20** | Higiene de build de produção, tipagem estrita (`tsc --noEmit`), zero segredos no bundle/storage e workflow CI acoplado com ações SHA-pinned e deploy `--prebuilt` | `VERIFIED_IN_SCOPE` | `npm run check:types`, `npm run build`, `npm test` (auditoria de `.github/workflows/arkhe-computer-ci.yml` e `vercel.json`) e inspeção de bundle sem serialização on-chain Solana. |

---

## 2. Evidência de Portões Técnicos Executados

Todos os portões locais obrigatórios da Fase 5 executados em `projects/arkhe-computer`:

| Portão | Comando Executado | Resultado |
| :--- | :--- | :--- |
| Unitários + Integração + Contratos | `npm test` | **PASS** (100% dos testes aprovados, incluindo guarda `consumer-failing` de `CreatorPanel.tsx` e relatórios `AC01–AC20`) |
| Portão Anti-Slop Estrito | `npm run slop:gate` | **PASS** (`modo=strict status=PASS tell_score=0 hard_gates_failed=[]`) |
| Verificação de Tipos | `npm run check:types` | **PASS** (`tsc --noEmit` sem erros) |
| Build de Produção | `npm run build` | **PASS** (`vite build` limpo, sem dependências de serialização on-chain Solana) |
| Determinismo Playwright | `npm run test:e2e:lint` | **PASS** (`0` violações de `networkidle`/`waitForTimeout`/`test.skip`/`test.fixme`) |
| E2E Hermético + WCAG + CSP | `npm run test:e2e` | **PASS** (todas as suítes `smoke.spec.ts`, `verify.spec.ts`, `functional-truth.spec.ts` e `p2p-network-panel.spec.ts` com zero violações de CSP e zero requisições externas) |

---

## 3. Matriz de Teste de Remoção de Consumidor (`I-11`)

| Módulo de Produção | Consumidor / Fluxo Real | Teste que Falha Imediatamente se Removido ou Enfraquecido |
| :--- | :--- | :--- |
| `src/components/CreatorPanel.tsx` | Rota `/creator` (conexão `window.solana`, `signMessage`, recibo `I-10`, `localStorage`, exportação JSON) | `tests/arkhe-computer.integration.test.mjs` (`consumer-failing: CreatorPanel ... triggerJsonBlobDownload`) e `e2e/functional-truth.spec.ts` (teste hermético `window.solana`) |
| `src/lib/blob-download.ts` | Exportação JSON em `CreatorPanel`, `ArkheVerifyWorkbench`, `DevnetVerifyForm`, `GovernanceWorkbench`, `ExperimentLabWorkbench` | `tests/arkhe-verify.unit.test.mjs` (`triggerBlobDownload e triggerJsonBlobDownload falham fechado`) e guarda global em `tests/arkhe-computer.integration.test.mjs` |
| `src/lib/blake3.ts` | Hashing local em chunks em `ArkheVerifyWorkbench.tsx` | `tests/arkhe-verify.unit.test.mjs` (paridade diferencial `hash.rs` <-> `blake3.ts`) e `e2e/verify.spec.ts` |
| `src/lib/verify-receipts.ts` | Persistência e separação das 5 camadas em `ArkheVerifyWorkbench.tsx` | `tests/arkhe-verify.unit.test.mjs` e `e2e/verify.spec.ts` |
| `src/lib/api-schemas.ts` | Parsing runtime fail-closed em `ApiExplorer`, `ArkheVerifyWorkbench`, `DevnetVerifyForm` | `tests/arkhe-verify.unit.test.mjs` (`runtime schema guards reject malformed JSON`) |
| `lib/ecosystem.js` | Registro de Capacidades, `/api/overview`, `/api/status`, `/api/chain-inspect`, `/api/usf` | `tests/arkhe-computer.integration.test.mjs` (`consumer-failing (I-01)`, `PLACEHOLDER_DIGEST`, contratos HTTP) |

---

## 4. Guarda de Deploy Preview e Promoção (Fase 6 / G7)

- O deploy automatizado via `.github/workflows/arkhe-computer-ci.yml` publica primeiro no ambiente **`arkhe-computer-preview`** (`--prebuilt` + `node scripts/post-deploy-smoke.mjs`) mediante rótulo `deploy-preview` ou `workflow_dispatch(preview)`.
- Promoção para produção (`arkhe-computer-production-g7`) exige disparo explícito autorizado em `main` após validação do preview contra `AC01–AC20`.
- O envio de transações on-chain em `/creator` permanece formalmente registrado como **`PROPOSED`** / fora do escopo stateless do portal web até decisão arquitetural dedicada.
