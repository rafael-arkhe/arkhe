# Relatório Final de Refatoração do Webapp Arkhe (`ARKHE-WEBAPP-REFACTOR-REPORT`)

Documento de consolidação das Fases 0 a 6 da refatoração do portal web `arkhe.computer` (`projects/arkhe-computer` no repositório canônico `rafael-arkhe/arkhe`), registrando o estado final verificado, o fechamento dos invariantes `I-01` a `I-12`, o mapa de capacidades e os limites formais de escopo do portal stateless.

## 1. Resumo Executivo e Identidade do Deploy

| Campo | Valor Verificado |
| :--- | :--- |
| Repositório canônico | `rafael-arkhe/arkhe` |
| Diretório do webapp | `projects/arkhe-computer` |
| Contrato de baseline (G0–G2) | `projects/arkhe-computer/docs/ARKHE-WEBAPP-REFACTOR-CONTRACT-v1.0.md` |
| Projeto Vercel | `arkhe-computer` (`prj_yCgE6y6zkqJEaU3OR9q6yqjfV4P3`), deploy `--prebuilt` via GitHub Actions |
| Stack real | Vite 6 + React 19 + TypeScript 5.7 + `@arkhe/tokens` + `@noble/hashes` (BLAKE3 puro) + 12 funções serverless ESM em `api/*.js` |
| Workflow CI / Gates | `.github/workflows/arkhe-computer-ci.yml` (`npm test`, `slop:gate --strict`, `check:types`, `build`, `test:e2e:lint`, `test:e2e`, `check:lhci`) |
| Paridade Semântica Rust->TS (G2) | `100%` (`177/177` testes Rust inventariados em `docs/RUST-TEST-INVENTORY.json`) |

### 1.1 Declaração Formal de `NOT_APPLICABLE_IN_REPO`

Mantém-se formalmente registrado como **`NOT_APPLICABLE_IN_REPO`**:

- **Next.js** (App Router / Pages Router / SSR / ISR): o portal é uma SPA estática Vite 6 + React 19 com rewrite SPA em `vercel.json`.
- **Prisma** (`prisma/schema.prisma`, `@prisma/client`, migrações SQL): o portal opera de forma stateless no servidor, sem banco relacional acoplado.
- **Rotas `/api/v12/*`**: inexistentes; os contratos públicos reais são os 12 endpoints versionados em `projects/arkhe-computer/api/*.js`.

---

## 2. Fechamento dos Invariantes Obrigatórios (`I-01` a `I-12`)

| Invariante | Regra Normativa | Estado Final | Evidência Verificável no Código e Testes |
| :--- | :--- | :--- | :--- |
| **I-01** | Verdade funcional (`DisplayedCapability = AvailableCapability`) | `VERIFIED_IN_SCOPE` | `lib/ecosystem.js#buildCapabilityRegistry` (6 estados canônicos), `/status` e teste `consumer-failing (I-01)` em `tests/arkhe-computer.integration.test.mjs`. |
| **I-02** | Zero dados fabricados em produção | `VERIFIED_IN_SCOPE` | Hidratação autoritativa via `/api/overview`, `/api/status`, `/api/chain`, `/api/usf`; zero contadores inventados; varredura de marcadores de dívida = 0. |
| **I-03** | Persistência verificável sem segredos em `localStorage` | `VERIFIED_IN_SCOPE` | Recibos BLAKE3 (`arkhe.computer.verify.receipts.v1`), rascunho (`arkhe.creator.draft.v1`) e recibos off-chain Creator (`arkhe.creator.receipts.v1`) persistidos sem segredos; identidade P2P Ed25519 não-extraível restrita a `IndexedDB` (`extractable: false`). |
| **I-04** | Autorização e fronteira server-side fail-closed | `VERIFIED_IN_SCOPE` | Política same-origin (HTTP 403 cross-origin), restrição de métodos (HTTP 405), limites de tamanho (HTTP 413), rejeição de chaves proibidas (`__proto__`, `constructor`, `prototype`) e `/api/rpc` estritamente somente leitura. |
| **I-05** | Integridade criptográfica com vetores positivos e negativos | `VERIFIED_IN_SCOPE` | `@noble/hashes/blake3` (`src/lib/blake3.ts`) validado contra vetores oficiais e 177/177 paridade Rust->TS (`tests/arkhe-verify.unit.test.mjs`, `tests/blake3-and-schema-validation.test.mjs`); bloqueio de `PLACEHOLDER_DIGEST` em `/api/usf` e `/api/chain-inspect`. |
| **I-06** | Fail-closed (`Unknown \| Invalid \| MissingEvidence => NOT_VERIFIED`) | `VERIFIED_IN_SCOPE` | Degradação offline/erro para `UNAVAILABLE`/`DEGRADED`/`HOLD`, validação runtime em `src/lib/api-schemas.ts` e rejeição explícita em formulários (`/verify`, `/creator`, `/chain`, `/developers`). |
| **I-07** | Autoridade de backend | `VERIFIED_IN_SCOPE` | `src/data/snapshot.ts` nunca é promovido a estado vivo; falha de backend renderiza `Backend UNAVAILABLE` em `e2e/functional-truth.spec.ts`. |
| **I-08** | Zero capacidades de IA fictícias | `VERIFIED_IN_SCOPE` | `/lab` declara treino/GPU explicitamente como `UNAVAILABLE` no deploy stateless; `/governance` declara execução em cluster externo como `PROPOSED`. |
| **I-09** | Zero falhas silenciosas | `VERIFIED_IN_SCOPE` | Estados visíveis `role="alert"` e `role="status"` em todas as falhas de rede, validação, assinatura rejeitada e exportação JSON (`triggerJsonBlobDownload`). |
| **I-10** | Rastreabilidade (`OperationID + Status + Evidence`) | `VERIFIED_IN_SCOPE` | Recibos `ARK-VRF-*` em `ArkheVerifyWorkbench.tsx`, `operationId` em `POST /api/chain-inspect`, e recibos `ARK-CRT-*` (`SIGNED_OFFCHAIN_PRECHECK` + `evidence` Ed25519 + exportação JSON via `triggerJsonBlobDownload` + histórico `localStorage`) em `CreatorPanel.tsx`. |
| **I-11** | Requisito de consumidor real | `VERIFIED_IN_SCOPE` | Testes `consumer-failing` acoplam todos os módulos produtivos (`blob-download.ts`, `blake3.ts`, `verify-receipts.ts`, `api-schemas.ts`, `CreatorPanel.tsx`, `ecosystem.js`, `p2p-contract.ts`). |
| **I-12** | Preservação do baseline | `VERIFIED_IN_SCOPE` | 100% dos testes unitários, de integração, E2E e `slop:gate --strict` permanecem verdes sem regressão. |

---

## 3. Registro Formal de Escopo de `/creator` (Solana Devnet)

O fluxo `/creator` (`src/components/CreatorPanel.tsx`) foi consolidado com fronteira estrita e transparente:

- **Escopo implementado e verificado (`VERIFIED_IN_SCOPE`):**
  1. Detecção passiva de carteira Solana externa injetada (`window.solana`), sem simulação e sem custódia de chaves privadas.
  2. Preparação, validação fail-closed (título >= 3 chars e SHA-256 de 64 hex) e revisão explícita do payload canônico (`arkhe.creator.presign.v1`) com aviso de que Devnet não confere propriedade legal.
  3. Prova de assinatura criptográfica off-chain via `walletProvider.signMessage(...)`.
  4. Fechamento do invariante **I-10**: emissão de recibo verificável (`schema: "arkhe.creator.receipt.v1"`) contendo `operationId` (`ARK-CRT-*`), `status: "SIGNED_OFFCHAIN_PRECHECK"`, `onchainSubmission: "PROPOSED_OUT_OF_SCOPE"`, `legalOwnershipClaim: false` e `evidence` (chave pública assinante, título, digest SHA-256, nota, payload canônico e assinatura Ed25519 em hexadecimal).
  5. Persistência local não-secreta do histórico de recibos em `localStorage` (`arkhe.creator.receipts.v1`, validação fail-closed de schema na leitura) e exportação JSON determinística fail-closed via `triggerJsonBlobDownload` (`src/lib/blob-download.ts`).
- **Fora do escopo stateless do portal web (`PROPOSED`):**
  - A serialização, construção e envio de transações on-chain Solana (ex.: `@solana/web3.js`, instrução Memo/Anchor ou broadcast `sendTransaction`) permanecem formalmente registrados como **`PROPOSED`** e **fora do escopo stateless do portal web `arkhe.computer`**.
  - Decisão arquitetural intencional: evitar incorporação de serialização de transações on-chain Solana e dependências pesadas no bundle web, preservando `POST /api/rpc` estritamente somente leitura e o orçamento de performance/CSP do portal.

---

## 4. Matriz Funcional Final (Status Honesto)

| Feature ID | Rota | Componente(s) | Status Honesto | Registro de Capacidade | Observações / Limites |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FEAT-HOME-01` | `/` | `App.tsx`, `EcosystemPanel.tsx`, `VerificationPanel.tsx`, `ApiExplorer.tsx` | `VERIFIED_IN_SCOPE` | `AVAILABLE` | Hidratação ao vivo de `/api/overview` e `/api/status`; degrada fail-closed para `UNAVAILABLE`. |
| `FEAT-PLAT-02` | `/platform` | `App.tsx`, `EcosystemPanel.tsx` | `VERIFIED_IN_SCOPE` | `AVAILABLE` | Filtros por camada e repositório via `GET /api/architecture`. |
| `FEAT-SYS-03` | `/system` | `App.tsx`, `EcosystemPanel.tsx` | `VERIFIED_IN_SCOPE` | `LOCAL_BUILD` / `AVAILABLE` | Documenta compilação local Rust/WASM/Tauri/Lean 4 sem execução serverless. |
| `FEAT-CHAIN-04` | `/chain` | `App.tsx`, `VerificationPanel.tsx`, `ChainWorkbench.tsx` | `VERIFIED_IN_SCOPE` | `AVAILABLE` | Validação estrutural estrita RFC 8785 JCS para 6 tipos (`POST /api/chain-inspect`) e gates (`GET /api/chain`). |
| `FEAT-USF-05` | `/usf` | `UsfPanel.tsx` | `VERIFIED_IN_SCOPE` | `AVAILABLE` | Contrato `UsfAcMatrixTelemetryV1` + bloqueio de `PLACEHOLDER_DIGEST` + política `FREEZE_GATE: NOT_AUTHORIZED`. |
| `FEAT-LAB-06` | `/lab` | `ExperimentLabWorkbench.tsx` | `VERIFIED_IN_SCOPE` | `AVAILABLE` (auditoria) / `UNAVAILABLE` (treino/GPU) | Auditoria determinística ACAL/ASM/Foundry; execução GPU/treino declarada `UNAVAILABLE`. |
| `FEAT-VERIFY-07` | `/verify` | `ArkheVerifyWorkbench.tsx`, `DigestCopyButton.tsx`, `DevnetVerifyForm.tsx` | `VERIFIED_IN_SCOPE` | `AVAILABLE` (BLAKE3) / `DEGRADED` (RPC offline) / `UNAVAILABLE` (C2PA, MMR) | 5 camadas criptográficas separadas, recibo `ARK-VRF-*` persistente e exportável. |
| `FEAT-CREATOR-08` | `/creator` | `CreatorPanel.tsx` | `VERIFIED_IN_SCOPE` (pré-assinatura + `signMessage` + recibo `I-10`) / `PROPOSED` (envio on-chain) | `PROPOSED` (`UNAVAILABLE` se Devnet RPC offline) | Recibo `ARK-CRT-*` persistente e exportável via `triggerJsonBlobDownload`; envio on-chain formalmente `PROPOSED` / fora do escopo stateless. |
| `FEAT-DEV-09` | `/developers` | `App.tsx`, `ApiExplorer.tsx` | `VERIFIED_IN_SCOPE` | `AVAILABLE` | Validação runtime de JSON e tratamento fail-closed de payloads malformados. |
| `FEAT-DOCS-10` | `/docs` | `App.tsx`, `ApiExplorer.tsx` | `VERIFIED_IN_SCOPE` | `AVAILABLE` | Contratos públicos de API e limites de confiança sem claims fictícios. |
| `FEAT-STATUS-11` | `/status` | `App.tsx`, `VerificationPanel.tsx` | `VERIFIED_IN_SCOPE` | `AVAILABLE` / `DEGRADED` | Registro de Capacidades autoritativo servido por `GET /api/status`. |
| `FEAT-404-12` | `/*` | `App.tsx` | `VERIFIED_IN_SCOPE` | `AVAILABLE` | Página 404 real com `noindex, nofollow` e botão de recuperação para `/`. |
| `FEAT-CSP-13` | `POST /api/csp-report` | `vercel.json`, `api/csp-report.js` | `VERIFIED_IN_SCOPE` | `DEGRADED` (`structured_log_only`) | CSP Enforce com `trusted-types 'none'`, `script-src 'self'` e redação LGPD. |
| `FEAT-GOV-14` | `/governance` | `GovernanceWorkbench.tsx` | `VERIFIED_IN_SCOPE` (validação) / `PROPOSED` (execução em cluster) | `AVAILABLE` / `PROPOSED` | Validação estrutural AACA / RED-ARKHE / L2 com RFC 8785 JCS e exportação JSON. |
| `FEAT-NET-15` | `/network` | `src/app/network/page.tsx` | `VERIFIED_IN_SCOPE` | `AVAILABLE` (com limites `P2P-AC07`) | Identidade DID:key Ed25519 não-extraível (`IndexedDB`); limitações explícitas: `NO_LOCAL_TOR_DAEMON`, `NO_LOCAL_WIREGUARD`, `NO_DIRECT_TCP_LISTENING`. |
