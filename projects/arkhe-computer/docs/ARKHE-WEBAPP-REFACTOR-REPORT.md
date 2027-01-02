# Relatório Final de Refatoração do Webapp Arkhe (`ARKHE-WEBAPP-REFACTOR-REPORT`)

Relatório normativo consolidado das Fases 0 a 6 do portal `arkhe.computer` (`projects/arkhe-computer`, repositório `rafael-arkhe/arkhe`), registrando a promoção de `/creator` para `AVAILABLE` (com degradação fail-closed para `UNAVAILABLE` quando o RPC Solana Devnet estiver offline), o fechamento dos critérios `AC01–AC20` e a paridade semântica Rust para TypeScript (`180/180`).

## 1. Resumo Executivo e Métricas Finais

| Métrica | Valor Anterior | Valor Final Verificado | Evidência Executável |
| :--- | :--- | :--- | :--- |
| `arkhe-webapp-real-workflows-e2e-pct` | `83,33%` (`5/6`) | **`100%` (`6/6`)** | `npm run test:e2e` (`e2e/smoke.spec.ts`, `e2e/verify.spec.ts`, `e2e/functional-truth.spec.ts`) |
| `arkhe-webapp-ac-verified-pct` | `90%` (`18/20`) | **`100%` (`20/20`)** | `npm test`, `npm run slop:gate`, `npm run check:types`, `npm run build`, `npm run test:e2e:lint`, `npm run test:e2e`, `npm run check:lhci`, `npm run smoke:post-deploy` |
| `arkhe-webapp-rust-ts-parity-pct` | `100%` (`180/180`) | **`100%` (`180/180`)** | `docs/RUST-TEST-INVENTORY.json` (`150` em `arkhe-verify-wasm` + `30` em `arkhe-ui/src-tauri`) + `tests/arkhe-verify.unit.test.mjs` |
| Violações `slop:gate --strict` | `0` | **`0`** (`tell_score=0`) | `npm run slop:gate` |
| Violações WCAG 2.2 AA (`axe-core`) | `0` | **`0`** nas 13 rotas públicas | `npm run test:e2e` |

## 2. Escopo Real e Declaração de `NOT_APPLICABLE_IN_REPO`

- **Stack verificada:** Vite `^6.1.0` + React `^19.0.0` + TypeScript `^5.7.3` + `@arkhe/tokens` + `@noble/hashes` + 12 Vercel Serverless Functions ESM em `projects/arkhe-computer/api/*.js`.
- **Itens declarados `NOT_APPLICABLE_IN_REPO`:** Next.js (`next.config.*`, App Router), Prisma (`prisma/schema.prisma`) e rotas `/api/v12/*`, conforme `docs/ARKHE-WEBAPP-REFACTOR-CONTRACT-v1.0.md`.
- **Zero custódia server-side:** `POST /api/rpc` permanece estritamente somente leitura (permitindo `getLatestBlockhash`, `getHealth`, `getSignatureStatuses` e leituras correlatas exclusivamente em `devnet`). Toda assinatura e transmissão de transação em `/creator` ocorre exclusivamente na carteira externa do navegador (`window.solana`).

## 3. Matriz Funcional Honesta por Superfície

| Superfície | Rota | Estado de Capacidade | Status de Entrega | Fronteira Honesta / Limitações Explícitas |
| :--- | :--- | :--- | :--- | :--- |
| Home e Ecossistema | `/` | `AVAILABLE` | `VERIFIED_IN_SCOPE` | Hidratação autoritativa via `GET /api/overview` e `GET /api/status` (zero contadores fabricados; degrada para `UNAVAILABLE` se backend falhar). |
| Plataforma e Arquitetura | `/platform`, `/system` | `AVAILABLE` (`LOCAL_BUILD` para Lean/WASM/Tauri) | `VERIFIED_IN_SCOPE` | Compilação Lean 4, WASM e Tauri declarada explicitamente como `LOCAL_BUILD`. |
| Arkhe Verify (BLAKE3 local) | `/verify` | `AVAILABLE` | `VERIFIED_IN_SCOPE` | Hashing BLAKE3-256 puro no navegador até 50 MiB, comparação determinística, persistência em `localStorage` e exportação JSON via `triggerJsonBlobDownload`. |
| Arkhe Verify (Solana Devnet) | `/verify` | `AVAILABLE` (`DEGRADED` offline) | `VERIFIED_IN_SCOPE` | Somente leitura via `POST /api/verify` e `POST /api/rpc`. Degrada fail-closed para `verified: false` (`HOLD`). |
| Arkhe Verify (C2PA / MMR) | `/verify` | **`UNAVAILABLE`** | `NOT_IMPLEMENTED` (declarado honestamente) | Manifestos C2PA (`c2pa_manifest`) e provas de inclusão MMR (`mmr_inclusion_proof`) exibidos explicitamente como `UNAVAILABLE`, nunca colapsados em badge verde. |
| Arkhe Creator (Solana Devnet) | `/creator` | **`AVAILABLE`** (`UNAVAILABLE` quando Devnet RPC offline) | `VERIFIED_IN_SCOPE` | Fluxo ponta a ponta com revisão pré-assinatura, aviso legal de que Devnet não confere propriedade legal, `getLatestBlockhash` via `/api/rpc`, instrução Memo v2 (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`) via `window.solana.signAndSendTransaction` (ou fallback auditável `signMessage`), confirmação obrigatória via `POST /api/verify`, recibo `OperationID + Status + Evidence` persistido em `arkhe.creator.receipts.v1` e exportação JSON via `triggerJsonBlobDownload`. |
| Chain Workbench | `/chain` | `AVAILABLE` (`UNKNOWN` para Rattle M1-A) | `VERIFIED_IN_SCOPE` | Inspeção estrita de 6 tipos de artefato via `POST /api/chain-inspect` (RFC 8785 JCS + SHA-256) e gates em `GET /api/chain`. `Rattle M1-A` permanece `NOT_FROZEN` / `NOT_RUN` (`UNKNOWN`). |
| Painel USF P7 | `/usf` | `AVAILABLE` | `VERIFIED_IN_SCOPE` | Somente leitura fail-closed com `FREEZE_GATE: NOT_AUTHORIZED` e disciplina epistêmica `tau` sem promoção indevida. |
| Governance Workbench | `/governance` | `AVAILABLE` (validação) / `PROPOSED` (cluster) | `VERIFIED_IN_SCOPE` | Validação estrutural determinística RFC 8785 JCS operacional; execução em cluster externo declarada explicitamente como `PROPOSED`. |
| Experiment Lab | `/lab` | `AVAILABLE` (auditoria) / `UNAVAILABLE` (GPU) | `VERIFIED_IN_SCOPE` | Auditoria determinística ACAL/ASM/Foundry operacional; execução de treino/GPU declarada explicitamente como `UNAVAILABLE` no deploy stateless. |
| Browser Node P6 | `/network` | `AVAILABLE` | `VERIFIED_IN_SCOPE` | Identidade DID:key Ed25519 não-extraível em IndexedDB com limitações permanentes `P2P-AC07` (`NO_LOCAL_TOR_DAEMON`, `NO_LOCAL_WIREGUARD`, `NO_DIRECT_TCP_LISTENING`). |
| Developer Portal, Docs e Status | `/developers`, `/docs`, `/status` | `AVAILABLE` (`UNAVAILABLE` para Mainnet) | `VERIFIED_IN_SCOPE` | Escrita em Mainnet e custódia de chaves permanecem bloqueadas (`UNAVAILABLE`). |
| Recuperação 404 | `/*` | `AVAILABLE` | `VERIFIED_IN_SCOPE` | Aplica `noindex, nofollow`, omite `canonical` e oferece navegação de recuperação. |

## 4. Promoção de `/creator` (`PROPOSED` -> `AVAILABLE`)

1. **Registro de Capacidades (`lib/ecosystem.js`, `lib/contracts.d.ts`):** `creator_solana_devnet` e o item `arkhe-creator` agora refletem `AVAILABLE` quando `devnetRpc.reachable === true` e degradam fail-closed para `UNAVAILABLE` quando o RPC Solana Devnet estiver inacessível ou em `skipLive`.
2. **Fluxo `CreatorPanel.tsx` (`OperationID + Status + Evidence`):**
   - Preserva revisão pré-assinatura obrigatória, trava de formulário durante `signing` (`disabled={signing}`) e aviso explícito de que Solana Devnet não confere propriedade legal.
   - Monta de forma determinística a instrução Memo v2 (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`) após consultar `getLatestBlockhash` via `POST /api/rpc` (validado em runtime por `safeParseJsonResponse` + `validateRpcApiResponse`).
   - Assina e transmite exclusivamente pela carteira do navegador (`window.solana.signAndSendTransaction`, com fallback auditável `signMessage` que mantém `epistemicStatus: "HOLD"`).
   - Consulta obrigatoriamente `POST /api/verify` antes de emitir status `CONFIRMED_DEVNET`; qualquer falha de RPC, rejeição da carteira ou resposta não confirmada resulta em estado fail-closed (`UNCONFIRMED_HOLD` ou erro explícito).
   - Persiste recibos sem segredos em `localStorage` (`arkhe.creator.receipts.v1`) e delega a exportação JSON a `triggerJsonBlobDownload` (`src/lib/blob-download.ts`).

## 5. Resumo da Matriz `AC01–AC20`

Todos os 20 critérios de aceitação (`AC01` a `AC20`) estão mapeados em detalhe com comandos executáveis e evidências verificadas em [`docs/ARKHE-WEBAPP-VERIFICATION-REPORT.md`](./ARKHE-WEBAPP-VERIFICATION-REPORT.md):

- **AC01–AC05 (Verdade funcional, navegação, 404, zero mocks e capacidades):** `VERIFIED_IN_SCOPE` via `npm test` + `npm run test:e2e`.
- **AC06–AC10 (Arkhe Verify BLAKE3, recibos de 5 camadas, C2PA/MMR `UNAVAILABLE`, persistência e exportação segura):** `VERIFIED_IN_SCOPE` via `npm test` + `e2e/verify.spec.ts`.
- **AC11–AC13 (Arkhe Creator Solana Devnet não-custodial, Memo v2, `/api/verify`, persistência e `OperationID + Status + Evidence`):** `VERIFIED_IN_SCOPE` via `npm test` + `e2e/functional-truth.spec.ts` + `e2e/smoke.spec.ts`.
- **AC14–AC16 (Chain Workbench, USF P7, Governance/Lab/Network e validação de schema em runtime):** `VERIFIED_IN_SCOPE` via `npm test` + `e2e/smoke.spec.ts` + `tests/p2p-network-panel.spec.ts`.
- **AC17–AC20 (Segurança/CSP, responsividade 360px–1920px, WCAG 2.2 AA, Lighthouse CI, `slop:gate --strict`, paridade Rust `180/180` e `smoke:post-deploy`):** `VERIFIED_IN_SCOPE` via `npm run slop:gate`, `npm run check:types`, `npm run build`, `npm run test:e2e:lint`, `npm run test:e2e`, `npm run check:lhci` e `npm run smoke:post-deploy`.

## 6. Paridade Semântica Rust para TypeScript (`180/180`)

- Inventário único e verificável em `projects/arkhe-computer/docs/RUST-TEST-INVENTORY.json`: **180/180** testes Rust contabilizados (`150` em `safe-core-monorepo/crates/arkhe-verify-wasm` e `30` em `arkhe-ui/src-tauri`).
- Matriz normativa em `projects/arkhe-computer/docs/RUST-TS-SEMANTIC-PARITY-MATRIX.md` acoplada a teste consumer-failing em `tests/arkhe-verify.unit.test.mjs` que falha imediatamente se houver divergência de digest BLAKE3 ou novo `#[test]` Rust sem cobertura.
