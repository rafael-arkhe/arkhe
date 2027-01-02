# Contrato de Refatoração e Fechamento dos Portões G0-G2 (`ARKHE-WEBAPP-REFACTOR-CONTRACT-v1.0`)

Documento normativo de baseline, inventário funcional, mapa de dependências, contrato de capacidades e fechamento formal dos portões **G0**, **G1** e **G2** do portal web `arkhe.computer` (`projects/arkhe-computer`).

## 1. Identidade de Workspace e Stack Real (Portão G0)

| Campo | Valor Verificado no Repositório |
| :--- | :--- |
| Repositório canônico | `rafael-arkhe/arkhe` |
| Diretório do webapp | `projects/arkhe-computer` |
| Branch de baseline | `main` |
| Commit de baseline | `bcbb0447c32b16cf5631a5b29b220413b823d3c6` (`bcbb0447`) |
| Commit de referência dos links de origem | `96b9ee92` |
| Projeto Vercel | `arkhe-computer` (`prj_yCgE6y6zkqJEaU3OR9q6yqjfV4P3`), Root Directory `projects/arkhe-computer` |
| Stack de frontend | Vite `^6.1.0` + React `^19.0.0` + React DOM `^19.0.0` + TypeScript `^5.7.3` |
| Tokens e design system | `@arkhe/tokens` (`file:../../arkhe-ui/vendor/arkhe-tokens-0.1.0.tgz`) |
| Criptografia no navegador | `@noble/hashes` (`^2.5.1`) para BLAKE3 puro em `src/lib/blake3.ts` |
| Backend serverless | Vercel Serverless Functions em `projects/arkhe-computer/api/*.js` (12 endpoints ESM, `maxDuration: 30`) |
| Persistência | Stateless no servidor; `localStorage` no cliente para histórico de recibos (`arkhe.verify.receipts.v1`), sem segredos |
| Suíte de testes e portões CI | Node.js `node --test` (unitários + integração), Playwright (`@playwright/test` + `@axe-core/playwright`), `@lhci/cli`, `tsc --noEmit`, `slop:gate --strict` |
| Workflow CI | `.github/workflows/arkhe-computer-ci.yml` |

### 1.1 Declaração Formal de `NOT_APPLICABLE_IN_REPO`

Após auditoria do repositório `rafael-arkhe/arkhe` e dos cinco repositórios conectados da organização `rafael-arkhe` (`arkhe`, `arkhe-chain`, `arkhe-os`, `quadratic-agi`, `rbb-arkhe`), declara-se formalmente **`NOT_APPLICABLE_IN_REPO`** para os seguintes itens ausentes na organização:

| Item Avaliado | Disposição Formal | Evidência no Repositório |
| :--- | :--- | :--- |
| **Next.js** (`next.config.*`, App Router, Pages Router, SSR/ISR) | `NOT_APPLICABLE_IN_REPO` | Ausente em `projects/arkhe-computer/package.json` e no repositório; o portal utiliza SPA estática Vite 6 + React 19 com rewrite em `projects/arkhe-computer/vercel.json`. |
| **Prisma** (`prisma/schema.prisma`, `@prisma/client`, migrações SQL) | `NOT_APPLICABLE_IN_REPO` | Ausente na organização `rafael-arkhe`; o portal opera em modo stateless sem banco relacional acoplado. |
| **Rotas `/api/v12/*`** | `NOT_APPLICABLE_IN_REPO` | Inexistentes no repositório; os contratos serverless reais são `api/*.js` versionados em `v1`/`v2` (`arkhe.*.v2`, `arkhe.usf.v1`, `arkhe.lab.*.v1`). |

### 1.2 Varredura de Marcadores de Dívida (Fase 0)

Varredura em `projects/arkhe-computer/src/`, `projects/arkhe-computer/api/` e `projects/arkhe-computer/lib/` para `TODO`, `FIXME`, `PLACEHOLDER`, `MOCK`, `STUB`, `DEMO`, `HARDCODED`, `COMING SOON` e `NOT IMPLEMENTED`: **0 ocorrências**.

---

## 2. Inventário de Funcionalidades (`ARKHE-WEBAPP-FUNCTIONALITY-INVENTORY`)

| Feature ID | Route | UI component | Backend dependency | Persistence | Consumer | Current status | Evidence | Required action |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `FEAT-HOME-01` | `/` | `App.tsx`, `EcosystemPanel.tsx`, `VerificationPanel.tsx`, `ApiExplorer.tsx` | `GET /api/overview`, `GET /api/chain`, `GET /api/status` | Nenhuma (hidratação ao vivo fail-closed) | Visitante / operador | `AVAILABLE` | `tests/arkhe-computer.integration.test.mjs`, `e2e/smoke.spec.ts` | `Preserve` |
| `FEAT-PLAT-02` | `/platform` | `App.tsx`, `EcosystemPanel.tsx` | `GET /api/architecture?view=full` | Nenhuma | Arquiteto / auditor | `AVAILABLE` | `api/architecture.js`, `tests/arkhe-computer.integration.test.mjs` | `Preserve` |
| `FEAT-SYS-03` | `/system` | `App.tsx`, `EcosystemPanel.tsx` | `GET /api/architecture?view=full` | Nenhuma | Engenheiro de sistemas | `AVAILABLE` | `api/architecture.js`, `e2e/smoke.spec.ts` | `Preserve` |
| `FEAT-CHAIN-04` | `/chain` | `App.tsx`, `VerificationPanel.tsx`, `ChainWorkbench.tsx` | `GET /api/chain`, `GET /api/status`, `POST /api/chain-inspect` | Nenhuma | Auditor `arkhe-chain` | `AVAILABLE` (gates, API e UI interativa dedicada em `/chain`) | `api/chain.js`, `api/chain-inspect.js`, `tests/arkhe-computer.integration.test.mjs` | `Preserve` |
| `FEAT-USF-05` | `/usf` | `UsfPanel.tsx` | `GET /api/usf` | Parâmetros de filtro na URL (`parseUsfUrlFilters`) | Auditor USF P7 | `AVAILABLE` | `api/usf.js`, `tests/arkhe-computer.integration.test.mjs`, `e2e/smoke.spec.ts` | `Preserve` |
| `FEAT-LAB-06` | `/lab` | `ExperimentLabWorkbench.tsx` | `GET /api/lab`, `POST /api/lab` | Nenhuma (stateless com digest RFC 8785 JCS) | Pesquisador / auditor ACAL e ASM | `AVAILABLE` (auditoria determinística; treino/GPU `UNAVAILABLE`) | `api/lab.js`, `tests/arkhe-computer.integration.test.mjs` | `Preserve` |
| `FEAT-VERIFY-07` | `/verify` | `ArkheVerifyWorkbench.tsx`, `DigestCopyButton.tsx`, `DevnetVerifyForm.tsx`, `ApiExplorer.tsx` | BLAKE3 local (`src/lib/blake3.ts`), `GET/POST /api/verify`, `POST /api/rpc`, `GET /api/status` | `localStorage` (`arkhe.verify.receipts.v1`) + exportação JSON fail-closed (`blob-download.ts`) | Verificador de artefatos e recibos | `AVAILABLE` (BLAKE3 local) / `DEGRADED` quando Devnet RPC offline / `UNAVAILABLE` (C2PA, MMR) | `tests/arkhe-verify.unit.test.mjs`, `tests/blake3-and-schema-validation.test.mjs`, `e2e/verify.spec.ts` | `Preserve` |
| `FEAT-CREATOR-08` | `/creator` | `CreatorPanel.tsx` | `GET /api/status`, `POST /api/rpc`, `POST /api/verify`, carteira externa Solana no navegador | `localStorage` (`arkhe.creator.receipts.v1`, sem segredos e sem custódia server-side) | Criador em Solana Devnet | `AVAILABLE` (`UNAVAILABLE` quando Devnet RPC offline) | `src/components/CreatorPanel.tsx`, `lib/ecosystem.js`, `tests/arkhe-computer.integration.test.mjs` | `Preserve` |
| `FEAT-DEV-09` | `/developers` | `App.tsx`, `ApiExplorer.tsx` | `GET /api/overview`, `GET /api/spec`, `api/*.js` | Nenhuma | Desenvolvedor integrador | `AVAILABLE` | `api/spec.js`, `src/lib/api-schemas.ts`, `tests/arkhe-verify.unit.test.mjs` | `Preserve` |
| `FEAT-DOCS-10` | `/docs` | `App.tsx`, `ApiExplorer.tsx` | `GET /api/overview`, `GET /api/spec` | Nenhuma | Leitor técnico / auditor | `AVAILABLE` | `src/route-seo.ts`, `tests/arkhe-computer.integration.test.mjs` | `Preserve` |
| `FEAT-STATUS-11` | `/status` | `App.tsx`, `VerificationPanel.tsx` | `GET /api/status`, `GET /api/chain` | Nenhuma | Operador SRE | `AVAILABLE` (ou `DEGRADED` quando Devnet RPC inacessível) | `api/status.js`, `tests/arkhe-computer.integration.test.mjs` | `Preserve` |
| `FEAT-404-12` | `/*` (desconhecida) | `App.tsx` (tela 404 com `noindex, nofollow`) | Nenhum | Nenhuma | Navegação de recuperação | `AVAILABLE` | `src/route-seo.ts`, `tests/arkhe-computer.integration.test.mjs`, `e2e/functional-truth.spec.ts` | `Preserve` |
| `FEAT-CSP-13` | `POST /api/csp-report` | Cabeçalhos CSP em `vercel.json` | `POST /api/csp-report` | Nenhuma (telemetria redigida LGPD, HTTP 204) | Navegador / segurança | `AVAILABLE` | `api/csp-report.js`, `tests/arkhe-computer.integration.test.mjs` | `Preserve` |
| `FEAT-GOV-14` | `/governance` | `GovernanceWorkbench.tsx` | `GET /api/governance`, `POST /api/governance` | Nenhuma (stateless com digest RFC 8785 JCS) | Auditor de governança AACA / RED-ARKHE / L2 | `AVAILABLE` (validação estrutural determinística; execução em cluster externo `PROPOSED`) | `api/governance.js`, `tests/arkhe-computer.integration.test.mjs` | `Preserve` |
| `FEAT-NET-15` | `/network` | `src/app/network/page.tsx` | Nenhuma (Browser Node P6 com WebCrypto Ed25519 não-extraível e relays P2 autenticados) | `IndexedDB` local apenas para identidade Ed25519 não-extraível (zero `localStorage`) | Operador de rede / nó navegador P6 | `AVAILABLE` (identidade Ed25519 não-extraível + limitações `P2P-AC07`: `NO_LOCAL_TOR_DAEMON`, `NO_LOCAL_WIREGUARD`, `NO_DIRECT_TCP_LISTENING`) | `src/lib/p2p-contract.ts`, `src/lib/browser-p2p-client.ts`, `tests/arkhe-computer.integration.test.mjs`, `tests/p2p-network-panel.spec.ts` | `Preserve` |

---

## 3. Mapa de Dependências (`ARKHE-WEBAPP-DEPENDENCY-MAP`)

```text
Routes (App.tsx + vercel.json rewrite + src/route-seo.ts)
  -> Screens (13 rotas canônicas + 404)
    -> UI Components:
       - EcosystemPanel.tsx, VerificationPanel.tsx, ApiExplorer.tsx, ChainWorkbench.tsx
       - ArkheVerifyWorkbench.tsx, DigestCopyButton.tsx, DevnetVerifyForm.tsx
       - CreatorPanel.tsx, UsfPanel.tsx, GovernanceWorkbench.tsx, ExperimentLabWorkbench.tsx
       - src/app/network/page.tsx (Browser Node P6)
    -> Client Libs (src/lib/*):
       - blake3.ts (@noble/hashes/blake3.js) -> hashing local e comparação em tempo constante
       - api-schemas.ts -> validação runtime fail-closed de respostas JSON
       - verify-receipts.ts -> separação das 5 camadas criptográficas + persistência localStorage
       - blob-download.ts -> exportação determinística fail-closed de recibos JSON
       - p2p-contract.ts & browser-p2p-client.ts -> identidade DID:key Ed25519 não-extraível em IndexedDB e métricas reais sem mocks
       - src/data/snapshot.ts -> metadados de fallback estritamente sinalizados (nunca promovidos a estado vivo; I-07)
    -> Backend Serverless Routes (api/*.js -> lib/backend.js + lib/ecosystem.js, 12 endpoints ESM):
       - GET  /api/overview       -> buildOverview()
       - GET  /api/architecture   -> buildArchitecture()
       - GET  /api/chain          -> buildChainView() (+ sonda opcional Solana Devnet)
       - POST /api/chain-inspect  -> inspectChainArtifact() (SHA-256 + RFC 8785 JCS, max 64 KB)
       - GET  /api/usf            -> buildUsfView() (UsfAcMatrixTelemetryV1 + jcs_sha256)
       - GET/POST /api/governance -> buildGovernanceCatalog() / inspectGovernanceArtifact() (AACA/RED-ARKHE/L2, max 64 KB)
       - GET/POST /api/lab        -> buildLabCatalog() / auditLabArtifact() (ACAL/ASM/Foundry, max 64 KB)
       - GET  /api/spec           -> ARKHE_API_SPEC
       - GET  /api/status         -> buildCapabilityRegistry() + sonda Solana Devnet
       - GET/POST /api/verify     -> verificação somente leitura Solana Devnet (max 4 KB)
       - POST /api/rpc            -> proxy JSON-RPC 2.0 somente leitura Solana Devnet (max 12 KB)
       - POST /api/csp-report     -> coletor CSP/Trusted Types com redação LGPD (max 16 KB, HTTP 204)
    -> External Services / Persistence:
       - https://api.devnet.solana.com (somente leitura; degrada fail-closed para offline_fallback / HOLD)
       - window.localStorage (apenas histórico de recibos locais em /verify; sem segredos)
    -> Auth & Security Boundary:
       - Política estrita same-origin (HTTP 403 cross-origin), CSP com Trusted Types, sem custódia de chaves
    -> Observable Results & Tests:
       - tests/arkhe-computer.integration.test.mjs (contratos API, CSP, SEO, WCAG, I-07, /lab, /creator)
       - tests/arkhe-verify.unit.test.mjs (BLAKE3, paridade diferencial Rust->TS 180/180, schemas, recibos, blob-download)
       - tests/blake3-and-schema-validation.test.mjs (vetores oficiais BLAKE3, recibos, validadores)
       - tests/playwright-determinism.test.mjs + e2e/{smoke,verify,functional-truth}.spec.ts
```

Nenhum componente órfão ou fluxo morto foi identificado em `projects/arkhe-computer/src/components/`.

---

## 4. Contrato de Refatoração e Capacidades (Portão G1)

### 4.1 Registro de Capacidades (6 Estados Canônicos)

O portal publica autoritativamente seu Registro de Capacidades via `GET /api/status` e `GET /api/overview` (`lib/ecosystem.js#buildCapabilityRegistry`), utilizando exclusivamente os seis estados canônicos:

- **`AVAILABLE`**: `home`, `verify_blake3` (cálculo BLAKE3 local em `/verify` via `src/lib/blake3.ts`), `chain_workbench` (`/chain` + `/api/chain-inspect`), `usf_telemetry`, `governance_workbench` (validação estrutural determinística em `/governance`), `experiment_lab` (auditoria determinística em `/lab`), `network_browser_node` (identidade Ed25519 não-extraível em `/network` com limitações explícitas `P2P-AC07`: `NO_LOCAL_TOR_DAEMON`, `NO_LOCAL_WIREGUARD`, `NO_DIRECT_TCP_LISTENING`), `developer_portal`, `docs`, `verify_solana_devnet` e `creator_solana_devnet` (`/creator`) quando o RPC Devnet responde.
- **`LOCAL_BUILD`**: compilação e execução local dos kernels Rust/WASM (`safe-core-monorepo/crates/arkhe-verify-wasm`), shell desktop/mobile Tauri (`arkhe-ui/src-tauri`) e provas Lean 4 (`lean-llm-agi/`, `lean-ethereum/`).
- **`PROPOSED`**: execução em cluster externo de `/governance`.
- **`UNAVAILABLE`**: manifestos C2PA (`c2pa_manifest`), provas de inclusão MMR (`mmr_inclusion_proof`), escrita em mainnet / custódia de chaves, execução de treino/GPU em `/lab` e `creator_solana_devnet` (`/creator`) quando o RPC Devnet estiver offline.
- **`DEGRADED`**: `verify_solana_devnet` e `/api/status` quando `devnetRpc.reachable === false` ou `skipLive=true` (coagindo `verified: false` / `HOLD`).
- **`UNKNOWN`**: estado de `verify_solana_devnet` e `creator_solana_devnet` quando não sondados e gate empírico `Rattle M1-A` (`NOT_FROZEN` / `NOT_RUN`).

### 4.2 Propriedade de Estado e Invariantes (`I-01..I-12`)

1. **Estado efêmero de UI**: rota ativa, progresso de hashing em chunks, estado de assinatura no `CreatorPanel`.
2. **Preferências/registros locais do usuário**: histórico de recibos de verificação em `localStorage` (`arkhe.verify.receipts.v1`), sem credenciais ou chaves privadas (`I-03`).
3. **Autoridade de backend (`I-07`)**: métricas de ecossistema, status de saúde e registro de capacidades vêm exclusivamente de `/api/*`; offline degrada fail-closed para `UNAVAILABLE`.
4. **Evidência criptográfica (`I-05`, `I-06`, `I-10`)**: separação explícita das 5 camadas em recibos (`blake3_local`, `digest_comparison`, `solana_devnet_signature`, `c2pa_manifest`, `mmr_inclusion_proof`) com `operationId`, `status` e `evidence`.
5. **Fronteiras de segurança (`I-04`, `I-09`)**: política same-origin (HTTP 403), métodos restritos (HTTP 405), limites estritos de payload (HTTP 413), rejeição de chaves JSON duplicadas/proibidas (`__proto__`, `constructor`, `prototype`), validação runtime de JSON sem `await res.json()` desprotegido nos formulários interativos.

### 4.3 Classificação de Arquivos para Fechamento G0-G2

| Caminho | Classificação | Justificativa |
| :--- | :--- | :--- |
| `projects/arkhe-computer/src/**` | `Preserve` | Implementação produtiva validada pela suíte existente e por `slop:gate --strict`. |
| `projects/arkhe-computer/api/**` e `lib/**` | `Preserve` | Contratos serverless v1/v2 e registro de capacidades preservados sem regressão (`I-12`). |
| `projects/arkhe-computer/docs/ARKHE-WEBAPP-REFACTOR-CONTRACT-v1.0.md` | `Add` | Formaliza baseline, inventário, mapa de dependências, `NOT_APPLICABLE_IN_REPO` e portões G0-G2. |
| `projects/arkhe-computer/docs/RUST-TEST-INVENTORY.json` | `Add` | Inventário legível por máquina contabilizando 100% dos 180 `#[test]` Rust (`150 + 30`). |
| `projects/arkhe-computer/docs/RUST-TS-SEMANTIC-PARITY-MATRIX.md` | `Add` | Matriz de paridade semântica Rust->TS (`TSBehavior ≡ RustContract`). |
| `projects/arkhe-computer/tests/arkhe-verify.unit.test.mjs` | `Refactor` (aditivo) | Acrescenta testes diferenciais consumer-failing `hash.rs` <-> `src/lib/blake3.ts` e guarda de 100% sobre `RUST-TEST-INVENTORY.json`. |

---

## 5. Fechamento Formal do Portão G2 (Paridade Semântica Rust->TS)

- **Escopo auditado**: 100% dos `#[test]` em `safe-core-monorepo/crates/arkhe-verify-wasm` (`150` testes) e `arkhe-ui/src-tauri` (`30` testes), totalizando **180 testes Rust**.
- **Artefatos normativos**:
  - `projects/arkhe-computer/docs/RUST-TEST-INVENTORY.json`
  - `projects/arkhe-computer/docs/RUST-TS-SEMANTIC-PARITY-MATRIX.md`
  - `projects/arkhe-computer/tests/arkhe-verify.unit.test.mjs`
- **Contrato executável (`TSBehavior ≡ RustContract`)**:
  - Todos os vetores de `safe-core-monorepo/crates/arkhe-verify-wasm/src/hash.rs` são validados diretamente contra `projects/arkhe-computer/src/lib/blake3.ts` (BLAKE3) e `projects/arkhe-computer/lib/backend.js` (`sha256Hex` para SHA-256).
  - O teste automatizado falha imediatamente se surgir qualquer novo `#[test]` em `arkhe-verify-wasm` (incluindo `hash.rs`) ou `arkhe-ui/src-tauri` sem entrada correspondente em `RUST-TEST-INVENTORY.json`, se faltar cobertura na matriz `RUST-TS-SEMANTIC-PARITY-MATRIX.md`, ou se houver qualquer divergência de digest BLAKE3 entre Rust e TypeScript.
- **Métrica de fechamento**: `arkhe-webapp-rust-ts-parity-pct = 100%` (`180/180`).
