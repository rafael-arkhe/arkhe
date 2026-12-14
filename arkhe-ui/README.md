# Arkhe UI — Design System, Aplicação Web (WASM) e Casco Desktop (Tauri)

Interface local do ecossistema Arkhe dentro do workspace (ao lado de
`arkhe-monorepo/` e `safe-core-monorepo/`), cobrindo as **Fases 1 a 5**:

- **Fase 1 (Design System):** tokens em duas camadas, tema Tailwind v4,
  primitivos acessíveis, Storybook e auditoria automatizada de contraste WCAG.
- **Fases 2–3 (Shell e composição):** componentes de navegação e layout em
  `src/components/shell/`.
- **Fase 4 (Aplicação Web de Verificação):** aplicação autônoma
  (`index.html` + `vite.config.app.ts` + `src/app/`) que executa verificação
  local de atestações via WebAssembly (`safe-core-monorepo/crates/arkhe-verify-wasm`)
  num Web Worker dedicado (`src/app/verify-adapter.ts`, `src/app/verify-worker.ts`).
- **Fase 5 (Casco Desktop Tauri v2):** aplicativo instalável em
  [`src-tauri/`](./src-tauri/README.md) (`arkhe-ui-app`, `src-tauri/Cargo.toml`)
  que embute `dist-app/`, expõe inspeção nativa de modelos GGUF ligada a
  `safe-core-monorepo/crates/arkhe-verify` e inclui updater hashtree.

O workflow de CI activo vive na raiz do repositório em
[`.github/workflows/arkhe-ui-ci.yml`](../.github/workflows/arkhe-ui-ci.yml).

---

## 1. Escopo entregue (Fases 1–5)

| Fase / Área             | O que está entregue                                                                                                                           | Onde vive                                                                   |
| ----------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| Fase 1 · Tokens         | Arquitetura em duas camadas (primitivos + semânticos), dark-first, tema claro opt-in                                                          | `src/tokens/arkhe-tokens.css`                                               |
| Fase 1 · Tema Tailwind  | Ligação via `@theme inline` (Tailwind v4, sem `tailwind.config.js`)                                                                           | `src/tokens/arkhe-tokens.css`                                               |
| Fase 1 · Primitivos     | `Button`, `Input`, `Badge`, `Card`, `IconButton` com variantes `cva` + `data-slot` e `cn()`                                                   | `src/components/primitives/`, `src/lib/cn.ts`                               |
| Fase 1 · Storybook      | Catálogo interactivo com `@storybook/addon-a11y` (`test: 'error'`)                                                                            | `.storybook/`                                                               |
| Fases 2–3 · Shell       | `TopNav`, `SideNav`, `Chamber` e layout responsivo                                                                                            | `src/components/shell/`                                                     |
| Fase 4 · App Web + WASM | Aplicação React + Vite (`index.html`, `vite.config.app.ts`), gestão de trust roots, verificação offline via `arkhe-verify-wasm` em Web Worker | `index.html`, `vite.config.app.ts`, `src/app/`                              |
| Fase 5 · Casco Desktop  | Aplicação Tauri v2 (`arkhe-ui-app`), comando nativo `inspect_gguf_model` sobre `arkhe-verify` e updater                                       | [`src-tauri/README.md`](./src-tauri/README.md), `src-tauri/Cargo.toml`      |
| Testes & Lint           | Vitest + jsdom (contraste WCAG, primitivos, shell, app e worker), Playwright e2e e Biome (`lint` / `format:check`)                            | `test/`, `src/app/`, `e2e/`, `biome.json`                                   |
| CI                      | Workflow na raiz com pins exactos de actions, build WASM, typecheck, unit+coverage e e2e                                                      | [`.github/workflows/arkhe-ui-ci.yml`](../.github/workflows/arkhe-ui-ci.yml) |

---

## 2. Requisitos

| Ferramenta                       | Versão / Requisito                                                                                                                       |
| -------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| Node (CI)                        | `24.21.0` (LTS Krypton)                                                                                                                  |
| Node (mínimo em `package.json`)  | `>=22.22.2` (exigido por `jsdom@30.0.1`)                                                                                                 |
| npm                              | `11.x`                                                                                                                                   |
| Rust toolchain                   | `cargo` + alvo `wasm32-unknown-unknown` + `wasm-bindgen-cli` na mesma versão resolvida por `safe-core-monorepo/crates/arkhe-verify-wasm` |
| Tauri v2 (apenas Fase 5 desktop) | Dependências nativas de desktop Tauri (ver [`src-tauri/README.md`](./src-tauri/README.md))                                               |

---

## 3. Como rodar

Todos os comandos npm abaixo executam a partir de `arkhe-ui/`.

### 3.1 Instalação

```bash
cd arkhe-ui
npm install          # instala a árvore exacta (pins, sem faixas)
```

### 3.2 Pré-requisito WASM (`arkhe-verify-wasm`)

A aplicação web (`src/app/verify-adapter.ts`) importa o artefato `pkg-web/`
gerado por `wasm-bindgen --target web` a partir de
`safe-core-monorepo/crates/arkhe-verify-wasm`. Como `pkg-web/` é saída de build
e **não entra no git**, é obrigatório gerá-lo antes de correr `npm run dev:app`,
`npm run build:app` ou `npm run typecheck`.

**Via script automático (recomendado — invocado automaticamente por `dev:app`, `build:app`, `typecheck` e `test`):**

```bash
npm run build:wasm           # salta o Cargo se pkg-web/ estiver actualizado
npm run build:wasm -- --force # força recompilação limpa
npm run build:wasm -- --prebuilt # força o uso do pacote pré-compilado verificado por SHA-256
```

**Modo fallback sem Rust instalado:**

Quando `cargo` não está presente no `PATH` (ou ao usar `--prebuilt` / `ARKHE_WASM_FORCE_PREBUILT=1`), [`scripts/ensure-wasm.mjs`](./scripts/ensure-wasm.mjs) baixa o tarball `pkg-web/` fixado em [`scripts/wasm-prebuilt.json`](./scripts/wasm-prebuilt.json), valida o digest SHA-256 (e o `SHA256SUMS` do release quando configurado) em modo fail-closed e só então extrai os arquivos em `safe-core-monorepo/crates/arkhe-verify-wasm/pkg-web/`. Qualquer divergência de checksum ou entrada de arquivo insegura aborta a extração com erro explícito.

**Ou manualmente a partir da raiz de `safe-core-monorepo/` (conforme `src/app/verify-adapter.ts`):**

```bash
cd ../safe-core-monorepo
cargo build --release --target wasm32-unknown-unknown -p arkhe-safe-verify-wasm
wasm-bindgen --target web --out-dir crates/arkhe-verify-wasm/pkg-web \
  target/wasm32-unknown-unknown/release/arkhe_verify_wasm.wasm
```

### 3.3 Desenvolvimento e builds

```bash
# Design system — Storybook na porta 6006
npm run dev                  # storybook dev -p 6006
npm run storybook            # alias de npm run dev
npm run build-storybook      # build estático → storybook-static/

# Aplicação web de verificação (Fase 4 — executa build:wasm + build automaticamente)
npm run dev:app              # servidor de desenvolvimento Vite (vite.config.app.ts)
npm run build:app            # build de produção da app → dist-app/
npm run preview:app          # pré-visualização local de dist-app/

# Aplicação desktop Tauri (Fase 5 — ver src-tauri/README.md)
npm run tauri:dev            # janela nativa Tauri com HMR do Vite
npm run tauri -- build       # gera instaladores nativos embutindo dist-app/

# Biblioteca do design system
npm run build                # vite build → dist/index.js + dist/arkhe-ui.css
npm run preview              # vite preview sobre dist/

# Verificação de qualidade e testes (typecheck e test executam build:wasm automaticamente)
npm run lint                 # biome lint .
npm run format:check         # biome format .
npm run typecheck            # tsc --noEmit em tsconfig.json + tsconfig.node.json
npm test                     # vitest run
npm run test:coverage        # vitest run --coverage (thresholds aplicados)
npm run test:e2e             # playwright test (requer build-storybook + browsers instalados)

# Auditoria de contraste (imprime a tabela medida de todos os pares)
ARKHE_CONTRAST_REPORT=1 npx vitest run test/contrast.test.ts
```

### Scripts e o que realmente fazem

- `build:wasm` — corre `scripts/ensure-wasm.mjs`: verifica `cargo`, o alvo
  `wasm32-unknown-unknown` e a versão exacta do `wasm-bindgen-cli` (derivada via
  `cargo tree`), compila `safe-core-monorepo/crates/arkhe-verify-wasm` e gera
  `pkg-web/` (não rastreado no git). Salta a compilação quando `pkg-web/` está
  actualizado; aceita `--force` para forçar rebuild. Invocado automaticamente por
  `dev:app`, `build:app`, `typecheck`, `test`, `test:watch` e `test:coverage`
  (e herdado pelo Tauri via `dev:app` / `build:app`).
- `dev:app` / `build:app` / `preview:app` — servem, compilam (`dist-app/`) e
  pré-visualizam a aplicação web autônoma configurada em `vite.config.app.ts`
  com ponto de entrada em `index.html` → `src/app/main.tsx`.
- `tauri:dev` / `tauri` — invocam o CLI Tauri v2 para a app desktop em
  [`src-tauri/README.md`](./src-tauri/README.md).
- `build` — build de **biblioteca** (`dist/index.js` ESM + `dist/arkhe-ui.css`).
  `react`/`react-dom` ficam externos. Não emite `.d.ts` (ver seção 7).
- `preview` — `vite preview` serve `dist/`, não o Storybook nem `dist-app/`.

---

## 4. Tokens: duas camadas

`src/tokens/arkhe-tokens.css` é a fonte de verdade.

```text
Camada 1 — PRIMITIVOS   --palette-*
  valores brutos, sem significado de uso. Nenhum componente os consome.

Camada 2 — SEMÂNTICOS   --surface, --panel, --control, --text-*, --brand,
                        --skill, --subagent, --warning, --danger, --status-*
  é a ÚNICA camada que os componentes consomem
```

**Regra:** um tema reatribui **apenas** a camada semântica. Os primitivos são
partilhados pelos dois temas — e isto é verificado por teste
(`os primitivos são partilhados: o tema claro só reatribui a camada semântica`).

**Dark-first:** `:root` já entrega o tema escuro. O tema claro é _opt-in_ via
`[data-theme='light']`. Verificado por teste.

### Paleta Arkhe (primitivos de superfície — valores fixados na spec)

| Token                  | Valor                    |
| ---------------------- | ------------------------ |
| `arkhe-canvas`         | `#09090b`                |
| `arkhe-panel`          | `#18181b`                |
| `arkhe-control`        | `#27272a`                |
| `arkhe-border-default` | `rgba(255,255,255,0.06)` |
| `arkhe-border-strong`  | `rgba(255,255,255,0.12)` |

### Acentos semânticos — hex escolhidos, e porquê

Os primitivos de acento existem em duas variantes da **mesma matiz**: uma
para superfície escura, outra para superfície clara. A escolha não foi
estética — foi forçada pelo contraste medido.

| Semântica    | Uso                        | Tema escuro | Tema claro | Razão (escuro)    | Razão (claro)    |
| ------------ | -------------------------- | ----------- | ---------- | ----------------- | ---------------- |
| `--brand`    | navegação / ação primária | `#22d3ee`   | `#0e7490`  | 11.01:1 s/ canvas | 5.13:1 s/ canvas |
| `--skill`    | skills                     | `#2dd4bf`   | `#0f766e`  | 9.52:1 s/ painel  | 5.47:1 s/ painel |
| `--subagent` | sub-agentes                | `#a78bfa`   | `#6d28d9`  | 6.51:1 s/ painel  | 7.10:1 s/ painel |
| `--warning`  | aviso / parcial            | `#fbbf24`   | `#9a4a08`  | 10.61:1 s/ painel | 6.26:1 s/ painel |
| `--danger`   | destrutivo / erro          | `#fb7185`   | `#be123c`  | 6.58:1 s/ painel  | 6.29:1 s/ painel |

Critério de escolha:

1. No **escuro** os acentos são tons claros e saturados (`-400`): sobre
   `#09090b`/`#18181b` é preciso luminância alta para passar 4.5:1.
2. No **claro** são tons profundos (`-700`/`-800`): sobre branco é preciso
   luminância baixa. Usar o mesmo `#22d3ee` sobre branco daria ~1.6:1 e
   falharia.
3. **Correcção feita por medição:** `--text-muted` começou em `#71717a`, que
   dá **3.67:1** sobre `--panel` — abaixo de 4.5:1. Foi ajustado para
   `#94949e` (5.90:1 sobre painel, 4.96:1 sobre controle). Sem o teste de
   contraste isto teria passado despercebido.

### Independência do Tailwind

A paleta é **própria do projecto**. Não é a escala `zinc-*` nem qualquer
escala upstream: está declarada em `:root` como valores literais e existe
mesmo que o Tailwind desapareça. Um teste falha se algum primitivo
referenciar `zinc` ou `var(--color-*)`.

A ligação ao Tailwind acontece **só no fim do arquivo**, em `@theme inline`:

```css
@theme inline {
  --color-surface: var(--surface);
  --color-fg: var(--text-primary);
  /* … */
}
```

`inline` faz o Tailwind emitir `var(--surface)` no utilitário em vez de copiar
o valor — logo os utilitários **acompanham a troca de tema**.

Nota de nomenclatura: no Tailwind v4 o namespace `--text-*` é o de
`font-size`, por isso os tokens de cor de texto (`--text-primary`) são
projectados no namespace `--color-*` como `--color-fg*` → daí `text-fg`,
`text-fg-muted`, `text-fg-subtle`.

---

## 5. Primitivos

Todos com `data-slot`, variantes via `cva`, e override de `className` passado
por `cn()` (o `className` do consumidor vence via tailwind-merge).

| Componente   | Variantes                                                                 | Acessibilidade                                               |
| ------------ | ------------------------------------------------------------------------- | ------------------------------------------------------------ |
| `Button`     | `primary` / `secondary` / `ghost` / `destructive` · `sm`/`md`/`lg`/`icon` | `focus-visible` ring, `disabled`                             |
| `IconButton` | as mesmas 4 · `sm`/`md`/`lg`                                              | `aria-label` **obrigatório por tipo**; alvo ≥24px (SC 2.5.8) |
| `Input`      | `default` / `strong` · `sm`/`md`/`lg`                                     | `aria-invalid` estilizado (não só cor)                       |
| `Badge`      | `verified` / `partial` / `pending` / `error`                              | estado é textual, não só cromático (SC 1.4.1)                |
| `Card`       | `panel` / `surface` / `interactive` · paddings                            | `interactive` mostra `focus-within`                          |

Decisões deliberadas:

- `Button`/`IconButton` usam `type="button"` por omissão, para evitar submits
  acidentais dentro de formulários. Sobrescrevível com `type`.
- `Input` **não** inventa nome acessível: o consumidor tem de dar um
  `<label htmlFor>` ou `aria-label`. Inventá-lo produziria um nome enganador.
- `--radius-control` / `--radius-panel` são tokens, não valores soltos.

---

## 6. Acessibilidade: o teste de contraste

`test/contrast.test.ts` **lê `src/tokens/arkhe-tokens.css`** (a fonte de
verdade), resolve a cadeia de `var(--…)` por tema, e calcula a razão de
contraste WCAG a partir da luminância relativa
(`(L_claro + 0.05) / (L_escuro + 0.05)`).

Falha se algum par ficar abaixo de:

- **4.5:1** — texto normal (SC 1.4.3)
- **3:1** — texto grande / elementos não textuais (SC 1.4.11, anéis de foco,
  indicadores de estado)

Pares verificados: **34 por tema × 2 temas = 68** (incluindo os contornos de
controle em repouso `--border-control` e `--border-control-strong` sobre
`--surface`, `--panel` e `--control`). O mínimo medido para texto é 4.95:1
(badge `verified` no tema claro), os contornos de controle medem ≥ 3.08:1 em
ambos os temas e o anel de foco dá 11.01:1 no escuro.

### Esta é a cobertura, e o limite dela

> **O teste de contraste cobre o critério de contraste de cor — e apenas esse critério.**

Não equivale sozinho a conformidade WCAG 2.2 AA completa. Outras dimensões
(semântica, foco, landmarks e teclado) têm testes adicionais em `test/` e
`e2e/` (`e2e/smoke.spec.ts`, `e2e/focus.spec.ts`), mas uma auditoria completa
de conformidade exige validação contínua em browser real e tecnologias
assistivas.

O Storybook tem `@storybook/addon-a11y` com `test: 'error'` e três regras
`axe-core` reais activadas (`color-contrast`, `focus-order-semantics`,
`tabindex`).

### Contornos de controle em repouso (SC 1.4.11 — resolvido)

Para cumprir WCAG 2.2 SC 1.4.11 (Non-text Contrast, ≥ 3:1) sem aumentar o
ruído visual de cartões e divisores estruturais, a camada semântica separa
**contornos decorativos** (`--border-default` / `--border-strong`, com alfa) de
**contornos de controle interactivo** (`--border-control` /
`--border-control-strong`, hex opacos da escala neutra partilhada):

| Token                     | Tema escuro                         | Tema claro                          | Razão mínima medida (s/ `--surface`, `--panel`, `--control`) |
| ------------------------- | ----------------------------------- | ----------------------------------- | ------------------------------------------------------------ |
| `--border-control`        | `#71717a` (`--palette-neutral-500`) | `#71717a` (`--palette-neutral-500`) | **3.08:1** (escuro) · **4.40:1** (claro)                     |
| `--border-control-strong` | `#94949e` (`--palette-neutral-450`) | `#52525b` (`--palette-neutral-600`) | **4.96:1** (escuro) · **7.03:1** (claro)                     |

- **Controles interactivos** (`Input`, `Button` `secondary`, `IconButton`
  `secondary` e pesquisa da `TopNav`) usam `border-border-control` (ou
  `border-border-control-strong`).
- **Fronteiras decorativas** (`Card`, `SideNav`, `Chamber` e divisor inferior
  da `TopNav`) continuam a usar `border-border-default` / `border-border-strong`.
- O estado de foco mantém ≥ 3:1 via `--focus-ring` (11.01:1 no escuro).
- Todos os pares de `--border-control` e `--border-control-strong` contra
  `--surface`, `--panel` e `--control` são exigidos em `test/contrast.test.ts`.

---

## 7. Limitações conhecidas / ainda em aberto

Lista honesta das limitações que permanecem abertas:

1. **Browsers do Playwright são instalados sob demanda em ambientes locais.**
   `playwright.config.ts` e a suíte `e2e/` (`e2e/smoke.spec.ts`,
   `e2e/focus.spec.ts`) correm em CI
   ([`.github/workflows/arkhe-ui-ci.yml`](../.github/workflows/arkhe-ui-ci.yml)).
   Para correr localmente: `npm run build-storybook`, `npx playwright install`
   e `npm run test:e2e`.
2. **`@storybook/addon-vitest` NÃO está instalado — bloqueio de peer dependency.**
   `@storybook/addon-vitest@10.6.0` declara `peer vitest: ^3.0.0 || ^4.0.0`,
   incompatível com o pin `vitest@5.0.0` (`npm install` falha com `ERESOLVE`).
   O passo correspondente permanece comentado em
   [`.github/workflows/arkhe-ui-ci.yml`](../.github/workflows/arkhe-ui-ci.yml)
   até o Storybook suportar Vitest 5.
3. **ABC Diatype é uma fonte comercial licenciada** e **não está incluída**
   neste repositório. `--font-sans` declara-a em primeiro lugar mas cai para a
   stack de sistema (`ui-sans-serif`, `system-ui`, …) até a licença ser
   adquirida.
4. **O teste de contraste cobre apenas o critério de contraste de cor da
   WCAG** — não é conformidade WCAG 2.2 AA completa (detalhado na seção 6).
5. **Nenhum `.d.ts` é emitido no build de biblioteca (`npm run build`).**
   `package.json` não declara o campo `types` para não prometer um arquivo
   que não existe.
6. **Documentação automática de props não está configurada** (sem
   `@storybook/addon-docs`).
7. **Ícones do casco Tauri são provisórios.** Ver detalhes e estado de builds
   por plataforma em [`src-tauri/README.md`](./src-tauri/README.md).

---

## 8. CI activo

O pipeline de CI corre a partir da raiz do repositório em
[`.github/workflows/arkhe-ui-ci.yml`](../.github/workflows/arkhe-ui-ci.yml)
em `push` e `pull_request` que alterem `arkhe-ui/` ou
`safe-core-monorepo/crates/arkhe-verify-wasm/`:

1. `npm ci` (Node `24.21.0`)
2. `npm run lint` e `npm run format:check` (Biome)
3. Toolchain Rust (`wasm32-unknown-unknown`) + `wasm-bindgen-cli` na versão
   exacta resolvida por `cargo tree` + `npm run build:wasm`
4. `npm run typecheck` (`tsconfig.json` + `tsconfig.node.json`)
5. `npx vitest run --coverage`
6. `npm run build-storybook` + `npx playwright install --with-deps` + `npx playwright test`
7. `npx chromatic` (não-bloqueante enquanto `CHROMATIC_TOKEN` não estiver configurado)
