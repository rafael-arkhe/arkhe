# AGENTS.md

Diretrizes operacionais, política de idioma (`pt-BR`) e comandos locais de paridade com o CI para trabalhar neste repositório.

## Política de Idioma (`pt-BR`)

Todo novo texto de interface, documentação (`README.md`, `docs/**`), comentários públicos e guias operacionais deve ser redigido em **português do Brasil (`pt-BR`)**, seguindo o glossário canônico em [`docs/GLOSSARIO-PT-BR.md`](docs/GLOSSARIO-PT-BR.md):

- Documentos `.html` devem declarar `<html lang="pt-BR">`.
- Termos e arquivos em português europeu (`pt-PT`, como `ficheiro`, `registo`, `artefacto`, `pt-PT.ts`) são bloqueados fora do baseline de dívida conhecida.
- Termos técnicos preservados em inglês (`SHA-256`, `WASM`, `MMR`, `trust root`, nomes de crates Rust e identificadores de API) são mantidos no original conforme o glossário.
- A dívida histórica é registrada em `.github/ptbr-baseline.json`; ao corrigir um arquivo listado, execute `--update-baseline` para remover a entrada obsoleta.

Execute o verificador localmente antes de abrir um pull request:

```bash
python3 tools/scripts/ptbr_guard.py --repo-root . --glossary governance/ptbr-glossary.v1.json --config .github/ptbr-guard.json --baseline .github/ptbr-baseline.json --fail-on-stale-baseline true
python3 tools/scripts/check_pt_br_locale.py
python3 tools/scripts/check_docs_hygiene.py
```

Workflows de CI: `.github/workflows/ptbr-governance.yml`, `.github/workflows/docs-hygiene.yml` e hooks locais `ptbr-guard`, `pt-br-locale` e `docs-hygiene` em `.pre-commit-config.yaml`.

## Guarda de Permissões Mínimas em Workflows (`.github/workflows/`)

Todos os workflows do GitHub Actions devem declarar `permissions: { contents: read }` no nível superior e restringir escopos de escrita (`contents: write`, `packages: write`, `pages: write`, `id-token: write`, etc.) apenas a jobs dedicados que não executam em `pull_request`.

Execute o validador localmente após editar qualquer arquivo em `.github/workflows/`:

```bash
python3 tools/scripts/workflow_permissions_guard.py
```

Workflows de CI: `.github/workflows/workflow-permissions-guard.yml` (chamador) e `.github/workflows/reusable-workflow-permissions-guard.yml` (reutilizável centralizado).

## Validação Local de Workflows e Filtros de Caminhos Cargo (`.github/workflows/**`)

O validador centralizado `tools/scripts/validate_workflows.py` verifica sintaxe YAML, `working-directory`, scripts locais, `actionlint`/`shellcheck`, paridade de fixtures entre `push.paths` e `pull_request.paths`, diretórios inexistentes e dependências transitivas locais de `Cargo.toml`. Em conjunto, `tools/scripts/check_workflow_hygiene.py` audita a presença de blocos `concurrency` de nível superior e a política de `strategy.fail-fast` em todos os workflows.

Workflows de CI: `.github/workflows/workflow-lint.yml` (job `workflow-lint`) e `.github/workflows/reusable-workflow-guard.yml`.

Execute localmente na raiz do repositório após alterar `.github/workflows/**`, `tools/scripts/check_workflow_hygiene.py` ou `**/Cargo.toml`:

```bash
python3 tools/scripts/validate_workflows.py --repo-root . --baseline .github/workflow-lint-baseline.json --fail-on-stale-baseline true
python3 tools/scripts/check_workflow_hygiene.py --workflows-dir .github/workflows
```

Ao corrigir um aviso listado em `.github/workflow-lint-baseline.json`, remova a entrada obsoleta manualmente ou execute o validador com `--update-baseline` para podar o baseline antes de abrir o pull request. Entradas estruturadas (`schema_version: 2`, com `fingerprint`, `owner`, `reason` e `expires_at` em formato ISO 8601) falham automaticamente após a data de expiração e devem ser remediadas ou renovadas com justificativa explícita; regras críticas (`yaml-syntax` e `empty-workflow`) não podem ser suprimidas no baseline.

## Workspaces Rust (`safe-core-monorepo`, `arkhe-monorepo`, raiz, `verification/arkhe-proof-release` e `arkhe-ui/src-tauri`)

Os workspaces `safe-core-monorepo` e `arkhe-monorepo` definem regras compartilhadas de formatação em `rustfmt.toml` e políticas de lint via `[workspace.lints]` no `Cargo.toml` raiz (herdadas por todos os membros via `[lints] workspace = true`).

O workflow do GitHub Actions `.github/workflows/rust-lint-format.yml` exige formatação (`cargo fmt --all -- --check`) e verificações do Clippy (`cargo clippy --workspace --all-targets -- -D warnings`) nos cinco manifestos Rust (`safe-core-monorepo/Cargo.toml`, `arkhe-monorepo/Cargo.toml`, `Cargo.toml`, `verification/arkhe-proof-release/Cargo.toml` e `arkhe-ui/src-tauri/Cargo.toml`) em todo pull request e push para `main`. O workflow `.github/workflows/safe-core-monorepo.yml` compila e testa com avisos estritos do compilador (`RUSTFLAGS="-D warnings"`).

### Comandos Locais de Lint, Formatação e Testes

#### `safe-core-monorepo`

```bash
cd safe-core-monorepo
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTFLAGS="-D warnings" cargo check --workspace
RUSTFLAGS="-D warnings" cargo test --workspace --no-fail-fast
```

#### `arkhe-monorepo`

```bash
cd arkhe-monorepo
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace --profile ci --no-fail-fast
# Execução fatiada (paridade com os 4 shards do CI):
cargo nextest run --workspace --profile ci --partition hash:1/4 --no-fail-fast
# Alternativa padrão via cargo test:
cargo test --workspace --no-fail-fast
# Crates criptográficos auditados (também cobertos por arkhe-crypto-tests.yml):
cargo test -p arkhe-vss -p arkhe-pacts -p arkhe-stark -p arkhe-crypto
```

Nota: `packages/arkhe-ia-dtn` e `packages/arkhe-core` permanecem excluídos de `arkhe-monorepo/Cargo.toml` e não entram nos testes de workspace.

### `git blame` para Commits de Formatação de Baseline

Configure o `git blame` para ignorar os commits de formatação de baseline registrados em `.git-blame-ignore-revs`:

```bash
git config blame.ignoreRevsFile .git-blame-ignore-revs
```

## Guardrails de `pre-commit`

Este repositório utiliza o framework [`pre-commit`](https://pre-commit.com/) configurado em `.pre-commit-config.yaml` (baseado no template canônico em `tools/scripts/pre-commit-config.template.yaml`, com revisões de hooks externos fixadas por SHA de commit de 40 caracteres) para executar verificações locais de preflight unificado (`guardrail-preflight`), higiene `pt-BR`, guarda de idioma `pt-BR` (`tools/scripts/check_pt_br_locale.py`), higiene de documentação (`tools/scripts/check_docs_hygiene.py`), higiene de repositório (`tools/scripts/check_repo_hygiene.py`), higiene do workspace (`tools/scripts/check_workspace_hygiene.py`), cobertura de CI para workspaces Cargo (`scripts/check_cargo_workspace_ci_coverage.py`), uso assíncrono de `verify_async` (`tools/scripts/check_tee_verify_async.py`), Ruff, Biome, invariantes do `arkhe-monorepo` e `rustfmt`/`clippy` antes do commit.

Workflows de CI:
- Job `pre-commit-validate` em `.github/workflows/lint-guardrails.yml` (executa `pre-commit validate-config` e verifica fixação por SHA de 40 caracteres em hooks externos).
- Job `guardrail-audit` em `.github/workflows/guardrail-audit.yml` (reutiliza `.github/workflows/reusable-guardrail-audit.yml` e `tools/scripts/audit_guardrails.py` para validar `Cargo.toml`, `.pre-commit-config.yaml`, fixação por SHA de 40 caracteres, referências de jobs em `AGENTS.md` e paridade entre CI e guardrails locais).
- Job `guardrail-hub-drift` em `.github/workflows/guardrail-hub-drift.yml` (executa `tools/scripts/check_guardrail_hub_drift.py` em agendamento diário somente leitura com `GUARDRAIL_HUB_READ_TOKEN` para detectar SHAs desatualizados em relação aos caminhos `hub_paths` ou `validate_ci_parity: false` nos repositórios vinculados listados em `tools/scripts/guardrail-hub-manifest.json`).

Execute o portão unificado de preflight localmente em um único comando antes de enviar um branch:

```bash
python3 tools/scripts/guardrail_preflight.py
# Ou via hook local do pre-commit:
pre-commit run guardrail-preflight --all-files
```

Para sincronizar automaticamente a paridade de guardrails Python de CI em um repositório ou verificar drift de SHA do hub nos repositórios vinculados:

```bash
# Verificar paridade local (sai com código diferente de zero em caso de divergência):
python3 tools/scripts/sync_guardrail_parity.py --repo-root . --check
# Gerar/atualizar hooks ausentes em .pre-commit-config.yaml e comandos em AGENTS.md:
python3 tools/scripts/sync_guardrail_parity.py --repo-root . --write
# Auditar drift de SHA do hub (filtrado pelos caminhos `hub_paths` do manifesto ou `--hub-paths`) e flag validate_ci_parity nos repositórios vinculados:
python3 tools/scripts/check_guardrail_hub_drift.py --repo-root . --source local
python3 tools/scripts/check_guardrail_hub_drift.py --repo-root . --hub-paths .github/workflows/reusable-guardrail-audit.yml tools/scripts/audit_guardrails.py
```

Para executar apenas a auditoria centralizada ou scripts rápidos individuais:

```bash
python3 tools/scripts/audit_guardrails.py --repo-root .
python3 tools/scripts/check_docs_hygiene.py
python3 tools/scripts/check_pt_br_locale.py
python3 tools/scripts/check_repo_hygiene.py
python3 tools/scripts/check_tee_verify_async.py
python3 tools/scripts/check_workspace_hygiene.py
python3 scripts/check_cargo_workspace_ci_coverage.py
```

```bash
pip install pre-commit
pre-commit install
```

Execute todos os hooks configurados no repositório a qualquer momento:

```bash
pre-commit run --all-files
```

Valide a configuração após editar `.pre-commit-config.yaml`:

```bash
pre-commit validate-config
```

## Guardrails de Frontend (`arkhe-ui`)

Workflow de CI: job `verify` em `.github/workflows/arkhe-ui-ci.yml`. Todas as etapas de lint (`biome lint --error-on-warnings .`), formatação, verificação de tipos, testes unitários com cobertura (Vitest), build estático do Storybook e testes ponta a ponta (Playwright) rodam em modo estrito.

```bash
cd arkhe-ui
npm ci
npm run lint
npm run format:check
npm run build:wasm
npm run typecheck
npx vitest run --coverage
npm run build:app
npm run build-storybook
npx playwright test
```

Para formatar automaticamente arquivos em `arkhe-ui/` com Biome:

```bash
cd arkhe-ui
npm run format
```

Nota: `npm run typecheck` valida tanto `arkhe-ui/tsconfig.json` quanto `arkhe-ui/tsconfig.node.json`. A verificação de `tsconfig.json` exige o artefato `pkg-web` de `arkhe-verify-wasm` compilado a partir de `safe-core-monorepo` via `npm run build:wasm` (veja `.github/workflows/arkhe-ui-ci.yml`).

### Testes Rust do Casco Tauri (`arkhe-ui/src-tauri`)

O job paralelo `tauri-tests` em `.github/workflows/arkhe-ui-ci.yml` executa todos os 19 testes Rust do casco desktop (despacho IPC e configuração de relays). No Linux, instale antes as bibliotecas de desenvolvimento do GTK/WebKit2GTK:

```bash
sudo apt-get update && sudo apt-get install -y \
  libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev libssl-dev pkg-config
cd arkhe-ui/src-tauri
cargo test --no-fail-fast
```

## Contratos Solidity (Foundry: `arkhe-allo`, `arkhe-web3-security` e `bloco_470/onchain`)

Workflows de CI: `.github/workflows/arkhe-allo-foundry.yml` (despachado por `.github/workflows/monorepo-ci.yml` em alterações de `arkhe-allo/**`, `.github/workflows/arkhe-allo-foundry.yml` ou `.github/workflows/reusable-foundry-lint-and-test.yml`, e acionável manualmente via `workflow_dispatch`), `.github/workflows/web3-security.yml` (job `foundry-tests`) e `.github/workflows/bloco-470-onchain-foundry.yml` (job `foundry-format`). Todos executam `forge fmt --check` em modo estrito antes de `forge build` e `forge test`. Os hooks locais `forge-fmt-arkhe-allo`, `forge-fmt-web3-security` e `forge-fmt-bloco-470-onchain` em `.pre-commit-config.yaml` validam a formatação Solidity por caminho. Requer Foundry (`forge`) e, para `arkhe-allo`, os contratos OpenZeppelin 5.x em `arkhe-allo/lib/@openzeppelin/contracts` (mapeados em `arkhe-allo/foundry.toml`):

```bash
# arkhe-allo (requer OpenZeppelin 5.x em arkhe-allo/lib/@openzeppelin/contracts)
cd arkhe-allo
forge fmt --check
npx --yes solhint@6.2.5 --max-warnings 0 "src/**/*.sol" "test/**/*.sol" "script/**/*.sol"
forge build
forge test -vvv
forge snapshot --check

# safe-core-monorepo/crates/arkhe-web3-security/contracts
cd safe-core-monorepo/crates/arkhe-web3-security/contracts
forge fmt --check
forge build
forge test -vvv

# arkhe-monorepo/bloco_470/onchain
cd arkhe-monorepo/bloco_470/onchain
forge fmt --check
```

Para formatar automaticamente arquivos Solidity com drift antes de abrir um pull request, execute `forge fmt` no diretório do projeto Foundry correspondente.

### Contratos Solidity de Segurança Web3 (`web3-security`)

Workflow de CI: job `foundry-tests` em `.github/workflows/web3-security.yml` (`working-directory: safe-core-monorepo/crates/arkhe-web3-security/contracts`).

# safe-core-monorepo/crates/arkhe-web3-security/contracts
cd safe-core-monorepo/crates/arkhe-web3-security/contracts
forge fmt --check
npx --yes solhint@6.2.5 --max-warnings 0 "src/**/*.sol" "test/**/*.sol"
forge build
forge test -vvv

# arkhe-monorepo/bloco_470/onchain
cd arkhe-monorepo/bloco_470/onchain
forge fmt --check
npx --yes solhint@6.2.5 --max-warnings 0 "contracts/**/*.sol" "test/**/*.sol" "script/**/*.sol"
forge build
forge test -vvv
```

### Workflows Reutilizáveis de Lint JS/TS e Auditoria de Cobertura

- `.github/workflows/reusable-js-lint.yml` (job `js-lint`): workflow reutilizável para padronizar `biome check --error-on-warnings .` nos pacotes JS/TS não-Angular (`arkhe-ui`, `arkhe-chain/site`, raiz e `frontend` de `arkhe-solana`), preservar `ng lint` nos aplicativos Angular (`melodic-lab` e `preflight`) e executar `tsc --noEmit` nos aplicativos TypeScript.
- `.github/workflows/reusable-guardrail-audit.yml` (job `guardrail-audit`): executa `tools/scripts/audit_guardrails.py --validate-lint-coverage true`, falhando o CI se qualquer `foundry.toml` ou `package.json` com scripts `lint`/`typecheck` estiver sem cobertura em CI ou em `.pre-commit-config.yaml`.

### Testes Rust do Tauri (`arkhe-ui/src-tauri`)

O job paralelo `tauri-tests` em `.github/workflows/arkhe-ui-ci.yml` executa os testes Rust do aplicativo desktop Tauri v2. No Linux, instale as bibliotecas de sistema antes de executar `cargo test`:

```bash
sudo apt-get update && sudo apt-get install -y \
  libwebkit2gtk-4.1-dev \
  libgtk-3-dev \
  libayatana-appindicator3-dev \
  librsvg2-dev
cd arkhe-ui/src-tauri
cargo test
```

## Guardrails de Python (Ruff em toda a árvore)

Workflow de CI: job `python-ruff` em `.github/workflows/lint-guardrails.yml`. A configuração do Ruff fica no `pyproject.toml` raiz (`[tool.ruff]` e `[tool.ruff.lint]`, mirando Python 3.10) e cobre toda a árvore do repositório sem filtros de diretório ou scripts com escopo de diff.

```bash
pip install ruff==0.17.6
ruff check .
ruff format --check .
```

Para formatar automaticamente os arquivos Python do repositório:

```bash
ruff format .
```

## Auditoria de Namespace de Invariantes (`arkhe-monorepo`)

Workflow de CI: `.github/workflows/lint-guardrails.yml`. Requer `ripgrep` (`rg`) no `PATH`.

```bash
bash arkhe-monorepo/tools/ci/check_invariants.sh
```

Caso utilize o git hook isolado do monorepo em vez de `pre-commit`:

```bash
git config core.hooksPath arkhe-monorepo/.githooks
```

## Release Verificado de WASM e Política Arkhe (`verification/arkhe-proof-release`)

O workflow do GitHub Actions `.github/workflows/build-verify-wasm.yml` é executado em:

- `pull_request` direcionado a `main` (alterando `verification/arkhe-proof-release/**` ou `.github/workflows/build-verify-wasm.yml`): executa testes de política, testes de despacho legado / replay SQLite, build WASM de produção + gate de tamanho de 380.000 bytes com `wasm-opt`, build do carregador nativo de admissão e envio dos artefatos de build. As etapas de assinatura OIDC e admissão assinada são puladas em pull requests porque PRs de forks não possuem `id-token: write` e `loader/src/production.rs` exige uma identidade de certificado `@refs/heads/`.
- `push` para `main` e `workflow_dispatch` manual: executa todas as verificações acima além da captura de confiança TUF do Cosign, assinatura keyless OIDC do GitHub com Rekor, verificação offline do Cosign e execução de admissão assinada do WASM (`verify-run`).

### Comandos de Verificação Local

Antes de executar os testes do workspace (ou após alterar `verification/arkhe-proof-release/Cargo.{toml,lock}` ou crates locais patcheados como `safe-core-monorepo/crates/arkhe-pqc-core`), valide o alinhamento do `Cargo.lock` a partir da raiz do repositório (também executado pelo hook `cargo-lock-proof-release` em `.pre-commit-config.yaml` e pelo workflow `.github/workflows/reusable-guardrail-audit.yml`):

```bash
cargo metadata --locked --format-version 1 --manifest-path verification/arkhe-proof-release/Cargo.toml > /dev/null
```

Execute todos os comandos abaixo a partir de `verification/arkhe-proof-release` (toolchain fixada em `verification/arkhe-proof-release/rust-toolchain.toml`, alvo `wasm32-unknown-unknown`):

```bash
cd verification/arkhe-proof-release
```

1. **Testes nativos de compatibilidade de política e testes adversariais**

```bash
mkdir -p artifacts
ARKHE_POLICY_VECTORS_OUT="$PWD/artifacts/policy-vectors.json" \
  cargo test --locked -p arkhe-verify-core --test policy_compatibility --test policy_adversarial
```

2. **Verificação de despacho legado e testes de atomicidade do journal SQLite, recuperação de falhas e replay**

```bash
cargo check --locked -p arkhe-host-dispatch
cargo test --locked -p arkhe-kernel --features sqlite-broker --test authenticated_dispatch --test broker_durable --test action_broker
```

3. **Build WASM de produção do verificador e gate de tamanho de 380.000 bytes**

```bash
cargo build --locked --profile wasm-release --target wasm32-unknown-unknown -p arkhe-policy-verify-wasm
wasm-opt -Oz --strip-debug \
  --enable-bulk-memory \
  --enable-nontrapping-float-to-int \
  --enable-sign-ext \
  --enable-mutable-globals \
  --enable-multivalue \
  --enable-reference-types \
  target/wasm32-unknown-unknown/wasm-release/arkhe_policy_verify_wasm.wasm \
  -o artifacts/arkhe-verify.wasm
```

Verifique se `artifacts/arkhe-verify.wasm` não excede `380000` bytes (`wc -c < artifacts/arkhe-verify.wasm`).

4. **Build do carregador nativo de admissão fixado**

```bash
cargo build --locked --manifest-path loader/Cargo.toml --bin release
```

## Despachante Unificado de CI do Monorepo (`.github/workflows/monorepo-ci.yml`)

Todos os pull requests e pushes para `main` são roteados por `.github/workflows/monorepo-ci.yml` para workflows reutilizáveis de componentes sob `.github/workflows/` e agregados pelo único job obrigatório `ci-gate`. Além disso, um gatilho noturno (`schedule` diário às `03:00 UTC`) executa todos os componentes com todas as flags ativas para detectar regressões entre subsistemas. Não coloque arquivos de workflow fora da pasta raiz `.github/workflows/`.

### 1. Higiene do Workspace e Workflows Somente na Raiz (`workspace-hygiene`)

Workflows de CI: `.github/workflows/monorepo-ci.yml`, `.github/workflows/workspace-hygiene.yml`.

```bash
python3 tools/scripts/check_workspace_hygiene.py
```

### 2. Crates Criptográficos ARKHE (`arkhe-crypto`)

Workflow de CI: `.github/workflows/arkhe-crypto-tests.yml` (`working-directory: arkhe-monorepo`).

```bash
cd arkhe-monorepo
cargo test -p arkhe-vss
cargo test -p arkhe-pacts
cargo test -p arkhe-stark
cargo test -p arkhe-crypto
cargo test -p arkhe-crypto --features bip322
cargo clippy -p arkhe-vss -p arkhe-pacts -p arkhe-stark -p arkhe-crypto --all-targets -- -D warnings
cargo clippy -p arkhe-crypto --all-targets --features bip322 -- -D warnings
```

### 3. Namespace de Auditoria (`audit-namespace`)

Workflow de CI: `.github/workflows/audit-namespace.yml` (`working-directory: arkhe-monorepo`). O Clippy é intencionalmente delimitado à cadeia de crates I624 (não `--workspace`) porque `hardy` exige MSRV 1.95.

```bash
cd arkhe-monorepo
bash tools/ci/check_invariants.sh
cargo test -p arkhe-invariant-registry
cargo test -p arkhe-blink-bridge
cargo clippy -p arkhe-invariant-registry -p arkhe-blink-bridge -p arkhe-cathedral-p2p --all-targets -- -D warnings
```

### 4. Verificação de Estabilidade de Campo (`field-stability`)

Workflow de CI: `.github/workflows/field-stability-verify.yml`.

```bash
cd arkhe-monorepo
cargo test -p arkhe-field-stability
cargo clippy -p arkhe-field-stability --all-targets --features experiments -- -D warnings
cargo run -p arkhe-field-stability --features experiments --bin e1
```

Núcleo Lean (`v4.33.1`) e verificação de modelo TLC (`v1.7.4`):

```bash
(cd arkhe-monorepo/src/lean/nuclei && lake build)
(
  cd arkhe-monorepo/packages/arkhe-field-stability/spec
  java -jar tla2tools.jar -config ArkheCoherenceLedger.cfg ArkheCoherenceLedger.tla
)
```

### 5. Verificador Litho (`litho-verifier`)

Workflow de CI: `.github/workflows/litho-verifier.yml` (`working-directory: arkhe-monorepo/litho-verifier`).

```bash
cd arkhe-monorepo/litho-verifier
pip install -r requirements.txt httpx
python litho_verifier_v310.py --test
python litho_verifier_v310.py specs_example.md --md-out reports/specs_example.md --json-out reports/specs_example.json
python litho_api.py &
API_PID=$!
sleep 3
curl -sf http://localhost:8000/health
curl -sf http://localhost:8000/equipment
kill "$API_PID"
```

### 6. Build e Verificação STARK do Bloco 470 (`bloco-470-stark`)

Workflow de CI: `.github/workflows/bloco-470-stark.yml` (apenas build, prova e verificação local; implantação na Sepolia está excluída). Exige Scarb `2.8.0` e `stone-cli`.

```bash
(cd arkhe-monorepo/bloco_470/stark/cairo && scarb build --release)
cd arkhe-monorepo/bloco_470
mkdir -p stark/proofs
for program in governance_consensus policy_evaluation; do
  stone-cli prove \
    --program "stark/cairo/target/release/${program}.casm.json" \
    --program-input "stark/inputs/${program}.json" \
    --output "stark/proofs/${program}_proof.json" \
    --public-output "stark/proofs/${program}_public.json" \
    --trace "stark/proofs/${program}_trace.bin"
  stone-cli verify \
    --proof "stark/proofs/${program}_proof.json" \
    --public-output "stark/proofs/${program}_public.json"
done
```

### 7. Testes Completos do Workspace `arkhe-monorepo` (`arkhe-monorepo-tests`)

Workflow de CI: `.github/workflows/arkhe-monorepo-tests.yml` (`working-directory: arkhe-monorepo`). Executa todos os 56 crates ativos do workspace (mantendo `packages/arkhe-ia-dtn` e `packages/arkhe-core` excluídos conforme `arkhe-monorepo/Cargo.toml`).

```bash
cd arkhe-monorepo
cargo test --workspace --no-fail-fast
```

### 8. Contratos Solidity `arkhe-allo` com Foundry (`arkhe-allo`)

Workflow de CI: `.github/workflows/arkhe-allo-foundry.yml` (`working-directory: arkhe-allo`, `solc 0.8.24` configurado em `arkhe-allo/foundry.toml`).

```bash
cd arkhe-allo
forge fmt --check
forge build
forge test -vvv
```

### 9. Workspace Rust Raiz (`root-rust`)

Workflow de CI: `.github/workflows/root-rust-tests.yml` (6 membros de workspace no `Cargo.toml` raiz).

```bash
cargo test --workspace --no-fail-fast
```

### 10. Suíte de Testes ARKHE (`arkhe-test`)

Workflow de CI: `.github/workflows/arkhe-test.yml` (`working-directory: arkhe-test`, configurado por `arkhe-test/pytest.ini`).

```bash
cd arkhe-test
pip install pytest
python -m pytest
```

### 11. Testes Python Raiz (`root-python`)

Workflow de CI: `.github/workflows/root-python-tests.yml` (dependências centrais de `pyproject.toml`, descoberta automática de `tests/test_*.py` em paralelo com `pytest-xdist`).

Verificação rápida bloqueante em pull requests (`core-tests`):

```bash
pip install "numpy>=1.24" "pyyaml>=6.0" pytest
python -m pytest \
  --ignore=tests/test_arkhe_rsi_jax.py \
  --ignore=tests/test_cathedral_integration_full.py \
  --ignore=tests/test_dkes_ntt.py \
  --ignore=tests/test_plastic_zkagi_v5.py \
  --ignore=tests/test_wormgraph_50.py \
  --ignore=tests/test_zkagi_pipeline.py
```

Verificação completa agendada / `main` (`optional-ml-tests`, em modo *fail-closed* em `push` para `main`, `schedule` noturno e `workflow_dispatch`; código de saída `5` indica que todos os testes da suíte foram pulados via `pytest.importorskip`):

```bash
for suite in \
  tests/test_arkhe_rsi_jax.py \
  tests/test_cathedral_integration_full.py \
  tests/test_dkes_ntt.py \
  tests/test_plastic_zkagi_v5.py \
  tests/test_wormgraph_50.py \
  tests/test_zkagi_pipeline.py; do
  python -m pytest "$suite"
  rc=$?
  if [[ "$rc" -ne 0 && "$rc" -ne 5 ]]; then
    exit "$rc"
  fi
done
```

- **Triagem de legado da Fase 1 (`legacy-triage`)**: executa em paralelo os arquivos listados em `.github/root-python-phase1-triage.txt` e publica JUnit XML. Ao corrigir um arquivo, remova-o de `.github/root-python-phase1-triage.txt`; ao colocá-lo em quarentena, mova-o para `tests/quarantine/` e remova a entrada correspondente. Critério de saída da Fase 1: zerar `.github/root-python-phase1-triage.txt` em até 14 dias / 2 sprints e promover para a Fase 2.

### 10. Workspace Completo `arkhe-monorepo` com `cargo-nextest` (`arkhe-monorepo-tests`)

Workflow de CI: `.github/workflows/arkhe-monorepo-tests.yml` (configuração JUnit em `arkhe-monorepo/.config/nextest.toml`). Executa os crates ativos do workspace em 4 shards paralelos (`--partition hash:i/4`) com artefatos JUnit XML distintos por shard (`nextest-junit-shard-1..4`).

```bash
cd arkhe-monorepo
cargo nextest run --workspace \
  --exclude arkhe-epistemic \
  --exclude arkhe-gpu \
  --exclude arkhe-lean-bridge \
  --exclude arkhe-orchestrator-gate \
  --exclude arkhe-safe-manifold \
  --profile ci --no-fail-fast
```

Na Fase 1, os crates saudáveis bloqueiam imediatamente em `ci-gate`, enquanto os 5 crates com falhas pré-existentes (`arkhe-epistemic`, `arkhe-gpu`, `arkhe-lean-bridge`, `arkhe-orchestrator-gate`, `arkhe-safe-manifold`) rodam no job de triagem `nextest-phase1-triage` com artefato `nextest-junit-phase1-triage`. Critério de saída da Fase 1: 0 falhas por 5 execuções noturnas consecutivas (ou isolamento explícito dos testes Lean) em até 14 dias / 2 sprints para ativar `enforce_triage: true` (Fase 2).

### 11. Contratos Foundry (`arkhe-allo-foundry`)

Workflow de CI: `.github/workflows/arkhe-allo-foundry.yml` (`working-directory: arkhe-allo`). Executa todas as 8 suítes Foundry (42 testes) e valida regressões de gás contra `arkhe-allo/.gas-snapshot`, mantendo `solc = "0.8.24"` e `auto_detect_solc = false` em `arkhe-allo/foundry.toml`.

```bash
cd arkhe-allo
forge fmt --check
forge build
forge test -vvv
forge snapshot --check
```

### 12. Interface Web (`arkhe-ui`)

Workflow de CI: `.github/workflows/arkhe-ui-ci.yml`.

Verificação rápida bloqueante em pull requests (`verify`):

```bash
cd arkhe-ui
npm ci
npm run lint
npm run format:check
npm run build:wasm
npm run typecheck
npx vitest run --coverage
npm run build:app
npm run build-storybook
npx playwright test
```

Verificação visual dedicada (`chromatic`, executada após `verify`, pula sem erro quando `CHROMATIC_TOKEN` não está definido e falha fechado quando presente):

```bash
cd arkhe-ui
CHROMATIC_PROJECT_TOKEN="$CHROMATIC_TOKEN" npx chromatic
```

## Auditoria de Cadeia de Suprimentos de CI (`.github/workflows/**`)

Todas as referências externas `uses:` em `.github/workflows/**` devem estar fixadas em SHAs de commit de 40 caracteres hexadecimais (com comentário da versão), sem pipes remotos não verificados (`curl | sh`) nem `git clone` não fixado em etapas shell.

Workflows de CI: `.github/workflows/ci-supply-chain-guard.yml` e `.github/workflows/reusable-ci-supply-chain-guard.yml`.

Execute a verificação localmente na raiz do repositório:

```bash
python3 tools/scripts/ci_supply_chain_guard.py --repo-root .
zizmor --offline .github/workflows
```

## Detecção Dinâmica de Crates Cargo Afetados (`cargo-affected-changes`)

Os workflows `.github/workflows/arkhe-ui-ci.yml` (jobs `changes` e `arkhe-ui-ci-gate`) e `.github/workflows/build-verify-wasm.yml` (jobs `changes` e `build-verify-wasm-gate`) utilizam a ação composta compartilhada `.github/actions/cargo-affected-changes` para resolver automaticamente dependências locais transitivas (`path` e `workspace = true`) a partir dos manifestos `Cargo.toml` com Python `tomllib`, sem listas manuais de caminhos em YAML.

Antes de enviar alterações, execute o detector localmente na raiz do repositório para conferir quais crates são monitorados e se o diff atual aciona o workflow:

```bash
python3 .github/actions/cargo-affected-changes/cargo_affected_changes.py \
  --manifest safe-core-monorepo/crates/arkhe-verify-wasm/Cargo.toml \
  --manifest arkhe-ui/src-tauri/Cargo.toml \
  --extra-path 'arkhe-ui/**' \
  --extra-path 'toolchain-manifest.json' \
  --extra-path '.github/workflows/arkhe-ui-ci.yml' \
  --base-ref origin/main \
  --head-ref HEAD

python3 .github/actions/cargo-affected-changes/cargo_affected_changes.py \
  --manifest verification/arkhe-proof-release/Cargo.toml \
  --manifest verification/arkhe-proof-release/loader/Cargo.toml \
  --extra-path 'verification/arkhe-proof-release/**' \
  --extra-path '.github/workflows/build-verify-wasm.yml' \
  --base-ref origin/main \
  --head-ref HEAD
```

Para executar a suíte de testes unitários do detector:

```bash
python3 -m unittest tests/test_cargo_affected_changes.py -v
```

## Provas Lean de Governança e Validadores Python (`src/Governance`)

Workflow de CI: job `lean-check` em `.github/workflows/governance-lean.yml`. Compila os módulos Lean 4 em `src/Governance/`, audita axiomas e cobertura Lake, executa a matriz C99 de kernels de governança e valida os módulos Python migrados de `arkhe-validators` (`rafael-arkhe/arkhe-chain`, em `python/arkhe-validators/src/arkhe_validators/`) via `ctypes`.

Para reproduzir localmente a etapa de paridade e os testes Python após `lake build` em `src/Governance/` (com `arkhe-validators` clonado em `.arkhe-validators/` ou instalado no ambiente):

```bash
python3 tools/scripts/sync_params.py --check
python3 tools/scripts/run_governance_c_matrix.py --check-coverage

ARKHE_LEAN_LIBDIR="$(cd src/Governance && lake env lean --print-libdir)"
export ARKHE_LEAN_LIBDIR
export ARKHE_GOVERNANCE_LIB="${PWD}/src/Governance/.lake/build/lib/libgovernance__proofs_Governance.so"
export PYTHONPATH="${PWD}/.arkhe-validators/python/arkhe-validators/src:${PWD}/.arkhe-validators/python/arkhe-validators/src/arkhe_validators${PYTHONPATH:+:${PYTHONPATH}}"

python3 -m toon_ledger
python3 -m likelihood_analysis
python3 -m cluster_client
python3 -m unittest discover -s tests -p test_governance_validators.py -v
python3 -m unittest discover -s tests -p test_governance_parity.py -v
```

<!-- BEGIN: guardrail-ci-parity -->
## Guardrails Python de CI (Paridade Local)

Comandos gerenciados automaticamente por `sync_guardrail_parity.py` para manter paridade local com `.github/workflows/*.yml`:

```bash
python3 tools/scripts/check_agievm_seams_parity.py
```
<!-- END: guardrail-ci-parity -->
