# AGENTS.md

Diretrizes e comandos locais de paridade com a CI para trabalhar neste repositório.

## Workspaces Rust (`safe-core-monorepo` e `arkhe-monorepo`)

Ambos os workspaces Rust definem regras compartilhadas de formatação em `rustfmt.toml` e políticas de lint do workspace via `[workspace.lints]` em seus `Cargo.toml` raiz (herdados por todos os membros do workspace via `[lints] workspace = true`).

O workflow do GitHub Actions `.github/workflows/rust-lint-format.yml` impõe verificações de formatação e Clippy em todo pull request e push para `main`. `.github/workflows/safe-core-monorepo.yml` compila e testa com avisos estritos do compilador (`RUSTFLAGS="-D warnings"`).

### Comandos Locais de Lint, Formatação e Teste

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
cargo test -p arkhe-vss -p arkhe-pacts -p arkhe-stark -p arkhe-crypto
```

### Git Blame para Commits de Formatação de Linha de Base

Configure o `git blame` para ignorar os commits de formatação de linha de base em todo o workspace registrados em `.git-blame-ignore-revs`:

```bash
git config blame.ignoreRevsFile .git-blame-ignore-revs
```

## Guardrails de Pre-commit

Este repositório utiliza o framework [`pre-commit`](https://pre-commit.com/) configurado em `.pre-commit-config.yaml` para executar Ruff, Biome, verificações de invariantes do `arkhe-monorepo` e verificações Rust `rustfmt`/`clippy` localmente antes do commit.

```bash
pip install pre-commit
pre-commit install
```

Execute todos os hooks configurados em todo o repositório a qualquer momento:

```bash
pre-commit run --all-files
```

Valide a configuração de pre-commit após editar `.pre-commit-config.yaml`:

```bash
pre-commit validate-config
```

## Guardrails de Frontend (`arkhe-ui`)

Workflow de CI: `.github/workflows/arkhe-ui-ci.yml`. Todas as etapas de lint, formatação e verificação de tipos rodam em modo estrito.

```bash
cd arkhe-ui
npm ci
npm run lint
npm run format:check
npm run typecheck
```

Para autoformatar arquivos em `arkhe-ui/` com Biome:

```bash
cd arkhe-ui
npm run format
```

Nota: `npm run typecheck` verifica tanto `arkhe-ui/tsconfig.json` quanto `arkhe-ui/tsconfig.node.json`. A verificação de `tsconfig.json` exige o artefato `pkg-web` de `arkhe-verify-wasm` compilado a partir de `safe-core-monorepo` (veja `.github/workflows/arkhe-ui-ci.yml`).

## Guardrails de Python (`arkhe-test/`, `tools/scripts/`)

Workflow de CI: `.github/workflows/lint-guardrails.yml`. A configuração do Ruff fica no `pyproject.toml` raiz (`[tool.ruff]` e `[tool.ruff.lint]`, direcionado para Python 3.10).

```bash
pip install ruff==0.17.6
ruff check arkhe-test tools/scripts
ruff format --check arkhe-test tools/scripts
```

Para autoformatar os arquivos Python no escopo:

```bash
ruff format arkhe-test tools/scripts
```

## Auditoria de Namespace de Invariantes do Monorepo (`arkhe-monorepo`)

Workflow de CI: `.github/workflows/lint-guardrails.yml`. Requer `ripgrep` (`rg`) no `PATH`.

```bash
bash arkhe-monorepo/tools/ci/check_invariants.sh
```

Se estiver usando o git hook independente do monorepo em vez do `pre-commit`:

```bash
git config core.hooksPath arkhe-monorepo/.githooks
```

## Release Verificada de WASM e Política do Arkhe (`verification/arkhe-proof-release`)

O workflow do GitHub Actions `.github/workflows/build-verify-wasm.yml` é executado em:

- `pull_request` direcionado a `main` (modificando `verification/arkhe-proof-release/**` ou `.github/workflows/build-verify-wasm.yml`): executa testes de política, testes de despacho legado / replay SQLite, build WASM de produção + gate de tamanho de 380.000 bytes com `wasm-opt`, build do carregador nativo de admissão e upload de artefatos de build. As etapas de assinatura OIDC e admissão assinada são ignoradas em pull requests porque PRs de forks não possuem `id-token: write` e `loader/src/production.rs` exige uma identidade de certificado `@refs/heads/`.
- `push` para `main` e `workflow_dispatch` manual: executa todas as verificações acima, além de captura de confiança TUF do Cosign, assinatura keyless via GitHub OIDC com Rekor, verificação offline do Cosign e execução de admissão WASM assinada (`verify-run`).

### Comandos Locais de Verificação

Execute todos os comandos abaixo a partir de `verification/arkhe-proof-release` (toolchain fixada em `verification/arkhe-proof-release/rust-toolchain.toml`, alvo `wasm32-unknown-unknown`):

```bash
cd verification/arkhe-proof-release
```

1. **Testes nativos de compatibilidade de política e adversariais**

```bash
mkdir -p artifacts
ARKHE_POLICY_VECTORS_OUT="$PWD/artifacts/policy-vectors.json" \
  cargo test --locked -p arkhe-verify-core --test policy_compatibility --test policy_adversarial
```

2. **Verificação de despacho legado e testes de atomicidade de journal SQLite, recuperação de falhas e replay**

```bash
cargo check --locked -p arkhe-host-dispatch
cargo test --locked -p arkhe-kernel --features sqlite-broker --test authenticated_dispatch --test broker_durable --test action_broker
```

3. **Build WASM do verificador de produção e gate de tamanho de 380.000 bytes**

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

4. **Build do carregador nativo de admissão com versão fixada**

```bash
cargo build --locked --manifest-path loader/Cargo.toml --bin release
```

## Despachante Unificado de CI do Monorepo (`.github/workflows/monorepo-ci.yml`)

Todos os pull requests e pushes para `main` são roteados por `.github/workflows/monorepo-ci.yml` para workflows reutilizáveis de componentes em `.github/workflows/` e agregados pelo único job obrigatório `ci-gate`. Não coloque arquivos de workflow fora de `.github/workflows/` na raiz.

### 1. Higiene do Workspace e Workflows Apenas na Raiz (`workspace-hygiene`)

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

Workflow de CI: `.github/workflows/audit-namespace.yml` (`working-directory: arkhe-monorepo`). O Clippy tem escopo intencional na cadeia de crates I624 (não `--workspace`) porque `hardy` exige MSRV 1.95.

```bash
cd arkhe-monorepo
bash tools/ci/check_invariants.sh
cargo test -p arkhe-invariant-registry
cargo test -p arkhe-blink-bridge
cargo clippy -p arkhe-invariant-registry -p arkhe-blink-bridge -p arkhe-p2p --all-targets -- -D warnings
```

### 4. Verificação de Estabilidade de Campo (`field-stability`)

Workflow de CI: `.github/workflows/field-stability-verify.yml`.

```bash
cd arkhe-monorepo
cargo test -p arkhe-field-stability
cargo clippy -p arkhe-field-stability --all-targets --features experiments -- -D warnings
cargo run -p arkhe-field-stability --features experiments --bin e1
```

Kernel Lean (`v4.33.1`) e verificação de modelo TLC (`v1.7.4`):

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

Workflow de CI: `.github/workflows/bloco-470-stark.yml` (apenas build, prova e verificação local; implantação na Sepolia está excluída). Requer Scarb `2.8.0` e `stone-cli`.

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

### 7. Workspace Rust Raiz (`root-rust`)

Workflow de CI: `.github/workflows/root-rust-tests.yml` (6 membros de workspace no `Cargo.toml` raiz).

```bash
cargo test --workspace --no-fail-fast
```

### 8. Suíte de Testes ARKHE (`arkhe-test`)

Workflow de CI: `.github/workflows/arkhe-test.yml` (`working-directory: arkhe-test`, configurado por `arkhe-test/pytest.ini`).

```bash
cd arkhe-test
pip install pytest
python -m pytest
```

### 9. Testes Python Raiz (`root-python`)

Workflow de CI: `.github/workflows/root-python-tests.yml` (dependências centrais de `pyproject.toml`; suítes opcionais de ML executam em um job de matriz isolado e não bloqueante).

```bash
pip install "numpy>=1.24" "pyyaml>=6.0" pytest
python -m pytest \
  tests/test_arkhe_stack.py \
  tests/test_cathedral_auto_canon.py \
  tests/test_cathedral_universal_arch_1093.py \
  tests/test_cathedral_windows.py \
  tests/test_memory_hierarchy_cathedral.py \
  tests/test_noetic_resonance.py \
  tests/test_orchestrator_v5.py \
  tests/test_orchestrator_v5_1.py \
  tests/test_post_cathedral_internet.py \
  tests/test_rsi_autonomous_1092.py \
  tests/test_substrate_1077_goose_mcp.py \
  tests/test_substrate_1078_antigravity_mcp.py \
  tests/test_universal_mind.py \
  tests/test_vector_theosis_1091_1.py
```

Suítes opcionais de ML (não bloqueantes):

```bash
python -m pytest \
  tests/test_arkhe_rsi_jax.py \
  tests/test_cathedral_integration_full.py \
  tests/test_dkes_ntt.py \
  tests/test_plastic_zkagi_v5.py \
  tests/test_wormgraph_50.py \
  tests/test_zkagi_pipeline.py
```
