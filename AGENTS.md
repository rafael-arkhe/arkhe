# AGENTS.md

Guidelines and local CI parity commands for working in this repository.

## Política Linguística `pt-BR` e Glossário Canônico

O ecossistema Arkhe adota **português brasileiro (`pt-BR`)** como idioma canônico para interfaces, arquivos HTML (`<html lang="pt-BR">`), catálogos i18n e documentação operacional.

- **Fonte única de verdade (glossário versionado):** `governance/ptbr-glossary.v1.json` (validado por `governance/ptbr-glossary.schema.json`)
- **Referência legível gerada automaticamente:** [`docs/GLOSSARIO-PT-BR.md`](docs/GLOSSARIO-PT-BR.md)
- **Workflow reutilizável centralizado:** `.github/workflows/reusable-ptbr-guard.yml` (invocado em `.github/workflows/ptbr-governance.yml` e no `ci-gate` de `.github/workflows/monorepo-ci.yml`)
- **Linha de base de dívida legada:** `.github/ptbr-baseline.json`

### Execução Local do Validador `pt-BR`

```bash
# Validar o schema do glossário e verificar sincronização de docs/GLOSSARIO-PT-BR.md
python3 tools/scripts/generate_ptbr_glossary_doc.py --check

# Executar os 4 verificadores (HTML lang, léxico pt-PT, catálogos i18n, idioma de docs)
python3 tools/scripts/ptbr_guard.py \
  --repo-root . \
  --glossary governance/ptbr-glossary.v1.json \
  --baseline .github/ptbr-baseline.json \
  --report-out ptbr-audit-report.json
```

### Como Atualizar o Glossário ou a Linha de Base

1. Ao adicionar ou alterar termos em `governance/ptbr-glossary.v1.json`, regenere a documentação com `python3 tools/scripts/generate_ptbr_glossary_doc.py`.
2. Ao quitar dívidas legadas (por exemplo, migrar um arquivo HTML para `lang="pt-BR"`, traduzir chaves i18n ou eliminar termos `pt-PT`), atualize `.github/ptbr-baseline.json` executando:

```bash
python3 tools/scripts/ptbr_guard.py \
  --repo-root . \
  --glossary governance/ptbr-glossary.v1.json \
  --baseline .github/ptbr-baseline.json \
  --update-baseline
```

## Rust Workspaces (`safe-core-monorepo` and `arkhe-monorepo`)

Both Rust workspaces define shared formatting rules in `rustfmt.toml` and workspace lint policies via `[workspace.lints]` in their root `Cargo.toml` (inherited by all workspace members via `[lints] workspace = true`).

The GitHub Actions workflow `.github/workflows/rust-lint-format.yml` enforces formatting and Clippy checks on every pull request and push to `main`. `.github/workflows/safe-core-monorepo.yml` compiles and tests with strict compiler warnings (`RUSTFLAGS="-D warnings"`).

### Local Lint, Format, and Test Commands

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

### Git Blame for Baseline Formatting Commits

Configure `git blame` to ignore the baseline workspace-wide formatting commits recorded in `.git-blame-ignore-revs`:

```bash
git config blame.ignoreRevsFile .git-blame-ignore-revs
```

## Pre-commit Guardrails

This repository uses the [`pre-commit`](https://pre-commit.com/) framework configured in `.pre-commit-config.yaml` to run Ruff, Biome, `arkhe-monorepo` invariant checks, and Rust `rustfmt`/`clippy` checks locally before commit.

```bash
pip install pre-commit
pre-commit install
```

Run all configured hooks across the repository at any time:

```bash
pre-commit run --all-files
```

Validate the pre-commit configuration after editing `.pre-commit-config.yaml`:

```bash
pre-commit validate-config
```

## Frontend Guardrails (`arkhe-ui`)

CI workflow: `.github/workflows/arkhe-ui-ci.yml`. All lint, format, and typecheck steps run in strict mode.

```bash
cd arkhe-ui
npm ci
npm run lint
npm run format:check
npm run typecheck
```

To auto-format files in `arkhe-ui/` with Biome:

```bash
cd arkhe-ui
npm run format
```

Note: `npm run typecheck` checks both `arkhe-ui/tsconfig.json` and `arkhe-ui/tsconfig.node.json`. Checking `tsconfig.json` requires the `arkhe-verify-wasm` `pkg-web` artifact built from `safe-core-monorepo` (see `.github/workflows/arkhe-ui-ci.yml`).

## Python Guardrails (`arkhe-test/`, `tools/scripts/`)

CI workflow: `.github/workflows/lint-guardrails.yml`. Ruff configuration lives in root `pyproject.toml` (`[tool.ruff]` and `[tool.ruff.lint]`, targeting Python 3.10).

```bash
pip install ruff==0.17.6
ruff check arkhe-test tools/scripts
ruff format --check arkhe-test tools/scripts
```

To auto-format Python files in scope:

```bash
ruff format arkhe-test tools/scripts
```

## Monorepo Invariant Namespace Audit (`arkhe-monorepo`)

CI workflow: `.github/workflows/lint-guardrails.yml`. Requires `ripgrep` (`rg`) in `PATH`.

```bash
bash arkhe-monorepo/tools/ci/check_invariants.sh
```

If using the standalone monorepo git hook instead of `pre-commit`:

```bash
git config core.hooksPath arkhe-monorepo/.githooks
```

## Verified Arkhe WASM and Policy Release (`verification/arkhe-proof-release`)

The GitHub Actions workflow `.github/workflows/build-verify-wasm.yml` runs on:

- `pull_request` targeting `main` (touching `verification/arkhe-proof-release/**` or `.github/workflows/build-verify-wasm.yml`): runs policy tests, legacy dispatch / SQLite replay tests, production WASM build + `wasm-opt` 380,000-byte size gate, native admission loader build, and uploads build artifacts. OIDC signing and signed admission steps are skipped on pull requests because fork PRs lack `id-token: write` and `loader/src/production.rs` requires a `@refs/heads/` certificate identity.
- `push` to `main` and manual `workflow_dispatch`: runs all checks above plus Cosign TUF trust capture, GitHub OIDC keyless signing with Rekor, offline Cosign verification, and signed WASM admission execution (`verify-run`).

### Local Verification Commands

Run all commands below from `verification/arkhe-proof-release` (pinned toolchain in `verification/arkhe-proof-release/rust-toolchain.toml`, target `wasm32-unknown-unknown`):

```bash
cd verification/arkhe-proof-release
```

1. **Native policy compatibility and adversarial tests**

```bash
mkdir -p artifacts
ARKHE_POLICY_VECTORS_OUT="$PWD/artifacts/policy-vectors.json" \
  cargo test --locked -p arkhe-verify-core --test policy_compatibility --test policy_adversarial
```

2. **Legacy dispatch check and SQLite journal atomicity, crash recovery, and replay tests**

```bash
cargo check --locked -p arkhe-host-dispatch
cargo test --locked -p arkhe-kernel --features sqlite-broker --test authenticated_dispatch --test broker_durable --test action_broker
```

3. **Production verifier WASM build and 380,000-byte size gate**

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

Verify that `artifacts/arkhe-verify.wasm` does not exceed `380000` bytes (`wc -c < artifacts/arkhe-verify.wasm`).

4. **Pinned native admission loader build**

```bash
cargo build --locked --manifest-path loader/Cargo.toml --bin release
```

## Unified Monorepo CI Dispatcher (`.github/workflows/monorepo-ci.yml`)

All pull requests and pushes to `main` are routed by `.github/workflows/monorepo-ci.yml` to reusable component workflows under `.github/workflows/` and aggregated by the single required `ci-gate` job. Do not place workflow files outside root `.github/workflows/`.

### 1. Workspace Hygiene & Root-Only Workflows (`workspace-hygiene`)

CI workflows: `.github/workflows/monorepo-ci.yml`, `.github/workflows/workspace-hygiene.yml`.

```bash
python3 tools/scripts/check_workspace_hygiene.py
```

### 2. ARKHE Crypto Crates (`arkhe-crypto`)

CI workflow: `.github/workflows/arkhe-crypto-tests.yml` (`working-directory: arkhe-monorepo`).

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

### 3. Audit Namespace (`audit-namespace`)

CI workflow: `.github/workflows/audit-namespace.yml` (`working-directory: arkhe-monorepo`). Clippy is intentionally scoped to the I624 crate chain (not `--workspace`) because `hardy` requires MSRV 1.95.

```bash
cd arkhe-monorepo
bash tools/ci/check_invariants.sh
cargo test -p arkhe-invariant-registry
cargo test -p arkhe-blink-bridge
cargo clippy -p arkhe-invariant-registry -p arkhe-blink-bridge -p arkhe-p2p --all-targets -- -D warnings
```

### 4. Field Stability Verification (`field-stability`)

CI workflow: `.github/workflows/field-stability-verify.yml`.

```bash
cd arkhe-monorepo
cargo test -p arkhe-field-stability
cargo clippy -p arkhe-field-stability --all-targets --features experiments -- -D warnings
cargo run -p arkhe-field-stability --features experiments --bin e1
```

Lean kernel (`v4.33.1`) and TLC model check (`v1.7.4`):

```bash
(cd arkhe-monorepo/src/lean/nuclei && lake build)
(
  cd arkhe-monorepo/packages/arkhe-field-stability/spec
  java -jar tla2tools.jar -config ArkheCoherenceLedger.cfg ArkheCoherenceLedger.tla
)
```

### 5. Litho Verifier (`litho-verifier`)

CI workflow: `.github/workflows/litho-verifier.yml` (`working-directory: arkhe-monorepo/litho-verifier`).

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

### 6. Bloco 470 STARK Build & Verification (`bloco-470-stark`)

CI workflow: `.github/workflows/bloco-470-stark.yml` (build, prove, and local verify only; Sepolia deployment is excluded). Requires Scarb `2.8.0` and `stone-cli`.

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

### 7. Root Rust Workspace (`root-rust`)

CI workflow: `.github/workflows/root-rust-tests.yml` (6 workspace members in root `Cargo.toml`).

```bash
cargo test --workspace --no-fail-fast
```

### 8. ARKHE Test Suite (`arkhe-test`)

CI workflow: `.github/workflows/arkhe-test.yml` (`working-directory: arkhe-test`, configured by `arkhe-test/pytest.ini`).

```bash
cd arkhe-test
pip install pytest
python -m pytest
```

### 9. Root Python Tests (`root-python`)

CI workflow: `.github/workflows/root-python-tests.yml` (core dependencies from `pyproject.toml`; optional ML suites run in an isolated non-blocking matrix job).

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

Optional ML suites (non-blocking):

```bash
python -m pytest \
  tests/test_arkhe_rsi_jax.py \
  tests/test_cathedral_integration_full.py \
  tests/test_dkes_ntt.py \
  tests/test_plastic_zkagi_v5.py \
  tests/test_wormgraph_50.py \
  tests/test_zkagi_pipeline.py
```

