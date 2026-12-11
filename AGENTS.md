# AGENTS.md

Guidelines and local CI parity commands for working in this repository.

## Pre-commit Guardrails

This repository uses the [`pre-commit`](https://pre-commit.com/) framework configured in `.pre-commit-config.yaml` to run Ruff, Biome, and `arkhe-monorepo` invariant checks locally before commit.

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
