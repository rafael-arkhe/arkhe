# AGENTS.md

Guidelines and local CI parity commands for working in this repository.

## Rust Workspaces (`safe-core-monorepo` and `arkhe-monorepo`)

Both Rust workspaces define shared formatting rules in `rustfmt.toml` and workspace lint policies via `[workspace.lints]` in their root `Cargo.toml` (inherited by all workspace members via `[lints] workspace = true`).

The GitHub Actions workflow `.github/workflows/rust-lint-format.yml` enforces formatting and Clippy checks on every pull request and push to `main`. `.github/workflows/safe-core-monorepo.yml`, `.github/workflows/agent-vm.yml`, and `.github/workflows/web3-security.yml` compile and test with strict compiler warnings (`RUSTFLAGS="-D warnings"`).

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

### Pre-Commit Hooks and Git Blame

- Install local pre-commit hooks matching CI using `.pre-commit-config.yaml`:

```bash
pre-commit install
```

- Configure `git blame` to ignore the baseline workspace-wide formatting commits recorded in `.git-blame-ignore-revs`:

```bash
git config blame.ignoreRevsFile .git-blame-ignore-revs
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
cargo build --locked --profile wasm-release --target wasm32-unknown-unknown -p arkhe-verify-wasm
wasm-opt -Oz --strip-debug \
  --enable-bulk-memory \
  --enable-nontrapping-float-to-int \
  --enable-sign-ext \
  --enable-mutable-globals \
  --enable-multivalue \
  --enable-reference-types \
  target/wasm32-unknown-unknown/wasm-release/arkhe_verify_wasm.wasm \
  -o artifacts/arkhe-verify.wasm
```

Verify that `artifacts/arkhe-verify.wasm` does not exceed `380000` bytes (`wc -c < artifacts/arkhe-verify.wasm`).

4. **Pinned native admission loader build**

```bash
cargo build --locked --manifest-path loader/Cargo.toml --bin release
```
