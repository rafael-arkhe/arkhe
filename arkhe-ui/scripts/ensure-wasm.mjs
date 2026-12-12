#!/usr/bin/env node
/**
 * Ensures the `@arkhe/verify-wasm` workspace package (`packages/verify-wasm/dist/`)
 * exists, is valid, and is newer than the Rust crate sources before running
 * `arkhe-ui` dev, build, typecheck, or test commands.
 *
 * Uses only Node built-in modules (`node:child_process`, `node:fs`, `node:path`)
 * so it runs identically on Linux, macOS, and Windows.
 *
 * Usage:
 *   node scripts/ensure-wasm.mjs [--force]
 */
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';

const TARGET_TRIPLE = 'wasm32-unknown-unknown';
const CRATE_NAME = 'arkhe-verify-wasm';
const WORKSPACE_PACKAGE_NAME = '@arkhe/verify-wasm';
const REQUIRED_OUTPUTS = [
  'arkhe_verify_wasm.js',
  'arkhe_verify_wasm.d.ts',
  'arkhe_verify_wasm_bg.wasm',
  'arkhe_verify_wasm_bg.wasm.d.ts',
];

const SCRIPT_DIR = import.meta.dirname;
const UI_ROOT = path.resolve(SCRIPT_DIR, '..');
const REPO_ROOT = path.resolve(UI_ROOT, '..');
const MONOREPO_DIR = path.join(REPO_ROOT, 'safe-core-monorepo');
const CRATE_DIR = path.join(MONOREPO_DIR, 'crates', CRATE_NAME);
const CARGO_TOML_PATH = path.join(CRATE_DIR, 'Cargo.toml');
const CRATE_SRC_DIR = path.join(CRATE_DIR, 'src');
const WORKSPACE_PKG_DIR = path.join(UI_ROOT, 'packages', 'verify-wasm');
const WORKSPACE_PKG_JSON_PATH = path.join(WORKSPACE_PKG_DIR, 'package.json');
const WORKSPACE_DIST_DIR = path.join(WORKSPACE_PKG_DIR, 'dist');

const force = process.argv.slice(2).some((arg) => arg === '--force' || arg === '-f');

function fail(message) {
  console.error(`[build:wasm] ${message}`);
  process.exit(1);
}

function validateWorkspacePackageManifest() {
  if (!existsSync(WORKSPACE_PKG_JSON_PATH)) {
    fail(`Missing workspace package manifest: ${WORKSPACE_PKG_JSON_PATH}`);
  }

  let manifest;
  try {
    manifest = JSON.parse(readFileSync(WORKSPACE_PKG_JSON_PATH, 'utf8'));
  } catch (error) {
    fail(
      `Invalid JSON in ${WORKSPACE_PKG_JSON_PATH}: ${error instanceof Error ? error.message : String(error)}`,
    );
  }

  if (manifest.name !== WORKSPACE_PACKAGE_NAME) {
    fail(
      `Expected workspace package name \`${WORKSPACE_PACKAGE_NAME}\` in ${WORKSPACE_PKG_JSON_PATH}, found \`${manifest.name ?? ''}\`.`,
    );
  }
  if (manifest.private !== true) {
    fail(`Workspace package \`${WORKSPACE_PACKAGE_NAME}\` must declare \`"private": true\`.`);
  }
  if (!manifest.exports || typeof manifest.exports !== 'object' || !manifest.exports['.']) {
    fail(`Workspace package \`${WORKSPACE_PACKAGE_NAME}\` must declare explicit \`exports\`.`);
  }
}

function newestMtimeInDir(dirPath) {
  let newest = 0;
  for (const entry of readdirSync(dirPath, { withFileTypes: true })) {
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      newest = Math.max(newest, newestMtimeInDir(fullPath));
    } else if (entry.isFile()) {
      newest = Math.max(newest, statSync(fullPath).mtimeMs);
    }
  }
  return newest;
}

function isWorkspaceDistUpToDate() {
  let oldestOutput = Infinity;
  for (const fileName of REQUIRED_OUTPUTS) {
    const filePath = path.join(WORKSPACE_DIST_DIR, fileName);
    if (!existsSync(filePath)) {
      return false;
    }
    const stats = statSync(filePath);
    if (!stats.isFile()) {
      return false;
    }
    oldestOutput = Math.min(oldestOutput, stats.mtimeMs);
  }

  if (!existsSync(CARGO_TOML_PATH) || !existsSync(CRATE_SRC_DIR)) {
    return false;
  }

  const newestInput = Math.max(
    statSync(CARGO_TOML_PATH).mtimeMs,
    statSync(WORKSPACE_PKG_JSON_PATH).mtimeMs,
    newestMtimeInDir(CRATE_SRC_DIR),
  );

  return oldestOutput >= newestInput;
}

function runCapture(command, args, options = {}) {
  return spawnSync(command, args, {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    ...options,
  });
}

function runInherited(command, args, options = {}) {
  const result = spawnSync(command, args, {
    stdio: 'inherit',
    ...options,
  });
  if (result.error) {
    fail(`Failed to execute \`${command}\`: ${result.error.message}`);
  }
  if (result.status !== 0) {
    process.exit(result.status ?? 1);
  }
}

function checkCargo() {
  const res = runCapture('cargo', ['--version']);
  if (res.error || res.status !== 0) {
    fail(
      'Missing required tool `cargo` (Rust toolchain).\n' +
        'Install Rust via rustup: https://rustup.rs/\n' +
        'Then add the WASM target with:\n' +
        `  rustup target add ${TARGET_TRIPLE}`,
    );
  }
}

function checkWasmTarget() {
  const rustupRes = runCapture('rustup', ['target', 'list', '--installed']);
  if (!rustupRes.error && rustupRes.status === 0) {
    const installedTargets = rustupRes.stdout
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
    if (installedTargets.includes(TARGET_TRIPLE)) {
      return;
    }
    fail(
      `Missing Rust target \`${TARGET_TRIPLE}\`.\n` +
        'Install it with:\n' +
        `  rustup target add ${TARGET_TRIPLE}`,
    );
  }

  // Fallback when rustup is unavailable (e.g., system/Nix Rust installation).
  const rustcRes = runCapture('rustc', ['--print', 'sysroot']);
  if (!rustcRes.error && rustcRes.status === 0) {
    const sysroot = rustcRes.stdout.trim();
    const targetLibDir = path.join(sysroot, 'lib', 'rustlib', TARGET_TRIPLE, 'lib');
    if (existsSync(targetLibDir)) {
      return;
    }
  }

  fail(
    `Missing Rust target \`${TARGET_TRIPLE}\`.\n` +
      'Install it with:\n' +
      `  rustup target add ${TARGET_TRIPLE}`,
  );
}

function resolveExpectedWasmBindgenVersion() {
  const res = runCapture('cargo', ['tree', '-p', CRATE_NAME, '-i', 'wasm-bindgen'], {
    cwd: MONOREPO_DIR,
  });
  if (res.error || res.status !== 0) {
    const details = (res.stderr || res.stdout || '').trim();
    fail(`Failed to resolve expected \`wasm-bindgen\` version via \`cargo tree\`.\n${details}`);
  }

  const match = res.stdout.match(/^wasm-bindgen v([0-9.]+)/m);
  if (!match) {
    fail(
      `Could not parse \`wasm-bindgen\` version from \`cargo tree -p ${CRATE_NAME} -i wasm-bindgen\` output:\n${res.stdout}`,
    );
  }
  return match[1];
}

function checkWasmBindgen(expectedVersion) {
  const installCmd = `cargo install wasm-bindgen-cli --version ${expectedVersion} --locked`;
  const res = runCapture('wasm-bindgen', ['--version']);
  if (res.error || res.status !== 0) {
    fail(
      `Missing required tool \`wasm-bindgen\` (expected v${expectedVersion} to match \`${CRATE_NAME}\`).\n` +
        'Install the exact matching version with:\n' +
        `  ${installCmd}`,
    );
  }

  const match = res.stdout.match(/wasm-bindgen\s+([0-9.]+)/);
  const installedVersion = match ? match[1] : res.stdout.trim();
  if (installedVersion !== expectedVersion) {
    fail(
      `\`wasm-bindgen\` version mismatch: found ${installedVersion}, but \`${CRATE_NAME}\` resolved ${expectedVersion}.\n` +
        'The CLI schema version must match the crate exactly. Install the matching version with:\n' +
        `  ${installCmd}`,
    );
  }
}

function main() {
  validateWorkspacePackageManifest();

  if (!existsSync(MONOREPO_DIR) || !existsSync(CRATE_DIR)) {
    fail(`Could not locate \`${CRATE_NAME}\` crate at ${CRATE_DIR}.`);
  }

  if (!force && isWorkspaceDistUpToDate()) {
    console.log(
      `[build:wasm] ${WORKSPACE_PACKAGE_NAME} dist/ is up to date — skipping Cargo build.`,
    );
    return;
  }

  checkCargo();
  checkWasmTarget();
  const expectedVersion = resolveExpectedWasmBindgenVersion();
  checkWasmBindgen(expectedVersion);

  console.log(
    `[build:wasm] Building ${CRATE_NAME} for ${WORKSPACE_PACKAGE_NAME} (${TARGET_TRIPLE}, wasm-bindgen ${expectedVersion})...`,
  );

  runInherited('cargo', ['build', '--release', '--target', TARGET_TRIPLE, '-p', CRATE_NAME], {
    cwd: MONOREPO_DIR,
  });

  mkdirSync(WORKSPACE_DIST_DIR, { recursive: true });

  runInherited(
    'wasm-bindgen',
    [
      '--target',
      'web',
      '--out-dir',
      WORKSPACE_DIST_DIR,
      path.join('target', TARGET_TRIPLE, 'release', 'arkhe_verify_wasm.wasm'),
    ],
    { cwd: MONOREPO_DIR },
  );

  for (const fileName of REQUIRED_OUTPUTS) {
    const filePath = path.join(WORKSPACE_DIST_DIR, fileName);
    if (!existsSync(filePath)) {
      fail(`Expected build artifact was not generated: ${filePath}`);
    }
  }

  console.log(
    `[build:wasm] Built and validated ${WORKSPACE_PACKAGE_NAME} in ${WORKSPACE_DIST_DIR}.`,
  );
}

main();
