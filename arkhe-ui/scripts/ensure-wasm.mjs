#!/usr/bin/env node
/**
 * Ensures the `@arkhe/verify-wasm` workspace package (`packages/verify-wasm/dist/`)
 * exists, is valid, and is newer than the Rust crate sources before running
 * `arkhe-ui` dev, build, typecheck, or test commands.
 *
 * When `cargo` is unavailable (or `--prebuilt` / `ARKHE_WASM_FORCE_PREBUILT=1`
 * is passed), falls back to downloading the pinned prebuilt `pkg-web/` tarball
 * defined in `scripts/wasm-prebuilt.json` and verifies its SHA-256 checksum
 * before extracting into `safe-core-monorepo/crates/arkhe-verify-wasm/pkg-web/`.
 *
 * Uses only Node built-in modules (`node:child_process`, `node:crypto`,
 * `node:fs`, `node:os`, `node:path`, `node:url`) so it runs identically on
 * Linux, macOS, and Windows.
 *
 * Usage:
 *   node scripts/ensure-wasm.mjs [--force] [--prebuilt]
 */
import { spawnSync } from 'node:child_process';
import { createHash, timingSafeEqual } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const TARGET_TRIPLE = 'wasm32-unknown-unknown';
const CRATE_NAME = 'arkhe-verify-wasm';
const WORKSPACE_PACKAGE_NAME = '@arkhe/verify-wasm';
const REQUIRED_OUTPUTS = [
  'arkhe_verify_wasm.js',
  'arkhe_verify_wasm.d.ts',
  'arkhe_verify_wasm_bg.wasm',
  'arkhe_verify_wasm_bg.wasm.d.ts',
];
const SHA256_HEX_RE = /^[a-f0-9]{64}$/;

const SCRIPT_DIR = import.meta.dirname;
const UI_ROOT = path.resolve(SCRIPT_DIR, '..');
const DEFAULT_MANIFEST_PATH = path.join(SCRIPT_DIR, 'wasm-prebuilt.json');
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..', '..');
const MONOREPO_DIR = path.join(REPO_ROOT, 'safe-core-monorepo');
const WORKSPACE_CARGO_TOML_PATH = path.join(MONOREPO_DIR, 'Cargo.toml');
const WORKSPACE_CARGO_LOCK_PATH = path.join(MONOREPO_DIR, 'Cargo.lock');
const CRATE_DIR = path.join(MONOREPO_DIR, 'crates', CRATE_NAME);
const CARGO_TOML_PATH = path.join(CRATE_DIR, 'Cargo.toml');
const CRATE_SRC_DIR = path.join(CRATE_DIR, 'src');
const WORKSPACE_PKG_DIR = path.join(UI_ROOT, 'packages', 'verify-wasm');
const WORKSPACE_PKG_JSON_PATH = path.join(WORKSPACE_PKG_DIR, 'package.json');
const WORKSPACE_DIST_DIR = path.join(WORKSPACE_PKG_DIR, 'dist');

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

export function isPkgWebUpToDate(pkgWebDir = PKG_WEB_DIR) {
  let oldestOutput = Infinity;
  for (const fileName of REQUIRED_OUTPUTS) {
    const filePath = path.join(pkgWebDir, fileName);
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

  let newestInput = 0;
  for (const workspaceFile of [WORKSPACE_CARGO_TOML_PATH, WORKSPACE_CARGO_LOCK_PATH]) {
    if (existsSync(workspaceFile)) {
      newestInput = Math.max(newestInput, statSync(workspaceFile).mtimeMs);
    }
  }

  for (const crateDir of collectWorkspaceCrateDirs(CRATE_DIR)) {
    const manifestPath = path.join(crateDir, 'Cargo.toml');
    if (existsSync(manifestPath)) {
      newestInput = Math.max(newestInput, statSync(manifestPath).mtimeMs);
    }
    const buildScriptPath = path.join(crateDir, 'build.rs');
    if (existsSync(buildScriptPath)) {
      newestInput = Math.max(newestInput, statSync(buildScriptPath).mtimeMs);
    }
    const srcDir = path.join(crateDir, 'src');
    if (existsSync(srcDir)) {
      newestInput = Math.max(newestInput, newestMtimeInDir(srcDir));
    }
  }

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

function hasCargo() {
  const res = runCapture('cargo', ['--version']);
  return !res.error && res.status === 0;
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

export function sha256Hex(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

export function verifySha256(buffer, expectedHex, label = 'prebuilt WASM tarball') {
  const normalizedExpected = String(expectedHex ?? '')
    .trim()
    .toLowerCase();
  if (!SHA256_HEX_RE.test(normalizedExpected)) {
    throw new Error(
      `Invalid or unpinned SHA-256 digest for ${label}: "${expectedHex}". ` +
        'Refusing to extract unverified artifact (fail-closed).',
    );
  }

  const actualHex = sha256Hex(buffer);
  const expectedBuf = Buffer.from(normalizedExpected, 'hex');
  const actualBuf = Buffer.from(actualHex, 'hex');
  if (!timingSafeEqual(expectedBuf, actualBuf)) {
    throw new Error(
      `SHA-256 integrity check failed for ${label}: expected ${normalizedExpected}, got ${actualHex}. ` +
        'Aborting extraction (fail-closed).',
    );
  }
  return actualHex;
}

export function parseSha256Sums(text, artifactName) {
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) {
      continue;
    }
    const match = line.match(/^([a-fA-F0-9]{64})\s+\*?(.+)$/);
    if (!match) {
      continue;
    }
    const [, digest, filePath] = match;
    if (path.posix.basename(filePath.trim()) === artifactName) {
      return digest.toLowerCase();
    }
  }
  return null;
}

async function fetchBytes(url) {
  if (url.startsWith('file://')) {
    return readFileSync(fileURLToPath(url));
  }
  const response = await fetch(url, { redirect: 'follow' });
  if (!response.ok) {
    throw new Error(`HTTP ${response.status} ${response.statusText} while fetching ${url}`);
  }
  return Buffer.from(await response.arrayBuffer());
}

export function loadPrebuiltManifest(env = process.env) {
  const manifestPath = env.ARKHE_WASM_PREBUILT_MANIFEST || DEFAULT_MANIFEST_PATH;
  if (!existsSync(manifestPath)) {
    throw new Error(`Prebuilt WASM manifest not found at ${manifestPath}.`);
  }
  const parsed = JSON.parse(readFileSync(manifestPath, 'utf8'));
  return {
    artifactName: parsed.artifactName,
    url: env.ARKHE_WASM_PREBUILT_URL || parsed.url,
    checksumsUrl: env.ARKHE_WASM_PREBUILT_CHECKSUMS_URL ?? parsed.checksumsUrl ?? '',
    sha256: env.ARKHE_WASM_PREBUILT_SHA256 || parsed.sha256,
    wasmBindgenVersion: parsed.wasmBindgenVersion,
  };
}

function validateTarEntries(tarPath) {
  const listRes = runCapture('tar', ['-tzf', tarPath]);
  if (listRes.error || listRes.status !== 0) {
    const details = (listRes.stderr || listRes.stdout || listRes.error?.message || '').trim();
    throw new Error(`Failed to inspect prebuilt tarball entries: ${details}`);
  }

  const entries = listRes.stdout
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  if (entries.length === 0) {
    throw new Error('Prebuilt tarball is empty.');
  }

  for (const entry of entries) {
    const normalized = path.posix.normalize(entry.replaceAll('\\', '/'));
    if (
      normalized.startsWith('/') ||
      normalized === '..' ||
      normalized.startsWith('../') ||
      normalized.includes('/../')
    ) {
      throw new Error(`Unsafe archive entry rejected (fail-closed): "${entry}"`);
    }
  }
  return entries;
}

function findExtractedArtifactsDir(extractDir) {
  const hasAllRequired = (dir) =>
    REQUIRED_OUTPUTS.every((fileName) => {
      const candidate = path.join(dir, fileName);
      return existsSync(candidate) && statSync(candidate).isFile();
    });

  if (hasAllRequired(extractDir)) {
    return extractDir;
  }

  const nestedPkgWeb = path.join(extractDir, 'pkg-web');
  if (existsSync(nestedPkgWeb) && hasAllRequired(nestedPkgWeb)) {
    return nestedPkgWeb;
  }

  throw new Error(
    `Extracted archive does not contain required pkg-web outputs (${REQUIRED_OUTPUTS.join(', ')}).`,
  );
}

export async function installPrebuiltWasm(options = {}) {
  const env = options.env ?? process.env;
  const targetDir = options.targetDir ?? PKG_WEB_DIR;
  const manifest = loadPrebuiltManifest(env);

  if (!manifest.url) {
    throw new Error('Prebuilt WASM manifest is missing a download URL.');
  }

  const expectedDigest = String(manifest.sha256 ?? '')
    .trim()
    .toLowerCase();
  if (!SHA256_HEX_RE.test(expectedDigest)) {
    throw new Error(
      `Invalid or unpinned SHA-256 digest in prebuilt WASM manifest: "${manifest.sha256}". ` +
        'Update scripts/wasm-prebuilt.json with the published SHA256SUMS digest or install Rust via https://rustup.rs/.',
    );
  }

  if (manifest.checksumsUrl) {
    const checksumsBytes = await fetchBytes(manifest.checksumsUrl);
    const remoteDigest = parseSha256Sums(checksumsBytes.toString('utf8'), manifest.artifactName);
    if (!remoteDigest) {
      throw new Error(
        `Remote SHA256SUMS at ${manifest.checksumsUrl} does not list ${manifest.artifactName}.`,
      );
    }
    if (remoteDigest !== expectedDigest) {
      throw new Error(
        `SHA-256 mismatch between committed manifest (${expectedDigest}) and remote SHA256SUMS (${remoteDigest}). Refusing to proceed (fail-closed).`,
      );
    }
  }

  console.log(`[build:wasm] Downloading prebuilt pkg-web/ from ${manifest.url}...`);
  const tarballBytes = await fetchBytes(manifest.url);

  const verifiedHex = verifySha256(tarballBytes, expectedDigest, manifest.artifactName || manifest.url);
  console.log(`[build:wasm] Verified SHA-256 digest: ${verifiedHex}`);

  const tempRoot = mkdtempSync(path.join(os.tmpdir(), 'arkhe-wasm-prebuilt-'));
  try {
    const tarPath = path.join(tempRoot, 'pkg-web.tar.gz');
    const extractDir = path.join(tempRoot, 'extract');
    mkdirSync(extractDir, { recursive: true });
    writeFileSync(tarPath, tarballBytes);

    validateTarEntries(tarPath);

    const extractRes = runCapture('tar', ['-xzf', tarPath, '-C', extractDir]);
    if (extractRes.error || extractRes.status !== 0) {
      const details = (
        extractRes.stderr ||
        extractRes.stdout ||
        extractRes.error?.message ||
        ''
      ).trim();
      throw new Error(`Failed to extract verified prebuilt tarball: ${details}`);
    }

    const sourceDir = findExtractedArtifactsDir(extractDir);
    mkdirSync(targetDir, { recursive: true });

    const now = new Date();
    for (const entry of readdirSync(sourceDir, { withFileTypes: true })) {
      if (!entry.isFile()) {
        continue;
      }
      const srcPath = path.join(sourceDir, entry.name);
      const dstPath = path.join(targetDir, entry.name);
      copyFileSync(srcPath, dstPath);
      utimesSync(dstPath, now, now);
    }

    for (const fileName of REQUIRED_OUTPUTS) {
      const filePath = path.join(targetDir, fileName);
      if (!existsSync(filePath)) {
        throw new Error(`Expected prebuilt artifact was not extracted: ${filePath}`);
      }
    }

    console.log(`[build:wasm] Installed verified prebuilt pkg-web/ into ${targetDir}.`);
    return { sha256: verifiedHex, targetDir };
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
}

async function main() {
  const args = process.argv.slice(2);
  const force = args.some((arg) => arg === '--force' || arg === '-f');
  const forcePrebuilt =
    args.includes('--prebuilt') || process.env.ARKHE_WASM_FORCE_PREBUILT === '1';

  if (!existsSync(MONOREPO_DIR) || !existsSync(CRATE_DIR)) {
    fail(`Could not locate \`${CRATE_NAME}\` crate at ${CRATE_DIR}.`);
  }

  if (!force && isWorkspaceDistUpToDate()) {
    console.log(
      `[build:wasm] ${WORKSPACE_PACKAGE_NAME} dist/ is up to date — skipping Cargo build.`,
    );
    return;
  }

  if (forcePrebuilt || !hasCargo()) {
    const reason = forcePrebuilt
      ? 'Prebuilt mode requested'
      : 'Rust toolchain (`cargo`) not found in PATH';
    console.log(`[build:wasm] ${reason} — falling back to verified prebuilt pkg-web/ artifact.`);
    try {
      await installPrebuiltWasm();
      return;
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      fail(
        `Prebuilt WASM fallback failed: ${detail}\n` +
          'To compile locally instead, install Rust via https://rustup.rs/ and run:\n' +
          `  rustup target add ${TARGET_TRIPLE}`,
      );
    }
  }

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

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main();
}
