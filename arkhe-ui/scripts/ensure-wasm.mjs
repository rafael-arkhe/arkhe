#!/usr/bin/env node
/**
 * Ensures the `@arkhe/verify-wasm` workspace package (`packages/verify-wasm/dist/`)
 * exists, is valid, and is newer than the Rust crate sources before running
 * `arkhe-ui` dev, build, typecheck, or test commands.
 *
 * Default mode (no Rust required):
 *   Fetches the pinned prebuilt WASM web bundle declared in
 *   `toolchain-manifest.json`, verifies its SHA-256 archive digest and every
 *   extracted file's SHA-256 digest before installing it into `pkg-web/`.
 *   Tampering with either the downloaded archive or extracted `pkg-web/` files
 *   causes immediate failure.
 *
 * Local source compilation mode (`--local` or `ARKHE_WASM_LOCAL=1`):
 *   Compiles `safe-core-monorepo/crates/arkhe-verify-wasm` from source using
 *   Cargo and `wasm-bindgen-cli` pinned in `toolchain-manifest.json`.
 *
 * Legacy prebuilt fallback (`--prebuilt`, `ARKHE_WASM_FORCE_PREBUILT=1`, or
 * `ARKHE_WASM_PREBUILT_MANIFEST`):
 *   Downloads the pinned prebuilt `pkg-web/` tarball defined in
 *   `scripts/wasm-prebuilt.json` and verifies its SHA-256 checksum fail-closed.
 *
 * Uses only Node built-in modules (`node:child_process`, `node:crypto`,
 * `node:fs`, `node:os`, `node:path`, `node:url`, `node:zlib`) so it runs
 * identically on Linux, macOS, and Windows.
 *
 * Usage:
 *   node scripts/ensure-wasm.mjs [--local] [--prebuilt] [--force] [--verify-only] [--artifact-url <url>] [--manifest <path>]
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
import { gunzipSync } from 'node:zlib';

const TARGET_TRIPLE = 'wasm32-unknown-unknown';
const CRATE_NAME = 'arkhe-verify-wasm';
const WORKSPACE_PACKAGE_NAME = '@arkhe/verify-wasm';
const REQUIRED_OUTPUTS = [
  'arkhe_verify_wasm.js',
  'arkhe_verify_wasm.d.ts',
  'arkhe_verify_wasm_bg.wasm',
  'arkhe_verify_wasm_bg.wasm.d.ts',
];
const PREBUILT_REQUIRED_OUTPUTS = [
  'arkhe_verify_wasm.js',
  'arkhe_verify_wasm.d.ts',
  'arkhe_verify_wasm_bg.wasm',
];
const BUILD_META_FILE = '.build-meta.json';
const SHA256_HEX_RE = /^[a-f0-9]{64}$/;

const SCRIPT_DIR = import.meta.dirname;
const UI_ROOT = path.resolve(SCRIPT_DIR, '..');
const DEFAULT_PREBUILT_MANIFEST_PATH = path.join(SCRIPT_DIR, 'wasm-prebuilt.json');
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..', '..');
const DEFAULT_MANIFEST_PATH = path.join(REPO_ROOT, 'toolchain-manifest.json');
const MONOREPO_DIR = path.join(REPO_ROOT, 'safe-core-monorepo');
const WORKSPACE_CARGO_TOML_PATH = path.join(MONOREPO_DIR, 'Cargo.toml');
const WORKSPACE_CARGO_LOCK_PATH = path.join(MONOREPO_DIR, 'Cargo.lock');
const CRATE_DIR = path.join(MONOREPO_DIR, 'crates', CRATE_NAME);
const CARGO_TOML_PATH = path.join(CRATE_DIR, 'Cargo.toml');
const CRATE_SRC_DIR = path.join(CRATE_DIR, 'src');
const PKG_WEB_DIR = process.env.ARKHE_WASM_PKG_DIR
  ? path.resolve(process.env.ARKHE_WASM_PKG_DIR)
  : path.join(CRATE_DIR, 'pkg-web');
const WORKSPACE_PKG_DIR = path.join(UI_ROOT, 'packages', 'verify-wasm');
const WORKSPACE_PKG_JSON_PATH = path.join(WORKSPACE_PKG_DIR, 'package.json');
const WORKSPACE_DIST_DIR = path.join(WORKSPACE_PKG_DIR, 'dist');

function fail(message) {
  console.error(`[build:wasm] ${message}`);
  process.exit(1);
}

export function sha256Hex(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function digestsEqual(actualHex, expectedHex) {
  if (typeof actualHex !== 'string' || typeof expectedHex !== 'string') {
    return false;
  }
  const actual = actualHex.trim().toLowerCase();
  const expected = expectedHex.trim().toLowerCase();
  if (actual.length !== 64 || expected.length !== 64) {
    return false;
  }
  return timingSafeEqual(Buffer.from(actual, 'utf8'), Buffer.from(expected, 'utf8'));
}

function parseArgs(argv) {
  let local = process.env.ARKHE_WASM_LOCAL === '1' || process.env.ARKHE_WASM_LOCAL === 'true';
  let prebuilt =
    process.env.ARKHE_WASM_FORCE_PREBUILT === '1' ||
    process.env.ARKHE_WASM_FORCE_PREBUILT === 'true' ||
    Boolean(process.env.ARKHE_WASM_PREBUILT_MANIFEST);
  let force = false;
  let verifyOnly = false;
  let artifactUrl = process.env.ARKHE_WASM_ARTIFACT_URL || null;
  let manifestPath = process.env.ARKHE_WASM_MANIFEST_PATH || DEFAULT_MANIFEST_PATH;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--local') {
      local = true;
    } else if (arg === '--prebuilt') {
      prebuilt = true;
    } else if (arg === '--force' || arg === '-f') {
      force = true;
    } else if (arg === '--verify-only') {
      verifyOnly = true;
    } else if (arg === '--artifact-url') {
      artifactUrl = argv[++i] ?? null;
    } else if (arg === '--manifest') {
      manifestPath = path.resolve(argv[++i] ?? DEFAULT_MANIFEST_PATH);
    } else if (arg === '--help' || arg === '-h') {
      console.log(
        'Usage: node scripts/ensure-wasm.mjs [--local] [--prebuilt] [--force] [--verify-only] [--artifact-url <url>] [--manifest <path>]',
      );
      process.exit(0);
    }
  }
  return { local, prebuilt, force, verifyOnly, artifactUrl, manifestPath };
}

function loadManifest(manifestPath) {
  if (!existsSync(manifestPath)) {
    fail(`Missing toolchain manifest at ${manifestPath}`);
  }
  try {
    return JSON.parse(readFileSync(manifestPath, 'utf8'));
  } catch (error) {
    fail(
      `Invalid JSON in ${manifestPath}: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

function syncDirArtifacts(sourceDir, targetDir) {
  if (path.resolve(sourceDir) === path.resolve(targetDir)) {
    return;
  }
  mkdirSync(targetDir, { recursive: true });
  for (const fileName of REQUIRED_OUTPUTS) {
    const srcPath = path.join(sourceDir, fileName);
    if (existsSync(srcPath)) {
      copyFileSync(srcPath, path.join(targetDir, fileName));
    }
  }
}

function syncWorkspaceDistFromPkgWeb() {
  if (process.env.ARKHE_WASM_PKG_DIR) {
    return;
  }
  syncDirArtifacts(PKG_WEB_DIR, WORKSPACE_DIST_DIR);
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

  let newestInput = Math.max(
    statSync(CARGO_TOML_PATH).mtimeMs,
    statSync(WORKSPACE_PKG_JSON_PATH).mtimeMs,
    newestMtimeInDir(CRATE_SRC_DIR),
  );
  for (const workspaceFile of [WORKSPACE_CARGO_TOML_PATH, WORKSPACE_CARGO_LOCK_PATH]) {
    if (existsSync(workspaceFile)) {
      newestInput = Math.max(newestInput, statSync(workspaceFile).mtimeMs);
    }
  }

  return oldestOutput >= newestInput;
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

  let newestInput = Math.max(statSync(CARGO_TOML_PATH).mtimeMs, newestMtimeInDir(CRATE_SRC_DIR));
  for (const workspaceFile of [WORKSPACE_CARGO_TOML_PATH, WORKSPACE_CARGO_LOCK_PATH]) {
    if (existsSync(workspaceFile)) {
      newestInput = Math.max(newestInput, statSync(workspaceFile).mtimeMs);
    }
  }

  return oldestOutput >= newestInput;
}

/**
 * Extracts a POSIX ustar `.tar.gz` buffer into a Map<filename, Buffer>,
 * rejecting path traversal, absolute paths, and non-regular files.
 */
function extractTarGzEntries(gzBuffer) {
  let tarBuffer;
  try {
    tarBuffer = gunzipSync(gzBuffer);
  } catch (error) {
    fail(`Failed to decompress WASM artifact archive: ${error.message}`);
  }

  const files = new Map();
  let offset = 0;
  while (offset + 512 <= tarBuffer.length) {
    const header = tarBuffer.subarray(offset, offset + 512);
    // Check for zero block (end of archive)
    if (header.every((b) => b === 0)) {
      break;
    }

    const rawName = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '');
    const rawPrefix = header.subarray(345, 500).toString('utf8').replace(/\0.*$/, '');
    const fullName = rawPrefix ? `${rawPrefix}/${rawName}` : rawName;
    const normalizedName = fullName.replace(/^\.\//, '');

    if (
      !normalizedName ||
      normalizedName.startsWith('/') ||
      normalizedName.includes('..') ||
      normalizedName.includes('\\')
    ) {
      fail(`Unsafe path in WASM artifact archive: "${fullName}"`);
    }

    const typeFlag = header[156];
    const sizeOctal = header.subarray(124, 136).toString('ascii').replace(/\0.*$/, '').trim();
    const size = sizeOctal ? Number.parseInt(sizeOctal, 8) : 0;
    if (!Number.isFinite(size) || size < 0) {
      fail(`Invalid file size in WASM artifact archive for "${normalizedName}"`);
    }

    offset += 512;
    const dataEnd = offset + size;
    if (dataEnd > tarBuffer.length) {
      fail(`Truncated WASM artifact archive entry: "${normalizedName}"`);
    }

    // Only accept regular files (typeflag '0' = 0x30 or '\0' = 0x00)
    if (typeFlag === 0x30 || typeFlag === 0x00) {
      files.set(normalizedName, Buffer.from(tarBuffer.subarray(offset, dataEnd)));
    } else if (typeFlag !== 0x35) {
      // Reject symlinks/hardlinks/devices (0x35 is directory)
      fail(`Unsupported tar entry type (${typeFlag}) for "${normalizedName}"`);
    }

    const paddedSize = Math.ceil(size / 512) * 512;
    offset += paddedSize;
  }

  return files;
}

function verifyDirectoryAgainstHashes(dirPath, expectedFiles) {
  const missing = [];
  const mismatches = [];

  for (const [fileName, expectedSha256] of Object.entries(expectedFiles)) {
    const filePath = path.join(dirPath, fileName);
    if (!existsSync(filePath)) {
      missing.push(fileName);
      continue;
    }
    const actualSha256 = sha256Hex(readFileSync(filePath));
    if (!digestsEqual(actualSha256, expectedSha256)) {
      mismatches.push({ fileName, expected: expectedSha256, actual: actualSha256 });
    }
  }

  return { missing, mismatches };
}

function readBuildMeta() {
  const metaPath = path.join(PKG_WEB_DIR, BUILD_META_FILE);
  if (!existsSync(metaPath)) {
    return null;
  }
  try {
    return JSON.parse(readFileSync(metaPath, 'utf8'));
  } catch {
    return { corrupt: true };
  }
}

function writeBuildMeta(meta) {
  writeFileSync(
    path.join(PKG_WEB_DIR, BUILD_META_FILE),
    `${JSON.stringify(meta, null, 2)}\n`,
    'utf8',
  );
}

function computePkgWebHashes() {
  const hashes = {};
  for (const fileName of REQUIRED_OUTPUTS) {
    const filePath = path.join(PKG_WEB_DIR, fileName);
    if (!existsSync(filePath)) {
      fail(`Expected build artifact was not generated: ${filePath}`);
    }
    hashes[fileName] = sha256Hex(readFileSync(filePath));
  }
  return hashes;
}

async function fetchArtifactBytes(source) {
  if (source.startsWith('file://')) {
    const filePath = fileURLToPath(source);
    if (!existsSync(filePath)) {
      fail(`Prebuilt WASM artifact file not found: ${filePath}`);
    }
    return readFileSync(filePath);
  }

  if (source.startsWith('http://') || source.startsWith('https://')) {
    let response;
    try {
      response = await fetch(source, { redirect: 'follow' });
    } catch (error) {
      fail(
        `Failed to fetch prebuilt WASM artifact from ${source}: ${error.message}\n` +
          'For offline or local source builds, run: node scripts/ensure-wasm.mjs --local',
      );
    }
    if (!response.ok) {
      fail(
        `Failed to fetch prebuilt WASM artifact from ${source} (HTTP ${response.status} ${response.statusText}).\n` +
          'For offline or local source builds, run: node scripts/ensure-wasm.mjs --local',
      );
    }
    return Buffer.from(await response.arrayBuffer());
  }

  // Treat as local filesystem path
  const resolved = path.resolve(source);
  if (!existsSync(resolved)) {
    fail(`Prebuilt WASM artifact file not found: ${resolved}`);
  }
  return readFileSync(resolved);
}

async function ensurePrebuiltWasm(manifest, { force, verifyOnly, artifactUrl }) {
  const artifact = manifest.wasmArtifact;
  if (!artifact?.sha256 || !artifact.files) {
    fail('Invalid toolchain-manifest.json: missing wasmArtifact.sha256 or wasmArtifact.files.');
  }

  const expectedFiles = artifact.files;
  const meta = readBuildMeta();

  if (verifyOnly) {
    const { missing, mismatches } = verifyDirectoryAgainstHashes(PKG_WEB_DIR, expectedFiles);
    if (missing.length > 0) {
      fail(`WASM verification failed — missing files in pkg-web/: ${missing.join(', ')}`);
    }
    if (mismatches.length > 0) {
      const details = mismatches
        .map((m) => `  - ${m.fileName}: expected ${m.expected}, got ${m.actual}`)
        .join('\n');
      fail(`WASM integrity check failed (tampering detected):\n${details}`);
    }
    console.log('[build:wasm] pkg-web/ passed SHA-256 integrity verification.');
    return;
  }

  // If pkg-web/ already exists and we are not forcing a re-fetch:
  if (!force && existsSync(PKG_WEB_DIR)) {
    // Preserve verified local builds created via `--local`
    if (meta && meta.mode === 'local' && meta.files) {
      const { missing, mismatches } = verifyDirectoryAgainstHashes(PKG_WEB_DIR, meta.files);
      if (missing.length === 0 && mismatches.length === 0) {
        syncWorkspaceDistFromPkgWeb();
        console.log(
          '[build:wasm] Using verified local pkg-web/ build (pass --force to fetch prebuilt artifact).',
        );
        return;
      }
      if (mismatches.length > 0) {
        const details = mismatches
          .map((m) => `  - ${m.fileName}: expected ${m.expected}, got ${m.actual}`)
          .join('\n');
        fail(
          `Detected tampered file(s) in local pkg-web/ build:\n${details}\n` +
            'Re-run with --local --force to rebuild from source, or --force to fetch the verified prebuilt artifact.',
        );
      }
    }

    const { missing, mismatches } = verifyDirectoryAgainstHashes(PKG_WEB_DIR, expectedFiles);
    if (mismatches.length > 0) {
      const details = mismatches
        .map((m) => `  - ${m.fileName}: expected ${m.expected}, got ${m.actual}`)
        .join('\n');
      fail(
        `WASM integrity check failed (tampered artifact in pkg-web/):\n${details}\n` +
          'Refusing to continue. Re-run with --force to re-download the verified prebuilt artifact.',
      );
    }
    if (missing.length === 0) {
      syncWorkspaceDistFromPkgWeb();
      console.log('[build:wasm] pkg-web/ matches pinned SHA-256 digests — skipping download.');
      return;
    }
  }

  const downloadSource = artifactUrl || artifact.url;
  const cacheDir =
    process.env.ARKHE_WASM_CACHE_DIR || path.join(os.homedir(), '.cache', 'arkhe', 'wasm');
  const cachedArchivePath = path.join(cacheDir, `${artifact.sha256}-${artifact.archive}`);

  let archiveBytes;
  if (!force && !artifactUrl && existsSync(cachedArchivePath)) {
    archiveBytes = readFileSync(cachedArchivePath);
    const cachedSha = sha256Hex(archiveBytes);
    if (!digestsEqual(cachedSha, artifact.sha256)) {
      fail(
        `Cached WASM archive ${cachedArchivePath} failed SHA-256 verification!\n` +
          `  expected: ${artifact.sha256}\n` +
          `  actual:   ${cachedSha}\n` +
          'Refusing to extract tampered cache entry.',
      );
    }
    console.log(`[build:wasm] Using verified cached WASM archive (${artifact.archive}).`);
  } else {
    console.log(`[build:wasm] Fetching prebuilt WASM artifact from ${downloadSource}...`);
    archiveBytes = await fetchArtifactBytes(downloadSource);
    const actualArchiveSha = sha256Hex(archiveBytes);
    if (!digestsEqual(actualArchiveSha, artifact.sha256)) {
      fail(
        `Prebuilt WASM archive SHA-256 verification failed!\n` +
          `  source:   ${downloadSource}\n` +
          `  expected: ${artifact.sha256}\n` +
          `  actual:   ${actualArchiveSha}\n` +
          'Refusing to extract tampered or mismatched WASM bundle.',
      );
    }

    // Persist verified archive to local cache (best-effort)
    try {
      mkdirSync(cacheDir, { recursive: true });
      writeFileSync(cachedArchivePath, archiveBytes);
    } catch {
      // Ignore non-writable cache directory in restricted sandboxes
    }
  }

  const entries = extractTarGzEntries(archiveBytes);
  const stagingDir = mkdtempSync(path.join(os.tmpdir(), 'arkhe-wasm-stage-'));
  try {
    for (const [name, content] of entries.entries()) {
      writeFileSync(path.join(stagingDir, name), content);
    }

    const { missing, mismatches } = verifyDirectoryAgainstHashes(stagingDir, expectedFiles);
    if (missing.length > 0) {
      fail(`Prebuilt WASM archive is missing required file(s): ${missing.join(', ')}`);
    }
    if (mismatches.length > 0) {
      const details = mismatches
        .map((m) => `  - ${m.fileName}: expected ${m.expected}, got ${m.actual}`)
        .join('\n');
      fail(`Extracted WASM file(s) failed SHA-256 verification:\n${details}`);
    }

    mkdirSync(PKG_WEB_DIR, { recursive: true });
    for (const fileName of Object.keys(expectedFiles)) {
      copyFileSync(path.join(stagingDir, fileName), path.join(PKG_WEB_DIR, fileName));
    }
    writeBuildMeta({
      mode: 'prebuilt',
      archive: artifact.archive,
      archiveSha256: artifact.sha256,
      files: expectedFiles,
    });
    syncWorkspaceDistFromPkgWeb();
  } finally {
    rmSync(stagingDir, { recursive: true, force: true });
  }

  console.log(
    `[build:wasm] Verified and installed prebuilt pkg-web/ (SHA-256: ${artifact.sha256.slice(0, 12)}...).`,
  );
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

function checkCargo(manifest) {
  if (!hasCargo()) {
    fail(
      'Missing required tool `cargo` (Rust toolchain).\n' +
        `Expected Rust ${manifest.rust?.version ?? 'stable'} from toolchain-manifest.json.\n` +
        'Install Rust via rustup: https://rustup.rs/\n' +
        'Then add the WASM target with:\n' +
        `  rustup target add ${TARGET_TRIPLE}\n` +
        'Or omit --local to use the verified prebuilt WASM artifact without Rust.',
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

function resolveExpectedWasmBindgenVersion(manifest) {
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
  const resolved = match[1];
  const pinned = manifest.wasmBindgenCli?.version;
  if (pinned && resolved !== pinned) {
    fail(
      `\`wasm-bindgen\` version drift: Cargo.lock resolved ${resolved}, but toolchain-manifest.json pins ${pinned}.\n` +
        'Update toolchain-manifest.json to keep the hermetic toolchain manifest in lockstep with Cargo.lock.',
    );
  }
  return resolved;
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
  const manifestPath = env.ARKHE_WASM_PREBUILT_MANIFEST || DEFAULT_PREBUILT_MANIFEST_PATH;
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
    PREBUILT_REQUIRED_OUTPUTS.every((fileName) => {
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
    `Extracted archive does not contain required pkg-web outputs (${PREBUILT_REQUIRED_OUTPUTS.join(', ')}).`,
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
  const verifiedHex = verifySha256(
    tarballBytes,
    expectedDigest,
    manifest.artifactName || manifest.url,
  );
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

    for (const fileName of PREBUILT_REQUIRED_OUTPUTS) {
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

async function buildLocalWasm(manifest, { force, prebuilt: forcePrebuilt = false }) {
  validateWorkspacePackageManifest();

  if (!existsSync(MONOREPO_DIR) || !existsSync(CRATE_DIR)) {
    fail(`Could not locate \`${CRATE_NAME}\` crate at ${CRATE_DIR}.`);
  }

  if (!force && isWorkspaceDistUpToDate() && isPkgWebUpToDate()) {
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
      syncWorkspaceDistFromPkgWeb();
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

  checkCargo(manifest);
  checkWasmTarget();
  const expectedVersion = resolveExpectedWasmBindgenVersion(manifest);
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

  syncDirArtifacts(WORKSPACE_DIST_DIR, PKG_WEB_DIR);
  const hashes = computePkgWebHashes();
  writeBuildMeta({
    mode: 'local',
    wasmBindgenVersion: expectedVersion,
    files: hashes,
  });

  console.log(
    `[build:wasm] Built and validated ${WORKSPACE_PACKAGE_NAME} in ${WORKSPACE_DIST_DIR}.`,
  );
}

async function main() {
  const args = parseArgs(process.argv.slice(2));

  if (args.prebuilt && !args.verifyOnly) {
    const reason =
      process.argv.includes('--prebuilt') || process.env.ARKHE_WASM_FORCE_PREBUILT === '1'
        ? 'Prebuilt mode requested'
        : 'Legacy prebuilt manifest configured';
    console.log(`[build:wasm] ${reason} — falling back to verified prebuilt pkg-web/ artifact.`);
    try {
      await installPrebuiltWasm();
      syncWorkspaceDistFromPkgWeb();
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

  const manifest = loadManifest(args.manifestPath);

  if (args.local && !args.verifyOnly) {
    await buildLocalWasm(manifest, args);
    return;
  }

  await ensurePrebuiltWasm(manifest, args);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    fail(error instanceof Error ? error.message : String(error));
  });
}
