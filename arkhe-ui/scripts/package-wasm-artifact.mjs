#!/usr/bin/env node
/**
 * Deterministically packages `@arkhe/verify-wasm` (`arkhe-ui/packages/verify-wasm/dist/`)
 * into a `.tar.gz` bundle, computes SHA-256 digests for the archive and every
 * file inside it, and writes `manifest.json` + `SHA256SUMS`.
 *
 * Uses only Node built-in modules (`node:crypto`, `node:fs`, `node:path`,
 * `node:zlib`) for deterministic output across Linux, macOS, and Windows.
 *
 * Usage:
 *   node scripts/package-wasm-artifact.mjs [--in-dir <dir>] [--out-dir <dir>] [--update-manifest]
 */
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { gzipSync } from 'node:zlib';
import { assertWasmSizeWithinBudget, resolveMaxWasmBytes } from './ensure-wasm.mjs';

const SCRIPT_DIR = import.meta.dirname;
const UI_ROOT = path.resolve(SCRIPT_DIR, '..');
const REPO_ROOT = path.resolve(UI_ROOT, '..');
const TOOLCHAIN_MANIFEST_PATH = path.join(REPO_ROOT, 'toolchain-manifest.json');
const DEFAULT_DIST_DIR = path.join(UI_ROOT, 'packages', 'verify-wasm', 'dist');

const WASM_BINARY_NAME = 'arkhe_verify_wasm_bg.wasm';
const BUNDLE_FILES = [
  'arkhe_verify_wasm.d.ts',
  'arkhe_verify_wasm.js',
  WASM_BINARY_NAME,
  'arkhe_verify_wasm_bg.wasm.d.ts',
];
const BASELINE_WASM_BYTES = 1_086_100;

function fail(message) {
  console.error(`[package:wasm] ${message}`);
  process.exit(1);
}

function sha256Hex(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function writeOctal(buf, offset, length, value) {
  const octal = value.toString(8).padStart(length - 1, '0');
  buf.write(octal, offset, length - 1, 'ascii');
  buf[offset + length - 1] = 0;
}

/**
 * Creates a deterministic POSIX ustar tar buffer (zeroed mtime/uid/gid, 0644 mode).
 */
export function createDeterministicTar(entries) {
  const blocks = [];
  for (const { name, content } of entries) {
    const header = Buffer.alloc(512, 0);
    header.write(name, 0, Math.min(name.length, 100), 'utf8');
    writeOctal(header, 100, 8, 0o644); // mode
    writeOctal(header, 108, 8, 0); // uid
    writeOctal(header, 116, 8, 0); // gid
    writeOctal(header, 124, 12, content.length); // size
    writeOctal(header, 136, 12, 0); // mtime = 0 (deterministic)
    header.fill(0x20, 148, 156); // checksum placeholder (spaces)
    header[156] = 0x30; // typeflag '0' (regular file)
    header.write('ustar\0', 257, 6, 'ascii');
    header.write('00', 263, 2, 'ascii');

    let checksum = 0;
    for (let i = 0; i < 512; i++) {
      checksum += header[i];
    }
    const chksumStr = `${checksum.toString(8).padStart(6, '0')}\0 `;
    header.write(chksumStr, 148, 8, 'ascii');

    blocks.push(header);
    blocks.push(content);
    const padLen = (512 - (content.length % 512)) % 512;
    if (padLen > 0) {
      blocks.push(Buffer.alloc(padLen, 0));
    }
  }
  // Two 512-byte zero blocks terminate the tar archive.
  blocks.push(Buffer.alloc(1024, 0));
  return Buffer.concat(blocks);
}

/**
 * Deterministic gzip wrapper (normalizes OS byte and zeroed MTIME in gzip header).
 */
export function createDeterministicTarGz(entries) {
  const tarBuf = createDeterministicTar(entries);
  const gzBuf = gzipSync(tarBuf, { level: 9 });
  // Gzip header bytes 4..7 = MTIME (0), byte 9 = OS (3 = Unix)
  gzBuf[4] = 0;
  gzBuf[5] = 0;
  gzBuf[6] = 0;
  gzBuf[7] = 0;
  gzBuf[9] = 3;
  return gzBuf;
}

function parseArgs(argv) {
  let inDir = DEFAULT_DIST_DIR;
  let outDir = path.join(
    REPO_ROOT,
    'safe-core-monorepo',
    'crates',
    'arkhe-verify-wasm',
    'dist-wasm',
  );
  let manifestPath = process.env.ARKHE_WASM_MANIFEST_PATH || TOOLCHAIN_MANIFEST_PATH;
  let updateManifest = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--in-dir') {
      inDir = path.resolve(argv[++i] ?? '');
    } else if (arg === '--out-dir') {
      outDir = path.resolve(argv[++i] ?? '');
    } else if (arg === '--manifest') {
      manifestPath = path.resolve(argv[++i] ?? '');
    } else if (arg === '--update-manifest') {
      updateManifest = true;
    } else if (arg === '--help' || arg === '-h') {
      console.log(
        'Usage: node scripts/package-wasm-artifact.mjs [--in-dir <dir>] [--out-dir <dir>] [--manifest <path>] [--update-manifest]',
      );
      process.exit(0);
    }
  }
  return { inDir, outDir, manifestPath, updateManifest };
}

function main() {
  const {
    inDir,
    outDir,
    manifestPath: inputManifestPath,
    updateManifest,
  } = parseArgs(process.argv.slice(2));

  if (!existsSync(inputManifestPath)) {
    fail(`Missing toolchain manifest at ${inputManifestPath}`);
  }
  const toolchainManifest = JSON.parse(readFileSync(inputManifestPath, 'utf8'));
  const artifactMeta = toolchainManifest.wasmArtifact;
  let maxWasmBytes;
  try {
    maxWasmBytes = resolveMaxWasmBytes(toolchainManifest);
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error));
  }

  const entries = [];
  const fileHashes = {};
  let wasmBytes = 0;
  for (const name of [...BUNDLE_FILES].sort()) {
    const filePath = path.join(inDir, name);
    if (!existsSync(filePath)) {
      fail(
        `Missing expected WASM bundle file: ${filePath}\nRun \`node scripts/ensure-wasm.mjs --local\` first.`,
      );
    }
    const content = readFileSync(filePath);
    if (name === WASM_BINARY_NAME) {
      wasmBytes = content.length;
    }
    entries.push({ name, content });
    fileHashes[name] = sha256Hex(content);
  }

  try {
    assertWasmSizeWithinBudget(wasmBytes, maxWasmBytes, WASM_BINARY_NAME);
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error));
  }

  let preWasmOptBytes = null;
  const buildMetaPath = path.join(inDir, '.build-meta.json');
  if (existsSync(buildMetaPath)) {
    try {
      const buildMeta = JSON.parse(readFileSync(buildMetaPath, 'utf8'));
      if (typeof buildMeta?.preWasmOptBytes === 'number') {
        preWasmOptBytes = buildMeta.preWasmOptBytes;
      }
    } catch {
      // Ignore malformed .build-meta.json
    }
  }
  const archiveBuffer = createDeterministicTarGz(entries);
  const archiveSha256 = sha256Hex(archiveBuffer);
  const archiveName = artifactMeta.archive;

  mkdirSync(outDir, { recursive: true });
  const archivePath = path.join(outDir, archiveName);
  writeFileSync(archivePath, archiveBuffer);

  const releaseManifest = {
    schemaVersion: toolchainManifest.schemaVersion,
    node: toolchainManifest.node,
    npm: toolchainManifest.npm,
    rust: toolchainManifest.rust,
    wasmBindgenCli: toolchainManifest.wasmBindgenCli,
    ...(toolchainManifest.binaryen ? { binaryen: toolchainManifest.binaryen } : {}),
    wasmArtifact: {
      ...artifactMeta,
      maxWasmBytes,
      wasmBytes,
      ...(preWasmOptBytes !== null ? { preWasmOptBytes } : {}),
      sha256: archiveSha256,
      files: fileHashes,
    },
  };
  const manifestPath = path.join(outDir, 'manifest.json');
  const manifestText = `${JSON.stringify(releaseManifest, null, 2)}\n`;
  writeFileSync(manifestPath, manifestText, 'utf8');

  const sizeReportLines = [
    `baseline_bytes=${BASELINE_WASM_BYTES}`,
    ...(preWasmOptBytes !== null ? [`pre_wasm_opt_bytes=${preWasmOptBytes}`] : []),
    `post_wasm_opt_bytes=${wasmBytes}`,
    `max_wasm_bytes=${maxWasmBytes}`,
  ];
  writeFileSync(path.join(outDir, 'wasm-size.txt'), `${sizeReportLines.join('\n')}\n`, 'utf8');

  const manifestSha256 = sha256Hex(Buffer.from(manifestText, 'utf8'));
  const sha256Sums = `${archiveSha256}  ${archiveName}\n${manifestSha256}  manifest.json\n`;
  writeFileSync(path.join(outDir, 'SHA256SUMS'), sha256Sums, 'utf8');

  if (updateManifest) {
    toolchainManifest.wasmArtifact.wasmBytes = wasmBytes;
    toolchainManifest.wasmArtifact.sha256 = archiveSha256;
    toolchainManifest.wasmArtifact.files = fileHashes;
    writeFileSync(inputManifestPath, `${JSON.stringify(toolchainManifest, null, 2)}\n`, 'utf8');
    console.log(`[package:wasm] Updated ${inputManifestPath}`);
  }

  console.log(
    `[package:wasm] ${WASM_BINARY_NAME}: ${wasmBytes} bytes (budget: ${maxWasmBytes} bytes)`,
  );
  console.log(`[package:wasm] Packaged ${archivePath} (${archiveBuffer.length} bytes)`);
  console.log(`[package:wasm] Archive SHA-256: ${archiveSha256}`);
}

const isEntrypoint =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(import.meta.filename);
if (isEntrypoint) {
  main();
}
