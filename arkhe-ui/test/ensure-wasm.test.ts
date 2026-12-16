import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
  assertWasmSizeWithinBudget,
  loadToolchainManifest,
  resolveMaxWasmBytes,
} from '../scripts/ensure-wasm.mjs';
import { createDeterministicTarGz } from '../scripts/package-wasm-artifact.mjs';

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const UI_DIR = path.resolve(THIS_DIR, '..');
const REPO_ROOT = path.resolve(UI_DIR, '..');
const ENSURE_WASM_SCRIPT = path.join(UI_DIR, 'scripts', 'ensure-wasm.mjs');
const PACKAGE_WASM_SCRIPT = path.join(UI_DIR, 'scripts', 'package-wasm-artifact.mjs');

function sha256Hex(buf: Buffer): string {
  return createHash('sha256').update(buf).digest('hex');
}

function makeFixtureBundle(tmpDir: string) {
  const files: Record<string, Buffer> = {
    'arkhe_verify_wasm.d.ts': Buffer.from(
      'export function verify_ovb_bundle_with_trust_root(b: Uint8Array, trustRootJson: string): string;\n',
    ),
    'arkhe_verify_wasm.js': Buffer.from('export default async function init() {}\n'),
    'arkhe_verify_wasm_bg.wasm': Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]),
    'arkhe_verify_wasm_bg.wasm.d.ts': Buffer.from('export const memory: WebAssembly.Memory;\n'),
  };

  const entries = Object.keys(files)
    .sort()
    .map((name) => ({ name, content: files[name] }));
  const archiveBytes = createDeterministicTarGz(entries);
  const archiveSha256 = sha256Hex(archiveBytes);
  const archivePath = path.join(tmpDir, 'arkhe-verify-wasm-web-test.tar.gz');
  writeFileSync(archivePath, archiveBytes);

  const fileHashes: Record<string, string> = {};
  for (const [name, content] of Object.entries(files)) {
    fileHashes[name] = sha256Hex(content);
  }

  const manifestPath = path.join(tmpDir, 'manifest.json');
  writeFileSync(
    manifestPath,
    JSON.stringify(
      {
        schemaVersion: 1,
        node: { version: '24.21.0' },
        npm: { version: '11.6.2' },
        rust: { version: '1.96.0', targets: ['wasm32-unknown-unknown'] },
        wasmBindgenCli: { version: '0.2.126' },
        wasmArtifact: {
          crate: 'arkhe-verify-wasm',
          version: '0.1.0',
          archive: 'arkhe-verify-wasm-web-test.tar.gz',
          url: `file://${archivePath}`,
          sha256: archiveSha256,
          files: fileHashes,
        },
      },
      null,
      2,
    ),
  );

  return { archivePath, archiveBytes, archiveSha256, manifestPath, files };
}

describe('ensure-wasm.mjs prebuilt artifact verification & tamper detection', () => {
  const tempDirs: string[] = [];

  function makeTempDir(): string {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'arkhe-ensure-wasm-test-'));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir) {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it('fetches and verifies prebuilt WASM bundle over HTTP without Rust on PATH', async () => {
    const tmpDir = makeTempDir();
    const pkgDir = path.join(tmpDir, 'pkg-web');
    const cacheDir = path.join(tmpDir, 'cache');
    const { archiveBytes, manifestPath, files } = makeFixtureBundle(tmpDir);

    const server = createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/gzip' });
      res.end(archiveBytes);
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const address = server.address();
    const port = typeof address === 'object' && address ? address.port : 0;

    try {
      const result = await new Promise<{ status: number | null; stdout: string; stderr: string }>(
        (resolve, reject) => {
          const child = spawn(process.execPath, [ENSURE_WASM_SCRIPT], {
            cwd: UI_DIR,
            env: {
              // Strip PATH so cargo/rustc/wasm-bindgen are completely unavailable
              PATH: path.dirname(process.execPath),
              ARKHE_WASM_MANIFEST_PATH: manifestPath,
              ARKHE_WASM_ARTIFACT_URL: `http://127.0.0.1:${port}/arkhe-verify-wasm-web-test.tar.gz`,
              ARKHE_WASM_PKG_DIR: pkgDir,
              ARKHE_WASM_CACHE_DIR: cacheDir,
            },
          });
          let stdout = '';
          let stderr = '';
          child.stdout.on('data', (chunk: Buffer) => {
            stdout += chunk.toString('utf8');
          });
          child.stderr.on('data', (chunk: Buffer) => {
            stderr += chunk.toString('utf8');
          });
          child.on('error', reject);
          child.on('close', (status) => resolve({ status, stdout, stderr }));
        },
      );

      expect(result.status).toBe(0);
      expect(result.stdout).toContain('Verified and installed prebuilt @arkhe/verify-wasm');
      for (const [name, expected] of Object.entries(files)) {
        const installedPath = path.join(pkgDir, name);
        expect(existsSync(installedPath)).toBe(true);
        expect(readFileSync(installedPath).equals(expected)).toBe(true);
      }

      // Second invocation skips download when SHA-256 matches
      const second = spawnSync(process.execPath, [ENSURE_WASM_SCRIPT], {
        cwd: UI_DIR,
        encoding: 'utf8',
        env: {
          PATH: path.dirname(process.execPath),
          ARKHE_WASM_MANIFEST_PATH: manifestPath,
          ARKHE_WASM_PKG_DIR: pkgDir,
          ARKHE_WASM_CACHE_DIR: cacheDir,
        },
      });
      expect(second.status).toBe(0);
      expect(second.stdout).toContain('matches pinned SHA-256 digests');
    } finally {
      server.close();
    }
  });

  it('fails immediately when downloaded WASM archive is tampered (1-byte flip)', () => {
    const tmpDir = makeTempDir();
    const pkgDir = path.join(tmpDir, 'pkg-web');
    const cacheDir = path.join(tmpDir, 'cache');
    const { archiveBytes, manifestPath } = makeFixtureBundle(tmpDir);

    const tamperedArchivePath = path.join(tmpDir, 'tampered.tar.gz');
    const tampered = Buffer.from(archiveBytes);
    tampered[tampered.length - 1] ^= 0x01;
    writeFileSync(tamperedArchivePath, tampered);

    const result = spawnSync(process.execPath, [ENSURE_WASM_SCRIPT], {
      cwd: UI_DIR,
      encoding: 'utf8',
      env: {
        PATH: path.dirname(process.execPath),
        ARKHE_WASM_MANIFEST_PATH: manifestPath,
        ARKHE_WASM_ARTIFACT_URL: `file://${tamperedArchivePath}`,
        ARKHE_WASM_PKG_DIR: pkgDir,
        ARKHE_WASM_CACHE_DIR: cacheDir,
      },
    });

    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain('SHA-256 verification failed');
    expect(existsSync(path.join(pkgDir, 'arkhe_verify_wasm_bg.wasm'))).toBe(false);
  });

  it('fails immediately when installed pkg-web WASM file is tampered on disk', () => {
    const tmpDir = makeTempDir();
    const pkgDir = path.join(tmpDir, 'pkg-web');
    const cacheDir = path.join(tmpDir, 'cache');
    const { archivePath, manifestPath } = makeFixtureBundle(tmpDir);

    const installRes = spawnSync(process.execPath, [ENSURE_WASM_SCRIPT], {
      cwd: UI_DIR,
      encoding: 'utf8',
      env: {
        PATH: path.dirname(process.execPath),
        ARKHE_WASM_MANIFEST_PATH: manifestPath,
        ARKHE_WASM_ARTIFACT_URL: `file://${archivePath}`,
        ARKHE_WASM_PKG_DIR: pkgDir,
        ARKHE_WASM_CACHE_DIR: cacheDir,
      },
    });
    expect(installRes.status).toBe(0);

    // Tamper 1 byte in arkhe_verify_wasm_bg.wasm on disk
    const wasmFile = path.join(pkgDir, 'arkhe_verify_wasm_bg.wasm');
    const bytes = readFileSync(wasmFile);
    bytes[0] ^= 0xff;
    writeFileSync(wasmFile, bytes);

    const checkRes = spawnSync(process.execPath, [ENSURE_WASM_SCRIPT], {
      cwd: UI_DIR,
      encoding: 'utf8',
      env: {
        PATH: path.dirname(process.execPath),
        ARKHE_WASM_MANIFEST_PATH: manifestPath,
        ARKHE_WASM_PKG_DIR: pkgDir,
        ARKHE_WASM_CACHE_DIR: cacheDir,
      },
    });

    expect(checkRes.status).not.toBe(0);
    expect(checkRes.stderr).toContain('tampered artifact in @arkhe/verify-wasm');
  });

  it('loads valid toolchain-manifest.json and rejects missing or malformed manifests', () => {
    const tmpDir = makeTempDir();
    const { manifestPath } = makeFixtureBundle(tmpDir);

    const loaded = loadToolchainManifest(manifestPath) as {
      wasmBindgenCli: { version: string };
      wasmArtifact: { crate: string };
    };
    expect(loaded.wasmBindgenCli.version).toBe('0.2.126');
    expect(loaded.wasmArtifact.crate).toBe('arkhe-verify-wasm');

    expect(() => loadToolchainManifest(path.join(tmpDir, 'nonexistent.json'))).toThrow(
      /Toolchain manifest not found/,
    );

    const badJsonPath = path.join(tmpDir, 'bad.json');
    writeFileSync(badJsonPath, '{ not valid json');
    expect(() => loadToolchainManifest(badJsonPath)).toThrow(/Invalid JSON in toolchain manifest/);

    const missingArtifactPath = path.join(tmpDir, 'missing-artifact.json');
    writeFileSync(missingArtifactPath, JSON.stringify({ schemaVersion: 1 }));
    expect(() => loadToolchainManifest(missingArtifactPath)).toThrow(
      /missing wasmArtifact section/,
    );
  });

  it('pins Binaryen SHA-256 and maxWasmBytes <= 500000 in repo toolchain-manifest.json and enforces prebuilt size gate', () => {
    const repoManifest = loadToolchainManifest(path.join(REPO_ROOT, 'toolchain-manifest.json')) as {
      binaryen?: { version?: string; archive?: string; sha256?: string };
      wasmArtifact: { maxWasmBytes?: number };
    };

    expect(repoManifest.binaryen?.version).toBe('version_134.a');
    expect(repoManifest.binaryen?.sha256).toMatch(/^[a-f0-9]{64}$/);
    const limit = resolveMaxWasmBytes(repoManifest);
    expect(limit).toBe(500_000);
    expect(assertWasmSizeWithinBudget(limit, limit)).toBe(limit);
    expect(() => assertWasmSizeWithinBudget(limit + 1, limit)).toThrow(/WASM size gate failed/);

    // End-to-end CLI check: oversized prebuilt WASM binary fails closed even with valid SHA-256
    const tmpDir = makeTempDir();
    const pkgDir = path.join(tmpDir, 'pkg-web');
    const cacheDir = path.join(tmpDir, 'cache');
    const { archivePath, manifestPath } = makeFixtureBundle(tmpDir);
    const manifestJson = JSON.parse(readFileSync(manifestPath, 'utf8'));
    manifestJson.wasmArtifact.maxWasmBytes = 4; // fixture wasm is 8 bytes
    writeFileSync(manifestPath, JSON.stringify(manifestJson, null, 2));

    const oversizedRes = spawnSync(process.execPath, [ENSURE_WASM_SCRIPT], {
      cwd: UI_DIR,
      encoding: 'utf8',
      env: {
        PATH: path.dirname(process.execPath),
        ARKHE_WASM_MANIFEST_PATH: manifestPath,
        ARKHE_WASM_ARTIFACT_URL: `file://${archivePath}`,
        ARKHE_WASM_PKG_DIR: pkgDir,
        ARKHE_WASM_CACHE_DIR: cacheDir,
      },
    });

    expect(oversizedRes.status).not.toBe(0);
    expect(oversizedRes.stderr).toContain('WASM size gate failed');
    expect(existsSync(path.join(pkgDir, 'arkhe_verify_wasm_bg.wasm'))).toBe(false);
  });

  it('fails closed in ensure-wasm.mjs --local --force when wasm-opt output exceeds maxWasmBytes', () => {
    const tmpDir = makeTempDir();
    const binDir = path.join(tmpDir, 'bin');
    const pkgDir = path.join(tmpDir, 'pkg-web');
    const manifestPath = path.join(tmpDir, 'manifest.json');
    mkdirSync(binDir, { recursive: true });

    const writeStub = (name: string, body: string) => {
      const target = path.join(binDir, name);
      writeFileSync(target, body, { encoding: 'utf8', mode: 0o755 });
      chmodSync(target, 0o755);
    };

    writeStub(
      'cargo',
      `#!/usr/bin/env node
const args = process.argv.slice(2);
if (args[0] === '--version') { console.log('cargo 1.96.0'); process.exit(0); }
if (args[0] === 'tree') { console.log('wasm-bindgen v0.2.126'); process.exit(0); }
if (args[0] === 'build' && args.includes('--profile') && args.includes('wasm-release') && args.includes('--no-default-features')) { process.exit(0); }
process.exit(1);
`,
    );
    writeStub('rustup', `#!/usr/bin/env node\nconsole.log('wasm32-unknown-unknown');\n`);
    writeStub(
      'wasm-bindgen',
      `#!/usr/bin/env node
const fs = require('node:fs');
const path = require('node:path');
const args = process.argv.slice(2);
if (args[0] === '--version') { console.log('wasm-bindgen 0.2.126'); process.exit(0); }
const outDir = args[args.indexOf('--out-dir') + 1];
fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(path.join(outDir, 'arkhe_verify_wasm.js'), 'export default async function init() {}\\n');
fs.writeFileSync(path.join(outDir, 'arkhe_verify_wasm.d.ts'), 'export default function init(): Promise<void>;\\n');
fs.writeFileSync(path.join(outDir, 'arkhe_verify_wasm_bg.wasm.d.ts'), 'export const memory: WebAssembly.Memory;\\n');
fs.writeFileSync(path.join(outDir, 'arkhe_verify_wasm_bg.wasm'), Buffer.alloc(1024, 0x00));
`,
    );
    writeStub(
      'wasm-opt',
      `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2);
if (args[0] === '--version') { console.log('wasm-opt version 134'); process.exit(0); }
const outPath = args[args.indexOf('-o') + 1];
fs.writeFileSync(outPath, Buffer.alloc(513, 0x00));
`,
    );

    writeFileSync(
      manifestPath,
      JSON.stringify({
        schemaVersion: 1,
        wasmBindgenCli: { version: '0.2.126' },
        binaryen: {
          version: 'version_134.a',
          archive: 'binaryen-version_134.a-x86_64-linux.tar.gz',
          sha256: '1d36402f83ccef82f7d53ed5cc4a1f55b73b4e9e141e469397cdcdc33d46f6dd',
        },
        wasmArtifact: {
          crate: 'arkhe-verify-wasm',
          version: '0.1.0',
          archive: 'arkhe-verify-wasm-web-0.1.0.tar.gz',
          maxWasmBytes: 512,
        },
      }),
    );

    const res = spawnSync(
      process.execPath,
      [ENSURE_WASM_SCRIPT, '--local', '--force', '--manifest', manifestPath],
      {
        cwd: UI_DIR,
        encoding: 'utf8',
        env: {
          ...process.env,
          PATH: `${binDir}${path.delimiter}${path.dirname(process.execPath)}`,
          WASM_OPT: '',
          ARKHE_WASM_PKG_DIR: pkgDir,
        },
      },
    );

    expect(res.status).not.toBe(0);
    expect(res.stderr).toContain('WASM size gate failed');
    expect(existsSync(path.join(pkgDir, 'arkhe_verify_wasm_bg.wasm'))).toBe(false);
  });

  it('fails closed in package-wasm-artifact.mjs when binary exceeds maxWasmBytes and records wasmBytes when valid', () => {
    const tmpDir = makeTempDir();
    const inDir = path.join(tmpDir, 'in');
    const outFailDir = path.join(tmpDir, 'out-fail');
    const outOkDir = path.join(tmpDir, 'out-ok');
    const manifestPath = path.join(tmpDir, 'manifest.json');
    mkdirSync(inDir, { recursive: true });

    writeFileSync(
      path.join(inDir, 'arkhe_verify_wasm.js'),
      'export default async function init() {}\n',
    );
    writeFileSync(
      path.join(inDir, 'arkhe_verify_wasm.d.ts'),
      'export default function init(): Promise<void>;\n',
    );
    writeFileSync(
      path.join(inDir, 'arkhe_verify_wasm_bg.wasm.d.ts'),
      'export const memory: WebAssembly.Memory;\n',
    );
    writeFileSync(path.join(inDir, 'arkhe_verify_wasm_bg.wasm'), Buffer.alloc(600, 0x00));

    const writeManifest = (maxWasmBytes: number) =>
      writeFileSync(
        manifestPath,
        JSON.stringify({
          schemaVersion: 1,
          node: { version: '24.21.0' },
          npm: { version: '11.6.2' },
          rust: { version: '1.96.0', targets: ['wasm32-unknown-unknown'] },
          wasmBindgenCli: { version: '0.2.126' },
          binaryen: {
            version: 'version_134.a',
            archive: 'binaryen-version_134.a-x86_64-linux.tar.gz',
            sha256: '1d36402f83ccef82f7d53ed5cc4a1f55b73b4e9e141e469397cdcdc33d46f6dd',
          },
          wasmArtifact: {
            crate: 'arkhe-verify-wasm',
            version: '0.1.0',
            archive: 'arkhe-verify-wasm-web-test.tar.gz',
            maxWasmBytes,
          },
        }),
      );

    writeManifest(599);
    const failRes = spawnSync(
      process.execPath,
      [PACKAGE_WASM_SCRIPT, '--in-dir', inDir, '--out-dir', outFailDir, '--manifest', manifestPath],
      { cwd: UI_DIR, encoding: 'utf8' },
    );
    expect(failRes.status).not.toBe(0);
    expect(failRes.stderr).toContain('WASM size gate failed');
    expect(existsSync(path.join(outFailDir, 'arkhe-verify-wasm-web-test.tar.gz'))).toBe(false);

    writeManifest(600);
    const okRes = spawnSync(
      process.execPath,
      [PACKAGE_WASM_SCRIPT, '--in-dir', inDir, '--out-dir', outOkDir, '--manifest', manifestPath],
      { cwd: UI_DIR, encoding: 'utf8' },
    );
    expect(okRes.status).toBe(0);
    const outManifest = JSON.parse(readFileSync(path.join(outOkDir, 'manifest.json'), 'utf8')) as {
      wasmArtifact: { wasmBytes: number; maxWasmBytes: number };
    };
    expect(outManifest.wasmArtifact.wasmBytes).toBe(600);
    expect(outManifest.wasmArtifact.maxWasmBytes).toBe(600);
  });
});
