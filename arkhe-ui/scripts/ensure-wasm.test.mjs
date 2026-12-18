import assert from 'node:assert/strict';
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
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import {
  assertWasmSizeWithinBudget,
  installPrebuiltWasm,
  loadToolchainManifest,
  parseSha256Sums,
  resolveMaxWasmBytes,
  sha256Hex,
  verifySha256,
  WASM_OPT_FLAGS,
  WASM_RELEASE_PROFILE,
} from './ensure-wasm.mjs';

const SCRIPT_DIR = import.meta.dirname;
const ENSURE_WASM_PATH = path.join(SCRIPT_DIR, 'ensure-wasm.mjs');
const PACKAGE_WASM_PATH = path.join(SCRIPT_DIR, 'package-wasm-artifact.mjs');
const REQUIRED_FILES = {
  'arkhe_verify_wasm.js': 'export function initSync() {}\n',
  'arkhe_verify_wasm.d.ts': 'export function initSync(): void;\n',
  'arkhe_verify_wasm_bg.wasm': Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]),
};

function createPkgWebTarball(tempRoot, tarName = 'arkhe-verify-wasm-pkg-web-test.tar.gz') {
  const pkgWebDir = path.join(tempRoot, 'pkg-web');
  mkdirSync(pkgWebDir, { recursive: true });
  for (const [fileName, content] of Object.entries(REQUIRED_FILES)) {
    writeFileSync(path.join(pkgWebDir, fileName), content);
  }
  const tarPath = path.join(tempRoot, tarName);
  const tarRes = spawnSync('tar', ['-czf', tarPath, '-C', tempRoot, 'pkg-web'], {
    encoding: 'utf8',
  });
  assert.equal(tarRes.status, 0, `tar failed: ${tarRes.stderr}`);
  const bytes = readFileSync(tarPath);
  const digest = createHash('sha256').update(bytes).digest('hex');
  return { tarPath, bytes, digest, tarName };
}

async function withHttpServer(routes, fn) {
  const server = http.createServer((req, res) => {
    const entry = routes[req.url];
    if (!entry) {
      res.writeHead(404);
      res.end('not found');
      return;
    }
    res.writeHead(200, { 'Content-Type': entry.contentType ?? 'application/octet-stream' });
    res.end(entry.body);
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    return await fn(baseUrl);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

describe('ensure-wasm prebuilt fallback and integrity verification', () => {
  it('verifies valid SHA-256 digests and rejects mismatched or invalid digests', () => {
    const data = Buffer.from('arkhe-wasm-payload');
    const digest = sha256Hex(data);
    assert.equal(verifySha256(data, digest, 'test.tar.gz'), digest);

    assert.throws(
      () => verifySha256(data, '0'.repeat(64), 'test.tar.gz'),
      /SHA-256 integrity check failed/,
    );
    assert.throws(
      () => verifySha256(data, 'not-a-valid-sha256', 'test.tar.gz'),
      /Invalid or unpinned SHA-256 digest/,
    );
  });

  it('parses SHA256SUMS entries accurately', () => {
    const digest = 'a'.repeat(64);
    const sums = `${digest}  arkhe-verify-wasm-pkg-web-0.1.0-wb0.2.126.tar.gz\n`;
    assert.equal(parseSha256Sums(sums, 'arkhe-verify-wasm-pkg-web-0.1.0-wb0.2.126.tar.gz'), digest);
    assert.equal(parseSha256Sums(sums, 'other.tar.gz'), null);
  });

  it('downloads, verifies SHA-256, and extracts pkg-web/ in fallback mode', async () => {
    const tempRoot = mkdtempSync(path.join(os.tmpdir(), 'arkhe-ensure-wasm-ok-'));
    try {
      const { bytes, digest, tarName } = createPkgWebTarball(tempRoot);
      const targetDir = path.join(tempRoot, 'out-pkg-web');
      const manifestPath = path.join(tempRoot, 'manifest.json');

      await withHttpServer(
        {
          [`/${tarName}`]: { body: bytes },
          '/SHA256SUMS': {
            body: `${digest}  ${tarName}\n`,
            contentType: 'text/plain; charset=utf-8',
          },
        },
        async (baseUrl) => {
          writeFileSync(
            manifestPath,
            JSON.stringify({
              artifactName: tarName,
              url: `${baseUrl}/${tarName}`,
              checksumsUrl: `${baseUrl}/SHA256SUMS`,
              sha256: digest,
            }),
          );

          const result = await installPrebuiltWasm({
            targetDir,
            env: { ARKHE_WASM_PREBUILT_MANIFEST: manifestPath },
          });

          assert.equal(result.sha256, digest);
          for (const fileName of Object.keys(REQUIRED_FILES)) {
            assert.equal(existsSync(path.join(targetDir, fileName)), true);
          }
        },
      );
    } finally {
      rmSync(tempRoot, { recursive: true, force: true });
    }
  });

  it('fails closed when downloaded artifact bytes do not match pinned SHA-256', async () => {
    const tempRoot = mkdtempSync(path.join(os.tmpdir(), 'arkhe-ensure-wasm-bad-'));
    try {
      const { bytes, digest, tarName } = createPkgWebTarball(tempRoot);
      const corrupted = Buffer.from(bytes);
      corrupted[corrupted.length - 1] ^= 0xff;
      const targetDir = path.join(tempRoot, 'out-pkg-web');
      const manifestPath = path.join(tempRoot, 'manifest.json');

      await withHttpServer(
        {
          [`/${tarName}`]: { body: corrupted },
          '/SHA256SUMS': {
            body: `${digest}  ${tarName}\n`,
            contentType: 'text/plain; charset=utf-8',
          },
        },
        async (baseUrl) => {
          writeFileSync(
            manifestPath,
            JSON.stringify({
              artifactName: tarName,
              url: `${baseUrl}/${tarName}`,
              checksumsUrl: `${baseUrl}/SHA256SUMS`,
              sha256: digest,
            }),
          );

          await assert.rejects(
            () =>
              installPrebuiltWasm({
                targetDir,
                env: { ARKHE_WASM_PREBUILT_MANIFEST: manifestPath },
              }),
            /SHA-256 integrity check failed/,
          );
          assert.equal(existsSync(targetDir), false);
        },
      );
    } finally {
      rmSync(tempRoot, { recursive: true, force: true });
    }
  });

  it('triggers prebuilt fallback via CLI when cargo is absent from PATH and fails closed on bad checksum', async () => {
    const tempRoot = mkdtempSync(path.join(os.tmpdir(), 'arkhe-ensure-wasm-cli-'));
    try {
      const { bytes, digest, tarName } = createPkgWebTarball(tempRoot);
      const corrupted = Buffer.from(bytes);
      corrupted[0] ^= 0xff;
      const manifestPath = path.join(tempRoot, 'manifest.json');

      await withHttpServer(
        {
          [`/${tarName}`]: { body: corrupted },
        },
        async (baseUrl) => {
          writeFileSync(
            manifestPath,
            JSON.stringify({
              artifactName: tarName,
              url: `${baseUrl}/${tarName}`,
              checksumsUrl: '',
              sha256: digest,
            }),
          );

          // Run ensure-wasm.mjs asynchronously with PATH containing no cargo so the
          // in-process HTTP server can serve the request without deadlocking.
          const cleanPath = [path.dirname(process.execPath), '/usr/bin', '/bin'].join(
            path.delimiter,
          );
          const proc = await new Promise((resolve, reject) => {
            const child = spawn(process.execPath, [ENSURE_WASM_PATH, '--force'], {
              env: {
                ...process.env,
                PATH: cleanPath,
                ARKHE_WASM_PREBUILT_MANIFEST: manifestPath,
              },
              stdio: ['ignore', 'pipe', 'pipe'],
            });
            let stdout = '';
            let stderr = '';
            child.stdout.on('data', (chunk) => {
              stdout += chunk.toString('utf8');
            });
            child.stderr.on('data', (chunk) => {
              stderr += chunk.toString('utf8');
            });
            child.on('error', reject);
            child.on('close', (status) => resolve({ status, stdout, stderr }));
          });

          assert.notEqual(proc.status, 0);
          assert.match(proc.stdout, /falling back to verified prebuilt @arkhe\/verify-wasm/);
          assert.match(proc.stderr, /SHA-256 integrity check failed/);
        },
      );
    } finally {
      rmSync(tempRoot, { recursive: true, force: true });
    }
  });

  it('enforces the 500,000-byte raw WASM size gate and pinned wasm-opt flags', () => {
    const manifest = loadToolchainManifest();
    assert.equal(manifest.wasmArtifact.maxWasmBytes, 500_000);
    assert.equal(resolveMaxWasmBytes(manifest), 500_000);
    assert.ok(WASM_OPT_FLAGS.includes('-Oz'));
    assert.ok(WASM_OPT_FLAGS.includes('--strip-debug'));

    assert.equal(assertWasmSizeWithinBudget(500_000, 500_000), 500_000);
    assert.throws(
      () => assertWasmSizeWithinBudget(500_001, 500_000),
      /WASM size gate failed: arkhe_verify_wasm_bg\.wasm is 500001 bytes/,
    );
  });
});

function writeExecutable(filePath, content) {
  writeFileSync(filePath, content, { encoding: 'utf8', mode: 0o755 });
  chmodSync(filePath, 0o755);
}

function createLocalBuildStubs(binDir, { outputWasmBytes, logPath }) {
  writeExecutable(
    path.join(binDir, 'cargo'),
    `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(logPath)}, 'cargo ' + args.join(' ') + '\\n');
if (args[0] === '--version') {
  console.log('cargo 1.96.0');
  process.exit(0);
}
if (args[0] === 'tree') {
  console.log('wasm-bindgen v0.2.126');
  process.exit(0);
}
if (args[0] === 'build') {
  process.exit(0);
}
process.exit(1);
`,
  );

  writeExecutable(
    path.join(binDir, 'rustup'),
    `#!/usr/bin/env node
console.log('wasm32-unknown-unknown');
`,
  );

  writeExecutable(
    path.join(binDir, 'wasm-bindgen'),
    `#!/usr/bin/env node
const fs = require('node:fs');
const path = require('node:path');
const args = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(logPath)}, 'wasm-bindgen ' + args.join(' ') + '\\n');
if (args[0] === '--version') {
  console.log('wasm-bindgen 0.2.126');
  process.exit(0);
}
const outIdx = args.indexOf('--out-dir');
const outDir = args[outIdx + 1];
fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(path.join(outDir, 'arkhe_verify_wasm.js'), 'export function initSync() {}\\n');
fs.writeFileSync(path.join(outDir, 'arkhe_verify_wasm.d.ts'), 'export function initSync(): void;\\n');
fs.writeFileSync(path.join(outDir, 'arkhe_verify_wasm_bg.wasm.d.ts'), 'export const memory: WebAssembly.Memory;\\n');
fs.writeFileSync(path.join(outDir, 'arkhe_verify_wasm_bg.wasm'), Buffer.alloc(${outputWasmBytes + 64}, 0x61));
`,
  );

  writeExecutable(
    path.join(binDir, 'wasm-opt'),
    `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(logPath)}, 'wasm-opt ' + args.join(' ') + '\\n');
if (args[0] === '--version') {
  console.log('wasm-opt version 134');
  process.exit(0);
}
const outIdx = args.indexOf('-o');
const outPath = args[outIdx + 1];
fs.writeFileSync(outPath, Buffer.alloc(${outputWasmBytes}, 0x00));
`,
  );
}

describe('ensure-wasm and package-wasm-artifact size gate & wasm-opt regression', () => {
  it('enforces maxWasmBytes fail-closed via resolveMaxWasmBytes and assertWasmSizeWithinBudget', () => {
    assert.equal(WASM_RELEASE_PROFILE, 'wasm-release');
    assert.ok(WASM_OPT_FLAGS.includes('-Oz'));
    assert.ok(WASM_OPT_FLAGS.includes('--strip-debug'));

    assert.equal(resolveMaxWasmBytes({ wasmArtifact: { maxWasmBytes: 760000 } }), 760000);
    assert.throws(() => resolveMaxWasmBytes({ wasmArtifact: {} }), /maxWasmBytes/);
    assert.throws(() => resolveMaxWasmBytes({ wasmArtifact: { maxWasmBytes: 0 } }), /maxWasmBytes/);

    assert.equal(assertWasmSizeWithinBudget(760000, 760000), 760000);
    assert.throws(
      () => assertWasmSizeWithinBudget(760001, 760000),
      /WASM size gate failed: arkhe_verify_wasm_bg\.wasm is 760001 bytes/,
    );
  });

  it('rejects oversized WASM binaries in ensure-wasm.mjs --local --force and passes within budget', () => {
    const tempRoot = mkdtempSync(path.join(os.tmpdir(), 'arkhe-wasm-size-gate-'));
    try {
      const manifestPath = path.join(tempRoot, 'manifest.json');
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

      // Oversized binary (513 > 512) must fail closed and remove the oversized .wasm file.
      const failBinDir = path.join(tempRoot, 'bin-fail');
      const failPkgDir = path.join(tempRoot, 'pkg-fail');
      const failLogPath = path.join(tempRoot, 'fail.log');
      mkdirSync(failBinDir, { recursive: true });
      createLocalBuildStubs(failBinDir, { outputWasmBytes: 513, logPath: failLogPath });

      const failRes = spawnSync(
        process.execPath,
        [ENSURE_WASM_PATH, '--local', '--force', '--manifest', manifestPath],
        {
          encoding: 'utf8',
          env: {
            ...process.env,
            PATH: `${failBinDir}${path.delimiter}${path.dirname(process.execPath)}`,
            WASM_OPT: '',
            ARKHE_WASM_PKG_DIR: failPkgDir,
          },
        },
      );

      assert.notEqual(failRes.status, 0);
      assert.match(failRes.stderr, /WASM size gate failed/);
      assert.equal(existsSync(path.join(failPkgDir, 'arkhe_verify_wasm_bg.wasm')), false);

      const failLog = readFileSync(failLogPath, 'utf8');
      assert.match(
        failLog,
        /cargo build --profile wasm-release --no-default-features --target wasm32-unknown-unknown/,
      );
      assert.match(failLog, /wasm-release[\\/]arkhe_verify_wasm\.wasm/);
      assert.match(failLog, /wasm-opt -Oz --strip-debug/);

      // Within budget (512 <= 512) must succeed.
      const okBinDir = path.join(tempRoot, 'bin-ok');
      const okPkgDir = path.join(tempRoot, 'pkg-ok');
      const okLogPath = path.join(tempRoot, 'ok.log');
      mkdirSync(okBinDir, { recursive: true });
      createLocalBuildStubs(okBinDir, { outputWasmBytes: 512, logPath: okLogPath });

      const okRes = spawnSync(
        process.execPath,
        [ENSURE_WASM_PATH, '--local', '--force', '--manifest', manifestPath],
        {
          encoding: 'utf8',
          env: {
            ...process.env,
            PATH: `${okBinDir}${path.delimiter}${path.dirname(process.execPath)}`,
            WASM_OPT: '',
            ARKHE_WASM_PKG_DIR: okPkgDir,
          },
        },
      );

      assert.equal(okRes.status, 0, `expected success, stderr: ${okRes.stderr}`);
      assert.equal(existsSync(path.join(okPkgDir, 'arkhe_verify_wasm_bg.wasm')), true);
    } finally {
      rmSync(tempRoot, { recursive: true, force: true });
    }
  });

  it('rejects oversized binaries in package-wasm-artifact.mjs and records wasmBytes in manifest.json', () => {
    const tempRoot = mkdtempSync(path.join(os.tmpdir(), 'arkhe-pkg-size-gate-'));
    try {
      const inDir = path.join(tempRoot, 'in');
      const outFailDir = path.join(tempRoot, 'out-fail');
      const outOkDir = path.join(tempRoot, 'out-ok');
      mkdirSync(inDir, { recursive: true });
      writeFileSync(path.join(inDir, 'arkhe_verify_wasm.js'), 'export function initSync() {}\n');
      writeFileSync(
        path.join(inDir, 'arkhe_verify_wasm.d.ts'),
        'export function initSync(): void;\n',
      );
      writeFileSync(
        path.join(inDir, 'arkhe_verify_wasm_bg.wasm.d.ts'),
        'export const memory: WebAssembly.Memory;\n',
      );
      writeFileSync(path.join(inDir, 'arkhe_verify_wasm_bg.wasm'), Buffer.alloc(1024, 0x00));

      const manifestPath = path.join(tempRoot, 'manifest.json');
      const writeManifest = (maxWasmBytes) =>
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
              archive: 'arkhe-verify-wasm-web-0.1.0.tar.gz',
              maxWasmBytes,
            },
          }),
        );

      // Oversized (1024 > 1000) must fail before archiving.
      writeManifest(1000);
      const failRes = spawnSync(
        process.execPath,
        [PACKAGE_WASM_PATH, '--in-dir', inDir, '--out-dir', outFailDir, '--manifest', manifestPath],
        { encoding: 'utf8' },
      );
      assert.notEqual(failRes.status, 0);
      assert.match(failRes.stderr, /WASM size gate failed/);
      assert.equal(existsSync(path.join(outFailDir, 'arkhe-verify-wasm-web-0.1.0.tar.gz')), false);

      // Within budget (1024 <= 1024) must package and record raw wasmBytes in manifest.json.
      writeManifest(1024);
      const okRes = spawnSync(
        process.execPath,
        [PACKAGE_WASM_PATH, '--in-dir', inDir, '--out-dir', outOkDir, '--manifest', manifestPath],
        { encoding: 'utf8' },
      );
      assert.equal(okRes.status, 0, `expected success, stderr: ${okRes.stderr}`);
      const outManifest = JSON.parse(readFileSync(path.join(outOkDir, 'manifest.json'), 'utf8'));
      assert.equal(outManifest.wasmArtifact.wasmBytes, 1024);
      assert.equal(outManifest.wasmArtifact.maxWasmBytes, 1024);
    } finally {
      rmSync(tempRoot, { recursive: true, force: true });
    }
  });
});
