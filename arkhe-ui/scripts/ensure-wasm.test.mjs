import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import {
  assertWasmSizeWithinBudget,
  DEFAULT_MAX_WASM_BYTES,
  installPrebuiltWasm,
  loadToolchainManifest,
  parseSha256Sums,
  resolveMaxWasmBytes,
  sha256Hex,
  verifySha256,
  WASM_OPT_ARGS,
} from './ensure-wasm.mjs';
import { assertPackagedWasmWithinBudget } from './package-wasm-artifact.mjs';

const SCRIPT_DIR = import.meta.dirname;
const ENSURE_WASM_PATH = path.join(SCRIPT_DIR, 'ensure-wasm.mjs');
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
    assert.equal(DEFAULT_MAX_WASM_BYTES, 500_000);
    assert.equal(manifest.wasmArtifact.maxWasmBytes, 500_000);
    assert.equal(resolveMaxWasmBytes(manifest), 500_000);
    assert.ok(WASM_OPT_ARGS.includes('-Oz'));
    assert.ok(WASM_OPT_ARGS.includes('--strip-debug'));

    assert.equal(assertWasmSizeWithinBudget(500_000, 500_000), 500_000);
    assert.throws(
      () => assertWasmSizeWithinBudget(500_001, 500_000),
      /WASM size budget exceeded.*500001 bytes > max 500000 bytes/,
    );

    assert.equal(assertPackagedWasmWithinBudget(500_000, 500_000), 500_000);
    assert.throws(
      () => assertPackagedWasmWithinBudget(500_001, 500_000),
      /WASM size budget exceeded.*500001 bytes > max 500000 bytes/,
    );
  });
});
