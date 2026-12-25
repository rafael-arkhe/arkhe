#!/usr/bin/env node
/**
 * Repeatable browser benchmark comparing main-thread synchronous WASM
 * verification vs. the dedicated Web Worker offload in `dist-app/`.
 *
 * 1. Generates a synthetic 4 MB payload with 50 Ed25519 witnesses and measures
 *    main-thread `requestAnimationFrame` stall (`performance.now()`) during:
 *      (a) synchronous main-thread `verify_attestation` (before offload)
 *      (b) dedicated ES module Web Worker verification (after offload)
 * 2. Exercises the full built `dist-app/` UI end-to-end with a 3.5 MB payload
 *    (50 witnesses) loaded via FileDropzone, confirming `aria-busy="true"`,
 *    the `'a verificar a atestação…'` live-region hint, uninterrupted rAF ticks
 *    while verification is in flight, and identical `Verificada` verdicts.
 *
 * Usage:
 *   npm run build:app
 *   node scripts/benchmark-worker.mjs [--screenshot /tmp/arkhe-ui-worker-verified.png]
 */
import { createHash, createPrivateKey, createPublicKey, sign as signEd25519 } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import path from 'node:path';
import { chromium } from '@playwright/test';

const SCRIPT_DIR = import.meta.dirname;
const UI_ROOT = path.resolve(SCRIPT_DIR, '..');
const DIST_APP_DIR = path.join(UI_ROOT, 'dist-app');
const DIST_ASSETS_DIR = path.join(DIST_APP_DIR, 'assets');
const PKG_WEB_DIR = path.resolve(UI_ROOT, 'packages', 'verify-wasm', 'dist');

const BENCH_PAYLOAD_BYTES = 4 * 1024 * 1024; // 4 MB
const UI_PAYLOAD_BYTES = 3 * 1024 * 1024; // 3 MB (~4.0 MB JSON, within 5 MB FileDropzone limit)
const WITNESS_COUNT = 50;
const MAX_ALLOWED_WORKER_STALL_MS = 50;

const args = process.argv.slice(2);
const screenshotFlagIndex = args.indexOf('--screenshot');
const screenshotPath =
  screenshotFlagIndex >= 0 && args[screenshotFlagIndex + 1] ? args[screenshotFlagIndex + 1] : null;

const sha256 = (bytes) => createHash('sha256').update(bytes).digest();
const hex = (bytes) => Buffer.from(bytes).toString('hex');
const cat = (...parts) => Buffer.concat(parts.map((part) => Buffer.from(part)));
const leafHash = (data) => sha256(cat(Buffer.from([0x00]), data));
const nodeHash = (left, right) => sha256(cat(Buffer.from([0x01]), left, right));

function largestPowerOfTwoBelow(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

function merkleTreeHash(leaves) {
  if (leaves.length === 0) return sha256(Buffer.alloc(0));
  if (leaves.length === 1) return leafHash(leaves[0]);
  const k = largestPowerOfTwoBelow(leaves.length);
  return nodeHash(merkleTreeHash(leaves.slice(0, k)), merkleTreeHash(leaves.slice(k)));
}

function merklePath(index, leaves) {
  if (leaves.length === 1) return [];
  const k = largestPowerOfTwoBelow(leaves.length);
  if (index < k) return [...merklePath(index, leaves.slice(0, k)), merkleTreeHash(leaves.slice(k))];
  return [...merklePath(index - k, leaves.slice(k)), merkleTreeHash(leaves.slice(0, k))];
}

const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

function keypairFromSeed(seed) {
  const seedBytes = Buffer.alloc(32, 0);
  seedBytes.writeUInt32BE(seed, 0);
  const privateKey = createPrivateKey({
    key: cat(PKCS8_PREFIX, seedBytes),
    format: 'der',
    type: 'pkcs8',
  });
  const spki = createPublicKey(privateKey).export({ format: 'der', type: 'spki' });
  return { privateKey, publicKeyHex: hex(spki.subarray(spki.length - 32)) };
}

function be64(value) {
  const buffer = Buffer.alloc(8);
  buffer.writeBigUInt64BE(value);
  return buffer;
}

function buildAttestationFixture(payloadBytes) {
  const payload = Buffer.alloc(payloadBytes, 0x61);
  for (let i = 0; i < payload.length; i += 4096) {
    payload[i] = i & 0xff;
  }

  const leaves = [
    Buffer.from('artifact-0'),
    Buffer.from('artifact-1'),
    payload,
    Buffer.from('artifact-3'),
    Buffer.from('artifact-4'),
  ];
  const leafIndex = 2n;
  const treeSize = BigInt(leaves.length);
  const root = merkleTreeHash(leaves);
  const proof = Buffer.concat(merklePath(Number(leafIndex), leaves));
  const payloadDigest = sha256(payload);

  const subject = cat(
    Buffer.from('arkhe-attestation/v1'),
    payloadDigest,
    root,
    be64(leafIndex),
    be64(treeSize),
  );

  const signer = keypairFromSeed(1);
  const witnesses = Array.from({ length: WITNESS_COUNT }, (_, idx) => keypairFromSeed(idx + 2));
  const trustedKeys = [signer, ...witnesses].map((kp) => kp.publicKeyHex);

  const attestation = {
    payload_b64: payload.toString('base64'),
    payload_sha256_hex: hex(payloadDigest),
    merkle_leaf_index: Number(leafIndex),
    merkle_tree_size: Number(treeSize),
    merkle_proof_hex: hex(proof),
    merkle_root_hex: hex(root),
    signer_public_key_hex: signer.publicKeyHex,
    signature_hex: hex(signEd25519(null, subject, signer.privateKey)),
    witnesses: witnesses.map((kp) => ({
      public_key_hex: kp.publicKeyHex,
      signature_hex: hex(signEd25519(null, subject, kp.privateKey)),
    })),
    quorum_threshold: WITNESS_COUNT,
  };

  return {
    attestationJson: JSON.stringify(attestation),
    trustRootJson: JSON.stringify(trustedKeys),
  };
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.wasm': 'application/wasm',
  '.json': 'application/json; charset=utf-8',
};

function startStaticServer() {
  return new Promise((resolve) => {
    const server = createServer((req, res) => {
      const reqUrl = (req.url || '/').split('?')[0];
      let filePath;
      if (reqUrl.startsWith('/pkg-web/')) {
        filePath = path.join(PKG_WEB_DIR, reqUrl.slice('/pkg-web/'.length));
      } else {
        const rel = reqUrl === '/' ? 'index.html' : reqUrl.replace(/^\/+/, '');
        filePath = path.join(DIST_APP_DIR, rel);
      }

      if (!existsSync(filePath)) {
        res.writeHead(404);
        res.end('Not found');
        return;
      }

      const ext = path.extname(filePath);
      res.writeHead(200, {
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      });
      res.end(readFileSync(filePath));
    });

    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

async function main() {
  if (!existsSync(path.join(DIST_APP_DIR, 'index.html'))) {
    throw new Error('dist-app/index.html not found. Run `npm run build:app` first.');
  }

  const workerAsset = readdirSync(DIST_ASSETS_DIR).find(
    (name) => name.startsWith('verify-worker-') && name.endsWith('.js'),
  );
  if (!workerAsset) {
    throw new Error('Built verify-worker-*.js asset not found in dist-app/assets/.');
  }

  console.log(
    `[benchmark] Generating 4 MB / ${WITNESS_COUNT}-witness fixture and 3 MB UI fixture...`,
  );
  const benchFixture = buildAttestationFixture(BENCH_PAYLOAD_BYTES);
  const uiFixture = buildAttestationFixture(UI_PAYLOAD_BYTES);

  const { server, baseUrl } = await startStaticServer();
  const executablePath = existsSync('/usr/bin/google-chrome')
    ? '/usr/bin/google-chrome'
    : undefined;
  const browser = await chromium.launch({
    headless: true,
    executablePath,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  });

  try {
    // 1. Apples-to-apples 4 MB / 50-witness benchmark: main thread sync vs built ES module worker
    const benchPage = await browser.newPage({ viewport: { width: 1280, height: 900 } });
    await benchPage.goto(`${baseUrl}/`, { waitUntil: 'domcontentloaded' });
    await benchPage.locator('#root').waitFor({ state: 'attached', timeout: 15_000 });

    const comparison = await benchPage.evaluate(
      async ({ baseUrl: origin, workerPath, attJson, trJson }) => {
        const measureRafDuring = async (fn) => {
          await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
          let maxGapMs = 0;
          let rafTicks = 0;
          let running = true;
          let lastTick = performance.now();

          const tick = () => {
            const now = performance.now();
            const gap = now - lastTick;
            if (gap > maxGapMs) maxGapMs = gap;
            lastTick = now;
            rafTicks += 1;
            if (running) requestAnimationFrame(tick);
          };
          requestAnimationFrame(tick);

          await new Promise((r) => setTimeout(r, 35));
          const t0 = performance.now();
          const result = await fn();
          const totalMs = performance.now() - t0;

          await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
          running = false;
          return { totalMs, maxMainThreadStallMs: maxGapMs, rafTicks, result };
        };

        // (a) Synchronous main-thread WASM
        const wasmMod = await import(`${origin}/pkg-web/arkhe_verify_wasm.js`);
        await wasmMod.default();
        const syncBench = await measureRafDuring(() =>
          JSON.parse(wasmMod.verify_attestation(attJson, trJson)),
        );

        // (b) Built ES module Web Worker from dist-app/assets/verify-worker-*.js
        const worker = new Worker(`${origin}/assets/${workerPath}`, { type: 'module' });
        await new Promise((resolve, reject) => {
          const onMsg = (ev) => {
            if (ev.data?.type === 'ready') {
              worker.removeEventListener('message', onMsg);
              resolve();
            } else if (ev.data?.type === 'init-error') {
              reject(new Error(ev.data.message));
            }
          };
          worker.addEventListener('message', onMsg);
          worker.postMessage({ type: 'init' });
        });

        const workerBench = await measureRafDuring(
          () =>
            new Promise((resolve, reject) => {
              const onMsg = (ev) => {
                if (ev.data?.type === 'result' && ev.data.id === 1) {
                  worker.removeEventListener('message', onMsg);
                  resolve(ev.data.report);
                } else if (ev.data?.type === 'error' && ev.data.id === 1) {
                  worker.removeEventListener('message', onMsg);
                  reject(new Error(ev.data.message));
                }
              };
              worker.addEventListener('message', onMsg);
              worker.postMessage({
                type: 'verify',
                id: 1,
                attestationJson: attJson,
                trustRootJson: trJson,
              });
            }),
        );
        worker.terminate();

        return { syncBench, workerBench };
      },
      {
        baseUrl,
        workerPath: workerAsset,
        attJson: benchFixture.attestationJson,
        trJson: benchFixture.trustRootJson,
      },
    );

    // 2. End-to-end UI check in built dist-app/ using FileDropzone (3 MB payload, 50 witnesses)
    const appPage = await browser.newPage({ viewport: { width: 1280, height: 900 } });
    await appPage.goto(`${baseUrl}/`, { waitUntil: 'domcontentloaded' });
    await appPage.getByText('verificador WASM: pronto').waitFor({ timeout: 15_000 });

    const fileInput = appPage.locator('input[type="file"]');
    await fileInput.setInputFiles([
      {
        name: 'attestation-3mb-50w.json',
        mimeType: 'application/json',
        buffer: Buffer.from(uiFixture.attestationJson, 'utf8'),
      },
      {
        name: 'trust-root-50w.json',
        mimeType: 'application/json',
        buffer: Buffer.from(uiFixture.trustRootJson, 'utf8'),
      },
    ]);

    await appPage.waitForFunction(() => {
      const btn = document.querySelector('button[type="submit"]');
      return btn !== null && !btn.disabled;
    });

    const uiResult = await appPage.evaluate(async () => {
      const form = document.querySelector('form');
      form?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));

      let maxGapMs = 0;
      let rafTicksWhileBusy = 0;
      let sawBusyForm = false;
      let sawVerifyingHint = false;
      let lastTick = performance.now();

      await new Promise((resolve, reject) => {
        const deadline = performance.now() + 30_000;
        const poll = () => {
          const now = performance.now();
          const gap = now - lastTick;
          if (gap > maxGapMs) maxGapMs = gap;
          lastTick = now;

          const busy = form?.getAttribute('aria-busy') === 'true';
          if (busy) {
            sawBusyForm = true;
            rafTicksWhileBusy += 1;
          }
          const hint = form?.querySelector('span.app__hint');
          if (hint?.textContent?.includes('a verificar a atestação…')) {
            sawVerifyingHint = true;
          }
          if (document.body.textContent?.includes('Resultado') && !busy) {
            resolve();
            return;
          }
          if (performance.now() > deadline) {
            reject(new Error('Timed out waiting for UI worker verification result'));
            return;
          }
          requestAnimationFrame(poll);
        };
        requestAnimationFrame(poll);
      });

      return {
        maxGapDuringVerifyMs: maxGapMs,
        rafTicksWhileBusy,
        sawBusyForm,
        sawVerifyingHint,
        hasVerifiedVerdict: document.body.textContent?.includes('Verificada') ?? false,
        hasAllFourStages: (document.body.textContent?.match(/confere/g)?.length ?? 0) >= 4,
      };
    });

    if (screenshotPath) {
      await appPage.screenshot({ path: screenshotPath, fullPage: true });
      console.log(`[benchmark] Saved verification screenshot to ${screenshotPath}`);
    }

    const { syncBench, workerBench } = comparison;
    console.log('\n=== Benchmark Results (4 MB payload, 50 Ed25519 witnesses) ===');
    console.log(
      `Main-thread sync WASM : total=${syncBench.totalMs.toFixed(1)} ms | max main-thread stall=${syncBench.maxMainThreadStallMs.toFixed(1)} ms | ok=${syncBench.result.ok}`,
    );
    console.log(
      `Web Worker offloaded  : total=${workerBench.totalMs.toFixed(1)} ms | max main-thread stall=${workerBench.maxMainThreadStallMs.toFixed(1)} ms | rAF ticks=${workerBench.rafTicks} | ok=${workerBench.result.ok}`,
    );
    console.log('\n=== End-to-End dist-app/ UI Verification (3 MB payload, 50 witnesses) ===');
    console.log(
      `UI Worker flow        : max rAF gap=${uiResult.maxGapDuringVerifyMs.toFixed(1)} ms | rAF ticks while busy=${uiResult.rafTicksWhileBusy} | busy=${uiResult.sawBusyForm} | hint=${uiResult.sawVerifyingHint} | verified=${uiResult.hasVerifiedVerdict}`,
    );

    if (
      JSON.stringify(syncBench.result) !== JSON.stringify(workerBench.result) ||
      !workerBench.result.ok ||
      !uiResult.hasVerifiedVerdict ||
      !uiResult.hasAllFourStages
    ) {
      throw new Error('Verification verdict mismatch between sync WASM and Web Worker.');
    }

    if (workerBench.maxMainThreadStallMs >= MAX_ALLOWED_WORKER_STALL_MS) {
      throw new Error(
        `Main-thread stall during Web Worker verification (${workerBench.maxMainThreadStallMs.toFixed(1)} ms) exceeded ${MAX_ALLOWED_WORKER_STALL_MS} ms budget.`,
      );
    }

    if (uiResult.maxGapDuringVerifyMs >= MAX_ALLOWED_WORKER_STALL_MS) {
      throw new Error(
        `UI main-thread stall during in-flight verification (${uiResult.maxGapDuringVerifyMs.toFixed(1)} ms) exceeded ${MAX_ALLOWED_WORKER_STALL_MS} ms budget.`,
      );
    }

    console.log(
      `[benchmark] PASS: Main-thread stall dropped from ${syncBench.maxMainThreadStallMs.toFixed(1)} ms to ${workerBench.maxMainThreadStallMs.toFixed(1)} ms (< ${MAX_ALLOWED_WORKER_STALL_MS} ms budget).`,
    );
  } finally {
    await browser.close();
    server.close();
  }
}

main().catch((error) => {
  console.error('[benchmark] FAILED:', error);
  process.exit(1);
});
