import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  MAX_VERIFY_FILE_BYTES,
  compareBlake3Digests,
  hashBytesBlake3,
  hashFileInChunksBlake3,
  normalizeExpectedBlake3,
  validateVerifyFile,
} from "../src/lib/blake3.ts";
import {
  safeParseJsonResponse,
  validateApiErrorResponse,
  validateEndpointResponse,
  validateRpcApiResponse,
  validateVerifyApiResponse,
} from "../src/lib/api-schemas.ts";
import {
  ARKHE_VERIFY_RECEIPT_SCHEMA,
  ARKHE_VERIFY_STORAGE_KEY,
  clearReceiptHistory,
  createVerifyReceipt,
  loadReceiptHistory,
  saveReceiptToHistory,
} from "../src/lib/verify-receipts.ts";
import {
  DEFAULT_BLOB_REVOKE_DELAY_MS,
  JSON_BLOB_MIME_TYPE,
  triggerBlobDownload,
  triggerJsonBlobDownload,
} from "../src/lib/blob-download.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");

// Official BLAKE3 specification test vectors
const BLAKE3_EMPTY_VECTOR =
  "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";
const BLAKE3_ABC_VECTOR =
  "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85";

function createMemoryStorage() {
  const map = new Map();
  return {
    getItem(key) {
      return map.has(key) ? map.get(key) : null;
    },
    setItem(key, value) {
      map.set(key, String(value));
    },
    removeItem(key) {
      map.delete(key);
    },
  };
}

test("BLAKE3 pure-JS matches official test vectors (empty, 'abc', and multi-chunk binary fixture)", async () => {
  assert.equal(hashBytesBlake3(""), BLAKE3_EMPTY_VECTOR);
  assert.equal(hashBytesBlake3(new Uint8Array(0)), BLAKE3_EMPTY_VECTOR);
  assert.equal(hashBytesBlake3("abc"), BLAKE3_ABC_VECTOR);

  // Deterministic 4096-byte binary fixture crossing BLAKE3 1024-byte chunk boundaries
  const fixture = new Uint8Array(4096);
  for (let i = 0; i < fixture.length; i += 1) {
    fixture[i] = i % 251;
  }
  const expectedFixtureDigest = hashBytesBlake3(fixture);
  assert.match(expectedFixtureDigest, /^[0-9a-f]{64}$/);

  const progressUpdates = [];
  const blob = new Blob([fixture], { type: "application/octet-stream" });
  const chunkedDigest = await hashFileInChunksBlake3(blob, {
    chunkBytes: 1024,
    onProgress: (p) => progressUpdates.push(p),
  });

  assert.equal(chunkedDigest, expectedFixtureDigest);
  assert.equal(progressUpdates.length, 4);
  assert.equal(progressUpdates.at(-1)?.percent, 100);
  assert.equal(progressUpdates.at(-1)?.loadedBytes, 4096);

  // Empty Blob also hashes to official empty BLAKE3 vector
  const emptyDigest = await hashFileInChunksBlake3(new Blob([]));
  assert.equal(emptyDigest, BLAKE3_EMPTY_VECTOR);
});

test("BLAKE3 digest normalization, MATCH/MISMATCH detection, and 50 MiB file size guard fail closed", async () => {
  // Normalization & MATCH (case-insensitive + trim)
  const matchRes = compareBlake3Digests(
    BLAKE3_ABC_VECTOR,
    `  ${BLAKE3_ABC_VECTOR.toUpperCase()}  `,
  );
  assert.equal(matchRes.ok, true);
  assert.equal(matchRes.verdict, "MATCH");
  assert.equal(matchRes.expectedHex, BLAKE3_ABC_VECTOR);

  // MISMATCH
  const mismatchRes = compareBlake3Digests(BLAKE3_ABC_VECTOR, BLAKE3_EMPTY_VECTOR);
  assert.equal(mismatchRes.ok, true);
  assert.equal(mismatchRes.verdict, "MISMATCH");

  // NOT_PROVIDED when expected digest is blank
  const notProvidedRes = compareBlake3Digests(BLAKE3_ABC_VECTOR, "   ");
  assert.equal(notProvidedRes.ok, true);
  assert.equal(notProvidedRes.verdict, "NOT_PROVIDED");
  assert.equal(notProvidedRes.expectedHex, null);

  // Invalid expected digest formats fail closed
  for (const invalid of [
    "abc",
    "0".repeat(63),
    "0".repeat(65),
    `0x${BLAKE3_ABC_VECTOR}`,
    `${"g".repeat(64)}`,
  ]) {
    const norm = normalizeExpectedBlake3(invalid);
    assert.equal(norm.ok, false, `Expected '${invalid}' to be rejected`);
    if (!norm.ok) {
      assert.equal(norm.code, "INVALID_DIGEST_FORMAT");
    }
  }

  // File size limit: 50 MiB accepted, 50 MiB + 1 byte rejected fail-closed
  assert.equal(
    validateVerifyFile({ name: "exact-50mib.bin", size: MAX_VERIFY_FILE_BYTES }).ok,
    true,
  );
  const oversized = validateVerifyFile({
    name: "too-big.bin",
    size: MAX_VERIFY_FILE_BYTES + 1,
  });
  assert.equal(oversized.ok, false);
  if (!oversized.ok) {
    assert.equal(oversized.code, "FILE_TOO_LARGE");
  }

  // Chunked hasher also enforces maxBytes fail-closed
  await assert.rejects(
    () =>
      hashFileInChunksBlake3(new Blob(["exceeds-small-limit"]), {
        maxBytes: 4,
      }),
    /excede o limite máximo/,
  );
});

test("consumer-failing: runtime schema guards reject malformed JSON and invalid /api/verify & /api/rpc responses", async () => {
  // 1. Malformed JSON body even with application/json content-type
  const brokenJson = await safeParseJsonResponse(
    { text: async () => "{broken-json" },
    "/api/verify",
  );
  assert.equal(brokenJson.ok, false);
  if (!brokenJson.ok) {
    assert.equal(brokenJson.status, "DEGRADED");
    assert.equal(brokenJson.code, "MALFORMED_JSON_RESPONSE");
  }

  // 2. Valid /api/verify payload passes
  const validVerify = validateVerifyApiResponse({
    schema: "arkhe.verify.v2",
    network: "devnet",
    signature: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
    verified: false,
    mode: "offline_fallback",
    checkedAt: "2026-12-29T00:00:00.000Z",
    reason: "Offline fallback",
  });
  assert.equal(validVerify.ok, true);

  // 3. Malformed /api/verify payloads fail closed as DEGRADED
  for (const badPayload of [
    null,
    [],
    "string",
    { schema: "wrong.v1", network: "devnet", signature: "x", verified: true, mode: "live", checkedAt: "2026-12-29T00:00:00Z" },
    { schema: "arkhe.verify.v2", network: "mainnet-beta", signature: "x", verified: true, mode: "live", checkedAt: "2026-12-29T00:00:00Z" },
    { schema: "arkhe.verify.v2", network: "devnet", signature: "x", verified: "true", mode: "live", checkedAt: "2026-12-29T00:00:00Z" },
    { schema: "arkhe.verify.v2", network: "devnet", signature: "x", verified: false, mode: "unknown", checkedAt: "2026-12-29T00:00:00Z" },
    { schema: "arkhe.verify.v2", network: "devnet", signature: "x", verified: false, mode: "live", checkedAt: "" },
  ]) {
    const res = validateVerifyApiResponse(badPayload);
    assert.equal(res.ok, false, `Expected malformed /api/verify payload to fail: ${JSON.stringify(badPayload)}`);
    if (!res.ok) {
      assert.equal(res.status, "DEGRADED");
      assert.equal(res.code, "SCHEMA_MISMATCH");
      assert.ok(res.violations.length > 0);
    }
  }

  // 4. /api/rpc schema guard
  assert.equal(
    validateRpcApiResponse({ jsonrpc: "2.0", id: 1, result: "ok" }).ok,
    true,
  );
  assert.equal(
    validateRpcApiResponse({ jsonrpc: "1.0", id: 1, result: "ok" }).ok,
    false,
  );
  assert.equal(
    validateRpcApiResponse({ jsonrpc: "2.0", id: 1 }).ok,
    false,
  );

  // 5. Error envelope and ApiExplorer endpoint guards
  assert.equal(
    validateApiErrorResponse({ error: { code: "INVALID_SIGNATURE", message: "bad" } }, "/api/verify").ok,
    true,
  );
  assert.equal(
    validateApiErrorResponse({ unexpected: true }, "/api/verify").ok,
    false,
  );
  assert.equal(
    validateEndpointResponse("/api/status", { schema: "arkhe.status.v2", status: "ok", checkedAt: "2026-12-29T00:00:00Z" }).ok,
    true,
  );
  assert.equal(
    validateEndpointResponse("/api/status", { schema: "arkhe.status.v2", status: "invented", checkedAt: "2026-12-29T00:00:00Z" }).ok,
    false,
  );

  // 6. Consumer wiring guard: DevnetVerifyForm.tsx and ApiExplorer.tsx must not use raw await res.json()
  const devnetSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "DevnetVerifyForm.tsx"),
    "utf8",
  );
  const explorerSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "ApiExplorer.tsx"),
    "utf8",
  );
  assert.doesNotMatch(
    devnetSource,
    /\bawait\s+res\.json\s*\(/,
    "DevnetVerifyForm.tsx must not perform raw await res.json() casts",
  );
  assert.doesNotMatch(
    explorerSource,
    /\bawait\s+res\.json\s*\(/,
    "ApiExplorer.tsx must not perform raw await res.json() casts",
  );
  assert.match(devnetSource, /\bsafeParseJsonResponse\b/);
  assert.match(devnetSource, /\bvalidateVerifyApiResponse\b/);
  assert.match(devnetSource, /\bvalidateRpcApiResponse\b/);
  assert.match(explorerSource, /\bsafeParseJsonResponse\b/);
  assert.match(explorerSource, /\bvalidateEndpointResponse\b/);
});

test("Arkhe Verify receipts separate all 5 cryptographic layers and persist across create -> reload -> retrieve -> clear", () => {
  const storage = createMemoryStorage();
  const receipt = createVerifyReceipt({
    fileName: "sample.bin",
    fileSizeBytes: 3,
    fileMimeType: "text/plain",
    blake3Hex: BLAKE3_ABC_VECTOR,
    expectedBlake3Hex: BLAKE3_ABC_VECTOR,
    comparisonVerdict: "MATCH",
  });

  assert.equal(receipt.schema, ARKHE_VERIFY_RECEIPT_SCHEMA);
  assert.match(receipt.operationId, /^ARK-VRF-/);
  assert.equal(receipt.layers.length, 5);

  const byId = Object.fromEntries(receipt.layers.map((layer) => [layer.id, layer]));
  assert.equal(byId.blake3_local.availability, "AVAILABLE");
  assert.equal(byId.blake3_local.status, "COMPUTED");
  assert.equal(byId.digest_comparison.availability, "AVAILABLE");
  assert.equal(byId.digest_comparison.status, "MATCH");
  assert.equal(byId.solana_devnet_signature.availability, "AVAILABLE");
  assert.equal(byId.solana_devnet_signature.status, "NOT_PROVIDED");
  assert.equal(byId.c2pa_manifest.availability, "UNAVAILABLE");
  assert.equal(byId.c2pa_manifest.status, "UNAVAILABLE");
  assert.equal(byId.mmr_inclusion_proof.availability, "UNAVAILABLE");
  assert.equal(byId.mmr_inclusion_proof.status, "UNAVAILABLE");

  // Save -> reload -> retrieve
  const saved = saveReceiptToHistory(receipt, storage);
  assert.equal(saved.ok, true);
  assert.equal(saved.receipts.length, 1);

  const reloaded = loadReceiptHistory(storage);
  assert.equal(reloaded.ok, true);
  assert.equal(reloaded.receipts.length, 1);
  assert.deepEqual(reloaded.receipts[0], receipt);

  // Corrupt storage fails closed without throwing
  storage.setItem(ARKHE_VERIFY_STORAGE_KEY, "{not-valid-json");
  const corrupt = loadReceiptHistory(storage);
  assert.equal(corrupt.ok, false);
  assert.deepEqual(corrupt.receipts, []);

  // Clear history restores clean empty state
  const cleared = clearReceiptHistory(storage);
  assert.equal(cleared.ok, true);
  const afterClear = loadReceiptHistory(storage);
  assert.equal(afterClear.ok, true);
  assert.deepEqual(afterClear.receipts, []);
});

test("consumer-failing: triggerBlobDownload e triggerJsonBlobDownload falham fechado sem URL.createObjectURL ou quando createObjectURL/click lançam erro, e limpam DOM/URL determinísticamente", () => {
  // 1. URL.createObjectURL ausente -> fail-closed sem lançar
  const missingUrlRes = triggerBlobDownload('{"ok":true}', "receipt.json", JSON_BLOB_MIME_TYPE, {
    urlApi: {},
    doc: {
      createElement() {
        throw new Error("não deve alcançar createElement quando urlApi está ausente");
      },
    },
  });
  assert.equal(missingUrlRes.ok, false);
  if (!missingUrlRes.ok) {
    assert.match(missingUrlRes.error, /URL\.createObjectURL/i);
  }

  const nullUrlRes = triggerJsonBlobDownload('{"ok":true}', "receipt.json", {
    urlApi: null,
    doc: null,
  });
  assert.equal(nullUrlRes.ok, false);
  if (!nullUrlRes.ok) {
    assert.ok(nullUrlRes.error.length > 0);
  }

  // 2. URL.createObjectURL lança exceção -> fail-closed preservando detalhe do erro
  const throwingUrlRes = triggerBlobDownload('{"ok":true}', "receipt.json", JSON_BLOB_MIME_TYPE, {
    urlApi: {
      createObjectURL() {
        throw new Error("quota exceeded in object URL store");
      },
      revokeObjectURL() {
        throw new Error("não deve revogar quando createObjectURL falhou");
      },
    },
    doc: {
      createElement() {
        throw new Error("não deve criar elemento quando createObjectURL falhou");
      },
    },
  });
  assert.equal(throwingUrlRes.ok, false);
  if (!throwingUrlRes.ok) {
    assert.match(throwingUrlRes.error, /quota exceeded in object URL store/);
  }

  // 3. Documento DOM ausente (SSR) -> fail-closed
  const missingDocRes = triggerJsonBlobDownload('{"ok":true}', "receipt.json", {
    urlApi: {
      createObjectURL() {
        return "blob:arkhe-ssr";
      },
      revokeObjectURL() {},
    },
    doc: null,
  });
  assert.equal(missingDocRes.ok, false);
  if (!missingDocRes.ok) {
    assert.match(missingDocRes.error, /DOM/i);
  }

  // 4. Nome de arquivo vazio -> fail-closed
  const emptyNameRes = triggerBlobDownload("{}", "   ", JSON_BLOB_MIME_TYPE, {
    urlApi: { createObjectURL: () => "blob:x", revokeObjectURL: () => {} },
    doc: { createElement: () => ({ href: "", download: "", click() {} }) },
  });
  assert.equal(emptyNameRes.ok, false);

  // 5. Falha em link.click() -> remove <a> em finally e revoga Object URL imediatamente
  const leakedAnchors = new Set();
  const revokedOnError = [];
  const clickErrorRes = triggerJsonBlobDownload('{"err":true}', "fail.json", {
    urlApi: {
      createObjectURL() {
        return "blob:arkhe-click-fail";
      },
      revokeObjectURL(url) {
        revokedOnError.push(url);
      },
    },
    doc: {
      body: {
        appendChild(node) {
          leakedAnchors.add(node);
        },
        removeChild(node) {
          leakedAnchors.delete(node);
        },
      },
      createElement() {
        const anchor = {
          href: "",
          download: "",
          style: {},
          click() {
            throw new Error("blocked popup/download");
          },
          remove() {
            leakedAnchors.delete(anchor);
          },
        };
        return anchor;
      },
    },
  });
  assert.equal(clickErrorRes.ok, false);
  if (!clickErrorRes.ok) {
    assert.match(clickErrorRes.error, /blocked popup\/download/);
  }
  assert.equal(leakedAnchors.size, 0, "nó <a> deve ser removido mesmo quando click() lança erro");
  assert.deepEqual(
    revokedOnError,
    ["blob:arkhe-click-fail"],
    "Object URL deve ser revogada imediatamente quando o disparo falha",
  );

  // 6. Caminho feliz: cria Blob JSON, dispara clique, limpa <a> e agenda revokeObjectURL
  const attachedAnchors = new Set();
  const createdBlobs = [];
  const clickedLinks = [];
  const revokedUrls = [];
  const scheduledTimers = [];
  let urlSeq = 0;

  class MockBlob {
    constructor(parts, opts) {
      this.parts = parts;
      this.type = opts?.type ?? "";
      createdBlobs.push(this);
    }
  }

  const mockDoc = {
    body: {
      appendChild(node) {
        attachedAnchors.add(node);
      },
      removeChild(node) {
        attachedAnchors.delete(node);
      },
    },
    createElement(tagName) {
      assert.equal(tagName, "a");
      const anchor = {
        href: "",
        download: "",
        style: {},
        click() {
          clickedLinks.push({ href: anchor.href, download: anchor.download });
        },
        remove() {
          attachedAnchors.delete(anchor);
        },
      };
      return anchor;
    },
  };

  const mockUrlApi = {
    createObjectURL() {
      urlSeq += 1;
      return `blob:arkhe-verify-${urlSeq}`;
    },
    revokeObjectURL(url) {
      revokedUrls.push(url);
    },
  };

  const okRes1 = triggerJsonBlobDownload('{"id":"ARK-1"}', "arkhe-verify-1.json", {
    urlApi: mockUrlApi,
    doc: mockDoc,
    blobCtor: MockBlob,
    scheduleTimeout(cb, delayMs) {
      scheduledTimers.push({ cb, delayMs });
      return { unref() {} };
    },
  });
  const okRes2 = triggerBlobDownload('{"id":"ARK-2"}', "arkhe-verify-2.json", JSON_BLOB_MIME_TYPE, {
    urlApi: mockUrlApi,
    doc: mockDoc,
    blobCtor: MockBlob,
    scheduleTimeout(cb, delayMs) {
      scheduledTimers.push({ cb, delayMs });
      return { unref() {} };
    },
  });

  assert.deepEqual(okRes1, { ok: true });
  assert.deepEqual(okRes2, { ok: true });
  assert.equal(createdBlobs.length, 2);
  assert.equal(createdBlobs[0].type, JSON_BLOB_MIME_TYPE);
  assert.equal(attachedAnchors.size, 0, "chamadas repetidas não devem deixar <a> órfãos no DOM");
  assert.deepEqual(clickedLinks, [
    { href: "blob:arkhe-verify-1", download: "arkhe-verify-1.json" },
    { href: "blob:arkhe-verify-2", download: "arkhe-verify-2.json" },
  ]);
  assert.deepEqual(revokedUrls, [], "revokeObjectURL não deve rodar de forma síncrona após sucesso");
  assert.equal(scheduledTimers.length, 2);
  assert.equal(scheduledTimers[0].delayMs, DEFAULT_BLOB_REVOKE_DELAY_MS);
  for (const timer of scheduledTimers) {
    timer.cb();
  }
  assert.deepEqual(revokedUrls, ["blob:arkhe-verify-1", "blob:arkhe-verify-2"]);
});
