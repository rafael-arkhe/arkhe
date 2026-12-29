import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  MAX_VERIFY_FILE_BYTES,
  blake3,
  blake3Hex,
  compareBlake3Digest,
  compareBlake3Digests,
  hashBytesBlake3,
  hashFileInChunksBlake3,
  normalizeExpectedBlake3,
  validateVerifyFile,
} from "../src/lib/blake3.ts";
import { sha256Hex } from "../lib/backend.js";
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

  // Literal parity with safe-core-monorepo/crates/arkhe-verify-wasm/src/hash.rs::blake3_verify_accepts_matching_and_rejects_mismatch
  const ovbV2Digest = hashBytesBlake3("arkhe-ovb-v2");
  const ovbV3Digest = hashBytesBlake3("arkhe-ovb-v3");
  const ovbMatch = compareBlake3Digests(ovbV2Digest, ovbV2Digest);
  assert.equal(ovbMatch.ok, true);
  assert.equal(ovbMatch.verdict, "MATCH");
  const ovbMismatch = compareBlake3Digests(ovbV3Digest, ovbV2Digest);
  assert.equal(ovbMismatch.ok, true);
  assert.equal(ovbMismatch.verdict, "MISMATCH");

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

function collectRustTestsInDir(repoRoot, crateName, crateRelPath) {
  const baseDir = path.join(repoRoot, crateRelPath);
  const testAttrRe = /^#\[(?:[A-Za-z0-9_]+::)*test(?:\(|\]|\s|$)/;
  const fnDeclRe = /^(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z0-9_]+)\b/;
  const discovered = [];

  function walk(dir) {
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    );
    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile() && entry.name.endsWith(".rs")) {
        const relInCrate = path.relative(baseDir, fullPath).split(path.sep).join("/");
        const relRepo = path.relative(repoRoot, fullPath).split(path.sep).join("/");
        const lines = fs.readFileSync(fullPath, "utf8").split(/\r?\n/);
        let inTestAttr = false;
        for (let idx = 0; idx < lines.length; idx += 1) {
          const stripped = lines[idx].trim();
          if (testAttrRe.test(stripped)) {
            inTestAttr = true;
            continue;
          }
          if (inTestAttr) {
            if (stripped === "" || stripped.startsWith("#[") || stripped.startsWith("//")) {
              continue;
            }
            const match = fnDeclRe.exec(stripped);
            if (match) {
              const testName = match[1];
              discovered.push({
                id: `${crateName}::${relInCrate}::${testName}`,
                crate: crateName,
                file: relRepo,
                module: relInCrate,
                line: idx + 1,
                test_name: testName,
              });
            }
            inTestAttr = false;
          }
        }
      }
    }
  }

  walk(baseDir);
  return discovered;
}

test("RUST-TEST-INVENTORY.json e RUST-TS-SEMANTIC-PARITY-MATRIX.md cobrem 100% dos 175 testes Rust (147 arkhe-verify-wasm + 28 arkhe-ui/src-tauri)", () => {
  const repoRoot = path.resolve(PROJECT_ROOT, "..", "..");
  const inventoryPath = path.join(PROJECT_ROOT, "RUST-TEST-INVENTORY.json");
  const matrixPath = path.join(PROJECT_ROOT, "RUST-TS-SEMANTIC-PARITY-MATRIX.md");

  assert.equal(fs.existsSync(inventoryPath), true, "RUST-TEST-INVENTORY.json deve existir");
  assert.equal(fs.existsSync(matrixPath), true, "RUST-TS-SEMANTIC-PARITY-MATRIX.md deve existir");

  const inventory = JSON.parse(fs.readFileSync(inventoryPath, "utf8"));
  const matrixMd = fs.readFileSync(matrixPath, "utf8");

  assert.equal(inventory.schema, "arkhe.rust-test-inventory.v1");
  assert.equal(inventory.scope.total_tests, 175);
  assert.equal(Array.isArray(inventory.tests), true);
  assert.equal(inventory.tests.length, 175);

  const liveWasmTests = collectRustTestsInDir(
    repoRoot,
    "arkhe-verify-wasm",
    "safe-core-monorepo/crates/arkhe-verify-wasm",
  );
  const liveTauriTests = collectRustTestsInDir(
    repoRoot,
    "arkhe-ui-tauri",
    "arkhe-ui/src-tauri",
  );
  assert.equal(liveWasmTests.length, 147, "arkhe-verify-wasm deve possuir 147 testes Rust");
  assert.equal(liveTauriTests.length, 28, "arkhe-ui/src-tauri deve possuir 28 testes Rust");

  const liveAll = [...liveWasmTests, ...liveTauriTests].sort((a, b) => {
    if (a.crate !== b.crate) return a.crate < b.crate ? -1 : 1;
    if (a.file !== b.file) return a.file < b.file ? -1 : 1;
    if (a.line !== b.line) return a.line - b.line;
    return a.test_name < b.test_name ? -1 : a.test_name > b.test_name ? 1 : 0;
  });
  assert.equal(liveAll.length, 175);

  const validDispositions = new Set([
    "PORTED_WITH_EQUIVALENT_ASSERTIONS",
    "RUST_SPECIFIC_TEST_RETAINED",
    "NOT_PORTED_WITH_JUSTIFICATION",
  ]);
  const observedDispositions = {
    PORTED_WITH_EQUIVALENT_ASSERTIONS: 0,
    RUST_SPECIFIC_TEST_RETAINED: 0,
    NOT_PORTED_WITH_JUSTIFICATION: 0,
  };
  const seenIds = new Set();
  const invById = new Map();

  for (let i = 0; i < inventory.tests.length; i += 1) {
    const entry = inventory.tests[i];
    const live = liveAll[i];

    assert.equal(seenIds.has(entry.id), false, `ID duplicado no inventário: ${entry.id}`);
    seenIds.add(entry.id);
    invById.set(entry.id, entry);

    assert.equal(entry.id, live.id, `Ordem ou cobertura divergente no índice ${i}`);
    assert.equal(entry.crate, live.crate);
    assert.equal(entry.file, live.file);
    assert.equal(entry.module, live.module);
    assert.equal(entry.line, live.line);
    assert.equal(entry.test_name, live.test_name);

    assert.equal(
      validDispositions.has(entry.disposition),
      true,
      `Disposição inválida em ${entry.id}: ${entry.disposition}`,
    );
    observedDispositions[entry.disposition] += 1;

    assert.equal(
      typeof entry.justification === "string" && entry.justification.trim().length > 0,
      true,
      `Justificativa obrigatória ausente em ${entry.id}`,
    );
    assert.equal(
      typeof entry.rust_ci_workflow === "string" && entry.rust_ci_workflow.startsWith(".github/workflows/"),
      true,
      `Workflow Rust CI inválido em ${entry.id}`,
    );

    if (entry.disposition === "PORTED_WITH_EQUIVALENT_ASSERTIONS") {
      assert.equal(entry.module, "src/hash.rs");
      assert.equal(Array.isArray(entry.ts_equivalent) && entry.ts_equivalent.length > 0, true);
      for (const ref of entry.ts_equivalent) {
        const tsTestPath = path.join(repoRoot, ref.file);
        assert.equal(fs.existsSync(tsTestPath), true, `Arquivo TS ausente: ${ref.file}`);
        const tsSource = fs.readFileSync(tsTestPath, "utf8");
        assert.equal(
          tsSource.includes(ref.test_name),
          true,
          `Teste TS '${ref.test_name}' não encontrado em ${ref.file}`,
        );
      }
    } else {
      assert.deepEqual(entry.ts_equivalent, []);
    }
  }

  assert.deepEqual(inventory.dispositions_summary, observedDispositions);
  assert.equal(
    observedDispositions.PORTED_WITH_EQUIVALENT_ASSERTIONS +
      observedDispositions.RUST_SPECIFIC_TEST_RETAINED +
      observedDispositions.NOT_PORTED_WITH_JUSTIFICATION,
    175,
  );
  assert.equal(observedDispositions.PORTED_WITH_EQUIVALENT_ASSERTIONS, 2);

  // Validar cobertura 100% na matriz Markdown sem entradas ausentes ou órfãs
  const matrixSectionStart = matrixMd.indexOf("## Matriz Completa de Disposições (175 Testes)");
  assert.notEqual(matrixSectionStart, -1, "Seção da matriz completa ausente no Markdown");
  const matrixSection = matrixMd.slice(matrixSectionStart);
  const rowRe = /^\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|/gm;
  const matrixRows = new Map();
  let rowMatch;
  while ((rowMatch = rowRe.exec(matrixSection)) !== null) {
    const [, id, fileLine, disposition] = rowMatch;
    assert.equal(matrixRows.has(id), false, `ID duplicado na matriz Markdown: ${id}`);
    matrixRows.set(id, { fileLine, disposition });
  }

  assert.equal(matrixRows.size, 175, "Matriz Markdown deve listar exatamente 175 testes");
  for (const [id, entry] of invById.entries()) {
    const row = matrixRows.get(id);
    assert.ok(row, `Teste ausente na matriz Markdown: ${id}`);
    assert.equal(row.fileLine, `${entry.file}:${entry.line}`, `Arquivo:linha divergente em ${id}`);
    assert.equal(row.disposition, entry.disposition, `Disposição divergente na matriz para ${id}`);
  }
});

const REPO_ROOT = path.resolve(PROJECT_ROOT, "..", "..");
const RUST_HASH_RS_PATH = path.join(
  REPO_ROOT,
  "safe-core-monorepo",
  "crates",
  "arkhe-verify-wasm",
  "src",
  "hash.rs",
);
const RUST_WASM_CRATE_DIR = path.join(
  REPO_ROOT,
  "safe-core-monorepo",
  "crates",
  "arkhe-verify-wasm",
);
const RUST_TAURI_DIR = path.join(REPO_ROOT, "arkhe-ui", "src-tauri");
const DOCS_DIR = path.join(PROJECT_ROOT, "docs");
const INVENTORY_JSON_PATH = path.join(DOCS_DIR, "RUST-TEST-INVENTORY.json");
const PARITY_MATRIX_MD_PATH = path.join(DOCS_DIR, "RUST-TS-SEMANTIC-PARITY-MATRIX.md");
const REFACTOR_CONTRACT_MD_PATH = path.join(
  DOCS_DIR,
  "ARKHE-WEBAPP-REFACTOR-CONTRACT-v1.0.md",
);

const ALLOWED_RUST_DISPOSITIONS = new Set([
  "PORTED_WITH_EQUIVALENT_ASSERTIONS",
  "COVERED_BY_SHARED_CONFORMANCE_TEST",
  "RUST_SPECIFIC_TEST_RETAINED",
  "NOT_PORTED_WITH_JUSTIFICATION",
]);

function collectRustFiles(dirPath) {
  const results = [];
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === "target" || entry.name === "node_modules") continue;
      results.push(...collectRustFiles(fullPath));
    } else if (entry.isFile() && entry.name.endsWith(".rs")) {
      results.push(fullPath);
    }
  }
  return results.sort();
}

function extractRustTestsFromSource(source, relFile) {
  const lines = source.split(/\r?\n/);
  const found = [];
  for (let i = 0; i < lines.length; i += 1) {
    if (/^\s*#\[(?:tokio::)?test(?:\(.*\))?\]/.test(lines[i])) {
      for (let j = i + 1; j < lines.length; j += 1) {
        const match = lines[j].match(/^\s*(?:async\s+)?fn\s+([A-Za-z0-9_]+)\s*\(/);
        if (match) {
          found.push({
            file: relFile,
            testName: match[1],
            line: j + 1,
          });
          break;
        }
      }
    }
  }
  return found;
}

function scanRustTestsUnder(rootDir) {
  const tests = [];
  for (const rsFile of collectRustFiles(rootDir)) {
    const relFile = path.relative(REPO_ROOT, rsFile).split(path.sep).join("/");
    const content = fs.readFileSync(rsFile, "utf8");
    tests.push(...extractRustTestsFromSource(content, relFile));
  }
  return tests;
}

test("consumer-failing: paridade diferencial hash.rs (Rust) <-> src/lib/blake3.ts (TS) valida todos os vetores e falha se surgir novo #[test] sem cobertura", async () => {
  const hashRsSource = fs.readFileSync(RUST_HASH_RS_PATH, "utf8");
  const inventory = JSON.parse(fs.readFileSync(INVENTORY_JSON_PATH, "utf8"));
  const parityMatrixMd = fs.readFileSync(PARITY_MATRIX_MD_PATH, "utf8");

  // 1. Extrai dinamicamente todos os #[test] de hash.rs e garante 100% de cobertura no inventário e na matriz
  const hashRsTests = extractRustTestsFromSource(
    hashRsSource,
    "safe-core-monorepo/crates/arkhe-verify-wasm/src/hash.rs",
  );
  assert.ok(
    hashRsTests.length >= 11,
    `Esperados ao menos 11 testes em hash.rs, encontrados ${hashRsTests.length}`,
  );

  const inventoryHashTests = new Map(
    inventory.tests
      .filter((entry) => entry.file === "safe-core-monorepo/crates/arkhe-verify-wasm/src/hash.rs")
      .map((entry) => [entry.testName, entry]),
  );

  for (const rustTest of hashRsTests) {
    const invEntry = inventoryHashTests.get(rustTest.testName);
    assert.ok(
      invEntry,
      `Novo #[test] '${rustTest.testName}' em hash.rs sem entrada em RUST-TEST-INVENTORY.json`,
    );
    assert.ok(
      invEntry.disposition === "PORTED_WITH_EQUIVALENT_ASSERTIONS" ||
        invEntry.disposition === "COVERED_BY_SHARED_CONFORMANCE_TEST",
      `Teste '${rustTest.testName}' em hash.rs deve estar coberto por asserções equivalentes ou teste de conformidade compartilhado`,
    );
    assert.ok(
      parityMatrixMd.includes(`\`${rustTest.testName}\``),
      `Teste '${rustTest.testName}' de hash.rs ausente em RUST-TS-SEMANTIC-PARITY-MATRIX.md`,
    );
  }
  assert.equal(
    inventoryHashTests.size,
    hashRsTests.length,
    "RUST-TEST-INVENTORY.json possui entradas obsoletas ou faltantes para hash.rs",
  );

  // 2. Extrai o vetor literal BLAKE3 de blake3_empty_known_answer diretamente de hash.rs
  const blake3EmptyMatch = hashRsSource.match(
    /fn\s+blake3_empty_known_answer[\s\S]*?blake3_hex\(b""\)\s*,\s*"([0-9a-f]{64})"/,
  );
  assert.ok(blake3EmptyMatch, "Vetor blake3_empty_known_answer não encontrado em hash.rs");
  const rustBlake3Empty = blake3EmptyMatch[1];
  assert.equal(blake3Hex(""), rustBlake3Empty);
  assert.equal(hashBytesBlake3(new Uint8Array(0)), rustBlake3Empty);
  assert.equal(await hashFileInChunksBlake3(new Blob([])), rustBlake3Empty);

  // 3. Extrai os payloads de blake3_verify_accepts_matching_and_rejects_mismatch diretamente de hash.rs
  const blake3VerifyMatch = hashRsSource.match(
    /fn\s+blake3_verify_accepts_matching_and_rejects_mismatch[\s\S]*?blake3_hex\(b"([^"]+)"\)[\s\S]*?verify_blake3_inner\(b"([^"]+)"[\s\S]*?verify_blake3_inner\(b"([^"]+)"/,
  );
  assert.ok(
    blake3VerifyMatch,
    "Vetores de blake3_verify_accepts_matching_and_rejects_mismatch não encontrados em hash.rs",
  );
  const [, v2Input, v2VerifyInput, v3Input] = blake3VerifyMatch;
  assert.equal(v2Input, "arkhe-ovb-v2");
  assert.equal(v2VerifyInput, "arkhe-ovb-v2");
  assert.equal(v3Input, "arkhe-ovb-v3");

  const expectedV2Digest =
    "f49e4d1ae1853abd471e35b638b305bfd96f36ee00f12c0e7c54dc6fcf722226";
  const digestV2 = blake3Hex(v2Input);
  assert.equal(digestV2, expectedV2Digest);
  assert.equal(compareBlake3Digest(digestV2, digestV2), "MATCH");
  const matchCheck = compareBlake3Digests(digestV2, digestV2);
  assert.equal(matchCheck.ok, true);
  if (matchCheck.ok) assert.equal(matchCheck.verdict, "MATCH");

  const digestV3 = blake3Hex(v3Input);
  assert.notEqual(digestV3, digestV2);
  assert.equal(compareBlake3Digest(digestV3, digestV2), "MISMATCH");
  const mismatchCheck = compareBlake3Digests(digestV3, digestV2);
  assert.equal(mismatchCheck.ok, true);
  if (mismatchCheck.ok) assert.equal(mismatchCheck.verdict, "MISMATCH");

  // 4. Propriedades de contrato de hash.rs validadas em src/lib/blake3.ts
  // 4a. Efeito avalanche com alteração de 1 bit em "arkhe"
  const payload = new TextEncoder().encode("arkhe");
  const goodBlake3 = blake3Hex(payload);
  assert.equal(compareBlake3Digest(goodBlake3, goodBlake3), "MATCH");
  const mutated = new Uint8Array(payload);
  mutated[0] ^= 0x01;
  assert.equal(compareBlake3Digest(blake3Hex(mutated), goodBlake3), "MISMATCH");

  // 4b. Digest tem 32 bytes independentemente do tamanho do payload (0 e 1024 bytes)
  assert.equal(blake3(new Uint8Array(0)).byteLength, 32);
  assert.equal(blake3(new Uint8Array(1024)).byteLength, 32);

  // 4c. Hex maiúsculo aceito; prefixo 0x e formatos malformados rejeitados fail-closed em TS
  assert.equal(compareBlake3Digest(digestV2, digestV2.toUpperCase()), "MATCH");
  assert.equal(normalizeExpectedBlake3(`0x${digestV2}`).ok, false);
  assert.equal(normalizeExpectedBlake3("não é hex").ok, false);
  assert.equal(normalizeExpectedBlake3("abcd").ok, false);

  // 4d. Streaming / chunked sobre payload determinístico de 10.000 bytes (i % 251) coincide com one-shot
  const streamPayload = new Uint8Array(10_000);
  for (let i = 0; i < streamPayload.length; i += 1) {
    streamPayload[i] = i % 251;
  }
  const oneShotDigest = blake3Hex(streamPayload);
  for (const chunkBytes of [1024, 4096]) {
    const streamedDigest = await hashFileInChunksBlake3(new Blob([streamPayload]), {
      chunkBytes,
    });
    assert.equal(
      streamedDigest,
      oneShotDigest,
      `Divergência streaming vs one-shot BLAKE3 para chunkBytes=${chunkBytes}`,
    );
  }
  assert.equal(
    await hashFileInChunksBlake3(new Blob(["a", "b", "c"])),
    BLAKE3_ABC_VECTOR,
  );

  // 5. Vetores NIST SHA-256 extraídos diretamente de hash.rs validados contra lib/backend.js#sha256Hex
  const sha256AbcMatch = hashRsSource.match(/const\s+SHA256_ABC:\s*&str\s*=\s*"([0-9a-f]{64})"/);
  const sha256EmptyMatch = hashRsSource.match(
    /const\s+SHA256_EMPTY:\s*&str\s*=\s*"([0-9a-f]{64})"/,
  );
  assert.ok(sha256AbcMatch && sha256EmptyMatch, "Constantes SHA-256 ausentes em hash.rs");
  assert.equal(sha256Hex("abc"), sha256AbcMatch[1]);
  assert.equal(sha256Hex(""), sha256EmptyMatch[1]);
});

test("consumer-failing: RUST-TEST-INVENTORY.json contabiliza 100% dos 175 #[test] em arkhe-verify-wasm e arkhe-ui/src-tauri e fecha G0-G2", () => {
  const inventory = JSON.parse(fs.readFileSync(INVENTORY_JSON_PATH, "utf8"));
  const contractMd = fs.readFileSync(REFACTOR_CONTRACT_MD_PATH, "utf8");
  const matrixMd = fs.readFileSync(PARITY_MATRIX_MD_PATH, "utf8");

  const actualWasmTests = scanRustTestsUnder(RUST_WASM_CRATE_DIR);
  const actualTauriTests = scanRustTestsUnder(RUST_TAURI_DIR);
  const actualAll = [...actualWasmTests, ...actualTauriTests];

  assert.equal(
    actualWasmTests.length,
    147,
    `Esperados 147 testes em arkhe-verify-wasm, encontrados ${actualWasmTests.length}`,
  );
  assert.equal(
    actualTauriTests.length,
    28,
    `Esperados 28 testes em arkhe-ui/src-tauri, encontrados ${actualTauriTests.length}`,
  );
  assert.equal(actualAll.length, 175);

  // Valida métricas declaradas no inventário
  assert.equal(inventory.schema, "arkhe.rust-test-inventory.v1");
  assert.equal(inventory.metrics.arkheVerifyWasmCount, actualWasmTests.length);
  assert.equal(inventory.metrics.arkheUiTauriCount, actualTauriTests.length);
  assert.equal(inventory.metrics.totalRustTests, actualAll.length);
  assert.equal(inventory.metrics.accountedCount, actualAll.length);
  assert.equal(inventory.metrics["arkhe-webapp-rust-ts-parity-pct"], 100);
  assert.equal(inventory.tests.length, actualAll.length);

  // Garante correspondência biunívoca (100% dos #[test] reais sem faltantes, duplicatas ou fantasmas)
  const actualKeys = new Set(actualAll.map((t) => `${t.file}::${t.testName}`));
  const inventoryKeys = new Set();

  for (const entry of inventory.tests) {
    const key = `${entry.file}::${entry.testName}`;
    assert.equal(
      inventoryKeys.has(key),
      false,
      `Entrada duplicada em RUST-TEST-INVENTORY.json: ${key}`,
    );
    inventoryKeys.add(key);

    assert.ok(
      ALLOWED_RUST_DISPOSITIONS.has(entry.disposition),
      `Disposição inválida '${entry.disposition}' para ${key}`,
    );
    assert.ok(
      typeof entry.justification === "string" && entry.justification.trim().length > 0,
      `Justificativa vazia para ${key}`,
    );
    assert.ok(
      ["AVAILABLE", "UNAVAILABLE", "LOCAL_BUILD"].includes(entry.portalCapabilityState),
      `Estado de capacidade inválido '${entry.portalCapabilityState}' para ${key}`,
    );
  }

  for (const key of actualKeys) {
    assert.ok(
      inventoryKeys.has(key),
      `Teste Rust real ausente em RUST-TEST-INVENTORY.json: ${key}`,
    );
  }
  for (const key of inventoryKeys) {
    assert.ok(
      actualKeys.has(key),
      `Entrada fantasma em RUST-TEST-INVENTORY.json sem teste Rust correspondente: ${key}`,
    );
  }

  // Valida artefatos normativos de fechamento G0-G2
  assert.match(contractMd, /ARKHE-WEBAPP-FUNCTIONALITY-INVENTORY/);
  assert.match(contractMd, /ARKHE-WEBAPP-DEPENDENCY-MAP/);
  assert.match(contractMd, /NOT_APPLICABLE_IN_REPO/);
  assert.match(contractMd, /Next\.js/);
  assert.match(contractMd, /Prisma/);
  assert.match(contractMd, /\/api\/v12\/\*/);
  assert.match(contractMd, /arkhe-webapp-rust-ts-parity-pct = 100%/);
  assert.match(matrixMd, /arkhe-webapp-rust-ts-parity-pct/);
  assert.match(matrixMd, /175\/175/);
});
