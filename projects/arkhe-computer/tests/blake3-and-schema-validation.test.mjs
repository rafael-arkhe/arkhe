import assert from "node:assert/strict";
import test from "node:test";
import {
  blake3,
  blake3Hex,
  compareBlake3Digest,
  isValidBlake3Hex,
} from "../src/lib/blake3.ts";
import {
  parseJsonResponseSafely,
  validateApiExplorerResponse,
  validateRpcResponse,
  validateVerifyResponse,
} from "../src/lib/response-validators.ts";
import {
  buildVerificationReceipt,
  createOperationId,
  serializeVerificationReceipt,
} from "../src/lib/verify-receipt.ts";

function canonicalInput(length) {
  const bytes = new Uint8Array(length);
  for (let i = 0; i < length; i += 1) {
    bytes[i] = i % 251;
  }
  return bytes;
}

test("BLAKE3-256 official test vectors (empty, single-block, multi-block, multi-chunk, multi-subtree)", () => {
  // Official BLAKE3 test vectors from BLAKE3-team/BLAKE3 test_vectors.json
  const vectors = [
    {
      label: "empty string",
      input: new Uint8Array(0),
      expected: "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
    },
    {
      label: "UTF-8 'abc'",
      input: "abc",
      expected: "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
    },
    {
      label: "1 byte (i % 251)",
      input: canonicalInput(1),
      expected: "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
    },
    {
      label: "64 bytes (exact block boundary)",
      input: canonicalInput(64),
      expected: "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
    },
    {
      label: "65 bytes (2 blocks)",
      input: canonicalInput(65),
      expected: "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
    },
    {
      label: "1024 bytes (exact chunk boundary)",
      input: canonicalInput(1024),
      expected: "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
    },
    {
      label: "1025 bytes (2 chunks, parent node merge)",
      input: canonicalInput(1025),
      expected: "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
    },
    {
      label: "2048 bytes (exact 2 chunks)",
      input: canonicalInput(2048),
      expected: "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
    },
    {
      label: "2049 bytes (3 chunks, multi-level tree)",
      input: canonicalInput(2049),
      expected: "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
    },
    {
      label: "3072 bytes (exact 3 chunks)",
      input: canonicalInput(3072),
      expected: "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2",
    },
  ];

  for (const vec of vectors) {
    const actual = blake3Hex(vec.input);
    assert.equal(actual, vec.expected, `BLAKE3 mismatch for ${vec.label}`);
  }

  const rawBytes = blake3(new TextEncoder().encode("abc"));
  assert.equal(rawBytes.byteLength, 32, "blake3() must return 32 bytes");
});

test("compareBlake3Digest enforces deterministic MATCH, MISMATCH, NOT_PROVIDED, and INVALID_EXPECTED", () => {
  const digest = blake3Hex("abc");
  assert.equal(isValidBlake3Hex(digest), true);
  assert.equal(isValidBlake3Hex(digest.toUpperCase()), true);
  assert.equal(isValidBlake3Hex("not-hex"), false);
  assert.equal(isValidBlake3Hex(digest.slice(0, 63)), false);

  assert.equal(compareBlake3Digest(digest, digest), "MATCH");
  assert.equal(compareBlake3Digest(digest, digest.toUpperCase()), "MATCH");
  assert.equal(compareBlake3Digest(digest, `  ${digest}  `), "MATCH");

  const mutated = `${digest.slice(0, 63)}${digest.endsWith("5") ? "6" : "5"}`;
  assert.equal(compareBlake3Digest(digest, mutated), "MISMATCH");
  assert.equal(compareBlake3Digest(digest, ""), "NOT_PROVIDED");
  assert.equal(compareBlake3Digest(digest, "   "), "NOT_PROVIDED");
  assert.equal(compareBlake3Digest(digest, "1234"), "INVALID_EXPECTED");
});

test("buildVerificationReceipt includes OperationID and separates BLAKE3, Solana Devnet, and C2PA/MMR UNAVAILABLE", () => {
  const opId = createOperationId();
  assert.match(opId, /^op-verify-/);

  const computedDigest = blake3Hex("arkhe-test-artifact");
  const receipt = buildVerificationReceipt({
    operationId: opId,
    generatedAt: "2026-12-29T10:00:00.000Z",
    blake3: {
      status: "MATCH",
      inputKind: "text",
      inputLabel: "Entrada UTF-8 local",
      byteLength: 19,
      computedDigestHex: computedDigest,
      expectedDigestHex: computedDigest,
      comparison: "MATCH",
      note: "MATCH determinístico.",
    },
    solanaDevnet: {
      mode: "live",
      verified: true,
      signature: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
      checkedAt: "2026-12-29T10:00:00.000Z",
      reason: "Recibo confirmado (finalized) na Solana Devnet.",
    },
  });

  assert.equal(receipt.schema, "arkhe.verify-receipt.v1");
  assert.equal(receipt.operationId, opId);
  assert.equal(receipt.proofSeparationEnforced, true);
  assert.equal(receipt.epistemicStatus, "HOLD");

  // Explicit separation of proofs
  assert.equal(receipt.proofs.blake3.kind, "BLAKE3_LOCAL_FINGERPRINT");
  assert.equal(receipt.proofs.blake3.status, "MATCH");
  assert.equal(receipt.proofs.blake3.computedDigestHex, computedDigest);

  assert.equal(receipt.proofs.solanaDevnet.kind, "SOLANA_DEVNET_RECEIPT");
  assert.equal(receipt.proofs.solanaDevnet.status, "VERIFIED");
  assert.equal(receipt.proofs.solanaDevnet.verified, true);

  assert.equal(receipt.proofs.c2pa.kind, "C2PA_MANIFEST");
  assert.equal(receipt.proofs.c2pa.status, "UNAVAILABLE");
  assert.equal(receipt.proofs.c2pa.available, false);
  assert.equal(receipt.proofs.c2pa.verified, false);
  assert.equal(receipt.proofs.c2pa.epistemicStatus, "HOLD");

  assert.equal(receipt.proofs.mmr.kind, "MMR_INCLUSION_PROOF");
  assert.equal(receipt.proofs.mmr.status, "UNAVAILABLE");
  assert.equal(receipt.proofs.mmr.available, false);
  assert.equal(receipt.proofs.mmr.verified, false);
  assert.equal(receipt.proofs.mmr.epistemicStatus, "HOLD");

  // Serialized JSON roundtrip
  const parsed = JSON.parse(serializeVerificationReceipt(receipt));
  assert.equal(parsed.operationId, opId);
  assert.equal(parsed.proofs.c2pa.status, "UNAVAILABLE");
  assert.equal(parsed.proofs.mmr.status, "UNAVAILABLE");

  // Offline fallback claiming verified: true is coerced fail-closed to NOT_VERIFIED
  const offlineReceipt = buildVerificationReceipt({
    solanaDevnet: {
      mode: "offline_fallback",
      verified: true,
      signature: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
    },
  });
  assert.equal(offlineReceipt.proofs.solanaDevnet.status, "NOT_VERIFIED");
  assert.equal(offlineReceipt.proofs.solanaDevnet.verified, false);
  assert.equal(offlineReceipt.proofs.solanaDevnet.epistemicStatus, "HOLD");
});

test("validateVerifyResponse accepts valid payloads and fails closed on malformed or unsafe payloads", () => {
  const validLive = validateVerifyResponse({
    schema: "arkhe.verify.v2",
    network: "devnet",
    signature: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
    verified: true,
    mode: "live",
    checkedAt: "2026-12-29T10:00:00.000Z",
    reason: "Recibo confirmado (finalized) na Solana Devnet.",
  });
  assert.equal(validLive.ok, true);

  const validOffline = validateVerifyResponse({
    schema: "arkhe.verify.v2",
    network: "devnet",
    signature: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
    verified: false,
    mode: "offline_fallback",
    epistemicStatus: "HOLD",
    checkedAt: "2026-12-29T10:00:00.000Z",
  });
  assert.equal(validOffline.ok, true);

  const malformedCases = [
    null,
    [],
    "string",
    { schema: "wrong", network: "devnet", signature: "abc", verified: false, mode: "live", checkedAt: "2026-12-29T00:00:00Z" },
    { schema: "arkhe.verify.v2", network: "mainnet-beta", signature: "abc", verified: true, mode: "live", checkedAt: "2026-12-29T00:00:00Z" },
    { schema: "arkhe.verify.v2", network: "devnet", signature: "", verified: false, mode: "live", checkedAt: "2026-12-29T00:00:00Z" },
    { schema: "arkhe.verify.v2", network: "devnet", signature: "abc", verified: "yes", mode: "live", checkedAt: "2026-12-29T00:00:00Z" },
    { schema: "arkhe.verify.v2", network: "devnet", signature: "abc", verified: false, mode: "unknown", checkedAt: "2026-12-29T00:00:00Z" },
    // Fail-closed invariant: offline_fallback cannot claim verified: true
    { schema: "arkhe.verify.v2", network: "devnet", signature: "abc", verified: true, mode: "offline_fallback", checkedAt: "2026-12-29T00:00:00Z" },
  ];

  for (const payload of malformedCases) {
    const result = validateVerifyResponse(payload);
    assert.equal(result.ok, false, `Expected failure for payload: ${JSON.stringify(payload)}`);
    assert.equal(result.code, "INVALID_RESPONSE_SCHEMA");
    assert.ok(result.issues.length > 0);
  }
});

test("validateRpcResponse enforces JSON-RPC 2.0 contract and rejects malformed responses", () => {
  assert.equal(
    validateRpcResponse({ jsonrpc: "2.0", id: 1, result: "ok" }).ok,
    true,
  );
  assert.equal(
    validateRpcResponse({
      jsonrpc: "2.0",
      id: "req-1",
      error: { code: -32602, message: "Invalid params" },
    }).ok,
    true,
  );

  const malformedCases = [
    null,
    [],
    { jsonrpc: "1.0", id: 1, result: "ok" },
    { jsonrpc: "2.0", result: "ok" }, // missing id
    { jsonrpc: "2.0", id: 1 }, // missing both result and error
    { jsonrpc: "2.0", id: 1, result: "ok", error: { code: -1, message: "both" } },
    { jsonrpc: "2.0", id: 1, error: { code: "bad", message: "not a number" } },
    { jsonrpc: "2.0", id: 1, error: "string error" },
  ];

  for (const payload of malformedCases) {
    const result = validateRpcResponse(payload);
    assert.equal(result.ok, false, `Expected failure for RPC payload: ${JSON.stringify(payload)}`);
    assert.equal(result.code, "INVALID_RESPONSE_SCHEMA");
  }
});

test("validateApiExplorerResponse rejects malformed responses across all explorable endpoints", () => {
  const endpoints = [
    "/api/overview",
    "/api/architecture",
    "/api/chain",
    "/api/usf",
    "/api/spec",
    "/api/status",
    "/api/chain-inspect",
    "/api/verify",
    "/api/rpc",
  ];

  for (const ep of endpoints) {
    const emptyRes = validateApiExplorerResponse(ep, {});
    assert.equal(emptyRes.ok, false, `${ep} must reject empty object`);
    assert.equal(emptyRes.code, "INVALID_RESPONSE_SCHEMA");

    const arrayRes = validateApiExplorerResponse(ep, []);
    assert.equal(arrayRes.ok, false, `${ep} must reject array payload`);
  }

  // Valid /api/chain-inspect requires summary when valid: true
  const invalidInspect = validateApiExplorerResponse("/api/chain-inspect", {
    schema: "arkhe.chain-inspect.v2",
    valid: true,
    kind: "anchor",
    checkedAt: "2026-12-29T10:00:00.000Z",
  });
  assert.equal(invalidInspect.ok, false);

  const validInspect = validateApiExplorerResponse("/api/chain-inspect", {
    schema: "arkhe.chain-inspect.v2",
    valid: true,
    kind: "anchor",
    checkedAt: "2026-12-29T10:00:00.000Z",
    summary: { fieldCount: 3, digestSha256: "abc123", requiredKeysPresent: ["id"] },
  });
  assert.equal(validInspect.ok, true);
});

test("parseJsonResponseSafely returns MALFORMED_JSON when Response.json() throws", async () => {
  const brokenResponse = {
    async json() {
      throw new SyntaxError("Unexpected token < in JSON");
    },
  };

  const result = await parseJsonResponseSafely(brokenResponse, "/api/verify");
  assert.equal(result.ok, false);
  assert.equal(result.code, "MALFORMED_JSON");
  assert.match(result.message, /JSON malformado/);
});
