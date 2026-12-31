import assert from "node:assert/strict";
import test from "node:test";
import {
  blake3,
  blake3Hex,
  compareBlake3Digest,
  isValidBlake3Hex,
} from "../src/lib/blake3.ts";
import {
  safeParseJsonResponse,
  validateEndpointResponse,
  validateRpcApiResponse,
  validateVerifyApiResponse,
} from "../src/lib/api-schemas.ts";
import {
  ARKHE_VERIFY_RECEIPT_SCHEMA,
  createVerifyReceipt,
  generateOperationId,
  projectVerifyEpistemicTauPtBr,
  serializeReceiptJson,
} from "../src/lib/verify-receipts.ts";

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

test("createVerifyReceipt includes OperationID and separates BLAKE3, Solana Devnet, and C2PA/MMR UNAVAILABLE", () => {
  const opId = generateOperationId();
  assert.match(opId, /^ARK-VRF-/);

  const computedDigest = blake3Hex("arkhe-test-artifact");
  const receipt = createVerifyReceipt({
    operationId: opId,
    createdAtUtc: "2026-12-29T10:00:00.000Z",
    fileName: "arkhe-test-artifact.txt",
    fileSizeBytes: 19,
    fileMimeType: "text/plain",
    blake3Hex: computedDigest,
    expectedBlake3Hex: computedDigest,
    comparisonVerdict: "MATCH",
    solanaDevnet: {
      provided: true,
      signature: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
      status: "VERIFIED",
      mode: "live",
      checkedAtUtc: "2026-12-29T10:00:00.000Z",
      reason: "Recibo confirmado (finalized) na Solana Devnet.",
    },
  });

  assert.equal(receipt.schema, ARKHE_VERIFY_RECEIPT_SCHEMA);
  assert.equal(receipt.operationId, opId);
  assert.equal(receipt.epistemicStatus, "VERIFIED_LOCAL");
  assert.equal(receipt.layers.length, 5);

  const byId = Object.fromEntries(receipt.layers.map((layer) => [layer.id, layer]));
  assert.equal(byId.blake3_local.availability, "AVAILABLE");
  assert.equal(byId.blake3_local.status, "COMPUTED");
  assert.equal(byId.digest_comparison.availability, "AVAILABLE");
  assert.equal(byId.digest_comparison.status, "MATCH");
  assert.equal(byId.solana_devnet_signature.availability, "AVAILABLE");
  assert.equal(byId.solana_devnet_signature.status, "VERIFIED");
  assert.equal(byId.c2pa_manifest.availability, "UNAVAILABLE");
  assert.equal(byId.c2pa_manifest.status, "UNAVAILABLE");
  assert.equal(byId.mmr_inclusion_proof.availability, "UNAVAILABLE");
  assert.equal(byId.mmr_inclusion_proof.status, "UNAVAILABLE");

  // Serialized JSON roundtrip
  const parsed = JSON.parse(serializeReceiptJson(receipt));
  assert.equal(parsed.operationId, opId);
  assert.equal(
    parsed.layers.find((layer) => layer.id === "c2pa_manifest")?.status,
    "UNAVAILABLE",
  );
  assert.equal(
    parsed.layers.find((layer) => layer.id === "mmr_inclusion_proof")?.status,
    "UNAVAILABLE",
  );

  // Degraded Solana Devnet forces fail-closed epistemicStatus === "HOLD" even with BLAKE3 MATCH
  const degradedReceipt = createVerifyReceipt({
    fileName: "arkhe-test-artifact.txt",
    fileSizeBytes: 19,
    fileMimeType: "text/plain",
    blake3Hex: computedDigest,
    expectedBlake3Hex: computedDigest,
    comparisonVerdict: "MATCH",
    solanaDevnet: {
      provided: true,
      signature: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
      status: "DEGRADED",
      mode: "offline_fallback",
      checkedAtUtc: "2026-12-29T10:00:00.000Z",
      reason: "Fallback offline fail-closed.",
    },
  });
  assert.equal(degradedReceipt.epistemicStatus, "HOLD");
  assert.equal(degradedReceipt.epistemicTauLabelPtBr, "HIPÓTESE");
});

test("consumer-failing: /verify fail-closed retém HOLD/HIPÓTESE quando Solana Devnet é fornecida mas NOT_VERIFIED, projeta tau pt-BR e bloqueia digests placeholder", () => {
  const computedDigest = blake3Hex("arkhe-epistemic-tau-test");

  // 1. Projeção canônica tau em pt-BR
  assert.equal(projectVerifyEpistemicTauPtBr("VERIFIED_LOCAL"), "CONFIRMADO");
  assert.equal(projectVerifyEpistemicTauPtBr("HOLD"), "HIPÓTESE");
  assert.equal(projectVerifyEpistemicTauPtBr("MISMATCH"), "HIPÓTESE");

  // 2. VERIFIED_LOCAL (sem assinatura Solana ou com Solana VERIFIED) -> CONFIRMADO
  const localOnlyReceipt = createVerifyReceipt({
    fileName: "local-only.bin",
    fileSizeBytes: 12,
    fileMimeType: "application/octet-stream",
    blake3Hex: computedDigest,
    expectedBlake3Hex: computedDigest,
    comparisonVerdict: "MATCH",
  });
  assert.equal(localOnlyReceipt.epistemicStatus, "VERIFIED_LOCAL");
  assert.equal(localOnlyReceipt.epistemicTauLabelPtBr, "CONFIRMADO");

  // 3. Fail-closed: solana.provided === true com status === "NOT_VERIFIED" nunca promove para VERIFIED_LOCAL
  const notVerifiedSolanaReceipt = createVerifyReceipt({
    fileName: "unverified-solana.bin",
    fileSizeBytes: 12,
    fileMimeType: "application/octet-stream",
    blake3Hex: computedDigest,
    expectedBlake3Hex: computedDigest,
    comparisonVerdict: "MATCH",
    solanaDevnet: {
      provided: true,
      signature: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
      status: "NOT_VERIFIED",
      mode: "live",
      checkedAtUtc: "2026-12-31T12:00:00.000Z",
      reason: "Assinatura não confirmada na Solana Devnet.",
    },
  });
  assert.equal(notVerifiedSolanaReceipt.epistemicStatus, "HOLD");
  assert.equal(notVerifiedSolanaReceipt.epistemicTauLabelPtBr, "HIPÓTESE");

  // 4. MISMATCH -> HIPÓTESE
  const mismatchReceipt = createVerifyReceipt({
    fileName: "mismatch.bin",
    fileSizeBytes: 12,
    fileMimeType: "application/octet-stream",
    blake3Hex: computedDigest,
    expectedBlake3Hex: blake3Hex("other-payload"),
    comparisonVerdict: "MISMATCH",
  });
  assert.equal(mismatchReceipt.epistemicStatus, "MISMATCH");
  assert.equal(mismatchReceipt.epistemicTauLabelPtBr, "HIPÓTESE");

  // 5. Bloqueio de digests placeholder triviais (0000..., aaaa..., ffff...)
  for (const placeholder of ["0".repeat(64), "a".repeat(64), "f".repeat(64), "F".repeat(64)]) {
    assert.equal(
      isValidBlake3Hex(placeholder),
      false,
      `isValidBlake3Hex deve rejeitar digest placeholder ${placeholder.slice(0, 8)}...`,
    );
    assert.equal(
      compareBlake3Digest(computedDigest, placeholder),
      "INVALID_EXPECTED",
      `compareBlake3Digest deve retornar INVALID_EXPECTED para placeholder ${placeholder.slice(0, 8)}...`,
    );
  }
});

test("validateVerifyApiResponse accepts valid payloads and fails closed on malformed or unsafe payloads", () => {
  const validLive = validateVerifyApiResponse({
    schema: "arkhe.verify.v2",
    network: "devnet",
    signature: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
    verified: true,
    mode: "live",
    checkedAt: "2026-12-29T10:00:00.000Z",
    reason: "Recibo confirmado (finalized) na Solana Devnet.",
  });
  assert.equal(validLive.ok, true);

  const validOffline = validateVerifyApiResponse({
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
    const result = validateVerifyApiResponse(payload);
    assert.equal(result.ok, false, `Expected failure for payload: ${JSON.stringify(payload)}`);
    if (!result.ok) {
      assert.equal(result.code, "SCHEMA_MISMATCH");
      assert.equal(result.status, "DEGRADED");
      assert.ok(result.violations.length > 0);
    }
  }
});

test("validateRpcApiResponse enforces JSON-RPC 2.0 contract and rejects malformed responses", () => {
  assert.equal(
    validateRpcApiResponse({ jsonrpc: "2.0", id: 1, result: "ok" }).ok,
    true,
  );
  assert.equal(
    validateRpcApiResponse({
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
    { jsonrpc: "2.0", id: 1, error: { code: Number.NaN, message: "non-finite code" } },
    { jsonrpc: "2.0", id: 1, error: "string error" },
  ];

  for (const payload of malformedCases) {
    const result = validateRpcApiResponse(payload);
    assert.equal(result.ok, false, `Expected failure for RPC payload: ${JSON.stringify(payload)}`);
    if (!result.ok) {
      assert.equal(result.code, "SCHEMA_MISMATCH");
      assert.equal(result.status, "DEGRADED");
    }
  }
});

test("validateEndpointResponse rejects malformed responses across all explorable endpoints", () => {
  const endpoints = [
    "/api/overview",
    "/api/architecture",
    "/api/chain",
    "/api/usf",
    "/api/lab",
    "/api/spec",
    "/api/status",
    "/api/chain-inspect",
    "/api/verify",
    "/api/rpc",
  ];

  for (const ep of endpoints) {
    const emptyRes = validateEndpointResponse(ep, {});
    assert.equal(emptyRes.ok, false, `${ep} must reject empty object`);
    if (!emptyRes.ok) {
      assert.equal(emptyRes.code, "SCHEMA_MISMATCH");
    }

    const arrayRes = validateEndpointResponse(ep, []);
    assert.equal(arrayRes.ok, false, `${ep} must reject array payload`);
  }

  // Valid /api/chain-inspect requires summary when valid: true
  const invalidInspect = validateEndpointResponse("/api/chain-inspect", {
    schema: "arkhe.chain-inspect.v2",
    valid: true,
    kind: "anchor",
    checkedAt: "2026-12-29T10:00:00.000Z",
  });
  assert.equal(invalidInspect.ok, false);

  const validInspect = validateEndpointResponse("/api/chain-inspect", {
    schema: "arkhe.chain-inspect.v2",
    valid: true,
    kind: "anchor",
    checkedAt: "2026-12-29T10:00:00.000Z",
    summary: { fieldCount: 3, digestSha256: "abc123", requiredKeysPresent: ["id"] },
  });
  assert.equal(validInspect.ok, true);
});

test("safeParseJsonResponse returns MALFORMED_JSON_RESPONSE when body is not valid JSON", async () => {
  const brokenResponse = {
    async text() {
      return "<html><body>Gateway Error</body></html>";
    },
  };

  const result = await safeParseJsonResponse(brokenResponse, "/api/verify");
  assert.equal(result.ok, false);
  if (!result.ok) {
    assert.equal(result.code, "MALFORMED_JSON_RESPONSE");
    assert.equal(result.status, "DEGRADED");
    assert.match(result.message, /JSON malformado/);
  }
});
