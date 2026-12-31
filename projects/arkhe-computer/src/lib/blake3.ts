import { blake3 as nobleBlake3 } from "@noble/hashes/blake3.js";
import { bytesToHex as nobleBytesToHex } from "@noble/hashes/utils.js";
import {
  isCanonicalNonPlaceholderSha256Hex,
  isPlaceholderSha256Hex,
} from "./epistemic-tau.ts";

export const MAX_VERIFY_FILE_BYTES = 50 * 1024 * 1024; // 50 MiB
export const HASH_CHUNK_BYTES = 1024 * 1024; // 1 MiB
export const BLAKE3_HEX_RE = /^[0-9a-f]{64}$/;

export interface VerifyFileLike {
  readonly name: string;
  readonly size: number;
}

export type FileValidationResult =
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly code: "FILE_TOO_LARGE" | "INVALID_FILE_SIZE";
      readonly message: string;
    };

export type NormalizedDigestResult =
  | { readonly ok: true; readonly value: string | null }
  | {
      readonly ok: false;
      readonly code: "INVALID_DIGEST_FORMAT" | "PLACEHOLDER_DIGEST";
      readonly message: string;
    };

export type DigestComparisonVerdict = "MATCH" | "MISMATCH" | "NOT_PROVIDED";

export type Blake3ComparisonResult =
  | "MATCH"
  | "MISMATCH"
  | "NOT_PROVIDED"
  | "INVALID_EXPECTED";

export type DigestComparisonResult =
  | {
      readonly ok: true;
      readonly verdict: DigestComparisonVerdict;
      readonly expectedHex: string | null;
    }
  | {
      readonly ok: false;
      readonly code: "INVALID_DIGEST_FORMAT" | "PLACEHOLDER_DIGEST";
      readonly message: string;
    };

export interface HashProgress {
  readonly loadedBytes: number;
  readonly totalBytes: number;
  readonly percent: number;
}

export interface ChunkedHashOptions {
  readonly chunkBytes?: number;
  readonly maxBytes?: number;
  readonly signal?: AbortSignal;
  readonly onProgress?: (progress: HashProgress) => void;
}

export function blake3(input: Uint8Array): Uint8Array {
  return nobleBlake3(input);
}

export function bytesToHex(bytes: Uint8Array): string {
  return nobleBytesToHex(bytes);
}

export function blake3Hex(input: Uint8Array | string): string {
  const bytes =
    typeof input === "string" ? new TextEncoder().encode(input) : input;
  return bytesToHex(blake3(bytes));
}

export function isValidBlake3Hex(value: string): boolean {
  return isCanonicalNonPlaceholderSha256Hex(value);
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) {
    return "0 B";
  }
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(2)} KiB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

export function validateVerifyFile(
  file: VerifyFileLike,
  maxBytes: number = MAX_VERIFY_FILE_BYTES,
): FileValidationResult {
  if (!Number.isFinite(file.size) || file.size < 0) {
    return {
      ok: false,
      code: "INVALID_FILE_SIZE",
      message: "Tamanho de arquivo inválido; verificação bloqueada (fail-closed).",
    };
  }
  if (file.size > maxBytes) {
    return {
      ok: false,
      code: "FILE_TOO_LARGE",
      message: `Arquivo '${file.name}' (${formatBytes(file.size)}) excede o limite máximo permitido de ${formatBytes(maxBytes)}; rejeitado (fail-closed).`,
    };
  }
  return { ok: true };
}

export function normalizeExpectedBlake3(raw: string): NormalizedDigestResult {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) {
    return { ok: true, value: null };
  }
  if (!BLAKE3_HEX_RE.test(trimmed)) {
    return {
      ok: false,
      code: "INVALID_DIGEST_FORMAT",
      message:
        "Digest BLAKE3 esperado inválido. Informe exatamente 64 caracteres hexadecimais (0-9, a-f).",
    };
  }
  if (isPlaceholderSha256Hex(trimmed)) {
    return {
      ok: false,
      code: "PLACEHOLDER_DIGEST",
      message:
        "Digest BLAKE3 esperado placeholder trivial (64 dígitos hexadecimais idênticos) rejeitado em modo fail-closed. Informe o digest BLAKE3 real do artefato.",
    };
  }
  return { ok: true, value: trimmed };
}

function constantTimeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function compareBlake3Digest(
  computedHex: string,
  expectedHex: string,
): Blake3ComparisonResult {
  const trimmedExpected = expectedHex.trim();
  if (!trimmedExpected) {
    return "NOT_PROVIDED";
  }
  if (!isValidBlake3Hex(trimmedExpected) || !isValidBlake3Hex(computedHex)) {
    return "INVALID_EXPECTED";
  }
  return constantTimeHexEqual(
    computedHex.trim().toLowerCase(),
    trimmedExpected.toLowerCase(),
  )
    ? "MATCH"
    : "MISMATCH";
}

export function compareBlake3Digests(
  computedHex: string,
  expectedRaw: string,
): DigestComparisonResult {
  const normalizedExpected = normalizeExpectedBlake3(expectedRaw);
  if (!normalizedExpected.ok) {
    return normalizedExpected;
  }
  if (normalizedExpected.value === null) {
    return { ok: true, verdict: "NOT_PROVIDED", expectedHex: null };
  }
  const normalizedComputed = computedHex.trim().toLowerCase();
  if (!BLAKE3_HEX_RE.test(normalizedComputed)) {
    return {
      ok: false,
      code: "INVALID_DIGEST_FORMAT",
      message: "Digest BLAKE3 calculado fora do formato canônico de 64 caracteres hexadecimais.",
    };
  }
  if (isPlaceholderSha256Hex(normalizedComputed)) {
    return {
      ok: false,
      code: "PLACEHOLDER_DIGEST",
      message: "Digest BLAKE3 calculado placeholder trivial rejeitado em modo fail-closed.",
    };
  }
  const matched = constantTimeHexEqual(normalizedComputed, normalizedExpected.value);
  return {
    ok: true,
    verdict: matched ? "MATCH" : "MISMATCH",
    expectedHex: normalizedExpected.value,
  };
}

export function hashBytesBlake3(input: Uint8Array | string): string {
  return blake3Hex(input);
}

function createAbortError(): Error {
  if (typeof DOMException !== "undefined") {
    return new DOMException("Hashing BLAKE3 cancelado.", "AbortError");
  }
  const err = new Error("Hashing BLAKE3 cancelado.");
  err.name = "AbortError";
  return err;
}

export async function hashFileInChunksBlake3(
  file: Blob & { readonly name?: string },
  options: ChunkedHashOptions = {},
): Promise<string> {
  const maxBytes = options.maxBytes ?? MAX_VERIFY_FILE_BYTES;
  const chunkBytes = Math.max(1024, options.chunkBytes ?? HASH_CHUNK_BYTES);
  const validation = validateVerifyFile(
    { name: file.name ?? "arquivo", size: file.size },
    maxBytes,
  );
  if (!validation.ok) {
    throw new Error(validation.message);
  }

  if (options.signal?.aborted) {
    throw createAbortError();
  }

  const hasher = nobleBlake3.create();
  if (file.size === 0) {
    options.onProgress?.({ loadedBytes: 0, totalBytes: 0, percent: 100 });
    return bytesToHex(hasher.digest());
  }

  let offset = 0;
  while (offset < file.size) {
    if (options.signal?.aborted) {
      throw createAbortError();
    }
    const nextOffset = Math.min(offset + chunkBytes, file.size);
    const slice = file.slice(offset, nextOffset);
    const buffer = await slice.arrayBuffer();
    if (options.signal?.aborted) {
      throw createAbortError();
    }
    hasher.update(new Uint8Array(buffer));
    offset = nextOffset;
    options.onProgress?.({
      loadedBytes: offset,
      totalBytes: file.size,
      percent: Math.min(100, Math.round((offset / file.size) * 100)),
    });
    if (offset < file.size) {
      await new Promise<void>((resolve) => {
        setTimeout(resolve, 0);
      });
    }
  }

  return bytesToHex(hasher.digest());
}
