/**
 * Pure TypeScript implementation of BLAKE3-256 (unkeyed standard mode).
 * Zero external dependencies and CSP-safe (no WebAssembly or dynamic code evaluation).
 * Follows the official BLAKE3 specification (2020-01-09).
 */

const OUT_LEN = 32;
const BLOCK_LEN = 64;
const CHUNK_LEN = 1024;

const CHUNK_START = 1 << 0;
const CHUNK_END = 1 << 1;
const PARENT = 1 << 2;
const ROOT = 1 << 3;

const IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const MSG_PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8] as const;

const BLAKE3_HEX_RE = /^[0-9a-fA-F]{64}$/;

function rotr32(x: number, n: number): number {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function g(
  state: Uint32Array,
  a: number,
  b: number,
  c: number,
  d: number,
  mx: number,
  my: number,
): void {
  state[a] = (state[a] + state[b] + mx) >>> 0;
  state[d] = rotr32(state[d] ^ state[a], 16);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotr32(state[b] ^ state[c], 12);
  state[a] = (state[a] + state[b] + my) >>> 0;
  state[d] = rotr32(state[d] ^ state[a], 8);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotr32(state[b] ^ state[c], 7);
}

function round(state: Uint32Array, m: Uint32Array): void {
  // Mix the columns
  g(state, 0, 4, 8, 12, m[0], m[1]);
  g(state, 1, 5, 9, 13, m[2], m[3]);
  g(state, 2, 6, 10, 14, m[4], m[5]);
  g(state, 3, 7, 11, 15, m[6], m[7]);
  // Mix the diagonals
  g(state, 0, 5, 10, 15, m[8], m[9]);
  g(state, 1, 6, 11, 12, m[10], m[11]);
  g(state, 2, 7, 8, 13, m[12], m[13]);
  g(state, 3, 4, 9, 14, m[14], m[15]);
}

function permute(m: Uint32Array): void {
  const copy = new Uint32Array(16);
  for (let i = 0; i < 16; i += 1) {
    copy[i] = m[MSG_PERMUTATION[i]];
  }
  m.set(copy);
}

function compress(
  cv: Uint32Array,
  blockWords: Uint32Array,
  counterLow: number,
  counterHigh: number,
  blockLen: number,
  flags: number,
): Uint32Array {
  const state = new Uint32Array(16);
  state[0] = cv[0];
  state[1] = cv[1];
  state[2] = cv[2];
  state[3] = cv[3];
  state[4] = cv[4];
  state[5] = cv[5];
  state[6] = cv[6];
  state[7] = cv[7];
  state[8] = IV[0];
  state[9] = IV[1];
  state[10] = IV[2];
  state[11] = IV[3];
  state[12] = counterLow >>> 0;
  state[13] = counterHigh >>> 0;
  state[14] = blockLen >>> 0;
  state[15] = flags >>> 0;

  const block = new Uint32Array(blockWords);

  round(state, block);
  permute(block);
  round(state, block);
  permute(block);
  round(state, block);
  permute(block);
  round(state, block);
  permute(block);
  round(state, block);
  permute(block);
  round(state, block);
  permute(block);
  round(state, block);

  for (let i = 0; i < 8; i += 1) {
    state[i] = (state[i] ^ state[i + 8]) >>> 0;
    state[i + 8] = (state[i + 8] ^ cv[i]) >>> 0;
  }

  return state;
}

function wordsFromLittleEndianBytes(bytes: Uint8Array): Uint32Array {
  const words = new Uint32Array(16);
  for (let i = 0; i < 16; i += 1) {
    const base = i * 4;
    words[i] =
      (bytes[base] |
        (bytes[base + 1] << 8) |
        (bytes[base + 2] << 16) |
        (bytes[base + 3] << 24)) >>>
      0;
  }
  return words;
}

interface Blake3Output {
  inputCv: Uint32Array;
  blockWords: Uint32Array;
  counterLow: number;
  counterHigh: number;
  blockLen: number;
  flags: number;
}

function outputChainingValue(out: Blake3Output): Uint32Array {
  return compress(
    out.inputCv,
    out.blockWords,
    out.counterLow,
    out.counterHigh,
    out.blockLen,
    out.flags,
  ).slice(0, 8);
}

function outputRootBytes(out: Blake3Output): Uint8Array {
  const words = compress(
    out.inputCv,
    out.blockWords,
    0,
    0,
    out.blockLen,
    out.flags | ROOT,
  );
  const digest = new Uint8Array(OUT_LEN);
  for (let i = 0; i < 8; i += 1) {
    const w = words[i];
    const base = i * 4;
    digest[base] = w & 0xff;
    digest[base + 1] = (w >>> 8) & 0xff;
    digest[base + 2] = (w >>> 16) & 0xff;
    digest[base + 3] = (w >>> 24) & 0xff;
  }
  return digest;
}

function parentOutput(
  leftChildCv: Uint32Array,
  rightChildCv: Uint32Array,
  keyWords: Uint32Array,
  flags: number,
): Blake3Output {
  const blockWords = new Uint32Array(16);
  blockWords.set(leftChildCv, 0);
  blockWords.set(rightChildCv, 8);
  return {
    inputCv: keyWords,
    blockWords,
    counterLow: 0,
    counterHigh: 0,
    blockLen: BLOCK_LEN,
    flags: flags | PARENT,
  };
}

function parentCv(
  leftChildCv: Uint32Array,
  rightChildCv: Uint32Array,
  keyWords: Uint32Array,
  flags: number,
): Uint32Array {
  return outputChainingValue(parentOutput(leftChildCv, rightChildCv, keyWords, flags));
}

class ChunkState {
  cv: Uint32Array;
  chunkCounter: number;
  block: Uint8Array;
  blockLen: number;
  blocksCompressed: number;
  flags: number;

  constructor(keyWords: Uint32Array, chunkCounter: number, flags: number) {
    this.cv = new Uint32Array(keyWords);
    this.chunkCounter = chunkCounter;
    this.block = new Uint8Array(BLOCK_LEN);
    this.blockLen = 0;
    this.blocksCompressed = 0;
    this.flags = flags;
  }

  len(): number {
    return BLOCK_LEN * this.blocksCompressed + this.blockLen;
  }

  startFlag(): number {
    return this.blocksCompressed === 0 ? CHUNK_START : 0;
  }

  update(input: Uint8Array): void {
    let offset = 0;
    while (offset < input.length) {
      if (this.blockLen === BLOCK_LEN) {
        const blockWords = wordsFromLittleEndianBytes(this.block);
        const counterLow = this.chunkCounter >>> 0;
        const counterHigh = Math.floor(this.chunkCounter / 0x100000000) >>> 0;
        this.cv = compress(
          this.cv,
          blockWords,
          counterLow,
          counterHigh,
          BLOCK_LEN,
          this.flags | this.startFlag(),
        ).slice(0, 8);
        this.blocksCompressed += 1;
        this.block.fill(0);
        this.blockLen = 0;
      }

      const want = BLOCK_LEN - this.blockLen;
      const take = Math.min(want, input.length - offset);
      this.block.set(input.subarray(offset, offset + take), this.blockLen);
      this.blockLen += take;
      offset += take;
    }
  }

  output(): Blake3Output {
    const blockWords = wordsFromLittleEndianBytes(this.block);
    const counterLow = this.chunkCounter >>> 0;
    const counterHigh = Math.floor(this.chunkCounter / 0x100000000) >>> 0;
    return {
      inputCv: this.cv,
      blockWords,
      counterLow,
      counterHigh,
      blockLen: this.blockLen,
      flags: this.flags | this.startFlag() | CHUNK_END,
    };
  }
}

export function blake3(input: Uint8Array): Uint8Array {
  let chunkState = new ChunkState(IV, 0, 0);
  const cvStack: Uint32Array[] = [];

  const addChunkChainingValue = (initialCv: Uint32Array, initialTotalChunks: number): void => {
    let newCv = initialCv;
    let totalChunks = initialTotalChunks;
    while ((totalChunks & 1) === 0) {
      const leftCv = cvStack.pop();
      if (!leftCv) {
        break;
      }
      newCv = parentCv(leftCv, newCv, IV, 0);
      totalChunks = Math.floor(totalChunks / 2);
    }
    cvStack.push(newCv);
  };

  let offset = 0;
  while (offset < input.length) {
    if (chunkState.len() === CHUNK_LEN) {
      const chunkCv = outputChainingValue(chunkState.output());
      const totalChunks = chunkState.chunkCounter + 1;
      addChunkChainingValue(chunkCv, totalChunks);
      chunkState = new ChunkState(IV, totalChunks, 0);
    }

    const want = CHUNK_LEN - chunkState.len();
    const take = Math.min(want, input.length - offset);
    chunkState.update(input.subarray(offset, offset + take));
    offset += take;
  }

  let output = chunkState.output();
  let parentNodesRemaining = cvStack.length;
  while (parentNodesRemaining > 0) {
    parentNodesRemaining -= 1;
    output = parentOutput(cvStack[parentNodesRemaining], outputChainingValue(output), IV, 0);
  }

  return outputRootBytes(output);
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export function blake3Hex(input: Uint8Array | string): string {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  return bytesToHex(blake3(bytes));
}

export function isValidBlake3Hex(value: string): boolean {
  return BLAKE3_HEX_RE.test(value.trim());
}

export type Blake3ComparisonResult =
  | "MATCH"
  | "MISMATCH"
  | "NOT_PROVIDED"
  | "INVALID_EXPECTED";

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
  const left = computedHex.trim().toLowerCase();
  const right = trimmedExpected.toLowerCase();
  let diff = 0;
  for (let i = 0; i < 64; i += 1) {
    diff |= left.charCodeAt(i) ^ right.charCodeAt(i);
  }
  return diff === 0 ? "MATCH" : "MISMATCH";
}
