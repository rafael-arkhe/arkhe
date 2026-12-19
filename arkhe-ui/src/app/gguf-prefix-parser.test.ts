import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { getDemoGgufBytes } from './gguf-demo-fixture';
import {
  type GgufMetadataLimits,
  inspectGgufPrefixBytes,
  parseGgufHeader,
  summarizeGgufQuantization,
} from './gguf-prefix-parser';

function sha256HexNode(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, part) => acc + part.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

function u32Le(value: number): Uint8Array {
  const buf = new ArrayBuffer(4);
  new DataView(buf).setUint32(0, value, true);
  return new Uint8Array(buf);
}

function i64Le(value: bigint): Uint8Array {
  const buf = new ArrayBuffer(8);
  new DataView(buf).setBigInt64(0, value, true);
  return new Uint8Array(buf);
}

function u64Le(value: bigint): Uint8Array {
  const buf = new ArrayBuffer(8);
  new DataView(buf).setBigUint64(0, value, true);
  return new Uint8Array(buf);
}

function ggufStr(text: string): Uint8Array {
  const encoded = new TextEncoder().encode(text);
  return concatBytes([u64Le(BigInt(encoded.byteLength)), encoded]);
}

function kvStr(key: string, value: string): Uint8Array {
  return concatBytes([ggufStr(key), u32Le(8), ggufStr(value)]);
}

function kvU32(key: string, value: number): Uint8Array {
  return concatBytes([ggufStr(key), u32Le(4), u32Le(value)]);
}

function kvBool(key: string, value: boolean): Uint8Array {
  return concatBytes([ggufStr(key), u32Le(7), new Uint8Array([value ? 1 : 0])]);
}

function kvU32Array(key: string, items: number[]): Uint8Array {
  return concatBytes([
    ggufStr(key),
    u32Le(9),
    u32Le(4),
    u64Le(BigInt(items.length)),
    ...items.map((item) => u32Le(item)),
  ]);
}

function tensorInfo(name: string, dims: bigint[], ggmlType: number, offset: bigint): Uint8Array {
  return concatBytes([
    ggufStr(name),
    u32Le(dims.length),
    ...dims.map((dim) => u64Le(dim)),
    u32Le(ggmlType),
    u64Le(offset),
  ]);
}

function buildValidGgufV3(): Uint8Array {
  return concatBytes([
    new TextEncoder().encode('GGUF'),
    u32Le(3),
    i64Le(0n),
    i64Le(5n),
    kvStr('general.architecture', 'llama'),
    kvStr('general.name', 'arkhe-sample-tiny-v3'),
    kvU32('llama.context_length', 4096),
    kvBool('general.quantized', true),
    kvU32Array('sample.tags', [1, 2, 3, 4]),
  ]);
}

describe('gguf-prefix-parser', () => {
  it('inspects valid full file within 32 MiB with SHA-256 digest', () => {
    const bytes = buildValidGgufV3();
    const report = inspectGgufPrefixBytes(bytes, bytes.byteLength, sha256HexNode);

    expect(report.bytes).toBe(bytes.byteLength);
    expect(report.inspection_scope).toBe('full_file');
    expect(report.digest_hex).toBe(sha256HexNode(bytes));
    expect(report.header.ok).toBe(true);
    expect(report.header.version).toBe(3);
    expect(report.header.tensor_count).toBe(0);
    expect(report.header.metadata_kv_count).toBe(5);
    expect(report.metadata_truncated).toBe(false);
    expect(report.metadata_error).toBeNull();
    expect(report.metadata_entries).toHaveLength(5);
    expect(report.metadata_entries[0]).toMatchObject({
      key: 'general.architecture',
      value_type: 'string',
      value: 'llama',
      truncated: false,
    });
    expect(report.metadata_entries[2]).toMatchObject({
      key: 'llama.context_length',
      value_type: 'uint32',
      value: '4096',
    });
    expect(report.metadata_entries[3]).toMatchObject({
      key: 'general.quantized',
      value_type: 'bool',
      value: 'true',
    });
    expect(report.metadata_entries[4]).toMatchObject({
      key: 'sample.tags',
      value_type: 'array<uint32>',
      value: '[1, 2, 3, 4]',
    });
  });

  it('marks prefix_only and omits digest for large files (> 32 MiB)', () => {
    const bytes = buildValidGgufV3();
    const declaredSize = 4 * 1024 * 1024 * 1024;
    const report = inspectGgufPrefixBytes(bytes, declaredSize, sha256HexNode);

    expect(report.bytes).toBe(declaredSize);
    expect(report.inspection_scope).toBe('prefix_only');
    expect(report.digest_hex).toBeNull();
    expect(report.header.ok).toBe(true);
    expect(report.metadata_entries).toHaveLength(5);
    expect(report.metadata_truncated).toBe(false);
    expect(report.metadata_error).toBeNull();
  });

  it('treats EOF inside prefix as metadata_truncated rather than malformed error', () => {
    const full = buildValidGgufV3();
    const prefix = full.subarray(0, 80);
    const report = inspectGgufPrefixBytes(prefix, 64 * 1024 * 1024, sha256HexNode);

    expect(report.inspection_scope).toBe('prefix_only');
    expect(report.digest_hex).toBeNull();
    expect(report.header.ok).toBe(true);
    expect(report.metadata_truncated).toBe(true);
    expect(report.metadata_error).toBeNull();
    expect(report.metadata_entries.length).toBeGreaterThan(0);
  });

  it('reports malformed error when full file is truncated inside KV section', () => {
    const full = buildValidGgufV3();
    const truncated = full.subarray(0, 80);
    const report = inspectGgufPrefixBytes(truncated, truncated.byteLength, sha256HexNode);

    expect(report.inspection_scope).toBe('full_file');
    expect(report.digest_hex).toBe(sha256HexNode(truncated));
    expect(report.header.ok).toBe(true);
    expect(report.metadata_error).toContain('metadados KV #');
  });

  it('enforces string, array preview, and entry count limits', () => {
    const bytes = concatBytes([
      new TextEncoder().encode('GGUF'),
      u32Le(3),
      i64Le(1n),
      i64Le(3n),
      kvStr('long.text', 'x'.repeat(64)),
      kvU32Array(
        'long.array',
        Array.from({ length: 32 }, (_, idx) => idx),
      ),
      kvU32('third.key', 99),
    ]);

    const limits: GgufMetadataLimits = {
      maxEntries: 2,
      maxKeyBytes: 32,
      maxStringValueBytes: 12,
      maxArrayPreviewElements: 3,
      maxMetadataBytes: 4096,
    };
    const report = inspectGgufPrefixBytes(bytes, bytes.byteLength, sha256HexNode, limits);

    expect(report.header.ok).toBe(true);
    expect(report.metadata_truncated).toBe(true);
    expect(report.metadata_error).toBeNull();
    expect(report.metadata_entries).toHaveLength(2);
    expect(report.metadata_entries[0]?.truncated).toBe(true);
    expect(report.metadata_entries[0]?.value.endsWith('…')).toBe(true);
    expect(report.metadata_entries[1]?.truncated).toBe(true);
    expect(report.metadata_entries[1]?.value).toBe('[0, 1, 2, … (32 items)]');
  });

  it('rejects invalid magic, swapped endianness, and negative counts', () => {
    const badMagic = new TextEncoder().encode('NOT_GGUF_HEADER_BYTES_1234');
    const badReport = inspectGgufPrefixBytes(badMagic, badMagic.byteLength, sha256HexNode);
    expect(badReport.header.ok).toBe(false);
    expect(badReport.header.magic_ok).toBe(false);
    expect(badReport.header.error).toContain('magic inválido');
    expect(badReport.metadata_entries).toHaveLength(0);

    const swapped = concatBytes([
      new TextEncoder().encode('GGUF'),
      u32Le(0x03000000),
      i64Le(0n),
      i64Le(0n),
    ]);
    const swappedHeader = parseGgufHeader(swapped);
    expect(swappedHeader.ok).toBe(false);
    expect(swappedHeader.magic_ok).toBe(true);
    expect(swappedHeader.error).toContain('endianness');

    const negativeTensors = concatBytes([
      new TextEncoder().encode('GGUF'),
      u32Le(3),
      i64Le(-1n),
      i64Le(0n),
    ]);
    const negHeader = parseGgufHeader(negativeTensors);
    expect(negHeader.ok).toBe(false);
    expect(negHeader.error).toContain('contador de tensores negativo');
  });

  it('summarizes exact ggml_type breakdown, parameter count, and weight bytes from parsed tensors', () => {
    const bytes = concatBytes([
      new TextEncoder().encode('GGUF'),
      u32Le(3),
      i64Le(3n),
      i64Le(3n),
      kvStr('general.architecture', 'llama'),
      kvStr('general.name', 'arkhe-llama-quant-test'),
      kvU32('llama.context_length', 8192),
      tensorInfo('blk.0.attn_q.weight', [4096n, 4096n], 12, 0n), // Q4_K: 16,777,216 params, 9,437,184 B
      tensorInfo('blk.0.attn_k.weight', [4096n, 1024n], 8, 9_437_184n), // Q8_0: 4,194,304 params, 4,456,448 B
      tensorInfo('blk.0.attn_norm.weight', [4096n], 1, 13_893_632n), // F16: 4,096 params, 8,192 B
    ]);

    const report = inspectGgufPrefixBytes(bytes, bytes.byteLength, sha256HexNode);
    expect(report.tensors).toHaveLength(3);

    const summary = summarizeGgufQuantization(report);
    expect(summary.dominantQuantization).toBe('Q4_K');
    expect(summary.modelName).toBe('arkhe-llama-quant-test');
    expect(summary.contextLength).toBe(8192);
    expect(summary.totalParameters).toBe(20_975_616);
    expect(summary.estimatedWeightsBytes).toBe(13_901_824);
    expect(summary.isPartialEstimate).toBe(false);
    expect(summary.inspectedTensorCount).toBe(3);
    expect(summary.declaredTensorCount).toBe(3);
    expect(summary.typeBreakdown).toHaveLength(3);
    expect(summary.typeBreakdown[0]).toMatchObject({
      type: 'Q4_K',
      tensorCount: 1,
      parameterCount: 16_777_216,
      estimatedBytes: 9_437_184,
    });
    expect(summary.typeBreakdown[1]).toMatchObject({
      type: 'Q8_0',
      tensorCount: 1,
      parameterCount: 4_194_304,
      estimatedBytes: 4_456_448,
    });
    expect(summary.typeBreakdown[2]).toMatchObject({
      type: 'F16',
      tensorCount: 1,
      parameterCount: 4_096,
      estimatedBytes: 8_192,
    });
  });

  it('marks isPartialEstimate true when only a prefix or subset of tensors is inspected', () => {
    const t1 = tensorInfo('blk.0.attn_q.weight', [4096n, 4096n], 12, 0n);
    const t2 = tensorInfo('blk.0.attn_k.weight', [4096n, 1024n], 8, 9_437_184n);
    const prefix = concatBytes([
      new TextEncoder().encode('GGUF'),
      u32Le(3),
      i64Le(4n), // declares 4 tensors, but prefix only includes 2
      i64Le(1n),
      kvStr('general.architecture', 'llama'),
      t1,
      t2,
    ]);

    const report = inspectGgufPrefixBytes(prefix, 2 * 1024 * 1024 * 1024, sha256HexNode);
    const summary = summarizeGgufQuantization(report);

    expect(report.inspection_scope).toBe('prefix_only');
    expect(summary.isPartialEstimate).toBe(true);
    expect(summary.inspectedTensorCount).toBe(2);
    expect(summary.declaredTensorCount).toBe(4);
    expect(summary.dominantQuantization).toBe('Q4_K');
    expect(summary.totalParameters).toBe(16_777_216 + 4_194_304);
    expect(summary.estimatedWeightsBytes).toBe(9_437_184 + 4_456_448);
  });

  it('extracts dominant quantization and context from DEMO_GGUF_MODEL_BASE64 with partial flag', () => {
    const demoBytes = getDemoGgufBytes();
    const report = inspectGgufPrefixBytes(demoBytes, demoBytes.byteLength, sha256HexNode);
    const summary = summarizeGgufQuantization(report);

    expect(summary.dominantQuantization).toBe('Q4_K_M');
    expect(summary.modelName).toBe('Arkhe Demo Tiny-1M Q4_K_M');
    expect(summary.contextLength).toBe(4096);
    expect(summary.estimatedWeightsBytes).toBe(demoBytes.byteLength);
    expect(summary.isPartialEstimate).toBe(true);
    expect(summary.typeBreakdown).toHaveLength(1);
    expect(summary.typeBreakdown[0]?.type).toBe('Q4_K_M');
  });
});
