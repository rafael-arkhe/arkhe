/**
 * Inspeção limitada de cabeçalho e metadados KV GGUF para execução client-side
 * no Web Worker do navegador, sem modificar o crate legado congelado
 * `safe-core-monorepo/crates/arkhe-verify-wasm`.
 *
 * Reaproveita o mesmo contrato estrutural (`GgufPrefixInspection`) e delega o
 * cálculo de digest SHA-256 à exportação `sha256_hex` já existente em
 * `@arkhe/verify-wasm`.
 */
import type {
  GgufHeaderReport,
  GgufInspectionScope,
  GgufMetadataEntry,
  GgufPrefixInspection,
  GgufTensorInfo,
} from './verify-protocol';

/** Magic prefix de 4 bytes de um arquivo GGUF (`"GGUF"`). */
const GGUF_MAGIC = [0x47, 0x47, 0x55, 0x46] as const;

/** Comprimento fixo do cabeçalho GGUF v2/v3 em bytes. */
export const GGUF_HEADER_LEN = 24;

/** Versões GGUF suportadas pelo parser (v2 e v3). */
const GGUF_SUPPORTED_VERSIONS = [2, 3] as const;

/** Tamanho máximo recomendado para leitura de prefixo GGUF no navegador (2 MiB). */
export const MAX_BROWSER_PREFIX_BYTES = 2 * 1024 * 1024;

/** Tamanho máximo de arquivo para cálculo de digest SHA-256 completo no navegador (32 MiB). */
export const MAX_BROWSER_HASH_BYTES = 32 * 1024 * 1024;

/** Profundidade máxima de aninhamento de arrays GGUF suportada. */
const MAX_GGUF_ARRAY_DEPTH = 4;

/** Número máximo de dimensões aceitas em descritores de tensores GGML. */
const MAX_GGML_TENSOR_DIMS = 4;

/** Limite defensivo de descritores de tensores lidos em um único prefixo. */
const MAX_TENSOR_INFO_ENTRIES = 4096;

interface GgmlTypeSpec {
  readonly name: string;
  readonly blockSize: number;
  readonly typeSize: number;
}

/** Especificação de tamanho de bloco e bytes por bloco para `ggml_type` (GGUF v2/v3). */
const GGML_TYPE_SPECS: Readonly<Record<number, GgmlTypeSpec>> = {
  0: { name: 'F32', blockSize: 1, typeSize: 4 },
  1: { name: 'F16', blockSize: 1, typeSize: 2 },
  2: { name: 'Q4_0', blockSize: 32, typeSize: 18 },
  3: { name: 'Q4_1', blockSize: 32, typeSize: 20 },
  6: { name: 'Q5_0', blockSize: 32, typeSize: 22 },
  7: { name: 'Q5_1', blockSize: 32, typeSize: 24 },
  8: { name: 'Q8_0', blockSize: 32, typeSize: 34 },
  9: { name: 'Q8_1', blockSize: 32, typeSize: 36 },
  10: { name: 'Q2_K', blockSize: 256, typeSize: 84 },
  11: { name: 'Q3_K', blockSize: 256, typeSize: 110 },
  12: { name: 'Q4_K', blockSize: 256, typeSize: 144 },
  13: { name: 'Q5_K', blockSize: 256, typeSize: 176 },
  14: { name: 'Q6_K', blockSize: 256, typeSize: 210 },
  15: { name: 'Q8_K', blockSize: 256, typeSize: 292 },
  16: { name: 'IQ2_XXS', blockSize: 256, typeSize: 66 },
  17: { name: 'IQ2_XS', blockSize: 256, typeSize: 74 },
  18: { name: 'IQ3_XXS', blockSize: 256, typeSize: 98 },
  19: { name: 'IQ1_S', blockSize: 256, typeSize: 50 },
  20: { name: 'IQ4_NL', blockSize: 32, typeSize: 18 },
  21: { name: 'IQ3_S', blockSize: 256, typeSize: 110 },
  22: { name: 'IQ2_S', blockSize: 256, typeSize: 82 },
  23: { name: 'IQ4_XS', blockSize: 256, typeSize: 136 },
  24: { name: 'I8', blockSize: 1, typeSize: 1 },
  25: { name: 'I16', blockSize: 1, typeSize: 2 },
  26: { name: 'I32', blockSize: 1, typeSize: 4 },
  27: { name: 'I64', blockSize: 1, typeSize: 8 },
  28: { name: 'F64', blockSize: 1, typeSize: 8 },
  29: { name: 'IQ1_M', blockSize: 256, typeSize: 56 },
  30: { name: 'BF16', blockSize: 1, typeSize: 2 },
};

/** Mapeamento de `general.file_type` (`llama_ftype`) para rótulo legível de quantização. */
const GGUF_FILE_TYPE_LABELS: Readonly<Record<number, string>> = {
  0: 'F32',
  1: 'F16',
  2: 'Q4_0',
  3: 'Q4_1',
  7: 'Q8_0',
  8: 'Q5_0',
  9: 'Q5_1',
  10: 'Q2_K',
  11: 'Q3_K_S',
  12: 'Q3_K_M',
  13: 'Q3_K_L',
  14: 'Q4_K_S',
  15: 'Q4_K_M',
  16: 'Q5_K_S',
  17: 'Q5_K_M',
  18: 'Q6_K',
  19: 'IQ2_XXS',
  20: 'IQ2_XS',
  21: 'Q2_K_S',
  22: 'IQ3_XS',
  23: 'IQ3_XXS',
  24: 'IQ1_S',
  25: 'IQ4_NL',
  26: 'IQ3_S',
  27: 'IQ3_M',
  28: 'IQ2_S',
  29: 'IQ2_M',
  30: 'IQ4_XS',
  31: 'IQ1_M',
  32: 'BF16',
  36: 'TQ1_0',
  37: 'TQ2_0',
};

/** Distribuição agregada de um tipo `ggml_type` ou esquema de quantização. */
export interface GgufQuantizationTypeBreakdown {
  /** Nome canônico do tipo GGML / quantização (ex.: `Q4_K_M`, `Q4_K`, `Q8_0`, `F16`). */
  type: string;
  /** Quantidade de tensores observados com este tipo. */
  tensorCount: number;
  /** Quantidade de parâmetros (elementos) agregados neste tipo. */
  parameterCount: number;
  /** Estimativa de memória ocupada pelos pesos deste tipo (em bytes). */
  estimatedBytes: number;
  /** Participação relativa no total observado (intervalo 0..1). */
  share: number;
}

/** Resumo agregado de quantização, parâmetros e pegada estimada de pesos de um modelo GGUF. */
export interface GgufQuantizationSummary {
  /** Quantização predominante (ex.: `Q4_K_M`, `Q8_0`, `F16`) ou `null` quando não determinável. */
  dominantQuantization: string | null;
  /** Distribuição agregada por `ggml_type`, ordenada por participação decrescente. */
  typeBreakdown: GgufQuantizationTypeBreakdown[];
  /** Total de parâmetros observados ou declarados, ou `null` quando indisponível. */
  totalParameters: number | null;
  /** Estimativa de memória ocupada apenas pelos pesos (bytes), ou `null` quando indisponível. */
  estimatedWeightsBytes: number | null;
  /**
   * Disciplina epistêmica `τ`: `true` quando apenas um prefixo/cabeçalho foi inspecionado,
   * os metadados foram truncados, nem todos os tensores declarados foram lidos, ou a
   * estimativa derivou de metadados/tamanho de arquivo sem tabela completa de tensores.
   */
  isPartialEstimate: boolean;
  /** Comprimento de contexto (`<arch>.context_length`), quando declarado em metadados KV. */
  contextLength: number | null;
  /** Nome legível do modelo (`general.name`), quando declarado em metadados KV. */
  modelName: string | null;
  /** Quantidade de tensores efetivamente analisados a partir da tabela de tensores. */
  inspectedTensorCount: number;
  /** Quantidade total de tensores declarados no cabeçalho GGUF. */
  declaredTensorCount: number | null;
}

/** Entrada aceita por `summarizeGgufQuantization` (compatível com `GgufPrefixInspection` e `ModelInspection`). */
export interface GgufQuantizationInput {
  bytes: number;
  inspection_scope?: GgufInspectionScope;
  header: GgufHeaderReport;
  metadata_entries?: readonly GgufMetadataEntry[];
  metadata_truncated?: boolean;
  tensors?: readonly GgufTensorInfo[];
}

const utf8LossyDecoder = new TextDecoder('utf-8', { fatal: false });

/** Limites explícitos de memória para a extração de metadados KV. */
export interface GgufMetadataLimits {
  /** Número máximo de pares chave-valor mantidos no relatório. */
  maxEntries: number;
  /** Comprimento máximo em bytes de cada chave mantida em memória. */
  maxKeyBytes: number;
  /** Comprimento máximo em bytes de cada string de valor mantida em memória. */
  maxStringValueBytes: number;
  /** Número máximo de elementos exibidos em prévias de arrays. */
  maxArrayPreviewElements: number;
  /** Orçamento máximo de bytes escaneados na seção KV. */
  maxMetadataBytes: number;
}

export const DEFAULT_GGUF_METADATA_LIMITS: GgufMetadataLimits = {
  maxEntries: 512,
  maxKeyBytes: 256,
  maxStringValueBytes: 512,
  maxArrayPreviewElements: 8,
  maxMetadataBytes: MAX_BROWSER_PREFIX_BYTES,
};

function encodeHex(bytes: Uint8Array): string {
  let out = '';
  for (const byte of bytes) {
    out += byte.toString(16).padStart(2, '0');
  }
  return out;
}

function unsupportedVersionCause(version: number, swappedEndianness: boolean): string {
  if (swappedEndianness) {
    const hex = version.toString(16).toUpperCase().padStart(8, '0');
    return `versão ${version} (0x${hex}) inesperada: a metade alta está preenchida, o que é o padrão de um arquivo de endianness oposta — a versão 3 escrita ao contrário lê como 0x03000000`;
  }
  return `versão ${version} não interpretada: esta casca lê as versões [${GGUF_SUPPORTED_VERSIONS.join(', ')}], e os contadores só são lidos nelas`;
}

/**
 * Lê e valida o cabeçalho GGUF de 24 bytes (magic, versão, tensor_count e
 * metadata_kv_count).
 */
export function parseGgufHeader(bytes: Uint8Array): GgufHeaderReport {
  const availableBytes = bytes.byteLength;

  if (availableBytes < GGUF_MAGIC.length) {
    return {
      ok: false,
      magic_ok: false,
      available_bytes: availableBytes,
      version: null,
      tensor_count: null,
      metadata_kv_count: null,
      error: `cabeçalho truncado: ${availableBytes} byte(s), e o magic \`GGUF\` ocupa ${GGUF_MAGIC.length}`,
    };
  }

  const magicOk =
    bytes[0] === GGUF_MAGIC[0] &&
    bytes[1] === GGUF_MAGIC[1] &&
    bytes[2] === GGUF_MAGIC[2] &&
    bytes[3] === GGUF_MAGIC[3];

  if (!magicOk) {
    const found = bytes.subarray(0, 4);
    return {
      ok: false,
      magic_ok: false,
      available_bytes: availableBytes,
      version: null,
      tensor_count: null,
      metadata_kv_count: null,
      error: `magic inválido: esperado \`GGUF\`, encontrado \`${utf8LossyDecoder.decode(found)}\` (${encodeHex(found)})`,
    };
  }

  if (availableBytes < 8) {
    return {
      ok: false,
      magic_ok: true,
      available_bytes: availableBytes,
      version: null,
      tensor_count: null,
      metadata_kv_count: null,
      error: `cabeçalho truncado: ${availableBytes} byte(s) — o campo de versão termina em 8`,
    };
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const version = view.getUint32(4, true);

  if (version !== 2 && version !== 3) {
    const swappedEndianness = version !== 0 && (version & 0x0000ffff) === 0;
    return {
      ok: false,
      magic_ok: true,
      available_bytes: availableBytes,
      version,
      tensor_count: null,
      metadata_kv_count: null,
      error: unsupportedVersionCause(version, swappedEndianness),
    };
  }

  const rawTensor = availableBytes >= 16 ? view.getBigInt64(8, true) : null;
  const rawKv = availableBytes >= 24 ? view.getBigInt64(16, true) : null;

  const tensorCount = rawTensor !== null && rawTensor >= 0n ? Number(rawTensor) : null;
  const metadataKvCount = rawKv !== null && rawKv >= 0n ? Number(rawKv) : null;

  if (rawTensor !== null && rawTensor < 0n) {
    return {
      ok: false,
      magic_ok: true,
      available_bytes: availableBytes,
      version,
      tensor_count: null,
      metadata_kv_count: metadataKvCount,
      error: `contador de tensores negativo: ${rawTensor.toString()} — o campo não é um u64 reinterpretado`,
    };
  }

  if (rawKv !== null && rawKv < 0n) {
    return {
      ok: false,
      magic_ok: true,
      available_bytes: availableBytes,
      version,
      tensor_count: tensorCount,
      metadata_kv_count: null,
      error: `contador de pares chave-valor negativo: ${rawKv.toString()}`,
    };
  }

  if (tensorCount !== null && metadataKvCount !== null) {
    return {
      ok: true,
      magic_ok: true,
      available_bytes: availableBytes,
      version,
      tensor_count: tensorCount,
      metadata_kv_count: metadataKvCount,
      error: null,
    };
  }

  return {
    ok: false,
    magic_ok: true,
    available_bytes: availableBytes,
    version,
    tensor_count: tensorCount,
    metadata_kv_count: metadataKvCount,
    error: `cabeçalho truncado: ${availableBytes} byte(s), e o cabeçalho da versão ${version} ocupa ${GGUF_HEADER_LEN}`,
  };
}

class SliceCursor {
  private readonly bytes: Uint8Array;
  private readonly view: DataView;
  private offset = 0;
  readonly isPrefixTruncated: boolean;

  constructor(bytes: Uint8Array, isPrefixTruncated: boolean) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.isPrefixTruncated = isPrefixTruncated;
  }

  readExact(len: number): Uint8Array | null {
    if (len < 0 || this.offset + len > this.bytes.byteLength) {
      return null;
    }
    const slice = this.bytes.subarray(this.offset, this.offset + len);
    this.offset += len;
    return slice;
  }

  readViewOffset(len: number): number | null {
    if (len < 0 || this.offset + len > this.bytes.byteLength) {
      return null;
    }
    const start = this.offset;
    this.offset += len;
    return start;
  }

  get dataView(): DataView {
    return this.view;
  }

  skipExact(len: bigint): boolean {
    if (len < 0n) {
      return false;
    }
    const remaining = BigInt(this.bytes.byteLength - this.offset);
    if (len > remaining) {
      return false;
    }
    this.offset += Number(len);
    return true;
  }

  eofStep(reason: string): KvStep {
    if (this.isPrefixTruncated) {
      return { kind: 'prefix-exhausted' };
    }
    return { kind: 'malformed', reason };
  }

  eofRaw(reason: string): RawValue {
    if (this.isPrefixTruncated) {
      return { kind: 'prefix-exhausted' };
    }
    return { kind: 'malformed', reason };
  }
}

type KvStep =
  | { kind: 'entry'; entry: GgufMetadataEntry }
  | { kind: 'budget-exceeded' }
  | { kind: 'prefix-exhausted' }
  | { kind: 'malformed'; reason: string };

type RawValue =
  | { kind: 'parsed'; valueType: string; value: string; truncated: boolean }
  | { kind: 'budget-exceeded' }
  | { kind: 'prefix-exhausted' }
  | { kind: 'malformed'; reason: string };

interface BudgetBox {
  remaining: bigint;
}

function consumeBudget(budget: BudgetBox, needed: bigint): boolean {
  if (needed < 0n || needed > budget.remaining) {
    budget.remaining = 0n;
    return false;
  }
  budget.remaining -= needed;
  return true;
}

function readU32LeBudget(
  cursor: SliceCursor,
  budget: BudgetBox,
): { ok: true; value: number } | { ok: false; step: KvStep } {
  if (!consumeBudget(budget, 4n)) {
    return { ok: false, step: { kind: 'budget-exceeded' } };
  }
  const pos = cursor.readViewOffset(4);
  if (pos === null) {
    return { ok: false, step: cursor.eofStep('fim inesperado ao ler u32') };
  }
  return { ok: true, value: cursor.dataView.getUint32(pos, true) };
}

function readU64LeBudget(
  cursor: SliceCursor,
  budget: BudgetBox,
): { ok: true; value: bigint } | { ok: false; step: KvStep } {
  if (!consumeBudget(budget, 8n)) {
    return { ok: false, step: { kind: 'budget-exceeded' } };
  }
  const pos = cursor.readViewOffset(8);
  if (pos === null) {
    return { ok: false, step: cursor.eofStep('fim inesperado ao ler u64') };
  }
  return { ok: true, value: cursor.dataView.getBigUint64(pos, true) };
}

function readBoundedGgufString(
  cursor: SliceCursor,
  maxKeep: number,
  budget: BudgetBox,
): { ok: true; text: string; truncated: boolean } | { ok: false; step: KvStep } {
  const lenRes = readU64LeBudget(cursor, budget);
  if (!lenRes.ok) {
    return lenRes;
  }
  const len = lenRes.value;
  if (!consumeBudget(budget, len)) {
    return { ok: false, step: { kind: 'budget-exceeded' } };
  }
  const maxKeepBig = BigInt(maxKeep);
  const keep = Number(len < maxKeepBig ? len : maxKeepBig);
  const keptBytes = cursor.readExact(keep);
  if (keptBytes === null) {
    return {
      ok: false,
      step: cursor.eofStep('fim inesperado durante leitura de string GGUF'),
    };
  }
  const skipped = len - BigInt(keep);
  if (skipped > 0n && !cursor.skipExact(skipped)) {
    return {
      ok: false,
      step: cursor.eofStep('fim inesperado ao ignorar cauda de string GGUF'),
    };
  }
  const truncated = len > maxKeepBig;
  let text = utf8LossyDecoder.decode(keptBytes);
  if (truncated) {
    text += '…';
  }
  return { ok: true, text, truncated };
}

function ggufTypeName(tag: number): string | null {
  switch (tag) {
    case 0:
      return 'uint8';
    case 1:
      return 'int8';
    case 2:
      return 'uint16';
    case 3:
      return 'int16';
    case 4:
      return 'uint32';
    case 5:
      return 'int32';
    case 6:
      return 'float32';
    case 7:
      return 'bool';
    case 8:
      return 'string';
    case 9:
      return 'array';
    case 10:
      return 'uint64';
    case 11:
      return 'int64';
    case 12:
      return 'float64';
    default:
      return null;
  }
}

function kvStepToRaw(step: KvStep): RawValue {
  switch (step.kind) {
    case 'budget-exceeded':
      return { kind: 'budget-exceeded' };
    case 'prefix-exhausted':
      return { kind: 'prefix-exhausted' };
    case 'malformed':
      return { kind: 'malformed', reason: step.reason };
    case 'entry':
      return { kind: 'malformed', reason: 'estado inesperado' };
  }
}

function fixedElementWidth(elemTag: number): bigint | null {
  if (elemTag === 0 || elemTag === 1 || elemTag === 7) return 1n;
  if (elemTag === 2 || elemTag === 3) return 2n;
  if (elemTag >= 4 && elemTag <= 6) return 4n;
  if (elemTag >= 10 && elemTag <= 12) return 8n;
  return null;
}

function readGgufValue(
  cursor: SliceCursor,
  tag: number,
  limits: GgufMetadataLimits,
  budget: BudgetBox,
  depth: number,
): RawValue {
  switch (tag) {
    case 0: {
      if (!consumeBudget(budget, 1n)) return { kind: 'budget-exceeded' };
      const pos = cursor.readViewOffset(1);
      if (pos === null) return cursor.eofRaw('fim inesperado ao ler uint8');
      return {
        kind: 'parsed',
        valueType: 'uint8',
        value: String(cursor.dataView.getUint8(pos)),
        truncated: false,
      };
    }
    case 1: {
      if (!consumeBudget(budget, 1n)) return { kind: 'budget-exceeded' };
      const pos = cursor.readViewOffset(1);
      if (pos === null) return cursor.eofRaw('fim inesperado ao ler int8');
      return {
        kind: 'parsed',
        valueType: 'int8',
        value: String(cursor.dataView.getInt8(pos)),
        truncated: false,
      };
    }
    case 2: {
      if (!consumeBudget(budget, 2n)) return { kind: 'budget-exceeded' };
      const pos = cursor.readViewOffset(2);
      if (pos === null) return cursor.eofRaw('fim inesperado ao ler uint16');
      return {
        kind: 'parsed',
        valueType: 'uint16',
        value: String(cursor.dataView.getUint16(pos, true)),
        truncated: false,
      };
    }
    case 3: {
      if (!consumeBudget(budget, 2n)) return { kind: 'budget-exceeded' };
      const pos = cursor.readViewOffset(2);
      if (pos === null) return cursor.eofRaw('fim inesperado ao ler int16');
      return {
        kind: 'parsed',
        valueType: 'int16',
        value: String(cursor.dataView.getInt16(pos, true)),
        truncated: false,
      };
    }
    case 4: {
      const res = readU32LeBudget(cursor, budget);
      if (!res.ok) return kvStepToRaw(res.step);
      return {
        kind: 'parsed',
        valueType: 'uint32',
        value: String(res.value),
        truncated: false,
      };
    }
    case 5: {
      if (!consumeBudget(budget, 4n)) return { kind: 'budget-exceeded' };
      const pos = cursor.readViewOffset(4);
      if (pos === null) return cursor.eofRaw('fim inesperado ao ler int32');
      return {
        kind: 'parsed',
        valueType: 'int32',
        value: String(cursor.dataView.getInt32(pos, true)),
        truncated: false,
      };
    }
    case 6: {
      if (!consumeBudget(budget, 4n)) return { kind: 'budget-exceeded' };
      const pos = cursor.readViewOffset(4);
      if (pos === null) return cursor.eofRaw('fim inesperado ao ler float32');
      return {
        kind: 'parsed',
        valueType: 'float32',
        value: String(cursor.dataView.getFloat32(pos, true)),
        truncated: false,
      };
    }
    case 7: {
      if (!consumeBudget(budget, 1n)) return { kind: 'budget-exceeded' };
      const pos = cursor.readViewOffset(1);
      if (pos === null) return cursor.eofRaw('fim inesperado ao ler bool');
      const rawBool = cursor.dataView.getUint8(pos);
      if (rawBool !== 0 && rawBool !== 1) {
        return { kind: 'malformed', reason: `valor booleano inválido: ${rawBool}` };
      }
      return {
        kind: 'parsed',
        valueType: 'bool',
        value: rawBool === 1 ? 'true' : 'false',
        truncated: false,
      };
    }
    case 8: {
      const strRes = readBoundedGgufString(cursor, limits.maxStringValueBytes, budget);
      if (!strRes.ok) return kvStepToRaw(strRes.step);
      return {
        kind: 'parsed',
        valueType: 'string',
        value: strRes.text,
        truncated: strRes.truncated,
      };
    }
    case 9: {
      if (depth >= MAX_GGUF_ARRAY_DEPTH) {
        return {
          kind: 'malformed',
          reason: 'profundidade de array GGUF excede o limite suportado',
        };
      }
      const elemTagRes = readU32LeBudget(cursor, budget);
      if (!elemTagRes.ok) return kvStepToRaw(elemTagRes.step);
      const elemTag = elemTagRes.value;
      const elemName = ggufTypeName(elemTag);
      if (elemName === null) {
        return {
          kind: 'malformed',
          reason: `tipo de elemento de array desconhecido: ${elemTag}`,
        };
      }
      const countRes = readU64LeBudget(cursor, budget);
      if (!countRes.ok) return kvStepToRaw(countRes.step);
      const count = countRes.value;

      const previewLimit = BigInt(limits.maxArrayPreviewElements);
      const preview: string[] = [];
      let truncated = count > previewLimit;
      const width = fixedElementWidth(elemTag);
      const readCount = width !== null ? (count < previewLimit ? count : previewLimit) : count;

      for (let idx = 0n; idx < readCount; idx += 1n) {
        const item = readGgufValue(cursor, elemTag, limits, budget, depth + 1);
        if (item.kind !== 'parsed') {
          return item;
        }
        if (item.truncated) {
          truncated = true;
        }
        if (idx < previewLimit) {
          preview.push(item.value);
        }
      }

      if (width !== null) {
        const remaining = count > readCount ? count - readCount : 0n;
        if (remaining > 0n) {
          const skipBytes = remaining * width;
          if (!consumeBudget(budget, skipBytes)) {
            return { kind: 'budget-exceeded' };
          }
          if (!cursor.skipExact(skipBytes)) {
            return cursor.eofRaw('fim inesperado ao ignorar elementos de array GGUF');
          }
        }
      }

      const summary = truncated
        ? `[${preview.join(', ')}, … (${count.toString()} items)]`
        : `[${preview.join(', ')}]`;
      return {
        kind: 'parsed',
        valueType: `array<${elemName}>`,
        value: summary,
        truncated,
      };
    }
    case 10: {
      const res = readU64LeBudget(cursor, budget);
      if (!res.ok) return kvStepToRaw(res.step);
      return {
        kind: 'parsed',
        valueType: 'uint64',
        value: res.value.toString(),
        truncated: false,
      };
    }
    case 11: {
      if (!consumeBudget(budget, 8n)) return { kind: 'budget-exceeded' };
      const pos = cursor.readViewOffset(8);
      if (pos === null) return cursor.eofRaw('fim inesperado ao ler int64');
      return {
        kind: 'parsed',
        valueType: 'int64',
        value: cursor.dataView.getBigInt64(pos, true).toString(),
        truncated: false,
      };
    }
    case 12: {
      if (!consumeBudget(budget, 8n)) return { kind: 'budget-exceeded' };
      const pos = cursor.readViewOffset(8);
      if (pos === null) return cursor.eofRaw('fim inesperado ao ler float64');
      return {
        kind: 'parsed',
        valueType: 'float64',
        value: String(cursor.dataView.getFloat64(pos, true)),
        truncated: false,
      };
    }
    default:
      return {
        kind: 'malformed',
        reason: `tipo de metadado GGUF desconhecido: ${tag}`,
      };
  }
}

function readKvEntry(cursor: SliceCursor, limits: GgufMetadataLimits, budget: BudgetBox): KvStep {
  const keyRes = readBoundedGgufString(cursor, limits.maxKeyBytes, budget);
  if (!keyRes.ok) {
    return keyRes.step;
  }
  const tagRes = readU32LeBudget(cursor, budget);
  if (!tagRes.ok) {
    return tagRes.step;
  }
  const value = readGgufValue(cursor, tagRes.value, limits, budget, 0);
  switch (value.kind) {
    case 'parsed':
      return {
        kind: 'entry',
        entry: {
          key: keyRes.text,
          value_type: value.valueType,
          value: value.value,
          truncated: keyRes.truncated || value.truncated,
        },
      };
    case 'budget-exceeded':
      return { kind: 'budget-exceeded' };
    case 'prefix-exhausted':
      return { kind: 'prefix-exhausted' };
    case 'malformed':
      return { kind: 'malformed', reason: value.reason };
  }
}

/**
 * Inspeciona o cabeçalho GGUF e extrai metadados KV limitados a partir de um
 * prefixo em memória. Quando `prefixBytes` corresponde ao arquivo completo
 * dentro do limite de 32 MiB e `sha256Hex` é fornecido, calcula o digest
 * SHA-256 completo via `@arkhe/verify-wasm`.
 */
export function inspectGgufPrefixBytes(
  prefixBytes: Uint8Array,
  totalFileBytes: number,
  sha256Hex?: (bytes: Uint8Array) => string,
  limits: GgufMetadataLimits = DEFAULT_GGUF_METADATA_LIMITS,
): GgufPrefixInspection {
  const safeTotal = Number.isFinite(totalFileBytes)
    ? Math.max(0, Math.floor(totalFileBytes))
    : prefixBytes.byteLength;
  const prefixLen = prefixBytes.byteLength;
  const isPrefixTruncated = prefixLen < safeTotal;
  const fullFileWithinHashCap =
    prefixLen === safeTotal &&
    safeTotal <= MAX_BROWSER_HASH_BYTES &&
    typeof sha256Hex === 'function';

  const inspectionScope: GgufInspectionScope = fullFileWithinHashCap ? 'full_file' : 'prefix_only';
  const digestHex: string | null = fullFileWithinHashCap ? sha256Hex(prefixBytes) : null;

  const header = parseGgufHeader(prefixBytes);
  const metadataEntries: GgufMetadataEntry[] = [];
  let metadataTruncated = false;
  let metadataError: string | null = null;

  const tensors: GgufTensorInfo[] = [];

  if (header.ok) {
    const declaredKvCount = header.metadata_kv_count ?? 0;
    const cursor = new SliceCursor(prefixBytes.subarray(GGUF_HEADER_LEN), isPrefixTruncated);
    const budget: BudgetBox = {
      remaining: BigInt(Math.max(0, Math.floor(limits.maxMetadataBytes))),
    };

    for (let idx = 0; idx < declaredKvCount; idx += 1) {
      if (metadataEntries.length >= limits.maxEntries) {
        metadataTruncated = true;
        break;
      }
      if (budget.remaining === 0n) {
        metadataTruncated = true;
        break;
      }

      const step = readKvEntry(cursor, limits, budget);
      if (step.kind === 'entry') {
        if (step.entry.truncated) {
          metadataTruncated = true;
        }
        metadataEntries.push(step.entry);
      } else if (step.kind === 'budget-exceeded' || step.kind === 'prefix-exhausted') {
        metadataTruncated = true;
        break;
      } else {
        metadataError = `metadados KV #${idx}: ${step.reason}`;
        break;
      }
    }

    const declaredTensorCount = header.tensor_count ?? 0;
    if (metadataError === null && !metadataTruncated && declaredTensorCount > 0) {
      const maxTensorsToRead = Math.min(declaredTensorCount, MAX_TENSOR_INFO_ENTRIES);
      for (let idx = 0; idx < maxTensorsToRead; idx += 1) {
        if (budget.remaining === 0n) {
          break;
        }
        const tensor = readTensorInfoEntry(cursor, limits, budget);
        if (tensor === null) {
          break;
        }
        tensors.push(tensor);
      }
    }
  }

  return {
    bytes: safeTotal,
    inspection_scope: inspectionScope,
    digest_hex: digestHex,
    header,
    metadata_entries: metadataEntries,
    metadata_truncated: metadataTruncated,
    metadata_error: metadataError,
    ...(tensors.length > 0 ? { tensors } : {}),
  };
}

function readTensorInfoEntry(
  cursor: SliceCursor,
  limits: GgufMetadataLimits,
  budget: BudgetBox,
): GgufTensorInfo | null {
  const nameRes = readBoundedGgufString(cursor, limits.maxKeyBytes, budget);
  if (!nameRes.ok || nameRes.text.trim() === '') {
    return null;
  }

  const nDimsRes = readU32LeBudget(cursor, budget);
  if (!nDimsRes.ok || nDimsRes.value < 1 || nDimsRes.value > MAX_GGML_TENSOR_DIMS) {
    return null;
  }

  const dimensions: number[] = [];
  for (let dimIdx = 0; dimIdx < nDimsRes.value; dimIdx += 1) {
    const dimRes = readU64LeBudget(cursor, budget);
    if (!dimRes.ok || dimRes.value <= 0n || dimRes.value > BigInt(Number.MAX_SAFE_INTEGER)) {
      return null;
    }
    dimensions.push(Number(dimRes.value));
  }

  const typeRes = readU32LeBudget(cursor, budget);
  if (!typeRes.ok) {
    return null;
  }
  const typeSpec = GGML_TYPE_SPECS[typeRes.value];
  if (typeSpec === undefined) {
    return null;
  }

  const offsetRes = readU64LeBudget(cursor, budget);
  if (!offsetRes.ok || offsetRes.value > BigInt(Number.MAX_SAFE_INTEGER)) {
    return null;
  }

  return {
    name: nameRes.text,
    dimensions,
    ggml_type: typeRes.value,
    ggml_type_name: typeSpec.name,
    offset: Number(offsetRes.value),
  };
}

function findMetadataValue(
  entries: readonly GgufMetadataEntry[] | undefined,
  key: string,
): string | null {
  if (!entries || entries.length === 0) return null;
  const found = entries.find((entry) => entry.key === key);
  if (!found) return null;
  const trimmed = found.value.trim();
  return trimmed !== '' ? trimmed : null;
}

function parsePositiveInteger(raw: string | null): number | null {
  if (raw === null) return null;
  if (!/^\d+$/.test(raw)) return null;
  const parsed = Number(raw);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : null;
}

function parseSizeLabelToParameters(raw: string | null): number | null {
  if (raw === null) return null;
  const match = raw.match(/^(\d+(?:\.\d+)?)\s*([KMBT])$/i);
  if (!match) return null;
  const base = Number(match[1]);
  if (!Number.isFinite(base) || base <= 0) return null;
  const suffix = match[2]?.toUpperCase();
  const multiplier =
    suffix === 'K' ? 1e3 : suffix === 'M' ? 1e6 : suffix === 'B' ? 1e9 : suffix === 'T' ? 1e12 : 1;
  return Math.round(base * multiplier);
}

function extractContextLength(entries: readonly GgufMetadataEntry[] | undefined): number | null {
  if (!entries || entries.length === 0) return null;
  const arch = findMetadataValue(entries, 'general.architecture');
  if (arch !== null) {
    const exact = parsePositiveInteger(findMetadataValue(entries, `${arch}.context_length`));
    if (exact !== null) return exact;
  }
  const fallback = entries.find((entry) => entry.key.endsWith('.context_length'));
  return parsePositiveInteger(fallback ? fallback.value.trim() : null);
}

function estimateTensorWeightBytes(
  elements: number,
  ggmlType: number,
): { bytes: number; known: boolean } {
  const spec = GGML_TYPE_SPECS[ggmlType];
  if (spec === undefined) {
    return { bytes: 0, known: false };
  }
  if (elements <= 0) {
    return { bytes: 0, known: true };
  }
  const blocks = Math.ceil(elements / spec.blockSize);
  return { bytes: blocks * spec.typeSize, known: true };
}

/**
 * Calcula um resumo agregado de quantização, contagem de parâmetros e estimativa de
 * memória dos pesos a partir de uma inspeção GGUF já parseada.
 *
 * Respeita disciplina epistêmica `τ`: nunca fabrica contagem de parâmetros ausente e
 * marca `isPartialEstimate = true` sempre que o arquivo foi lido apenas por prefixo,
 * os metadados foram truncados ou a tabela de tensores está incompleta/ausente.
 */
export function summarizeGgufQuantization(parsed: GgufQuantizationInput): GgufQuantizationSummary {
  const declaredTensorCount = parsed.header.tensor_count;
  const entries = parsed.metadata_entries;
  const modelName = findMetadataValue(entries, 'general.name');
  const contextLength = extractContextLength(entries);

  if (!parsed.header.ok) {
    return {
      dominantQuantization: null,
      typeBreakdown: [],
      totalParameters: null,
      estimatedWeightsBytes: null,
      isPartialEstimate: true,
      contextLength,
      modelName,
      inspectedTensorCount: 0,
      declaredTensorCount,
    };
  }

  const rawFileType = parsePositiveInteger(findMetadataValue(entries, 'general.file_type'));
  const fileTypeLabel =
    rawFileType !== null
      ? (GGUF_FILE_TYPE_LABELS[rawFileType] ?? `FTYPE_${rawFileType}`)
      : findMetadataValue(entries, 'general.file_type') === '0'
        ? GGUF_FILE_TYPE_LABELS[0]
        : null;

  const isPrefixScope =
    parsed.inspection_scope === 'prefix_only' ||
    parsed.metadata_truncated === true ||
    (Number.isFinite(parsed.bytes) &&
      parsed.bytes > 0 &&
      parsed.header.available_bytes < parsed.bytes);

  const tensors = parsed.tensors ?? [];
  if (tensors.length > 0) {
    const grouped = new Map<
      string,
      { tensorCount: number; parameterCount: number; estimatedBytes: number }
    >();
    let totalParameters = 0;
    let estimatedWeightsBytes = 0;
    let hasUnknownTensorType = false;

    for (const tensor of tensors) {
      const elements =
        tensor.dimensions.length > 0
          ? tensor.dimensions.reduce((acc, dim) => acc * Math.max(dim, 0), 1)
          : 0;
      const spec = GGML_TYPE_SPECS[tensor.ggml_type];
      const typeLabel =
        spec?.name ??
        (tensor.ggml_type_name.trim() !== ''
          ? tensor.ggml_type_name.trim()
          : `GGML_${tensor.ggml_type}`);
      const est = estimateTensorWeightBytes(elements, tensor.ggml_type);
      if (!est.known) {
        hasUnknownTensorType = true;
      }

      totalParameters += elements;
      estimatedWeightsBytes += est.bytes;

      const bucket = grouped.get(typeLabel);
      if (bucket) {
        bucket.tensorCount += 1;
        bucket.parameterCount += elements;
        bucket.estimatedBytes += est.bytes;
      } else {
        grouped.set(typeLabel, {
          tensorCount: 1,
          parameterCount: elements,
          estimatedBytes: est.bytes,
        });
      }
    }

    const typeBreakdown: GgufQuantizationTypeBreakdown[] = Array.from(grouped.entries())
      .map(([type, stats]) => ({
        type,
        tensorCount: stats.tensorCount,
        parameterCount: stats.parameterCount,
        estimatedBytes: stats.estimatedBytes,
        share:
          totalParameters > 0
            ? stats.parameterCount / totalParameters
            : stats.tensorCount / tensors.length,
      }))
      .sort(
        (a, b) =>
          b.parameterCount - a.parameterCount ||
          b.estimatedBytes - a.estimatedBytes ||
          a.type.localeCompare(b.type),
      );

    const dominantQuantization = fileTypeLabel ?? typeBreakdown[0]?.type ?? null;
    const missingDeclaredTensors =
      declaredTensorCount !== null && tensors.length < declaredTensorCount;

    return {
      dominantQuantization,
      typeBreakdown,
      totalParameters,
      estimatedWeightsBytes,
      isPartialEstimate: isPrefixScope || missingDeclaredTensors || hasUnknownTensorType,
      contextLength,
      modelName,
      inspectedTensorCount: tensors.length,
      declaredTensorCount,
    };
  }

  // Sem tabela de tensores parseada: derivar de metadados KV e tamanho total do arquivo
  // com sinalização explícita de estimativa parcial (`τ`).
  const declaredParameters =
    parsePositiveInteger(findMetadataValue(entries, 'general.parameter_count')) ??
    parseSizeLabelToParameters(findMetadataValue(entries, 'general.size_label'));
  const estimatedWeightsBytes =
    Number.isFinite(parsed.bytes) && parsed.bytes > 0 ? Math.floor(parsed.bytes) : null;
  const typeBreakdown: GgufQuantizationTypeBreakdown[] =
    fileTypeLabel !== null
      ? [
          {
            type: fileTypeLabel,
            tensorCount: declaredTensorCount ?? 0,
            parameterCount: declaredParameters ?? 0,
            estimatedBytes: estimatedWeightsBytes ?? 0,
            share: 1,
          },
        ]
      : [];

  const isPartialEstimate =
    isPrefixScope || declaredTensorCount === null || declaredTensorCount > 0;

  return {
    dominantQuantization: fileTypeLabel,
    typeBreakdown,
    totalParameters: declaredParameters,
    estimatedWeightsBytes,
    isPartialEstimate,
    contextLength,
    modelName,
    inspectedTensorCount: 0,
    declaredTensorCount,
  };
}
