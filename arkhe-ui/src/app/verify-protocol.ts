/**
 * Contrato partilhado entre `verify-adapter.ts` (thread principal) e
 * `verify-worker.ts` (Web Worker dedicado).
 *
 * Não importa `arkhe-verify-wasm`: existe apenas para evitar importações
 * circulares entre o adaptador e o worker, mantendo os parsers e os tipos
 * de mensagens sincronizados entre ambos os lados da fronteira `postMessage`.
 */

/** Tempo padrão (15 s) de parede por verificação isolada, alinhado a REQ-VER-05. */
export const DEFAULT_EPHEMERAL_TIMEOUT_MS = 15_000;

/** O relatório que `verify_attestation` devolve, já interpretado. */
export interface AttestationReport {
  suite?: 'v1-classic' | 'v2-pqc' | string;
  ok: boolean;
  sha256: boolean;
  signature: boolean;
  inclusion: boolean;
  quorum: boolean;
  consistency?: boolean | null;
  set?: boolean | null;
  error: string | null;
}

/** O relatório que `validate_trust_root` devolve, já interpretado. */
export interface TrustRootValidation {
  ok: boolean;
  keyCount: number;
  fingerprints: string[];
  error: string | null;
}

/** Um passo individual dentro de uma fase de verificação `.ovb`. */
export interface OvbCheckReport {
  id: string;
  label: string;
  ok: boolean;
  detail: string | null;
  code?: string | null;
  params?: Record<string, string> | null;
}

/** Chaves estáveis das 10 fases canónicas de verificação `.ovb`. */
export type OvbPhaseKey =
  | 'zip_parse'
  | 'manifest_cbor'
  | 'mldsa65_signature'
  | 'bundle_id'
  | 'file_integrity'
  | 'wasm_digest'
  | 'execution_policy'
  | 'afir_receipts'
  | 'mmr_consistency'
  | 'final_verdict';

/** Categoria de falha derivada no cliente a partir da primeira fase falhada. */
export type OvbFailureKind = 'invalid_format' | 'policy_failure' | 'tampering';

/** Uma das 10 fases de verificação de um pacote `.ovb`. */
export interface OvbPhaseReport {
  number: number;
  key: string;
  label: string;
  ok: boolean;
  passedChecks: number;
  totalChecks: number;
  checks: OvbCheckReport[];
  error: string | null;
  code?: string | null;
  params?: Record<string, string> | null;
}

/** Resumo de um recibo AFiR individual dentro do pacote `.ovb`. */
export interface OvbReceiptSummary {
  index: number;
  path: string;
  receiptId: string;
  blake3Hex: string;
  expectedBlake3Hex: string | null;
  ok: boolean;
  error: string | null;
  code?: string | null;
  params?: Record<string, string> | null;
}

/** Metadados criptográficos extraídos do pacote `.ovb`. */
export interface OvbMetadata {
  formatVersion: number | null;
  bundleId: string | null;
  algorithm: string | null;
  mmrRoot: string | null;
  computedMmrRoot: string | null;
  wasmDigest: string | null;
  policyDigest: string | null;
  signerPublicKey?: string | null;
  signerKeyFingerprint?: string | null;
  receiptCount: number;
  archiveBytes: number;
}

/** Categoria semântica do veredito de verificação de um pacote `.ovb`. */
export type OvbVerdictKind =
  | 'verified'
  | 'invalid_format'
  | 'integrity_violation'
  | 'policy_violation'
  | 'untrusted_signer';

/** Relatório estruturado completo de `verify_ovb_bundle_with_trust_root` e `verify_ovb_bundle_with_locale`. */
export interface OvbVerificationReport {
  ok: boolean;
  verdictKind: OvbVerdictKind;
  passedPhases: number;
  totalPhases: number;
  passedChecks: number;
  totalChecks: number;
  phases: OvbPhaseReport[];
  metadata: OvbMetadata;
  receipts: OvbReceiptSummary[];
  error: string | null;
  code?: string | null;
  params?: Record<string, string> | null;
  /** BCP-47 locale used by WASM to localize check labels and diagnostics. */
  locale?: string;
}

/** Entrada binária aceita pelo protocolo de verificação `.ovb` (bytes ou Blob imutável). */
export type OvbBundleInput = Uint8Array | Blob;

/** Escopo da inspeção GGUF realizada sobre o arquivo ou prefixo. */
export type GgufInspectionScope = 'full_file' | 'prefix_only';

/** Cabeçalho GGUF v2/v3 de 24 bytes — espelho de `arkhe_verify_wasm::GgufHeaderReport`. */
export interface GgufHeaderReport {
  ok: boolean;
  magic_ok: boolean;
  available_bytes: number;
  version: number | null;
  tensor_count: number | null;
  metadata_kv_count: number | null;
  error: string | null;
}

/** Entrada de metadados KV GGUF — espelho de `arkhe_verify_wasm::GgufMetadataEntry`. */
export interface GgufMetadataEntry {
  key: string;
  value_type: string;
  value: string;
  truncated: boolean;
}

/** Modo de vinculação GGUF (`full_payload` ≤ 256 MiB ou `streaming_digest` > 256 MiB). */
export type GgufBindingMode = 'full_payload' | 'streaming_digest';

/** Relatório de digest SHA-256 de vinculação — espelho de `arkhe_verify_wasm::GgufSha256Report`. */
export interface GgufSha256Report {
  ok: boolean;
  expected_hex: string;
  computed_hex: string;
  error: string | null;
}

/** Descritor de tensor GGUF extraído do cabeçalho/prefixo. */
export interface GgufTensorInfo {
  name: string;
  dimensions: number[];
  ggml_type: number;
  ggml_type_name: string;
  offset: number;
}

/** Relatório devolvido pela inspeção limitada de prefixo GGUF. */
export interface GgufPrefixInspection {
  bytes: number;
  inspection_scope: GgufInspectionScope;
  digest_hex: string | null;
  header: GgufHeaderReport;
  metadata_entries: GgufMetadataEntry[];
  metadata_truncated: boolean;
  metadata_error: string | null;
  /** Descritores de tensores lidos do prefixo quando disponíveis após a seção KV. */
  tensors?: GgufTensorInfo[];
}

/** Resultado da inspeção GGUF em streaming via WASM. */
export interface GgufStreamInspection {
  bytes: number;
  digest_hex: string;
  header: GgufHeaderReport;
  metadata_entries: GgufMetadataEntry[];
  metadata_truncated: boolean;
  metadata_error: string | null;
}

/** Relatório completo de verificação de atestação contra um modelo GGUF. */
export interface GgufAttestationReport {
  ok: boolean;
  header: GgufHeaderReport;
  model_digest_hex: string;
  declared_payload_digest_hex: string | null;
  link: GgufSha256Report | null;
  payload_is_model: boolean;
  binding_mode?: GgufBindingMode;
  attestation: AttestationReport;
  error: string | null;
}

/** Tamanho padrão de bloco para streaming de modelos GGUF (4 MiB). */
export const GGUF_STREAM_CHUNK_BYTES = 4 * 1024 * 1024;

/** Progresso emitido a cada bloco de 4 MiB processado no Web Worker de streaming GGUF. */
export interface GgufStreamProgress {
  bytesProcessed: number;
  totalBytes: number;
  percent: number;
}
/** Mensagens enviadas da thread principal para o worker de verificação. */
export type VerifyWorkerRequest =
  | { type: 'init' }
  | {
      type: 'verify';
      id: number;
      attestationJson: string;
      trustRootJson: string;
    }
  | {
      type: 'verify-ovb';
      id: number;
      bundleBytes: OvbBundleInput;
      trustRootJson?: string;
      locale?: string;
    }
  | {
      type: 'tamper-ovb';
      id: number;
      bundleBytes: OvbBundleInput;
      receiptIndex: number;
    }
  | {
      type: 'validate-trust-root';
      id: number;
      trustRootJson: string;
    }
  | {
      type: 'gguf-stream-start';
      id: number;
      totalBytes: number;
    }
  | {
      type: 'gguf-stream-chunk';
      id: number;
      chunk: Uint8Array;
    }
  | {
      type: 'gguf-stream-finish';
      id: number;
    }
  | {
      type: 'gguf-stream-cancel';
      id: number;
    }
  | {
      type: 'verify-gguf-attestation';
      id: number;
      headerJson: string;
      modelDigestHex: string;
      modelBytes: number;
      attestationJson: string;
      trustRootJson: string;
    }
  | {
      type: 'inspect-gguf-prefix';
      id: number;
      prefixBytes: Uint8Array;
      totalFileBytes: number;
      fullFileInput?: OvbBundleInput;
    };

/** Mensagens devolvidas pelo worker de verificação para a thread principal. */
export type VerifyWorkerResponse =
  | { type: 'ready' }
  | { type: 'init-error'; message: string }
  | { type: 'result'; id: number; report: AttestationReport }
  | { type: 'ovb-result'; id: number; report: OvbVerificationReport }
  | { type: 'tamper-result'; id: number; bundleBytes: Uint8Array }
  | { type: 'trust-root-result'; id: number; validation: TrustRootValidation }
  | { type: 'gguf-stream-ack'; id: number; bytesProcessed: number; totalBytes: number }
  | { type: 'gguf-stream-result'; id: number; inspection: GgufStreamInspection }
  | { type: 'gguf-stream-cancelled'; id: number }
  | { type: 'gguf-attestation-result'; id: number; report: GgufAttestationReport }
  | { type: 'gguf-prefix-result'; id: number; inspection: GgufPrefixInspection }
  | { type: 'error'; id: number; message: string };

/**
 * Interpreta o relatório JSON de `verify_attestation`.
 */
export function parseReport(reportJson: string): AttestationReport {
  const value = JSON.parse(reportJson) as Partial<Record<keyof AttestationReport, unknown>>;
  return {
    ...(typeof value.suite === 'string' ? { suite: value.suite } : {}),
    ok: value.ok === true,
    sha256: value.sha256 === true,
    signature: value.signature === true,
    inclusion: value.inclusion === true,
    quorum: value.quorum === true,
    ...('consistency' in value
      ? { consistency: typeof value.consistency === 'boolean' ? value.consistency : null }
      : {}),
    ...('set' in value ? { set: typeof value.set === 'boolean' ? value.set : null } : {}),
    error: typeof value.error === 'string' ? value.error : null,
  };
}

/**
 * Interpreta o relatório JSON de `validate_trust_root`.
 */
export function parseTrustRootValidation(reportJson: string): TrustRootValidation {
  const value = JSON.parse(reportJson) as Record<string, unknown>;
  const fingerprints = Array.isArray(value.fingerprints)
    ? value.fingerprints.filter((item): item is string => typeof item === 'string')
    : [];
  return {
    ok: value.ok === true,
    keyCount: typeof value.key_count === 'number' ? value.key_count : 0,
    fingerprints,
    error: typeof value.error === 'string' ? value.error : null,
  };
}

/**
 * Interpreta o relatório JSON de `inspect_gguf_prefix`.
 */
export function parseGgufPrefixInspection(reportJson: string): GgufPrefixInspection {
  const raw = JSON.parse(reportJson) as Record<string, unknown>;
  const rawHeader = (raw.header ?? {}) as Record<string, unknown>;
  const rawEntries = Array.isArray(raw.metadata_entries) ? raw.metadata_entries : [];
  const metadata_entries: GgufMetadataEntry[] = [];
  for (const item of rawEntries) {
    if (typeof item !== 'object' || item === null) continue;
    const rec = item as Record<string, unknown>;
    if (
      typeof rec.key === 'string' &&
      typeof rec.value_type === 'string' &&
      typeof rec.value === 'string' &&
      typeof rec.truncated === 'boolean'
    ) {
      metadata_entries.push({
        key: rec.key,
        value_type: rec.value_type,
        value: rec.value,
        truncated: rec.truncated,
      });
    }
  }

  const scope: GgufInspectionScope =
    raw.inspection_scope === 'full_file' ? 'full_file' : 'prefix_only';

  return {
    bytes: typeof raw.bytes === 'number' && Number.isFinite(raw.bytes) ? raw.bytes : 0,
    inspection_scope: scope,
    digest_hex: typeof raw.digest_hex === 'string' ? raw.digest_hex : null,
    header: {
      ok: rawHeader.ok === true,
      magic_ok: rawHeader.magic_ok === true,
      available_bytes:
        typeof rawHeader.available_bytes === 'number' && Number.isFinite(rawHeader.available_bytes)
          ? rawHeader.available_bytes
          : 0,
      version:
        typeof rawHeader.version === 'number' && Number.isFinite(rawHeader.version)
          ? rawHeader.version
          : null,
      tensor_count:
        typeof rawHeader.tensor_count === 'number' && Number.isFinite(rawHeader.tensor_count)
          ? rawHeader.tensor_count
          : null,
      metadata_kv_count:
        typeof rawHeader.metadata_kv_count === 'number' &&
        Number.isFinite(rawHeader.metadata_kv_count)
          ? rawHeader.metadata_kv_count
          : null,
      error: typeof rawHeader.error === 'string' ? rawHeader.error : null,
    },
    metadata_entries,
    metadata_truncated: raw.metadata_truncated === true,
    metadata_error: typeof raw.metadata_error === 'string' ? raw.metadata_error : null,
  };
}

function parseVerdictKind(rawKind: unknown, ok: boolean, phases: OvbPhaseReport[]): OvbVerdictKind {
  if (
    rawKind === 'verified' ||
    rawKind === 'invalid_format' ||
    rawKind === 'integrity_violation' ||
    rawKind === 'policy_violation' ||
    rawKind === 'untrusted_signer'
  ) {
    return rawKind;
  }

  if (ok) {
    return 'verified';
  }

  const hasFailed = (keys: readonly string[], numbers: readonly number[]) =>
    phases.some((p) => !p.ok && (keys.includes(p.key) || numbers.includes(p.number)));

  if (hasFailed(['zip_parse', 'manifest_cbor'], [1, 2])) {
    return 'invalid_format';
  }
  const phase3 = phases.find((p) => p.key === 'mldsa65_signature' || p.number === 3);
  const phase3TrustFailed = phase3?.checks.some((c) => c.id === '3.6' && !c.ok) ?? false;
  const phase3IntegrityFailed =
    phase3 !== undefined &&
    !phase3.ok &&
    (phase3.checks.length === 0 || phase3.checks.some((c) => c.id !== '3.6' && !c.ok));

  if (
    phase3IntegrityFailed ||
    hasFailed(['bundle_id', 'file_integrity', 'afir_receipts', 'mmr_consistency'], [4, 5, 8, 9])
  ) {
    return 'integrity_violation';
  }
  if (hasFailed(['wasm_digest', 'execution_policy'], [6, 7])) {
    return 'policy_violation';
  }
  if (phase3TrustFailed) {
    return 'untrusted_signer';
  }
  return 'integrity_violation';
}

function parseDiagnosticParams(raw: unknown): Record<string, string> | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return null;
  }
  const entries: [string, string][] = [];
  for (const [key, value] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof value === 'string') {
      entries.push([key, value]);
    } else if (typeof value === 'number' || typeof value === 'boolean') {
      entries.push([key, String(value)]);
    }
  }
  return entries.length > 0 ? Object.fromEntries(entries) : null;
}

/**
 * Interpreta o relatório JSON estruturado de `verify_ovb_bundle_with_trust_root` e `verify_ovb_bundle_with_locale`.
 */
export function parseOvbReport(reportJson: string): OvbVerificationReport {
  const raw = JSON.parse(reportJson) as Record<string, unknown>;

  const rawPhases = Array.isArray(raw.phases) ? raw.phases : [];
  const phases: OvbPhaseReport[] = rawPhases.map((item) => {
    const p = (item ?? {}) as Record<string, unknown>;
    const rawChecks = Array.isArray(p.checks) ? p.checks : [];
    const checks: OvbCheckReport[] = rawChecks.map((cItem) => {
      const c = (cItem ?? {}) as Record<string, unknown>;
      const code = typeof c.code === 'string' && c.code.length > 0 ? c.code : null;
      const params = parseDiagnosticParams(c.params);
      return {
        id: typeof c.id === 'string' ? c.id : '',
        label: typeof c.label === 'string' ? c.label : '',
        ok: c.ok === true,
        detail: typeof c.detail === 'string' ? c.detail : null,
        ...(code !== null ? { code } : {}),
        ...(params !== null ? { params } : {}),
      };
    });
    const phaseCode = typeof p.code === 'string' && p.code.length > 0 ? p.code : null;
    const phaseParams = parseDiagnosticParams(p.params);
    return {
      number: typeof p.number === 'number' ? p.number : 0,
      key: typeof p.key === 'string' ? p.key : '',
      label: typeof p.label === 'string' ? p.label : '',
      ok: p.ok === true,
      passedChecks: typeof p.passed_checks === 'number' ? p.passed_checks : 0,
      totalChecks: typeof p.total_checks === 'number' ? p.total_checks : 0,
      checks,
      error: typeof p.error === 'string' ? p.error : null,
      ...(phaseCode !== null ? { code: phaseCode } : {}),
      ...(phaseParams !== null ? { params: phaseParams } : {}),
    };
  });

  const rawReceipts = Array.isArray(raw.receipts) ? raw.receipts : [];
  const receipts: OvbReceiptSummary[] = rawReceipts.map((item) => {
    const r = (item ?? {}) as Record<string, unknown>;
    const receiptCode = typeof r.code === 'string' && r.code.length > 0 ? r.code : null;
    const receiptParams = parseDiagnosticParams(r.params);
    return {
      index: typeof r.index === 'number' ? r.index : 0,
      path: typeof r.path === 'string' ? r.path : '',
      receiptId: typeof r.receipt_id === 'string' ? r.receipt_id : '',
      blake3Hex: typeof r.blake3_hex === 'string' ? r.blake3_hex : '',
      expectedBlake3Hex: typeof r.expected_blake3_hex === 'string' ? r.expected_blake3_hex : null,
      ok: r.ok === true,
      error: typeof r.error === 'string' ? r.error : null,
      ...(receiptCode !== null ? { code: receiptCode } : {}),
      ...(receiptParams !== null ? { params: receiptParams } : {}),
    };
  });

  const rawMeta = (raw.metadata ?? {}) as Record<string, unknown>;
  const metadata: OvbMetadata = {
    formatVersion: typeof rawMeta.format_version === 'number' ? rawMeta.format_version : null,
    bundleId: typeof rawMeta.bundle_id === 'string' ? rawMeta.bundle_id : null,
    algorithm: typeof rawMeta.algorithm === 'string' ? rawMeta.algorithm : null,
    mmrRoot: typeof rawMeta.mmr_root === 'string' ? rawMeta.mmr_root : null,
    computedMmrRoot:
      typeof rawMeta.computed_mmr_root === 'string' ? rawMeta.computed_mmr_root : null,
    wasmDigest: typeof rawMeta.wasm_digest === 'string' ? rawMeta.wasm_digest : null,
    policyDigest: typeof rawMeta.policy_digest === 'string' ? rawMeta.policy_digest : null,
    ...('signer_public_key' in rawMeta
      ? {
          signerPublicKey:
            typeof rawMeta.signer_public_key === 'string' ? rawMeta.signer_public_key : null,
        }
      : {}),
    ...('signer_key_fingerprint' in rawMeta
      ? {
          signerKeyFingerprint:
            typeof rawMeta.signer_key_fingerprint === 'string'
              ? rawMeta.signer_key_fingerprint
              : null,
        }
      : {}),
    receiptCount: typeof rawMeta.receipt_count === 'number' ? rawMeta.receipt_count : 0,
    archiveBytes: typeof rawMeta.archive_bytes === 'number' ? rawMeta.archive_bytes : 0,
  };

  const ok = raw.ok === true;
  const verdictKind = parseVerdictKind(raw.verdict_kind, ok, phases);
  const reportCode = typeof raw.code === 'string' && raw.code.length > 0 ? raw.code : null;
  const reportParams = parseDiagnosticParams(raw.params);

  return {
    ok,
    verdictKind,
    passedPhases: typeof raw.passed_phases === 'number' ? raw.passed_phases : 0,
    totalPhases: typeof raw.total_phases === 'number' ? raw.total_phases : 10,
    passedChecks: typeof raw.passed_checks === 'number' ? raw.passed_checks : 0,
    totalChecks: typeof raw.total_checks === 'number' ? raw.total_checks : 0,
    phases,
    metadata,
    receipts,
    error: typeof raw.error === 'string' ? raw.error : null,
    ...(reportCode !== null ? { code: reportCode } : {}),
    ...(reportParams !== null ? { params: reportParams } : {}),
    ...(typeof raw.locale === 'string' && raw.locale.trim().length > 0
      ? { locale: raw.locale }
      : {}),
  };
}

/**
 * Classifica um relatório `.ovb` falhado a partir da primeira fase que falhou:
 * - `zip_parse` e `manifest_cbor` → `'invalid_format'`
 * - `wasm_digest` e `execution_policy` → `'policy_failure'`
 * - fases criptográficas e fallback → `'tampering'`
 *
 * Devolve `null` quando `report.ok` é `true`.
 */
export function classifyOvbFailure(report: OvbVerificationReport): OvbFailureKind | null {
  if (report.ok) {
    return null;
  }
  const firstFailed =
    report.phases.find((phase) => !phase.ok && phase.key !== 'final_verdict') ??
    report.phases.find((phase) => !phase.ok);
  switch (firstFailed?.key) {
    case 'zip_parse':
    case 'manifest_cbor':
      return 'invalid_format';
    case 'wasm_digest':
    case 'execution_policy':
      return 'policy_failure';
    default:
      return 'tampering';
  }
}

/** Tempo limite padrão por pedido de verificação no Web Worker (30s, alinhado com REQ-VER-05). */
export const DEFAULT_VERIFY_TIMEOUT_MS = 30_000;

/** Códigos estáveis para falhas de ciclo de vida, tempo limite e cancelamento do worker. */
export type VerifyWorkerErrorCode =
  | 'worker-crash'
  | 'worker-timeout'
  | 'worker-aborted'
  | 'worker-circuit-open'
  | 'worker-disposed';

/** Erro tipado emitido pelo supervisor do Web Worker de verificação WASM. */
export class VerifyWorkerError extends Error {
  readonly code: VerifyWorkerErrorCode;
  readonly timeoutMs?: number;

  constructor(code: VerifyWorkerErrorCode, message: string, options?: { timeoutMs?: number }) {
    super(message);
    this.name = 'VerifyWorkerError';
    this.code = code;
    if (options?.timeoutMs !== undefined) {
      this.timeoutMs = options.timeoutMs;
    }
  }
}

/** Converte um erro arbitrário numa mensagem legível para atravessar `postMessage`. */
export function formatWorkerError(error: unknown): string {
  if (error instanceof Error) {
    return error.message || error.name;
  }
  if (typeof error === 'string') {
    return error;
  }
  return String(error);
}

/**
 * Extrai o `ArrayBuffer` subjacente para transferência zero-copy via `postMessage`
 * apenas quando o `Uint8Array` representa uma vista completa, não vazia e não partilhada.
 */
export function extractTransferableBuffers(bytes: Uint8Array): Transferable[] {
  if (
    bytes.byteLength > 0 &&
    bytes.byteOffset === 0 &&
    bytes.buffer instanceof ArrayBuffer &&
    bytes.byteLength === bytes.buffer.byteLength
  ) {
    return [bytes.buffer];
  }
  return [];
}

/**
 * Normaliza uma entrada `.ovb` (`Uint8Array | Blob`) para `Uint8Array`.
 * Usado dentro do Web Worker para ler `Blob` fora da thread principal e em mocks de teste.
 */
export async function readOvbBundleBytes(input: OvbBundleInput): Promise<Uint8Array> {
  if (input instanceof Uint8Array) {
    return input;
  }
  if (typeof input.arrayBuffer === 'function') {
    return new Uint8Array(await input.arrayBuffer());
  }
  if (typeof Response !== 'undefined') {
    return new Uint8Array(await new Response(input).arrayBuffer());
  }
  if (typeof FileReader !== 'undefined') {
    return await new Promise<Uint8Array>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        if (reader.result instanceof ArrayBuffer) {
          resolve(new Uint8Array(reader.result));
        } else {
          reject(new Error('Falha ao ler Blob como ArrayBuffer.'));
        }
      };
      reader.onerror = () => reject(reader.error ?? new Error('Falha ao ler Blob.'));
      reader.readAsArrayBuffer(input);
    });
  }
  throw new Error('Ambiente sem suporte para leitura de Blob em bytes.');
}

function parseGgufHeaderStrict(value: unknown): GgufHeaderReport {
  const raw = (value && typeof value === 'object' ? value : {}) as Record<string, unknown>;
  return {
    ok: raw.ok === true,
    magic_ok: raw.magic_ok === true,
    available_bytes:
      typeof raw.available_bytes === 'number' && Number.isFinite(raw.available_bytes)
        ? raw.available_bytes
        : 0,
    version: typeof raw.version === 'number' && Number.isFinite(raw.version) ? raw.version : null,
    tensor_count:
      typeof raw.tensor_count === 'number' && Number.isFinite(raw.tensor_count)
        ? raw.tensor_count
        : null,
    metadata_kv_count:
      typeof raw.metadata_kv_count === 'number' && Number.isFinite(raw.metadata_kv_count)
        ? raw.metadata_kv_count
        : null,
    error: typeof raw.error === 'string' ? raw.error : null,
  };
}

/**
 * Interpreta o relatório JSON devolvido por `GgufStreamInspector.finalize_json()`.
 */
export function parseGgufStreamInspection(reportJson: string): GgufStreamInspection {
  const raw = JSON.parse(reportJson) as Record<string, unknown>;
  const rawEntries = Array.isArray(raw.metadata_entries) ? raw.metadata_entries : [];
  const metadataEntries: GgufMetadataEntry[] = [];
  for (const item of rawEntries) {
    if (item && typeof item === 'object') {
      const entry = item as Record<string, unknown>;
      if (
        typeof entry.key === 'string' &&
        typeof entry.value_type === 'string' &&
        typeof entry.value === 'string'
      ) {
        metadataEntries.push({
          key: entry.key,
          value_type: entry.value_type,
          value: entry.value,
          truncated: entry.truncated === true,
        });
      }
    }
  }
  return {
    bytes: typeof raw.bytes === 'number' && Number.isFinite(raw.bytes) ? raw.bytes : 0,
    digest_hex: typeof raw.digest_hex === 'string' ? raw.digest_hex : '',
    header: parseGgufHeaderStrict(raw.header),
    metadata_entries: metadataEntries,
    metadata_truncated: raw.metadata_truncated === true,
    metadata_error: typeof raw.metadata_error === 'string' ? raw.metadata_error : null,
  };
}

/**
 * Interpreta o relatório JSON devolvido por `verify_gguf_attestation_digest`.
 */
export function parseGgufAttestationReport(reportJson: string): GgufAttestationReport {
  const raw = JSON.parse(reportJson) as Record<string, unknown>;
  const rawLink =
    raw.link && typeof raw.link === 'object' ? (raw.link as Record<string, unknown>) : null;
  const link: GgufSha256Report | null = rawLink
    ? {
        ok: rawLink.ok === true,
        expected_hex: typeof rawLink.expected_hex === 'string' ? rawLink.expected_hex : '',
        computed_hex: typeof rawLink.computed_hex === 'string' ? rawLink.computed_hex : '',
        error: typeof rawLink.error === 'string' ? rawLink.error : null,
      }
    : null;

  const rawAttestation =
    raw.attestation && typeof raw.attestation === 'object'
      ? (raw.attestation as Record<string, unknown>)
      : {};
  const attestation: AttestationReport = {
    ...(typeof rawAttestation.suite === 'string' ? { suite: rawAttestation.suite } : {}),
    ok: rawAttestation.ok === true,
    sha256: rawAttestation.sha256 === true,
    signature: rawAttestation.signature === true,
    inclusion: rawAttestation.inclusion === true,
    quorum: rawAttestation.quorum === true,
    ...('consistency' in rawAttestation
      ? {
          consistency:
            typeof rawAttestation.consistency === 'boolean' ? rawAttestation.consistency : null,
        }
      : {}),
    ...('set' in rawAttestation
      ? { set: typeof rawAttestation.set === 'boolean' ? rawAttestation.set : null }
      : {}),
    error: typeof rawAttestation.error === 'string' ? rawAttestation.error : null,
  };

  const bindingMode: GgufBindingMode | undefined =
    raw.binding_mode === 'full_payload' || raw.binding_mode === 'streaming_digest'
      ? raw.binding_mode
      : undefined;

  return {
    ok: raw.ok === true,
    header: parseGgufHeaderStrict(raw.header),
    model_digest_hex: typeof raw.model_digest_hex === 'string' ? raw.model_digest_hex : '',
    declared_payload_digest_hex:
      typeof raw.declared_payload_digest_hex === 'string' ? raw.declared_payload_digest_hex : null,
    link,
    payload_is_model: raw.payload_is_model === true,
    ...(bindingMode !== undefined ? { binding_mode: bindingMode } : {}),
    attestation,
    error: typeof raw.error === 'string' ? raw.error : null,
  };
}
