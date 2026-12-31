import type { Tau } from '@arkhe/ui';
import { isPlaceholderSha256Digest } from '../cockpit/epistemic-tau';

/**
 * Tolerância numérica padrão usada para comparar deltas de métricas entre a
 * rodada local e um pacote de replicação independente de terceiros.
 */
export const DEFAULT_REPLICATION_METRIC_TOLERANCE = 1e-6;

/**
 * Limite máximo em bytes (2 MiB) permitido para leitura de um arquivo JSON de
 * pacote de replicação independente antes de invocar `file.text()`.
 */
export const MAX_REPLICATION_BUNDLE_BYTES = 2 * 1024 * 1024;

const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

export type ReplicationDiffStatus = 'REPLICATED' | 'DRIFT_DETECTED' | 'INVALID_BUNDLE';

export type ReplicationIntegrityField = 'manifestHash' | 'seed' | 'modelSha256';

export type ReplicationMetricTolerance = Readonly<Record<string, number>>;

export interface ReplicationRunReference {
  readonly manifestHash: string;
  readonly seed: number | string;
  readonly modelSha256: string;
  readonly metrics: Readonly<Record<string, number>>;
}

export interface ReplicationBundleInput {
  readonly schemaVersion?: string;
  readonly sourceLabel?: string;
  readonly manifestHash: string;
  readonly seed: number | string;
  readonly modelSha256: string;
  readonly metrics: Readonly<Record<string, number>>;
  readonly metricTolerances?: ReplicationMetricTolerance;
}

export interface ReplicationFieldComparison {
  readonly field: ReplicationIntegrityField;
  readonly localValue: string;
  readonly externalValue: string;
  readonly matched: boolean;
}

export interface ReplicationMetricDelta {
  readonly key: string;
  readonly localValue: number | null;
  readonly externalValue: number | null;
  readonly delta: number | null;
  readonly tolerance: number;
  readonly withinTolerance: boolean;
}

export interface ReplicationDiffVerdict {
  readonly status: ReplicationDiffStatus;
  readonly tau: Tau;
  readonly degraded: boolean;
  readonly sourceLabel: string | null;
  readonly integrityChecks: readonly ReplicationFieldComparison[];
  readonly metricDeltas: readonly ReplicationMetricDelta[];
  readonly reasons: readonly string[];
  readonly defaultTolerance: number;
}

export interface ReplicationDiffProps {
  readonly localRun: ReplicationRunReference;
  readonly bundle: ReplicationBundleInput | null;
  readonly verdict: ReplicationDiffVerdict | null;
  readonly defaultTolerance?: number;
  readonly onImportBundle: (rawJson: string, sourceName?: string) => void;
  readonly onClearBundle?: () => void;
}

export interface ReplicationDiffOptions {
  readonly defaultTolerance?: number;
  readonly metricTolerances?: ReplicationMetricTolerance;
  readonly sourceName?: string;
}

export type ParseReplicationBundleResult =
  | { readonly ok: true; readonly bundle: ReplicationBundleInput }
  | { readonly ok: false; readonly error: string };

export type ReplicationBundleReadErrorCode = 'EMPTY_FILE' | 'FILE_TOO_LARGE' | 'READ_FAILED';

export type ReadReplicationBundleFileResult =
  | {
      readonly ok: true;
      readonly rawJson: string;
      readonly sourceName: string;
    }
  | {
      readonly ok: false;
      readonly code: ReplicationBundleReadErrorCode;
      readonly error: string;
      readonly sourceName: string;
    };

export interface LocalGgufInspectionLike {
  readonly digest_hex: string;
  readonly bytes: number;
  readonly header: {
    readonly version: number | null;
    readonly tensor_count: number | null;
    readonly metadata_kv_count: number | null;
  };
  readonly metadata_entries?: ReadonlyArray<{
    readonly key: string;
    readonly value: string;
  }>;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function normalizeHash(value: string): string {
  return value.trim().toLowerCase();
}

function normalizeSeed(value: number | string): string {
  return typeof value === 'number' ? String(value) : value.trim();
}

function resolveTolerance(value: number | undefined): number {
  if (typeof value === 'number' && Number.isFinite(value) && value >= 0) {
    return value;
  }
  return DEFAULT_REPLICATION_METRIC_TOLERANCE;
}

function resolveMaxBundleBytes(maxBytes: number | undefined): number {
  if (typeof maxBytes === 'number' && Number.isFinite(maxBytes) && maxBytes > 0) {
    return maxBytes;
  }
  return MAX_REPLICATION_BUNDLE_BYTES;
}

function readBlobWithFileReader(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(typeof reader.result === 'string' ? reader.result : '');
    reader.onerror = () => reject(reader.error ?? new Error('Falha ao ler o arquivo JSON.'));
    reader.readAsText(file);
  });
}

/**
 * Lê um arquivo JSON local de pacote de replicação independente com validação
 * fail-closed de tamanho antes de invocar `file.text()` e propagação explícita
 * de falhas de leitura.
 */
export async function readReplicationBundleFile(
  file: File,
  maxBytes: number = MAX_REPLICATION_BUNDLE_BYTES,
): Promise<ReadReplicationBundleFileResult> {
  const sourceName = file.name;
  const limit = resolveMaxBundleBytes(maxBytes);

  if (!Number.isFinite(file.size) || file.size <= 0) {
    return {
      ok: false,
      code: 'EMPTY_FILE',
      sourceName,
      error: `O arquivo "${sourceName}" está vazio (0 bytes) e não pode ser lido como pacote de replicação.`,
    };
  }

  if (file.size > limit) {
    const limitMiB = (limit / (1024 * 1024)).toLocaleString('pt-BR', {
      maximumFractionDigits: 2,
    });
    return {
      ok: false,
      code: 'FILE_TOO_LARGE',
      sourceName,
      error: `O arquivo "${sourceName}" excede o limite de ${limitMiB} MiB (${file.size} bytes) para pacotes de replicação.`,
    };
  }

  try {
    const rawJson =
      typeof file.text === 'function' ? await file.text() : await readBlobWithFileReader(file);
    return {
      ok: true,
      rawJson,
      sourceName,
    };
  } catch (err) {
    const detail =
      err instanceof Error && err.message.trim() !== '' ? ` (${err.message.trim()})` : '';
    return {
      ok: false,
      code: 'READ_FAILED',
      sourceName,
      error: `Falha ao ler o arquivo "${sourceName}"${detail}.`,
    };
  }
}

function validateBundleObject(
  raw: unknown,
  fallbackSourceLabel?: string,
): ParseReplicationBundleResult {
  if (!isPlainRecord(raw)) {
    return {
      ok: false,
      error: 'O pacote de replicação deve ser um objeto JSON válido.',
    };
  }

  const rawManifestHash = raw.manifestHash;
  if (typeof rawManifestHash !== 'string' || rawManifestHash.trim() === '') {
    return {
      ok: false,
      error: 'Campo obrigatório "manifestHash" ausente ou vazio no pacote de replicação.',
    };
  }
  if (isPlaceholderSha256Digest(rawManifestHash.trim())) {
    return {
      ok: false,
      error:
        'Campo obrigatório "manifestHash" contém digest SHA-256 placeholder trivial (64 dígitos hexadecimais idênticos); rejeitado em modo fail-closed.',
    };
  }

  const rawSeed = raw.seed;
  const seedValid =
    (typeof rawSeed === 'number' && Number.isFinite(rawSeed)) ||
    (typeof rawSeed === 'string' && rawSeed.trim() !== '');
  if (!seedValid) {
    return {
      ok: false,
      error: 'Campo obrigatório "seed" ausente ou inválido no pacote de replicação.',
    };
  }

  const rawModelSha256 = raw.modelSha256;
  if (typeof rawModelSha256 !== 'string' || !SHA256_HEX_RE.test(rawModelSha256.trim())) {
    return {
      ok: false,
      error:
        'Campo obrigatório "modelSha256" deve conter um resumo SHA-256 hexadecimal de 64 caracteres.',
    };
  }
  if (isPlaceholderSha256Digest(rawModelSha256.trim())) {
    return {
      ok: false,
      error:
        'Campo obrigatório "modelSha256" contém digest SHA-256 placeholder trivial (64 dígitos hexadecimais idênticos); rejeitado em modo fail-closed.',
    };
  }

  const rawMetrics = raw.metrics;
  if (!isPlainRecord(rawMetrics)) {
    return {
      ok: false,
      error: 'Campo obrigatório "metrics" deve ser um objeto com valores numéricos finitos.',
    };
  }

  const metrics: Record<string, number> = {};
  for (const [key, val] of Object.entries(rawMetrics)) {
    if (typeof val !== 'number' || !Number.isFinite(val)) {
      return {
        ok: false,
        error: `Métrica "${key}" possui valor inválido (esperado número finito).`,
      };
    }
    metrics[key] = val;
  }

  let metricTolerances: Record<string, number> | undefined;
  if (raw.metricTolerances !== undefined) {
    if (!isPlainRecord(raw.metricTolerances)) {
      return {
        ok: false,
        error: 'Campo opcional "metricTolerances" deve ser um objeto de tolerâncias numéricas.',
      };
    }
    metricTolerances = {};
    for (const [key, tol] of Object.entries(raw.metricTolerances)) {
      if (typeof tol !== 'number' || !Number.isFinite(tol) || tol < 0) {
        return {
          ok: false,
          error: `Tolerância da métrica "${key}" deve ser um número finito maior ou igual a zero.`,
        };
      }
      metricTolerances[key] = tol;
    }
  }

  const sourceLabel =
    typeof raw.sourceLabel === 'string' && raw.sourceLabel.trim() !== ''
      ? raw.sourceLabel.trim()
      : fallbackSourceLabel?.trim() || undefined;

  const schemaVersion =
    typeof raw.schemaVersion === 'string' && raw.schemaVersion.trim() !== ''
      ? raw.schemaVersion.trim()
      : undefined;

  return {
    ok: true,
    bundle: {
      schemaVersion,
      sourceLabel,
      manifestHash: normalizeHash(rawManifestHash),
      seed: typeof rawSeed === 'number' ? rawSeed : rawSeed.trim(),
      modelSha256: normalizeHash(rawModelSha256),
      metrics,
      metricTolerances,
    },
  };
}

/**
 * Faz parsing fail-closed de um pacote JSON de replicação independente.
 */
export function parseReplicationBundle(
  rawJson: string,
  fallbackSourceLabel?: string,
): ParseReplicationBundleResult {
  if (rawJson.trim() === '') {
    return {
      ok: false,
      error: 'O conteúdo do pacote de replicação está vazio.',
    };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return {
      ok: false,
      error: 'JSON malformado no pacote de replicação independente.',
    };
  }
  return validateBundleObject(parsed, fallbackSourceLabel);
}

/**
 * Deriva a referência determinística da rodada local a partir da inspeção GGUF.
 */
export function buildLocalReplicationRun(
  inspection: LocalGgufInspectionLike,
): ReplicationRunReference {
  const entries = inspection.metadata_entries ?? [];
  const findMetadata = (keys: readonly string[]): string | null => {
    for (const key of keys) {
      const match = entries.find((entry) => entry.key === key);
      if (match && match.value.trim() !== '') {
        return match.value.trim();
      }
    }
    return null;
  };

  const normalizedDigest = normalizeHash(inspection.digest_hex);
  const manifestHash = normalizeHash(
    findMetadata(['arkhe.manifest_hash', 'general.manifest_hash']) ?? normalizedDigest,
  );

  const rawSeed = findMetadata(['arkhe.seed', 'general.seed']);
  let seed: number | string = 0;
  if (rawSeed !== null) {
    const asNumber = Number(rawSeed);
    seed = Number.isFinite(asNumber) && rawSeed !== '' ? asNumber : rawSeed;
  }

  const metrics: Record<string, number> = {
    bytes: inspection.bytes,
  };
  if (inspection.header.tensor_count !== null) {
    metrics.tensor_count = inspection.header.tensor_count;
  }
  if (inspection.header.metadata_kv_count !== null) {
    metrics.metadata_kv_count = inspection.header.metadata_kv_count;
  }
  if (inspection.header.version !== null) {
    metrics.gguf_version = inspection.header.version;
  }

  for (const entry of entries) {
    if (!entry.key.startsWith('arkhe.metric.')) continue;
    const metricKey = entry.key.slice('arkhe.metric.'.length).trim();
    if (metricKey === '') continue;
    const numericValue = Number(entry.value);
    if (Number.isFinite(numericValue)) {
      metrics[metricKey] = numericValue;
    }
  }

  return {
    manifestHash,
    seed,
    modelSha256: normalizedDigest,
    metrics,
  };
}

/**
 * Compara de forma determinística um pacote de replicação externo contra a
 * rodada local, retornando veredito auditável (`REPLICATED`, `DRIFT_DETECTED`
 * ou `INVALID_BUNDLE`) e classificação epistêmica `tau`.
 */
export function compareReplicationBundle(
  localRun: ReplicationRunReference,
  bundleInput: ReplicationBundleInput | string,
  options?: ReplicationDiffOptions,
): ReplicationDiffVerdict {
  const defaultTolerance = resolveTolerance(options?.defaultTolerance);
  const parsed =
    typeof bundleInput === 'string'
      ? parseReplicationBundle(bundleInput, options?.sourceName)
      : validateBundleObject(bundleInput, options?.sourceName);

  if (!parsed.ok) {
    return {
      status: 'INVALID_BUNDLE',
      tau: 'NÃO ENCONTRADO',
      degraded: true,
      sourceLabel: options?.sourceName?.trim() || null,
      integrityChecks: [],
      metricDeltas: [],
      reasons: [parsed.error],
      defaultTolerance,
    };
  }

  const { bundle } = parsed;
  const localManifest = normalizeHash(localRun.manifestHash);
  const localSeed = normalizeSeed(localRun.seed);
  const externalSeed = normalizeSeed(bundle.seed);
  const localSha = normalizeHash(localRun.modelSha256);

  const localPlaceholderReasons: string[] = [];
  if (isPlaceholderSha256Digest(localManifest)) {
    localPlaceholderReasons.push(
      'Referência local "manifestHash" contém digest SHA-256 placeholder trivial (64 dígitos hexadecimais idênticos); rejeitado em modo fail-closed.',
    );
  }
  if (isPlaceholderSha256Digest(localSha)) {
    localPlaceholderReasons.push(
      'Referência local "modelSha256" contém digest SHA-256 placeholder trivial (64 dígitos hexadecimais idênticos); rejeitado em modo fail-closed.',
    );
  }
  if (localPlaceholderReasons.length > 0) {
    return {
      status: 'INVALID_BUNDLE',
      tau: 'NÃO ENCONTRADO',
      degraded: true,
      sourceLabel: bundle.sourceLabel ?? options?.sourceName?.trim() ?? null,
      integrityChecks: [],
      metricDeltas: [],
      reasons: localPlaceholderReasons,
      defaultTolerance,
    };
  }

  const integrityChecks: ReplicationFieldComparison[] = [
    {
      field: 'manifestHash',
      localValue: localManifest || '—',
      externalValue: bundle.manifestHash,
      matched: localManifest !== '' && localManifest === bundle.manifestHash,
    },
    {
      field: 'seed',
      localValue: localSeed,
      externalValue: externalSeed,
      matched: localSeed === externalSeed,
    },
    {
      field: 'modelSha256',
      localValue: localSha || '—',
      externalValue: bundle.modelSha256,
      matched: localSha !== '' && localSha === bundle.modelSha256,
    },
  ];

  const reasons: string[] = [];
  for (const check of integrityChecks) {
    if (!check.matched) {
      reasons.push(
        `Divergência em ${check.field}: local=${check.localValue} vs externo=${check.externalValue}.`,
      );
    }
  }

  const sortedMetricKeys = Object.keys(bundle.metrics).sort((a, b) => a.localeCompare(b));
  const metricDeltas: ReplicationMetricDelta[] = sortedMetricKeys.map((key) => {
    const externalValue = bundle.metrics[key];
    const hasLocal = Object.hasOwn(localRun.metrics, key);
    const localValue =
      hasLocal && Number.isFinite(localRun.metrics[key]) ? localRun.metrics[key] : null;
    const tolerance = resolveTolerance(
      options?.metricTolerances?.[key] ?? bundle.metricTolerances?.[key] ?? defaultTolerance,
    );

    if (localValue === null) {
      reasons.push(`Métrica "${key}" ausente na rodada local (externo=${externalValue}).`);
      return {
        key,
        localValue: null,
        externalValue,
        delta: null,
        tolerance,
        withinTolerance: false,
      };
    }

    const delta = externalValue - localValue;
    const withinTolerance = Math.abs(delta) <= tolerance;
    if (!withinTolerance) {
      reasons.push(`Drift na métrica "${key}": delta=${delta} excede tolerância=${tolerance}.`);
    }

    return {
      key,
      localValue,
      externalValue,
      delta,
      tolerance,
      withinTolerance,
    };
  });

  const hasDrift =
    integrityChecks.some((check) => !check.matched) ||
    metricDeltas.some((metric) => !metric.withinTolerance);

  if (hasDrift) {
    return {
      status: 'DRIFT_DETECTED',
      tau: 'HIPÓTESE',
      degraded: true,
      sourceLabel: bundle.sourceLabel ?? options?.sourceName?.trim() ?? null,
      integrityChecks,
      metricDeltas,
      reasons,
      defaultTolerance,
    };
  }

  return {
    status: 'REPLICATED',
    tau: 'CONFIRMADO',
    degraded: false,
    sourceLabel: bundle.sourceLabel ?? options?.sourceName?.trim() ?? null,
    integrityChecks,
    metricDeltas,
    reasons: [],
    defaultTolerance,
  };
}
