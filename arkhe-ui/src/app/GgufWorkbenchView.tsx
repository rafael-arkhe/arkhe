import {
  Badge,
  Button,
  DiagnosticText,
  DigestField,
  FileDropzone,
  Input,
  LiveAnnouncerContext,
  ScrollableRegion,
  StatusBadge,
  type SupportedLocale,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  type Tau,
  TauBadge,
  Textarea,
  useLiveAnnouncer,
  useLocale,
} from '@arkhe/ui';
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Download,
  FileSearch,
  HardDrive,
  Info,
  Layers,
  Printer,
  Search,
  ShieldCheck,
  ShieldX,
  Sparkles,
  Upload,
  X,
} from 'lucide-react';
import {
  type ChangeEvent,
  type FormEvent,
  useCallback,
  useContext,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from 'react';

import { ActiveTrustRootStrip } from './ActiveTrustRootStrip';
import { formatLocaleCount } from './formatters';
import {
  type ApprovedModelHandle,
  type GgufAttestationReport,
  type GgufMetadataEntry,
  type GgufStreamProgress,
  inspectGgufFile,
  inspectGgufModel,
  type ModelInspection,
  type ModelSelection,
  nativeInspectionAvailable,
  pickGgufModelFile,
  subscribeGgufFileDrop,
  verifyModelAttestation,
} from './gguf-adapter';
import {
  createDemoGgufFile,
  DEMO_GGUF_ATTESTATION_JSON,
  DEMO_GGUF_FILENAME,
  DEMO_GGUF_TRUST_ROOT_JSON,
} from './gguf-demo-fixture';
import { downloadGgufCsv, downloadGgufJson, downloadGgufSarif } from './gguf-export';
import { summarizeGgufQuantization } from './gguf-prefix-parser';
import { parseIntakeFiles } from './intake-parser';
import {
  buildLocalReplicationRun,
  compareReplicationBundle,
  DEFAULT_REPLICATION_METRIC_TOLERANCE,
  parseReplicationBundle,
  type ReplicationBundleInput,
  type ReplicationBundleReadErrorCode,
  type ReplicationDiffProps,
  type ReplicationDiffVerdict,
  readReplicationBundleFile,
} from './replication-diff';
import { useOptionalTrustRoots } from './TrustRootProvider';
import {
  getCachedTrustRootValidation,
  isAbortError,
  validateTrustRootManaged,
} from './trust-root-validation-cache';
import {
  isVerdictSnapshotStale,
  useVerdictStaleness,
  type VerdictInputSnapshot,
} from './verification/useVerdictStaleness';
import type { TrustRootValidation, VerifyApi } from './verify-adapter';

const STREAMING_THRESHOLD_BYTES = 256 * 1024 * 1024;
const DIAG_SLOT_MARKER = '__ARKHE_DIAG_SLOT__';

export type GgufVerifiedSnapshot = VerdictInputSnapshot;

/**
 * Classificação discriminada do resultado de inferência/avaliação no Workbench GGUF,
 * separando conclusão normal, abstenção calibrada por mudança de regra e erro técnico.
 */
export type InferenceOutcomeKind = 'completed' | 'calibrated_abstention' | 'runtime_error';

/**
 * Metadados da regra alterada em tempo real que acionou abstenção calibrada segura.
 */
export interface GgufRuleChangeMetadata {
  /** Identificador estável da regra ou política alterada. */
  ruleId: string;
  /** Versão ou revisão da regra após a mudança (opcional). */
  ruleVersion?: string;
  /** Motivo legível explicando a abstenção calibrada após mudança de regra. */
  reason: string;
  /** Instante ISO-8601 em que a mudança de regra foi detectada (opcional). */
  changedAt?: string;
  /** Rótulo auxiliar de retenção epistêmica exibido junto a τ: HIPÓTESE. */
  holdLabel?: 'HOLD';
}

/**
 * Metadados diagnósticos de uma falha técnica de execução no runtime GGUF.
 */
export interface GgufRuntimeErrorMetadata {
  /** Código diagnóstico estável da falha técnica (ex.: `GGUF_HEADER_INVALID`). */
  diagnosticCode: string;
  /** Mensagem técnica da falha de execução. */
  message: string;
}

/**
 * Resultado discriminado da avaliação/inferência GGUF na sessão atual.
 */
export type GgufInferenceOutcome =
  | {
      kind: 'completed';
    }
  | {
      kind: 'calibrated_abstention';
      ruleChange: GgufRuleChangeMetadata;
    }
  | {
      kind: 'runtime_error';
      error: GgufRuntimeErrorMetadata;
    };

export interface GgufSessionModel {
  id: string;
  handle?: ApprovedModelHandle;
  inspection: ModelInspection;
  attestationReport: GgufAttestationReport | null;
  attestationError: string | null;
  attestationJson: string;
  trustRootJson?: string;
  trustRootOverrideJson?: string | null;
  trustRootOverrideSource?: string | null;
  verifiedSnapshot?: GgufVerifiedSnapshot | null;
  /** Alias mantido para compatibilidade com consumidores que fornecem o snapshot inicial de entradas verificadas. */
  verifiedInputsSnapshot?: GgufVerifiedSnapshot | null;
  /** Resultado discriminado da inferência/avaliação GGUF (`completed`, `calibrated_abstention` ou `runtime_error`). */
  inferenceOutcome?: GgufInferenceOutcome | null;
}

export interface GgufWorkbenchViewProps {
  models: readonly GgufSessionModel[];
  selectedModelId: string | null;
  onAddOrUpdateModel: (model: GgufSessionModel) => void;
  onSelectModel: (id: string) => void;
  onRemoveModel?: (id: string) => void;
  onClearModels?: () => void;
  defaultTrustRootJson: string;
  /** Optional WASM verifier API for validating the active trust root profile in the summary strip. */
  verifyApi?: VerifyApi | null;
  /** Whether the WASM verifier is currently loading. */
  wasmLoading?: boolean;
  /** Callback to open the global TrustRootDrawer. */
  onOpenTrustRoots?: () => void;
  /** Permite sobrescrever a detecção nativa em testes unitários. */
  isNativeAvailable?: boolean;
  /** Ação explícita de confirmação/reavaliação quando o modelo está em abstenção calibrada. */
  onConfirmAbstentionReevaluation?: (model: GgufSessionModel) => void;
  /** Ação explícita de nova tentativa quando ocorre erro técnico de execução. */
  onRetryRuntimeError?: (model: GgufSessionModel) => void;
}

type DetailTab = 'overview' | 'metadata' | 'attestation';

function fileNameFromPath(filePath: string): string {
  const normalized = filePath.replace(/\\/g, '/');
  const idx = normalized.lastIndexOf('/');
  return idx >= 0 ? normalized.slice(idx + 1) : normalized;
}

export function formatModelBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  const kib = bytes / 1024;
  if (kib < 1024) return `${kib.toFixed(1)} KiB`;
  const mib = kib / 1024;
  if (mib < 1024) return `${mib.toFixed(1)} MiB`;
  const gib = mib / 1024;
  return `${gib.toFixed(2)} GiB`;
}

function formatParameterCount(count: number | null, locale: SupportedLocale): string {
  if (count === null || !Number.isFinite(count) || count < 0) return '—';
  if (count >= 1e9) {
    return `${(count / 1e9).toLocaleString(locale, { maximumFractionDigits: 2 })} B`;
  }
  if (count >= 1e6) {
    return `${(count / 1e6).toLocaleString(locale, { maximumFractionDigits: 2 })} M`;
  }
  return formatLocaleCount(count, '—', locale);
}

function extractArchitecture(entries: readonly GgufMetadataEntry[] | undefined): string | null {
  if (!entries || entries.length === 0) return null;
  const found = entries.find((entry) => entry.key === 'general.architecture');
  return found && found.value.trim() !== '' ? found.value.trim() : null;
}

function resolveEffectiveTrustRootJson(
  model: GgufSessionModel | null,
  globalTrustRootJson: string | undefined,
  defaultTrustRootJson: string,
): string {
  return model?.trustRootOverrideJson ?? globalTrustRootJson ?? defaultTrustRootJson;
}

function parseOverrideKeyCount(json: string): number | null {
  try {
    const parsed: unknown = JSON.parse(json);
    if (!Array.isArray(parsed)) return null;
    const validStrings = parsed.filter(
      (item): item is string => typeof item === 'string' && item.trim().length > 0,
    );
    return validStrings.length === parsed.length ? validStrings.length : null;
  } catch {
    return null;
  }
}
function resolveInferenceOutcome(model: GgufSessionModel): GgufInferenceOutcome | null {
  if (model.inferenceOutcome !== undefined && model.inferenceOutcome !== null) {
    return model.inferenceOutcome;
  }
  if (!model.inspection.header.ok && model.inspection.header.error) {
    return {
      kind: 'runtime_error',
      error: {
        diagnosticCode: 'GGUF_HEADER_INVALID',
        message: model.inspection.header.error,
      },
    };
  }
  return null;
}

function modelStatus(
  model: GgufSessionModel,
  isStale = false,
): {
  kind:
    | 'verified'
    | 'stale'
    | 'header-valid'
    | 'attention'
    | 'calibrated-abstention'
    | 'runtime-error'
    | 'failed';
  badgeStatus: 'verified' | 'pending' | 'error';
} {
  const outcome = resolveInferenceOutcome(model);
  if (outcome?.kind === 'calibrated_abstention') {
    return { kind: 'calibrated-abstention', badgeStatus: 'pending' };
  }
  if (outcome?.kind === 'runtime_error') {
    return { kind: 'runtime-error', badgeStatus: 'error' };
  }
  if (!model.inspection.header.ok) {
    return { kind: 'runtime-error', badgeStatus: 'error' };
  }
  if (model.attestationReport !== null) {
    if (isStale) {
      return { kind: 'stale', badgeStatus: 'pending' };
    }
    if (model.attestationReport.ok) {
      return { kind: 'verified', badgeStatus: 'verified' };
    }
    return { kind: 'failed', badgeStatus: 'error' };
  }
  if (model.inspection.metadata_error) {
    return { kind: 'attention', badgeStatus: 'pending' };
  }
  return { kind: 'header-valid', badgeStatus: 'pending' };
}

function resolveGgufTau(
  kind: ReturnType<typeof modelStatus>['kind'],
  holdLabel?: 'HOLD',
): {
  tau: Tau;
  degraded: boolean;
  note?: string;
} {
  switch (kind) {
    case 'verified':
      return { tau: 'CONFIRMADO', degraded: false };
    case 'stale':
      return { tau: 'HIPÓTESE', degraded: true };
    case 'header-valid':
      return { tau: 'REPORTADO', degraded: false };
    case 'attention':
      return { tau: 'HIPÓTESE', degraded: true };
    case 'calibrated-abstention':
      return { tau: 'HIPÓTESE', degraded: false, note: holdLabel ?? 'HOLD' };
    case 'runtime-error':
    case 'failed':
      return { tau: 'NÃO ENCONTRADO', degraded: true };
  }
}

function typeBadgeTone(valueType: string): string {
  if (valueType === 'string') return 'gguf-type-badge--string';
  if (valueType === 'bool') return 'gguf-type-badge--bool';
  if (valueType.startsWith('array')) return 'gguf-type-badge--array';
  if (valueType.startsWith('float')) return 'gguf-type-badge--float';
  return 'gguf-type-badge--int';
}

function formatMetricNumber(value: number | null, locale: SupportedLocale): string {
  if (value === null || !Number.isFinite(value)) return '—';
  if (Number.isInteger(value)) {
    return value.toLocaleString(locale);
  }
  return value.toLocaleString(locale, { maximumFractionDigits: 6 });
}

interface LocalOverviewStats {
  readonly architecture: string;
  readonly fileSize: string;
  readonly formatVersion: string;
  readonly tensors: string;
  readonly kvCount: string;
  readonly bindingMode: string;
}

function ReplicationDiffPanel({
  localRun,
  bundle,
  verdict,
  defaultTolerance = DEFAULT_REPLICATION_METRIC_TOLERANCE,
  onImportBundle,
  onClearBundle,
  localStats,
  locale,
}: ReplicationDiffProps & {
  readonly localStats: LocalOverviewStats;
  readonly locale: SupportedLocale;
}) {
  const { catalog } = useLocale();
  const wb = catalog.app.ggufWorkbench;
  const replicationFileInputRef = useRef<HTMLInputElement | null>(null);
  const readRequestIdRef = useRef(0);
  const [readError, setReadError] = useState<{
    readonly code: ReplicationBundleReadErrorCode;
    readonly error: string;
    readonly sourceName: string;
  } | null>(null);

  const handleReplicationFileChange = useCallback(
    (event: ChangeEvent<HTMLInputElement>) => {
      const file = event.target.files?.[0];
      event.target.value = '';
      if (!file) return;
      const requestId = ++readRequestIdRef.current;
      void readReplicationBundleFile(file).then((result) => {
        if (requestId !== readRequestIdRef.current) return;
        if (!result.ok) {
          onClearBundle?.();
          setReadError({
            code: result.code,
            error: result.error,
            sourceName: result.sourceName,
          });
          return;
        }
        setReadError(null);
        onImportBundle(result.rawJson, result.sourceName);
      });
    },
    [onClearBundle, onImportBundle],
  );

  const handleClear = useCallback(() => {
    readRequestIdRef.current += 1;
    setReadError(null);
    onClearBundle?.();
  }, [onClearBundle]);

  const verdictSummary =
    verdict === null
      ? null
      : verdict.status === 'REPLICATED'
        ? wb.replicationVerdictReplicated
        : verdict.status === 'DRIFT_DETECTED'
          ? wb.replicationVerdictDrift
          : wb.replicationVerdictInvalid;

  const verdictBadgeStatus =
    verdict === null
      ? 'pending'
      : verdict.status === 'REPLICATED'
        ? 'verified'
        : verdict.status === 'DRIFT_DETECTED'
          ? 'pending'
          : 'error';

  return (
    <section
      className="gguf-replication-panel"
      data-testid="gguf-replication-panel"
      aria-label={wb.replicationPanelTitle}
    >
      <div className="gguf-replication-panel__header">
        <div className="gguf-replication-panel__intro">
          <h3 className="gguf-replication-panel__title">{wb.replicationPanelTitle}</h3>
          <p className="gguf-replication-panel__desc">{wb.replicationPanelDescription}</p>
        </div>
        <div className="gguf-replication-panel__actions">
          <input
            ref={replicationFileInputRef}
            type="file"
            accept=".json,application/json"
            className="sr-only"
            tabIndex={-1}
            aria-hidden="true"
            data-testid="gguf-replication-file-input"
            onChange={handleReplicationFileChange}
          />
          <Button
            type="button"
            variant="secondary"
            size="sm"
            data-testid="btn-verify-independent-replication"
            onClick={() => replicationFileInputRef.current?.click()}
          >
            <Upload size={15} strokeWidth={1.75} aria-hidden="true" />
            <span>{wb.replicationVerifyButton}</span>
          </Button>
          {(verdict !== null || readError !== null) && onClearBundle && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              data-testid="btn-clear-replication-diff"
              onClick={handleClear}
            >
              <X size={14} strokeWidth={1.75} aria-hidden="true" />
              <span>{wb.replicationClearButton}</span>
            </Button>
          )}
        </div>
      </div>

      <dl className="gguf-overview-grid" data-testid="gguf-local-metrics-grid">
        <div className="gguf-stat-card">
          <dt className="gguf-stat-card__label">{wb.overviewArchitecture}</dt>
          <dd className="gguf-stat-card__value">{localStats.architecture}</dd>
        </div>
        <div className="gguf-stat-card">
          <dt className="gguf-stat-card__label">{wb.overviewFileSize}</dt>
          <dd className="gguf-stat-card__value">{localStats.fileSize}</dd>
        </div>
        <div className="gguf-stat-card">
          <dt className="gguf-stat-card__label">{wb.overviewFormatVersion}</dt>
          <dd className="gguf-stat-card__value">{localStats.formatVersion}</dd>
        </div>
        <div className="gguf-stat-card">
          <dt className="gguf-stat-card__label">{wb.overviewTensors}</dt>
          <dd className="gguf-stat-card__value">{localStats.tensors}</dd>
        </div>
        <div className="gguf-stat-card">
          <dt className="gguf-stat-card__label">{wb.overviewKvCount}</dt>
          <dd className="gguf-stat-card__value">{localStats.kvCount}</dd>
        </div>
        <div className="gguf-stat-card">
          <dt className="gguf-stat-card__label">{wb.overviewBindingMode}</dt>
          <dd className="gguf-stat-card__value">{localStats.bindingMode}</dd>
        </div>
      </dl>

      {readError !== null && (
        <div
          className="ovb-error-banner"
          role="alert"
          data-testid="gguf-replication-read-error"
          data-error-code={readError.code}
        >
          <AlertCircle size={16} strokeWidth={1.75} aria-hidden="true" />
          <div className="ovb-error-banner__body">
            <p className="ovb-error-banner__summary">{readError.error}</p>
          </div>
        </div>
      )}

      {verdict !== null && (
        <div
          className={`gguf-replication-verdict${
            verdict.status === 'REPLICATED'
              ? ' gguf-replication-verdict--ok'
              : ' gguf-replication-verdict--degraded'
          }`}
          data-testid="gguf-replication-verdict"
          data-verdict={verdict.status}
          data-local-manifest={localRun.manifestHash}
          data-external-manifest={bundle?.manifestHash ?? ''}
        >
          <div className="gguf-replication-verdict__header">
            <div className="gguf-replication-verdict__badges">
              <StatusBadge
                status={verdictBadgeStatus}
                data-testid="gguf-replication-verdict-status"
              >
                {verdict.status}
              </StatusBadge>
              <TauBadge
                tau={verdict.tau}
                degraded={verdict.degraded}
                data-testid="gguf-replication-tau-badge"
              />
            </div>
            {verdict.sourceLabel && (
              <span
                className="gguf-replication-verdict__source"
                data-testid="gguf-replication-source"
              >
                {wb.replicationSourceLabel(verdict.sourceLabel)}
              </span>
            )}
          </div>

          <p className="gguf-replication-verdict__summary">{verdictSummary}</p>

          {verdict.degraded && verdict.reasons.length > 0 && (
            <div
              className="ovb-error-banner"
              role="alert"
              data-testid="gguf-replication-degradation-warning"
            >
              <AlertTriangle size={16} strokeWidth={1.75} aria-hidden="true" />
              <div className="ovb-error-banner__body">
                <p className="ovb-error-banner__summary">{wb.replicationDegradationWarningTitle}</p>
                <ul className="gguf-replication-reasons">
                  {verdict.reasons.map((reason) => (
                    <li key={reason}>{reason}</li>
                  ))}
                </ul>
              </div>
            </div>
          )}

          {(verdict.integrityChecks.length > 0 || verdict.metricDeltas.length > 0) && (
            <ScrollableRegion
              as="div"
              className="gguf-table-wrap"
              ariaLabel={wb.replicationDiffTableAriaLabel}
            >
              <table
                className="gguf-kv-table gguf-replication-table"
                data-testid="gguf-replication-diff-table"
              >
                <thead>
                  <tr>
                    <th scope="col">{wb.replicationColumnField}</th>
                    <th scope="col">{wb.replicationColumnLocal}</th>
                    <th scope="col">{wb.replicationColumnExternal}</th>
                    <th scope="col">{wb.replicationColumnDelta}</th>
                    <th scope="col">{wb.replicationColumnStatus}</th>
                  </tr>
                </thead>
                <tbody>
                  {verdict.integrityChecks.map((check) => (
                    <tr
                      key={check.field}
                      data-testid={`gguf-replication-check-${check.field}`}
                      data-matched={check.matched ? 'true' : 'false'}
                    >
                      <td className="gguf-kv-table__key">
                        <code>{check.field}</code>
                      </td>
                      <td className="gguf-kv-table__value">
                        <code>{check.localValue}</code>
                      </td>
                      <td className="gguf-kv-table__value">
                        <code>{check.externalValue}</code>
                      </td>
                      <td className="gguf-kv-table__value">
                        <code>—</code>
                      </td>
                      <td>
                        <Badge status={check.matched ? 'verified' : 'error'}>
                          {check.matched
                            ? wb.replicationStatusMatched
                            : wb.replicationStatusDivergent}
                        </Badge>
                      </td>
                    </tr>
                  ))}
                  {verdict.metricDeltas.map((metric) => (
                    <tr
                      key={`metric:${metric.key}`}
                      data-testid={`gguf-replication-metric-${metric.key}`}
                      data-within-tolerance={metric.withinTolerance ? 'true' : 'false'}
                    >
                      <td className="gguf-kv-table__key">
                        <code>{metric.key}</code>
                      </td>
                      <td className="gguf-kv-table__value">
                        <code>{formatMetricNumber(metric.localValue, locale)}</code>
                      </td>
                      <td className="gguf-kv-table__value">
                        <code>{formatMetricNumber(metric.externalValue, locale)}</code>
                      </td>
                      <td className="gguf-kv-table__value">
                        <code>
                          {metric.delta === null
                            ? '—'
                            : `${metric.delta >= 0 ? '+' : ''}${formatMetricNumber(metric.delta, locale)} (± ${formatMetricNumber(metric.tolerance ?? defaultTolerance, locale)})`}
                        </code>
                      </td>
                      <td>
                        <Badge status={metric.withinTolerance ? 'verified' : 'error'}>
                          {metric.withinTolerance
                            ? wb.replicationStatusWithinTolerance
                            : wb.replicationStatusDrift}
                        </Badge>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </ScrollableRegion>
          )}
        </div>
      )}
    </section>
  );
}

export function GgufWorkbenchView({
  models,
  selectedModelId,
  onAddOrUpdateModel,
  onSelectModel,
  onRemoveModel,
  onClearModels,
  defaultTrustRootJson,
  verifyApi = null,
  wasmLoading = false,
  onOpenTrustRoots,
  isNativeAvailable,
  onConfirmAbstentionReevaluation,
  onRetryRuntimeError,
}: GgufWorkbenchViewProps) {
  const { catalog, locale } = useLocale();
  const { announce } = useLiveAnnouncer();
  const trustRootContext = useOptionalTrustRoots();
  const hasLiveAnnouncer = useContext(LiveAnnouncerContext) !== null;
  const wb = catalog.app.ggufWorkbench;
  const nativeAvailable = isNativeAvailable ?? nativeInspectionAvailable();

  const [activeTab, setActiveTab] = useState<DetailTab>('overview');
  const [inspecting, setInspecting] = useState(false);
  const [streamProgress, setStreamProgress] = useState<GgufStreamProgress | null>(null);
  const [inspectError, setInspectError] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [metadataQuery, setMetadataQuery] = useState('');
  const [verifyingAttestation, setVerifyingAttestation] = useState(false);
  const [intakeErrors, setIntakeErrors] = useState<string[]>([]);
  const [replicationInput, setReplicationInput] = useState<{
    modelId: string;
    rawJson: string;
    sourceName?: string;
  } | null>(null);

  const mountedRef = useRef(true);
  const streamAbortRef = useRef<AbortController | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const workbenchRef = useRef<HTMLElement | null>(null);
  const searchInputId = useId();
  const attestationInputId = useId();
  const exportStaleHintId = useId();
  const streamProgressLabelId = useId();

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      streamAbortRef.current?.abort();
      streamAbortRef.current = null;
    };
  }, []);

  const selectedModel = useMemo(
    () => models.find((m) => m.id === selectedModelId) ?? models[0] ?? null,
    [models, selectedModelId],
  );

  const globalTrustRootJson = trustRootContext?.activeProfile.trustRootJson;
  const effectiveTrustRootJson = resolveEffectiveTrustRootJson(
    selectedModel,
    globalTrustRootJson,
    defaultTrustRootJson,
  );
  const selectedOverrideJson = selectedModel?.trustRootOverrideJson ?? null;
  const hasTrustRootOverride = selectedOverrideJson !== null;
  const { isStale: selectedIsStale } = useVerdictStaleness({
    hasVerdict: selectedModel !== null && selectedModel.attestationReport !== null,
    attestationJson: selectedModel?.attestationJson ?? '',
    trustRootJson: effectiveTrustRootJson,
    verifiedSnapshot:
      selectedModel?.verifiedSnapshot ?? selectedModel?.verifiedInputsSnapshot ?? null,
  });

  const [overrideValidation, setOverrideValidation] = useState<TrustRootValidation | null>(() =>
    verifyApi && selectedOverrideJson !== null
      ? (getCachedTrustRootValidation(verifyApi, selectedOverrideJson) ?? null)
      : null,
  );

  useEffect(() => {
    if (
      selectedOverrideJson === null ||
      !verifyApi ||
      typeof verifyApi.validateTrustRoot !== 'function'
    ) {
      setOverrideValidation(null);
      return;
    }

    const cached = getCachedTrustRootValidation(verifyApi, selectedOverrideJson);
    if (cached !== undefined) {
      setOverrideValidation(cached);
      return;
    }

    const controller = new AbortController();
    let cancelled = false;
    void validateTrustRootManaged(verifyApi, selectedOverrideJson, {
      signal: controller.signal,
    }).then(
      (result) => {
        if (!cancelled && !controller.signal.aborted) {
          setOverrideValidation(result);
        }
      },
      (error: unknown) => {
        if (cancelled || controller.signal.aborted || isAbortError(error)) {
          return;
        }
        setOverrideValidation(null);
      },
    );

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [verifyApi, selectedOverrideJson]);

  const overrideFallbackKeyCount = useMemo(
    () => (selectedOverrideJson !== null ? parseOverrideKeyCount(selectedOverrideJson) : null),
    [selectedOverrideJson],
  );

  // Reset search query and cancel active browser stream when switching models
  const handleSelectModel = useCallback(
    (id: string) => {
      if (streamAbortRef.current) {
        streamAbortRef.current.abort();
        streamAbortRef.current = null;
      }
      setMetadataQuery('');
      setIntakeErrors([]);
      onSelectModel(id);
    },
    [onSelectModel],
  );

  const handleCancelStream = useCallback(() => {
    streamAbortRef.current?.abort();
    streamAbortRef.current = null;
  }, []);

  const handleInspectFile = useCallback(
    async (
      file: File | Blob,
      preset?: {
        displayName?: string;
        attestationJson?: string;
        trustRootJson?: string;
        autoVerify?: boolean;
      },
    ) => {
      streamAbortRef.current?.abort();
      const controller = new AbortController();
      streamAbortRef.current = controller;

      setInspecting(true);
      setInspectError(null);
      setStreamProgress({ bytesProcessed: 0, totalBytes: file.size, percent: 0 });

      const result = await inspectGgufFile(file, {
        signal: controller.signal,
        displayName: preset?.displayName,
        verifyApi: verifyApi ?? undefined,
        onProgress: (progress) => {
          if (mountedRef.current && streamAbortRef.current === controller) {
            setStreamProgress(progress);
          }
        },
      });

      if (streamAbortRef.current === controller) {
        streamAbortRef.current = null;
      }
      if (!mountedRef.current) return;
      setInspecting(false);
      setStreamProgress(null);

      if (result.kind === 'inspected') {
        const existing = models.find((m) => m.inspection.path === result.inspection.path);
        const attestationJson = preset?.attestationJson ?? existing?.attestationJson ?? '';
        const trustRootJson = preset?.trustRootJson ?? effectiveTrustRootJson;

        if (preset?.trustRootJson !== undefined) {
          const profileName = preset.displayName ?? catalog.trustRoots.defaultImportedName;
          trustRootContext?.createSessionProfile(profileName, preset.trustRootJson, true);
        }

        let attestationReport: GgufAttestationReport | null = null;
        let attestationError: string | null = null;
        let verifiedInputsSnapshot: VerdictInputSnapshot | null = null;

        if (preset?.autoVerify && attestationJson.trim() !== '' && trustRootJson.trim() !== '') {
          const verified = await verifyModelAttestation(
            result.inspection.handle ?? null,
            attestationJson,
            trustRootJson,
            catalog,
            {
              header: result.inspection.header,
              digestHex: result.inspection.digest_hex,
              bytes: result.inspection.bytes,
              verifyApi: verifyApi ?? undefined,
            },
          );
          if (!mountedRef.current) return;
          if (verified.kind === 'verified') {
            attestationReport = verified.report;
            verifiedInputsSnapshot = {
              attestationJson,
              trustRootJson,
            };
          } else if (verified.kind === 'failed') {
            attestationError = verified.message;
          }
        }

        const nextModel: GgufSessionModel = {
          id: existing?.id ?? result.inspection.path,
          inspection: result.inspection,
          attestationReport,
          attestationError,
          attestationJson,
          trustRootJson: existing?.trustRootJson ?? defaultTrustRootJson,
          trustRootOverrideJson: existing?.trustRootOverrideJson ?? null,
          trustRootOverrideSource: existing?.trustRootOverrideSource ?? null,
          verifiedSnapshot: verifiedInputsSnapshot,
          verifiedInputsSnapshot,
        };
        onAddOrUpdateModel(nextModel);
        onSelectModel(nextModel.id);
        return;
      }

      if (result.kind === 'failed') {
        setInspectError(result.message);
      }
    },
    [
      catalog,
      defaultTrustRootJson,
      effectiveTrustRootJson,
      models,
      onAddOrUpdateModel,
      onSelectModel,
      trustRootContext,
      verifyApi,
    ],
  );

  const handleLoadSampleModel = useCallback(() => {
    if (inspecting) return;
    const demoFile = createDemoGgufFile();
    void handleInspectFile(demoFile, {
      displayName: DEMO_GGUF_FILENAME,
      attestationJson: DEMO_GGUF_ATTESTATION_JSON,
      trustRootJson: DEMO_GGUF_TRUST_ROOT_JSON,
      autoVerify: true,
    });
  }, [inspecting, handleInspectFile]);

  const handleInspectSelection = useCallback(
    async (selection: ModelSelection) => {
      setInspecting(true);
      setInspectError(null);
      const result = await inspectGgufModel(selection.handle, { catalog });
      if (!mountedRef.current) return;
      setInspecting(false);

      if (result.kind === 'inspected') {
        const resolvedHandle = result.inspection.handle ?? selection.handle;
        const existing = models.find(
          (m) => m.handle === resolvedHandle || m.inspection.path === result.inspection.path,
        );
        const nextModel: GgufSessionModel = {
          id: existing?.id ?? resolvedHandle,
          handle: resolvedHandle,
          inspection: result.inspection,
          attestationReport: null,
          attestationError: null,
          attestationJson: existing?.attestationJson ?? '',
          trustRootJson: existing?.trustRootJson ?? defaultTrustRootJson,
          trustRootOverrideJson: existing?.trustRootOverrideJson ?? null,
          trustRootOverrideSource: existing?.trustRootOverrideSource ?? null,
          verifiedSnapshot: null,
          verifiedInputsSnapshot: null,
        };
        onAddOrUpdateModel(nextModel);
        onSelectModel(nextModel.id);
        return;
      }

      if (result.kind === 'failed') {
        setInspectError(result.message);
      }
    },
    [catalog, defaultTrustRootJson, models, onAddOrUpdateModel, onSelectModel],
  );

  const onPickFile = useCallback(async () => {
    if (inspecting) return;
    setInspectError(null);
    if (!nativeAvailable) {
      fileInputRef.current?.click();
      return;
    }
    const picked = await pickGgufModelFile({ catalog });
    if (!mountedRef.current) return;
    if (picked.kind === 'selected') {
      await handleInspectSelection(picked.selection);
    } else if (picked.kind === 'failed') {
      setInspectError(picked.message);
    }
  }, [nativeAvailable, inspecting, catalog, handleInspectSelection]);

  const onBrowserFileChange = useCallback(
    (event: ChangeEvent<HTMLInputElement>) => {
      const file = event.target.files?.[0];
      event.target.value = '';
      if (file) {
        void handleInspectFile(file);
      }
    },
    [handleInspectFile],
  );

  // Browser drag-and-drop subscription when outside Tauri
  useEffect(() => {
    if (nativeAvailable) return undefined;
    const node = workbenchRef.current;
    if (!node) return undefined;

    const handleDragOver = (event: DragEvent) => {
      event.preventDefault();
      setDragActive(true);
    };
    const handleDragLeave = (event: DragEvent) => {
      if (node.contains(event.relatedTarget as Node | null)) return;
      setDragActive(false);
    };
    const handleDrop = (event: DragEvent) => {
      event.preventDefault();
      setDragActive(false);
      const file = event.dataTransfer?.files?.[0];
      if (file) {
        void handleInspectFile(file);
      }
    };

    node.addEventListener('dragover', handleDragOver);
    node.addEventListener('dragleave', handleDragLeave);
    node.addEventListener('drop', handleDrop);
    return () => {
      node.removeEventListener('dragover', handleDragOver);
      node.removeEventListener('dragleave', handleDragLeave);
      node.removeEventListener('drop', handleDrop);
    };
  }, [nativeAvailable, handleInspectFile]);

  // Native Tauri drag-and-drop subscription
  useEffect(() => {
    if (!nativeAvailable) return undefined;
    return subscribeGgufFileDrop({
      onEnter: () => setDragActive(true),
      onLeave: () => setDragActive(false),
      onDrop: (selection) => {
        setDragActive(false);
        void handleInspectSelection(selection);
      },
      onError: (msg) => {
        setDragActive(false);
        setInspectError(msg);
      },
    });
  }, [nativeAvailable, handleInspectSelection]);

  const [metadataErrorPrefix, metadataErrorSuffix] = useMemo(
    () => wb.metadataErrorNotice(DIAG_SLOT_MARKER).split(DIAG_SLOT_MARKER),
    [wb],
  );

  const metadataEntries = selectedModel?.inspection.metadata_entries ?? [];
  const filteredMetadata = useMemo(() => {
    const q = metadataQuery.trim().toLowerCase();
    if (q === '') return metadataEntries;
    return metadataEntries.filter(
      (entry) =>
        entry.key.toLowerCase().includes(q) ||
        entry.value_type.toLowerCase().includes(q) ||
        entry.value.toLowerCase().includes(q),
    );
  }, [metadataEntries, metadataQuery]);

  const updateSelectedFields = useCallback(
    (patch: Partial<GgufSessionModel>) => {
      if (!selectedModel) return;
      onAddOrUpdateModel({ ...selectedModel, ...patch });
    },
    [selectedModel, onAddOrUpdateModel],
  );

  const onAttestationFilesSelected = useCallback(
    (files: File[]) => {
      if (!selectedModel) return;
      void parseIntakeFiles(files, catalog).then((parsed) => {
        if (!mountedRef.current) return;
        const patch: Partial<GgufSessionModel> = {};
        if (parsed.attestationJson !== undefined) {
          patch.attestationJson = parsed.attestationJson;
        }
        if (parsed.trustRootJson !== undefined) {
          const trustRootFile = [...parsed.attached]
            .reverse()
            .find((item) => item.role === 'trust-root' || item.role === 'bundle');
          patch.trustRootOverrideJson = parsed.trustRootJson;
          patch.trustRootOverrideSource = trustRootFile?.name ?? null;
        }
        if (Object.keys(patch).length > 0) {
          onAddOrUpdateModel({ ...selectedModel, ...patch });
        }
        setIntakeErrors(parsed.errors);
      });
    },
    [selectedModel, catalog, onAddOrUpdateModel],
  );

  const handleRevertTrustRootOverride = useCallback(() => {
    if (!selectedModel) return;
    onAddOrUpdateModel({
      ...selectedModel,
      trustRootOverrideJson: null,
      trustRootOverrideSource: null,
    });
  }, [selectedModel, onAddOrUpdateModel]);

  const handleSaveTrustRootOverride = useCallback(() => {
    if (!selectedModel || !trustRootContext || selectedModel.trustRootOverrideJson == null) return;
    const rawSource = selectedModel.trustRootOverrideSource?.trim() ?? '';
    const derivedName =
      rawSource.replace(/\.json$/i, '').trim() || catalog.trustRoots.defaultImportedName;
    trustRootContext.createProfile(derivedName, selectedModel.trustRootOverrideJson);
    onAddOrUpdateModel({
      ...selectedModel,
      trustRootOverrideJson: null,
      trustRootOverrideSource: null,
    });
  }, [selectedModel, trustRootContext, catalog, onAddOrUpdateModel]);

  const runVerifyAttestation = useCallback(async () => {
    if (!selectedModel || verifyingAttestation) return;
    if (selectedModel.attestationJson.trim() === '' || effectiveTrustRootJson.trim() === '') return;
    const attestationInput = selectedModel.attestationJson;
    const trustRootInput = effectiveTrustRootJson;
    setVerifyingAttestation(true);
    const approvedHandle = nativeAvailable
      ? (selectedModel.handle ?? selectedModel.inspection.handle ?? null)
      : null;
    const result =
      approvedHandle !== null
        ? await verifyModelAttestation(approvedHandle, attestationInput, trustRootInput, catalog)
        : await verifyModelAttestation(null, attestationInput, trustRootInput, catalog, {
            header: selectedModel.inspection.header,
            digestHex: selectedModel.inspection.digest_hex,
            bytes: selectedModel.inspection.bytes,
            verifyApi: verifyApi ?? undefined,
          });
    if (!mountedRef.current) return;
    setVerifyingAttestation(false);

    if (result.kind === 'verified') {
      const snapshot: GgufVerifiedSnapshot = {
        attestationJson: attestationInput,
        trustRootJson: trustRootInput,
      };
      onAddOrUpdateModel({
        ...selectedModel,
        attestationReport: result.report,
        attestationError: null,
        verifiedSnapshot: snapshot,
        verifiedInputsSnapshot: snapshot,
      });
      announce(
        result.report.ok ? wb.attestationVerdictPassed : wb.attestationVerdictFailed,
        'polite',
      );
    } else if (result.kind === 'failed') {
      onAddOrUpdateModel({
        ...selectedModel,
        attestationReport: null,
        attestationError: result.message,
        verifiedSnapshot: null,
        verifiedInputsSnapshot: null,
      });
    }
  }, [
    selectedModel,
    effectiveTrustRootJson,
    nativeAvailable,
    verifyingAttestation,
    verifyApi,
    catalog,
    wb,
    announce,
    onAddOrUpdateModel,
  ]);

  const onVerifyAttestation = useCallback(
    async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      await runVerifyAttestation();
    },
    [runVerifyAttestation],
  );

  const statusLabel = (kind: ReturnType<typeof modelStatus>['kind']): string => {
    switch (kind) {
      case 'verified':
        return wb.statusVerified;
      case 'stale':
        return wb.statusStale;
      case 'header-valid':
        return wb.statusHeaderValid;
      case 'attention':
        return wb.statusAttention;
      case 'calibrated-abstention':
        return wb.statusCalibratedAbstention;
      case 'runtime-error':
        return wb.statusRuntimeError;
      case 'failed':
        return wb.statusFailed;
    }
  };

  const handleConfirmAbstentionReevaluation = useCallback(() => {
    if (!selectedModel) return;
    if (onConfirmAbstentionReevaluation) {
      onConfirmAbstentionReevaluation(selectedModel);
      return;
    }
    if (selectedModel.attestationJson.trim() !== '' && effectiveTrustRootJson.trim() !== '') {
      void runVerifyAttestation();
      return;
    }
    onAddOrUpdateModel({
      ...selectedModel,
      inferenceOutcome: { kind: 'completed' },
    });
  }, [
    selectedModel,
    onConfirmAbstentionReevaluation,
    effectiveTrustRootJson,
    runVerifyAttestation,
    onAddOrUpdateModel,
  ]);

  const handleRetryRuntimeError = useCallback(() => {
    if (!selectedModel) return;
    if (onRetryRuntimeError) {
      onRetryRuntimeError(selectedModel);
      return;
    }
    if (nativeAvailable && selectedModel.handle) {
      void handleInspectSelection({
        handle: selectedModel.handle,
        display_name: fileNameFromPath(selectedModel.inspection.path),
      });
      return;
    }
    if (selectedModel.attestationJson.trim() !== '' && effectiveTrustRootJson.trim() !== '') {
      void runVerifyAttestation();
      return;
    }
    void onPickFile();
  }, [
    selectedModel,
    onRetryRuntimeError,
    nativeAvailable,
    handleInspectSelection,
    effectiveTrustRootJson,
    runVerifyAttestation,
    onPickFile,
  ]);

  const selectedArch = selectedModel
    ? extractArchitecture(selectedModel.inspection.metadata_entries)
    : null;
  const selectedQuantSummary = useMemo(
    () => (selectedModel ? summarizeGgufQuantization(selectedModel.inspection) : null),
    [selectedModel],
  );
  const selectedIsStreamingSize = selectedModel
    ? selectedModel.inspection.bytes > STREAMING_THRESHOLD_BYTES
    : false;
  const selectedBindingMode = selectedModel?.attestationReport?.binding_mode;
  const selectedOutcome = selectedModel ? resolveInferenceOutcome(selectedModel) : null;
  const selectedTau = selectedModel
    ? resolveGgufTau(
        modelStatus(selectedModel, selectedIsStale).kind,
        selectedOutcome?.kind === 'calibrated_abstention'
          ? selectedOutcome.ruleChange.holdLabel
          : undefined,
      )
    : null;

  const localReplicationRun = useMemo(
    () => (selectedModel ? buildLocalReplicationRun(selectedModel.inspection) : null),
    [selectedModel],
  );

  const activeReplication = useMemo<{
    bundle: ReplicationBundleInput | null;
    verdict: ReplicationDiffVerdict | null;
  }>(() => {
    if (
      !selectedModel ||
      !localReplicationRun ||
      !replicationInput ||
      replicationInput.modelId !== selectedModel.id
    ) {
      return { bundle: null, verdict: null };
    }
    const parsed = parseReplicationBundle(replicationInput.rawJson, replicationInput.sourceName);
    const verdict = compareReplicationBundle(
      localReplicationRun,
      parsed.ok ? parsed.bundle : replicationInput.rawJson,
      {
        defaultTolerance: DEFAULT_REPLICATION_METRIC_TOLERANCE,
        sourceName: replicationInput.sourceName,
      },
    );
    return {
      bundle: parsed.ok ? parsed.bundle : null,
      verdict,
    };
  }, [localReplicationRun, replicationInput, selectedModel]);

  const handleImportReplicationBundle = useCallback(
    (rawJson: string, sourceName?: string) => {
      if (!selectedModel || !localReplicationRun) return;
      setReplicationInput({
        modelId: selectedModel.id,
        rawJson,
        sourceName,
      });
      const verdict = compareReplicationBundle(localReplicationRun, rawJson, {
        defaultTolerance: DEFAULT_REPLICATION_METRIC_TOLERANCE,
        sourceName,
      });
      announce(
        verdict.status === 'REPLICATED'
          ? wb.replicationVerdictReplicated
          : verdict.status === 'DRIFT_DETECTED'
            ? wb.replicationVerdictDrift
            : wb.replicationVerdictInvalid,
        'polite',
      );
    },
    [announce, localReplicationRun, selectedModel, wb],
  );

  const handleClearReplicationBundle = useCallback(() => {
    setReplicationInput(null);
  }, []);

  const attestationStages = useMemo(
    () =>
      [
        { key: 'sha256', label: catalog.app.reportCard.stages.sha256 },
        { key: 'signature', label: catalog.app.reportCard.stages.signature },
        { key: 'inclusion', label: catalog.app.reportCard.stages.inclusion },
        { key: 'quorum', label: catalog.app.reportCard.stages.quorum },
      ] as const,
    [catalog],
  );

  return (
    <section
      ref={workbenchRef}
      className={`gguf-workbench${dragActive ? ' gguf-workbench--drag-active' : ''}`}
      data-testid="gguf-workbench"
    >
      {!nativeAvailable && (
        <input
          ref={fileInputRef}
          type="file"
          accept=".gguf"
          className="sr-only"
          tabIndex={-1}
          aria-hidden="true"
          data-testid="gguf-file-input"
          onChange={onBrowserFileChange}
        />
      )}

      {/* Left Session Sidebar (280px) */}
      <aside className="gguf-sidebar" aria-label={wb.sidebarTitle}>
        <div className="gguf-sidebar__header">
          <div className="gguf-sidebar__header-main">
            <h2 className="gguf-sidebar__title">{wb.sidebarTitle}</h2>
            <span className="gguf-sidebar__count" data-testid="gguf-session-count">
              {models.length}
            </span>
          </div>
          {onClearModels && models.length > 0 && (
            <button
              type="button"
              className="gguf-sidebar__clear-btn"
              data-testid="btn-clear-gguf-models"
              aria-label={wb.clearModelsAriaLabel}
              onClick={onClearModels}
            >
              {wb.clearModelsButton}
            </button>
          )}
        </div>

        <div className="gguf-sidebar__actions">
          <Button
            type="button"
            variant="primary"
            className="ovb-btn--full"
            data-testid="btn-inspect-gguf"
            disabled={inspecting}
            onClick={() => void onPickFile()}
          >
            <FileSearch size={16} strokeWidth={1.75} aria-hidden="true" />
            <span>{inspecting ? wb.inspectingButton : wb.inspectFileButton}</span>
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="ovb-btn--full"
            data-testid="btn-load-sample-gguf-sidebar"
            disabled={inspecting}
            onClick={handleLoadSampleModel}
          >
            <Sparkles size={15} strokeWidth={1.75} aria-hidden="true" />
            <span>{wb.loadSampleModelButton}</span>
          </Button>
          <p className="gguf-sidebar__drop-hint">
            {dragActive ? wb.dropzoneActive : wb.dropzoneHint}
          </p>
        </div>

        {inspecting && streamProgress !== null && (
          <div
            className="gguf-stream-progress"
            role="status"
            aria-live="polite"
            data-testid="gguf-stream-progress"
          >
            <div className="gguf-stream-progress__row">
              <span id={streamProgressLabelId} className="gguf-stream-progress__label">
                {wb.streamingProgressLabel(
                  formatModelBytes(streamProgress.bytesProcessed),
                  formatModelBytes(streamProgress.totalBytes),
                  streamProgress.percent,
                )}
              </span>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                data-testid="btn-cancel-gguf-stream"
                onClick={handleCancelStream}
              >
                <X size={14} strokeWidth={1.75} aria-hidden="true" />
                <span>{wb.cancelStreamingButton}</span>
              </Button>
            </div>
            <div
              className="gguf-stream-progress__track"
              role="progressbar"
              aria-labelledby={streamProgressLabelId}
              aria-valuenow={streamProgress.percent}
              aria-valuemin={0}
              aria-valuemax={100}
            >
              <div
                className="gguf-stream-progress__fill"
                style={{
                  transform: `scaleX(${Math.max(0, Math.min(100, streamProgress.percent)) / 100})`,
                }}
              />
            </div>
          </div>
        )}

        {inspectError !== null && (
          <div className="ovb-error-banner gguf-sidebar__error" role="alert">
            <AlertCircle size={16} strokeWidth={1.75} aria-hidden="true" />
            <span>{inspectError}</span>
          </div>
        )}

        {models.length === 0 ? (
          <p className="gguf-sidebar__empty" data-testid="gguf-session-list">
            {wb.sidebarEmpty}
          </p>
        ) : (
          <ul className="gguf-sidebar__list" data-testid="gguf-session-list">
            {models.map((item) => {
              const isSelected = selectedModel?.id === item.id;
              const name = fileNameFromPath(item.inspection.path);
              const arch = extractArchitecture(item.inspection.metadata_entries);
              const itemEffectiveTrustRoot = resolveEffectiveTrustRootJson(
                item,
                globalTrustRootJson,
                defaultTrustRootJson,
              );
              const itemStale = isVerdictSnapshotStale(
                item.attestationReport !== null,
                item.verifiedSnapshot ?? item.verifiedInputsSnapshot ?? null,
                {
                  attestationJson: item.attestationJson,
                  trustRootJson: itemEffectiveTrustRoot,
                },
              );
              const st = modelStatus(item, itemStale);
              return (
                <li key={item.id} className="gguf-sidebar__item-row">
                  <button
                    type="button"
                    className={`gguf-model-item${isSelected ? ' gguf-model-item--active' : ''}`}
                    aria-current={isSelected ? 'true' : undefined}
                    data-testid={`gguf-session-item-${name}`}
                    onClick={() => handleSelectModel(item.id)}
                  >
                    <div className="gguf-model-item__top">
                      <span className="gguf-model-item__name" title={name}>
                        {name}
                      </span>
                      <StatusBadge
                        status={st.badgeStatus}
                        data-testid={`gguf-session-status-${name}`}
                        data-stale={itemStale ? 'true' : undefined}
                      >
                        {statusLabel(st.kind)}
                      </StatusBadge>
                    </div>
                    <div className="gguf-model-item__meta">
                      <span className="gguf-model-item__arch">
                        {arch ?? wb.overviewUnknownArchitecture}
                      </span>
                      <span className="gguf-model-item__size">
                        {formatModelBytes(item.inspection.bytes)}
                      </span>
                    </div>
                  </button>
                  {onRemoveModel && (
                    <button
                      type="button"
                      className="gguf-model-item__remove"
                      aria-label={wb.removeModelAriaLabel(name)}
                      data-testid={`gguf-remove-model-${name}`}
                      onClick={() => onRemoveModel(item.id)}
                    >
                      <X size={14} strokeWidth={1.75} aria-hidden="true" />
                    </button>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </aside>

      {/* Right Detail Pane */}
      <div className="gguf-detail">
        {selectedModel === null ? (
          <div className="gguf-empty-card" data-testid="gguf-empty-state">
            <div className="gguf-empty-card__icon" aria-hidden="true">
              <Cpu size={28} strokeWidth={1.75} />
            </div>
            <h2 className="gguf-empty-card__title">{wb.emptyStateTitle}</h2>
            <p className="gguf-empty-card__desc">{wb.emptyStateDescription}</p>
            <div className="gguf-empty-card__actions">
              <Button
                type="button"
                variant="primary"
                disabled={inspecting}
                onClick={() => void onPickFile()}
              >
                <Upload size={16} strokeWidth={1.75} aria-hidden="true" />
                <span>{inspecting ? wb.inspectingButton : wb.inspectFileButton}</span>
              </Button>
              <Button
                type="button"
                variant="ghost"
                data-testid="btn-load-sample-gguf"
                disabled={inspecting}
                onClick={handleLoadSampleModel}
              >
                <Sparkles size={16} strokeWidth={1.75} aria-hidden="true" />
                <span>{wb.loadSampleModelButton}</span>
              </Button>
            </div>
          </div>
        ) : (
          <>
            {/* Model Header Bar */}
            <header className="gguf-model-header" data-testid="gguf-model-header">
              <div className="gguf-model-header__top">
                <div className="gguf-model-header__identity">
                  <h2 className="gguf-model-header__name" data-testid="gguf-active-model-name">
                    {fileNameFromPath(selectedModel.inspection.path)}
                  </h2>
                  <p className="gguf-model-header__path">{selectedModel.inspection.path}</p>
                </div>
                <div className="gguf-model-header__badges">
                  {selectedModel.inspection.header.ok &&
                  selectedModel.inspection.header.version !== null &&
                  selectedModel.inspection.header.tensor_count !== null ? (
                    <Badge status="verified">
                      {wb.headerVersionBadge(
                        selectedModel.inspection.header.version,
                        selectedModel.inspection.header.tensor_count,
                      )}
                    </Badge>
                  ) : (
                    <Badge status="error">{wb.headerInvalidBadge}</Badge>
                  )}

                  {selectedIsStale ? (
                    <StatusBadge
                      status="pending"
                      data-testid="gguf-binding-badge"
                      data-stale="true"
                    >
                      {wb.statusStale}
                    </StatusBadge>
                  ) : selectedBindingMode === 'streaming_digest' ? (
                    <StatusBadge
                      status={selectedModel.attestationReport?.ok ? 'verified' : 'error'}
                      data-testid="gguf-binding-badge"
                    >
                      {wb.bindingStreamingDigestBadge}
                    </StatusBadge>
                  ) : selectedBindingMode === 'full_payload' ? (
                    <StatusBadge
                      status={selectedModel.attestationReport?.ok ? 'verified' : 'error'}
                      data-testid="gguf-binding-badge"
                    >
                      {wb.bindingFullPayloadBadge}
                    </StatusBadge>
                  ) : (
                    <StatusBadge status="pending" data-testid="gguf-binding-badge">
                      {wb.bindingNotVerifiedBadge}
                    </StatusBadge>
                  )}

                  {selectedTau ? (
                    <TauBadge
                      tau={selectedTau.tau}
                      degraded={selectedTau.degraded}
                      data-testid="gguf-tau-badge"
                    >
                      {selectedTau.note}
                    </TauBadge>
                  ) : null}
                </div>
              </div>

              <DigestField
                key={selectedModel.id}
                value={selectedModel.inspection.digest_hex}
                label={catalog.app.inspectionCard.facts.digest}
                layout="bar"
                prefix="sha256"
                revealable={false}
                copyButtonLabel={wb.copyDigestButton}
                copiedButtonLabel={wb.copiedDigestButton}
                announcement={catalog.app.ggufForm.copyDigestAnnouncement}
                valueTestId="gguf-active-digest"
                copyButtonTestId="btn-copy-gguf-digest"
              />

              <div
                className="gguf-export-toolbar"
                role="toolbar"
                aria-label={wb.exportToolbarAriaLabel}
              >
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  data-testid="btn-export-gguf-json"
                  disabled={selectedIsStale}
                  aria-describedby={selectedIsStale ? exportStaleHintId : undefined}
                  title={selectedIsStale ? wb.exportStaleHint : undefined}
                  onClick={() => {
                    if (selectedIsStale) return;
                    downloadGgufJson(selectedModel.inspection, selectedModel.attestationReport);
                  }}
                >
                  <Download size={14} strokeWidth={1.75} aria-hidden="true" />
                  <span>{wb.exportJsonButton}</span>
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  data-testid="btn-export-gguf-csv"
                  disabled={selectedIsStale}
                  aria-describedby={selectedIsStale ? exportStaleHintId : undefined}
                  title={selectedIsStale ? wb.exportStaleHint : undefined}
                  onClick={() => {
                    if (selectedIsStale) return;
                    downloadGgufCsv(selectedModel.inspection, selectedModel.attestationReport);
                  }}
                >
                  <Download size={14} strokeWidth={1.75} aria-hidden="true" />
                  <span>{wb.exportCsvButton}</span>
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  data-testid="btn-export-gguf-sarif"
                  disabled={selectedIsStale}
                  aria-describedby={selectedIsStale ? exportStaleHintId : undefined}
                  title={selectedIsStale ? wb.exportStaleHint : undefined}
                  onClick={() => {
                    if (selectedIsStale) return;
                    downloadGgufSarif(
                      selectedModel.inspection,
                      selectedModel.attestationReport,
                      catalog,
                    );
                  }}
                >
                  <Download size={14} strokeWidth={1.75} aria-hidden="true" />
                  <span>{wb.exportSarifButton}</span>
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  data-testid="btn-print-gguf-report"
                  onClick={() => window.print()}
                >
                  <Printer size={14} strokeWidth={1.75} aria-hidden="true" />
                  <span>{wb.exportPrintButton}</span>
                </Button>
                {selectedIsStale && (
                  <span
                    id={exportStaleHintId}
                    className="gguf-export-toolbar__stale-hint"
                    role="status"
                    data-testid="gguf-export-stale-hint"
                  >
                    <AlertTriangle size={14} strokeWidth={1.75} aria-hidden="true" />
                    <span>{wb.exportStaleHint}</span>
                  </span>
                )}
              </div>
            </header>

            {/* Detail Tabs */}
            <Tabs value={activeTab} onValueChange={setActiveTab} idPrefix="gguf">
              <TabList className="flex-wrap ovb-no-print" aria-label={wb.tabsAriaLabel}>
                <Tab value="overview" data-testid="gguf-tab-overview" className="gap-2">
                  <Layers size={15} strokeWidth={1.75} aria-hidden="true" />
                  <span>{wb.tabOverview}</span>
                </Tab>
                <Tab value="metadata" data-testid="gguf-tab-metadata" className="gap-2">
                  <HardDrive size={15} strokeWidth={1.75} aria-hidden="true" />
                  <span>
                    {wb.tabMetadataKv} ({metadataEntries.length})
                  </span>
                </Tab>
                <Tab value="attestation" data-testid="gguf-tab-attestation" className="gap-2">
                  <ShieldCheck size={15} strokeWidth={1.75} aria-hidden="true" />
                  <span>{wb.tabAttestation}</span>
                </Tab>
              </TabList>

              {/* Tab Panels */}
              <TabPanel value="overview" className="gguf-tab-panel">
                <div className="gguf-overview" data-testid="gguf-panel-overview">
                  {selectedOutcome?.kind === 'calibrated_abstention' && (
                    <div
                      className="gguf-outcome-banner gguf-outcome-banner--abstention"
                      role="status"
                      aria-live="polite"
                      data-testid="gguf-abstention-banner"
                      data-outcome="calibrated_abstention"
                    >
                      <div className="gguf-outcome-banner__header">
                        <div className="gguf-outcome-banner__title-row">
                          <AlertTriangle size={18} strokeWidth={1.75} aria-hidden="true" />
                          <p className="gguf-outcome-banner__title">{wb.abstentionBannerTitle}</p>
                        </div>
                        <TauBadge
                          tau="HIPÓTESE"
                          degraded={false}
                          data-testid="gguf-abstention-tau-badge"
                        >
                          {selectedOutcome.ruleChange.holdLabel ?? 'HOLD'}
                        </TauBadge>
                      </div>
                      <p
                        className="gguf-outcome-banner__meta"
                        data-testid="gguf-abstention-rule-id"
                      >
                        {wb.abstentionRuleLabel(
                          selectedOutcome.ruleChange.ruleId,
                          selectedOutcome.ruleChange.ruleVersion,
                        )}
                      </p>
                      <p
                        className="gguf-outcome-banner__reason"
                        data-testid="gguf-abstention-reason"
                      >
                        {selectedOutcome.ruleChange.reason}
                      </p>
                      <div className="gguf-outcome-banner__actions">
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          data-testid="btn-confirm-gguf-abstention"
                          onClick={handleConfirmAbstentionReevaluation}
                        >
                          {wb.abstentionConfirmAction}
                        </Button>
                      </div>
                    </div>
                  )}

                  {selectedOutcome?.kind === 'runtime_error' && (
                    <div
                      className="ovb-error-banner gguf-outcome-banner gguf-outcome-banner--runtime-error"
                      role="alert"
                      data-testid="gguf-runtime-error-banner"
                      data-outcome="runtime_error"
                    >
                      <div className="gguf-outcome-banner__header">
                        <div className="gguf-outcome-banner__title-row">
                          <AlertCircle size={18} strokeWidth={1.75} aria-hidden="true" />
                          <p className="ovb-error-banner__summary">{wb.runtimeErrorBannerTitle}</p>
                        </div>
                        <code
                          className="gguf-outcome-banner__code"
                          data-testid="gguf-runtime-error-code"
                        >
                          {wb.runtimeErrorCodeLabel(selectedOutcome.error.diagnosticCode)}
                        </code>
                      </div>
                      <div className="ovb-error-banner__body">
                        <p className="ovb-error-banner__hint">
                          <DiagnosticText message={selectedOutcome.error.message} />
                        </p>
                      </div>
                      <div className="gguf-outcome-banner__actions">
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          data-testid="btn-retry-gguf-runtime-error"
                          onClick={handleRetryRuntimeError}
                        >
                          {wb.runtimeErrorRetryAction}
                        </Button>
                      </div>
                    </div>
                  )}

                  {selectedQuantSummary !== null && selectedModel.inspection.header.ok && (
                    <section
                      className="gguf-quant-summary"
                      data-testid="gguf-quantization-summary"
                      aria-label={wb.quantizationSummaryTitle}
                    >
                      <div className="gguf-quant-summary__header">
                        <h3 className="gguf-quant-summary__title">{wb.quantizationSummaryTitle}</h3>
                        {selectedQuantSummary.modelName !== null && (
                          <span
                            className="gguf-quant-summary__model-name"
                            data-testid="gguf-quant-model-name"
                          >
                            {selectedQuantSummary.modelName}
                          </span>
                        )}
                      </div>

                      <dl className="gguf-overview-grid">
                        <div className="gguf-stat-card">
                          <dt className="gguf-stat-card__label">{wb.quantizationDominantLabel}</dt>
                          <dd className="gguf-stat-card__value" data-testid="gguf-quant-dominant">
                            {selectedQuantSummary.dominantQuantization ?? wb.quantizationUnknown}
                          </dd>
                        </div>
                        <div className="gguf-stat-card">
                          <dt className="gguf-stat-card__label">
                            {wb.quantizationParametersLabel}
                          </dt>
                          <dd className="gguf-stat-card__value" data-testid="gguf-quant-parameters">
                            {formatParameterCount(selectedQuantSummary.totalParameters, locale)}
                          </dd>
                        </div>
                        <div className="gguf-stat-card">
                          <dt className="gguf-stat-card__label">
                            {wb.quantizationWeightsMemoryLabel}
                          </dt>
                          <dd className="gguf-stat-card__value" data-testid="gguf-quant-memory">
                            {selectedQuantSummary.estimatedWeightsBytes !== null
                              ? formatModelBytes(selectedQuantSummary.estimatedWeightsBytes)
                              : '—'}
                          </dd>
                        </div>
                        <div className="gguf-stat-card">
                          <dt className="gguf-stat-card__label">
                            {wb.quantizationContextLengthLabel}
                          </dt>
                          <dd className="gguf-stat-card__value" data-testid="gguf-quant-context">
                            {formatLocaleCount(selectedQuantSummary.contextLength, '—', locale)}
                          </dd>
                        </div>
                      </dl>

                      {selectedQuantSummary.typeBreakdown.length > 0 && (
                        <div className="gguf-quant-breakdown-block">
                          <p className="gguf-quant-breakdown-label">
                            {wb.quantizationBreakdownLabel}
                          </p>
                          <ul className="gguf-quant-breakdown" data-testid="gguf-quant-breakdown">
                            {selectedQuantSummary.typeBreakdown.map((item) => {
                              const pct = Math.round(item.share * 100);
                              return (
                                <li
                                  key={item.type}
                                  className="gguf-quant-chip"
                                  data-testid={`gguf-quant-type-${item.type}`}
                                >
                                  <span className="gguf-quant-chip__type">{item.type}</span>
                                  <span className="gguf-quant-chip__meta">
                                    {pct}%
                                    {item.tensorCount > 0
                                      ? ` · ${wb.quantizationTensorCountLabel(item.tensorCount)}`
                                      : ''}
                                    {item.estimatedBytes > 0
                                      ? ` · ${formatModelBytes(item.estimatedBytes)}`
                                      : ''}
                                  </span>
                                </li>
                              );
                            })}
                          </ul>
                        </div>
                      )}

                      {selectedQuantSummary.isPartialEstimate ? (
                        <div
                          className="gguf-notice gguf-notice--warn"
                          role="status"
                          data-testid="gguf-quant-partial-notice"
                        >
                          <AlertTriangle size={16} strokeWidth={1.75} aria-hidden="true" />
                          <span>
                            {selectedQuantSummary.inspectedTensorCount > 0 &&
                            selectedQuantSummary.declaredTensorCount !== null &&
                            selectedQuantSummary.inspectedTensorCount <
                              selectedQuantSummary.declaredTensorCount
                              ? wb.quantizationPartialTensorsNotice(
                                  selectedQuantSummary.inspectedTensorCount,
                                  selectedQuantSummary.declaredTensorCount,
                                )
                              : wb.quantizationPartialPrefixNotice}
                          </span>
                        </div>
                      ) : (
                        <p
                          className="gguf-quant-summary__note"
                          data-testid="gguf-quant-weights-note"
                        >
                          {wb.quantizationWeightsOnlyNote}
                        </p>
                      )}
                    </section>
                  )}

                  {localReplicationRun !== null && (
                    <ReplicationDiffPanel
                      key={selectedModel.id}
                      localRun={localReplicationRun}
                      bundle={activeReplication.bundle}
                      verdict={activeReplication.verdict}
                      defaultTolerance={DEFAULT_REPLICATION_METRIC_TOLERANCE}
                      onImportBundle={handleImportReplicationBundle}
                      onClearBundle={handleClearReplicationBundle}
                      locale={locale}
                      localStats={{
                        architecture: selectedArch ?? wb.overviewUnknownArchitecture,
                        fileSize: formatModelBytes(selectedModel.inspection.bytes),
                        formatVersion:
                          selectedModel.inspection.header.version !== null
                            ? `v${selectedModel.inspection.header.version}`
                            : '—',
                        tensors: formatLocaleCount(
                          selectedModel.inspection.header.tensor_count,
                          '—',
                          locale,
                        ),
                        kvCount: formatLocaleCount(
                          selectedModel.inspection.header.metadata_kv_count,
                          '—',
                          locale,
                        ),
                        bindingMode: selectedIsStreamingSize
                          ? wb.attestationPayloadStreamingValue
                          : wb.attestationPayloadFullValue,
                      }}
                    />
                  )}
                </div>
              </TabPanel>

              <TabPanel value="metadata" className="gguf-tab-panel">
                <div className="gguf-metadata" data-testid="gguf-panel-metadata">
                  <div className="gguf-metadata__toolbar">
                    <div className="ovb-search gguf-search">
                      <Search
                        size={15}
                        strokeWidth={1.75}
                        className="ovb-search__icon gguf-search__icon"
                        aria-hidden="true"
                      />
                      <Input
                        id={searchInputId}
                        type="search"
                        size="sm"
                        className="pl-9"
                        data-testid="gguf-kv-search"
                        aria-label={wb.metadataSearchAriaLabel}
                        placeholder={wb.metadataSearchPlaceholder}
                        value={metadataQuery}
                        onChange={(e) => setMetadataQuery(e.target.value)}
                      />
                    </div>
                    <span
                      className="ovb-mono-muted"
                      role="status"
                      aria-live="polite"
                      aria-atomic="true"
                      data-testid="gguf-kv-count-summary"
                    >
                      {wb.metadataCountSummary(filteredMetadata.length, metadataEntries.length)}
                    </span>
                  </div>

                  {selectedModel.inspection.metadata_truncated && (
                    <div
                      className="gguf-notice gguf-notice--warn"
                      role="status"
                      data-testid="gguf-kv-truncated-notice"
                    >
                      <AlertTriangle size={16} strokeWidth={1.75} aria-hidden="true" />
                      <span>{wb.metadataTruncatedNotice}</span>
                    </div>
                  )}

                  {selectedModel.inspection.metadata_error && (
                    <div
                      className="ovb-error-banner"
                      role="alert"
                      data-testid="gguf-kv-error-notice"
                    >
                      <AlertCircle size={16} strokeWidth={1.75} aria-hidden="true" />
                      <span>
                        <DiagnosticText
                          message={selectedModel.inspection.metadata_error}
                          prefix={metadataErrorPrefix}
                          suffix={metadataErrorSuffix}
                        />
                      </span>
                    </div>
                  )}

                  <div
                    role="status"
                    aria-live="polite"
                    aria-atomic="true"
                    data-testid="gguf-kv-empty-status"
                    className={
                      metadataEntries.length === 0 || filteredMetadata.length === 0
                        ? undefined
                        : 'sr-only'
                    }
                  >
                    {metadataEntries.length === 0 ? (
                      <p className="gguf-metadata__empty">{wb.metadataEmpty}</p>
                    ) : filteredMetadata.length === 0 ? (
                      <p className="gguf-metadata__empty">{wb.metadataNoMatch}</p>
                    ) : null}
                  </div>

                  {metadataEntries.length > 0 && filteredMetadata.length > 0 && (
                    <ScrollableRegion
                      as="div"
                      className="gguf-table-wrap"
                      ariaLabel={wb.tabMetadataKv}
                    >
                      <table className="gguf-kv-table" data-testid="gguf-kv-table">
                        <thead>
                          <tr>
                            <th scope="col">{wb.metadataColumnKey}</th>
                            <th scope="col">{wb.metadataColumnType}</th>
                            <th scope="col">{wb.metadataColumnValue}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {filteredMetadata.map((entry) => (
                            <tr key={`${entry.key}:${entry.value_type}:${entry.value}`}>
                              <td className="gguf-kv-table__key">
                                <code>{entry.key}</code>
                              </td>
                              <td className="gguf-kv-table__type">
                                <span
                                  className={`gguf-type-badge ${typeBadgeTone(entry.value_type)}`}
                                >
                                  {entry.value_type}
                                </span>
                              </td>
                              <td className="gguf-kv-table__value">
                                <code>{entry.value}</code>
                                {entry.truncated && (
                                  <span className="gguf-kv-table__trunc-tag">
                                    {wb.metadataEntryTruncatedTag}
                                  </span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </ScrollableRegion>
                  )}
                </div>
              </TabPanel>

              <TabPanel value="attestation" className="gguf-tab-panel">
                <div className="gguf-attestation" data-testid="gguf-panel-attestation">
                  <div className="gguf-notice gguf-notice--info" role="status">
                    <Info size={16} strokeWidth={1.75} aria-hidden="true" />
                    <span>
                      {selectedIsStreamingSize
                        ? wb.attestationStreamingNote
                        : wb.attestationFullPayloadNote}
                    </span>
                  </div>

                  <form
                    className="gguf-attestation__form"
                    onSubmit={(e) => void onVerifyAttestation(e)}
                  >
                    <FileDropzone
                      accept=".json,application/json"
                      multiple
                      label={wb.attestationDropzoneTitle}
                      description={wb.attestationDropzoneDescription}
                      buttonLabel={wb.attestationDropzoneButton}
                      invalid={intakeErrors.length > 0}
                      errorAnnouncement={
                        intakeErrors.length > 0 ? intakeErrors.join(' ') : undefined
                      }
                      onFilesSelected={onAttestationFilesSelected}
                    />

                    <div className="app-form__field">
                      <label htmlFor={attestationInputId} className="ovb-text-muted">
                        {wb.attestationJsonLabel}
                      </label>
                      <Textarea
                        id={attestationInputId}
                        rows={4}
                        data-testid="gguf-attestation-json"
                        value={selectedModel.attestationJson}
                        onChange={(e) => updateSelectedFields({ attestationJson: e.target.value })}
                        placeholder={wb.attestationJsonPlaceholder}
                      />
                    </div>

                    <div className="gguf-trust-root-stack">
                      {hasTrustRootOverride && (
                        <div
                          className="gguf-override-strip"
                          role="status"
                          data-testid="gguf-trust-root-override-strip"
                        >
                          <div className="gguf-override-strip__info">
                            <AlertTriangle
                              size={16}
                              strokeWidth={1.75}
                              className="gguf-override-strip__icon"
                              aria-hidden="true"
                            />
                            <span
                              className="gguf-override-strip__label"
                              data-testid="gguf-override-source-label"
                            >
                              {wb.overrideLabel(
                                selectedModel.trustRootOverrideSource ?? wb.overrideFallbackSource,
                              )}
                            </span>
                            {overrideValidation !== null ? (
                              <span
                                className={`ovb-pill ovb-pill--compact ${
                                  overrideValidation.ok
                                    ? 'ovb-pill--verified ovb-tabular-nums'
                                    : 'ovb-pill--error'
                                }`}
                                data-testid="gguf-override-status"
                              >
                                {overrideValidation.ok
                                  ? catalog.trustRoots.summaryBar.validKeys(
                                      overrideValidation.keyCount,
                                    )
                                  : catalog.trustRoots.summaryBar.invalidProfile}
                              </span>
                            ) : overrideFallbackKeyCount !== null ? (
                              <span
                                className="ovb-pill ovb-pill--compact ovb-pill--verified ovb-tabular-nums"
                                data-testid="gguf-override-status"
                              >
                                {catalog.trustRoots.summaryBar.validKeys(overrideFallbackKeyCount)}
                              </span>
                            ) : (
                              <span
                                className="ovb-pill ovb-pill--compact ovb-pill--error"
                                data-testid="gguf-override-status"
                              >
                                {catalog.trustRoots.summaryBar.invalidProfile}
                              </span>
                            )}
                          </div>
                          <div className="gguf-override-strip__actions">
                            {trustRootContext !== null && (
                              <Button
                                type="button"
                                variant="secondary"
                                size="sm"
                                data-testid="gguf-override-save-btn"
                                onClick={handleSaveTrustRootOverride}
                              >
                                {wb.overrideSaveButton}
                              </Button>
                            )}
                            <Button
                              type="button"
                              variant="secondary"
                              size="sm"
                              data-testid="gguf-override-revert-btn"
                              onClick={handleRevertTrustRootOverride}
                            >
                              {wb.overrideRevertButton}
                            </Button>
                          </div>
                        </div>
                      )}

                      <ActiveTrustRootStrip
                        verifyApi={verifyApi}
                        wasmLoading={wasmLoading}
                        onOpenTrustRoots={onOpenTrustRoots}
                        fallbackTrustRootJson={effectiveTrustRootJson}
                        overridden={hasTrustRootOverride}
                        labelOverride={
                          hasTrustRootOverride ? wb.overrideGlobalMutedLabel : undefined
                        }
                        testIdPrefix="gguf-active-trust-root"
                      />
                    </div>

                    <div className="gguf-attestation__actions">
                      <Button
                        type="submit"
                        variant="primary"
                        data-testid="btn-verify-gguf-attestation"
                        disabled={
                          verifyingAttestation ||
                          selectedModel.attestationJson.trim() === '' ||
                          effectiveTrustRootJson.trim() === ''
                        }
                      >
                        <ShieldCheck size={16} strokeWidth={1.75} aria-hidden="true" />
                        <span>
                          {verifyingAttestation
                            ? wb.attestationVerifyingButton
                            : wb.attestationVerifyButton}
                        </span>
                      </Button>
                    </div>
                  </form>

                  {selectedModel.attestationError && (
                    <div
                      className="ovb-error-banner"
                      role="alert"
                      data-testid="gguf-attestation-error"
                    >
                      <AlertCircle size={18} strokeWidth={1.75} aria-hidden="true" />
                      <span>
                        <DiagnosticText message={selectedModel.attestationError} />
                      </span>
                    </div>
                  )}

                  {selectedModel.attestationReport && (
                    <div
                      className={`gguf-verdict-card${
                        selectedModel.attestationReport.ok
                          ? ' gguf-verdict-card--ok'
                          : ' gguf-verdict-card--fail'
                      }${selectedIsStale ? ' gguf-verdict-card--stale' : ''}`}
                      role={hasLiveAnnouncer ? undefined : 'status'}
                      aria-live={hasLiveAnnouncer ? undefined : 'polite'}
                      data-testid="gguf-attestation-verdict"
                      data-stale={selectedIsStale ? 'true' : undefined}
                    >
                      {selectedIsStale && (
                        <div
                          className="gguf-verdict-card__stale-banner"
                          data-testid="gguf-verdict-stale-banner"
                        >
                          <div className="gguf-verdict-card__stale-info">
                            <Info size={16} strokeWidth={1.75} aria-hidden="true" />
                            <span>{wb.attestationStaleNotice}</span>
                          </div>
                          <Button
                            type="button"
                            variant="secondary"
                            size="xs"
                            data-testid="btn-reverify-gguf-attestation"
                            disabled={
                              verifyingAttestation ||
                              selectedModel.attestationJson.trim() === '' ||
                              effectiveTrustRootJson.trim() === ''
                            }
                            onClick={() => void runVerifyAttestation()}
                          >
                            {wb.attestationReverifyButton}
                          </Button>
                        </div>
                      )}

                      <div
                        className={`gguf-verdict-card__body${
                          selectedIsStale ? ' gguf-verdict-card__body--stale' : ''
                        }`}
                      >
                        <div className="gguf-verdict-card__header">
                          <div className="gguf-verdict-card__title-group">
                            {selectedModel.attestationReport.ok ? (
                              <CheckCircle2 size={18} strokeWidth={2} aria-hidden="true" />
                            ) : (
                              <ShieldX size={18} strokeWidth={2} aria-hidden="true" />
                            )}
                            <h3 className="gguf-verdict-card__title">
                              {selectedModel.attestationReport.ok
                                ? wb.attestationVerdictPassed
                                : wb.attestationVerdictFailed}
                            </h3>
                          </div>
                          <div className="app-result__badges">
                            {selectedIsStale && (
                              <Badge status="pending" data-testid="gguf-verdict-stale-badge">
                                {wb.statusStale}
                              </Badge>
                            )}
                            <Badge
                              status={
                                selectedIsStale
                                  ? 'pending'
                                  : selectedModel.attestationReport.ok
                                    ? 'verified'
                                    : 'error'
                              }
                            >
                              {selectedModel.attestationReport.binding_mode === 'streaming_digest'
                                ? wb.bindingStreamingDigestBadge
                                : wb.bindingFullPayloadBadge}
                            </Badge>
                          </div>
                        </div>

                        <dl className="gguf-verdict-meta">
                          <div className="gguf-verdict-meta__row">
                            <dt>{wb.attestationPayloadModeLabel}</dt>
                            <dd data-testid="gguf-verdict-binding-mode">
                              {selectedModel.attestationReport.binding_mode === 'streaming_digest'
                                ? wb.attestationPayloadStreamingValue
                                : wb.attestationPayloadFullValue}
                            </dd>
                          </div>
                          <div className="gguf-verdict-meta__row">
                            <dt>{wb.attestationDigestLinkLabel}</dt>
                            <dd>
                              <StatusBadge
                                status={
                                  selectedModel.attestationReport.link?.ok ? 'verified' : 'error'
                                }
                              >
                                {selectedModel.attestationReport.link === null
                                  ? wb.attestationDigestLinkUnavailable
                                  : selectedModel.attestationReport.link.ok
                                    ? wb.attestationDigestLinkMatched
                                    : wb.attestationDigestLinkMismatch}
                              </StatusBadge>
                            </dd>
                          </div>
                        </dl>

                        <ol className="ovb-phases ovb-phases--compact">
                          {attestationStages.map((stage) => {
                            const passed =
                              selectedModel.attestationReport?.attestation[stage.key] ?? false;
                            return (
                              <li key={stage.key} className="ovb-phase">
                                <div className="ovb-phase__row">
                                  <span className="ovb-phase__label">{stage.label}</span>
                                  <Badge status={passed ? 'verified' : 'error'}>
                                    {passed
                                      ? catalog.app.reportCard.stagePassed
                                      : catalog.app.reportCard.stageFailed}
                                  </Badge>
                                </div>
                              </li>
                            );
                          })}
                        </ol>

                        {selectedModel.attestationReport.error && (
                          <p className="ovb-phase__error">
                            <DiagnosticText message={selectedModel.attestationReport.error} />
                          </p>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              </TabPanel>
            </Tabs>

            {/* Footer Strip */}
            <footer className="gguf-footer">
              <span>{wb.footerLocalOnly}</span>
              <span aria-hidden="true">·</span>
              <span>{nativeAvailable ? wb.footerChunkInfo : wb.footerWebChunkInfo}</span>
              <span aria-hidden="true">·</span>
              <span>{wb.footerSessionOnly}</span>
            </footer>
          </>
        )}
      </div>
    </section>
  );
}
