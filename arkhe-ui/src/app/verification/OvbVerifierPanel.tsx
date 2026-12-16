import {
  AlertBanner,
  Button,
  DiagnosticText,
  HiddenFileTrigger,
  LiveAnnouncerContext,
  SegmentedControl,
  SegmentedControlItem,
  TechnicalDetails,
  useLiveAnnouncer,
  useLocale,
} from '@arkhe/ui';
import {
  AlertCircle,
  Download,
  FolderOpen,
  Info,
  KeyRound,
  Package,
  RefreshCw,
  Search,
  Trash2,
  Upload,
  X,
  XCircle,
} from 'lucide-react';
import {
  type ChangeEvent,
  type DragEvent,
  type KeyboardEvent,
  memo,
  useCallback,
  useContext,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from 'react';

import { type MappedError, mapOvbError, type OvbErrorCategory } from '../error-mapper';
import { OvbAuditConsole } from '../OvbAuditConsole';
import { DEMO_OVB_FILENAME, getDemoOvbBytes } from '../ovb-demo-fixture';
import {
  type BatchOvbExportEntry,
  downloadBatchOvbReportCsv,
  downloadBatchOvbReportJson,
  downloadBatchOvbReportSarif,
} from '../ovb-export';
import { formatOvbVerdict } from '../ovb-verdict';
import { useOptionalTrustRoots } from '../TrustRootProvider';
import type { OvbVerificationReport, TrustRootValidation, VerifyApi } from '../verify-adapter';
import { DEFAULT_EPHEMERAL_TIMEOUT_MS, readOvbBundleBytes } from '../verify-protocol';
import {
  type BatchItemOutcome,
  type BatchWorkItem,
  clampWorkerPoolConcurrency,
  defaultWorkerPoolConcurrency,
  MAX_WORKER_POOL_SIZE,
  runBatchWithVerifier,
  VerifyWorkerPool,
} from '../verify-worker-pool';
import {
  collectOvbFromDataTransfer,
  collectOvbFromFileList,
  type DirectoryTraversalResult,
  type DiscoveredOvbFile,
  MAX_TRAVERSAL_DEPTH,
  MAX_TRAVERSAL_FILES,
  supportsDirectorySelection,
} from './ovb-directory-intake';
import { TroubleshootingLink, type WasmState } from './shared-ui';

const MAX_UPLOAD_BYTES = 32 * 1024 * 1024;
const MAX_SESSION_ENTRIES = MAX_TRAVERSAL_FILES;
const MAX_RETAINED_BYTES = 128 * 1024 * 1024;

export type SessionBundleStatus =
  | 'queued'
  | 'verifying'
  | 'verified'
  | 'failed'
  | 'error'
  | 'cancelled'
  | 'skipped';

type BatchFilterTab = 'all' | 'failed' | 'passed' | 'skipped';

export type HistoryStatusFilter = 'all' | 'verified' | 'failed' | 'pending';

export interface SessionBundleEntry {
  id: string;
  name: string;
  sizeBytes: number;
  status: SessionBundleStatus;
  report: OvbVerificationReport | null;
  error: string | null;
  originalBundle: Blob | null;
  activeBundle: Blob | null;
  tamperedReceiptIndex: number | null;
  verifiedTrustRootJson: string | undefined;
  stale: boolean;
}

interface RecoveryErrorState {
  error: MappedError<OvbErrorCategory>;
  entryId: string;
  bundleName: string;
  operation: 'verify' | 'tamper';
  receiptIndex?: number;
}

function formatBundleSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const kb = Math.round(bytes / 1024);
  if (kb < 1024) return `${kb} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function bytesToBlob(bytes: Uint8Array): Blob {
  if (
    bytes.buffer instanceof ArrayBuffer &&
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength
  ) {
    return new Blob([bytes.buffer]);
  }
  return new Blob([bytes.slice()]);
}

function entryRetainedBytes(entry: SessionBundleEntry): number {
  let total = entry.originalBundle?.size ?? 0;
  if (entry.activeBundle && entry.activeBundle !== entry.originalBundle) {
    total += entry.activeBundle.size;
  }
  return total;
}

function enforceSessionMemoryBounds(
  entries: SessionBundleEntry[],
  selectedId: string | null,
): SessionBundleEntry[] {
  let next = entries;

  if (next.length > MAX_SESSION_ENTRIES) {
    const trimmed = [...next];
    while (trimmed.length > MAX_SESSION_ENTRIES) {
      const evictIndex = trimmed.findIndex(
        (item) => item.id !== selectedId && item.status !== 'queued' && item.status !== 'verifying',
      );
      if (evictIndex === -1) break;
      trimmed.splice(evictIndex, 1);
    }
    next = trimmed;
  }

  let totalBytes = next.reduce((sum, item) => sum + entryRetainedBytes(item), 0);
  if (totalBytes <= MAX_RETAINED_BYTES) {
    return next;
  }

  const bounded = next.map((item) => ({ ...item }));
  for (let i = 0; i < bounded.length && totalBytes > MAX_RETAINED_BYTES; i++) {
    const item = bounded[i];
    if (
      !item ||
      item.id === selectedId ||
      item.status === 'queued' ||
      item.status === 'verifying' ||
      item.originalBundle === null
    ) {
      continue;
    }
    totalBytes -= entryRetainedBytes(item);
    item.originalBundle = null;
    item.activeBundle = null;
  }
  return bounded;
}

function createInitialDemoEntry(id: string): SessionBundleEntry {
  const bundle = bytesToBlob(getDemoOvbBytes());
  return {
    id,
    name: DEMO_OVB_FILENAME,
    sizeBytes: bundle.size,
    status: 'queued',
    report: null,
    error: null,
    originalBundle: bundle,
    activeBundle: bundle,
    tamperedReceiptIndex: null,
    verifiedTrustRootJson: undefined,
    stale: false,
  };
}

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  const nodes = container.querySelectorAll<HTMLElement>(
    'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
  );
  return Array.from(nodes).filter((el) => !el.hidden && el.getAttribute('aria-hidden') !== 'true');
}

function countJsonTrustRootKeys(json: string): number | null {
  try {
    const parsed: unknown = JSON.parse(json);
    if (!Array.isArray(parsed)) return null;
    if (parsed.every((item) => typeof item === 'string' && item.trim().length > 0)) {
      return parsed.length;
    }
    return null;
  } catch {
    return null;
  }
}

type BatchRowCatalog = ReturnType<typeof useLocale>['catalog']['app']['ovb']['batch'];

type ScheduledBatchFlush =
  | { kind: 'raf'; id: number }
  | { kind: 'timeout'; id: ReturnType<typeof setTimeout> };

function getRowVerdictDisplay(
  entry: SessionBundleEntry,
  batchCatalog: BatchRowCatalog,
): { label: string; pillClass: string } {
  switch (entry.status) {
    case 'queued':
      return { label: batchCatalog.statusQueued, pillClass: 'ovb-pill--pending' };
    case 'verifying':
      return { label: batchCatalog.statusVerifying, pillClass: 'ovb-pill--pending' };
    case 'verified':
      return { label: batchCatalog.statusVerified, pillClass: 'ovb-pill--verified' };
    case 'failed':
      if (entry.report?.verdictKind === 'untrusted_signer') {
        return { label: batchCatalog.statusUntrustedSigner, pillClass: 'ovb-pill--warning' };
      }
      return { label: batchCatalog.statusFailed, pillClass: 'ovb-pill--error' };
    case 'error':
      return { label: batchCatalog.statusError, pillClass: 'ovb-pill--error' };
    case 'cancelled':
      return { label: batchCatalog.statusCancelled, pillClass: 'ovb-pill--pending' };
    case 'skipped':
      return { label: batchCatalog.statusSkipped, pillClass: 'ovb-pill--pending' };
  }
}

interface OvbBatchRowProps {
  entry: SessionBundleEntry;
  rowIndex: number;
  isSelected: boolean;
  isWasmReady: boolean;
  batchCatalog: BatchRowCatalog;
  onSelect: (id: string) => void;
  onKeyDown: (event: KeyboardEvent<HTMLButtonElement>, rowIndex: number) => void;
  onReverify: (id: string) => void;
  onRemove: (id: string) => void;
  registerButtonRef: (id: string, node: HTMLButtonElement | null) => void;
}

const OvbBatchRow = memo(function OvbBatchRow({
  entry,
  rowIndex,
  isSelected,
  isWasmReady,
  batchCatalog,
  onSelect,
  onKeyDown,
  onReverify,
  onRemove,
  registerButtonRef,
}: OvbBatchRowProps) {
  const isFailed = entry.status === 'failed' || entry.status === 'error';
  const verdict = getRowVerdictDisplay(entry, batchCatalog);
  const canReverify =
    isWasmReady &&
    entry.originalBundle !== null &&
    entry.status !== 'verifying' &&
    entry.status !== 'queued';

  return (
    // biome-ignore lint/a11y/noStaticElementInteractions: inner button provides full keyboard and screen-reader semantics; row delegates pointer clicks on padding
    // biome-ignore lint/a11y/useKeyWithClickEvents: inner button handles keyboard activation and ArrowUp/ArrowDown navigation
    <div
      className={`ovb-batch-row ${isSelected ? 'ovb-batch-row--selected' : ''} ${isFailed ? 'ovb-batch-row--failed' : ''}`}
      data-testid="ovb-history-row"
      data-bundle-name={entry.name}
      data-status={entry.status}
      data-selected={isSelected ? 'true' : 'false'}
      data-stale={entry.stale ? 'true' : 'false'}
      onClick={() => onSelect(entry.id)}
    >
      <button
        ref={(node) => registerButtonRef(entry.id, node)}
        type="button"
        className="ovb-history-row__select ovb-batch-row__main"
        aria-pressed={isSelected}
        onKeyDown={(e) => onKeyDown(e, rowIndex)}
        onClick={(e) => {
          e.stopPropagation();
          onSelect(entry.id);
        }}
      >
        <span className="ovb-batch-row__meta">
          <span className="ovb-batch-row__path" title={entry.name}>
            {entry.name}
          </span>
          {entry.status === 'error' && entry.error && (
            <>
              {' '}
              <DiagnosticText className="ovb-history-row__inline-error" message={entry.error} />
            </>
          )}
        </span>{' '}
        <span className="ovb-batch-row__verdicts">
          <span className={`ovb-pill ovb-pill--compact ${verdict.pillClass}`}>{verdict.label}</span>
          {entry.stale && (
            <>
              {' '}
              <span
                className="ovb-pill ovb-pill--compact ovb-pill--warning"
                data-testid="ovb-row-stale-badge"
              >
                {batchCatalog.staleBadge}
              </span>
            </>
          )}
        </span>
      </button>

      <div className="ovb-batch-row__actions">
        <button
          type="button"
          className="ovb-batch-row__icon-btn"
          data-testid={`btn-reverify-row-${rowIndex}`}
          aria-label={batchCatalog.reverifyAriaLabel(entry.name)}
          title={
            entry.originalBundle === null
              ? batchCatalog.evictedBytesHint
              : batchCatalog.actionReverify
          }
          disabled={!canReverify}
          onClick={(e) => {
            e.stopPropagation();
            onReverify(entry.id);
          }}
        >
          <RefreshCw size={13} strokeWidth={1.75} aria-hidden="true" />
        </button>
        <button
          type="button"
          className="ovb-batch-row__icon-btn"
          data-testid={`btn-remove-row-${rowIndex}`}
          aria-label={batchCatalog.removeAriaLabel(entry.name)}
          title={batchCatalog.actionRemove}
          onClick={(e) => {
            e.stopPropagation();
            onRemove(entry.id);
          }}
        >
          <Trash2 size={13} strokeWidth={1.75} aria-hidden="true" />
        </button>
      </div>
    </div>
  );
});

export interface OvbVerifierPanelProps {
  wasm: WasmState;
  /** Optional trust root JSON override; falls back to active TrustRootProvider profile when present. */
  trustRootJson?: string;
  /** Optional callback to open the trust-root management drawer from inline warnings. */
  onOpenTrustRoots?: () => void;
  /** Callback to announce OVB verification and tamper results in a polite live region. */
  onAnnounceResult?: (announcement: string) => void;
  /** Optional callback to restart the supervised WASM worker verifier. */
  onRestartVerifier?: () => void;
  /** Optional per-verification timeout in milliseconds (defaults to DEFAULT_EPHEMERAL_TIMEOUT_MS). */
  timeoutMs?: number;
  /** Optional alias for per-request timeout in ms. */
  verifyTimeoutMs?: number;
  /** Optional override for directory selection support detection (primarily for tests). */
  directorySelectionSupported?: boolean;
}

export function OvbVerifierPanel({
  wasm,
  trustRootJson,
  onOpenTrustRoots,
  onAnnounceResult,
  timeoutMs,
  verifyTimeoutMs,
  directorySelectionSupported,
}: OvbVerifierPanelProps) {
  const effectiveTimeoutMs = timeoutMs ?? verifyTimeoutMs ?? DEFAULT_EPHEMERAL_TIMEOUT_MS;
  const canSelectDirectory = useMemo(
    () => directorySelectionSupported ?? supportsDirectorySelection(),
    [directorySelectionSupported],
  );
  const { catalog, locale } = useLocale();
  const trustRootContext = useOptionalTrustRoots();
  const effectiveTrustRootJson = trustRootJson ?? trustRootContext?.activeProfile.trustRootJson;
  const { announce } = useLiveAnnouncer();
  const hasLiveAnnouncer = useContext(LiveAnnouncerContext) !== null;
  const catalogRef = useRef(catalog);
  catalogRef.current = catalog;
  const localeRef = useRef(locale);
  localeRef.current = locale;
  const onAnnounceResultRef = useRef(onAnnounceResult);
  onAnnounceResultRef.current = onAnnounceResult;
  const effectiveTrustRootRef = useRef<string | undefined>(effectiveTrustRootJson);
  effectiveTrustRootRef.current = effectiveTrustRootJson;

  const modalTitleId = useId();
  const modalDescId = useId();
  const workersSelectId = useId();
  const failFastSwitchId = useId();

  const nextEntryIdRef = useRef(2);
  const [entries, setEntries] = useState<SessionBundleEntry[]>(() => [
    createInitialDemoEntry('ovb-1'),
  ]);
  const [selectedId, setSelectedId] = useState<string | null>('ovb-1');
  const [ovbError, setOvbError] = useState<MappedError<OvbErrorCategory> | null>(null);
  const [recoveryError, setRecoveryError] = useState<RecoveryErrorState | null>(null);
  const [isDraggingOvb, setIsDraggingOvb] = useState(false);
  const [workerCount, setWorkerCount] = useState<number>(() =>
    typeof Worker !== 'undefined' ? defaultWorkerPoolConcurrency() : 1,
  );
  const [failFast, setFailFast] = useState(false);
  const [haltedByFailFast, setHaltedByFailFast] = useState(false);
  const [intakeNotice, setIntakeNotice] = useState<string | null>(null);
  const [activeFilter, setActiveFilter] = useState<BatchFilterTab>('all');
  const [statusFilter, setStatusFilter] = useState<HistoryStatusFilter>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [queueTick, setQueueTick] = useState(0);
  const [batchProgress, setBatchProgress] = useState<{
    completed: number;
    total: number;
  } | null>(null);
  const [tamperRunning, setTamperRunning] = useState(false);
  const [trustRootValidation, setTrustRootValidation] = useState<TrustRootValidation | null>(null);

  const activeProfileJson = trustRootContext?.activeProfile.trustRootJson;
  const fallbackTrustRootKeyCount = useMemo(
    () => (activeProfileJson ? countJsonTrustRootKeys(activeProfileJson) : null),
    [activeProfileJson],
  );

  useEffect(() => {
    if (
      !activeProfileJson ||
      wasm.kind !== 'ready' ||
      typeof wasm.api.validateTrustRoot !== 'function'
    ) {
      setTrustRootValidation(null);
      return;
    }
    let cancelled = false;
    void Promise.resolve(wasm.api.validateTrustRoot(activeProfileJson))
      .then((result) => {
        if (!cancelled && result) {
          setTrustRootValidation(result);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setTrustRootValidation(null);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [activeProfileJson, wasm]);

  const mountedRef = useRef(true);
  const entriesRef = useRef(entries);
  const pendingEntryPatchesRef = useRef<Map<string, Partial<SessionBundleEntry>>>(new Map());
  const pendingBatchProgressRef = useRef<{ completed: number; total: number } | null>(null);
  const hasPendingBatchProgressRef = useRef(false);
  const flushFrameRef = useRef<ScheduledBatchFlush | null>(null);

  const cancelScheduledBatchFlush = useCallback(() => {
    const handle = flushFrameRef.current;
    if (handle === null) return;
    flushFrameRef.current = null;
    if (handle.kind === 'raf' && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(handle.id);
    } else if (handle.kind === 'timeout') {
      globalThis.clearTimeout(handle.id);
    }
  }, []);

  const discardPendingBatchUpdates = useCallback(() => {
    cancelScheduledBatchFlush();
    pendingEntryPatchesRef.current.clear();
    pendingBatchProgressRef.current = null;
    hasPendingBatchProgressRef.current = false;
  }, [cancelScheduledBatchFlush]);

  const applyPendingEntryPatches = useCallback(
    (source: SessionBundleEntry[]): { next: SessionBundleEntry[]; changed: boolean } => {
      const patches = pendingEntryPatchesRef.current;
      if (patches.size === 0) {
        return { next: source, changed: false };
      }
      let changed = false;
      const next = source.map((item) => {
        const patch = patches.get(item.id);
        if (!patch) return item;
        changed = true;
        return { ...item, ...patch };
      });
      patches.clear();
      return { next: changed ? next : source, changed };
    },
    [],
  );

  const flushBatchUpdates = useCallback(
    (options?: { skipProgress?: boolean }) => {
      cancelScheduledBatchFlush();
      if (!mountedRef.current) {
        pendingEntryPatchesRef.current.clear();
        pendingBatchProgressRef.current = null;
        hasPendingBatchProgressRef.current = false;
        return;
      }

      const { next, changed } = applyPendingEntryPatches(entriesRef.current);
      if (changed) {
        entriesRef.current = next;
        setEntries(next);
      }

      if (options?.skipProgress) {
        pendingBatchProgressRef.current = null;
        hasPendingBatchProgressRef.current = false;
        return;
      }

      if (hasPendingBatchProgressRef.current) {
        const progress = pendingBatchProgressRef.current;
        pendingBatchProgressRef.current = null;
        hasPendingBatchProgressRef.current = false;
        setBatchProgress(progress);
      }
    },
    [applyPendingEntryPatches, cancelScheduledBatchFlush],
  );

  const scheduleBatchFlush = useCallback(() => {
    if (flushFrameRef.current !== null) return;
    if (typeof requestAnimationFrame === 'function') {
      const id = requestAnimationFrame(() => {
        flushFrameRef.current = null;
        flushBatchUpdates();
      });
      flushFrameRef.current = { kind: 'raf', id };
    } else {
      const id = globalThis.setTimeout(() => {
        flushFrameRef.current = null;
        flushBatchUpdates();
      }, 16);
      flushFrameRef.current = { kind: 'timeout', id };
    }
  }, [flushBatchUpdates]);

  const queueEntryPatch = useCallback(
    (entryId: string, patch: Partial<SessionBundleEntry>) => {
      const existing = pendingEntryPatchesRef.current.get(entryId);
      pendingEntryPatchesRef.current.set(entryId, existing ? { ...existing, ...patch } : patch);
      scheduleBatchFlush();
    },
    [scheduleBatchFlush],
  );

  const queueBatchProgress = useCallback(
    (progress: { completed: number; total: number }) => {
      pendingBatchProgressRef.current = progress;
      hasPendingBatchProgressRef.current = true;
      scheduleBatchFlush();
    },
    [scheduleBatchFlush],
  );

  const updateEntries = useCallback(
    (updater: (prev: SessionBundleEntry[]) => SessionBundleEntry[]) => {
      const { next: base } = applyPendingEntryPatches(entriesRef.current);
      if (!hasPendingBatchProgressRef.current) {
        cancelScheduledBatchFlush();
      }
      const next = updater(base);
      entriesRef.current = next;
      setEntries(next);
    },
    [applyPendingEntryPatches, cancelScheduledBatchFlush],
  );
  const selectedIdRef = useRef(selectedId);
  selectedIdRef.current = selectedId;
  const queueRunningRef = useRef(false);
  const cancelRequestedRef = useRef(false);
  const batchRunSeqRef = useRef(0);
  const tamperSeqRef = useRef(0);
  const activeAbortRef = useRef<AbortController | null>(null);
  const batchAbortRef = useRef<AbortController | null>(null);
  const workerPoolRef = useRef<VerifyWorkerPool | null>(null);
  const workerCountRef = useRef(workerCount);
  workerCountRef.current = workerCount;
  const failFastRef = useRef(failFast);
  failFastRef.current = failFast;
  const prevTrustRootRef = useRef<string | undefined>(effectiveTrustRootJson);
  const rowButtonRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const reverifyButtonRef = useRef<HTMLButtonElement | null>(null);
  const openFilePickerRef = useRef<(() => void) | null>(null);
  const modalRef = useRef<HTMLDivElement | null>(null);
  const modalCloseBtnRef = useRef<HTMLButtonElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      discardPendingBatchUpdates();
      activeAbortRef.current?.abort();
      activeAbortRef.current = null;
      batchAbortRef.current?.abort();
      batchAbortRef.current = null;
      workerPoolRef.current?.dispose();
      workerPoolRef.current = null;
    };
  }, [discardPendingBatchUpdates]);

  const announcePolite = useCallback(
    (message: string) => {
      if (!message) return;
      if (hasLiveAnnouncer) {
        announce(message, 'polite');
      } else if (onAnnounceResultRef.current) {
        onAnnounceResultRef.current(message);
      } else {
        announce(message, 'polite');
      }
    },
    [announce, hasLiveAnnouncer],
  );

  const dismissRecoveryModal = useCallback(() => {
    setRecoveryError(null);
    const prev = previousFocusRef.current;
    previousFocusRef.current = null;
    if (prev?.isConnected) {
      prev.focus();
    }
  }, []);

  // Focus management and keyboard focus trap for the recovery modal.
  useEffect(() => {
    if (recoveryError === null) return;
    previousFocusRef.current =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    modalCloseBtnRef.current?.focus();

    const onKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        dismissRecoveryModal();
        return;
      }
      if (event.key !== 'Tab' || !modalRef.current) return;
      const focusables = getFocusableElements(modalRef.current);
      if (focusables.length === 0) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (!first || !last) return;
      if (event.shiftKey) {
        if (
          document.activeElement === first ||
          !modalRef.current.contains(document.activeElement)
        ) {
          event.preventDefault();
          last.focus();
        }
      } else if (
        document.activeElement === last ||
        !modalRef.current.contains(document.activeElement)
      ) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [recoveryError, dismissRecoveryModal]);

  const formatVerdictAnnouncement = useCallback(
    (report: OvbVerificationReport): string => formatOvbVerdict(report, catalogRef.current).label,
    [],
  );

  // Re-verify automatically when switching profiles in a single-bundle inline trust-root session,
  // while preserving the stale-entry banner for multi-bundle sessions and controlled trustRootJson props.
  const hasInlineTrustRoot = trustRootContext !== null && trustRootJson === undefined;
  useEffect(() => {
    if (prevTrustRootRef.current === effectiveTrustRootJson) return;
    prevTrustRootRef.current = effectiveTrustRootJson;
    flushBatchUpdates();

    const current = entriesRef.current;
    if (
      hasInlineTrustRoot &&
      current.length === 1 &&
      current[0] &&
      current[0].originalBundle !== null &&
      current[0].status !== 'queued' &&
      current[0].status !== 'verifying'
    ) {
      cancelRequestedRef.current = false;
      setOvbError(null);
      setRecoveryError(null);
      updateEntries((prev) =>
        prev.map((entry, idx) =>
          idx === 0 && entry.originalBundle !== null
            ? {
                ...entry,
                stale: false,
                error: null,
                status: 'queued',
              }
            : entry,
        ),
      );
      setQueueTick((t) => t + 1);
      return;
    }

    updateEntries((prev) =>
      prev.map((entry) =>
        entry.report !== null && entry.verifiedTrustRootJson !== effectiveTrustRootJson
          ? { ...entry, stale: true }
          : entry,
      ),
    );
  }, [effectiveTrustRootJson, flushBatchUpdates, hasInlineTrustRoot, updateEntries]);

  // Queue runner: single bundles run directly via VerifyApi; multi-bundle batches run
  // through VerifyWorkerPool (when Web Workers are available) or runBatchWithVerifier.
  const drainQueue = useCallback(
    async (api: VerifyApi) => {
      if (typeof api.verifyOvbBundle !== 'function') return;
      if (queueRunningRef.current) return;

      const initialQueued = entriesRef.current.filter((item) => item.status === 'queued');
      if (initialQueued.length === 0) return;

      queueRunningRef.current = true;
      cancelRequestedRef.current = false;
      const runSeq = ++batchRunSeqRef.current;
      const isBatchRun = initialQueued.length > 1;
      const totalInRun = initialQueued.length;
      let completedInRun = 0;
      let passedInRun = 0;
      let failedInRun = 0;

      if (isBatchRun) {
        setHaltedByFailFast(false);
        setBatchProgress({ completed: 0, total: totalInRun });
        announcePolite(catalogRef.current.app.ovb.batch.announceBatchStart(totalInRun));
      }

      try {
        if (!isBatchRun) {
          const nextEntry = initialQueued[0];
          if (!nextEntry) return;

          const bundleToVerify = nextEntry.activeBundle ?? nextEntry.originalBundle;
          if (!bundleToVerify) {
            updateEntries((prev) =>
              prev.map((item) =>
                item.id === nextEntry.id
                  ? {
                      ...item,
                      status: 'error',
                      error: catalogRef.current.app.ovb.batch.evictedBytesHint,
                    }
                  : item,
              ),
            );
            return;
          }

          updateEntries((prev) =>
            prev.map((item) =>
              item.id === nextEntry.id
                ? { ...item, status: 'verifying', error: null, stale: false }
                : item,
            ),
          );

          const trustRootSnapshot = effectiveTrustRootRef.current;
          const controller = new AbortController();
          activeAbortRef.current = controller;

          try {
            const report = await api.verifyOvbBundle(bundleToVerify, trustRootSnapshot, {
              timeoutMs: effectiveTimeoutMs,
              signal: controller.signal,
              locale: localeRef.current,
            });
            if (activeAbortRef.current === controller) {
              activeAbortRef.current = null;
            }
            if (!mountedRef.current || batchRunSeqRef.current !== runSeq) return;

            const stillExists = entriesRef.current.some((item) => item.id === nextEntry.id);
            if (!stillExists) return;

            const nextStatus: SessionBundleStatus = report.ok ? 'verified' : 'failed';
            updateEntries((prev) =>
              prev.map((item) =>
                item.id === nextEntry.id
                  ? {
                      ...item,
                      status: nextStatus,
                      report,
                      error: report.error,
                      verifiedTrustRootJson: trustRootSnapshot,
                      stale: effectiveTrustRootRef.current !== trustRootSnapshot,
                    }
                  : item,
              ),
            );
            announcePolite(formatVerdictAnnouncement(report));
          } catch (error: unknown) {
            if (activeAbortRef.current === controller) {
              activeAbortRef.current = null;
            }
            if (!mountedRef.current || batchRunSeqRef.current !== runSeq) return;
            const mapped = mapOvbError(error, catalogRef.current);

            if (mapped.category === 'ovb-cancelled') {
              updateEntries((prev) =>
                prev.map((item) =>
                  item.id === nextEntry.id ? { ...item, status: 'cancelled', error: null } : item,
                ),
              );
              announcePolite(mapped.summary);
              return;
            }

            const message = error instanceof Error ? error.message : String(error);
            updateEntries((prev) =>
              prev.map((item) =>
                item.id === nextEntry.id
                  ? {
                      ...item,
                      status: 'error',
                      report: null,
                      error: message,
                      verifiedTrustRootJson: trustRootSnapshot,
                      stale: false,
                    }
                  : item,
              ),
            );

            if (
              mapped.category === 'ovb-worker-timeout' ||
              mapped.category === 'ovb-worker-crash'
            ) {
              setRecoveryError({
                error: mapped,
                entryId: nextEntry.id,
                bundleName: nextEntry.name,
                operation: 'verify',
              });
              announcePolite(mapped.summary);
            } else {
              setOvbError(mapped);
            }
          }
          return;
        }

        const trustRootSnapshot = effectiveTrustRootRef.current;
        const batchController = new AbortController();
        batchAbortRef.current = batchController;
        const concurrency = clampWorkerPoolConcurrency(workerCountRef.current);
        const useFailFast = failFastRef.current;
        let autoSelectedFailure = false;

        const workItems: BatchWorkItem[] = initialQueued.map((entry) => ({
          path: entry.name,
          loadBytes: async () => {
            const blob = entry.activeBundle ?? entry.originalBundle;
            if (!blob) {
              throw new Error(catalogRef.current.app.ovb.batch.evictedBytesHint);
            }
            return readOvbBundleBytes(blob);
          },
        }));

        const batchOptions = {
          concurrency,
          failFast: useFailFast,
          trustRootJson: trustRootSnapshot,
          signal: batchController.signal,
          onItemStart: (index: number) => {
            if (!mountedRef.current || batchRunSeqRef.current !== runSeq) return;
            const target = initialQueued[index];
            if (!target) return;
            queueEntryPatch(target.id, { status: 'verifying', error: null, stale: false });
          },
          onItemComplete: (outcome: BatchItemOutcome) => {
            if (!mountedRef.current || batchRunSeqRef.current !== runSeq) return;
            const target = initialQueued[outcome.index];
            if (!target) return;

            if (outcome.status === 'skipped') {
              const skippedStatus: SessionBundleStatus =
                outcome.skipReason === 'cancelled' ? 'cancelled' : 'skipped';
              queueEntryPatch(target.id, { status: skippedStatus, error: null });
              return;
            }

            if (outcome.status === 'passed' && outcome.report) {
              const report = outcome.report;
              queueEntryPatch(target.id, {
                status: 'verified',
                report,
                error: report.error,
                verifiedTrustRootJson: trustRootSnapshot,
                stale: effectiveTrustRootRef.current !== trustRootSnapshot,
              });
              completedInRun += 1;
              passedInRun += 1;
              queueBatchProgress({ completed: completedInRun, total: totalInRun });
              announcePolite(
                catalogRef.current.app.ovb.batch.announceItemComplete(
                  completedInRun,
                  totalInRun,
                  target.name,
                  catalogRef.current.app.ovb.batch.statusVerified,
                ),
              );
              return;
            }

            if (outcome.status === 'failed' && outcome.report) {
              const report = outcome.report;
              queueEntryPatch(target.id, {
                status: 'failed',
                report,
                error: report.error,
                verifiedTrustRootJson: trustRootSnapshot,
                stale: effectiveTrustRootRef.current !== trustRootSnapshot,
              });
              if (!autoSelectedFailure && useFailFast) {
                autoSelectedFailure = true;
                setSelectedId(target.id);
              }
              completedInRun += 1;
              failedInRun += 1;
              queueBatchProgress({ completed: completedInRun, total: totalInRun });
              const shortVerdict =
                report.verdictKind === 'untrusted_signer'
                  ? catalogRef.current.app.ovb.batch.statusUntrustedSigner
                  : catalogRef.current.app.ovb.batch.statusFailed;
              announcePolite(
                catalogRef.current.app.ovb.batch.announceItemComplete(
                  completedInRun,
                  totalInRun,
                  target.name,
                  shortVerdict,
                ),
              );
              return;
            }

            const errorMessage = outcome.error ?? catalogRef.current.app.ovb.batch.statusError;
            queueEntryPatch(target.id, {
              status: 'error',
              report: null,
              error: errorMessage,
              verifiedTrustRootJson: trustRootSnapshot,
              stale: false,
            });
            completedInRun += 1;
            failedInRun += 1;
            queueBatchProgress({ completed: completedInRun, total: totalInRun });
            announcePolite(
              catalogRef.current.app.ovb.batch.announceItemComplete(
                completedInRun,
                totalInRun,
                target.name,
                catalogRef.current.app.ovb.batch.statusError,
              ),
            );
          },
          onItemsSkipped: (outcomes: BatchItemOutcome[]) => {
            if (!mountedRef.current || batchRunSeqRef.current !== runSeq) return;
            const patches = pendingEntryPatchesRef.current;
            for (const outcome of outcomes) {
              const target = initialQueued[outcome.index];
              if (!target) continue;
              const skippedStatus: SessionBundleStatus =
                outcome.status === 'skipped' && outcome.skipReason === 'cancelled'
                  ? 'cancelled'
                  : 'skipped';
              const existing = patches.get(target.id);
              patches.set(
                target.id,
                existing
                  ? { ...existing, status: skippedStatus, error: null }
                  : { status: skippedStatus, error: null },
              );
            }
            flushBatchUpdates();
          },
        };

        let runResult: { haltedByFailFast: boolean; cancelled: boolean };
        if (typeof Worker !== 'undefined') {
          if (!workerPoolRef.current || workerPoolRef.current.disposed) {
            workerPoolRef.current = new VerifyWorkerPool({ concurrency });
          } else {
            workerPoolRef.current.setConcurrency(concurrency);
          }
          runResult = await workerPoolRef.current.runBatch(workItems, batchOptions);
        } else {
          runResult = await runBatchWithVerifier(
            workItems,
            (bytes, tr) =>
              api.verifyOvbBundle(bytes, tr, {
                timeoutMs: effectiveTimeoutMs,
                locale: localeRef.current,
              }),
            batchOptions,
          );
        }

        if (batchAbortRef.current === batchController) {
          batchAbortRef.current = null;
        }
        if (!mountedRef.current || batchRunSeqRef.current !== runSeq) return;

        flushBatchUpdates({ skipProgress: true });

        if (runResult.haltedByFailFast) {
          setHaltedByFailFast(true);
        }

        if (!runResult.cancelled && !cancelRequestedRef.current && completedInRun > 0) {
          announcePolite(
            catalogRef.current.app.ovb.batch.announceBatchComplete(
              completedInRun,
              passedInRun,
              failedInRun,
            ),
          );
        }
      } finally {
        if (batchRunSeqRef.current === runSeq) {
          queueRunningRef.current = false;
          if (mountedRef.current) {
            setBatchProgress(null);
            const hasMoreQueued =
              !cancelRequestedRef.current &&
              entriesRef.current.some((item) => item.status === 'queued');
            if (hasMoreQueued) {
              setQueueTick((t) => t + 1);
            }
          }
        }
      }
    },
    [
      announcePolite,
      effectiveTimeoutMs,
      flushBatchUpdates,
      formatVerdictAnnouncement,
      queueBatchProgress,
      queueEntryPatch,
      updateEntries,
    ],
  );

  // Trigger sequential queue drain whenever WASM becomes ready or new items are queued.
  // biome-ignore lint/correctness/useExhaustiveDependencies: queueTick intentionally re-triggers queue draining
  useEffect(() => {
    if (wasm.kind !== 'ready') return;
    if (entriesRef.current.some((item) => item.status === 'queued')) {
      void drainQueue(wasm.api);
    }
  }, [wasm, queueTick, drainQueue]);

  const buildIntakeNotice = useCallback((result: DirectoryTraversalResult): string | null => {
    const b = catalogRef.current.app.ovb.batch;
    const parts: string[] = [];

    if (result.files.length === 0) {
      if (result.isDirectoryIntake || result.ignoredNonOvbCount > 0) {
        parts.push(b.intakeNoOvbFound);
      } else {
        return null;
      }
    } else if (
      result.isDirectoryIntake ||
      result.ignoredNonOvbCount > 0 ||
      result.truncatedByDepth ||
      result.truncatedByCount
    ) {
      parts.push(
        result.rootName
          ? b.intakeLoadedFromFolder(result.files.length, result.rootName)
          : b.intakeLoadedFiles(result.files.length),
      );
    } else {
      return null;
    }

    if (result.ignoredNonOvbCount > 0) {
      parts.push(b.intakeIgnoredFiles(result.ignoredNonOvbCount));
    }
    if (result.truncatedByDepth) {
      parts.push(b.intakeTruncatedDepth(MAX_TRAVERSAL_DEPTH));
    }
    if (result.truncatedByCount) {
      parts.push(b.intakeTruncatedCount(MAX_TRAVERSAL_FILES));
    }

    return parts.join(' · ');
  }, []);

  const enqueueDiscoveredFiles = useCallback(
    (discovered: readonly DiscoveredOvbFile[]) => {
      if (discovered.length === 0) return;
      cancelRequestedRef.current = false;
      setHaltedByFailFast(false);
      setRecoveryError(null);

      const created: SessionBundleEntry[] = [];
      let lastValidationError: MappedError<OvbErrorCategory> | null = null;

      for (const { path, file } of discovered) {
        const displayName = path || file.name;
        const id = `ovb-${nextEntryIdRef.current++}`;
        if (file.size === 0) {
          const mapped = mapOvbError(
            new Error(`Empty file: ${displayName} (0 bytes)`),
            catalogRef.current,
          );
          lastValidationError = mapped;
          created.push({
            id,
            name: displayName,
            sizeBytes: file.size,
            status: 'error',
            report: null,
            error: mapped.summary,
            originalBundle: null,
            activeBundle: null,
            tamperedReceiptIndex: null,
            verifiedTrustRootJson: undefined,
            stale: false,
          });
          continue;
        }
        if (file.size > MAX_UPLOAD_BYTES) {
          const mapped = mapOvbError(
            new Error(`File too large: ${displayName} (${formatBundleSize(file.size)}, max 32 MB)`),
            catalogRef.current,
          );
          lastValidationError = mapped;
          created.push({
            id,
            name: displayName,
            sizeBytes: file.size,
            status: 'error',
            report: null,
            error: mapped.summary,
            originalBundle: null,
            activeBundle: null,
            tamperedReceiptIndex: null,
            verifiedTrustRootJson: undefined,
            stale: false,
          });
          continue;
        }

        created.push({
          id,
          name: displayName,
          sizeBytes: file.size,
          status: 'queued',
          report: null,
          error: null,
          originalBundle: file,
          activeBundle: file,
          tamperedReceiptIndex: null,
          verifiedTrustRootJson: undefined,
          stale: false,
        });
      }

      if (!mountedRef.current || created.length === 0) return;

      setOvbError(lastValidationError);
      const firstNewId = created[0]?.id ?? selectedIdRef.current;
      setSelectedId(firstNewId);
      updateEntries((prev) => enforceSessionMemoryBounds([...prev, ...created], firstNewId));
      setQueueTick((t) => t + 1);
    },
    [updateEntries],
  );

  const onOvbInputChange = useCallback(
    (event: ChangeEvent<HTMLInputElement>) => {
      const files = event.target.files ? Array.from(event.target.files) : [];
      event.target.value = '';
      if (files.length === 0) return;
      setIntakeNotice(null);
      enqueueDiscoveredFiles(files.map((file) => ({ path: file.name, file })));
    },
    [enqueueDiscoveredFiles],
  );

  const onOvbFolderInputChange = useCallback(
    (event: ChangeEvent<HTMLInputElement>) => {
      const files = event.target.files ? Array.from(event.target.files) : [];
      event.target.value = '';
      if (files.length === 0) return;
      const result = collectOvbFromFileList(files, {
        isDirectorySelection: true,
        maxDepth: MAX_TRAVERSAL_DEPTH,
        maxFiles: MAX_TRAVERSAL_FILES,
      });
      setIntakeNotice(buildIntakeNotice(result));
      if (result.files.length > 0) {
        enqueueDiscoveredFiles(result.files);
      }
    },
    [buildIntakeNotice, enqueueDiscoveredFiles],
  );

  const onOvbDrop = useCallback(
    async (event: DragEvent<HTMLElement>) => {
      event.preventDefault();
      setIsDraggingOvb(false);
      const result = await collectOvbFromDataTransfer(event.dataTransfer, {
        maxDepth: MAX_TRAVERSAL_DEPTH,
        maxFiles: MAX_TRAVERSAL_FILES,
      });
      if (!mountedRef.current) return;
      setIntakeNotice(buildIntakeNotice(result));
      if (result.files.length > 0) {
        enqueueDiscoveredFiles(result.files);
      }
    },
    [buildIntakeNotice, enqueueDiscoveredFiles],
  );

  const onReverifyEntry = useCallback(
    (entryId: string) => {
      cancelRequestedRef.current = false;
      setOvbError(null);
      setRecoveryError(null);
      updateEntries((prev) =>
        prev.map((item) =>
          item.id === entryId && item.originalBundle !== null
            ? {
                ...item,
                activeBundle: item.originalBundle,
                tamperedReceiptIndex: null,
                stale: false,
                error: null,
                status: 'queued',
              }
            : item,
        ),
      );
      setQueueTick((t) => t + 1);
    },
    [updateEntries],
  );

  const onReverifyAll = useCallback(() => {
    cancelRequestedRef.current = false;
    setOvbError(null);
    setRecoveryError(null);
    let queuedCount = 0;
    updateEntries((prev) =>
      prev.map((item) => {
        if (item.originalBundle === null) return item;
        queuedCount += 1;
        return {
          ...item,
          activeBundle: item.originalBundle,
          tamperedReceiptIndex: null,
          stale: false,
          error: null,
          status: 'queued',
        };
      }),
    );
    if (queuedCount > 0) {
      setQueueTick((t) => t + 1);
    }
  }, [updateEntries]);

  const onCancelQueue = useCallback(() => {
    cancelRequestedRef.current = true;
    const patches = pendingEntryPatchesRef.current;
    const queuedCount = entriesRef.current.reduce((count, item) => {
      const status = patches.get(item.id)?.status ?? item.status;
      return status === 'queued' ? count + 1 : count;
    }, 0);
    batchAbortRef.current?.abort();
    batchAbortRef.current = null;
    const hasRemainingQueued = entriesRef.current.some(
      (item) => (pendingEntryPatchesRef.current.get(item.id)?.status ?? item.status) === 'queued',
    );
    if (hasRemainingQueued) {
      updateEntries((prev) =>
        prev.map((item) => (item.status === 'queued' ? { ...item, status: 'cancelled' } : item)),
      );
    } else if (pendingEntryPatchesRef.current.size > 0 || hasPendingBatchProgressRef.current) {
      flushBatchUpdates();
    }
    if (queuedCount > 0) {
      announcePolite(catalogRef.current.app.ovb.batch.announceQueueCancelled(queuedCount));
    }
  }, [announcePolite, flushBatchUpdates, updateEntries]);

  const onCancelVerification = useCallback(() => {
    cancelRequestedRef.current = true;
    batchRunSeqRef.current += 1;
    tamperSeqRef.current += 1;
    queueRunningRef.current = false;
    cancelScheduledBatchFlush();
    pendingBatchProgressRef.current = null;
    hasPendingBatchProgressRef.current = false;
    const controller = activeAbortRef.current;
    activeAbortRef.current = null;
    controller?.abort();
    batchAbortRef.current?.abort();
    batchAbortRef.current = null;
    setTamperRunning(false);
    setBatchProgress(null);
    updateEntries((prev) =>
      prev.map((item) =>
        item.status === 'verifying' || item.status === 'queued'
          ? { ...item, status: 'cancelled', error: null }
          : item,
      ),
    );
    announcePolite(catalogRef.current.errors.ovb.cancelled.summary);
  }, [announcePolite, cancelScheduledBatchFlush, updateEntries]);

  const onRemoveEntry = useCallback(
    (entryId: string) => {
      updateEntries((prev) => {
        const next = prev.filter((item) => item.id !== entryId);
        if (selectedIdRef.current === entryId) {
          setSelectedId(next[0]?.id ?? null);
        }
        return next;
      });
    },
    [updateEntries],
  );

  const onClearHistory = useCallback(() => {
    cancelRequestedRef.current = true;
    batchRunSeqRef.current += 1;
    queueRunningRef.current = false;
    discardPendingBatchUpdates();
    activeAbortRef.current?.abort();
    activeAbortRef.current = null;
    batchAbortRef.current?.abort();
    batchAbortRef.current = null;
    setBatchProgress(null);
    setHaltedByFailFast(false);
    setIntakeNotice(null);
    setActiveFilter('all');
    setStatusFilter('all');
    setSearchQuery('');
    setOvbError(null);
    setRecoveryError(null);
    updateEntries(() => []);
    setSelectedId(null);
    announcePolite(catalogRef.current.app.ovb.batch.announceHistoryCleared);
  }, [announcePolite, discardPendingBatchUpdates, updateEntries]);

  const selectedEntry = useMemo(
    () => entries.find((item) => item.id === selectedId) ?? entries[0] ?? null,
    [entries, selectedId],
  );

  const onSimulateTamper = useCallback(
    (receiptIndex: number) => {
      if (wasm.kind !== 'ready' || tamperRunning) return;
      if (!selectedEntry?.originalBundle) return;
      if (typeof wasm.api.tamperOvbReceiptByte !== 'function') return;

      const targetId = selectedEntry.id;
      const targetName = selectedEntry.name;
      const originalBundle = selectedEntry.originalBundle;
      const trustRootSnapshot = effectiveTrustRootRef.current;
      const seq = ++tamperSeqRef.current;

      activeAbortRef.current?.abort();
      const controller = new AbortController();
      activeAbortRef.current = controller;

      setTamperRunning(true);
      setOvbError(null);
      setRecoveryError(null);
      updateEntries((prev) =>
        prev.map((item) =>
          item.id === targetId ? { ...item, status: 'verifying', error: null } : item,
        ),
      );

      void wasm.api
        .tamperOvbReceiptByte(originalBundle, receiptIndex, {
          timeoutMs: effectiveTimeoutMs,
          signal: controller.signal,
        })
        .then((tamperedBytes) => {
          if (!mountedRef.current || tamperSeqRef.current !== seq) return;
          if (tamperedBytes.length === 0) {
            if (activeAbortRef.current === controller) {
              activeAbortRef.current = null;
            }
            const mapped = mapOvbError(
              new Error(catalogRef.current.app.ovb.tamperFailedError),
              catalogRef.current,
            );
            setOvbError(mapped);
            updateEntries((prev) =>
              prev.map((item) =>
                item.id === targetId
                  ? {
                      ...item,
                      status: 'error',
                      error: mapped.summary,
                    }
                  : item,
              ),
            );
            setTamperRunning(false);
            announcePolite(mapped.summary);
            return;
          }
          const tamperedBlob = bytesToBlob(tamperedBytes);
          return wasm.api
            .verifyOvbBundle(tamperedBlob, trustRootSnapshot, {
              timeoutMs: effectiveTimeoutMs,
              signal: controller.signal,
              locale: localeRef.current,
            })
            .then((report) => {
              if (activeAbortRef.current === controller) {
                activeAbortRef.current = null;
              }
              if (!mountedRef.current || tamperSeqRef.current !== seq) return;
              updateEntries((prev) =>
                prev.map((item) =>
                  item.id === targetId
                    ? {
                        ...item,
                        activeBundle: tamperedBlob,
                        tamperedReceiptIndex: receiptIndex,
                        report,
                        status: report.ok ? 'verified' : 'failed',
                        error: report.error,
                        verifiedTrustRootJson: trustRootSnapshot,
                        stale: effectiveTrustRootRef.current !== trustRootSnapshot,
                      }
                    : item,
                ),
              );
              setTamperRunning(false);
              announcePolite(formatVerdictAnnouncement(report));
            });
        })
        .catch((error: unknown) => {
          if (activeAbortRef.current === controller) {
            activeAbortRef.current = null;
          }
          if (!mountedRef.current || tamperSeqRef.current !== seq) return;
          const mapped = mapOvbError(error, catalogRef.current);
          if (mapped.category === 'ovb-cancelled') {
            updateEntries((prev) =>
              prev.map((item) =>
                item.id === targetId ? { ...item, status: 'cancelled', error: null } : item,
              ),
            );
            setTamperRunning(false);
            announcePolite(mapped.summary);
            return;
          }
          const message = error instanceof Error ? error.message : String(error);
          updateEntries((prev) =>
            prev.map((item) =>
              item.id === targetId ? { ...item, status: 'error', error: message } : item,
            ),
          );
          if (mapped.category === 'ovb-worker-timeout' || mapped.category === 'ovb-worker-crash') {
            setRecoveryError({
              error: mapped,
              entryId: targetId,
              bundleName: targetName,
              operation: 'tamper',
              receiptIndex,
            });
          } else {
            setOvbError(mapped);
          }
          setTamperRunning(false);
          announcePolite(mapped.summary);
        });
    },
    [
      wasm,
      tamperRunning,
      selectedEntry,
      effectiveTimeoutMs,
      announcePolite,
      formatVerdictAnnouncement,
      updateEntries,
    ],
  );

  const onRecoveryLoadAnother = useCallback(() => {
    setRecoveryError(null);
    previousFocusRef.current = null;
    openFilePickerRef.current?.();
  }, []);

  const onRecoveryRetry = useCallback(() => {
    if (!recoveryError) return;
    const { entryId, operation, receiptIndex } = recoveryError;
    setRecoveryError(null);
    previousFocusRef.current = null;
    if (operation === 'tamper' && receiptIndex !== undefined) {
      onSimulateTamper(receiptIndex);
    } else {
      onReverifyEntry(entryId);
    }
  }, [recoveryError, onSimulateTamper, onReverifyEntry]);

  const onRestoreSelected = useCallback(() => {
    if (!selectedEntry) return;
    onReverifyEntry(selectedEntry.id);
  }, [selectedEntry, onReverifyEntry]);

  const toExportEntries = useCallback(
    (): BatchOvbExportEntry[] =>
      entries
        .filter((entry) => entry.status !== 'skipped')
        .map((entry) => ({
          name: entry.name,
          sizeBytes: entry.sizeBytes,
          status: entry.status,
          report: entry.report,
          error: entry.error,
        })),
    [entries],
  );

  const onExportBatchJson = useCallback(() => {
    if (entries.length === 0) return;
    const { filename } = downloadBatchOvbReportJson(toExportEntries());
    announcePolite(catalogRef.current.app.ovb.batch.announceExportedJson(filename));
  }, [entries.length, toExportEntries, announcePolite]);

  const onExportBatchCsv = useCallback(() => {
    if (entries.length === 0) return;
    const { filename } = downloadBatchOvbReportCsv(toExportEntries());
    announcePolite(catalogRef.current.app.ovb.batch.announceExportedCsv(filename));
  }, [entries.length, toExportEntries, announcePolite]);

  const onExportBatchSarif = useCallback(() => {
    if (entries.length === 0) return;
    const { filename } = downloadBatchOvbReportSarif(toExportEntries());
    announcePolite(catalogRef.current.app.ovb.batch.announceExportedSarif(filename));
  }, [entries.length, toExportEntries, announcePolite]);

  const normalizedSearch = searchQuery.trim().toLowerCase();
  const filteredEntries = useMemo(() => {
    return entries.filter((entry) => {
      if (activeFilter === 'passed' && entry.status !== 'verified') return false;
      if (activeFilter === 'failed' && entry.status !== 'failed' && entry.status !== 'error') {
        return false;
      }
      if (activeFilter === 'skipped' && entry.status !== 'skipped') return false;
      if (statusFilter === 'verified' && entry.status !== 'verified') return false;
      if (statusFilter === 'failed' && entry.status !== 'failed' && entry.status !== 'error') {
        return false;
      }
      if (statusFilter === 'pending' && entry.status !== 'queued' && entry.status !== 'verifying') {
        return false;
      }
      if (normalizedSearch && !entry.name.toLowerCase().includes(normalizedSearch)) {
        return false;
      }
      return true;
    });
  }, [entries, activeFilter, statusFilter, normalizedSearch]);

  const filteredEntriesRef = useRef(filteredEntries);
  filteredEntriesRef.current = filteredEntries;

  const handleRowKeyDown = useCallback(
    (event: KeyboardEvent<HTMLButtonElement>, rowIndex: number) => {
      const currentFiltered = filteredEntriesRef.current;
      if (currentFiltered.length === 0) return;
      let targetIndex: number | null = null;
      if (event.key === 'ArrowDown') {
        targetIndex = Math.min(currentFiltered.length - 1, rowIndex + 1);
      } else if (event.key === 'ArrowUp') {
        targetIndex = Math.max(0, rowIndex - 1);
      } else if (event.key === 'Home') {
        targetIndex = 0;
      } else if (event.key === 'End') {
        targetIndex = currentFiltered.length - 1;
      }
      if (targetIndex === null || targetIndex === rowIndex) return;
      event.preventDefault();
      const targetEntry = currentFiltered[targetIndex];
      if (targetEntry) {
        rowButtonRefs.current.get(targetEntry.id)?.focus();
      }
    },
    [],
  );

  const onSelectEntry = useCallback((entryId: string) => {
    setSelectedId(entryId);
  }, []);

  const registerRowButtonRef = useCallback((entryId: string, node: HTMLButtonElement | null) => {
    if (node) {
      rowButtonRefs.current.set(entryId, node);
    } else {
      rowButtonRefs.current.delete(entryId);
    }
  }, []);

  const summary = useMemo(() => {
    let passed = 0;
    let failed = 0;
    let pending = 0;
    let skipped = 0;
    let staleCount = 0;
    let reverifiableCount = 0;
    for (const entry of entries) {
      if (entry.status === 'verified') passed += 1;
      else if (entry.status === 'failed' || entry.status === 'error') failed += 1;
      else if (entry.status === 'queued' || entry.status === 'verifying') pending += 1;
      else if (entry.status === 'skipped' || entry.status === 'cancelled') skipped += 1;
      if (entry.stale) staleCount += 1;
      if (entry.originalBundle !== null) reverifiableCount += 1;
    }
    return {
      total: entries.length,
      passed,
      failed,
      pending,
      skipped,
      staleCount,
      reverifiableCount,
    };
  }, [entries]);

  const passedPct = summary.total > 0 ? Math.round((summary.passed / summary.total) * 100) : 0;
  const failedPct = summary.total > 0 ? Math.round((summary.failed / summary.total) * 100) : 0;

  const ovbReport = selectedEntry?.report ?? null;
  const ovbVerifying =
    selectedEntry?.status === 'verifying' || selectedEntry?.status === 'queued' || tamperRunning;
  const isUntrustedSigner =
    ovbReport !== null && !ovbReport.ok && ovbReport.verdictKind === 'untrusted_signer';
  const isWasmReady = wasm.kind === 'ready';

  const trustRootStatusBadge =
    trustRootValidation !== null ? (
      <span
        className={`ovb-pill ovb-pill--compact ${
          trustRootValidation.ok ? 'ovb-pill--verified ovb-tabular-nums' : 'ovb-pill--error'
        }`}
        data-testid="ovb-active-trust-root-status"
      >
        {trustRootValidation.ok
          ? catalog.trustRoots.summaryBar.validKeys(trustRootValidation.keyCount)
          : catalog.trustRoots.summaryBar.invalidProfile}
      </span>
    ) : fallbackTrustRootKeyCount !== null ? (
      <span
        className="ovb-pill ovb-pill--compact ovb-pill--verified ovb-tabular-nums"
        data-testid="ovb-active-trust-root-status"
      >
        {catalog.trustRoots.summaryBar.validKeys(fallbackTrustRootKeyCount)}
      </span>
    ) : wasm.kind === 'loading' ? (
      <span
        className="ovb-pill ovb-pill--compact ovb-pill--pending"
        data-testid="ovb-active-trust-root-status"
      >
        {catalog.trustRoots.summaryBar.validating}
      </span>
    ) : null;

  return (
    <>
      {trustRootContext !== null && (
        <div className="ovb-trust-root-strip" data-testid="ovb-active-trust-root-strip">
          <div className="ovb-trust-root-strip__info">
            <KeyRound
              size={16}
              strokeWidth={1.75}
              className="ovb-trust-root-strip__icon"
              aria-hidden="true"
            />
            <span className="ovb-trust-root-strip__text">
              {catalog.trustRoots.summaryBar.label}{' '}
              <strong
                className="ovb-trust-root-strip__name"
                data-testid="ovb-active-trust-root-name"
              >
                {trustRootContext.activeProfile.name}
              </strong>
            </span>
            {trustRootStatusBadge}
          </div>
          {onOpenTrustRoots && (
            <button
              type="button"
              className="ovb-trust-root-strip__action"
              data-testid="ovb-active-trust-root-manage-btn"
              onClick={onOpenTrustRoots}
            >
              {catalog.trustRoots.summaryBar.manageButton}
            </button>
          )}
        </div>
      )}

      {/* Top Card: Folder & Multi-File .ovb Dropzone + Worker Pool Controls */}
      <section className="ovb-card ovb-batch-toolbar-card">
        <div className="ovb-card__header">
          <h2 className="ovb-card__title">{catalog.app.ovb.bundleCardTitle}</h2>
          <span className="ovb-mono-muted">{catalog.app.ovb.bundleFormatTag}</span>
        </div>

        <section
          aria-label={catalog.app.ovb.batch.dropzoneTitle}
          className={`ovb-dropzone ${isDraggingOvb ? 'ovb-dropzone--dragging' : ''}`}
          data-testid="ovb-dropzone"
          onDragOver={(e) => {
            e.preventDefault();
            setIsDraggingOvb(true);
          }}
          onDragLeave={() => setIsDraggingOvb(false)}
          onDrop={onOvbDrop}
        >
          <div className="ovb-dropzone__info">
            <div className="ovb-dropzone__icon" aria-hidden="true">
              <Package size={20} strokeWidth={1.75} />
            </div>
            <div className="ovb-dropzone__meta">
              <span className="ovb-mono-strong" data-testid="ovb-bundle-summary">
                {catalog.app.ovb.batch.dropzoneTitle}
              </span>
              <span className="ovb-text-muted">{catalog.app.ovb.batch.dropzoneSubtitle}</span>
            </div>
          </div>

          <div className="ovb-dropzone__actions">
            {ovbVerifying && (
              <button
                type="button"
                className="ovb-btn ovb-btn--secondary"
                data-testid="btn-cancel-ovb"
                onClick={onCancelVerification}
              >
                <XCircle size={16} strokeWidth={1.75} aria-hidden="true" />
                <span>{catalog.app.ovb.cancelButton}</span>
              </button>
            )}
            <button
              ref={reverifyButtonRef}
              type="button"
              className="ovb-btn ovb-btn--primary"
              data-testid="btn-reverify-ovb"
              disabled={
                wasm.kind !== 'ready' ||
                summary.reverifiableCount === 0 ||
                summary.pending > 0 ||
                tamperRunning
              }
              onClick={onReverifyAll}
            >
              <RefreshCw size={16} strokeWidth={1.75} aria-hidden="true" />
              <span>{catalog.app.ovb.batch.reverifyAllButton}</span>
            </button>
            <HiddenFileTrigger
              accept=".ovb,.zip,application/zip"
              multiple
              inputTestId="ovb-file-input"
              onChange={onOvbInputChange}
            >
              {({ open }) => {
                openFilePickerRef.current = open;
                return (
                  <button
                    type="button"
                    className="ovb-btn ovb-btn--secondary"
                    data-testid="btn-upload-ovb"
                    onClick={open}
                  >
                    <Upload size={16} strokeWidth={1.75} aria-hidden="true" />
                    <span>{catalog.app.ovb.batch.addFilesButton}</span>
                  </button>
                );
              }}
            </HiddenFileTrigger>
            {canSelectDirectory && (
              <HiddenFileTrigger
                directory
                inputTestId="ovb-folder-input"
                onChange={onOvbFolderInputChange}
              >
                {({ open }) => (
                  <button
                    type="button"
                    className="ovb-btn ovb-btn--secondary"
                    data-testid="btn-select-folder"
                    onClick={open}
                  >
                    <FolderOpen size={16} strokeWidth={1.75} aria-hidden="true" />
                    <span>{catalog.app.ovb.batch.selectFolderButton}</span>
                  </button>
                )}
              </HiddenFileTrigger>
            )}
          </div>
        </section>

        {/* Batch Controls Bar: Concurrency (1..4) + Fail-Fast Switch + Intake Status */}
        <div className="ovb-batch-controls-bar">
          <div className="ovb-batch-controls">
            <div className="ovb-worker-select-wrap">
              <label htmlFor={workersSelectId} className="ovb-worker-select-label">
                {catalog.app.ovb.batch.workersLabel}
              </label>
              <select
                id={workersSelectId}
                className="ovb-worker-select"
                data-testid="batch-workers-select"
                aria-label={catalog.app.ovb.batch.workersAriaLabel}
                value={String(workerCount)}
                onChange={(e) => {
                  const next = clampWorkerPoolConcurrency(Number(e.target.value));
                  setWorkerCount(next);
                }}
              >
                {Array.from({ length: MAX_WORKER_POOL_SIZE }, (_, idx) => {
                  const count = idx + 1;
                  return (
                    <option key={count} value={String(count)}>
                      {count}
                    </option>
                  );
                })}
              </select>
            </div>

            <div className="ovb-switch-wrap">
              <button
                id={failFastSwitchId}
                type="button"
                role="switch"
                aria-checked={failFast}
                aria-label={catalog.app.ovb.batch.failFastLabel}
                data-testid="batch-fail-fast-toggle"
                className={`ovb-switch ${failFast ? 'ovb-switch--on' : ''}`}
                onClick={() => setFailFast((prev) => !prev)}
              >
                <span className="ovb-switch__thumb" aria-hidden="true" />
              </button>
              <label htmlFor={failFastSwitchId} className="ovb-switch-label">
                {catalog.app.ovb.batch.failFastLabel}
              </label>
            </div>
          </div>

          {(intakeNotice !== null || haltedByFailFast) && (
            <div className="ovb-dropzone-notice" data-testid="ovb-intake-notice" role="status">
              <Info
                size={15}
                strokeWidth={1.75}
                className="ovb-dropzone-notice__icon"
                aria-hidden="true"
              />
              <span>
                {intakeNotice}
                {haltedByFailFast && (
                  <span className="ovb-batch-progress__halted">
                    {intakeNotice ? ' · ' : ''}
                    {catalog.app.ovb.batch.haltedOnFailure}
                  </span>
                )}
              </span>
            </div>
          )}
        </div>

        {!canSelectDirectory && (
          <p
            className="ovb-intake-notice"
            data-testid="batch-directory-fallback-notice"
            role="status"
          >
            <Info size={14} strokeWidth={1.75} aria-hidden="true" />
            <span>{catalog.app.ovb.batch.directoryFallbackNotice}</span>
          </p>
        )}

        {ovbError !== null && (
          <div className="ovb-error-banner" data-testid="ovb-error-banner" role="alert">
            <AlertCircle
              size={16}
              strokeWidth={1.75}
              className="ovb-error-banner__icon"
              aria-hidden="true"
            />
            <div className="ovb-error-banner__content">
              <strong className="ovb-error-banner__summary">{ovbError.summary}</strong>
              <span className="ovb-error-banner__hint">{ovbError.hint}</span>
              {ovbError.docsUrl && (
                <div className="ovb-error-meta">
                  <TroubleshootingLink href={ovbError.docsUrl} testId="ovb-error-docs-link" />
                </div>
              )}
            </div>
            <button
              type="button"
              className="ovb-error-banner__dismiss"
              data-testid="btn-dismiss-ovb-error"
              aria-label={catalog.app.ovb.dismissErrorAriaLabel}
              onClick={() => setOvbError(null)}
            >
              <X size={15} strokeWidth={2} aria-hidden="true" />
            </button>
          </div>
        )}
      </section>

      {/* Split Triage Workspace: Left Release Queue + Right Audit Inspector */}
      <div className="ovb-batch-workspace" data-testid="ovb-batch-workspace">
        <section
          className="ovb-card ovb-batch-queue"
          data-testid="batch-queue-panel"
          aria-label={catalog.app.ovb.batch.historyTableAriaLabel}
        >
          <div className="ovb-batch-queue__header">
            <div className="ovb-history-card__header">
              <div className="ovb-history-card__title-group">
                <h2 className="ovb-card__title">{catalog.app.ovb.batch.historyTitle}</h2>
                <div className="ovb-batch-summary" data-testid="ovb-batch-summary">
                  <span className="ovb-mono-muted ovb-tabular-nums">
                    {catalog.app.ovb.batch.summaryCounts(
                      summary.total,
                      summary.passed,
                      summary.failed,
                      summary.pending,
                      summary.skipped,
                    )}
                  </span>
                  {summary.total > 0 && (
                    <div className="ovb-batch-bar" aria-hidden="true">
                      {passedPct > 0 && (
                        <div
                          className="ovb-batch-bar__segment ovb-batch-bar__segment--verified"
                          style={{ width: `${passedPct}%` }}
                        />
                      )}
                      {failedPct > 0 && (
                        <div
                          className="ovb-batch-bar__segment ovb-batch-bar__segment--error"
                          style={{ width: `${failedPct}%` }}
                        />
                      )}
                    </div>
                  )}
                </div>
              </div>

              <div className="ovb-history-card__actions">
                {summary.pending > 0 && (
                  <button
                    type="button"
                    className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                    data-testid="btn-cancel-batch"
                    onClick={onCancelQueue}
                  >
                    <XCircle size={14} strokeWidth={1.75} aria-hidden="true" />
                    <span>{catalog.app.ovb.batch.cancelQueueButton}</span>
                  </button>
                )}
                <button
                  type="button"
                  className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                  data-testid="btn-export-batch-json"
                  disabled={entries.length === 0}
                  onClick={onExportBatchJson}
                >
                  <Download size={14} strokeWidth={1.75} aria-hidden="true" />
                  <span>{catalog.app.ovb.batch.exportJsonButton}</span>
                </button>
                <button
                  type="button"
                  className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                  data-testid="btn-export-batch-csv"
                  disabled={entries.length === 0}
                  onClick={onExportBatchCsv}
                >
                  <Download size={14} strokeWidth={1.75} aria-hidden="true" />
                  <span>{catalog.app.ovb.batch.exportCsvButton}</span>
                </button>
              </div>
            </div>

            {batchProgress !== null && (
              <div
                className="ovb-batch-progress"
                data-testid="ovb-batch-progress"
                role="progressbar"
                aria-label={catalog.app.ovb.batch.progressLabel(
                  batchProgress.completed,
                  batchProgress.total,
                )}
                aria-valuemin={0}
                aria-valuemax={batchProgress.total}
                aria-valuenow={batchProgress.completed}
              >
                <span className="ovb-mono-muted ovb-tabular-nums">
                  {catalog.app.ovb.batch.progressLabel(
                    batchProgress.completed,
                    batchProgress.total,
                  )}
                </span>
                <div className="ovb-batch-progress__track" aria-hidden="true">
                  <div
                    className="ovb-batch-progress__fill"
                    style={{
                      width: `${
                        batchProgress.total > 0
                          ? Math.round((batchProgress.completed / batchProgress.total) * 100)
                          : 0
                      }%`,
                    }}
                  />
                </div>
              </div>
            )}

            {summary.staleCount > 0 && (
              <AlertBanner
                variant="warning"
                role="status"
                className="ovb-stale-banner"
                data-testid="ovb-stale-trust-root-banner"
                description={catalog.app.ovb.batch.staleNotice}
                action={
                  <Button
                    type="button"
                    variant="primary"
                    size="sm"
                    data-testid="btn-reverify-stale-all"
                    disabled={wasm.kind !== 'ready' || summary.reverifiableCount === 0}
                    onClick={onReverifyAll}
                  >
                    <RefreshCw size={14} strokeWidth={1.75} aria-hidden="true" />
                    <span>{catalog.app.ovb.batch.reverifyAllButton}</span>
                  </Button>
                }
              />
            )}
          </div>

          {/* Segmented Filter Controls (All / Failed / Passed / Skipped) + Secondary Actions */}
          <div className="ovb-batch-filters-toolbar">
            <SegmentedControl
              className="ovb-batch-filters"
              aria-label={catalog.app.ovb.batch.filtersAriaLabel}
            >
              <SegmentedControlItem
                pressed={activeFilter === 'all'}
                data-testid="batch-filter-all"
                onClick={() => {
                  setActiveFilter('all');
                  setStatusFilter('all');
                }}
              >
                {catalog.app.ovb.batch.filterAll(summary.total)}
              </SegmentedControlItem>
              <SegmentedControlItem
                pressed={activeFilter === 'failed'}
                data-testid="batch-filter-failed"
                onClick={() => {
                  setActiveFilter('failed');
                  setStatusFilter('all');
                }}
              >
                {catalog.app.ovb.batch.filterFailed(summary.failed)}
              </SegmentedControlItem>
              <SegmentedControlItem
                pressed={activeFilter === 'passed'}
                data-testid="batch-filter-passed"
                onClick={() => {
                  setActiveFilter('passed');
                  setStatusFilter('all');
                }}
              >
                {catalog.app.ovb.batch.filterPassed(summary.passed)}
              </SegmentedControlItem>
              <SegmentedControlItem
                pressed={activeFilter === 'skipped'}
                data-testid="batch-filter-skipped"
                onClick={() => {
                  setActiveFilter('skipped');
                  setStatusFilter('all');
                }}
              >
                {catalog.app.ovb.batch.filterSkipped(summary.skipped)}
              </SegmentedControlItem>
            </SegmentedControl>

            <div className="ovb-batch-filters__actions">
              <button
                type="button"
                className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                data-testid="btn-export-batch-sarif"
                disabled={entries.length === 0}
                onClick={onExportBatchSarif}
              >
                <Download size={14} strokeWidth={1.75} aria-hidden="true" />
                <span>{catalog.app.ovb.batch.exportSarifButton}</span>
              </button>
              <button
                type="button"
                className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                data-testid="btn-clear-history"
                disabled={entries.length === 0}
                onClick={onClearHistory}
              >
                <Trash2 size={14} strokeWidth={1.75} aria-hidden="true" />
                <span>{catalog.app.ovb.batch.clearHistoryButton}</span>
              </button>
            </div>
          </div>

          {/* Path Search Input */}
          <div className="ovb-batch-search">
            <Search
              size={14}
              strokeWidth={1.75}
              className="ovb-batch-search__icon"
              aria-hidden="true"
            />
            <input
              type="search"
              className="ovb-batch-search__input"
              data-testid="batch-path-search"
              aria-label={catalog.app.ovb.batch.searchAriaLabel}
              placeholder={catalog.app.ovb.batch.searchPlaceholder}
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
          </div>

          {entries.length > 0 && (
            <div className="ovb-history-triage" data-testid="ovb-history-triage">
              <SegmentedControl
                className="ovb-filter-tabs"
                aria-label={catalog.app.ovb.batch.filterTabsAriaLabel}
              >
                {(
                  [
                    {
                      key: 'all' as const,
                      label: catalog.app.ovb.batch.filterAll(summary.total),
                    },
                    {
                      key: 'verified' as const,
                      label: catalog.app.ovb.batch.filterVerified(summary.passed),
                    },
                    {
                      key: 'failed' as const,
                      label: catalog.app.ovb.batch.filterFailed(summary.failed),
                    },
                    {
                      key: 'pending' as const,
                      label: catalog.app.ovb.batch.filterPending(summary.pending),
                    },
                  ] as const
                ).map((tab) => {
                  const isActive = statusFilter === tab.key;
                  return (
                    <SegmentedControlItem
                      key={tab.key}
                      pressed={isActive}
                      data-testid={`ovb-filter-tab-${tab.key}`}
                      onClick={() => {
                        setStatusFilter(tab.key);
                        setActiveFilter('all');
                      }}
                    >
                      {tab.label}
                    </SegmentedControlItem>
                  );
                })}
              </SegmentedControl>

              <div className="ovb-history-search">
                <Search
                  size={15}
                  strokeWidth={1.75}
                  className="ovb-history-search__icon"
                  aria-hidden="true"
                />
                <input
                  type="search"
                  className="ovb-history-search__input"
                  data-testid="ovb-history-search"
                  aria-label={catalog.app.ovb.batch.searchAriaLabel}
                  placeholder={catalog.app.ovb.batch.searchPlaceholder}
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                />
              </div>
            </div>
          )}

          {entries.length === 0 ? (
            <p className="ovb-text-muted ovb-history-empty" data-testid="ovb-history-empty">
              {catalog.app.ovb.batch.emptyHistory}
            </p>
          ) : filteredEntries.length === 0 ? (
            <p className="ovb-text-muted ovb-history-empty" data-testid="ovb-history-no-matches">
              {catalog.app.ovb.batch.noFilterMatches}
            </p>
          ) : (
            <div className="ovb-batch-list" data-testid="ovb-history-table">
              {filteredEntries.map((entry, rowIndex) => (
                <OvbBatchRow
                  key={entry.id}
                  entry={entry}
                  rowIndex={rowIndex}
                  isSelected={selectedEntry?.id === entry.id}
                  isWasmReady={isWasmReady}
                  batchCatalog={catalog.app.ovb.batch}
                  onSelect={onSelectEntry}
                  onKeyDown={handleRowKeyDown}
                  onReverify={onReverifyEntry}
                  onRemove={onRemoveEntry}
                  registerButtonRef={registerRowButtonRef}
                />
              ))}
            </div>
          )}
        </section>

        <div className="ovb-batch-inspector-col" data-testid="batch-inspector-panel">
          {isUntrustedSigner && (
            <AlertBanner
              variant="warning"
              role="status"
              data-testid="ovb-untrusted-signer-warning"
              title={catalog.app.ovb.verdicts.untrusted_signer.title}
              description={catalog.app.ovb.verdicts.untrusted_signer.description}
              action={
                onOpenTrustRoots ? (
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    data-testid="ovb-untrusted-manage-trust-roots-btn"
                    onClick={onOpenTrustRoots}
                  >
                    {catalog.trustRoots.summaryBar.manageButton}
                  </Button>
                ) : undefined
              }
            />
          )}

          {selectedEntry && (
            <div className="ovb-card__title-stack">
              <h2 className="ovb-card__title">{catalog.app.ovb.resultsTitle}</h2>
              <span className="ovb-mono-muted" data-testid="ovb-selected-bundle-name">
                {selectedEntry.name}
              </span>
            </div>
          )}

          {/* Audit Console bound to the selected session entry */}
          <OvbAuditConsole
            bundleName={selectedEntry?.name ?? DEMO_OVB_FILENAME}
            report={ovbReport}
            verifying={ovbVerifying}
            disabled={
              wasm.kind !== 'ready' || !selectedEntry || selectedEntry.originalBundle === null
            }
            tamperedReceiptIndex={selectedEntry?.tamperedReceiptIndex ?? null}
            catalog={catalog}
            suppressVerdictLiveRegion={hasLiveAnnouncer}
            onSimulateTamper={onSimulateTamper}
            onRestoreOriginal={onRestoreSelected}
          />
        </div>
      </div>

      {recoveryError !== null && (
        <div
          className="ovb-recovery-backdrop"
          data-testid="ovb-recovery-modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby={modalTitleId}
          aria-describedby={modalDescId}
        >
          <div ref={modalRef} className="ovb-recovery-modal" data-testid="ovb-recovery-modal">
            <div className="ovb-recovery-modal__header">
              <div className="ovb-recovery-modal__heading">
                <div className="ovb-recovery-modal__icon" aria-hidden="true">
                  <AlertCircle size={20} strokeWidth={1.75} />
                </div>
                <div className="ovb-recovery-modal__titles">
                  <h2 id={modalTitleId} className="ovb-recovery-modal__title">
                    {recoveryError.error.summary}
                  </h2>
                  <span className="ovb-recovery-modal__tag" data-testid="ovb-recovery-context-tag">
                    {recoveryError.error.category === 'ovb-worker-timeout'
                      ? catalog.app.ovb.recoveryModal.timeoutLimitTag(
                          recoveryError.bundleName,
                          Math.max(1, Math.round(effectiveTimeoutMs / 1000)),
                        )
                      : catalog.app.ovb.recoveryModal.crashTag(recoveryError.bundleName)}
                  </span>
                </div>
              </div>
              <button
                ref={modalCloseBtnRef}
                type="button"
                className="ovb-recovery-modal__close"
                data-testid="btn-recovery-close"
                aria-label={catalog.app.ovb.recoveryModal.closeAriaLabel}
                onClick={dismissRecoveryModal}
              >
                <X size={18} strokeWidth={1.75} aria-hidden="true" />
              </button>
            </div>

            <div className="ovb-recovery-modal__body">
              <p id={modalDescId} className="ovb-recovery-modal__hint">
                {recoveryError.error.hint}
              </p>
              <div className="ovb-error-meta">
                {recoveryError.error.docsUrl && (
                  <TroubleshootingLink
                    href={recoveryError.error.docsUrl}
                    testId="ovb-recovery-error-docs-link"
                  />
                )}
                <TechnicalDetails
                  detail={recoveryError.error.rawDetail}
                  ariaLabel={catalog.app.ovb.errorDetailsAriaLabel}
                  testIdPrefix="ovb-recovery-error"
                />
              </div>
            </div>

            <div className="ovb-recovery-modal__footer">
              <button
                type="button"
                className="ovb-btn ovb-btn--ghost"
                data-testid="btn-recovery-dismiss"
                onClick={dismissRecoveryModal}
              >
                {catalog.app.ovb.recoveryModal.dismissButton}
              </button>
              <div className="ovb-recovery-modal__actions">
                <button
                  type="button"
                  className="ovb-btn ovb-btn--secondary"
                  data-testid="btn-recovery-load-another"
                  onClick={onRecoveryLoadAnother}
                >
                  {catalog.app.ovb.recoveryModal.loadAnotherButton}
                </button>
                <button
                  type="button"
                  className="ovb-btn ovb-btn--primary"
                  data-testid="btn-recovery-retry"
                  disabled={wasm.kind !== 'ready'}
                  onClick={onRecoveryRetry}
                >
                  {catalog.app.ovb.recoveryModal.retryButton}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
