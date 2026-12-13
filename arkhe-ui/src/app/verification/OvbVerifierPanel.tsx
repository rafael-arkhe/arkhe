import {
  HiddenFileTrigger,
  LiveAnnouncerContext,
  TechnicalDetails,
  useLiveAnnouncer,
  useLocale,
} from '@arkhe/ui';
import {
  AlertCircle,
  AlertTriangle,
  Bug,
  CheckCircle2,
  Download,
  FolderOpen,
  FolderUp,
  Layers,
  Package,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Upload,
  X,
} from 'lucide-react';
import {
  type ChangeEvent,
  type DragEvent,
  useCallback,
  useContext,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from 'react';

import { type MappedError, mapOvbError, type OvbErrorCategory } from '../error-mapper';
import { OvbMetadataCard } from '../OvbMetadataCard';
import { OvbPhaseAccordion } from '../OvbPhaseAccordion';
import { DEMO_OVB_FILENAME, getDemoOvbBytes } from '../ovb-demo-fixture';
import {
  buildExportFilename,
  downloadBatchReportJson,
  downloadTextFile,
  formatCliOvbJson,
  formatReceiptsCsv,
} from '../ovb-export';
import { useOptionalTrustRoots } from '../TrustRootProvider';
import { DEFAULT_EPHEMERAL_TIMEOUT_MS, type OvbVerificationReport } from '../verify-protocol';
import {
  type BatchItemOutcome,
  type BatchSkipReason,
  type BatchWorkItem,
  clampWorkerPoolConcurrency,
  createVerifyWorkerPool,
  defaultWorkerPoolConcurrency,
  MAX_WORKER_POOL_SIZE,
  runBatchWithVerifier,
  type VerifyApi,
  type VerifyWorkerPool,
} from '../verify-worker-pool';
import {
  collectOvbFromDataTransfer,
  collectOvbFromFileList,
  type DirectoryTraversalResult,
  MAX_TRAVERSAL_DEPTH,
  MAX_TRAVERSAL_FILES,
  supportsDirectorySelection,
} from './ovb-directory-intake';
import type { WasmState } from './shared-ui';

const MAX_UPLOAD_BYTES = 32 * 1024 * 1024;
const TARGET_TAMPER_RECEIPT_INDEX = 3; // recibo #04 (0-based)
const COPY_FEEDBACK_MS = 1500;
const WORKER_COUNT_OPTIONS = [1, 2, 3, 4] as const;

const FOCUSABLE_SELECTOR = [
  'button:not([disabled])',
  'input:not([disabled])',
  'textarea:not([disabled])',
  'select:not([disabled])',
  'a[href]',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

type BatchItemStatus = 'queued' | 'verifying' | 'passed' | 'failed' | 'error' | 'skipped';
type BatchFilter = 'all' | 'passed' | 'failed' | 'skipped';

interface BatchBundleItem {
  id: string;
  path: string;
  file: File;
  status: BatchItemStatus;
  skipReason: BatchSkipReason | null;
  report: OvbVerificationReport | null;
  error: string | null;
  originalBytes: Uint8Array | null;
  activeBytes: Uint8Array | null;
  isTampered: boolean;
}

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) => !el.hasAttribute('aria-hidden') && el.tabIndex !== -1,
  );
}

function isFatalWorkerCategory(category: OvbErrorCategory): boolean {
  return category === 'ovb-worker-crash' || category === 'ovb-worker-timeout';
}

function shortenReceiptDigest(hex: string | null): string {
  if (!hex) return 'blake3:—';
  if (hex.length <= 12) return `blake3:${hex}`;
  return `blake3:${hex.slice(0, 6)}…${hex.slice(-4)}`;
}

function formatBundleSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const kb = Math.round(bytes / 1024);
  if (kb < 1024) return `${kb} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function findFirstFailedPhaseNumber(report: OvbVerificationReport): number | null {
  const failed =
    report.phases.find((phase) => !phase.ok && phase.key !== 'final_verdict') ??
    report.phases.find((phase) => !phase.ok);
  return failed ? failed.number : null;
}

export interface OvbVerifierPanelProps {
  wasm: WasmState;
  /** Optional explicit trust root JSON overriding TrustRootProvider context. */
  trustRootJson?: string;
  /** Optional wall-clock timeout (ms) enforced per ephemeral worker call. */
  timeoutMs?: number;
  /** Optional callback to open the Trust Root Drawer from the untrusted-signer warning banner. */
  onOpenTrustRoots?: () => void;
  /** Callback to announce OVB verification and tamper results in a polite live region. */
  onAnnounceResult?: (announcement: string) => void;
  /** Optional callback to restart the underlying WASM verifier worker. */
  onRestartVerifier?: () => void;
  /** Optional externally managed worker pool (primarily for deterministic tests). */
  workerPool?: VerifyWorkerPool;
  /** Optional override for directory selection capability detection (for testing fallback). */
  directorySelectionSupported?: boolean;
}

export function OvbVerifierPanel({
  wasm,
  trustRootJson,
  timeoutMs = DEFAULT_EPHEMERAL_TIMEOUT_MS,
  onOpenTrustRoots,
  onAnnounceResult,
  onRestartVerifier: _onRestartVerifier,
  workerPool,
  directorySelectionSupported,
}: OvbVerifierPanelProps) {
  const { catalog } = useLocale();
  const trustRootContext = useOptionalTrustRoots();
  const effectiveTrustRootJson = trustRootJson ?? trustRootContext?.activeProfile.trustRootJson;
  const { announce } = useLiveAnnouncer();
  const hasLiveAnnouncer = useContext(LiveAnnouncerContext) !== null;
  const catalogRef = useRef(catalog);
  catalogRef.current = catalog;
  const onAnnounceResultRef = useRef(onAnnounceResult);
  onAnnounceResultRef.current = onAnnounceResult;

  const modalTitleId = useId();
  const modalDescId = useId();

  const canSelectDirectory = useMemo(
    () => directorySelectionSupported ?? supportsDirectorySelection(),
    [directorySelectionSupported],
  );

  // Single-bundle state (initial demo.ovb and single-file uploads)
  const [bundleName, setBundleName] = useState<string>(DEMO_OVB_FILENAME);
  const [originalBundleBytes, setOriginalBundleBytes] = useState<Uint8Array>(() =>
    getDemoOvbBytes(),
  );
  const [activeBundleBytes, setActiveBundleBytes] = useState<Uint8Array>(() => getDemoOvbBytes());
  const [isTampered, setIsTampered] = useState(false);
  const [ovbVerifying, setOvbVerifying] = useState(false);
  const [ovbReport, setOvbReport] = useState<OvbVerificationReport | null>(null);
  const [ovbError, setOvbError] = useState<MappedError<OvbErrorCategory> | null>(null);
  const [recoveryError, setRecoveryError] = useState<MappedError<OvbErrorCategory> | null>(null);
  const [isDraggingOvb, setIsDraggingOvb] = useState(false);
  const [expandedPhases, setExpandedPhases] = useState<ReadonlySet<number>>(() => new Set());
  const [failedOnlyReceipts, setFailedOnlyReceipts] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Parallel batch state
  const [concurrency, setConcurrency] = useState<number>(() => defaultWorkerPoolConcurrency());
  const [failFast, setFailFast] = useState<boolean>(false);
  const [batchItems, setBatchItems] = useState<BatchBundleItem[]>([]);
  const [batchRootName, setBatchRootName] = useState<string | null>(null);
  const [batchFilter, setBatchFilter] = useState<BatchFilter>('all');
  const [selectedBatchId, setSelectedBatchId] = useState<string | null>(null);
  const [batchRunning, setBatchRunning] = useState(false);
  const [activeWorkers, setActiveWorkers] = useState(0);
  const [batchHalted, setBatchHalted] = useState(false);
  const [batchCancelled, setBatchCancelled] = useState(false);
  const [intakeNotices, setIntakeNotices] = useState<string[]>([]);
  const [itemReverifying, setItemReverifying] = useState(false);

  const mountedRef = useRef(true);
  const ovbVerifySeqRef = useRef(0);
  const batchRunSeqRef = useRef(0);
  const lastVerifiedTrustRootRef = useRef<string | undefined>(undefined);
  const initialAutoVerifyDoneRef = useRef(false);
  const activeAbortRef = useRef<AbortController | null>(null);
  const lastFailedOpRef = useRef<'verify' | 'tamper'>('verify');
  const openFilePickerRef = useRef<(() => void) | null>(null);
  const modalRef = useRef<HTMLDivElement | null>(null);
  const modalCloseBtnRef = useRef<HTMLButtonElement | null>(null);
  const reverifyButtonRef = useRef<HTMLButtonElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const wasRecoveryOpenRef = useRef(false);
  const skipRestoreFocusRef = useRef(false);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const ownedPoolRef = useRef<VerifyWorkerPool | null>(null);
  const batchAbortRef = useRef<AbortController | null>(null);
  const batchItemsRef = useRef<BatchBundleItem[]>(batchItems);
  batchItemsRef.current = batchItems;

  const isBatchMode = batchItems.length > 0;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      activeAbortRef.current?.abort();
      activeAbortRef.current = null;
      batchAbortRef.current?.abort();
      batchAbortRef.current = null;
      ownedPoolRef.current?.dispose();
      ownedPoolRef.current = null;
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const announcePolite = useCallback(
    (message: string) => {
      if (onAnnounceResultRef.current) {
        onAnnounceResultRef.current(message);
      } else if (hasLiveAnnouncer) {
        announce(message, 'polite');
      }
    },
    [announce, hasLiveAnnouncer],
  );

  const announceOvbReport = useCallback(
    (report: OvbVerificationReport) => {
      const c = catalogRef.current;
      const verdict = report.ok
        ? c.app.ovb.verdictPassed(
            report.passedPhases,
            report.totalPhases,
            report.passedChecks,
            report.totalChecks,
          )
        : report.verdictKind === 'untrusted_signer'
          ? c.app.ovb.verdictUntrustedSigner(
              report.passedPhases,
              report.totalPhases,
              report.passedChecks,
              report.totalChecks,
            )
          : report.verdictKind === 'invalid_format'
            ? c.app.ovb.verdictInvalidFormat(
                report.passedPhases,
                report.totalPhases,
                report.passedChecks,
                report.totalChecks,
              )
            : report.verdictKind === 'policy_violation'
              ? c.app.ovb.verdictPolicyViolation(
                  report.passedPhases,
                  report.totalPhases,
                  report.passedChecks,
                  report.totalChecks,
                )
              : c.app.ovb.verdictFailed(
                  report.passedPhases,
                  report.totalPhases,
                  report.passedChecks,
                  report.totalChecks,
                );
      announcePolite(verdict);
    },
    [announcePolite],
  );

  const handleOvbCaughtError = useCallback(
    (error: unknown, operation: 'verify' | 'tamper') => {
      const mapped = mapOvbError(error, catalogRef.current);
      if (mapped.category === 'ovb-cancelled') {
        announcePolite(mapped.summary);
        return;
      }
      if (isFatalWorkerCategory(mapped.category)) {
        lastFailedOpRef.current = operation;
        setRecoveryError(mapped);
        announcePolite(mapped.summary);
        return;
      }
      setOvbError(mapped);
    },
    [announcePolite],
  );

  const runOvbVerification = useCallback(
    (api: VerifyApi, bytes: Uint8Array, activeTrustRootJson?: string) => {
      if (typeof api.verifyOvbBundle !== 'function') return;
      activeAbortRef.current?.abort();
      const controller = new AbortController();
      activeAbortRef.current = controller;

      const seq = ++ovbVerifySeqRef.current;
      lastVerifiedTrustRootRef.current = activeTrustRootJson;
      setOvbVerifying(true);
      setOvbError(null);
      setRecoveryError(null);

      void api
        .verifyOvbBundle(bytes, activeTrustRootJson, {
          timeoutMs,
          signal: controller.signal,
        })
        .then(
          (report) => {
            if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
            if (activeAbortRef.current === controller) {
              activeAbortRef.current = null;
            }
            setOvbReport(report);
            setOvbVerifying(false);
            announceOvbReport(report);
          },
          (error: unknown) => {
            if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
            if (activeAbortRef.current === controller) {
              activeAbortRef.current = null;
            }
            setOvbReport(null);
            setOvbVerifying(false);
            handleOvbCaughtError(error, 'verify');
          },
        );
    },
    [announceOvbReport, handleOvbCaughtError, timeoutMs],
  );

  const onCancelVerification = useCallback(() => {
    if (!ovbVerifying) return;
    ovbVerifySeqRef.current += 1;
    const controller = activeAbortRef.current;
    activeAbortRef.current = null;
    controller?.abort();
    setOvbVerifying(false);
    announcePolite(catalogRef.current.errors.ovb.cancelled.summary);
  }, [ovbVerifying, announcePolite]);

  // Auto-verify initial demo.ovb once when WASM is ready (100% offline),
  // and re-verify whenever the active trust root changes in single-bundle mode.
  useEffect(() => {
    if (isBatchMode) return;
    if (wasm.kind !== 'ready' || ovbVerifying) return;
    const trustRootChanged =
      ovbReport !== null && lastVerifiedTrustRootRef.current !== effectiveTrustRootJson;
    if (!initialAutoVerifyDoneRef.current && ovbReport === null && ovbError === null) {
      initialAutoVerifyDoneRef.current = true;
      runOvbVerification(wasm.api, activeBundleBytes, effectiveTrustRootJson);
      return;
    }
    if (trustRootChanged) {
      runOvbVerification(wasm.api, activeBundleBytes, effectiveTrustRootJson);
    }
  }, [
    isBatchMode,
    wasm,
    ovbReport,
    ovbVerifying,
    ovbError,
    activeBundleBytes,
    effectiveTrustRootJson,
    runOvbVerification,
  ]);

  const getOrCreatePool = useCallback(
    (requestedConcurrency: number): VerifyWorkerPool | null => {
      if (workerPool) {
        workerPool.setConcurrency(requestedConcurrency);
        return workerPool;
      }
      if (typeof Worker === 'undefined') {
        return null;
      }
      if (!ownedPoolRef.current || ownedPoolRef.current.disposed) {
        ownedPoolRef.current = createVerifyWorkerPool({ concurrency: requestedConcurrency });
      } else {
        ownedPoolRef.current.setConcurrency(requestedConcurrency);
      }
      return ownedPoolRef.current;
    },
    [workerPool],
  );

  const startBatchRun = useCallback(
    async (
      items: BatchBundleItem[],
      rootName: string | null,
      notices: string[],
      requestedConcurrency: number,
      requestedFailFast: boolean,
    ) => {
      batchAbortRef.current?.abort();
      const abortController = new AbortController();
      batchAbortRef.current = abortController;
      const runSeq = ++batchRunSeqRef.current;

      setBatchItems(items);
      setBatchRootName(rootName);
      setBatchFilter('all');
      setSelectedBatchId(items[0]?.id ?? null);
      setBatchRunning(true);
      setBatchHalted(false);
      setBatchCancelled(false);
      setActiveWorkers(0);
      setOvbError(null);
      setRecoveryError(null);
      setIntakeNotices(notices);

      const pool = getOrCreatePool(requestedConcurrency);
      if (!pool && wasm.kind !== 'ready') {
        setBatchRunning(false);
        return;
      }

      const workItems: BatchWorkItem[] = items.map((item) => ({
        path: item.path,
        loadBytes: async () => {
          if (item.file.size === 0 || item.file.size > MAX_UPLOAD_BYTES) {
            throw new Error(catalogRef.current.app.ovb.invalidFileError);
          }
          const buffer = await item.file.arrayBuffer();
          const bytes = new Uint8Array(buffer);
          if (mountedRef.current && batchRunSeqRef.current === runSeq) {
            setBatchItems((prev) =>
              prev.map((entry) =>
                entry.id === item.id
                  ? { ...entry, originalBytes: bytes, activeBytes: bytes, isTampered: false }
                  : entry,
              ),
            );
          }
          return bytes;
        },
      }));

      let firstFailedId: string | null = null;

      const handleItemStart = (index: number) => {
        if (!mountedRef.current || batchRunSeqRef.current !== runSeq) return;
        const targetId = items[index]?.id;
        if (!targetId) return;
        setBatchItems((prev) =>
          prev.map((entry) => (entry.id === targetId ? { ...entry, status: 'verifying' } : entry)),
        );
      };

      const handleItemComplete = (outcome: BatchItemOutcome) => {
        if (!mountedRef.current || batchRunSeqRef.current !== runSeq) return;
        const targetId = items[outcome.index]?.id;
        if (!targetId) return;

        if ((outcome.status === 'failed' || outcome.status === 'error') && firstFailedId === null) {
          firstFailedId = targetId;
          if (requestedFailFast) {
            setSelectedBatchId(targetId);
          }
        }

        setBatchItems((prev) =>
          prev.map((entry) => {
            if (entry.id !== targetId) return entry;
            if (outcome.status === 'skipped') {
              return {
                ...entry,
                status: 'skipped',
                skipReason: outcome.skipReason,
                report: null,
                error: null,
              };
            }
            if (outcome.status === 'error') {
              return {
                ...entry,
                status: 'error',
                skipReason: null,
                report: null,
                error: outcome.error,
              };
            }
            return {
              ...entry,
              status: outcome.status,
              skipReason: null,
              report: outcome.report,
              error: null,
            };
          }),
        );
      };

      const handleActiveWorkersChange = (count: number) => {
        if (!mountedRef.current || batchRunSeqRef.current !== runSeq) return;
        setActiveWorkers(count);
      };

      try {
        const summary = pool
          ? await pool.runBatch(workItems, {
              concurrency: requestedConcurrency,
              failFast: requestedFailFast,
              trustRootJson: effectiveTrustRootJson,
              signal: abortController.signal,
              onItemStart: handleItemStart,
              onItemComplete: handleItemComplete,
              onActiveWorkersChange: handleActiveWorkersChange,
            })
          : await runBatchWithVerifier(
              workItems,
              (bytes, tr) => {
                if (wasm.kind !== 'ready') {
                  return Promise.reject(new Error('Local WASM verifier is not ready.'));
                }
                return wasm.api.verifyOvbBundle(bytes, tr);
              },
              {
                concurrency: requestedConcurrency,
                failFast: requestedFailFast,
                trustRootJson: effectiveTrustRootJson,
                signal: abortController.signal,
                onItemStart: handleItemStart,
                onItemComplete: handleItemComplete,
                onActiveWorkersChange: handleActiveWorkersChange,
              },
            );

        if (!mountedRef.current || batchRunSeqRef.current !== runSeq) return;
        setBatchRunning(false);
        setActiveWorkers(0);
        setBatchHalted(summary.haltedByFailFast);
        setBatchCancelled(summary.cancelled);

        if (summary.haltedByFailFast && firstFailedId !== null) {
          setSelectedBatchId(firstFailedId);
        }

        const passedCount = summary.outcomes.filter((o) => o.status === 'passed').length;
        const failedCount = summary.outcomes.filter(
          (o) => o.status === 'failed' || o.status === 'error',
        ).length;
        const skippedCount = summary.outcomes.filter((o) => o.status === 'skipped').length;
        announcePolite(
          catalogRef.current.app.ovb.batch.batchCompleteAnnouncement(
            passedCount,
            failedCount,
            skippedCount,
          ),
        );
      } catch (error: unknown) {
        if (!mountedRef.current || batchRunSeqRef.current !== runSeq) return;
        setBatchRunning(false);
        setActiveWorkers(0);
        setOvbError(mapOvbError(error, catalogRef.current));
      }
    },
    [effectiveTrustRootJson, announcePolite, getOrCreatePool, wasm],
  );

  const loadSingleOvbFile = useCallback(
    async (file: File) => {
      batchAbortRef.current?.abort();
      setBatchItems([]);
      setBatchRootName(null);
      setSelectedBatchId(null);
      setBatchRunning(false);
      setBatchHalted(false);
      setBatchCancelled(false);
      setIntakeNotices([]);

      if (file.size === 0) {
        setOvbError(
          mapOvbError(new Error(`Empty file: ${file.name} (0 bytes)`), catalogRef.current),
        );
        return;
      }
      if (file.size > MAX_UPLOAD_BYTES) {
        setOvbError(
          mapOvbError(
            new Error(`File too large: ${file.name} (${formatBundleSize(file.size)}, max 32 MB)`),
            catalogRef.current,
          ),
        );
        return;
      }
      try {
        const buffer = await file.arrayBuffer();
        const bytes = new Uint8Array(buffer);
        if (!mountedRef.current) return;
        setBundleName(file.name);
        setOriginalBundleBytes(bytes);
        setActiveBundleBytes(bytes);
        setIsTampered(false);
        setOvbError(null);
        setRecoveryError(null);
        if (wasm.kind === 'ready') {
          runOvbVerification(wasm.api, bytes, effectiveTrustRootJson);
        }
      } catch (error: unknown) {
        if (!mountedRef.current) return;
        setOvbError(mapOvbError(error, catalogRef.current));
      }
    },
    [wasm, effectiveTrustRootJson, runOvbVerification],
  );

  const handleTraversalResult = useCallback(
    (result: DirectoryTraversalResult) => {
      const c = catalogRef.current.app.ovb.batch;
      const notices: string[] = [];
      if (result.usedFallback) {
        notices.push(c.directoryUnsupportedNotice);
      }
      if (result.truncatedByDepth) {
        notices.push(c.truncatedDepthNotice(MAX_TRAVERSAL_DEPTH));
      }
      if (result.truncatedByCount) {
        notices.push(c.truncatedCountNotice(MAX_TRAVERSAL_FILES));
      }
      if (result.ignoredNonOvbCount > 0) {
        notices.push(c.ignoredFilesNotice(result.ignoredNonOvbCount));
      }

      if (result.files.length === 0) {
        setOvbError(mapOvbError(new Error(c.noOvbFoundInDrop), catalogRef.current));
        setIntakeNotices(notices);
        return;
      }

      if (!result.isDirectoryIntake && result.files.length === 1) {
        void loadSingleOvbFile(result.files[0].file);
        return;
      }

      const runPrefix = `${Date.now()}-${batchRunSeqRef.current + 1}`;
      const items: BatchBundleItem[] = result.files.map((entry, idx) => ({
        id: `${runPrefix}-${idx}`,
        path: entry.path,
        file: entry.file,
        status: 'queued',
        skipReason: null,
        report: null,
        error: null,
        originalBytes: null,
        activeBytes: null,
        isTampered: false,
      }));

      void startBatchRun(items, result.rootName, notices, concurrency, failFast);
    },
    [concurrency, failFast, loadSingleOvbFile, startBatchRun],
  );

  const onOvbInputChange = useCallback(
    (event: ChangeEvent<HTMLInputElement>) => {
      const files = event.target.files ? Array.from(event.target.files) : [];
      event.target.value = '';
      if (files.length === 0) return;
      const result = collectOvbFromFileList(files, { isDirectorySelection: false });
      handleTraversalResult(result);
    },
    [handleTraversalResult],
  );

  const onFolderInputChange = useCallback(
    (event: ChangeEvent<HTMLInputElement>) => {
      const files = event.target.files ? Array.from(event.target.files) : [];
      event.target.value = '';
      if (files.length === 0) return;
      const result = collectOvbFromFileList(files, { isDirectorySelection: true });
      handleTraversalResult(result);
    },
    [handleTraversalResult],
  );

  const onOvbDrop = useCallback(
    (event: DragEvent<HTMLElement>) => {
      event.preventDefault();
      setIsDraggingOvb(false);
      void collectOvbFromDataTransfer(event.dataTransfer).then(
        (result) => {
          if (!mountedRef.current) return;
          handleTraversalResult(result);
        },
        (error: unknown) => {
          if (!mountedRef.current) return;
          setOvbError(mapOvbError(error, catalogRef.current));
        },
      );
    },
    [handleTraversalResult],
  );

  const onCancelBatch = useCallback(() => {
    if (!batchRunning) return;
    batchAbortRef.current?.abort();
  }, [batchRunning]);

  const onConcurrencyChange = useCallback((event: ChangeEvent<HTMLSelectElement>) => {
    const parsed = Number.parseInt(event.target.value, 10);
    const clamped = clampWorkerPoolConcurrency(parsed);
    setConcurrency(clamped);
    ownedPoolRef.current?.setConcurrency(clamped);
  }, []);

  const selectedBatchItem = useMemo(() => {
    if (!isBatchMode) return null;
    return batchItems.find((item) => item.id === selectedBatchId) ?? batchItems[0] ?? null;
  }, [isBatchMode, batchItems, selectedBatchId]);

  const inspectedReport = isBatchMode ? (selectedBatchItem?.report ?? null) : ovbReport;
  const inspectedBundleName = isBatchMode ? (selectedBatchItem?.path ?? bundleName) : bundleName;

  // Auto-expand failed phases whenever a new verification report arrives or batch selection changes.
  useEffect(() => {
    if (!inspectedReport) {
      setExpandedPhases(new Set());
      return;
    }
    const failedPhaseNumbers = inspectedReport.phases
      .filter((phase) => !phase.ok)
      .map((phase) => phase.number);
    setExpandedPhases(new Set(failedPhaseNumbers));
    setFailedOnlyReceipts(false);
  }, [inspectedReport]);

  const onReverifyBundle = useCallback(() => {
    if (wasm.kind !== 'ready') return;

    if (!isBatchMode) {
      if (ovbVerifying) return;
      setActiveBundleBytes(originalBundleBytes);
      setIsTampered(false);
      runOvbVerification(wasm.api, originalBundleBytes, effectiveTrustRootJson);
      return;
    }

    if (!selectedBatchItem || itemReverifying) return;
    setItemReverifying(true);
    const targetId = selectedBatchItem.id;

    void (async () => {
      try {
        const bytes =
          selectedBatchItem.originalBytes ??
          new Uint8Array(await selectedBatchItem.file.arrayBuffer());
        const report = await wasm.api.verifyOvbBundle(bytes, effectiveTrustRootJson);
        if (!mountedRef.current) return;
        setBatchItems((prev) =>
          prev.map((entry) =>
            entry.id === targetId
              ? {
                  ...entry,
                  originalBytes: bytes,
                  activeBytes: bytes,
                  isTampered: false,
                  status: report.ok ? 'passed' : 'failed',
                  skipReason: null,
                  report,
                  error: null,
                }
              : entry,
          ),
        );
        announceOvbReport(report);
      } catch (error: unknown) {
        if (!mountedRef.current) return;
        const message = error instanceof Error ? error.message : String(error);
        setBatchItems((prev) =>
          prev.map((entry) =>
            entry.id === targetId
              ? { ...entry, status: 'error', report: null, error: message }
              : entry,
          ),
        );
      } finally {
        if (mountedRef.current) {
          setItemReverifying(false);
        }
      }
    })();
  }, [
    wasm,
    isBatchMode,
    ovbVerifying,
    originalBundleBytes,
    effectiveTrustRootJson,
    runOvbVerification,
    selectedBatchItem,
    itemReverifying,
    announceOvbReport,
  ]);

  const onSimulateTamper = useCallback(() => {
    if (wasm.kind !== 'ready' || typeof wasm.api.tamperOvbReceiptByte !== 'function') return;

    if (!isBatchMode) {
      if (ovbVerifying) return;
      activeAbortRef.current?.abort();
      const controller = new AbortController();
      activeAbortRef.current = controller;

      const seq = ++ovbVerifySeqRef.current;
      setOvbVerifying(true);
      setOvbError(null);
      setRecoveryError(null);

      void wasm.api
        .tamperOvbReceiptByte(originalBundleBytes, TARGET_TAMPER_RECEIPT_INDEX, {
          timeoutMs,
          signal: controller.signal,
        })
        .then((tamperedBytes) => {
          if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
          if (tamperedBytes.length === 0) {
            if (activeAbortRef.current === controller) {
              activeAbortRef.current = null;
            }
            const mapped = mapOvbError(
              new Error(catalogRef.current.app.ovb.tamperFailedError),
              catalogRef.current,
            );
            setOvbError(mapped);
            setOvbVerifying(false);
            announcePolite(mapped.summary);
            return;
          }
          lastVerifiedTrustRootRef.current = effectiveTrustRootJson;
          setActiveBundleBytes(tamperedBytes);
          setIsTampered(true);
          return wasm.api
            .verifyOvbBundle(tamperedBytes, effectiveTrustRootJson, {
              timeoutMs,
              signal: controller.signal,
            })
            .then((report) => {
              if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
              if (activeAbortRef.current === controller) {
                activeAbortRef.current = null;
              }
              setOvbReport(report);
              setOvbVerifying(false);
              announceOvbReport(report);
            });
        })
        .catch((error: unknown) => {
          if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
          if (activeAbortRef.current === controller) {
            activeAbortRef.current = null;
          }
          setOvbVerifying(false);
          handleOvbCaughtError(error, 'tamper');
        });
      return;
    }

    if (!selectedBatchItem || itemReverifying) return;
    setItemReverifying(true);
    const targetId = selectedBatchItem.id;
    void (async () => {
      try {
        const origBytes =
          selectedBatchItem.originalBytes ??
          new Uint8Array(await selectedBatchItem.file.arrayBuffer());
        const tamperedBytes = await wasm.api.tamperOvbReceiptByte(
          origBytes,
          TARGET_TAMPER_RECEIPT_INDEX,
        );
        if (!mountedRef.current) return;
        if (tamperedBytes.length === 0) {
          setOvbError(
            mapOvbError(
              new Error(catalogRef.current.app.ovb.tamperFailedError),
              catalogRef.current,
            ),
          );
          setItemReverifying(false);
          return;
        }
        const report = await wasm.api.verifyOvbBundle(tamperedBytes, effectiveTrustRootJson);
        if (!mountedRef.current) return;
        setBatchItems((prev) =>
          prev.map((entry) =>
            entry.id === targetId
              ? {
                  ...entry,
                  originalBytes: origBytes,
                  activeBytes: tamperedBytes,
                  isTampered: true,
                  status: report.ok ? 'passed' : 'failed',
                  skipReason: null,
                  report,
                  error: null,
                }
              : entry,
          ),
        );
        announceOvbReport(report);
      } catch (error: unknown) {
        if (!mountedRef.current) return;
        setOvbError(mapOvbError(error, catalogRef.current));
      } finally {
        if (mountedRef.current) {
          setItemReverifying(false);
        }
      }
    })();
  }, [
    wasm,
    isBatchMode,
    ovbVerifying,
    originalBundleBytes,
    effectiveTrustRootJson,
    timeoutMs,
    announceOvbReport,
    announcePolite,
    handleOvbCaughtError,
    selectedBatchItem,
    itemReverifying,
  ]);

  const dismissRecoveryModal = useCallback(() => {
    setRecoveryError(null);
  }, []);

  const onRecoveryRetry = useCallback(() => {
    skipRestoreFocusRef.current = true;
    setRecoveryError(null);
    if (wasm.kind !== 'ready') return;
    if (lastFailedOpRef.current === 'tamper') {
      onSimulateTamper();
    } else {
      runOvbVerification(wasm.api, activeBundleBytes, effectiveTrustRootJson);
    }
  }, [wasm, activeBundleBytes, effectiveTrustRootJson, onSimulateTamper, runOvbVerification]);

  const onRecoveryLoadAnother = useCallback(() => {
    skipRestoreFocusRef.current = true;
    setRecoveryError(null);
    openFilePickerRef.current?.();
  }, []);

  // Move focus into the recovery modal when it opens, and restore focus to the
  // triggering control when it is dismissed.
  useEffect(() => {
    const isOpen = recoveryError !== null;
    if (isOpen && !wasRecoveryOpenRef.current) {
      wasRecoveryOpenRef.current = true;
      skipRestoreFocusRef.current = false;
      previousFocusRef.current = document.activeElement as HTMLElement | null;
      modalCloseBtnRef.current?.focus();
    } else if (!isOpen && wasRecoveryOpenRef.current) {
      wasRecoveryOpenRef.current = false;
      const shouldRestore = !skipRestoreFocusRef.current;
      skipRestoreFocusRef.current = false;
      if (shouldRestore) {
        const previous = previousFocusRef.current;
        if (previous && document.contains(previous)) {
          previous.focus();
        } else {
          reverifyButtonRef.current?.focus();
        }
      }
      previousFocusRef.current = null;
    }
  }, [recoveryError]);

  // Trap keyboard focus inside the recovery modal and close it on Escape.
  useEffect(() => {
    if (recoveryError === null) return;

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        dismissRecoveryModal();
        return;
      }

      if (event.key !== 'Tab') return;
      const container = modalRef.current;
      if (!container) return;

      const focusable = getFocusableElements(container);
      if (focusable.length === 0) {
        event.preventDefault();
        return;
      }

      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      const active = document.activeElement as HTMLElement | null;

      if (event.shiftKey) {
        if (!active || active === first || !container.contains(active)) {
          event.preventDefault();
          last.focus();
        }
      } else if (!active || active === last || !container.contains(active)) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [recoveryError, dismissRecoveryModal]);

  const handleTogglePhase = useCallback((phaseNumber: number) => {
    setExpandedPhases((prev) => {
      const next = new Set(prev);
      if (next.has(phaseNumber)) {
        next.delete(phaseNumber);
      } else {
        next.add(phaseNumber);
      }
      return next;
    });
  }, []);

  const handleExpandAll = useCallback(() => {
    if (!inspectedReport) return;
    setExpandedPhases(new Set(inspectedReport.phases.map((phase) => phase.number)));
  }, [inspectedReport]);

  const handleCollapseAll = useCallback(() => {
    setExpandedPhases(new Set());
  }, []);

  const handleCopy = useCallback(
    (key: string, value: string, label: string) => {
      if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
        announcePolite(catalogRef.current.app.ovb.copyFailedAnnouncement);
        return;
      }
      void navigator.clipboard.writeText(value).then(
        () => {
          if (!mountedRef.current) return;
          setCopiedKey(key);
          if (copyTimerRef.current !== null) {
            clearTimeout(copyTimerRef.current);
          }
          copyTimerRef.current = setTimeout(() => {
            setCopiedKey((current) => (current === key ? null : current));
          }, COPY_FEEDBACK_MS);
          announcePolite(catalogRef.current.app.ovb.copiedAnnouncement(label));
        },
        () => {
          if (!mountedRef.current) return;
          announcePolite(catalogRef.current.app.ovb.copyFailedAnnouncement);
        },
      );
    },
    [announcePolite],
  );

  const handleExportJson = useCallback(() => {
    if (!inspectedReport) return;
    const filename = buildExportFilename(inspectedBundleName, 'report', 'json');
    downloadTextFile(filename, formatCliOvbJson(inspectedReport), 'application/json;charset=utf-8');
    announcePolite(catalogRef.current.app.ovb.jsonExportedAnnouncement(filename));
  }, [inspectedReport, inspectedBundleName, announcePolite]);

  const handleExportCsv = useCallback(() => {
    if (!inspectedReport) return;
    const filename = buildExportFilename(inspectedBundleName, 'receipts', 'csv');
    downloadTextFile(
      filename,
      formatReceiptsCsv(inspectedReport.receipts),
      'text/csv;charset=utf-8',
    );
    announcePolite(catalogRef.current.app.ovb.jsonExportedAnnouncement(filename));
  }, [inspectedReport, inspectedBundleName, announcePolite]);

  const onExportBatchJson = useCallback(() => {
    if (isBatchMode) {
      const completedItems = batchItemsRef.current.filter(
        (item) => item.status === 'passed' || item.status === 'failed' || item.status === 'error',
      );
      if (completedItems.length === 0) return;
      const { filename } = downloadBatchReportJson(
        completedItems.map((item) => ({
          path: item.path,
          report: item.report,
          error: item.error,
        })),
        batchRootName,
      );
      announcePolite(catalogRef.current.app.ovb.jsonExportedAnnouncement(filename));
      return;
    }

    if (!ovbReport) return;
    const { filename } = downloadBatchReportJson(
      [{ path: bundleName, report: ovbReport, error: ovbError?.summary ?? null }],
      bundleName,
    );
    announcePolite(catalogRef.current.app.ovb.jsonExportedAnnouncement(filename));
  }, [isBatchMode, batchRootName, ovbReport, bundleName, ovbError, announcePolite]);

  // Derived batch counts
  const batchCounts = useMemo(() => {
    let passed = 0;
    let failed = 0;
    let skipped = 0;
    let completed = 0;
    for (const item of batchItems) {
      if (item.status === 'passed') {
        passed += 1;
        completed += 1;
      } else if (item.status === 'failed' || item.status === 'error') {
        failed += 1;
        completed += 1;
      } else if (item.status === 'skipped') {
        skipped += 1;
      }
    }
    const total = batchItems.length;
    const percent = total > 0 ? Math.round((completed / total) * 100) : 0;
    const passedPct = total > 0 ? (passed / total) * 100 : 0;
    const failedPct = total > 0 ? (failed / total) * 100 : 0;
    const skippedPct = total > 0 ? (skipped / total) * 100 : 0;
    return { total, passed, failed, skipped, completed, percent, passedPct, failedPct, skippedPct };
  }, [batchItems]);

  const filteredBatchItems = useMemo(() => {
    if (batchFilter === 'all') return batchItems;
    if (batchFilter === 'passed') return batchItems.filter((item) => item.status === 'passed');
    if (batchFilter === 'failed') {
      return batchItems.filter((item) => item.status === 'failed' || item.status === 'error');
    }
    return batchItems.filter((item) => item.status === 'skipped');
  }, [batchItems, batchFilter]);

  const canExportBatch = isBatchMode ? batchCounts.completed > 0 : ovbReport !== null;

  // Active inspector target (selected batch item in batch mode, or single-bundle state)
  const inspectedError = isBatchMode ? (selectedBatchItem?.error ?? null) : null;
  const inspectedVerifying = isBatchMode
    ? itemReverifying || selectedBatchItem?.status === 'verifying'
    : ovbVerifying;
  const inspectedIsTampered = isBatchMode ? Boolean(selectedBatchItem?.isTampered) : isTampered;

  const targetReceipt =
    inspectedReport?.receipts[TARGET_TAMPER_RECEIPT_INDEX] ?? inspectedReport?.receipts[0] ?? null;
  const receiptCount = inspectedReport?.metadata.receiptCount ?? 12;
  const targetReceiptNumber = String((targetReceipt?.index ?? 3) + 1).padStart(2, '0');
  const isUntrustedSigner =
    inspectedReport !== null &&
    !inspectedReport.ok &&
    inspectedReport.verdictKind === 'untrusted_signer';
  const totalPhaseCount = inspectedReport?.phases.length ?? 0;
  const allExpanded = totalPhaseCount > 0 && expandedPhases.size >= totalPhaseCount;

  const verdictPillClass = inspectedReport
    ? inspectedReport.ok
      ? 'ovb-pill--verified'
      : isUntrustedSigner
        ? 'ovb-pill--warning'
        : 'ovb-pill--error'
    : 'ovb-pill--pending';

  const verdictText = inspectedReport
    ? inspectedReport.ok
      ? catalog.app.ovb.verdictPassed(
          inspectedReport.passedPhases,
          inspectedReport.totalPhases,
          inspectedReport.passedChecks,
          inspectedReport.totalChecks,
        )
      : isUntrustedSigner
        ? catalog.app.ovb.verdictUntrustedSigner(
            inspectedReport.passedPhases,
            inspectedReport.totalPhases,
            inspectedReport.passedChecks,
            inspectedReport.totalChecks,
          )
        : inspectedReport.verdictKind === 'invalid_format'
          ? catalog.app.ovb.verdictInvalidFormat(
              inspectedReport.passedPhases,
              inspectedReport.totalPhases,
              inspectedReport.passedChecks,
              inspectedReport.totalChecks,
            )
          : inspectedReport.verdictKind === 'policy_violation'
            ? catalog.app.ovb.verdictPolicyViolation(
                inspectedReport.passedPhases,
                inspectedReport.totalPhases,
                inspectedReport.passedChecks,
                inspectedReport.totalChecks,
              )
            : catalog.app.ovb.verdictFailed(
                inspectedReport.passedPhases,
                inspectedReport.totalPhases,
                inspectedReport.passedChecks,
                inspectedReport.totalChecks,
              )
    : null;

  const inlineStatusProps =
    onAnnounceResult !== undefined || hasLiveAnnouncer
      ? {}
      : { role: 'status' as const, 'aria-live': 'polite' as const, 'aria-atomic': 'true' as const };

  const renderChecklistAndMetadata = () => (
    <>
      {isUntrustedSigner && (
        <div
          className="ovb-warning-banner"
          data-testid="ovb-untrusted-signer-warning"
          role="status"
        >
          <div className="ovb-warning-banner__content">
            <AlertTriangle
              size={16}
              strokeWidth={1.75}
              className="ovb-warning-banner__icon"
              aria-hidden="true"
            />
            <div className="ovb-warning-banner__body">
              <strong>{catalog.app.ovb.verdicts.untrusted_signer.title}</strong>
              <p>{catalog.app.ovb.verdicts.untrusted_signer.description}</p>
            </div>
          </div>
          {onOpenTrustRoots && (
            <button
              type="button"
              className="ovb-btn ovb-btn--secondary ovb-btn--compact ovb-warning-banner__action"
              data-testid="ovb-untrusted-manage-trust-roots-btn"
              onClick={onOpenTrustRoots}
            >
              {catalog.trustRoots.summaryBar.manageButton}
            </button>
          )}
        </div>
      )}

      {isBatchMode && selectedBatchItem?.status === 'skipped' && (
        <div className="ovb-batch-placeholder" data-testid="batch-inspector-skipped">
          <AlertCircle size={18} strokeWidth={1.75} aria-hidden="true" />
          <div>
            <strong>{catalog.app.ovb.batch.skippedInspectorTitle}</strong>
            <p className="ovb-text-muted">
              {selectedBatchItem.skipReason === 'cancelled'
                ? catalog.app.ovb.batch.skippedCancelledDescription
                : catalog.app.ovb.batch.skippedFailFastDescription}
            </p>
          </div>
        </div>
      )}

      {isBatchMode && selectedBatchItem?.status === 'queued' && (
        <div className="ovb-batch-placeholder" data-testid="batch-inspector-queued">
          <Layers size={18} strokeWidth={1.75} aria-hidden="true" />
          <p className="ovb-text-muted">{catalog.app.ovb.batch.queuedInspectorDescription}</p>
        </div>
      )}

      {isBatchMode && inspectedError !== null && (
        <p className="ovb-error-banner" role="alert" data-testid="batch-inspector-error">
          <AlertCircle size={16} strokeWidth={1.75} aria-hidden="true" />
          <span>{inspectedError}</span>
        </p>
      )}

      <OvbPhaseAccordion
        phases={inspectedReport?.phases ?? []}
        receipts={inspectedReport?.receipts ?? []}
        receiptCount={receiptCount}
        expandedPhases={expandedPhases}
        failedOnlyReceipts={failedOnlyReceipts}
        copiedKey={copiedKey}
        catalog={catalog}
        failTone={isUntrustedSigner ? 'warning' : 'error'}
        onTogglePhase={handleTogglePhase}
        onToggleFailedOnly={setFailedOnlyReceipts}
        onCopy={handleCopy}
      />
    </>
  );

  const renderTamperAndMetadataCards = () => (
    <>
      {/* Tamper Mode Card */}
      <div className="ovb-card">
        <div className="ovb-card__header">
          <h2 className="ovb-card__title">{catalog.app.ovb.tamperTitle}</h2>
          <Bug size={18} strokeWidth={1.75} className="ovb-icon-danger" aria-hidden="true" />
        </div>
        <p className="ovb-text-muted">{catalog.app.ovb.tamperDescription(targetReceiptNumber)}</p>

        <div className="ovb-hash-preview">
          <code
            className={`ovb-mono-code ${inspectedIsTampered ? 'ovb-mono-code--danger' : ''}`}
            data-testid="tamper-hash-preview"
          >
            {catalog.app.ovb.tamperReceiptLabel(targetReceiptNumber)} ·{' '}
            {shortenReceiptDigest(targetReceipt?.blake3Hex ?? null)}
            {inspectedIsTampered ? ` ${catalog.app.ovb.tamperByteAltered}` : ''}
          </code>
          <span
            className={`ovb-status-dot ${
              inspectedIsTampered ? 'ovb-status-dot--error' : 'ovb-status-dot--verified'
            }`}
            aria-hidden="true"
          />
        </div>

        <button
          type="button"
          className="ovb-btn ovb-btn--danger"
          data-testid="btn-tamper-ovb"
          disabled={
            wasm.kind !== 'ready' ||
            inspectedVerifying ||
            (isBatchMode && (!selectedBatchItem || selectedBatchItem.status === 'skipped'))
          }
          onClick={onSimulateTamper}
        >
          <AlertTriangle size={16} strokeWidth={1.75} aria-hidden="true" />
          <span>{catalog.app.ovb.tamperButton}</span>
        </button>

        {inspectedIsTampered && (
          <button
            type="button"
            className="ovb-btn ovb-btn--secondary ovb-btn--full"
            data-testid="btn-restore-ovb"
            disabled={wasm.kind !== 'ready' || inspectedVerifying}
            onClick={onReverifyBundle}
          >
            <RotateCcw size={15} strokeWidth={1.75} aria-hidden="true" />
            <span>{catalog.app.ovb.restoreButton}</span>
          </button>
        )}
      </div>

      {/* Cryptographic Metadata Card */}
      <OvbMetadataCard
        metadata={inspectedReport?.metadata ?? null}
        copiedKey={copiedKey}
        catalog={catalog}
        formatBundleSize={formatBundleSize}
        onCopy={handleCopy}
      />
    </>
  );

  return (
    <>
      {/* Top Intake & Batch Control Toolbar */}
      <section className="ovb-card ovb-batch-toolbar-card">
        <div className="ovb-batch-toolbar">
          <section
            aria-label={catalog.app.ovb.batch.dropZonePrompt}
            className={`ovb-dropzone ovb-dropzone--compact ${isDraggingOvb ? 'ovb-dropzone--dragging' : ''}`}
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
                {isBatchMode ? (
                  <FolderUp size={20} strokeWidth={1.75} />
                ) : (
                  <Package size={20} strokeWidth={1.75} />
                )}
              </div>
              <div className="ovb-dropzone__meta">
                {!isBatchMode ? (
                  <>
                    <span className="ovb-mono-strong" data-testid="ovb-bundle-summary">
                      {bundleName} ({formatBundleSize(activeBundleBytes.length)} · {receiptCount}{' '}
                      {catalog.app.ovb.receiptsUnit})
                    </span>
                    <span className="ovb-text-muted">{catalog.app.ovb.batch.dropZonePrompt}</span>
                  </>
                ) : (
                  <span className="ovb-text-muted">{catalog.app.ovb.batch.dropZonePrompt}</span>
                )}
              </div>
            </div>

            <div className="ovb-dropzone__actions">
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
                      className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                      data-testid="btn-upload-ovb"
                      disabled={ovbVerifying}
                      onClick={open}
                    >
                      <Upload size={15} strokeWidth={1.75} aria-hidden="true" />
                      <span>{catalog.app.ovb.batch.selectFilesButton}</span>
                    </button>
                  );
                }}
              </HiddenFileTrigger>

              {canSelectDirectory && (
                <HiddenFileTrigger
                  directory
                  inputTestId="ovb-folder-input"
                  onChange={onFolderInputChange}
                >
                  {({ open }) => (
                    <button
                      type="button"
                      className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                      data-testid="btn-select-folder"
                      disabled={ovbVerifying}
                      onClick={open}
                    >
                      <FolderOpen size={15} strokeWidth={1.75} aria-hidden="true" />
                      <span>{catalog.app.ovb.batch.selectFolderButton}</span>
                    </button>
                  )}
                </HiddenFileTrigger>
              )}
            </div>
          </section>

          <div className="ovb-batch-controls">
            <label className="ovb-worker-select-wrap">
              <span className="ovb-worker-select-label">{catalog.app.ovb.batch.workersLabel}</span>
              <select
                aria-label={catalog.app.ovb.batch.workersAriaLabel}
                className="ovb-worker-select"
                data-testid="batch-workers-select"
                value={String(concurrency)}
                onChange={onConcurrencyChange}
              >
                {WORKER_COUNT_OPTIONS.map((count) => (
                  <option key={count} value={String(count)}>
                    {count}
                  </option>
                ))}
              </select>
            </label>

            <div className="ovb-switch-wrap">
              <span className="ovb-switch-label" id="ovb-fail-fast-label">
                {catalog.app.ovb.batch.failFastLabel}
              </span>
              <button
                type="button"
                role="switch"
                aria-checked={failFast}
                aria-labelledby="ovb-fail-fast-label"
                aria-label={catalog.app.ovb.batch.failFastAriaLabel}
                data-testid="batch-fail-fast-toggle"
                className={`ovb-switch ${failFast ? 'ovb-switch--on' : ''}`}
                onClick={() => setFailFast((prev) => !prev)}
              >
                <span className="ovb-switch__thumb" aria-hidden="true" />
              </button>
            </div>

            {isBatchMode ? (
              <button
                type="button"
                className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                data-testid="btn-cancel-batch"
                disabled={!batchRunning}
                onClick={onCancelBatch}
              >
                <span>{catalog.app.ovb.batch.cancelButton}</span>
              </button>
            ) : (
              <button
                ref={reverifyButtonRef}
                type="button"
                className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                data-testid="btn-reverify-ovb"
                disabled={wasm.kind !== 'ready' || ovbVerifying}
                onClick={onReverifyBundle}
              >
                <RefreshCw size={15} strokeWidth={1.75} aria-hidden="true" />
                <span>{catalog.app.ovb.reverifyButton}</span>
              </button>
            )}

            <button
              type="button"
              className="ovb-btn ovb-btn--primary ovb-btn--compact"
              data-testid="btn-export-batch-json"
              disabled={!canExportBatch}
              onClick={onExportBatchJson}
            >
              <Download size={15} strokeWidth={1.75} aria-hidden="true" />
              <span>{catalog.app.ovb.batch.exportBatchJsonButton}</span>
            </button>
          </div>
        </div>

        {!canSelectDirectory && (
          <p
            className="ovb-intake-notice"
            data-testid="batch-directory-fallback-notice"
            role="note"
          >
            <AlertCircle size={14} strokeWidth={1.75} aria-hidden="true" />
            <span>{catalog.app.ovb.batch.directoryUnsupportedNotice}</span>
          </p>
        )}

        {intakeNotices.length > 0 && (
          <div className="ovb-intake-notice" data-testid="batch-intake-notice" role="status">
            <AlertCircle size={14} strokeWidth={1.75} aria-hidden="true" />
            <span>{intakeNotices.join(' ')}</span>
          </div>
        )}

        {isBatchMode && (
          <div className="ovb-batch-progress" data-testid="batch-progress-bar">
            <div className="ovb-batch-progress__meta" data-testid="batch-progress-summary">
              <span>
                <strong>
                  {catalog.app.ovb.batch.progressSummary(batchCounts.completed, batchCounts.total)}
                </strong>
                {batchRunning && (
                  <>
                    {' · '}
                    <span className="ovb-batch-progress__workers">
                      {catalog.app.ovb.batch.workersActive(
                        Math.min(activeWorkers || concurrency, MAX_WORKER_POOL_SIZE),
                      )}
                    </span>
                  </>
                )}
                {batchHalted && (
                  <>
                    {' · '}
                    <span className="ovb-batch-progress__halted">
                      {catalog.app.ovb.batch.haltedOnFailure}
                    </span>
                  </>
                )}
                {batchCancelled && !batchHalted && (
                  <>
                    {' · '}
                    <span className="ovb-batch-progress__halted">
                      {catalog.app.ovb.batch.cancelledNotice}
                    </span>
                  </>
                )}
              </span>
              <span className="ovb-mono-muted">{batchCounts.percent}%</span>
            </div>
            <div
              className="ovb-batch-progress__track"
              role="progressbar"
              aria-valuemin={0}
              aria-valuemax={batchCounts.total}
              aria-valuenow={batchCounts.completed}
              aria-label={catalog.app.ovb.batch.progressSummary(
                batchCounts.completed,
                batchCounts.total,
              )}
            >
              <div
                className="ovb-batch-progress__seg ovb-batch-progress__seg--passed"
                style={{ width: `${batchCounts.passedPct}%` }}
              />
              <div
                className="ovb-batch-progress__seg ovb-batch-progress__seg--failed"
                style={{ width: `${batchCounts.failedPct}%` }}
              />
              <div
                className="ovb-batch-progress__seg ovb-batch-progress__seg--skipped"
                style={{ width: `${batchCounts.skippedPct}%` }}
              />
            </div>
          </div>
        )}

        {!isBatchMode && ovbError !== null && (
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

      {isBatchMode ? (
        /* Split Batch Queue (4-col) + Bundle Inspector (8-col) */
        <section className="ovb-batch-workspace">
          {/* Left Sidebar: Filterable Batch Queue */}
          <aside className="ovb-card ovb-batch-queue" data-testid="batch-queue-panel">
            <div className="ovb-batch-queue__header">
              <div className="ovb-batch-queue__title-row">
                <Package size={16} strokeWidth={1.75} aria-hidden="true" />
                <h2 className="ovb-card__title">
                  {catalog.app.ovb.batch.queueTitle}
                  {batchRootName && <span className="ovb-mono-muted"> · {batchRootName}/</span>}
                </h2>
              </div>
            </div>

            <div
              className="ovb-batch-filters"
              role="tablist"
              aria-label={catalog.app.ovb.batch.filterAriaLabel}
            >
              {(
                [
                  ['all', catalog.app.ovb.batch.filterAll(batchCounts.total)],
                  ['failed', catalog.app.ovb.batch.filterFailed(batchCounts.failed)],
                  ['passed', catalog.app.ovb.batch.filterPassed(batchCounts.passed)],
                  ['skipped', catalog.app.ovb.batch.filterSkipped(batchCounts.skipped)],
                ] as const
              ).map(([filterKey, label]) => (
                <button
                  key={filterKey}
                  type="button"
                  role="tab"
                  aria-selected={batchFilter === filterKey}
                  data-testid={`batch-filter-${filterKey}`}
                  className={`ovb-batch-filter ${
                    batchFilter === filterKey ? 'ovb-batch-filter--active' : ''
                  }`}
                  onClick={() => setBatchFilter(filterKey)}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="ovb-batch-list" data-testid="batch-queue-list">
              {filteredBatchItems.length === 0 ? (
                <p className="ovb-text-muted ovb-batch-list__empty">
                  {catalog.app.ovb.batch.queueEmptyFilter}
                </p>
              ) : (
                filteredBatchItems.map((item) => {
                  const isSelected = selectedBatchItem?.id === item.id;
                  const origIndex = batchItems.indexOf(item);
                  const failedPhase = item.report ? findFirstFailedPhaseNumber(item.report) : null;
                  let badgeClass = 'ovb-pill--pending';
                  let badgeLabel = catalog.app.ovb.batch.statusQueued;

                  if (item.status === 'verifying') {
                    badgeClass = 'ovb-pill--brand';
                    badgeLabel = catalog.app.ovb.batch.statusVerifying;
                  } else if (item.status === 'passed' && item.report) {
                    badgeClass = 'ovb-pill--verified';
                    badgeLabel = catalog.app.ovb.batch.statusPassed(
                      item.report.passedPhases,
                      item.report.totalPhases,
                    );
                  } else if (item.status === 'failed') {
                    badgeClass =
                      item.report?.verdictKind === 'untrusted_signer'
                        ? 'ovb-pill--warning'
                        : 'ovb-pill--error';
                    badgeLabel =
                      failedPhase !== null
                        ? catalog.app.ovb.batch.statusFailedPhase(failedPhase)
                        : catalog.app.ovb.batch.statusFailed;
                  } else if (item.status === 'error') {
                    badgeClass = 'ovb-pill--error';
                    badgeLabel = catalog.app.ovb.batch.statusError;
                  } else if (item.status === 'skipped') {
                    badgeClass = 'ovb-pill--pending';
                    badgeLabel =
                      item.skipReason === 'cancelled'
                        ? catalog.app.ovb.batch.statusSkippedCancelled
                        : catalog.app.ovb.batch.statusSkippedFailFast;
                  }

                  return (
                    <button
                      key={item.id}
                      type="button"
                      data-testid={`batch-queue-item-${origIndex}`}
                      data-status={item.status}
                      aria-current={isSelected ? 'true' : undefined}
                      className={`ovb-batch-row ${isSelected ? 'ovb-batch-row--selected' : ''} ${
                        item.status === 'failed' || item.status === 'error'
                          ? 'ovb-batch-row--failed'
                          : ''
                      }`}
                      onClick={() => setSelectedBatchId(item.id)}
                    >
                      <span className="ovb-batch-row__path" title={item.path}>
                        {item.path}
                      </span>
                      <span className={`ovb-pill ovb-pill--compact ${badgeClass}`}>
                        {badgeLabel}
                      </span>
                    </button>
                  );
                })
              )}
            </div>
          </aside>

          {/* Right Split Detail Inspector */}
          <div className="ovb-batch-inspector-col" data-testid="batch-inspector-panel">
            <div className="ovb-card">
              <div className="ovb-card__header ovb-card__header--bordered">
                <div className="ovb-batch-inspector__title-wrap">
                  {inspectedReport && !inspectedReport.ok ? (
                    <ShieldAlert
                      size={18}
                      strokeWidth={1.75}
                      className="ovb-icon-danger"
                      aria-hidden="true"
                    />
                  ) : (
                    <CheckCircle2 size={18} strokeWidth={1.75} aria-hidden="true" />
                  )}
                  <h2 className="ovb-card__title">
                    {catalog.app.ovb.batch.inspectorTitle}
                    {selectedBatchItem && (
                      <span className="ovb-mono-muted"> · {selectedBatchItem.path}</span>
                    )}
                  </h2>
                </div>

                <div className="ovb-batch-inspector__actions">
                  {inspectedVerifying ? (
                    <span className="ovb-pill ovb-pill--pending">
                      {catalog.app.ovb.verifyingLabel}
                    </span>
                  ) : inspectedReport && verdictText ? (
                    <span
                      className={`ovb-pill ${verdictPillClass}`}
                      data-testid="ovb-overall-verdict"
                      data-verdict-kind={inspectedReport.verdictKind}
                      {...inlineStatusProps}
                    >
                      {inspectedReport.ok ? (
                        <CheckCircle2 size={14} strokeWidth={2} aria-hidden="true" />
                      ) : isUntrustedSigner ? (
                        <AlertTriangle size={14} strokeWidth={2} aria-hidden="true" />
                      ) : (
                        <AlertCircle size={14} strokeWidth={2} aria-hidden="true" />
                      )}
                      <span>{verdictText}</span>
                    </span>
                  ) : null}

                  <button
                    type="button"
                    className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                    data-testid="btn-reverify-ovb"
                    disabled={wasm.kind !== 'ready' || inspectedVerifying || !selectedBatchItem}
                    onClick={onReverifyBundle}
                  >
                    <RefreshCw size={14} strokeWidth={1.75} aria-hidden="true" />
                    <span>{catalog.app.ovb.reverifyButton}</span>
                  </button>
                </div>
              </div>

              {renderChecklistAndMetadata()}
            </div>

            <div className="ovb-batch-inspector__bottom">{renderTamperAndMetadataCards()}</div>
          </div>
        </section>
      ) : (
        /* Single-Bundle Two-Column Results Area (8/4 Split) */
        <section className="ovb-grid">
          {/* Left Column: 10-Phase Verification Checklist */}
          <div className="ovb-card ovb-grid__main">
            <div className="ovb-card__header ovb-card__header--bordered ovb-results-header">
              <div className="ovb-results-header__title-group">
                <h2 className="ovb-card__title">{catalog.app.ovb.resultsTitle}</h2>
                <div className="ovb-verifying-controls" {...inlineStatusProps}>
                  {inspectedVerifying ? (
                    <>
                      <span className="ovb-pill ovb-pill--pending" data-testid="ovb-verifying-pill">
                        {catalog.app.ovb.verifyingLabel}
                      </span>
                      <button
                        type="button"
                        className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                        data-testid="btn-cancel-ovb"
                        onClick={onCancelVerification}
                      >
                        <X size={14} strokeWidth={2} aria-hidden="true" />
                        <span>{catalog.app.ovb.cancelButton}</span>
                      </button>
                    </>
                  ) : inspectedReport && verdictText ? (
                    <span
                      className={`ovb-pill ${verdictPillClass}`}
                      data-testid="ovb-overall-verdict"
                      data-verdict-kind={inspectedReport.verdictKind}
                    >
                      {inspectedReport.ok ? (
                        <CheckCircle2 size={14} strokeWidth={2} aria-hidden="true" />
                      ) : isUntrustedSigner ? (
                        <AlertTriangle size={14} strokeWidth={2} aria-hidden="true" />
                      ) : (
                        <AlertCircle size={14} strokeWidth={2} aria-hidden="true" />
                      )}
                      <span>{verdictText}</span>
                    </span>
                  ) : null}
                </div>
              </div>

              <div className="ovb-results-header__actions">
                <button
                  type="button"
                  className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                  data-testid="btn-expand-all"
                  disabled={!inspectedReport || totalPhaseCount === 0 || allExpanded}
                  onClick={handleExpandAll}
                >
                  {catalog.app.ovb.expandAllButton}
                </button>
                <button
                  type="button"
                  className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                  data-testid="btn-collapse-all"
                  disabled={!inspectedReport || expandedPhases.size === 0}
                  onClick={handleCollapseAll}
                >
                  {catalog.app.ovb.collapseAllButton}
                </button>
                <button
                  type="button"
                  className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                  data-testid="btn-export-csv"
                  disabled={!inspectedReport}
                  onClick={handleExportCsv}
                >
                  {catalog.app.ovb.exportCsvButton}
                </button>
                <button
                  type="button"
                  className="ovb-btn ovb-btn--primary ovb-btn--compact"
                  data-testid="btn-export-json"
                  disabled={!inspectedReport}
                  onClick={handleExportJson}
                >
                  {catalog.app.ovb.exportJsonButton}
                </button>
              </div>
            </div>

            {renderChecklistAndMetadata()}
          </div>

          {/* Right Column: Tamper Mode + Cryptographic Metadata */}
          <div className="ovb-grid__side">{renderTamperAndMetadataCards()}</div>
        </section>
      )}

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
                    {recoveryError.summary}
                  </h2>
                  <span className="ovb-recovery-modal__tag" data-testid="ovb-recovery-context-tag">
                    {recoveryError.category === 'ovb-worker-timeout'
                      ? catalog.app.ovb.recoveryModal.timeoutLimitTag(
                          bundleName,
                          Math.max(1, Math.round(timeoutMs / 1000)),
                        )
                      : catalog.app.ovb.recoveryModal.crashTag(bundleName)}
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
                {recoveryError.hint}
              </p>
              <TechnicalDetails
                detail={recoveryError.rawDetail}
                ariaLabel={catalog.app.ovb.errorDetailsAriaLabel}
                testIdPrefix="ovb-recovery-error"
              />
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
