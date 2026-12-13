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
  Download,
  Eye,
  Package,
  RefreshCw,
  Trash2,
  Upload,
  X,
  XCircle,
} from 'lucide-react';
import {
  type ChangeEvent,
  type DragEvent,
  type KeyboardEvent,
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
} from '../ovb-export';
import { useOptionalTrustRoots } from '../TrustRootProvider';
import { TrustRootSelector } from '../TrustRootSelector';
import type { OvbVerificationReport, VerifyApi } from '../verify-adapter';
import { DEFAULT_EPHEMERAL_TIMEOUT_MS } from '../verify-protocol';
import { TroubleshootingLink, type WasmState } from './shared-ui';

const MAX_UPLOAD_BYTES = 32 * 1024 * 1024;
const MAX_SESSION_ENTRIES = 50;
const MAX_RETAINED_BYTES = 128 * 1024 * 1024;

export type SessionBundleStatus =
  | 'queued'
  | 'verifying'
  | 'verified'
  | 'failed'
  | 'error'
  | 'cancelled';

export interface SessionBundleEntry {
  id: string;
  name: string;
  sizeBytes: number;
  status: SessionBundleStatus;
  report: OvbVerificationReport | null;
  error: string | null;
  originalBytes: Uint8Array | null;
  activeBytes: Uint8Array | null;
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

function entryRetainedBytes(entry: SessionBundleEntry): number {
  let total = entry.originalBytes?.byteLength ?? 0;
  if (entry.activeBytes && entry.activeBytes !== entry.originalBytes) {
    total += entry.activeBytes.byteLength;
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
      item.originalBytes === null
    ) {
      continue;
    }
    totalBytes -= entryRetainedBytes(item);
    item.originalBytes = null;
    item.activeBytes = null;
  }
  return bounded;
}

function createInitialDemoEntry(id: string): SessionBundleEntry {
  const bytes = getDemoOvbBytes();
  return {
    id,
    name: DEMO_OVB_FILENAME,
    sizeBytes: bytes.length,
    status: 'queued',
    report: null,
    error: null,
    originalBytes: bytes,
    activeBytes: bytes,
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
}

export function OvbVerifierPanel({
  wasm,
  trustRootJson,
  onOpenTrustRoots,
  onAnnounceResult,
  timeoutMs = DEFAULT_EPHEMERAL_TIMEOUT_MS,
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
  const effectiveTrustRootRef = useRef<string | undefined>(effectiveTrustRootJson);
  effectiveTrustRootRef.current = effectiveTrustRootJson;

  const modalTitleId = useId();
  const modalDescId = useId();

  const nextEntryIdRef = useRef(2);
  const [entries, setEntries] = useState<SessionBundleEntry[]>(() => [
    createInitialDemoEntry('ovb-1'),
  ]);
  const [selectedId, setSelectedId] = useState<string | null>('ovb-1');
  const [ovbError, setOvbError] = useState<MappedError<OvbErrorCategory> | null>(null);
  const [recoveryError, setRecoveryError] = useState<RecoveryErrorState | null>(null);
  const [isDraggingOvb, setIsDraggingOvb] = useState(false);
  const [queueTick, setQueueTick] = useState(0);
  const [batchProgress, setBatchProgress] = useState<{
    completed: number;
    total: number;
  } | null>(null);
  const [tamperRunning, setTamperRunning] = useState(false);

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
  const entriesRef = useRef(entries);
  const updateEntries = useCallback(
    (updater: (prev: SessionBundleEntry[]) => SessionBundleEntry[]) => {
      const next = updater(entriesRef.current);
      entriesRef.current = next;
      setEntries(next);
    },
    [],
  );
  const selectedIdRef = useRef(selectedId);
  selectedIdRef.current = selectedId;
  const queueRunningRef = useRef(false);
  const cancelRequestedRef = useRef(false);
  const batchRunSeqRef = useRef(0);
  const tamperSeqRef = useRef(0);
  const activeAbortRef = useRef<AbortController | null>(null);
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
      activeAbortRef.current?.abort();
      activeAbortRef.current = null;
    };
  }, []);

  const announcePolite = useCallback(
    (message: string) => {
      if (!message) return;
      if (hasLiveAnnouncer) {
        announce(message, 'polite');
      } else if (onAnnounceResultRef.current) {
        onAnnounceResultRef.current(message);
      } else if (hasLiveAnnouncer) {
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

  const formatVerdictAnnouncement = useCallback((report: OvbVerificationReport): string => {
    const c = catalogRef.current;
    if (report.ok) {
      return c.app.ovb.verdictPassed(
        report.passedPhases,
        report.totalPhases,
        report.passedChecks,
        report.totalChecks,
      );
    }
    if (report.verdictKind === 'untrusted_signer') {
      return c.app.ovb.verdictUntrustedSigner(
        report.passedPhases,
        report.totalPhases,
        report.passedChecks,
        report.totalChecks,
      );
    }
    if (report.verdictKind === 'invalid_format') {
      return c.app.ovb.verdictInvalidFormat(
        report.passedPhases,
        report.totalPhases,
        report.passedChecks,
        report.totalChecks,
      );
    }
    if (report.verdictKind === 'policy_violation') {
      return c.app.ovb.verdictPolicyViolation(
        report.passedPhases,
        report.totalPhases,
        report.passedChecks,
        report.totalChecks,
      );
    }
    return c.app.ovb.verdictFailed(
      report.passedPhases,
      report.totalPhases,
      report.passedChecks,
      report.totalChecks,
    );
  }, []);

  // Mark prior verified/failed entries stale whenever the active trust root changes.
  useEffect(() => {
    if (prevTrustRootRef.current === effectiveTrustRootJson) return;
    prevTrustRootRef.current = effectiveTrustRootJson;
    updateEntries((prev) =>
      prev.map((entry) =>
        entry.report !== null && entry.verifiedTrustRootJson !== effectiveTrustRootJson
          ? { ...entry, stale: true }
          : entry,
      ),
    );
  }, [effectiveTrustRootJson, updateEntries]);

  // Sequential queue runner: processes queued bundles one by one through VerifyApi.verifyOvbBundle.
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
      let totalInRun = initialQueued.length;
      let completedInRun = 0;
      let passedInRun = 0;
      let failedInRun = 0;

      if (isBatchRun) {
        setBatchProgress({ completed: 0, total: totalInRun });
        announcePolite(catalogRef.current.app.ovb.batch.announceBatchStart(totalInRun));
      }

      try {
        while (
          mountedRef.current &&
          !cancelRequestedRef.current &&
          batchRunSeqRef.current === runSeq
        ) {
          const nextEntry = entriesRef.current.find((item) => item.status === 'queued');
          if (!nextEntry) break;

          const remainingQueued = entriesRef.current.filter(
            (item) => item.status === 'queued',
          ).length;
          totalInRun = Math.max(totalInRun, completedInRun + remainingQueued);

          const bytesToVerify = nextEntry.activeBytes ?? nextEntry.originalBytes;
          if (!bytesToVerify) {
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
            completedInRun += 1;
            failedInRun += 1;
            continue;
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
            const report = await api.verifyOvbBundle(bytesToVerify, trustRootSnapshot, {
              timeoutMs,
              signal: controller.signal,
            });
            if (activeAbortRef.current === controller) {
              activeAbortRef.current = null;
            }
            if (!mountedRef.current || batchRunSeqRef.current !== runSeq) return;

            const stillExists = entriesRef.current.some((item) => item.id === nextEntry.id);
            if (!stillExists) continue;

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

            completedInRun += 1;
            if (report.ok) {
              passedInRun += 1;
            } else {
              failedInRun += 1;
            }

            if (isBatchRun || totalInRun > 1) {
              setBatchProgress({ completed: completedInRun, total: totalInRun });
              const shortVerdict = report.ok
                ? catalogRef.current.app.ovb.batch.statusVerified
                : report.verdictKind === 'untrusted_signer'
                  ? catalogRef.current.app.ovb.batch.statusUntrustedSigner
                  : catalogRef.current.app.ovb.batch.statusFailed;
              announcePolite(
                catalogRef.current.app.ovb.batch.announceItemComplete(
                  completedInRun,
                  totalInRun,
                  nextEntry.name,
                  shortVerdict,
                ),
              );
            } else {
              announcePolite(formatVerdictAnnouncement(report));
            }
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
              break;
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

            completedInRun += 1;
            failedInRun += 1;
            if (isBatchRun || totalInRun > 1) {
              setBatchProgress({ completed: completedInRun, total: totalInRun });
              announcePolite(
                catalogRef.current.app.ovb.batch.announceItemComplete(
                  completedInRun,
                  totalInRun,
                  nextEntry.name,
                  catalogRef.current.app.ovb.batch.statusError,
                ),
              );
            }
          }
        }

        if (
          mountedRef.current &&
          batchRunSeqRef.current === runSeq &&
          !cancelRequestedRef.current &&
          (isBatchRun || totalInRun > 1) &&
          completedInRun > 0
        ) {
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
    [announcePolite, formatVerdictAnnouncement, timeoutMs, updateEntries],
  );

  // Trigger sequential queue drain whenever WASM becomes ready or new items are queued.
  // biome-ignore lint/correctness/useExhaustiveDependencies: queueTick intentionally re-triggers queue draining
  useEffect(() => {
    if (wasm.kind !== 'ready') return;
    if (entriesRef.current.some((item) => item.status === 'queued')) {
      void drainQueue(wasm.api);
    }
  }, [wasm, queueTick, drainQueue]);

  const enqueueFiles = useCallback(
    async (fileList: FileList | readonly File[] | null) => {
      if (!fileList || fileList.length === 0) return;
      const files = Array.from(fileList);
      cancelRequestedRef.current = false;
      setRecoveryError(null);

      const created: SessionBundleEntry[] = [];
      let lastValidationError: MappedError<OvbErrorCategory> | null = null;

      for (const file of files) {
        const id = `ovb-${nextEntryIdRef.current++}`;
        if (file.size === 0) {
          const mapped = mapOvbError(
            new Error(`Empty file: ${file.name} (0 bytes)`),
            catalogRef.current,
          );
          lastValidationError = mapped;
          created.push({
            id,
            name: file.name,
            sizeBytes: file.size,
            status: 'error',
            report: null,
            error: mapped.summary,
            originalBytes: null,
            activeBytes: null,
            tamperedReceiptIndex: null,
            verifiedTrustRootJson: undefined,
            stale: false,
          });
          continue;
        }
        if (file.size > MAX_UPLOAD_BYTES) {
          const mapped = mapOvbError(
            new Error(`File too large: ${file.name} (${formatBundleSize(file.size)}, max 32 MB)`),
            catalogRef.current,
          );
          lastValidationError = mapped;
          created.push({
            id,
            name: file.name,
            sizeBytes: file.size,
            status: 'error',
            report: null,
            error: mapped.summary,
            originalBytes: null,
            activeBytes: null,
            tamperedReceiptIndex: null,
            verifiedTrustRootJson: undefined,
            stale: false,
          });
          continue;
        }

        try {
          const buffer = await file.arrayBuffer();
          const bytes = new Uint8Array(buffer);
          created.push({
            id,
            name: file.name,
            sizeBytes: bytes.length,
            status: 'queued',
            report: null,
            error: null,
            originalBytes: bytes,
            activeBytes: bytes,
            tamperedReceiptIndex: null,
            verifiedTrustRootJson: undefined,
            stale: false,
          });
        } catch (error: unknown) {
          const mapped = mapOvbError(error, catalogRef.current);
          lastValidationError = mapped;
          created.push({
            id,
            name: file.name,
            sizeBytes: file.size,
            status: 'error',
            report: null,
            error: mapped.summary,
            originalBytes: null,
            activeBytes: null,
            tamperedReceiptIndex: null,
            verifiedTrustRootJson: undefined,
            stale: false,
          });
        }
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
      if (files.length > 0) {
        void enqueueFiles(files);
      }
    },
    [enqueueFiles],
  );

  const onOvbDrop = useCallback(
    (event: DragEvent<HTMLElement>) => {
      event.preventDefault();
      setIsDraggingOvb(false);
      const files = event.dataTransfer.files ? Array.from(event.dataTransfer.files) : [];
      if (files.length > 0) {
        void enqueueFiles(files);
      }
    },
    [enqueueFiles],
  );

  const onReverifyEntry = useCallback(
    (entryId: string) => {
      cancelRequestedRef.current = false;
      setOvbError(null);
      setRecoveryError(null);
      updateEntries((prev) =>
        prev.map((item) =>
          item.id === entryId && item.originalBytes !== null
            ? {
                ...item,
                activeBytes: item.originalBytes,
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
        if (item.originalBytes === null) return item;
        queuedCount += 1;
        return {
          ...item,
          activeBytes: item.originalBytes,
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
    const queuedCount = entriesRef.current.filter((item) => item.status === 'queued').length;
    updateEntries((prev) =>
      prev.map((item) => (item.status === 'queued' ? { ...item, status: 'cancelled' } : item)),
    );
    if (queuedCount > 0) {
      announcePolite(catalogRef.current.app.ovb.batch.announceQueueCancelled(queuedCount));
    }
  }, [announcePolite, updateEntries]);

  const onCancelVerification = useCallback(() => {
    cancelRequestedRef.current = true;
    batchRunSeqRef.current += 1;
    tamperSeqRef.current += 1;
    queueRunningRef.current = false;
    const controller = activeAbortRef.current;
    activeAbortRef.current = null;
    controller?.abort();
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
  }, [announcePolite, updateEntries]);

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
    activeAbortRef.current?.abort();
    activeAbortRef.current = null;
    setBatchProgress(null);
    setOvbError(null);
    setRecoveryError(null);
    updateEntries(() => []);
    setSelectedId(null);
    announcePolite(catalogRef.current.app.ovb.batch.announceHistoryCleared);
  }, [announcePolite, updateEntries]);

  const selectedEntry = useMemo(
    () => entries.find((item) => item.id === selectedId) ?? entries[0] ?? null,
    [entries, selectedId],
  );

  const onSimulateTamper = useCallback(
    (receiptIndex: number) => {
      if (wasm.kind !== 'ready' || tamperRunning) return;
      if (!selectedEntry?.originalBytes) return;
      if (typeof wasm.api.tamperOvbReceiptByte !== 'function') return;

      const targetId = selectedEntry.id;
      const targetName = selectedEntry.name;
      const originalBytes = selectedEntry.originalBytes;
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
        .tamperOvbReceiptByte(originalBytes, receiptIndex, {
          timeoutMs,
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
          return wasm.api
            .verifyOvbBundle(tamperedBytes, trustRootSnapshot, {
              timeoutMs,
              signal: controller.signal,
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
                        activeBytes: tamperedBytes,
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
      timeoutMs,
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
      entries.map((entry) => ({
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

  const handleRowKeyDown = useCallback(
    (event: KeyboardEvent<HTMLButtonElement>, rowIndex: number) => {
      let targetIndex: number | null = null;
      if (event.key === 'ArrowDown') {
        targetIndex = Math.min(entries.length - 1, rowIndex + 1);
      } else if (event.key === 'ArrowUp') {
        targetIndex = Math.max(0, rowIndex - 1);
      } else if (event.key === 'Home') {
        targetIndex = 0;
      } else if (event.key === 'End') {
        targetIndex = entries.length - 1;
      }
      if (targetIndex === null || targetIndex === rowIndex) return;
      event.preventDefault();
      const targetEntry = entries[targetIndex];
      if (targetEntry) {
        rowButtonRefs.current.get(targetEntry.id)?.focus();
      }
    },
    [entries],
  );

  const handleExportJson = useCallback(() => {
    if (!ovbReport) return;
    const filename = buildExportFilename(bundleName, 'report', 'json');
    downloadTextFile(
      filename,
      formatCliOvbJson(ovbReport, catalogRef.current),
      'application/json;charset=utf-8',
    );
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

  const mappedOvbError = ovbErrorRaw !== null ? mapOvbError(ovbErrorRaw, catalog) : null;
  const recoveryError = recoveryErrorRaw !== null ? mapOvbError(recoveryErrorRaw, catalog) : null;

  // Move focus into the recovery modal when it opens, and restore focus to the
  // triggering control when it is dismissed.
  useEffect(() => {
    const isOpen = recoveryErrorRaw !== null;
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
  }, [recoveryErrorRaw]);

  // Trap keyboard focus inside the recovery modal and close it on Escape.
  useEffect(() => {
    if (recoveryErrorRaw === null) return;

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
  }, [recoveryErrorRaw, dismissRecoveryModal]);

  const isTampered = tamperedReceiptIndex !== null;
  const targetReceiptNumber = (tamperedReceiptIndex ?? TARGET_TAMPER_RECEIPT_INDEX) + 1;

  const targetReceipt =
    inspectedReport?.receipts[TARGET_TAMPER_RECEIPT_INDEX] ?? inspectedReport?.receipts[0] ?? null;
  const receiptCount = inspectedReport?.metadata.receiptCount ?? 12;
  const targetReceiptNumber = String((targetReceipt?.index ?? 3) + 1).padStart(2, '0');
  const isUntrustedSigner =
    ovbReport !== null && !ovbReport.ok && ovbReport.verdictKind === 'untrusted_signer';

  const getRowVerdictDisplay = (
    entry: SessionBundleEntry,
  ): { label: string; pillClass: string } => {
    const b = catalog.app.ovb.batch;
    switch (entry.status) {
      case 'queued':
        return { label: b.statusQueued, pillClass: 'ovb-pill--pending' };
      case 'verifying':
        return { label: b.statusVerifying, pillClass: 'ovb-pill--pending' };
      case 'verified':
        return { label: b.statusVerified, pillClass: 'ovb-pill--verified' };
      case 'failed':
        if (entry.report?.verdictKind === 'untrusted_signer') {
          return { label: b.statusUntrustedSigner, pillClass: 'ovb-pill--warning' };
        }
        return { label: b.statusFailed, pillClass: 'ovb-pill--error' };
      case 'error':
        return { label: b.statusError, pillClass: 'ovb-pill--error' };
      case 'cancelled':
        return { label: b.statusCancelled, pillClass: 'ovb-pill--pending' };
    }
  };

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
      {/* Top Card: Multi-File .ovb Drag-and-Drop Dropzone */}
      <section className="ovb-card">
        <div className="ovb-card__header">
          <h2 className="ovb-card__title">{catalog.app.ovb.tamperTitle}</h2>
          <Bug size={18} strokeWidth={1.75} className="ovb-icon-danger" aria-hidden="true" />
        </div>
        <p className="ovb-text-muted">{catalog.app.ovb.tamperDescription(targetReceiptNumber)}</p>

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
            <div className="ovb-dropzone__meta">
              <span className="ovb-mono-strong" data-testid="ovb-bundle-summary">
                {catalog.app.ovb.batch.dropzoneTitle}
              </span>
              <span className="ovb-text-muted">{catalog.app.ovb.batch.dropzoneSubtitle}</span>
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

        {mappedOvbError !== null && (
          <div
            className="ovb-error-banner"
            role="alert"
            data-testid="ovb-error-banner"
            data-error-category={mappedOvbError.category}
          >
            <div className="ovb-error-banner__header">
              <div className="ovb-error-banner__copy">
                <AlertCircle
                  size={16}
                  strokeWidth={1.75}
                  className="ovb-error-banner__icon"
                  aria-hidden="true"
                />
                <div className="ovb-error-banner__text">
                  <strong className="ovb-error-banner__summary">{mappedOvbError.summary}</strong>
                  <p className="ovb-error-banner__hint">{mappedOvbError.hint}</p>
                </div>
              </div>
              <div className="ovb-error-banner__actions">
                {wasm.kind === 'ready' && (
                  <button
                    type="button"
                    className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                    data-testid="btn-error-restore-ovb"
                    disabled={ovbVerifying}
                    onClick={onReverifyBundle}
                  >
                    <RotateCcw size={14} strokeWidth={1.75} aria-hidden="true" />
                    <span>{catalog.app.ovb.restoreButton}</span>
                  </button>
                )}
                <button
                  key={filterKey}
                  type="button"
                  className="ovb-error-banner__dismiss"
                  data-testid="btn-dismiss-ovb-error"
                  aria-label={catalog.app.ovb.dismissErrorAriaLabel}
                  onClick={() => setOvbErrorRaw(null)}
                >
                  <X size={15} strokeWidth={2} aria-hidden="true" />
                </button>
              </div>
            </div>
            <div className="ovb-error-meta">
              {mappedOvbError.docsUrl && (
                <TroubleshootingLink href={mappedOvbError.docsUrl} testId="ovb-error-docs-link" />
              )}
              <TechnicalDetails
                detail={mappedOvbError.rawDetail}
                ariaLabel={catalog.app.ovb.errorDetailsAriaLabel}
              />
            </div>
          </div>
        )}
      </section>

      {/* Middle Card: Session Verification History */}
      <section className="ovb-card ovb-history-card" data-testid="ovb-session-history">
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
              {catalog.app.ovb.batch.progressLabel(batchProgress.completed, batchProgress.total)}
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
          <div
            className="ovb-warning-banner ovb-stale-banner"
            data-testid="ovb-stale-trust-root-banner"
            role="status"
          >
            <AlertTriangle size={16} strokeWidth={1.75} aria-hidden="true" />
            <div className="ovb-warning-banner__body">
              <p>{catalog.app.ovb.batch.staleNotice}</p>
            </div>
            <button
              type="button"
              className="ovb-btn ovb-btn--primary ovb-btn--compact"
              data-testid="btn-reverify-stale-all"
              disabled={wasm.kind !== 'ready' || summary.reverifiableCount === 0}
              onClick={onReverifyAll}
            >
              <RefreshCw size={14} strokeWidth={1.75} aria-hidden="true" />
              <span>{catalog.app.ovb.batch.reverifyAllButton}</span>
            </button>
          </div>
        )}

        {entries.length === 0 ? (
          <p className="ovb-text-muted ovb-history-empty" data-testid="ovb-history-empty">
            {catalog.app.ovb.batch.emptyHistory}
          </p>
        ) : (
          <div className="ovb-table-wrap">
            <table
              className="ovb-history-table"
              aria-label={catalog.app.ovb.batch.historyTableAriaLabel}
              data-testid="ovb-history-table"
            >
              <thead>
                <tr>
                  <th scope="col">{catalog.app.ovb.batch.colBundle}</th>
                  <th scope="col">{catalog.app.ovb.batch.colSize}</th>
                  <th scope="col">{catalog.app.ovb.batch.colReceipts}</th>
                  <th scope="col">{catalog.app.ovb.batch.colVerdict}</th>
                  <th scope="col">{catalog.app.ovb.batch.colPhases}</th>
                  <th scope="col" className="ovb-history-table__actions-col">
                    {catalog.app.ovb.batch.colActions}
                  </th>
                </tr>
              </thead>
              <tbody>
                {entries.map((entry, rowIndex) => {
                  const isSelected = selectedEntry?.id === entry.id;
                  const verdict = getRowVerdictDisplay(entry);
                  const phasesText = entry.report
                    ? `${entry.report.passedPhases}/${entry.report.totalPhases}`
                    : '—';
                  const receiptsText = entry.report
                    ? `${entry.report.metadata.receiptCount} ${catalog.app.ovb.receiptsUnit}`
                    : '—';
                  const canReverify =
                    wasm.kind === 'ready' &&
                    entry.originalBytes !== null &&
                    entry.status !== 'verifying' &&
                    entry.status !== 'queued';

                  return (
                    <tr
                      key={entry.id}
                      className={`ovb-history-row ${isSelected ? 'ovb-history-row--selected' : ''}`}
                      data-testid="ovb-history-row"
                      data-bundle-name={entry.name}
                      data-status={entry.status}
                      data-selected={isSelected ? 'true' : 'false'}
                      data-stale={entry.stale ? 'true' : 'false'}
                      onClick={() => setSelectedId(entry.id)}
                    >
                      <td>
                        <button
                          ref={(node) => {
                            if (node) {
                              rowButtonRefs.current.set(entry.id, node);
                            } else {
                              rowButtonRefs.current.delete(entry.id);
                            }
                          }}
                          type="button"
                          className="ovb-history-row__select"
                          aria-pressed={isSelected}
                          aria-label={catalog.app.ovb.batch.inspectAriaLabel(entry.name)}
                          onKeyDown={(e) => handleRowKeyDown(e, rowIndex)}
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedId(entry.id);
                          }}
                        >
                          <span className="ovb-mono-strong">{entry.name}</span>
                        </button>
                        {entry.status === 'error' && entry.error && (
                          <span className="ovb-history-row__inline-error">{entry.error}</span>
                        )}
                      </td>
                      <td className="ovb-mono-muted ovb-tabular-nums">
                        {formatBundleSize(entry.sizeBytes)}
                      </td>
                      <td className="ovb-mono-muted ovb-tabular-nums">{receiptsText}</td>
                      <td>
                        <div className="ovb-history-row__verdicts">
                          <span className={`ovb-pill ovb-pill--compact ${verdict.pillClass}`}>
                            {verdict.label}
                          </span>
                          {entry.stale && (
                            <span
                              className="ovb-pill ovb-pill--compact ovb-pill--warning"
                              data-testid="ovb-row-stale-badge"
                            >
                              {catalog.app.ovb.batch.staleBadge}
                            </span>
                          )}
                        </div>
                      </td>
                      <td
                        className={`ovb-mono-muted ovb-tabular-nums ${
                          entry.status === 'failed' || entry.status === 'error'
                            ? 'ovb-mono-code--danger'
                            : ''
                        }`}
                      >
                        {phasesText}
                      </td>
                      <td className="ovb-history-table__actions-col">
                        <div className="ovb-history-row__actions">
                          <button
                            type="button"
                            className="ovb-row-action"
                            data-testid={`btn-inspect-row-${rowIndex}`}
                            aria-label={catalog.app.ovb.batch.inspectAriaLabel(entry.name)}
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedId(entry.id);
                            }}
                          >
                            <Eye size={13} strokeWidth={1.75} aria-hidden="true" />
                            <span>{catalog.app.ovb.batch.actionInspect}</span>
                          </button>
                          <button
                            type="button"
                            className="ovb-row-action ovb-row-action--primary"
                            data-testid={`btn-reverify-row-${rowIndex}`}
                            aria-label={catalog.app.ovb.batch.reverifyAriaLabel(entry.name)}
                            title={
                              entry.originalBytes === null
                                ? catalog.app.ovb.batch.evictedBytesHint
                                : undefined
                            }
                            disabled={!canReverify}
                            onClick={(e) => {
                              e.stopPropagation();
                              onReverifyEntry(entry.id);
                            }}
                          >
                            <RefreshCw size={13} strokeWidth={1.75} aria-hidden="true" />
                            <span>{catalog.app.ovb.batch.actionReverify}</span>
                          </button>
                          <button
                            type="button"
                            className="ovb-row-action ovb-row-action--danger"
                            data-testid={`btn-remove-row-${rowIndex}`}
                            aria-label={catalog.app.ovb.batch.removeAriaLabel(entry.name)}
                            onClick={(e) => {
                              e.stopPropagation();
                              onRemoveEntry(entry.id);
                            }}
                          >
                            <Trash2 size={13} strokeWidth={1.75} aria-hidden="true" />
                            <span>{catalog.app.ovb.batch.actionRemove}</span>
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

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

      {selectedEntry && (
        <div className="ovb-card__title-stack">
          <h2 className="ovb-card__title">{catalog.app.ovb.resultsTitle}</h2>
          <span className="ovb-mono-muted" data-testid="ovb-selected-bundle-name">
            {selectedEntry.name}
          </span>
        </div>
      )}

      {/* Full-Width 4-Tab Audit Console bound to the selected session entry */}
      <OvbAuditConsole
        bundleName={selectedEntry?.name ?? DEMO_OVB_FILENAME}
        report={ovbReport}
        verifying={ovbVerifying}
        disabled={wasm.kind !== 'ready' || !selectedEntry || selectedEntry.originalBytes === null}
        tamperedReceiptIndex={selectedEntry?.tamperedReceiptIndex ?? null}
        catalog={catalog}
        suppressVerdictLiveRegion={hasLiveAnnouncer}
        onSimulateTamper={onSimulateTamper}
        onRestoreOriginal={onRestoreSelected}
      />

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
                          Math.max(1, Math.round(timeoutMs / 1000)),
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
