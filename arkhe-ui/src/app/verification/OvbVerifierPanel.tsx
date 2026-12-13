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
  Package,
  RefreshCw,
  RotateCcw,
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
  useRef,
  useState,
} from 'react';

import { type MappedError, mapOvbError, type OvbErrorCategory } from '../error-mapper';
import { OvbMetadataCard } from '../OvbMetadataCard';
import { OvbPhaseAccordion } from '../OvbPhaseAccordion';
import { DEMO_OVB_FILENAME, getDemoOvbBytes } from '../ovb-demo-fixture';
import {
  buildExportFilename,
  downloadTextFile,
  formatCliOvbJson,
  formatReceiptsCsv,
} from '../ovb-export';
import { useOptionalTrustRoots } from '../TrustRootProvider';
import type { OvbVerificationReport, VerifyApi } from '../verify-adapter';
import { DEFAULT_EPHEMERAL_TIMEOUT_MS, VerifyWorkerError } from '../verify-protocol';
import type { WasmState } from './shared-ui';

const MAX_UPLOAD_BYTES = 32 * 1024 * 1024;
const TARGET_TAMPER_RECEIPT_INDEX = 3; // recibo #04 (0-based)
const COPY_FEEDBACK_MS = 1500;

const FOCUSABLE_SELECTOR = [
  'button:not([disabled])',
  'input:not([disabled])',
  'textarea:not([disabled])',
  'select:not([disabled])',
  'a[href]',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) => !el.hasAttribute('aria-hidden') && el.tabIndex !== -1,
  );
}

function toWasmLocale(uiLocale: string): string {
  if (uiLocale === 'en') return 'en-US';
  return uiLocale;
}

function isEphemeralFatalError(error: unknown, rawDetail: string): boolean {
  if (error instanceof VerifyWorkerError) return false;
  return rawDetail.includes('[ERR_WORKER_TIMEOUT]') || rawDetail.includes('[ERR_WORKER_CRASH]');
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

export interface OvbVerifierPanelProps {
  wasm: WasmState;
  /** Optional explicit trust root JSON (overrides TrustRootProvider context). */
  trustRootJson?: string;
  /** Optional wall-clock timeout (ms) enforced per worker verification call. */
  timeoutMs?: number;
  /** Optional alias for per-request timeout in ms. */
  verifyTimeoutMs?: number;
  /** Optional callback to manually restart the supervised WASM worker. */
  onRestartVerifier?: () => void;
  /** Callback to announce OVB verification and tamper results in a polite live region. */
  onAnnounceResult?: (announcement: string) => void;
  /** Optional callback to open the trust root configuration drawer from the untrusted-signer warning. */
  onOpenTrustRoots?: () => void;
}

export function OvbVerifierPanel({
  wasm,
  trustRootJson,
  timeoutMs,
  verifyTimeoutMs,
  onRestartVerifier,
  onAnnounceResult,
  onOpenTrustRoots,
}: OvbVerifierPanelProps) {
  const effectiveTimeoutMs = verifyTimeoutMs ?? timeoutMs ?? DEFAULT_EPHEMERAL_TIMEOUT_MS;
  const { catalog, locale } = useLocale();
  const wasmLocale = toWasmLocale(locale);
  const trustRootContext = useOptionalTrustRoots();
  const effectiveTrustRootJson = trustRootJson ?? trustRootContext?.activeProfile.trustRootJson;
  const { announce } = useLiveAnnouncer();
  const hasLiveAnnouncer = useContext(LiveAnnouncerContext) !== null;
  const hasExternalAnnouncer = onAnnounceResult !== undefined || hasLiveAnnouncer;
  const catalogRef = useRef(catalog);
  catalogRef.current = catalog;
  const onAnnounceResultRef = useRef(onAnnounceResult);
  onAnnounceResultRef.current = onAnnounceResult;

  const modalTitleId = useId();
  const modalDescId = useId();

  const [bundleName, setBundleName] = useState<string>(DEMO_OVB_FILENAME);
  const [originalBundleBytes, setOriginalBundleBytes] = useState<Uint8Array>(() =>
    getDemoOvbBytes(),
  );
  const [activeBundleBytes, setActiveBundleBytes] = useState<Uint8Array>(() => getDemoOvbBytes());
  const [tamperedReceiptIndex, setTamperedReceiptIndex] = useState<number | null>(null);
  const [ovbVerifying, setOvbVerifying] = useState(false);
  const [ovbReport, setOvbReport] = useState<OvbVerificationReport | null>(null);
  const [ovbError, setOvbError] = useState<MappedError<OvbErrorCategory> | null>(null);
  const [ovbErrorIsSupervised, setOvbErrorIsSupervised] = useState(false);
  const [recoveryError, setRecoveryError] = useState<MappedError<OvbErrorCategory> | null>(null);
  const [isDraggingOvb, setIsDraggingOvb] = useState(false);
  const [expandedPhases, setExpandedPhases] = useState<ReadonlySet<number>>(() => new Set());
  const [failedOnlyReceipts, setFailedOnlyReceipts] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const mountedRef = useRef(true);
  const ovbVerifySeqRef = useRef(0);
  const lastVerifiedRef = useRef<{
    trustRootJson: string | undefined;
    wasmLocale: string;
  } | null>(null);
  const initialAutoVerifyDoneRef = useRef(false);
  const activeAbortRef = useRef<AbortController | null>(null);
  const lastFailedOpRef = useRef<'verify' | 'tamper'>('verify');
  const openFilePickerRef = useRef<(() => void) | null>(null);
  const modalRef = useRef<HTMLDivElement | null>(null);
  const modalCloseBtnRef = useRef<HTMLButtonElement | null>(null);
  const reverifyButtonRef = useRef<HTMLButtonElement | null>(null);
  const uploadButtonRef = useRef<HTMLButtonElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const wasRecoveryOpenRef = useRef(false);
  const skipRestoreFocusRef = useRef(false);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      activeAbortRef.current?.abort();
      activeAbortRef.current = null;
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  // Auto-expand failed phases whenever a new verification report arrives.
  useEffect(() => {
    if (!ovbReport) {
      setExpandedPhases(new Set());
      return;
    }
    const failedPhaseNumbers = ovbReport.phases
      .filter((phase) => !phase.ok)
      .map((phase) => phase.number);
    setExpandedPhases(new Set(failedPhaseNumbers));
    setFailedOnlyReceipts(false);
  }, [ovbReport]);

  const announcePolite = useCallback(
    (message: string) => {
      if (onAnnounceResultRef.current) {
        onAnnounceResultRef.current(message);
      } else if (hasLiveAnnouncer && message.trim() !== '') {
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
      if (error instanceof VerifyWorkerError) {
        setOvbError(mapped);
        setOvbErrorIsSupervised(true);
        announcePolite(mapped.summary);
        return;
      }
      if (mapped.category === 'ovb-cancelled') {
        announcePolite(mapped.summary);
        return;
      }
      if (isEphemeralFatalError(error, mapped.rawDetail)) {
        lastFailedOpRef.current = operation;
        setRecoveryError(mapped);
        announcePolite(mapped.summary);
        return;
      }
      setOvbError(mapped);
      setOvbErrorIsSupervised(false);
      announcePolite(mapped.summary);
    },
    [announcePolite],
  );

  const runOvbVerification = useCallback(
    (api: VerifyApi, bytes: Uint8Array, activeTrustRootJson?: string, activeLocale?: string) => {
      if (typeof api.verifyOvbBundle !== 'function') return;
      activeAbortRef.current?.abort();
      const controller = new AbortController();
      activeAbortRef.current = controller;

      const resolvedLocale = activeLocale ?? wasmLocale;
      const seq = ++ovbVerifySeqRef.current;
      lastVerifiedRef.current = {
        trustRootJson: activeTrustRootJson,
        wasmLocale: resolvedLocale,
      };
      setOvbVerifying(true);
      setOvbError(null);
      setOvbErrorIsSupervised(false);
      setRecoveryError(null);

      void api
        .verifyOvbBundle(bytes, activeTrustRootJson, {
          timeoutMs: effectiveTimeoutMs,
          signal: controller.signal,
          locale: resolvedLocale,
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
    [announceOvbReport, handleOvbCaughtError, effectiveTimeoutMs, wasmLocale],
  );

  const onCancelVerification = useCallback(() => {
    if (!ovbVerifying) return;
    const controller = activeAbortRef.current;
    activeAbortRef.current = null;
    controller?.abort();
    setOvbVerifying(false);
  }, [ovbVerifying]);

  // Auto-verify initial demo.ovb once when WASM is ready (100% offline),
  // and re-verify whenever the active trust root or UI locale changes.
  useEffect(() => {
    if (wasm.kind !== 'ready' || ovbVerifying) return;
    const prev = lastVerifiedRef.current;
    const inputsChanged =
      ovbReport !== null &&
      prev !== null &&
      (prev.trustRootJson !== effectiveTrustRootJson || prev.wasmLocale !== wasmLocale);
    if (
      !initialAutoVerifyDoneRef.current &&
      ovbReport === null &&
      ovbError === null &&
      recoveryError === null
    ) {
      initialAutoVerifyDoneRef.current = true;
      runOvbVerification(wasm.api, activeBundleBytes, effectiveTrustRootJson, wasmLocale);
      return;
    }
    if (inputsChanged) {
      runOvbVerification(wasm.api, activeBundleBytes, effectiveTrustRootJson, wasmLocale);
    }
  }, [
    wasm,
    ovbReport,
    ovbVerifying,
    ovbError,
    recoveryError,
    activeBundleBytes,
    effectiveTrustRootJson,
    wasmLocale,
    runOvbVerification,
  ]);

  const loadOvbFile = useCallback(
    async (file: File) => {
      if (file.size === 0) {
        setOvbError(
          mapOvbError(new Error(`Empty file: ${file.name} (0 bytes)`), catalogRef.current),
        );
        setOvbErrorIsSupervised(false);
        return;
      }
      if (file.size > MAX_UPLOAD_BYTES) {
        setOvbError(
          mapOvbError(
            new Error(`File too large: ${file.name} (${formatBundleSize(file.size)}, max 32 MB)`),
            catalogRef.current,
          ),
        );
        setOvbErrorIsSupervised(false);
        return;
      }
      try {
        const buffer = await file.arrayBuffer();
        const bytes = new Uint8Array(buffer);
        if (!mountedRef.current) return;
        setBundleName(file.name);
        setOriginalBundleBytes(bytes);
        setActiveBundleBytes(bytes);
        setTamperedReceiptIndex(null);
        setOvbError(null);
        setOvbErrorIsSupervised(false);
        setRecoveryError(null);
        if (wasm.kind === 'ready') {
          runOvbVerification(wasm.api, bytes, effectiveTrustRootJson, wasmLocale);
        }
      } catch (error: unknown) {
        if (!mountedRef.current) return;
        const mapped = mapOvbError(error, catalogRef.current);
        setOvbError(mapped);
        setOvbErrorIsSupervised(false);
        announcePolite(mapped.summary);
      }
    },
    [wasm, effectiveTrustRootJson, wasmLocale, runOvbVerification, announcePolite],
  );

  const onOvbInputChange = useCallback(
    (event: ChangeEvent<HTMLInputElement>) => {
      const file = event.target.files?.[0];
      event.target.value = '';
      if (file) {
        void loadOvbFile(file);
      }
    },
    [loadOvbFile],
  );

  const onOvbDrop = useCallback(
    (event: DragEvent<HTMLDivElement>) => {
      event.preventDefault();
      setIsDraggingOvb(false);
      const file = event.dataTransfer.files?.[0];
      if (file) {
        void loadOvbFile(file);
      }
    },
    [loadOvbFile],
  );

  const onReverifyBundle = useCallback(() => {
    if (wasm.kind !== 'ready' || ovbVerifying) return;
    setActiveBundleBytes(originalBundleBytes);
    setTamperedReceiptIndex(null);
    runOvbVerification(wasm.api, originalBundleBytes, effectiveTrustRootJson, wasmLocale);
  }, [
    wasm,
    ovbVerifying,
    originalBundleBytes,
    effectiveTrustRootJson,
    wasmLocale,
    runOvbVerification,
  ]);

  const onRetryFromBanner = useCallback(() => {
    if (ovbVerifying) return;
    if (wasm.kind === 'ready') {
      runOvbVerification(wasm.api, activeBundleBytes, effectiveTrustRootJson, wasmLocale);
      return;
    }
    setOvbError(null);
    setOvbErrorIsSupervised(false);
    if (onRestartVerifier) {
      onRestartVerifier();
    } else if (wasm.kind === 'failed' && wasm.api?.restart) {
      void wasm.api.restart();
    }
  }, [
    wasm,
    ovbVerifying,
    activeBundleBytes,
    effectiveTrustRootJson,
    wasmLocale,
    runOvbVerification,
    onRestartVerifier,
  ]);

  const onRestartFromBanner = useCallback(() => {
    activeAbortRef.current?.abort();
    activeAbortRef.current = null;
    setOvbVerifying(false);
    setOvbError(null);
    setOvbErrorIsSupervised(false);
    setOvbReport(null);
    if (onRestartVerifier) {
      onRestartVerifier();
      return;
    }
    const restartFn =
      wasm.kind === 'ready' || wasm.kind === 'recovering'
        ? wasm.api.restart
        : wasm.kind === 'failed'
          ? wasm.api?.restart
          : undefined;
    if (restartFn) {
      void restartFn().then(
        () => {
          if (mountedRef.current && wasm.kind === 'ready') {
            runOvbVerification(wasm.api, activeBundleBytes, effectiveTrustRootJson, wasmLocale);
          }
        },
        (error: unknown) => {
          if (!mountedRef.current) return;
          setOvbError(mapOvbError(error, catalogRef.current));
          setOvbErrorIsSupervised(error instanceof VerifyWorkerError);
        },
      );
    }
  }, [
    wasm,
    onRestartVerifier,
    activeBundleBytes,
    effectiveTrustRootJson,
    wasmLocale,
    runOvbVerification,
  ]);

  const onDismissError = useCallback(() => {
    setOvbError(null);
    setOvbErrorIsSupervised(false);
    if (reverifyButtonRef.current && !reverifyButtonRef.current.disabled) {
      reverifyButtonRef.current.focus();
    } else {
      uploadButtonRef.current?.focus();
    }
  }, []);

  const onSimulateTamper = useCallback(() => {
    if (wasm.kind !== 'ready' || ovbVerifying) return;
    if (typeof wasm.api.tamperOvbReceiptByte !== 'function') return;

    activeAbortRef.current?.abort();
    const controller = new AbortController();
    activeAbortRef.current = controller;

    const seq = ++ovbVerifySeqRef.current;
    setOvbVerifying(true);
    setOvbError(null);
    setOvbErrorIsSupervised(false);
    setRecoveryError(null);

    void wasm.api
      .tamperOvbReceiptByte(originalBundleBytes, TARGET_TAMPER_RECEIPT_INDEX, {
        timeoutMs: effectiveTimeoutMs,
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
          setOvbErrorIsSupervised(false);
          setOvbVerifying(false);
          announcePolite(mapped.summary);
          return;
        }
        lastVerifiedRef.current = {
          trustRootJson: effectiveTrustRootJson,
          wasmLocale,
        };
        setActiveBundleBytes(tamperedBytes);
        setTamperedReceiptIndex(TARGET_TAMPER_RECEIPT_INDEX);
        return wasm.api
          .verifyOvbBundle(tamperedBytes, effectiveTrustRootJson, {
            timeoutMs: effectiveTimeoutMs,
            signal: controller.signal,
            locale: wasmLocale,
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
  }, [
    wasm,
    ovbVerifying,
    originalBundleBytes,
    effectiveTrustRootJson,
    wasmLocale,
    effectiveTimeoutMs,
    announceOvbReport,
    announcePolite,
    handleOvbCaughtError,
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
      runOvbVerification(wasm.api, activeBundleBytes, effectiveTrustRootJson, wasmLocale);
    }
  }, [
    wasm,
    activeBundleBytes,
    effectiveTrustRootJson,
    wasmLocale,
    onSimulateTamper,
    runOvbVerification,
  ]);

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
    if (!ovbReport) return;
    setExpandedPhases(new Set(ovbReport.phases.map((phase) => phase.number)));
  }, [ovbReport]);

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
    if (!ovbReport) return;
    const filename = buildExportFilename(bundleName, 'report', 'json');
    downloadTextFile(filename, formatCliOvbJson(ovbReport), 'application/json;charset=utf-8');
    announcePolite(catalogRef.current.app.ovb.jsonExportedAnnouncement(filename));
  }, [ovbReport, bundleName, announcePolite]);

  const handleExportCsv = useCallback(() => {
    if (!ovbReport) return;
    const filename = buildExportFilename(bundleName, 'receipts', 'csv');
    downloadTextFile(filename, formatReceiptsCsv(ovbReport.receipts), 'text/csv;charset=utf-8');
    announcePolite(catalogRef.current.app.ovb.jsonExportedAnnouncement(filename));
  }, [ovbReport, bundleName, announcePolite]);

  const isTampered = tamperedReceiptIndex !== null;
  const targetReceiptNumber = (tamperedReceiptIndex ?? TARGET_TAMPER_RECEIPT_INDEX) + 1;
  const targetReceipt =
    ovbReport?.receipts[TARGET_TAMPER_RECEIPT_INDEX] ?? ovbReport?.receipts[0] ?? null;
  const receiptCount = ovbReport?.metadata.receiptCount ?? 12;
  const isUntrustedSigner =
    ovbReport !== null && !ovbReport.ok && ovbReport.verdictKind === 'untrusted_signer';
  const displayedReportLocale = ovbReport?.locale ?? wasmLocale;
  const totalPhaseCount = ovbReport?.phases.length ?? 0;
  const allExpanded = totalPhaseCount > 0 && expandedPhases.size >= totalPhaseCount;

  return (
    <>
      {/* Top Card: .ovb Drag-and-Drop Dropzone */}
      <section className="ovb-card">
        <div className="ovb-card__header">
          <h2 className="ovb-card__title">{catalog.app.ovb.bundleCardTitle}</h2>
          <span className="ovb-mono-muted">{catalog.app.ovb.bundleFormatTag}</span>
        </div>

        <section
          aria-label={catalog.app.ovb.dropHint}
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
                {bundleName} ({formatBundleSize(activeBundleBytes.length)} · {receiptCount}{' '}
                {catalog.app.ovb.receiptsUnit})
              </span>
              <span className="ovb-text-muted">{catalog.app.ovb.dropHint}</span>
            </div>
          </div>

          <div className="ovb-dropzone__actions">
            <button
              ref={reverifyButtonRef}
              type="button"
              className="ovb-btn ovb-btn--primary"
              data-testid="btn-reverify-ovb"
              disabled={wasm.kind !== 'ready' || ovbVerifying}
              onClick={onReverifyBundle}
            >
              <RefreshCw size={16} strokeWidth={1.75} aria-hidden="true" />
              <span>{catalog.app.ovb.reverifyButton}</span>
            </button>
            <HiddenFileTrigger accept=".ovb,.zip,application/zip" onChange={onOvbInputChange}>
              {({ open }) => {
                openFilePickerRef.current = open;
                return (
                  <button
                    ref={uploadButtonRef}
                    type="button"
                    className="ovb-btn ovb-btn--secondary"
                    data-testid="btn-upload-ovb"
                    disabled={ovbVerifying}
                    onClick={open}
                  >
                    <Upload size={16} strokeWidth={1.75} aria-hidden="true" />
                    <span>{catalog.app.ovb.loadAnotherButton}</span>
                  </button>
                );
              }}
            </HiddenFileTrigger>
          </div>
        </section>

        {ovbError !== null && (
          <div
            className="ovb-error-banner ovb-recovery-banner"
            data-testid="ovb-error-banner"
            data-error-category={ovbError.category}
            role="alert"
          >
            <div className="ovb-recovery-banner__content">
              <AlertCircle
                size={18}
                strokeWidth={1.75}
                className="ovb-recovery-banner__icon"
                aria-hidden="true"
              />
              <div className="ovb-recovery-banner__body">
                <strong className="ovb-recovery-banner__summary">{ovbError.summary}</strong>
                <p className="ovb-recovery-banner__hint">{ovbError.hint}</p>
                <TechnicalDetails
                  detail={ovbError.rawDetail}
                  ariaLabel={catalog.app.ovb.errorDetailsAriaLabel}
                  testIdPrefix="ovb-error"
                />
              </div>
            </div>
            <div className="ovb-recovery-banner__actions">
              {ovbErrorIsSupervised ? (
                <>
                  <button
                    type="button"
                    className="ovb-btn ovb-btn--primary ovb-btn--compact"
                    data-testid="btn-ovb-error-retry"
                    disabled={ovbVerifying || wasm.kind === 'loading' || wasm.kind === 'recovering'}
                    onClick={onRetryFromBanner}
                  >
                    {catalog.app.ovb.retryButton}
                  </button>
                  <button
                    type="button"
                    className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                    data-testid="btn-ovb-error-restart"
                    disabled={wasm.kind === 'loading'}
                    onClick={onRestartFromBanner}
                  >
                    {catalog.app.ovb.restartVerifierButton}
                  </button>
                  <button
                    type="button"
                    className="ovb-btn ovb-btn--ghost ovb-btn--compact"
                    data-testid="btn-ovb-error-dismiss"
                    onClick={onDismissError}
                  >
                    {catalog.app.ovb.dismissErrorButton}
                  </button>
                </>
              ) : (
                <button
                  type="button"
                  className="ovb-error-banner__dismiss"
                  data-testid="btn-dismiss-ovb-error"
                  aria-label={catalog.app.ovb.dismissErrorAriaLabel}
                  onClick={onDismissError}
                >
                  <X size={15} strokeWidth={2} aria-hidden="true" />
                </button>
              )}
            </div>
          </div>
        )}
      </section>

      {/* Two-Column Results Area (8/4 Split) */}
      <section className="ovb-grid">
        {/* Left Column: 10-Phase Verification Checklist */}
        <div className="ovb-card ovb-grid__main">
          <div className="ovb-card__header ovb-card__header--bordered ovb-results-header">
            <div className="ovb-results-header__title-group">
              <div className="ovb-results-heading">
                <h2 className="ovb-card__title">{catalog.app.ovb.resultsTitle}</h2>
                {ovbReport !== null && (
                  <span className="ovb-report-locale" data-testid="ovb-report-locale">
                    {catalog.app.ovb.reportLocaleLabel(displayedReportLocale)}
                  </span>
                )}
              </div>
              <div>
                {ovbVerifying ? (
                  <div className="ovb-verifying-controls">
                    <span
                      className="ovb-pill ovb-pill--pending"
                      data-testid="ovb-verifying-pill"
                      role={hasExternalAnnouncer ? undefined : 'status'}
                      aria-live={hasExternalAnnouncer ? undefined : 'polite'}
                      aria-atomic={hasExternalAnnouncer ? undefined : 'true'}
                    >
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
                  </div>
                ) : ovbReport ? (
                  <span
                    className={`ovb-pill ${
                      ovbReport.ok
                        ? 'ovb-pill--verified'
                        : isUntrustedSigner
                          ? 'ovb-pill--warning'
                          : 'ovb-pill--error'
                    }`}
                    data-testid="ovb-overall-verdict"
                    data-verdict-kind={ovbReport.verdictKind}
                    role={hasExternalAnnouncer ? undefined : 'status'}
                    aria-live={hasExternalAnnouncer ? undefined : 'polite'}
                    aria-atomic={hasExternalAnnouncer ? undefined : 'true'}
                  >
                    {ovbReport.ok ? (
                      <CheckCircle2 size={14} strokeWidth={2} aria-hidden="true" />
                    ) : isUntrustedSigner ? (
                      <AlertTriangle size={14} strokeWidth={2} aria-hidden="true" />
                    ) : (
                      <AlertCircle size={14} strokeWidth={2} aria-hidden="true" />
                    )}
                    <span>
                      {ovbReport.ok
                        ? catalog.app.ovb.verdictPassed(
                            ovbReport.passedPhases,
                            ovbReport.totalPhases,
                            ovbReport.passedChecks,
                            ovbReport.totalChecks,
                          )
                        : isUntrustedSigner
                          ? catalog.app.ovb.verdictUntrustedSigner(
                              ovbReport.passedPhases,
                              ovbReport.totalPhases,
                              ovbReport.passedChecks,
                              ovbReport.totalChecks,
                            )
                          : ovbReport.verdictKind === 'invalid_format'
                            ? catalog.app.ovb.verdictInvalidFormat(
                                ovbReport.passedPhases,
                                ovbReport.totalPhases,
                                ovbReport.passedChecks,
                                ovbReport.totalChecks,
                              )
                            : ovbReport.verdictKind === 'policy_violation'
                              ? catalog.app.ovb.verdictPolicyViolation(
                                  ovbReport.passedPhases,
                                  ovbReport.totalPhases,
                                  ovbReport.passedChecks,
                                  ovbReport.totalChecks,
                                )
                              : catalog.app.ovb.verdictFailed(
                                  ovbReport.passedPhases,
                                  ovbReport.totalPhases,
                                  ovbReport.passedChecks,
                                  ovbReport.totalChecks,
                                )}
                    </span>
                  </span>
                ) : ovbError !== null ? (
                  <span className="ovb-pill ovb-pill--error" data-testid="ovb-interrupted-badge">
                    {catalog.app.ovb.verificationInterruptedBadge}
                  </span>
                ) : null}
              </div>
            </div>

            <div className="ovb-results-header__actions">
              <button
                type="button"
                className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                data-testid="btn-expand-all"
                disabled={!ovbReport || totalPhaseCount === 0 || allExpanded}
                onClick={handleExpandAll}
              >
                {catalog.app.ovb.expandAllButton}
              </button>
              <button
                type="button"
                className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                data-testid="btn-collapse-all"
                disabled={!ovbReport || expandedPhases.size === 0}
                onClick={handleCollapseAll}
              >
                {catalog.app.ovb.collapseAllButton}
              </button>
              <button
                type="button"
                className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                data-testid="btn-export-csv"
                disabled={!ovbReport}
                onClick={handleExportCsv}
              >
                {catalog.app.ovb.exportCsvButton}
              </button>
              <button
                type="button"
                className="ovb-btn ovb-btn--primary ovb-btn--compact"
                data-testid="btn-export-json"
                disabled={!ovbReport}
                onClick={handleExportJson}
              >
                {catalog.app.ovb.exportJsonButton}
              </button>
            </div>
          </div>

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

          {ovbError !== null && ovbReport === null && !ovbVerifying ? (
            <div className="ovb-interrupted-state" data-testid="ovb-interrupted-state">
              <div className="ovb-interrupted-state__icon" aria-hidden="true">
                <AlertTriangle size={22} strokeWidth={1.75} />
              </div>
              <h3 className="ovb-interrupted-state__title">
                {catalog.app.ovb.verificationInterruptedTitle}
              </h3>
              <p className="ovb-interrupted-state__description">
                {catalog.app.ovb.verificationInterruptedDescription}
              </p>
            </div>
          ) : (
            <OvbPhaseAccordion
              phases={ovbReport?.phases ?? []}
              receipts={ovbReport?.receipts ?? []}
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
          )}
        </div>

        {/* Right Column: Tamper Mode + Cryptographic Metadata */}
        <div className="ovb-grid__side">
          {/* Tamper Mode Card */}
          <div className="ovb-card">
            <div className="ovb-card__header">
              <h2 className="ovb-card__title">{catalog.app.ovb.tamperTitle}</h2>
              <Bug size={18} strokeWidth={1.75} className="ovb-icon-danger" aria-hidden="true" />
            </div>
            <p className="ovb-text-muted">
              {catalog.app.ovb.tamperDescription(String(targetReceiptNumber))}
            </p>

            <div className="ovb-hash-preview">
              <code
                className={`ovb-mono-code ${isTampered ? 'ovb-mono-code--danger' : ''}`}
                data-testid="tamper-hash-preview"
              >
                {catalog.app.ovb.tamperReceiptLabel(String(targetReceiptNumber))} ·{' '}
                {shortenReceiptDigest(targetReceipt?.blake3Hex ?? null)}
                {isTampered ? ` ${catalog.app.ovb.tamperByteAltered}` : ''}
              </code>
              <span
                className={`ovb-status-dot ${
                  isTampered ? 'ovb-status-dot--error' : 'ovb-status-dot--verified'
                }`}
                aria-hidden="true"
              />
            </div>

            <button
              type="button"
              className="ovb-btn ovb-btn--danger"
              data-testid="btn-tamper-ovb"
              disabled={wasm.kind !== 'ready' || ovbVerifying}
              onClick={onSimulateTamper}
            >
              <AlertTriangle size={16} strokeWidth={1.75} aria-hidden="true" />
              <span>{catalog.app.ovb.tamperButton}</span>
            </button>

            {isTampered && (
              <button
                type="button"
                className="ovb-btn ovb-btn--secondary ovb-btn--full"
                data-testid="btn-restore-ovb"
                disabled={wasm.kind !== 'ready' || ovbVerifying}
                onClick={onReverifyBundle}
              >
                <RotateCcw size={15} strokeWidth={1.75} aria-hidden="true" />
                <span>{catalog.app.ovb.restoreButton}</span>
              </button>
            )}
          </div>

          {/* Cryptographic Metadata Card */}
          <OvbMetadataCard
            metadata={ovbReport?.metadata ?? null}
            copiedKey={copiedKey}
            catalog={catalog}
            formatBundleSize={formatBundleSize}
            onCopy={handleCopy}
          />
        </div>
      </section>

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
                          Math.max(1, Math.round(effectiveTimeoutMs / 1000)),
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
