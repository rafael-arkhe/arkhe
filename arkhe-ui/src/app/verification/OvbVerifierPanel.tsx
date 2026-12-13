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
  Check,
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
import { DEMO_OVB_FILENAME, getDemoOvbBytes } from '../ovb-demo-fixture';
import { resolveOvbPhaseLabel } from '../ovb-phase-label';
import { useOptionalTrustRoots } from '../TrustRootProvider';
import type { OvbVerificationReport, VerifyApi } from '../verify-adapter';
import { DEFAULT_EPHEMERAL_TIMEOUT_MS } from '../verify-protocol';
import type { WasmState } from './shared-ui';

const MAX_UPLOAD_BYTES = 32 * 1024 * 1024;
const TARGET_TAMPER_RECEIPT_INDEX = 3; // recibo #04 (0-based)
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

function isFatalWorkerCategory(category: OvbErrorCategory): boolean {
  return category === 'ovb-worker-crash' || category === 'ovb-worker-timeout';
}

function shortenDigest(hex: string | null, prefix: string): string {
  if (!hex) return '—';
  if (hex.length <= 12) return `${prefix}:${hex}`;
  return `${prefix}:${hex.slice(0, 4)}…${hex.slice(-4)}`;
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
  /** Optional explicit trust root JSON (overrides TrustRootProvider when provided). */
  trustRootJson?: string;
  /** Optional wall-clock timeout (ms) enforced per ephemeral worker call. */
  timeoutMs?: number;
  /** Callback to announce OVB verification and tamper results in a polite live region. */
  onAnnounceResult?: (announcement: string) => void;
}

export function OvbVerifierPanel({
  wasm,
  trustRootJson,
  timeoutMs = DEFAULT_EPHEMERAL_TIMEOUT_MS,
  onAnnounceResult,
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

  const mountedRef = useRef(true);
  const ovbVerifySeqRef = useRef(0);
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
      if (hasLiveAnnouncer) {
        announce(message, 'polite');
      } else {
        onAnnounceResultRef.current?.(message);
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
  // and re-verify whenever the active trust root changes.
  useEffect(() => {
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
    wasm,
    ovbReport,
    ovbVerifying,
    ovbError,
    activeBundleBytes,
    effectiveTrustRootJson,
    runOvbVerification,
  ]);

  const loadOvbFile = useCallback(
    async (file: File) => {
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
    setIsTampered(false);
    runOvbVerification(wasm.api, originalBundleBytes, effectiveTrustRootJson);
  }, [wasm, ovbVerifying, originalBundleBytes, effectiveTrustRootJson, runOvbVerification]);

  const onSimulateTamper = useCallback(() => {
    if (wasm.kind !== 'ready' || ovbVerifying) return;
    if (typeof wasm.api.tamperOvbReceiptByte !== 'function') return;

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
          setOvbError(
            mapOvbError(
              new Error(catalogRef.current.app.ovb.tamperFailedError),
              catalogRef.current,
            ),
          );
          setOvbVerifying(false);
          onAnnounceResultRef.current?.('');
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
  }, [
    wasm,
    ovbVerifying,
    originalBundleBytes,
    effectiveTrustRootJson,
    timeoutMs,
    announceOvbReport,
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

  const targetReceipt =
    ovbReport?.receipts[TARGET_TAMPER_RECEIPT_INDEX] ?? ovbReport?.receipts[0] ?? null;
  const receiptCount = ovbReport?.metadata.receiptCount ?? 12;
  const targetReceiptNumber = String((targetReceipt?.index ?? 3) + 1).padStart(2, '0');
  const isUntrustedSigner =
    ovbReport !== null && !ovbReport.ok && ovbReport.verdictKind === 'untrusted_signer';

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

      {/* Two-Column Results Area (8/4 Split) */}
      <section className="ovb-grid">
        {/* Left Column: 10-Phase Verification Checklist */}
        <div className="ovb-card ovb-grid__main">
          <div className="ovb-card__header ovb-card__header--bordered">
            <h2 className="ovb-card__title">{catalog.app.ovb.resultsTitle}</h2>
            <div
              className="ovb-verifying-controls"
              role={hasLiveAnnouncer ? undefined : 'status'}
              aria-live={hasLiveAnnouncer ? undefined : 'polite'}
              aria-atomic={hasLiveAnnouncer ? undefined : 'true'}
            >
              {ovbVerifying ? (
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
                >
                  {ovbReport.ok ? (
                    <CheckCircle2 size={14} strokeWidth={2} aria-hidden="true" />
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
                      : catalog.app.ovb.verdictFailed(
                          ovbReport.passedPhases,
                          ovbReport.totalPhases,
                          ovbReport.passedChecks,
                          ovbReport.totalChecks,
                        )}
                  </span>
                </span>
              ) : null}
            </div>
          </div>

          {isUntrustedSigner && (
            <div
              className="ovb-warning-banner"
              data-testid="ovb-untrusted-signer-warning"
              role="status"
            >
              <AlertTriangle size={16} strokeWidth={1.75} aria-hidden="true" />
              <div className="ovb-warning-banner__body">
                <strong>{catalog.app.ovb.verdicts.untrusted_signer.title}</strong>
                <p>{catalog.app.ovb.verdicts.untrusted_signer.description}</p>
              </div>
            </div>
          )}

          <ol className="ovb-phases" data-testid="ovb-phases-list">
            {(ovbReport?.phases ?? []).map((phase) => {
              const failText =
                phase.key === 'final_verdict'
                  ? catalog.app.ovb.phaseRejected
                  : catalog.app.ovb.phaseFailed;
              return (
                <li
                  key={phase.key}
                  className="ovb-phase"
                  data-testid={`ovb-phase-${phase.number}`}
                  data-ok={String(phase.ok)}
                >
                  <div className="ovb-phase__row">
                    <span
                      className={`ovb-phase__label ${
                        phase.key === 'final_verdict' ? 'ovb-phase__label--strong' : ''
                      }`}
                    >
                      {resolveOvbPhaseLabel(phase, receiptCount, catalog).node}
                    </span>
                    <div className="ovb-phase__status">
                      <span className="ovb-mono-muted">
                        {phase.passedChecks}/{phase.totalChecks}
                      </span>
                      <span
                        className={`ovb-pill ovb-pill--compact ${
                          phase.ok ? 'ovb-pill--verified' : 'ovb-pill--error'
                        }`}
                      >
                        {phase.ok ? (
                          <Check size={12} strokeWidth={2.25} aria-hidden="true" />
                        ) : (
                          <X size={12} strokeWidth={2.25} aria-hidden="true" />
                        )}
                        <span>{phase.ok ? catalog.app.ovb.phasePassed : failText}</span>
                      </span>
                    </div>
                  </div>
                  {!phase.ok && phase.error && (
                    <p className="ovb-phase__error" role="status">
                      {phase.error}
                    </p>
                  )}
                </li>
              );
            })}
          </ol>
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
              {catalog.app.ovb.tamperDescription(targetReceiptNumber)}
            </p>

            <div className="ovb-hash-preview">
              <code
                className={`ovb-mono-code ${isTampered ? 'ovb-mono-code--danger' : ''}`}
                data-testid="tamper-hash-preview"
              >
                {catalog.app.ovb.tamperReceiptLabel(targetReceiptNumber)} ·{' '}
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
          <div className="ovb-card">
            <h3 className="ovb-card__eyebrow">{catalog.app.ovb.metadataTitle}</h3>
            <dl className="ovb-meta-list">
              <div className="ovb-meta-list__row">
                <dt className="ovb-text-muted">{catalog.app.ovb.metadataBundleId}</dt>
                <dd className="ovb-mono-code" data-testid="ovb-meta-bundle-id">
                  {shortenDigest(ovbReport?.metadata.bundleId ?? null, 'blake3')}
                </dd>
              </div>
              <div className="ovb-meta-list__row">
                <dt className="ovb-text-muted">{catalog.app.ovb.metadataAlgorithm}</dt>
                <dd className="ovb-mono-code" data-testid="ovb-meta-algorithm">
                  {ovbReport?.metadata.algorithm ?? 'ML-DSA-65 / BLAKE3'}
                </dd>
              </div>
              <div className="ovb-meta-list__row">
                <dt className="ovb-text-muted">{catalog.app.ovb.metadataMmrRoot}</dt>
                <dd className="ovb-mono-code" data-testid="ovb-meta-mmr-root">
                  {shortenDigest(ovbReport?.metadata.mmrRoot ?? null, 'mmr')}
                </dd>
              </div>
            </dl>
          </div>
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
