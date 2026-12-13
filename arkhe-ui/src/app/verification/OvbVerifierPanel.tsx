import {
  HiddenFileTrigger,
  LiveAnnouncerContext,
  TechnicalDetails,
  useLiveAnnouncer,
  useLocale,
} from '@arkhe/ui';
import { AlertCircle, AlertTriangle, Package, RefreshCw, Upload, X } from 'lucide-react';
import {
  type ChangeEvent,
  type DragEvent,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
} from 'react';

import { type MappedError, mapOvbError, type OvbErrorCategory } from '../error-mapper';
import { OvbAuditConsole } from '../OvbAuditConsole';
import { DEMO_OVB_FILENAME, getDemoOvbBytes } from '../ovb-demo-fixture';
import { useOptionalTrustRoots } from '../TrustRootProvider';
import type { OvbVerificationReport, VerifyApi } from '../verify-adapter';
import { DEFAULT_VERIFY_TIMEOUT_MS } from '../verify-protocol';
import type { WasmState } from './shared-ui';

const MAX_UPLOAD_BYTES = 32 * 1024 * 1024;
const TARGET_TAMPER_RECEIPT_INDEX = 3; // recibo #04 (0-based)

function formatBundleSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const kb = Math.round(bytes / 1024);
  if (kb < 1024) return `${kb} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export interface OvbVerifierPanelProps {
  wasm: WasmState;
  /** Optional explicit trust root JSON. Falls back to TrustRootProvider when mounted inside one. */
  trustRootJson?: string;
  /** Optional callback to open the trust root profiles drawer from the untrusted-signer banner. */
  onOpenTrustRoots?: () => void;
  /** Optional callback to manually restart the supervised WASM worker. */
  onRestartVerifier?: () => void;
  /** Optional per-request timeout in ms (defaults to `DEFAULT_VERIFY_TIMEOUT_MS`). */
  verifyTimeoutMs?: number;
  /** Callback to announce OVB verification and tamper results in a polite live region. */
  onAnnounceResult?: (announcement: string) => void;
}

export function OvbVerifierPanel({
  wasm,
  trustRootJson,
  onOpenTrustRoots,
  onRestartVerifier,
  verifyTimeoutMs = DEFAULT_VERIFY_TIMEOUT_MS,
  onAnnounceResult,
}: OvbVerifierPanelProps) {
  const { catalog } = useLocale();
  const trustRootContext = useOptionalTrustRoots();
  const effectiveTrustRootJson = trustRootJson ?? trustRootContext?.activeProfile.trustRootJson;
  const { announce } = useLiveAnnouncer();
  const hasLiveAnnouncer = useContext(LiveAnnouncerContext) !== null;
  const hasExternalAnnouncer = onAnnounceResult !== undefined || hasLiveAnnouncer;
  const catalogRef = useRef(catalog);
  catalogRef.current = catalog;
  const onAnnounceResultRef = useRef(onAnnounceResult);
  onAnnounceResultRef.current = onAnnounceResult;

  const [bundleName, setBundleName] = useState<string>(DEMO_OVB_FILENAME);
  const [originalBundleBytes, setOriginalBundleBytes] = useState<Uint8Array>(() =>
    getDemoOvbBytes(),
  );
  const [activeBundleBytes, setActiveBundleBytes] = useState<Uint8Array>(() => getDemoOvbBytes());
  const [tamperedReceiptIndex, setTamperedReceiptIndex] = useState<number | null>(null);
  const [ovbVerifying, setOvbVerifying] = useState(false);
  const [ovbReport, setOvbReport] = useState<OvbVerificationReport | null>(null);
  const [ovbError, setOvbError] = useState<MappedError<OvbErrorCategory> | null>(null);
  const [isDraggingOvb, setIsDraggingOvb] = useState(false);

  const mountedRef = useRef(true);
  const ovbVerifySeqRef = useRef(0);
  const initialAutoVerifyDoneRef = useRef(false);
  const lastVerifiedTrustRootRef = useRef<string | undefined>(undefined);
  const activeAbortControllerRef = useRef<AbortController | null>(null);
  const reverifyButtonRef = useRef<HTMLButtonElement | null>(null);
  const uploadButtonRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      activeAbortControllerRef.current?.abort();
      activeAbortControllerRef.current = null;
    };
  }, []);

  const announcePolite = useCallback(
    (message: string) => {
      if (onAnnounceResultRef.current) {
        onAnnounceResultRef.current(message);
        return;
      }
      if (hasLiveAnnouncer && message.trim() !== '') {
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

  const runOvbVerification = useCallback(
    (api: VerifyApi, bytes: Uint8Array, activeTrustRootJson: string | undefined) => {
      if (typeof api.verifyOvbBundle !== 'function') return;
      activeAbortControllerRef.current?.abort();
      const controller = new AbortController();
      activeAbortControllerRef.current = controller;

      const seq = ++ovbVerifySeqRef.current;
      lastVerifiedTrustRootRef.current = activeTrustRootJson;
      setOvbVerifying(true);
      setOvbError(null);
      void api
        .verifyOvbBundle(bytes, activeTrustRootJson, {
          timeoutMs: verifyTimeoutMs,
          signal: controller.signal,
        })
        .then(
          (report) => {
            if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
            if (activeAbortControllerRef.current === controller) {
              activeAbortControllerRef.current = null;
            }
            setOvbReport(report);
            setOvbVerifying(false);
            announceOvbReport(report);
          },
          (error: unknown) => {
            if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
            if (activeAbortControllerRef.current === controller) {
              activeAbortControllerRef.current = null;
            }
            const mapped = mapOvbError(error, catalogRef.current);
            setOvbReport(null);
            setOvbError(mapped);
            setOvbVerifying(false);
            announcePolite(mapped.summary);
          },
        );
    },
    [announceOvbReport, announcePolite, verifyTimeoutMs],
  );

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
        const mapped = mapOvbError(
          new Error(`Empty file: ${file.name} (0 bytes)`),
          catalogRef.current,
        );
        setOvbError(mapped);
        announcePolite(mapped.summary);
        return;
      }
      if (file.size > MAX_UPLOAD_BYTES) {
        const mapped = mapOvbError(
          new Error(`File too large: ${file.name} (${formatBundleSize(file.size)}, max 32 MB)`),
          catalogRef.current,
        );
        setOvbError(mapped);
        announcePolite(mapped.summary);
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
        if (wasm.kind === 'ready') {
          runOvbVerification(wasm.api, bytes, effectiveTrustRootJson);
        }
      } catch (error: unknown) {
        if (!mountedRef.current) return;
        const mapped = mapOvbError(error, catalogRef.current);
        setOvbError(mapped);
        announcePolite(mapped.summary);
      }
    },
    [wasm, effectiveTrustRootJson, runOvbVerification, announcePolite],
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
    runOvbVerification(wasm.api, originalBundleBytes, effectiveTrustRootJson);
  }, [wasm, ovbVerifying, originalBundleBytes, effectiveTrustRootJson, runOvbVerification]);

  const onCancelVerification = useCallback(() => {
    const controller = activeAbortControllerRef.current;
    if (!controller) return;
    controller.abort();
  }, []);

  const onRetryFromBanner = useCallback(() => {
    if (ovbVerifying) return;
    if (wasm.kind === 'ready') {
      runOvbVerification(wasm.api, activeBundleBytes, effectiveTrustRootJson);
      return;
    }
    setOvbError(null);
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
    runOvbVerification,
    onRestartVerifier,
  ]);

  const onRestartFromBanner = useCallback(() => {
    activeAbortControllerRef.current?.abort();
    activeAbortControllerRef.current = null;
    setOvbVerifying(false);
    setOvbError(null);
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
            runOvbVerification(wasm.api, activeBundleBytes, effectiveTrustRootJson);
          }
        },
        (error: unknown) => {
          if (!mountedRef.current) return;
          setOvbError(mapOvbError(error, catalogRef.current));
        },
      );
    }
  }, [wasm, onRestartVerifier, activeBundleBytes, effectiveTrustRootJson, runOvbVerification]);

  const onDismissError = useCallback(() => {
    setOvbError(null);
    if (reverifyButtonRef.current && !reverifyButtonRef.current.disabled) {
      reverifyButtonRef.current.focus();
    } else {
      uploadButtonRef.current?.focus();
    }
  }, []);

  const onSimulateTamper = useCallback(
    (receiptIndex = TARGET_TAMPER_RECEIPT_INDEX) => {
      if (wasm.kind !== 'ready' || ovbVerifying) return;
      if (typeof wasm.api.tamperOvbReceiptByte !== 'function') return;
      activeAbortControllerRef.current?.abort();
      const controller = new AbortController();
      activeAbortControllerRef.current = controller;

      const seq = ++ovbVerifySeqRef.current;
      setOvbVerifying(true);
      setOvbError(null);
      void wasm.api
        .tamperOvbReceiptByte(originalBundleBytes, receiptIndex, {
          timeoutMs: verifyTimeoutMs,
          signal: controller.signal,
        })
        .then((tamperedBytes) => {
          if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
          if (tamperedBytes.length === 0) {
            if (activeAbortControllerRef.current === controller) {
              activeAbortControllerRef.current = null;
            }
            const mapped = mapOvbError(
              catalogRef.current.app.ovb.tamperFailedError,
              catalogRef.current,
            );
            setOvbError(mapped);
            setOvbVerifying(false);
            announcePolite(mapped.summary);
            return;
          }
          lastVerifiedTrustRootRef.current = effectiveTrustRootJson;
          setActiveBundleBytes(tamperedBytes);
          setTamperedReceiptIndex(receiptIndex);
          return wasm.api
            .verifyOvbBundle(tamperedBytes, effectiveTrustRootJson, {
              timeoutMs: verifyTimeoutMs,
              signal: controller.signal,
            })
            .then((report) => {
              if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
              if (activeAbortControllerRef.current === controller) {
                activeAbortControllerRef.current = null;
              }
              setOvbReport(report);
              setOvbVerifying(false);
              announceOvbReport(report);
            });
        })
        .catch((error: unknown) => {
          if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
          if (activeAbortControllerRef.current === controller) {
            activeAbortControllerRef.current = null;
          }
          const mapped = mapOvbError(error, catalogRef.current);
          setOvbError(mapped);
          setOvbVerifying(false);
          announcePolite(mapped.summary);
        });
    },
    [
      wasm,
      ovbVerifying,
      originalBundleBytes,
      effectiveTrustRootJson,
      verifyTimeoutMs,
      announceOvbReport,
      announcePolite,
    ],
  );

  const receiptCount = ovbReport?.metadata.receiptCount ?? 12;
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
            {ovbVerifying && (
              <button
                type="button"
                className="ovb-btn ovb-btn--secondary"
                data-testid="btn-cancel-ovb"
                onClick={onCancelVerification}
              >
                <X size={16} strokeWidth={2} aria-hidden="true" />
                <span>{catalog.app.ovb.cancelButton}</span>
              </button>
            )}
            <HiddenFileTrigger accept=".ovb,.zip,application/zip" onChange={onOvbInputChange}>
              {({ open }) => (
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
              )}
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
            </div>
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

      {ovbError !== null && ovbReport === null && !ovbVerifying ? (
        <section className="ovb-card">
          <div className="ovb-card__header ovb-card__header--bordered">
            <h2 className="ovb-card__title">{catalog.app.ovb.resultsTitle}</h2>
            <span className="ovb-pill ovb-pill--error" data-testid="ovb-interrupted-badge">
              {catalog.app.ovb.verificationInterruptedBadge}
            </span>
          </div>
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
        </section>
      ) : (
        <OvbAuditConsole
          bundleName={bundleName}
          report={ovbReport}
          verifying={ovbVerifying}
          disabled={wasm.kind !== 'ready'}
          tamperedReceiptIndex={tamperedReceiptIndex}
          catalog={catalog}
          suppressVerdictLiveRegion={hasExternalAnnouncer}
          onSimulateTamper={onSimulateTamper}
          onRestoreOriginal={onReverifyBundle}
        />
      )}
    </>
  );
}
