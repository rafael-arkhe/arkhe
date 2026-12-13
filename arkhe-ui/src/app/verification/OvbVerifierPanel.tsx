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
  useRef,
  useState,
} from 'react';

import { type MappedError, mapOvbError, type OvbErrorCategory } from '../error-mapper';
import { DEMO_OVB_FILENAME, getDemoOvbBytes } from '../ovb-demo-fixture';
import { resolveOvbPhaseLabel } from '../ovb-phase-label';
import { useOptionalTrustRoots } from '../TrustRootProvider';
import type { OvbVerificationReport, VerifyApi } from '../verify-adapter';
import type { WasmState } from './shared-ui';

const MAX_UPLOAD_BYTES = 32 * 1024 * 1024;
const TARGET_TAMPER_RECEIPT_INDEX = 3; // recibo #04 (0-based)

function toWasmLocale(uiLocale: string): string {
  if (uiLocale === 'en') return 'en-US';
  return uiLocale;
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
  /** Optional explicit trust root JSON array overriding TrustRootProvider. */
  trustRootJson?: string;
  /** Callback to announce OVB verification and tamper results in a polite live region. */
  onAnnounceResult?: (announcement: string) => void;
}

export function OvbVerifierPanel({ wasm, trustRootJson, onAnnounceResult }: OvbVerifierPanelProps) {
  const { catalog, locale } = useLocale();
  const wasmLocale = toWasmLocale(locale);
  const trustRootContext = useOptionalTrustRoots();
  const effectiveTrustRootJson = trustRootJson ?? trustRootContext?.activeProfile.trustRootJson;
  const { announce } = useLiveAnnouncer();
  const hasLiveAnnouncer = useContext(LiveAnnouncerContext) !== null;
  const catalogRef = useRef(catalog);
  catalogRef.current = catalog;
  const onAnnounceResultRef = useRef(onAnnounceResult);
  onAnnounceResultRef.current = onAnnounceResult;

  const [bundleName, setBundleName] = useState<string>(DEMO_OVB_FILENAME);
  const [originalBundleBytes, setOriginalBundleBytes] = useState<Uint8Array>(() =>
    getDemoOvbBytes(),
  );
  const [activeBundleBytes, setActiveBundleBytes] = useState<Uint8Array>(() => getDemoOvbBytes());
  const [isTampered, setIsTampered] = useState(false);
  const [ovbVerifying, setOvbVerifying] = useState(false);
  const [ovbReport, setOvbReport] = useState<OvbVerificationReport | null>(null);
  const [ovbRawError, setOvbRawError] = useState<unknown>(null);
  const [isDraggingOvb, setIsDraggingOvb] = useState(false);

  const mountedRef = useRef(true);
  const ovbVerifySeqRef = useRef(0);
  const lastVerifiedRef = useRef<{
    trustRootJson: string | undefined;
    wasmLocale: string;
  } | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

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
      if (onAnnounceResultRef.current) {
        onAnnounceResultRef.current(verdict);
      } else {
        announce(verdict, 'polite');
      }
    },
    [announce],
  );

  const runOvbVerification = useCallback(
    (
      api: VerifyApi,
      bytes: Uint8Array,
      activeTrustRootJson: string | undefined,
      activeLocale: string,
    ) => {
      if (typeof api.verifyOvbBundle !== 'function') return;
      const seq = ++ovbVerifySeqRef.current;
      lastVerifiedRef.current = { trustRootJson: activeTrustRootJson, wasmLocale: activeLocale };
      setOvbVerifying(true);
      setOvbRawError(null);
      void api.verifyOvbBundle(bytes, activeTrustRootJson, activeLocale).then(
        (report) => {
          if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
          setOvbReport(report);
          setOvbVerifying(false);
          announceOvbReport(report);
        },
        (error: unknown) => {
          if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
          setOvbReport(null);
          setOvbRawError(error);
          setOvbVerifying(false);
        },
      );
    },
    [announceOvbReport],
  );

  // Auto-verify initial demo.ovb as soon as WASM worker is ready (100% offline),
  // and re-verify whenever the active trust root or UI locale changes.
  useEffect(() => {
    if (wasm.kind !== 'ready' || ovbVerifying) return;
    const prev = lastVerifiedRef.current;
    const inputsChanged =
      ovbReport !== null &&
      prev !== null &&
      (prev.trustRootJson !== effectiveTrustRootJson || prev.wasmLocale !== wasmLocale);
    if ((ovbReport === null && ovbRawError === null) || inputsChanged) {
      runOvbVerification(wasm.api, activeBundleBytes, effectiveTrustRootJson, wasmLocale);
    }
  }, [
    wasm,
    ovbReport,
    ovbVerifying,
    ovbRawError,
    activeBundleBytes,
    effectiveTrustRootJson,
    wasmLocale,
    runOvbVerification,
  ]);

  const loadOvbFile = useCallback(
    async (file: File) => {
      if (file.size === 0) {
        setOvbRawError(new Error('empty file (0 bytes)'));
        return;
      }
      if (file.size > MAX_UPLOAD_BYTES) {
        setOvbRawError(new Error('file too large (exceeds 32 MB limit)'));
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
        setOvbRawError(null);
        if (wasm.kind === 'ready') {
          runOvbVerification(wasm.api, bytes, effectiveTrustRootJson, wasmLocale);
        }
      } catch (error: unknown) {
        if (!mountedRef.current) return;
        setOvbRawError(error);
      }
    },
    [wasm, effectiveTrustRootJson, wasmLocale, runOvbVerification],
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
    runOvbVerification(wasm.api, originalBundleBytes, effectiveTrustRootJson, wasmLocale);
  }, [
    wasm,
    ovbVerifying,
    originalBundleBytes,
    effectiveTrustRootJson,
    wasmLocale,
    runOvbVerification,
  ]);

  const onSimulateTamper = useCallback(() => {
    if (wasm.kind !== 'ready' || ovbVerifying) return;
    if (typeof wasm.api.tamperOvbReceiptByte !== 'function') return;
    const seq = ++ovbVerifySeqRef.current;
    setOvbVerifying(true);
    setOvbRawError(null);
    void wasm.api
      .tamperOvbReceiptByte(originalBundleBytes, TARGET_TAMPER_RECEIPT_INDEX)
      .then((tamperedBytes) => {
        if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
        if (tamperedBytes.length === 0) {
          setOvbRawError(new Error('tamper failed'));
          setOvbVerifying(false);
          onAnnounceResultRef.current?.('');
          return;
        }
        lastVerifiedRef.current = {
          trustRootJson: effectiveTrustRootJson,
          wasmLocale,
        };
        setActiveBundleBytes(tamperedBytes);
        setIsTampered(true);
        return wasm.api
          .verifyOvbBundle(tamperedBytes, effectiveTrustRootJson, wasmLocale)
          .then((report) => {
            if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
            setOvbReport(report);
            setOvbVerifying(false);
            announceOvbReport(report);
          });
      })
      .catch((error: unknown) => {
        if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
        setOvbRawError(error);
        setOvbVerifying(false);
        onAnnounceResultRef.current?.('');
      });
  }, [
    wasm,
    ovbVerifying,
    originalBundleBytes,
    effectiveTrustRootJson,
    wasmLocale,
    announceOvbReport,
  ]);

  const mappedOvbError: MappedError<OvbErrorCategory> | null =
    ovbRawError !== null ? mapOvbError(ovbRawError, catalog) : null;

  const targetReceipt =
    ovbReport?.receipts[TARGET_TAMPER_RECEIPT_INDEX] ?? ovbReport?.receipts[0] ?? null;
  const receiptCount = ovbReport?.metadata.receiptCount ?? 12;
  const targetReceiptNumber = String((targetReceipt?.index ?? 3) + 1).padStart(2, '0');
  const isUntrustedSigner =
    ovbReport !== null && !ovbReport.ok && ovbReport.verdictKind === 'untrusted_signer';
  const displayedReportLocale = ovbReport?.locale ?? wasmLocale;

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
              {({ open }) => (
                <button
                  type="button"
                  className="ovb-btn ovb-btn--secondary"
                  data-testid="btn-upload-ovb"
                  onClick={open}
                >
                  <Upload size={16} strokeWidth={1.75} aria-hidden="true" />
                  <span>{catalog.app.ovb.loadAnotherButton}</span>
                </button>
              )}
            </HiddenFileTrigger>
          </div>
        </section>

        {mappedOvbError !== null && (
          <div className="ovb-error-card" data-testid="ovb-error-card" role="alert">
            <div className="ovb-error-card__header">
              <div className="ovb-error-card__title-row">
                <AlertCircle size={16} strokeWidth={1.75} aria-hidden="true" />
                <p className="ovb-error-card__summary">{mappedOvbError.summary}</p>
              </div>
              <button
                type="button"
                className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                data-testid="btn-restore-ovb-error"
                disabled={wasm.kind !== 'ready' || ovbVerifying}
                onClick={onReverifyBundle}
              >
                <RotateCcw size={14} strokeWidth={1.75} aria-hidden="true" />
                <span>{catalog.app.ovb.restoreButton}</span>
              </button>
            </div>
            <p className="ovb-error-card__hint">{mappedOvbError.hint}</p>
            <TechnicalDetails
              detail={mappedOvbError.rawDetail}
              ariaLabel={catalog.app.verificationFailureCard.detailsAriaLabel}
              testIdPrefix="ovb-error"
            />
          </div>
        )}
      </section>

      {/* Two-Column Results Area (8/4 Split) */}
      <section className="ovb-grid">
        {/* Left Column: 10-Phase Verification Checklist */}
        <div className="ovb-card ovb-grid__main">
          <div className="ovb-card__header ovb-card__header--bordered">
            <div className="ovb-results-heading">
              <h2 className="ovb-card__title">{catalog.app.ovb.resultsTitle}</h2>
              {ovbReport !== null && (
                <span className="ovb-report-locale" data-testid="ovb-report-locale">
                  {catalog.app.ovb.reportLocaleLabel(displayedReportLocale)}
                </span>
              )}
            </div>
            <div
              role={hasLiveAnnouncer ? undefined : 'status'}
              aria-live={hasLiveAnnouncer ? undefined : 'polite'}
              aria-atomic={hasLiveAnnouncer ? undefined : 'true'}
            >
              {ovbVerifying ? (
                <span className="ovb-pill ovb-pill--pending">{catalog.app.ovb.verifyingLabel}</span>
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
            <h2 className="ovb-card__eyebrow">{catalog.app.ovb.metadataTitle}</h2>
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
    </>
  );
}
