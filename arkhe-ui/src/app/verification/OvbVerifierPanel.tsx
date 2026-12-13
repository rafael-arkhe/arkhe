import { HiddenFileTrigger, LiveAnnouncerContext, useLiveAnnouncer, useLocale } from '@arkhe/ui';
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

import { DEMO_OVB_FILENAME, getDemoOvbBytes } from '../ovb-demo-fixture';
import { resolveOvbPhaseLabel } from '../ovb-phase-label';
import { useOptionalTrustRoots } from '../TrustRootProvider';
import { TrustRootSelector } from '../TrustRootSelector';
import type { OvbVerificationReport, VerifyApi } from '../verify-adapter';
import type { WasmState } from './shared-ui';

const MAX_UPLOAD_BYTES = 32 * 1024 * 1024;
const TARGET_TAMPER_RECEIPT_INDEX = 3; // recibo #04 (0-based)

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
  /** Optional explicit trust root JSON (overrides TrustRootProvider when supplied). */
  trustRootJson?: string;
  /** Callback to announce OVB verification and tamper results in a polite live region. */
  onAnnounceResult?: (announcement: string) => void;
}

export function OvbVerifierPanel({ wasm, trustRootJson, onAnnounceResult }: OvbVerifierPanelProps) {
  const { catalog } = useLocale();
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
  const [ovbError, setOvbError] = useState<string | null>(null);
  const [isDraggingOvb, setIsDraggingOvb] = useState(false);
  const [trustRootExpanded, setTrustRootExpanded] = useState(false);

  const mountedRef = useRef(true);
  const ovbVerifySeqRef = useRef(0);
  const lastVerifiedTrustRootRef = useRef<string | undefined>(undefined);
  const trustRootSelectRef = useRef<HTMLSelectElement | null>(null);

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
        : report.verdictKind === 'untrusted_signer'
          ? c.app.ovb.verdictUntrustedSigner(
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
    (api: VerifyApi, bytes: Uint8Array, activeTrustRootJson: string | undefined) => {
      if (typeof api.verifyOvbBundle !== 'function') return;
      const seq = ++ovbVerifySeqRef.current;
      lastVerifiedTrustRootRef.current = activeTrustRootJson;
      setOvbVerifying(true);
      setOvbError(null);
      void api.verifyOvbBundle(bytes, activeTrustRootJson).then(
        (report) => {
          if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
          setOvbReport(report);
          setOvbVerifying(false);
          announceOvbReport(report);
        },
        (error: unknown) => {
          if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
          setOvbReport(null);
          setOvbError(error instanceof Error ? error.message : String(error));
          setOvbVerifying(false);
        },
      );
    },
    [announceOvbReport],
  );

  // Auto-verify initial demo.ovb as soon as WASM worker is ready (100% offline),
  // and re-verify automatically whenever the active trust root changes.
  useEffect(() => {
    if (wasm.kind !== 'ready' || ovbVerifying) return;
    const trustRootChanged =
      ovbReport !== null && lastVerifiedTrustRootRef.current !== effectiveTrustRootJson;
    if ((ovbReport === null && ovbError === null) || trustRootChanged) {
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
      if (file.size === 0 || file.size > MAX_UPLOAD_BYTES) {
        setOvbError(catalogRef.current.app.ovb.invalidFileError);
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
        if (wasm.kind === 'ready') {
          runOvbVerification(wasm.api, bytes, effectiveTrustRootJson);
        }
      } catch (error: unknown) {
        if (!mountedRef.current) return;
        setOvbError(
          error instanceof Error ? error.message : catalogRef.current.app.ovb.invalidFileError,
        );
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
    const seq = ++ovbVerifySeqRef.current;
    setOvbVerifying(true);
    setOvbError(null);
    void wasm.api
      .tamperOvbReceiptByte(originalBundleBytes, TARGET_TAMPER_RECEIPT_INDEX)
      .then((tamperedBytes) => {
        if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
        if (tamperedBytes.length === 0) {
          setOvbError(catalogRef.current.app.ovb.tamperFailedError);
          setOvbVerifying(false);
          onAnnounceResultRef.current?.('');
          return;
        }
        lastVerifiedTrustRootRef.current = effectiveTrustRootJson;
        setActiveBundleBytes(tamperedBytes);
        setIsTampered(true);
        return wasm.api.verifyOvbBundle(tamperedBytes, effectiveTrustRootJson).then((report) => {
          if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
          setOvbReport(report);
          setOvbVerifying(false);
          announceOvbReport(report);
        });
      })
      .catch((error: unknown) => {
        if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
        setOvbError(error instanceof Error ? error.message : String(error));
        setOvbVerifying(false);
        onAnnounceResultRef.current?.('');
      });
  }, [wasm, ovbVerifying, originalBundleBytes, effectiveTrustRootJson, announceOvbReport]);

  const onConfigureTrustRoot = useCallback(() => {
    setTrustRootExpanded(true);
    const focusSelect = () => {
      trustRootSelectRef.current?.focus();
    };
    if (typeof requestAnimationFrame === 'function') {
      requestAnimationFrame(focusSelect);
    } else {
      focusSelect();
    }
    focusSelect();
  }, []);

  const targetReceipt =
    ovbReport?.receipts?.[TARGET_TAMPER_RECEIPT_INDEX] ?? ovbReport?.receipts?.[0] ?? null;
  const receiptCount = ovbReport?.metadata?.receiptCount ?? 12;
  const targetReceiptNumber = String((targetReceipt?.index ?? 3) + 1).padStart(2, '0');
  const isUntrustedSigner =
    ovbReport !== null && !ovbReport.ok && ovbReport.verdictKind === 'untrusted_signer';

  const verdictPillClass = ovbReport?.ok
    ? 'ovb-pill--verified'
    : isUntrustedSigner
      ? 'ovb-pill--warning'
      : 'ovb-pill--error';

  return (
    <>
      {/* Inline Collapsible Trust Root Bar (collapsed to 1 compact row by default) */}
      {trustRootContext !== null && (
        <TrustRootSelector
          collapsible
          expanded={trustRootExpanded}
          onExpandedChange={setTrustRootExpanded}
          selectRef={trustRootSelectRef}
          verifyApi={wasm.kind === 'ready' ? wasm.api : null}
        />
      )}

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
            <HiddenFileTrigger
              accept=".ovb,.zip,application/zip"
              inputTestId="ovb-file-input"
              onChange={onOvbInputChange}
            >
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

        {ovbError !== null && (
          <p className="ovb-error-banner" role="alert">
            <AlertCircle size={16} strokeWidth={1.75} aria-hidden="true" />
            <span>{ovbError}</span>
          </p>
        )}
      </section>

      {/* Two-Column Results Area (8/4 Split) */}
      <section className="ovb-grid">
        {/* Left Column: 10-Phase Verification Checklist */}
        <div className="ovb-card ovb-grid__main">
          <div className="ovb-card__header ovb-card__header--bordered">
            <h2 className="ovb-card__title">{catalog.app.ovb.resultsTitle}</h2>
            <div
              role={hasLiveAnnouncer || onAnnounceResult ? undefined : 'status'}
              aria-live={hasLiveAnnouncer || onAnnounceResult ? undefined : 'polite'}
              aria-atomic={hasLiveAnnouncer || onAnnounceResult ? undefined : 'true'}
            >
              {ovbVerifying ? (
                <span className="ovb-pill ovb-pill--pending">{catalog.app.ovb.verifyingLabel}</span>
              ) : ovbReport ? (
                <span
                  className={`ovb-pill ${verdictPillClass}`}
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
                      : isUntrustedSigner
                        ? catalog.app.ovb.verdictUntrustedSigner(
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
              <div className="ovb-warning-banner__content">
                <AlertTriangle size={16} strokeWidth={1.75} aria-hidden="true" />
                <div className="ovb-warning-banner__body">
                  <strong>{catalog.app.ovb.verdicts.untrusted_signer.title}</strong>
                  <p>{catalog.app.ovb.verdicts.untrusted_signer.description}</p>
                </div>
              </div>
              {trustRootContext !== null && (
                <button
                  type="button"
                  className="ovb-warning-banner__action"
                  data-testid="ovb-configure-trust-root-btn"
                  onClick={onConfigureTrustRoot}
                >
                  {catalog.app.ovb.configureTrustRootButton}
                </button>
              )}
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
                  {shortenDigest(ovbReport?.metadata?.bundleId ?? null, 'blake3')}
                </dd>
              </div>
              <div className="ovb-meta-list__row">
                <dt className="ovb-text-muted">{catalog.app.ovb.metadataAlgorithm}</dt>
                <dd className="ovb-mono-code" data-testid="ovb-meta-algorithm">
                  {ovbReport?.metadata?.algorithm ?? 'ML-DSA-65 / BLAKE3'}
                </dd>
              </div>
              <div className="ovb-meta-list__row">
                <dt className="ovb-text-muted">{catalog.app.ovb.metadataMmrRoot}</dt>
                <dd className="ovb-mono-code" data-testid="ovb-meta-mmr-root">
                  {shortenDigest(ovbReport?.metadata?.mmrRoot ?? null, 'mmr')}
                </dd>
              </div>
            </dl>
          </div>
        </div>
      </section>
    </>
  );
}
