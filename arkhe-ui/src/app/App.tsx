import { Badge, Button, FileDropzone, Textarea, ThemeToggle } from '@arkhe/ui';
import {
  AlertCircle,
  AlertTriangle,
  ArrowLeftRight,
  Bug,
  Check,
  CheckCircle2,
  Package,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Upload,
  X,
} from 'lucide-react';
import {
  type ChangeEvent,
  type DragEvent,
  type FormEvent,
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
} from 'react';

import { PT_PT } from '../i18n/pt-PT';
import {
  type MappedError,
  mapGgufError,
  mapUpdateError,
  mapVerificationError,
  mapWasmLoadError,
} from './error-mapper';
import { formatByteCount, formatLocaleCount, formatPublishedAt } from './formatters';
import {
  type GgufAttestationReport,
  type InspectionResult,
  inspectGgufModel,
  type ModelAttestationResult,
  type ModelInspection,
  nativeInspectionAvailable,
  pickGgufModelFile,
  subscribeGgufFileDrop,
  verifyModelAttestation,
} from './gguf-adapter';
import {
  type AttachedFileMeta,
  formatFileSize,
  parseIntakeFiles,
  roleLabel,
} from './intake-parser';
import { DEMO_OVB_FILENAME, getDemoOvbBytes } from './ovb-demo-fixture';
import {
  canTamperAttestationJson,
  tamperAttestationJson,
  VALID_SAMPLE_ATTESTATION_JSON,
  VALID_SAMPLE_TRUST_ROOT_JSON,
} from './sample-fixtures';
import {
  checkForUpdate,
  installUpdate,
  type UpdateCheck,
  type UpdateDownloadProgress,
  type UpdateInfo,
  updaterRuntimeAvailable,
} from './updater-adapter';
import { useGuardedAsync } from './useGuardedAsync';
import { type AttestationReport, loadVerify, type VerifyApi } from './verify-adapter';

type VerifierMode = 'ovb' | 'legacy-json';

type WasmState =
  | { kind: 'loading' }
  | { kind: 'ready'; api: VerifyApi }
  | { kind: 'failed'; error: MappedError };

const LEGACY_STAGES = [
  { key: 'sha256', label: PT_PT.app.reportCard.stages.sha256 },
  { key: 'signature', label: PT_PT.app.reportCard.stages.signature },
  { key: 'inclusion', label: PT_PT.app.reportCard.stages.inclusion },
  { key: 'quorum', label: PT_PT.app.reportCard.stages.quorum },
] as const;

/**
 * O estado do carregamento do verificador local. Três estados explícitos em vez
 * de `api | null` + `error | null`.
 */
type WasmState =
  | { kind: 'loading' }
  | { kind: 'ready'; api: VerifyApi }
  | { kind: 'failed'; error: MappedError };

export type UpdateInstallState =
  | { kind: 'idle' }
  | { kind: 'confirming' }
  | { kind: 'installing'; progress: UpdateDownloadProgress | null }
  | { kind: 'installed'; update: UpdateInfo }
  | { kind: 'failed'; message: string };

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

function Spinner() {
  return (
    <svg className="app-spinner" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <circle
        className="app-spinner__track"
        cx="12"
        cy="12"
        r="10"
        stroke="currentColor"
        strokeWidth="3"
      />
      <path
        className="app-spinner__arc"
        fill="currentColor"
        d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"
      />
    </svg>
  );
}

function IndeterminateProgressBar({ label }: { label: string }) {
  return (
    <div className="app-progress-bar" role="progressbar" aria-label={label}>
      <div className="app-progress-bar__indicator" />
    </div>
  );
}

export function App() {
  const [wasm, setWasm] = useState<WasmState>({ kind: 'loading' });
  const [wasmAttempt, setWasmAttempt] = useState(0);
  const [attestationJson, setAttestationJson] = useState('');
  const [trustRootJson, setTrustRootJson] = useState('');
  const [attachedFiles, setAttachedFiles] = useState<AttachedFileMeta[]>([]);
  const [intakeErrors, setIntakeErrors] = useState<string[]>([]);
  const [intakeAnnouncement, setIntakeAnnouncement] = useState('');
  const [legacyVerifying, setLegacyVerifying] = useState(false);
  const [legacyReport, setLegacyReport] = useState<AttestationReport | null>(null);
  const [legacyFailure, setLegacyFailure] = useState<MappedError | null>(null);

  const mountedRef = useRef(true);
  const legacySeqRef = useRef(0);
  const attestationInputId = useId();
  const trustRootInputId = useId();

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // Load unified WASM verifier in dedicated Web Worker
  // biome-ignore lint/correctness/useExhaustiveDependencies: wasmAttempt intentionally retriggers worker initialization
  useEffect(() => {
    let cancelled = false;
    let activeApi: VerifyApi | null = null;
    loadVerify().then(
      (api) => {
        if (cancelled) {
          api.dispose();
          return;
        }
        activeApi = api;
        setWasm({ kind: 'ready', api });
      },
      (error: unknown) => {
        if (!cancelled) {
          setWasm({ kind: 'failed', error: mapWasmLoadError(error) });
        }
      },
    );
    return () => {
      cancelled = true;
      activeApi?.dispose();
    };
  }, [wasmAttempt]);

  const onRetryWasm = useCallback(() => {
    if (wasm.kind === 'loading') return;
    setWasm({ kind: 'loading' });
    setWasmAttempt((n) => n + 1);
  }, [wasm.kind]);

  const verifyAttestationNow = useCallback(
    (api: VerifyApi, nextAttestation: string, nextTrustRoot: string) => {
      setVerifying(true);
      let pending: Promise<AttestationReport>;
      try {
        pending = Promise.resolve(api.verifyAttestation(nextAttestation, nextTrustRoot));
      } catch (error: unknown) {
        setReport(null);
        setVerifiedInputs(null);
        setFailure(mapVerificationError(error));
        setVerifying(false);
        return;
      }
      pending.then(
        (nextReport) => {
          setReport(nextReport);
          setVerifiedInputs({
            attestationJson: nextAttestation,
            trustRootJson: nextTrustRoot,
          });
          setFailure(null);
          setVerifying(false);
        },
        (error: unknown) => {
          setReport(null);
          setVerifiedInputs(null);
          setFailure(mapVerificationError(error));
          setVerifying(false);
        },
      );
    },
    [wasm, runOvbVerification],
  );

  const onFilesSelected = useCallback((files: File[]) => {
    void parseIntakeFiles(files).then((result) => {
      if (!mountedRef.current) return;
      if (result.attestationJson !== undefined) {
        setAttestationJson(result.attestationJson);
      }
      if (result.trustRootJson !== undefined) {
        setTrustRootJson(result.trustRootJson);
      }
      if (result.attached.length > 0) {
        setAttachedFiles(result.attached);
        const summary = result.attached
          .map((item) =>
            PT_PT.app.attestationForm.fileLoadedAnnouncement(item.name, roleLabel(item.role)),
          )
          .join('; ');
        setIntakeAnnouncement(`${summary}.`);
      } else if (result.errors.length > 0) {
        setIntakeAnnouncement(PT_PT.app.attestationForm.noValidFileAnnouncement);
      }
      setIntakeErrors(result.errors);
    });
  }, []);

  const onLegacySubmit = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (wasm.kind !== 'ready' || legacyVerifying) return;
      runLegacyVerification(wasm.api, attestationJson, trustRootJson);
    },
    [wasm, legacyVerifying, attestationJson, trustRootJson, runLegacyVerification],
  );

  const onLoadLegacySample = useCallback(() => {
    setAttestationJson(VALID_SAMPLE_ATTESTATION_JSON);
    setTrustRootJson(VALID_SAMPLE_TRUST_ROOT_JSON);
    setAttestationTouched(false);
    setTrustRootTouched(false);
    if (wasm.kind === 'ready' && !verifying) {
      verifyAttestationNow(wasm.api, VALID_SAMPLE_ATTESTATION_JSON, VALID_SAMPLE_TRUST_ROOT_JSON);
    }
  }, [wasm, verifying, verifyAttestationNow]);

  const onTamperDemo = useCallback(() => {
    if (wasm.kind !== 'ready' || verifying) return;
    const useSampleFallback =
      attestationJson.trim() === '' || !canTamperAttestationJson(attestationJson);
    const nextAttestation = tamperAttestationJson(
      useSampleFallback ? VALID_SAMPLE_ATTESTATION_JSON : attestationJson,
    );
    const nextTrustRoot = useSampleFallback ? VALID_SAMPLE_TRUST_ROOT_JSON : trustRootJson;

    setAttestationJson(nextAttestation);
    if (useSampleFallback) {
      setTrustRootJson(nextTrustRoot);
    }
    setAttestationTouched(false);
    setTrustRootTouched(false);
    verifyAttestationNow(wasm.api, nextAttestation, nextTrustRoot);
  }, [wasm, verifying, attestationJson, trustRootJson, verifyAttestationNow]);

  const inspecting = inspectAsync.isRunning;

  const runInspection = useCallback(
    (pathToInspect: string) => {
      if (!nativeAvailable || pathToInspect.trim() === '' || inspectAsync.isRunning) return;
      setInspectCancelNotice(null);
      void inspectAsync
        .run(({ signal, timeoutMs }) => inspectGgufModel(pathToInspect, { signal, timeoutMs }))
        .then((outcome) => {
          if (outcome.status === 'unmounted') return;
          if (outcome.status === 'cancelled') {
            setInspectCancelNotice('Inspecção cancelada. Pode tentar novamente.');
            return;
          }
          if (outcome.status === 'timed-out') {
            setInspection({
              kind: 'failed',
              message: formatTimeoutMessage('A inspecção do modelo', outcome.timeoutMs),
            });
            return;
          }
          if (outcome.value.kind === 'cancelled') {
            setInspectCancelNotice('Inspecção cancelada. Pode tentar novamente.');
            return;
          }
          setInspection(outcome.value);
        });
    },
    [nativeAvailable, inspectAsync],
  );

  const onInspect = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      runInspection(modelPath);
    },
    [modelPath, runInspection],
  );

  const installingUpdate = updateInstall.kind === 'installing';

  const onCheckUpdate = useCallback(() => {
    if (!updaterAvailable || checking || installingUpdate) return;
    setChecking(true);
    setUpdateInstall({ kind: 'idle' });
    checkForUpdate().then((result) => {
      setUpdateCheck(result);
      setChecking(false);
    });
  }, [updaterAvailable, checking, installingUpdate]);

  const onRequestInstallUpdate = useCallback(() => {
    if (updateCheck?.kind !== 'available' || checking || installingUpdate) return;
    setUpdateInstall({ kind: 'confirming' });
  }, [updateCheck, checking, installingUpdate]);

  const onCancelInstallUpdate = useCallback(() => {
    setUpdateInstall((current) =>
      current.kind === 'confirming' || current.kind === 'failed' ? { kind: 'idle' } : current,
    );
  }, []);

  const onConfirmInstallUpdate = useCallback(() => {
    if (updateCheck?.kind !== 'available' || checking || installingUpdate) return;
    const targetUpdate = updateCheck.update;
    setUpdateInstall({ kind: 'installing', progress: null });
    installUpdate(targetUpdate, (progress) => {
      setUpdateInstall({ kind: 'installing', progress });
    }).then((result) => {
      if (result.kind === 'installed') {
        setUpdateInstall({ kind: 'installed', update: result.update });
        return;
      }
      if (result.kind === 'unavailable') {
        setUpdateInstall({
          kind: 'failed',
          message: PT_PT.app.updateResultCard.installUnavailable,
        });
        return;
      }
      setUpdateInstall({ kind: 'failed', message: result.message });
    });
  }, [updateCheck, checking, installingUpdate]);

  const attestationBusy = wasm.kind === 'loading' || verifying;
  const attestationBusyHint =
    wasm.kind === 'loading'
      ? PT_PT.app.attestationForm.loadingHint
      : verifying
        ? PT_PT.app.attestationForm.verifyingHint
        : null;

  const reportStale =
    report !== null &&
    (verifying ||
      verifiedInputs === null ||
      verifiedInputs.attestationJson !== attestationJson ||
      verifiedInputs.trustRootJson !== trustRootJson);

  const inspectionStale =
    inspection !== null && (inspecting || inspectedPath === null || inspectedPath !== modelPath);

  const topNavRootStatus =
    wasm.kind === 'ready' ? 'verified' : wasm.kind === 'failed' ? 'error' : 'pending';
  const isDesktopRuntime = nativeAvailable || updaterAvailable;
  const selectedFileName = basenameFromPath(modelPath);

  return (
    <div className="app">
      <header className="app__header">
        <div className="app__header-top">
          <h1 className="app__title">{PT_PT.app.header.title}</h1>
          <ThemeToggle />
        </div>
        <p className="app__lede">{PT_PT.app.header.lede}</p>
        <div className="app__badge-row" role="status" aria-live="polite" aria-atomic="true">
          <WasmStatusBadge state={wasm} />
        </div>
      </header>

      {/* Main Workspace */}
      <main className="ovb-main">
        {/* Page Header */}
        <section className="ovb-header">
          <div className="ovb-header__row">
            <div className="ovb-header__titles">
              <h1 className="ovb-header__title">{PT_PT.app.ovb.title}</h1>
              <p className="ovb-header__subtitle">{PT_PT.app.ovb.subtitle}</p>
            </div>
            <div className="ovb-header__badges" role="status" aria-live="polite">
              <span
                className={`ovb-pill ${
                  wasm.kind === 'ready'
                    ? 'ovb-pill--verified'
                    : wasm.kind === 'failed'
                      ? 'ovb-pill--error'
                      : 'ovb-pill--pending'
                }`}
                data-testid="wasm-status-badge"
              >
                <span className="ovb-pill__dot" aria-hidden="true" />
                {wasm.kind === 'ready'
                  ? PT_PT.app.ovb.wasmReady
                  : wasm.kind === 'failed'
                    ? PT_PT.app.ovb.wasmFailed
                    : PT_PT.app.ovb.wasmLoading}
              </span>
              <span className="ovb-pill ovb-pill--brand">{PT_PT.app.ovb.pqcBadge}</span>
            </div>
          </div>

          <div>
            <button
              type="button"
              className="ovb-mode-link"
              data-testid="toggle-legacy-mode"
              onClick={() => setMode(mode === 'ovb' ? 'legacy-json' : 'ovb')}
            >
              <ArrowLeftRight size={14} strokeWidth={1.75} aria-hidden="true" />
              <span>
                {mode === 'ovb' ? PT_PT.app.ovb.switchToLegacy : PT_PT.app.ovb.switchToOvb}
              </span>
            </button>
          </div>
        </section>

        {wasm.kind === 'failed' && (
          <section className="ovb-card ovb-card--error" role="alert">
            <div className="ovb-card__header">
              <h2 className="ovb-card__title">{PT_PT.app.wasmFailedCard.title}</h2>
              <Button type="button" variant="secondary" onClick={onRetryWasm}>
                {PT_PT.app.wasmFailedCard.retryButton}
              </Button>
            </div>
            <p className="ovb-text-muted">{wasm.error.summary}</p>
            <p className="ovb-text-muted">{wasm.error.hint}</p>
          </section>
        )}

        {mode === 'ovb' ? (
          <>
            {/* Top Card: .ovb Drag-and-Drop Dropzone */}
            <section className="ovb-card">
              <div className="ovb-card__header">
                <h2 className="ovb-card__title">{PT_PT.app.ovb.bundleCardTitle}</h2>
                <span className="ovb-mono-muted">{PT_PT.app.ovb.bundleFormatTag}</span>
              </div>

              <section
                aria-label={PT_PT.app.ovb.dropHint}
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
                      recibos)
                    </span>
                    <span className="ovb-text-muted">{PT_PT.app.ovb.dropHint}</span>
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
                    <span>{PT_PT.app.ovb.reverifyButton}</span>
                  </button>
                  <button
                    type="button"
                    className="ovb-btn ovb-btn--secondary"
                    data-testid="btn-upload-ovb"
                    onClick={() => ovbFileInputRef.current?.click()}
                  >
                    <Upload size={16} strokeWidth={1.75} aria-hidden="true" />
                    <span>{PT_PT.app.ovb.loadAnotherButton}</span>
                  </button>
                  <input
                    ref={ovbFileInputRef}
                    type="file"
                    accept=".ovb,.zip,application/zip"
                    className="app__sr-only"
                    aria-label={PT_PT.app.ovb.loadAnotherButton}
                    onChange={onOvbInputChange}
                  />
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
                  <h2 className="ovb-card__title">{PT_PT.app.ovb.resultsTitle}</h2>
                  {ovbVerifying ? (
                    <span className="ovb-pill ovb-pill--pending">
                      {PT_PT.app.ovb.verifyingLabel}
                    </span>
                  ) : ovbReport ? (
                    <span
                      className={`ovb-pill ${ovbReport.ok ? 'ovb-pill--verified' : 'ovb-pill--error'}`}
                      data-testid="ovb-overall-verdict"
                    >
                      {ovbReport.ok ? (
                        <CheckCircle2 size={14} strokeWidth={2} aria-hidden="true" />
                      ) : (
                        <AlertCircle size={14} strokeWidth={2} aria-hidden="true" />
                      )}
                      <span>
                        {ovbReport.ok
                          ? PT_PT.app.ovb.verdictPassed(
                              ovbReport.passedPhases,
                              ovbReport.totalPhases,
                              ovbReport.passedChecks,
                              ovbReport.totalChecks,
                            )
                          : PT_PT.app.ovb.verdictFailed(
                              ovbReport.passedPhases,
                              ovbReport.totalPhases,
                              ovbReport.passedChecks,
                              ovbReport.totalChecks,
                            )}
                      </span>
                    </span>
                  ) : null}
                </div>

                <ol className="ovb-phases" data-testid="ovb-phases-list">
                  {(ovbReport?.phases ?? []).map((phase) => {
                    const failText =
                      phase.key === 'final_verdict'
                        ? PT_PT.app.ovb.phaseRejected
                        : PT_PT.app.ovb.phaseFailed;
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
                            {phaseDisplayLabel(phase, receiptCount)}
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
                              <span>{phase.ok ? PT_PT.app.ovb.phasePassed : failText}</span>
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
                    <h2 className="ovb-card__title">{PT_PT.app.ovb.tamperTitle}</h2>
                    <Bug
                      size={18}
                      strokeWidth={1.75}
                      className="ovb-icon-danger"
                      aria-hidden="true"
                    />
                  </div>
                  <p className="ovb-text-muted">{PT_PT.app.ovb.tamperDescription}</p>

                  <div className="ovb-hash-preview">
                    <code
                      className={`ovb-mono-code ${isTampered ? 'ovb-mono-code--danger' : ''}`}
                      data-testid="tamper-hash-preview"
                    >
                      recibo #{String((targetReceipt?.index ?? 3) + 1).padStart(2, '0')} ·{' '}
                      {shortenReceiptDigest(targetReceipt?.blake3Hex ?? null)}
                      {isTampered ? ' (1 byte alterado)' : ''}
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
                    <span>{PT_PT.app.ovb.tamperButton}</span>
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
                      <span>{PT_PT.app.ovb.restoreButton}</span>
                    </button>
                  )}
                </div>

                {/* Cryptographic Metadata Card */}
                <div className="ovb-card">
                  <h3 className="ovb-card__eyebrow">{PT_PT.app.ovb.metadataTitle}</h3>
                  <dl className="ovb-meta-list">
                    <div className="ovb-meta-list__row">
                      <dt className="ovb-text-muted">{PT_PT.app.ovb.metadataBundleId}</dt>
                      <dd className="ovb-mono-code" data-testid="ovb-meta-bundle-id">
                        {shortenDigest(ovbReport?.metadata.bundleId ?? null, 'blake3')}
                      </dd>
                    </div>
                    <div className="ovb-meta-list__row">
                      <dt className="ovb-text-muted">{PT_PT.app.ovb.metadataAlgorithm}</dt>
                      <dd className="ovb-mono-code" data-testid="ovb-meta-algorithm">
                        {ovbReport?.metadata.algorithm ?? 'ML-DSA-65 / BLAKE3'}
                      </dd>
                    </div>
                    <div className="ovb-meta-list__row">
                      <dt className="ovb-text-muted">{PT_PT.app.ovb.metadataMmrRoot}</dt>
                      <dd className="ovb-mono-code" data-testid="ovb-meta-mmr-root">
                        {shortenDigest(ovbReport?.metadata.mmrRoot ?? null, 'mmr')}
                      </dd>
                    </div>
                  </dl>
                </div>
              </div>
              {/*
              Degradação honesta: fora do Tauri não há processo nativo. Diz-se o
              que não está disponível e o que continua a funcionar, em vez de
              esconder o formulário ou falhar em silêncio.
            */}
              {!nativeAvailable && (
                <p className="app__hint" role="note">
                  Não há processo nativo a atender: esta página está a correr fora do Tauri (no
                  navegador), onde não existe acesso ao sistema de ficheiros. A verificação de
                  atestações acima continua a funcionar — é WASM. Para inspeccionar um modelo,
                  correr <code className="app__code">npm run tauri:dev</code>.
                </p>
              )}
            </CardContent>
            <CardFooter className="app-form__actions">
              <Button type="submit" disabled={!canVerify}>
                {PT_PT.app.attestationForm.submitButton}
              </Button>
              <Button type="button" variant="secondary" onClick={onLoadSample}>
                {PT_PT.app.attestationForm.loadSampleButton}
              </Button>
              <Button
                type="button"
                variant="ghost"
                onClick={onTamperDemo}
                disabled={wasm.kind !== 'ready' || verifying}
              >
                {PT_PT.app.attestationForm.tamperDemoButton}
              </Button>
              <span className="app__hint" role="status" aria-live="polite">
                {wasm.kind === 'loading'
                  ? PT_PT.app.attestationForm.loadingHint
                  : verifying
                    ? 'a verificar a atestação…'
                    : null}
              </span>
            </CardFooter>
          </form>
          {attestationBusy && attestationBusyHint !== null && (
            <IndeterminateProgressBar label={attestationBusyHint} />
          )}
        </Card>

        <div className="app__sr-only" role="status" aria-live="polite" aria-atomic="true">
          {reportStatus !== '' ? <span key={reportAnnouncementSeq}>{reportStatus}</span> : null}
        </div>

        {failure !== null && (
          <Card variant="surface" role="alert" className="app-failure-card">
            <CardHeader>
              <CardTitle as="h2">{PT_PT.app.verificationFailureCard.title}</CardTitle>
              <CardDescription>{failure.summary}</CardDescription>
            </CardHeader>
            <CardContent className="app-failure__body">
              <p className="app-error-hint">{failure.hint}</p>
              <TechnicalDetails
                detail={failure.rawDetail}
                ariaLabel={PT_PT.app.verificationFailureCard.detailsAriaLabel}
              />
            </CardContent>
            <CardFooter className="app-failure__actions">
              <Button type="button" variant="ghost" onClick={onClearVerificationFailure}>
                Limpar
              </Button>
              <Button type="button" onClick={onRetryVerification} disabled={!canVerify}>
                Tentar novamente
              </Button>
            </CardFooter>
          </Card>
        )}

                {updateCheck !== null && (
                  <UpdateResultCard
                    result={updateCheck}
                    onRetry={onCheckUpdate}
                    checking={checking}
                  />
                )}
              </>
            )}

        <Card className={inspecting ? 'app-card--busy' : undefined}>
          <form onSubmit={onInspect} aria-busy={inspecting}>
            <CardHeader>
              <div className="app-result__heading">
                <CardTitle as="h2">{PT_PT.app.ggufForm.title}</CardTitle>
                <Badge status={nativeAvailable ? 'verified' : 'pending'}>
                  {nativeAvailable
                    ? PT_PT.app.ggufForm.badgeAvailable
                    : PT_PT.app.ggufForm.badgeUnavailable}
                </Badge>
              </div>
              <form className="app-chamber__form" onSubmit={onLegacySubmit}>
                <FileDropzone
                  accept=".json,application/json"
                  multiple
                  label={PT_PT.app.attestationForm.dropzoneLabel}
                  description={PT_PT.app.attestationForm.dropzoneDescription}
                  buttonLabel={PT_PT.app.attestationForm.dropzoneButton}
                  invalid={intakeErrors.length > 0}
                  statusAnnouncement={intakeAnnouncement}
                  onFilesSelected={onLegacyFilesSelected}
                />
              </div>
              {!nativeAvailable && (
                <p className="app__hint" role="note">
                  {PT_PT.app.ggufForm.desktopRequiredNote}
                </p>
              )}
            </CardContent>
            <CardFooter className="app-form__actions">
              <Button
                type="submit"
                disabled={!nativeAvailable || modelPath.trim() === '' || inspecting}
                aria-busy={inspecting}
              >
                Inspecionar
              </Button>
              {inspecting && (
                <Button type="button" variant="secondary" onClick={onCancelInspect}>
                  Cancelar
                </Button>
              )}
              <span className="app__hint" role="status" aria-live="polite">
                {inspecting ? PT_PT.app.ggufForm.inspectingHint : inspectCancelNotice}
              </span>
            </CardFooter>
          </form>
          {inspecting && <IndeterminateProgressBar label={PT_PT.app.ggufForm.inspectingHint} />}
        </Card>

        <div className="app__sr-only" role="status" aria-live="polite" aria-atomic="true">
          {inspectionStatus !== '' ? <span>{inspectionStatus}</span> : null}
        </div>

        {inspection !== null && inspection.kind !== 'cancelled' && (
          <InspectionCard
            result={inspection}
            onRetry={onRetryInspection}
            onClear={onClearInspection}
            canRetry={nativeAvailable && modelPath.trim() !== '' && !inspecting}
          />
        )}

        <Card className={checking ? 'app-card--busy' : undefined}>
          <CardHeader>
            <div className="app-result__heading">
              <CardTitle as="h2">{PT_PT.app.updatesCard.title}</CardTitle>
              <Badge status={updaterAvailable ? 'verified' : 'pending'}>
                {updaterAvailable
                  ? PT_PT.app.updatesCard.badgeAvailable
                  : PT_PT.app.updatesCard.badgeUnavailable}
              </Badge>
            </div>
            <CardDescription>{PT_PT.app.updatesCard.description}</CardDescription>
          </CardHeader>
          {!updaterAvailable && (
            <CardContent>
              <p className="app__hint" role="note">
                {PT_PT.app.updatesCard.desktopRequiredNote}
              </p>
            </CardContent>
          )}
          <CardFooter className="app-form__actions">
            <Button
              type="button"
              onClick={onCheckUpdate}
              disabled={!updaterAvailable || checking || installingUpdate}
              aria-busy={checking}
            >
              {checking && <Spinner />}
              {PT_PT.app.updatesCard.checkButton}
            </Button>
            {checking && (
              <Button type="button" variant="secondary" onClick={onCancelUpdate}>
                Cancelar
              </Button>
            )}
            <span className="app__hint" role="status" aria-live="polite">
              {checking
                ? PT_PT.app.updatesCard.checkingHint
                : updateInstall.kind === 'installing'
                  ? PT_PT.app.updatesCard.installingHint
                  : null}
            </span>
          </CardFooter>
          {checking && <IndeterminateProgressBar label={PT_PT.app.updatesCard.checkingHint} />}
        </Card>

        {updateCheck !== null && (
          <UpdateResultCard
            result={updateCheck}
            onRetry={onCheckUpdate}
            checking={checking}
            installState={updateInstall}
            onRequestInstall={onRequestInstallUpdate}
            onConfirmInstall={onConfirmInstallUpdate}
            onCancelInstall={onCancelInstallUpdate}
          />
        )}
      </main>
    </div>
  );
}

/**
 * Painel colapsável para detalhes técnicos de diagnóstico.
 * Mantém a mensagem técnica original oculta por omissão e acessível por teclado
 * e leitores de ecrã quando expandida.
 */
function TechnicalDetails({ detail, ariaLabel }: { detail: string; ariaLabel: string }) {
  const [open, setOpen] = useState(false);
  const panelId = useId();

  return (
    <div className="app-tech-details">
      <button
        type="button"
        className="app-tech-details__trigger"
        aria-expanded={open}
        aria-controls={panelId}
        onClick={() => setOpen((prev) => !prev)}
      >
        {open ? (
          <ChevronDown
            size={15}
            strokeWidth={1.75}
            className="app-tech-details__chevron"
            aria-hidden="true"
          />
        ) : (
          <ChevronRight
            size={15}
            strokeWidth={1.75}
            className="app-tech-details__chevron"
            aria-hidden="true"
          />
        )}
        <span>{PT_PT.app.technicalDetails.toggleLabel}</span>
      </button>
      <div id={panelId} className="app-tech-details__panel" hidden={!open}>
        {/* biome-ignore lint/a11y/useSemanticElements: scrollable <pre> keeps region role for axe scrollable-region-focusable */}
        <pre
          className="app-failure__detail"
          // biome-ignore lint/a11y/noNoninteractiveTabindex: scrollable <pre> must be keyboard-focusable
          tabIndex={0}
          role="region"
          aria-label={ariaLabel}
        >
          {detail}
        </pre>
      </div>
    </div>
  );
}

function WasmStatusBadge({ state }: { state: WasmState }) {
  if (state.kind === 'loading') {
    return <Badge status="pending">{PT_PT.app.header.verifierStatus.loading}</Badge>;
  }
  if (state.kind === 'failed') {
    return <Badge status="error">{PT_PT.app.header.verifierStatus.failed}</Badge>;
  }
  return <Badge status="verified">{PT_PT.app.header.verifierStatus.ready}</Badge>;
}

const VERDICTS = {
  verified: { status: 'verified', label: PT_PT.app.reportCard.verdicts.verified },
  partial: { status: 'partial', label: PT_PT.app.reportCard.verdicts.partial },
  error: { status: 'error', label: PT_PT.app.reportCard.verdicts.error },
} as const;

function getReportSummary(report: AttestationReport): {
  verdict: (typeof VERDICTS)[keyof typeof VERDICTS];
  summary: string;
} {
  const failed = STAGES.filter((stage) => !report[stage.key]).length;
  const verdict = report.ok
    ? VERDICTS.verified
    : failed === allStages.length
      ? VERDICTS.error
      : VERDICTS.partial;
  const summary = report.ok
    ? PT_PT.app.reportCard.allStagesPassed
    : PT_PT.app.reportCard.stagesFailed(failed, STAGES.length);
  return { verdict, summary };
}

function formatReportStatus(report: AttestationReport): string {
  const { verdict } = getReportSummary(report);
  const failed = STAGES.filter((stage) => !report[stage.key]).length;
  if (report.ok) {
    return `Resultado: ${verdict.label}. Os quatro estágios do pipeline concordam.`;
  }
  return `Resultado: ${verdict.label}. ${failed} de ${STAGES.length} estágios falharam.`;
}

function formatInspectionStatus(result: InspectionResult): string {
  if (result.kind === 'failed' || result.kind === 'cancelled') return '';
  if (result.kind === 'unavailable') {
    return 'Inspecção indisponível: sem runtime Tauri.';
  }
  return result.inspection.header.ok
    ? 'Inspecção do modelo: cabeçalho GGUF válido.'
    : 'Inspecção do modelo: cabeçalho recusado.';
}

function formatUpdateCheckStatus(result: UpdateCheck): string {
  if (result.kind === 'failed' || result.kind === 'cancelled') return '';
  if (result.kind === 'unavailable') {
    return 'Consulta indisponível: fora do Tauri.';
  }
  if (result.kind === 'no-release') {
    return 'Nada publicado: sem release.';
  }
  if (result.kind === 'available') {
    return `Actualização disponível: versão ${result.update.version}. Corre a ${result.update.currentVersion}; está publicado ${result.update.version}, que é mais recente.`;
  }
  return `Sem novidade: já actualizado. Corre a ${result.update.currentVersion}; a versão publicada (${result.update.version}) não é mais recente.`;
}

function ReportCard({ report }: { report: AttestationReport }) {
  const { verdict, summary } = getReportSummary(report);
  const mappedError = report.error !== null ? mapVerificationError(report.error) : null;

  return (
    <Chamber
      heading={PT_PT.app.reportCard.title}
      subheading={summary}
      actions={<Badge status={verdict.status}>{verdict.label}</Badge>}
      footer={
        mappedError !== null ? (
          <div className="app-failure__body">
            <p className="app-result__cause">
              <span className="app-result__cause-term">{PT_PT.app.reportCard.causeLabel} </span>
              {mappedError.summary}
            </p>
            <p className="app-error-hint">{mappedError.hint}</p>
            <TechnicalDetails
              detail={mappedError.rawDetail}
              ariaLabel={PT_PT.app.reportCard.detailsAriaLabel}
            />
          </div>
        ) : undefined
      }
    >
      <ul className="app-result__stages">
        {STAGES.map((stage) => {
          const passed = report[stage.key];
          return (
            <li key={stage.key} className="app-result__stage">
              <span className="app-result__stage-label">{stage.label}</span>
              <Badge status={passed ? 'verified' : 'error'}>
                {passed ? PT_PT.app.reportCard.stagePassed : PT_PT.app.reportCard.stageFailed}
              </Badge>
            </li>
          );
        })}
      </ul>
    </Chamber>
  );
}

function InspectionCard({
  result,
  onRetry,
  onClear,
  canRetry,
}: {
  result: Exclude<InspectionResult, { kind: 'cancelled' }>;
  onRetry: () => void;
  onClear: () => void;
  canRetry: boolean;
}) {
  if (result.kind === 'unavailable') {
    return (
      <Chamber
        level="canvas"
        heading={PT_PT.app.inspectionCard.unavailableTitle}
        subheading={PT_PT.app.inspectionCard.unavailableDescription}
      >
        <p className="app__hint">{PT_PT.app.inspectionCard.unavailableDescription}</p>
      </Chamber>
    );
  }

  if (result.kind === 'failed') {
    const mapped = mapGgufError(result.message);
    return (
      <Card variant="surface" role="alert" className="app-failure-card">
        <CardHeader>
          <div className="app-result__heading">
            <CardTitle as="h2">{PT_PT.app.inspectionCard.failedTitle}</CardTitle>
            {stale && <Badge status="partial">{PT_PT.app.staleBadge}</Badge>}
          </div>
          <CardDescription>{mapped.summary}</CardDescription>
        </CardHeader>
        <CardContent className="app-failure__body">
          <p className="app-error-hint">{mapped.hint}</p>
          <TechnicalDetails
            detail={mapped.rawDetail}
            ariaLabel={PT_PT.app.inspectionCard.failedDetailsAriaLabel}
          />
        </CardContent>
        <CardFooter className="app-failure__actions">
          <Button type="button" variant="ghost" onClick={onClear}>
            Limpar
          </Button>
          <Button type="button" onClick={onRetry} disabled={!canRetry}>
            Tentar novamente
          </Button>
        </CardFooter>
      </Card>
    );
  }

  return <InspectionReportCard inspection={result.inspection} />;
}

function ausenteOu(value: number | null): string {
  return value === null ? PT_PT.app.inspectionCard.absentValue : String(value);
}

interface InspectionReportCardProps {
  inspection: ModelInspection;
  nativeAvailable: boolean;
  hasAttestation: boolean;
  verifyingModel: boolean;
  modelAttestation: ModelAttestationResult | null;
  onVerifyModel: () => void;
}

function InspectionReportCard({
  inspection,
  nativeAvailable,
  hasAttestation,
  verifyingModel,
  modelAttestation,
  onVerifyModel,
}: InspectionReportCardProps) {
  const { header } = inspection;
  const mappedHeaderError = header.error !== null ? mapGgufError(header.error) : null;
  const [copied, setCopied] = useState(false);
  const [copyAnnouncement, setCopyAnnouncement] = useState('');

  const onCopyDigest = useCallback(() => {
    const writeText = navigator?.clipboard?.writeText;
    if (typeof writeText !== 'function') return;
    void writeText.call(navigator.clipboard, inspection.digest_hex).then(() => {
      setCopied(true);
      setCopyAnnouncement('Digest SHA-256 copiado para a área de transferência.');
    });
  }, [inspection.digest_hex]);

                {attachedFiles.length > 0 && (
                  <ul
                    className="ovb-file-list"
                    aria-label={PT_PT.app.attestationForm.loadedFilesAriaLabel}
                  >
                    {attachedFiles.map((file) => (
                      <li key={file.id} className="ovb-file-list__item">
                        <span className="ovb-mono-code">
                          {file.name} ({formatFileSize(file.size)} · {roleLabel(file.role)})
                        </span>
                      </li>
                    ))}
                  </ul>
                )}

export function UpdateResultCard({
  result,
  onRetry,
  checking,
  installState,
  onRequestInstall,
  onConfirmInstall,
  onCancelInstall,
}: UpdateResultCardProps) {
  const staleClass = checking ? 'app-result-card app-result-card--stale' : 'app-result-card';
  const staleAttr = checking ? 'true' : undefined;

  if (result.kind === 'failed') {
    const mapped = mapUpdateError(result.message);
    return (
      <Card variant="surface" role="alert" className="app-failure-card">
        <CardHeader>
          <div className="app-result__heading">
            <CardTitle as="h2">{PT_PT.app.updateResultCard.failedTitle}</CardTitle>
            <div className="app-result__badges">
              {checking && <Badge status="partial">{PT_PT.app.staleBadge}</Badge>}
              <Badge status="error">{PT_PT.app.updateResultCard.failedBadge}</Badge>
            </div>
          </div>
          <CardDescription>{mapped.summary}</CardDescription>
        </CardHeader>
        <CardContent className="app-failure__body">
          <p className="app-error-hint">{mapped.hint}</p>
          <TechnicalDetails
            detail={mapped.rawDetail}
            ariaLabel={PT_PT.app.updateResultCard.failedDetailsAriaLabel}
          />
        </CardContent>
        <CardFooter>
          <Button
            type="button"
            variant="secondary"
            onClick={onRetry}
            disabled={checking || installState.kind === 'installing'}
          >
            {PT_PT.app.updateResultCard.retryButton}
          </Button>
        </CardFooter>
      </Card>
    );
  }

  if (result.kind === 'unavailable') {
    return (
      <Chamber
        level="canvas"
        heading={PT_PT.app.updateResultCard.unavailableTitle}
        subheading={PT_PT.app.updateResultCard.unavailableDescription}
        actions={<Badge status="pending">{PT_PT.app.updateResultCard.unavailableBadge}</Badge>}
      >
        <p className="app__hint">{PT_PT.app.updateResultCard.unavailableDescription}</p>
      </Chamber>
    );
  }

  if (result.kind === 'no-release') {
    return (
      <Chamber
        level="canvas"
        heading={PT_PT.app.updateResultCard.noReleaseTitle}
        subheading={PT_PT.app.updateResultCard.noReleaseDescription}
        actions={<Badge status="pending">{PT_PT.app.updateResultCard.noReleaseBadge}</Badge>}
      >
        <p className="app__hint">{PT_PT.app.updateResultCard.noReleaseDescription}</p>
      </Chamber>
    );
  }

                <div className="app-form__field">
                  <label htmlFor={trustRootInputId} className="ovb-text-muted">
                    {PT_PT.app.attestationForm.trustRootLabel}
                  </label>
                  <Textarea
                    id={trustRootInputId}
                    rows={3}
                    value={trustRootJson}
                    onChange={(e) => setTrustRootJson(e.target.value)}
                    placeholder={PT_PT.app.attestationForm.trustRootPlaceholder}
                  />
                </div>

  return (
    <Card className={staleClass} data-stale={staleAttr}>
      <CardHeader>
        <div className="app-result__heading">
          <CardTitle as="h2">
            {available
              ? PT_PT.app.updateResultCard.availableTitle
              : PT_PT.app.updateResultCard.currentTitle}
          </CardTitle>
          <div className="app-result__badges">
            {checking && <Badge status="partial">{PT_PT.app.staleBadge}</Badge>}
            <Badge status={available ? 'partial' : 'verified'}>
              {available
                ? PT_PT.app.updateResultCard.availableBadge(result.update.version)
                : PT_PT.app.updateResultCard.currentBadge}
            </Badge>
          </div>
        </div>
        <CardDescription>{updateSummary(result.update, available)}</CardDescription>
      </CardHeader>
      <CardContent>
        <dl className="app-inspect__facts">
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">
              {PT_PT.app.updateResultCard.facts.currentVersion}
            </dt>
            <dd className="app-inspect__fact-value">{result.update.currentVersion}</dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">
              {PT_PT.app.updateResultCard.facts.publishedVersion}
            </dt>
            <dd className="app-inspect__fact-value">{result.update.version}</dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">{PT_PT.app.updateResultCard.facts.assetName}</dt>
            <dd className="app-inspect__fact-value">{result.update.assetName}</dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">{PT_PT.app.updateResultCard.facts.assetKind}</dt>
            <dd className="app-inspect__fact-value">{result.update.assetKind}</dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">
              {PT_PT.app.updateResultCard.facts.publishedAt}
            </dt>
            <dd className="app-inspect__fact-value">
              {formatPublishedAt(
                result.update.publishedAt,
                PT_PT.app.updateResultCard.facts.notDeclared,
              )}
            </dd>
          </div>
        </dl>
        {result.update.notes !== null && (
          <p className="app-result__cause app-update__notes">
            <span className="app-result__cause-term">{PT_PT.app.updateResultCard.notesLabel} </span>
            {result.update.notes}
          </p>
        )}
      </CardContent>
      {available && (
        <CardFooter className="app-update__footer">
          {installState.kind === 'idle' && (
            <div className="app-update__actions">
              <Button type="button" onClick={onRequestInstall} disabled={checking}>
                {PT_PT.app.updateResultCard.installButton}
              </Button>
            </div>

            {legacyFailure && (
              <div className="ovb-card ovb-card--error" role="alert">
                <h3 className="ovb-card__title">{PT_PT.app.verificationFailureCard.title}</h3>
                <p className="ovb-text-muted">{legacyFailure.summary}</p>
              </div>
            )}

            {legacyReport && (
              <div className="ovb-card" data-testid="legacy-attestation-report">
                <div className="ovb-card__header ovb-card__header--bordered">
                  <h2 className="ovb-card__title">{PT_PT.app.reportCard.title}</h2>
                  <Badge status={legacyReport.ok ? 'verified' : 'error'}>
                    {legacyReport.ok
                      ? PT_PT.app.reportCard.verdicts.verified
                      : PT_PT.app.reportCard.verdicts.error}
                  </Badge>
                </div>
                <ol className="ovb-phases">
                  {LEGACY_STAGES.map((stage) => {
                    const passed = legacyReport[stage.key];
                    return (
                      <li key={stage.key} className="ovb-phase">
                        <div className="ovb-phase__row">
                          <span className="ovb-phase__label">{stage.label}</span>
                          <Badge status={passed ? 'verified' : 'error'}>
                            {passed
                              ? PT_PT.app.reportCard.stagePassed
                              : PT_PT.app.reportCard.stageFailed}
                          </Badge>
                        </div>
                      </li>
                    );
                  })}
                </ol>
                {legacyReport.error && <p className="ovb-phase__error">{legacyReport.error}</p>}
              </div>
            )}
          </section>
        )}
      </main>
    </div>
  );
}
