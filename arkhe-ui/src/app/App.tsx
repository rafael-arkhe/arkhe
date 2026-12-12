import {
  Badge,
  Button,
  FileDropzone,
  IconButton,
  LocaleSelector,
  Textarea,
  ThemeToggle,
  useLocale,
} from '@arkhe/ui';
import {
  AlertCircle,
  AlertTriangle,
  Bug,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Info,
  Package,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { type FormEvent, useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';

import { type MappedError, mapVerificationError, mapWasmLoadError } from './error-mapper';
import {
  type AttachedFileMeta,
  formatFileSize,
  parseIntakeFiles,
  roleLabel,
} from './intake-parser';
import { OvbMetadataCard } from './OvbMetadataCard';
import { OvbPhaseAccordion } from './OvbPhaseAccordion';
import { DEMO_OVB_FILENAME, getDemoOvbBytes } from './ovb-demo-fixture';
import {
  copyTextToClipboard,
  downloadOvbReportJson,
  serializeOvbReportToCliJson,
} from './ovb-report-export';
import {
  canTamperAttestationJson,
  tamperAttestationJson,
  VALID_SAMPLE_ATTESTATION_JSON,
  VALID_SAMPLE_TRUST_ROOT_JSON,
} from './sample-fixtures';
import {
  type AttestationReport,
  loadVerify,
  type OvbVerificationReport,
  type VerifyApi,
} from './verify-adapter';

type VerifierMode = 'ovb' | 'tamper-lab' | 'legacy-json';

type WasmState =
  | { kind: 'loading' }
  | { kind: 'ready'; api: VerifyApi }
  | { kind: 'failed'; error: MappedError };

const MAX_UPLOAD_BYTES = 32 * 1024 * 1024;
const COPY_FEEDBACK_MS = 1600;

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

export function App() {
  const { catalog } = useLocale();
  const catalogRef = useRef(catalog);
  catalogRef.current = catalog;

  const [mode, setMode] = useState<VerifierMode>('ovb');
  const [wasm, setWasm] = useState<WasmState>({ kind: 'loading' });
  const [wasmAttempt, setWasmAttempt] = useState(0);

  // --- Primary workflow: Offline Verification Bundle (.ovb) ---
  const [bundleName, setBundleName] = useState<string>(DEMO_OVB_FILENAME);
  const [isSampleBundle, setIsSampleBundle] = useState(true);
  const [originalBundleBytes, setOriginalBundleBytes] = useState<Uint8Array>(() =>
    getDemoOvbBytes(),
  );
  const [activeBundleBytes, setActiveBundleBytes] = useState<Uint8Array>(() => getDemoOvbBytes());
  const [isTampered, setIsTampered] = useState(false);
  const [selectedReceiptIndex, setSelectedReceiptIndex] = useState(0);
  const [tamperedReceiptIndex, setTamperedReceiptIndex] = useState<number | null>(null);
  const [ovbVerifying, setOvbVerifying] = useState(false);
  const [ovbReport, setOvbReport] = useState<OvbVerificationReport | null>(null);
  const [ovbError, setOvbError] = useState<string | null>(null);
  const [expandedPhases, setExpandedPhases] = useState<ReadonlySet<number>>(() => new Set());
  const [failedOnlyReceipts, setFailedOnlyReceipts] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [ovbAnnouncement, setOvbAnnouncement] = useState('');
  const [shieldTooltipDismissed, setShieldTooltipDismissed] = useState(false);

  const ovbVerifySeqRef = useRef(0);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const ovbDropzoneCardRef = useRef<HTMLElement | null>(null);
  const tamperFileInputRef = useRef<HTMLInputElement | null>(null);
  const shieldTooltipId = useId();
  const tamperReceiptSelectId = useId();

  // --- Secondary workflow: Legacy 4-stage JSON Attestation ---
  const [attestationJson, setAttestationJson] = useState(VALID_SAMPLE_ATTESTATION_JSON);
  const [trustRootJson, setTrustRootJson] = useState(VALID_SAMPLE_TRUST_ROOT_JSON);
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

  const legacyStages = useMemo(
    () =>
      [
        { key: 'sha256', label: catalog.app.reportCard.stages.sha256 },
        { key: 'signature', label: catalog.app.reportCard.stages.signature },
        { key: 'inclusion', label: catalog.app.reportCard.stages.inclusion },
        { key: 'quorum', label: catalog.app.reportCard.stages.quorum },
      ] as const,
    [catalog],
  );

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  // Auto-expand failing phases whenever a new verification report arrives
  useEffect(() => {
    if (!ovbReport) {
      setExpandedPhases(new Set());
      return;
    }
    const failing = new Set<number>();
    for (const phase of ovbReport.phases) {
      if (!phase.ok) {
        failing.add(phase.number);
      }
    }
    setExpandedPhases(failing);
    setFailedOnlyReceipts(false);
  }, [ovbReport]);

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
          setWasm({ kind: 'failed', error: mapWasmLoadError(error, catalogRef.current) });
        }
      },
    );
    return () => {
      cancelled = true;
      activeApi?.dispose();
    };
  }, [wasmAttempt]);

  const runOvbVerification = useCallback((api: VerifyApi, bytes: Uint8Array) => {
    const seq = ++ovbVerifySeqRef.current;
    setOvbVerifying(true);
    setOvbError(null);
    void api.verifyOvbBundle(bytes).then(
      (report) => {
        if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
        setOvbReport(report);
        setOvbVerifying(false);
      },
      (error: unknown) => {
        if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
        setOvbReport(null);
        setOvbError(error instanceof Error ? error.message : String(error));
        setOvbVerifying(false);
      },
    );
  }, []);

  // Auto-verify initial demo.ovb as soon as WASM worker is ready (100% offline)
  useEffect(() => {
    if (wasm.kind === 'ready' && ovbReport === null && !ovbVerifying && ovbError === null) {
      runOvbVerification(wasm.api, activeBundleBytes);
    }
  }, [wasm, ovbReport, ovbVerifying, ovbError, activeBundleBytes, runOvbVerification]);

  const onRetryWasm = useCallback(() => {
    if (wasm.kind === 'loading') return;
    setWasm({ kind: 'loading' });
    setWasmAttempt((n) => n + 1);
  }, [wasm.kind]);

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
        setIsSampleBundle(false);
        setOriginalBundleBytes(bytes);
        setActiveBundleBytes(bytes);
        setIsTampered(false);
        setTamperedReceiptIndex(null);
        setSelectedReceiptIndex(0);
        setOvbError(null);
        if (wasm.kind === 'ready') {
          runOvbVerification(wasm.api, bytes);
        }
      } catch (error: unknown) {
        if (!mountedRef.current) return;
        setOvbError(
          error instanceof Error ? error.message : catalogRef.current.app.ovb.invalidFileError,
        );
      }
    },
    [wasm, runOvbVerification],
  );

  const onOvbFilesSelected = useCallback(
    (files: File[]) => {
      const file = files[0];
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
    setTamperedReceiptIndex(null);
    runOvbVerification(wasm.api, originalBundleBytes);
  }, [wasm, ovbVerifying, originalBundleBytes, runOvbVerification]);

  const handleModeChange = useCallback(
    (nextMode: VerifierMode) => {
      if (nextMode === 'ovb' && isTampered) {
        setActiveBundleBytes(originalBundleBytes);
        setIsTampered(false);
        setTamperedReceiptIndex(null);
        if (wasm.kind === 'ready') {
          runOvbVerification(wasm.api, originalBundleBytes);
        }
      }
      setMode(nextMode);
    },
    [isTampered, originalBundleBytes, wasm, runOvbVerification],
  );

  const receipts = ovbReport?.receipts ?? [];
  const hasReceipts = receipts.length > 0;
  const effectiveReceiptIndex = hasReceipts
    ? Math.min(selectedReceiptIndex, receipts.length - 1)
    : 0;
  const selectedReceipt = hasReceipts ? (receipts[effectiveReceiptIndex] ?? null) : null;
  const receiptCount = ovbReport?.metadata.receiptCount ?? receipts.length;
  const selectedReceiptNumber = selectedReceipt
    ? String(selectedReceipt.index + 1).padStart(2, '0')
    : '01';
  const isSelectedReceiptTampered = isTampered && tamperedReceiptIndex === effectiveReceiptIndex;

  const onSimulateTamper = useCallback(() => {
    if (wasm.kind !== 'ready' || ovbVerifying || !hasReceipts) return;
    const targetIndex = effectiveReceiptIndex;
    const seq = ++ovbVerifySeqRef.current;
    setOvbVerifying(true);
    setOvbError(null);
    void wasm.api
      .tamperOvbReceiptByte(originalBundleBytes, targetIndex)
      .then((tamperedBytes) => {
        if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
        if (tamperedBytes.length === 0) {
          setOvbError(catalogRef.current.app.ovb.tamperFailedError);
          setOvbVerifying(false);
          return;
        }
        setActiveBundleBytes(tamperedBytes);
        setIsTampered(true);
        setTamperedReceiptIndex(targetIndex);
        return wasm.api.verifyOvbBundle(tamperedBytes).then((report) => {
          if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
          setOvbReport(report);
          setOvbVerifying(false);
        });
      })
      .catch((error: unknown) => {
        if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
        setOvbError(error instanceof Error ? error.message : String(error));
        setOvbVerifying(false);
      });
  }, [wasm, ovbVerifying, hasReceipts, effectiveReceiptIndex, originalBundleBytes]);

  // --- Legacy JSON attestation handlers ---
  const runLegacyVerification = useCallback(
    (api: VerifyApi, nextAttestation: string, nextTrustRoot: string) => {
      const seq = ++legacySeqRef.current;
      setLegacyVerifying(true);
      void api.verifyAttestation(nextAttestation, nextTrustRoot).then(
        (report) => {
          if (!mountedRef.current || legacySeqRef.current !== seq) return;
          setLegacyReport(report);
          setLegacyFailure(null);
          setLegacyVerifying(false);
        },
        (error: unknown) => {
          if (!mountedRef.current || legacySeqRef.current !== seq) return;
          setLegacyReport(null);
          setLegacyFailure(mapVerificationError(error, catalogRef.current));
          setLegacyVerifying(false);
        },
      );
    },
    [],
  );

  const onLegacyFilesSelected = useCallback((files: File[]) => {
    const activeCatalog = catalogRef.current;
    void parseIntakeFiles(files, activeCatalog).then((result) => {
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
            activeCatalog.app.attestationForm.fileLoadedAnnouncement(
              item.name,
              roleLabel(item.role, activeCatalog),
            ),
          )
          .join('; ');
        setIntakeAnnouncement(`${summary}.`);
      } else if (result.errors.length > 0) {
        setIntakeAnnouncement(activeCatalog.app.attestationForm.noValidFileAnnouncement);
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
    if (wasm.kind === 'ready' && !legacyVerifying) {
      runLegacyVerification(wasm.api, VALID_SAMPLE_ATTESTATION_JSON, VALID_SAMPLE_TRUST_ROOT_JSON);
    }
  }, [wasm, legacyVerifying, runLegacyVerification]);

  const onTamperLegacySample = useCallback(() => {
    if (wasm.kind !== 'ready' || legacyVerifying) return;
    const base =
      attestationJson.trim() !== '' && canTamperAttestationJson(attestationJson)
        ? attestationJson
        : VALID_SAMPLE_ATTESTATION_JSON;
    const tampered = tamperAttestationJson(base);
    setAttestationJson(tampered);
    runLegacyVerification(wasm.api, tampered, trustRootJson);
  }, [wasm, legacyVerifying, attestationJson, trustRootJson, runLegacyVerification]);

  const allPhasesExpanded = useMemo(() => {
    const phases = ovbReport?.phases ?? [];
    return phases.length > 0 && phases.every((phase) => expandedPhases.has(phase.number));
  }, [ovbReport, expandedPhases]);

  const onTogglePhase = useCallback((phaseNumber: number) => {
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

  const onToggleExpandAll = useCallback(() => {
    if (!ovbReport) return;
    if (allPhasesExpanded) {
      setExpandedPhases(new Set());
    } else {
      setExpandedPhases(new Set(ovbReport.phases.map((phase) => phase.number)));
    }
  }, [ovbReport, allPhasesExpanded]);

  const triggerCopiedFeedback = useCallback((key: string, announcement: string) => {
    setCopiedKey(key);
    setOvbAnnouncement(announcement);
    if (copyTimerRef.current !== null) {
      clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = setTimeout(() => {
      if (mountedRef.current) {
        setCopiedKey((current) => (current === key ? null : current));
      }
    }, COPY_FEEDBACK_MS);
  }, []);

  const onCopyValue = useCallback(
    (key: string, value: string, label: string) => {
      void copyTextToClipboard(value).then((ok) => {
        if (!mountedRef.current) return;
        if (ok) {
          triggerCopiedFeedback(key, catalogRef.current.app.ovb.copiedAnnouncement(label));
        } else {
          setOvbAnnouncement(catalogRef.current.app.ovb.copyFailedAnnouncement);
        }
      });
    },
    [triggerCopiedFeedback],
  );

  const onCopyJson = useCallback(() => {
    if (!ovbReport) return;
    const json = serializeOvbReportToCliJson(ovbReport);
    void copyTextToClipboard(json).then((ok) => {
      if (!mountedRef.current) return;
      if (ok) {
        triggerCopiedFeedback('report-json', catalogRef.current.app.ovb.jsonCopiedAnnouncement);
      } else {
        setOvbAnnouncement(catalogRef.current.app.ovb.copyFailedAnnouncement);
      }
    });
  }, [ovbReport, triggerCopiedFeedback]);

  const onExportJson = useCallback(() => {
    if (!ovbReport) return;
    const { filename } = downloadOvbReportJson(ovbReport, bundleName);
    setOvbAnnouncement(catalogRef.current.app.ovb.jsonExportedAnnouncement(filename));
  }, [ovbReport, bundleName]);

  const legacyStatusMessage = useMemo(() => {
    if (legacyVerifying) {
      return catalog.app.attestationForm.verifyingHint;
    }
    if (!legacyReport) {
      return '';
    }
    if (legacyReport.ok) {
      return `${catalog.app.reportCard.verdicts.verified}. ${catalog.app.reportCard.allStagesPassed}`;
    }
    const failedCount = legacyStages.filter((stage) => !legacyReport[stage.key]).length;
    return failedCount > 0
      ? `${catalog.app.reportCard.verdicts.error}. ${catalog.app.reportCard.stagesFailed(failedCount, legacyStages.length)}`
      : catalog.app.reportCard.verdicts.error;
  }, [legacyVerifying, legacyReport, legacyStages, catalog]);

  const verificationResultCard = (
    <div className="ovb-card ovb-grid__main">
      <div className="ovb-card__header ovb-card__header--bordered ovb-results-header">
        <div className="ovb-results-header__title-group">
          <h2 className="ovb-card__title">{catalog.app.ovb.resultsTitle}</h2>
          <div role="status" aria-live="polite" aria-atomic="true">
            {ovbVerifying ? (
              <span className="ovb-pill ovb-pill--pending">{catalog.app.ovb.verifyingLabel}</span>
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

        <div className="ovb-results-header__actions">
          <button
            type="button"
            className="ovb-btn ovb-btn--compact ovb-btn--secondary"
            data-testid="btn-toggle-expand-all"
            disabled={!ovbReport || ovbVerifying}
            onClick={onToggleExpandAll}
          >
            <span>
              {allPhasesExpanded
                ? catalog.app.ovb.collapseAllButton
                : catalog.app.ovb.expandAllButton}
            </span>
          </button>
          <button
            type="button"
            className="ovb-btn ovb-btn--compact ovb-btn--secondary"
            data-testid="btn-copy-json"
            disabled={!ovbReport || ovbVerifying}
            onClick={onCopyJson}
          >
            {copiedKey === 'report-json' ? (
              <Check size={14} strokeWidth={2} aria-hidden="true" />
            ) : (
              <Copy size={14} strokeWidth={1.75} aria-hidden="true" />
            )}
            <span>
              {copiedKey === 'report-json'
                ? catalog.app.ovb.copyJsonCopied
                : catalog.app.ovb.copyJsonButton}
            </span>
          </button>
          <button
            type="button"
            className="ovb-btn ovb-btn--compact ovb-btn--outline-brand"
            data-testid="btn-export-json"
            disabled={!ovbReport || ovbVerifying}
            onClick={onExportJson}
          >
            <Download size={14} strokeWidth={1.75} aria-hidden="true" />
            <span>{catalog.app.ovb.exportJsonButton}</span>
          </button>
        </div>
      </div>

      <output className="app__sr-only" aria-live="polite" data-testid="ovb-live-announcement">
        {ovbAnnouncement}
      </output>

      <OvbPhaseAccordion
        phases={ovbReport?.phases ?? []}
        receipts={ovbReport?.receipts ?? []}
        receiptCount={receiptCount}
        expandedPhases={expandedPhases}
        failedOnlyReceipts={failedOnlyReceipts}
        copiedKey={copiedKey}
        catalog={catalog}
        onTogglePhase={onTogglePhase}
        onToggleFailedOnly={setFailedOnlyReceipts}
        onCopy={onCopyValue}
      />
    </div>
  );

  return (
    <div className="ovb-app">
      <a className="ovb-skip-link" href="#ovb-main">
        {catalog.app.ovb.skipToMain}
      </a>

      {/* Top Navigation Bar */}
      <header className="ovb-topbar">
        <div className="ovb-topbar__inner">
          <div className="ovb-topbar__left">
            <div className="ovb-brand">
              <span className="ovb-brand__dot" aria-hidden="true" />
              <span className="ovb-brand__name">{catalog.shell.brand}</span>
            </div>
            <nav className="ovb-nav" aria-label={catalog.app.ovb.navAriaLabel}>
              <button
                type="button"
                className={`ovb-nav__item ${mode === 'ovb' ? 'ovb-nav__item--active' : ''}`}
                aria-current={mode === 'ovb' ? 'page' : undefined}
                data-testid="nav-tab-ovb"
                onClick={() => handleModeChange('ovb')}
              >
                {catalog.app.ovb.navVerifier}
              </button>
              <button
                type="button"
                className={`ovb-nav__item ${mode === 'tamper-lab' ? 'ovb-nav__item--active' : ''}`}
                aria-current={mode === 'tamper-lab' ? 'page' : undefined}
                data-testid="nav-tab-tamper-lab"
                onClick={() => handleModeChange('tamper-lab')}
              >
                {catalog.app.ovb.navTamperLab}
              </button>
              <button
                type="button"
                className={`ovb-nav__item ${mode === 'legacy-json' ? 'ovb-nav__item--active' : ''}`}
                aria-current={mode === 'legacy-json' ? 'page' : undefined}
                data-testid="toggle-legacy-mode"
                onClick={() => handleModeChange('legacy-json')}
              >
                {catalog.app.ovb.navLegacyJson}
              </button>
            </nav>
          </div>
          <div className="ovb-topbar__right">
            <div className={`ovb-shield${shieldTooltipDismissed ? ' ovb-shield--dismissed' : ''}`}>
              <IconButton
                variant="secondary"
                size="md"
                aria-label={catalog.app.ovb.topbarShieldTitle}
                aria-describedby={shieldTooltipId}
                title={catalog.app.ovb.topbarShieldTitle}
                data-testid="ovb-shield-status"
                onMouseLeave={() => setShieldTooltipDismissed(false)}
                onBlur={() => setShieldTooltipDismissed(false)}
                onKeyDown={(event) => {
                  if (event.key === 'Escape') {
                    setShieldTooltipDismissed(true);
                  }
                }}
              >
                <ShieldCheck size={18} strokeWidth={1.75} aria-hidden="true" />
              </IconButton>
              <span id={shieldTooltipId} role="tooltip" className="ovb-shield__tooltip">
                {catalog.app.ovb.topbarShieldTitle}
              </span>
            </div>
            <LocaleSelector />
            <ThemeToggle />
          </div>
        </div>
      </header>

      {/* Main Workspace */}
      <main id="ovb-main" tabIndex={-1} className="ovb-main">
        {/* Page Header */}
        <section className="ovb-header">
          <div className="ovb-header__row">
            <div className="ovb-header__titles">
              <h1 className="ovb-header__title">{catalog.app.ovb.title}</h1>
              <p className="ovb-header__subtitle">{catalog.app.ovb.subtitle}</p>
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
                  ? catalog.app.ovb.wasmReady
                  : wasm.kind === 'failed'
                    ? catalog.app.ovb.wasmFailed
                    : catalog.app.ovb.wasmLoading}
              </span>
              <span className="ovb-pill ovb-pill--brand">{catalog.app.ovb.pqcBadge}</span>
            </div>
          </div>
        </section>

        {wasm.kind === 'failed' && (
          <section className="ovb-card ovb-card--error" role="alert">
            <div className="ovb-card__header">
              <h2 className="ovb-card__title">{catalog.app.wasmFailedCard.title}</h2>
              <Button type="button" variant="secondary" onClick={onRetryWasm}>
                {catalog.app.wasmFailedCard.retryButton}
              </Button>
            </div>
            <p className="ovb-text-muted">{wasm.error.summary}</p>
            <p className="ovb-text-muted">{wasm.error.hint}</p>
          </section>
        )}

        {mode === 'ovb' ? (
          <>
            {/* Top Card: .ovb Drag-and-Drop Dropzone */}
            <section ref={ovbDropzoneCardRef} className="ovb-card">
              <div className="ovb-card__header">
                <h2 className="ovb-card__title">{catalog.app.ovb.bundleCardTitle}</h2>
                <span className="ovb-mono-muted">{catalog.app.ovb.bundleFormatTag}</span>
              </div>

              {isSampleBundle && (
                <div className="ovb-sample-banner" data-testid="ovb-sample-banner" role="status">
                  <div className="ovb-sample-banner__content">
                    <Info size={16} strokeWidth={1.75} aria-hidden="true" />
                    <span>{catalog.app.ovb.sampleNotice(bundleName)}</span>
                  </div>
                  <button
                    type="button"
                    className="ovb-sample-banner__btn"
                    data-testid="btn-upload-sample-banner"
                    onClick={() =>
                      ovbDropzoneCardRef.current
                        ?.querySelector<HTMLInputElement>('input[type="file"]')
                        ?.click()
                    }
                  >
                    {catalog.app.ovb.sampleUploadButton}
                  </button>
                </div>
              )}

              <div className="ovb-bundle-meta">
                <div className="ovb-bundle-meta__icon" aria-hidden="true">
                  <Package size={20} strokeWidth={1.75} />
                </div>
                <span className="ovb-mono-strong" data-testid="ovb-bundle-summary">
                  {bundleName} ({formatBundleSize(activeBundleBytes.length)} · {receiptCount}{' '}
                  {catalog.app.ovb.receiptsUnit})
                </span>
                {isSampleBundle && (
                  <span
                    className="ovb-pill ovb-pill--compact ovb-pill--sample"
                    data-testid="ovb-sample-badge"
                  >
                    {catalog.app.ovb.sampleBadge}
                  </span>
                )}
              </div>

              <FileDropzone
                accept=".ovb,.zip,application/zip"
                multiple={false}
                data-testid="ovb-dropzone"
                label={catalog.app.ovb.dropHint}
                buttonLabel={catalog.app.ovb.loadAnotherButton}
                invalid={ovbError !== null}
                onFilesSelected={onOvbFilesSelected}
              />

              <div className="ovb-bundle-actions">
                <button
                  type="button"
                  className="ovb-btn ovb-btn--primary ovb-btn--full"
                  data-testid="btn-reverify-ovb"
                  disabled={wasm.kind !== 'ready' || ovbVerifying}
                  onClick={onReverifyBundle}
                >
                  <RefreshCw size={16} strokeWidth={1.75} aria-hidden="true" />
                  <span>{catalog.app.ovb.reverifyButton}</span>
                </button>
              </div>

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
              {verificationResultCard}

              {/* Right Column: Cryptographic Metadata */}
              <aside className="ovb-grid__side">
                <OvbMetadataCard
                  metadata={ovbReport?.metadata ?? null}
                  copiedKey={copiedKey}
                  catalog={catalog}
                  formatBundleSize={formatBundleSize}
                  onCopy={onCopyValue}
                  onOpenTamperLab={() => handleModeChange('tamper-lab')}
                />
              </aside>
            </section>
          </>
        ) : mode === 'tamper-lab' ? (
          /* Dedicated Tamper Lab Mode (shares active bundle bytes in memory) */
          <>
            <input
              ref={tamperFileInputRef}
              type="file"
              accept=".ovb,.zip,application/zip"
              className="app__sr-only"
              data-testid="ovb-file-input"
              aria-label={catalog.app.ovb.loadAnotherButton}
              onChange={(event) => {
                const file = event.target.files?.[0];
                if (file) {
                  void loadOvbFile(file);
                }
                event.target.value = '';
              }}
            />

            <section className="ovb-card">
              <div className="ovb-dropzone__info ovb-tamper-strip">
                <div className="ovb-dropzone__info">
                  <div className="ovb-dropzone__icon" aria-hidden="true">
                    <Package size={20} strokeWidth={1.75} />
                  </div>
                  <div className="ovb-dropzone__meta">
                    <span className="ovb-card__eyebrow">
                      {catalog.app.ovb.tamperLabBundleSummaryLabel}
                    </span>
                    <div className="ovb-dropzone__summary-row">
                      <span className="ovb-mono-strong" data-testid="tamper-bundle-summary">
                        {bundleName} ({formatBundleSize(activeBundleBytes.length)} · {receiptCount}{' '}
                        {catalog.app.ovb.receiptsUnit})
                      </span>
                      {isSampleBundle && (
                        <span
                          className="ovb-pill ovb-pill--compact ovb-pill--sample"
                          data-testid="tamper-sample-badge"
                        >
                          {catalog.app.ovb.sampleBadge}
                        </span>
                      )}
                    </div>
                  </div>
                </div>
                <div className="ovb-dropzone__actions">
                  <button
                    type="button"
                    className="ovb-btn ovb-btn--secondary"
                    data-testid="btn-upload-ovb-tamper"
                    onClick={() => tamperFileInputRef.current?.click()}
                  >
                    <Upload size={16} strokeWidth={1.75} aria-hidden="true" />
                    <span>{catalog.app.ovb.loadAnotherButton}</span>
                  </button>
                </div>
              </div>
              {ovbError !== null && (
                <p className="ovb-error-banner" role="alert">
                  <AlertCircle size={16} strokeWidth={1.75} aria-hidden="true" />
                  <span>{ovbError}</span>
                </p>
              )}
            </section>

            <section className="ovb-grid">
              {/* Left Column: 10-Phase Verification Checklist */}
              {verificationResultCard}

              {/* Right Column: Tamper Controls + Cryptographic Metadata */}
              <aside className="ovb-grid__side">
                <div className="ovb-card" data-testid="tamper-lab-card">
                  <div className="ovb-card__header">
                    <h2 className="ovb-card__title">{catalog.app.ovb.tamperTitle}</h2>
                    <Bug
                      size={18}
                      strokeWidth={1.75}
                      className="ovb-icon-danger"
                      aria-hidden="true"
                    />
                  </div>

                  {ovbReport !== null && !hasReceipts ? (
                    <p
                      className="ovb-empty-notice"
                      data-testid="tamper-empty-receipts"
                      role="status"
                    >
                      {catalog.app.ovb.tamperEmptyReceipts}
                    </p>
                  ) : (
                    <>
                      <p className="ovb-text-muted" data-testid="tamper-description">
                        {catalog.app.ovb.tamperDescription(selectedReceiptNumber)}
                      </p>

                      <div className="ovb-select-field">
                        <label htmlFor={tamperReceiptSelectId} className="ovb-card__eyebrow">
                          {catalog.app.ovb.tamperReceiptSelectLabel}
                        </label>
                        <select
                          id={tamperReceiptSelectId}
                          className="ovb-select"
                          data-testid="tamper-receipt-select"
                          value={String(effectiveReceiptIndex)}
                          disabled={!hasReceipts || wasm.kind !== 'ready' || ovbVerifying}
                          onChange={(e) => setSelectedReceiptIndex(Number(e.target.value))}
                        >
                          {receipts.map((receipt, idx) => {
                            const num = String(receipt.index + 1).padStart(2, '0');
                            return (
                              <option key={`${receipt.path}-${receipt.index}`} value={String(idx)}>
                                {catalog.app.ovb.tamperReceiptLabel(num)} ·{' '}
                                {shortenReceiptDigest(receipt.blake3Hex)}
                              </option>
                            );
                          })}
                        </select>
                      </div>

                      {selectedReceipt && (
                        <div className="ovb-hash-preview">
                          <code
                            className={`ovb-mono-code ${
                              isSelectedReceiptTampered ? 'ovb-mono-code--danger' : ''
                            }`}
                            data-testid="tamper-hash-preview"
                          >
                            {catalog.app.ovb.tamperReceiptLabel(selectedReceiptNumber)} ·{' '}
                            {shortenReceiptDigest(selectedReceipt.blake3Hex)}
                            {isSelectedReceiptTampered
                              ? ` ${catalog.app.ovb.tamperByteAltered}`
                              : ''}
                          </code>
                          <span
                            className={`ovb-status-dot ${
                              isSelectedReceiptTampered
                                ? 'ovb-status-dot--error'
                                : 'ovb-status-dot--verified'
                            }`}
                            aria-hidden="true"
                          />
                        </div>
                      )}
                    </>
                  )}

                  <button
                    type="button"
                    className="ovb-btn ovb-btn--danger"
                    data-testid="btn-tamper-ovb"
                    disabled={wasm.kind !== 'ready' || ovbVerifying || !hasReceipts}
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
                  onCopy={onCopyValue}
                />
              </aside>
            </section>
          </>
        ) : (
          /* Secondary Mode: Legacy 4-stage JSON Attestation Verification */
          <section className="ovb-legacy">
            <div className="ovb-card">
              <div className="ovb-card__header">
                <h2 className="ovb-card__title">{catalog.app.attestationForm.title}</h2>
                <span className="ovb-mono-muted">{catalog.app.ovb.legacySubtitle}</span>
              </div>
              <form className="app-chamber__form" onSubmit={onLegacySubmit}>
                <FileDropzone
                  accept=".json,application/json"
                  multiple
                  label={catalog.app.attestationForm.dropzoneLabel}
                  description={catalog.app.attestationForm.dropzoneDescription}
                  buttonLabel={catalog.app.attestationForm.dropzoneButton}
                  invalid={intakeErrors.length > 0}
                  statusAnnouncement={intakeAnnouncement}
                  errorAnnouncement={intakeErrors.length > 0 ? intakeErrors.join(' ') : undefined}
                  onFilesSelected={onLegacyFilesSelected}
                />

                {attachedFiles.length > 0 && (
                  <ul
                    className="ovb-file-list"
                    aria-label={catalog.app.attestationForm.loadedFilesAriaLabel}
                  >
                    {attachedFiles.map((file) => (
                      <li key={file.id} className="ovb-file-list__item">
                        <span className="ovb-mono-code">
                          {file.name} ({formatFileSize(file.size)} · {roleLabel(file.role, catalog)}
                          )
                        </span>
                      </li>
                    ))}
                  </ul>
                )}

                <div className="app-form__field">
                  <label htmlFor={attestationInputId} className="ovb-text-muted">
                    {catalog.app.attestationForm.attestationLabel}
                  </label>
                  <Textarea
                    id={attestationInputId}
                    rows={5}
                    value={attestationJson}
                    onChange={(e) => setAttestationJson(e.target.value)}
                    placeholder={catalog.app.attestationForm.attestationPlaceholder}
                  />
                </div>

                <div className="app-form__field">
                  <label htmlFor={trustRootInputId} className="ovb-text-muted">
                    {catalog.app.attestationForm.trustRootLabel}
                  </label>
                  <Textarea
                    id={trustRootInputId}
                    rows={3}
                    value={trustRootJson}
                    onChange={(e) => setTrustRootJson(e.target.value)}
                    placeholder={catalog.app.attestationForm.trustRootPlaceholder}
                  />
                </div>

                <div className="app-chamber__footer-actions">
                  <Button type="submit" disabled={wasm.kind !== 'ready' || legacyVerifying}>
                    {catalog.app.attestationForm.submitButton}
                  </Button>
                  <Button
                    type="button"
                    variant="secondary"
                    disabled={wasm.kind !== 'ready' || legacyVerifying}
                    onClick={onLoadLegacySample}
                  >
                    {catalog.app.attestationForm.loadSampleButton}
                  </Button>
                  <Button
                    type="button"
                    variant="secondary"
                    disabled={wasm.kind !== 'ready' || legacyVerifying}
                    onClick={onTamperLegacySample}
                  >
                    {catalog.app.attestationForm.tamperDemoButton}
                  </Button>
                </div>
              </form>
            </div>

            {legacyFailure && (
              <div className="ovb-card ovb-card--error" role="alert">
                <h2 className="ovb-card__title">{catalog.app.verificationFailureCard.title}</h2>
                <p className="ovb-text-muted">{legacyFailure.summary}</p>
              </div>
            )}

            <p
              className="app__sr-only"
              role="status"
              aria-live="polite"
              aria-atomic="true"
              data-testid="legacy-verification-status"
            >
              {legacyStatusMessage}
            </p>

            {legacyReport && (
              <div className="ovb-card" data-testid="legacy-attestation-report">
                <div className="ovb-card__header ovb-card__header--bordered">
                  <h2 className="ovb-card__title">{catalog.app.reportCard.title}</h2>
                  <Badge status={legacyReport.ok ? 'verified' : 'error'}>
                    {legacyReport.ok
                      ? catalog.app.reportCard.verdicts.verified
                      : catalog.app.reportCard.verdicts.error}
                  </Badge>
                </div>
                <ol className="ovb-phases">
                  {legacyStages.map((stage) => {
                    const passed = legacyReport[stage.key];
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
                {legacyReport.error && <p className="ovb-phase__error">{legacyReport.error}</p>}
              </div>
            )}
          </section>
        )}
      </main>
    </div>
  );
}
