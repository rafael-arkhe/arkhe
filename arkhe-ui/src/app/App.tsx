import {
  Badge,
  Button,
  FileDropzone,
  LocaleSelector,
  Textarea,
  ThemeToggle,
  useLocale,
} from '@arkhe/ui';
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
  useMemo,
  useRef,
  useState,
} from 'react';

import type { MessageCatalog } from '../i18n/types';
import { type MappedError, mapVerificationError, mapWasmLoadError } from './error-mapper';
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
import { type PendingDropzoneTrustRoot, TrustRootSelector } from './TrustRootSelector';
import {
  createCustomProfile,
  DEFAULT_PRESET_ID,
  DEV_LOCAL_PRESET_ID,
  deleteCustomProfile,
  findProfileById,
  getBuiltInTrustRootPresets,
  getDefaultPreset,
  loadTrustRootStore,
  renameCustomProfile,
  saveTrustRootStore,
  suggestProfileNameFromFilename,
  type TrustRootProfile,
  updateCustomProfileJson,
} from './trust-root-store';
import {
  type AttestationReport,
  loadVerify,
  type OvbPhaseReport,
  type OvbVerificationReport,
  type TrustRootValidation,
  type VerifyApi,
} from './verify-adapter';

type VerifierMode = 'ovb' | 'legacy-json';

type WasmState =
  | { kind: 'loading' }
  | { kind: 'ready'; api: VerifyApi }
  | { kind: 'failed'; error: MappedError };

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

function phaseDisplayLabel(
  phase: OvbPhaseReport,
  receiptCount: number,
  catalog: MessageCatalog,
): string {
  if (phase.key === 'afir_receipts' && receiptCount > 0) {
    return catalog.app.ovb.phaseAfirReceipts(receiptCount);
  }
  return phase.label;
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
  const [originalBundleBytes, setOriginalBundleBytes] = useState<Uint8Array>(() =>
    getDemoOvbBytes(),
  );
  const [activeBundleBytes, setActiveBundleBytes] = useState<Uint8Array>(() => getDemoOvbBytes());
  const [isTampered, setIsTampered] = useState(false);
  const [ovbVerifying, setOvbVerifying] = useState(false);
  const [ovbReport, setOvbReport] = useState<OvbVerificationReport | null>(null);
  const [ovbError, setOvbError] = useState<string | null>(null);
  const [isDraggingOvb, setIsDraggingOvb] = useState(false);

  const ovbFileInputRef = useRef<HTMLInputElement | null>(null);
  const ovbVerifySeqRef = useRef(0);

  // --- Secondary workflow: Legacy 4-stage JSON Attestation ---
  const [initialTrustRootStore] = useState(() => loadTrustRootStore(undefined, catalog));
  const [customProfiles, setCustomProfiles] = useState<TrustRootProfile[]>(
    () => initialTrustRootStore.customProfiles,
  );
  const [activeProfileId, setActiveProfileId] = useState<string>(
    () => initialTrustRootStore.activeProfileId,
  );
  const [trustRootStorageNotice, setTrustRootStorageNotice] = useState<string | null>(
    () => initialTrustRootStore.notice,
  );
  const [attestationJson, setAttestationJson] = useState(VALID_SAMPLE_ATTESTATION_JSON);
  const [trustRootJson, setTrustRootJson] = useState<string>(() => {
    const active =
      findProfileById(
        initialTrustRootStore.customProfiles,
        initialTrustRootStore.activeProfileId,
        catalog,
      ) ?? getDefaultPreset(catalog);
    return active.trustRootJson;
  });
  const [trustRootValidation, setTrustRootValidation] = useState<TrustRootValidation | null>(null);
  const [validatingTrustRoot, setValidatingTrustRoot] = useState(false);
  const [pendingDropzoneTrustRoot, setPendingDropzoneTrustRoot] =
    useState<PendingDropzoneTrustRoot | null>(null);
  const [attachedFiles, setAttachedFiles] = useState<AttachedFileMeta[]>([]);
  const [intakeErrors, setIntakeErrors] = useState<string[]>([]);
  const [intakeAnnouncement, setIntakeAnnouncement] = useState('');
  const [legacyVerifying, setLegacyVerifying] = useState(false);
  const [legacyReport, setLegacyReport] = useState<AttestationReport | null>(null);
  const [legacyFailure, setLegacyFailure] = useState<MappedError | null>(null);

  const mountedRef = useRef(true);
  const legacySeqRef = useRef(0);
  const trustRootValidateSeqRef = useRef(0);
  const attestationInputId = useId();
  const trustRootInputId = useId();

  const builtInPresets = useMemo(() => getBuiltInTrustRootPresets(catalog), [catalog]);
  const activeTrustRootProfile = useMemo(
    () => findProfileById(customProfiles, activeProfileId, catalog) ?? builtInPresets[0],
    [customProfiles, activeProfileId, catalog, builtInPresets],
  );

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
        setOriginalBundleBytes(bytes);
        setActiveBundleBytes(bytes);
        setIsTampered(false);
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
    runOvbVerification(wasm.api, originalBundleBytes);
  }, [wasm, ovbVerifying, originalBundleBytes, runOvbVerification]);

  const onSimulateTamper = useCallback(() => {
    if (wasm.kind !== 'ready' || ovbVerifying) return;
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
          return;
        }
        setActiveBundleBytes(tamperedBytes);
        setIsTampered(true);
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
  }, [wasm, ovbVerifying, originalBundleBytes]);

  // Validate active trust root JSON via WASM whenever it changes
  useEffect(() => {
    if (wasm.kind !== 'ready') return;
    const seq = ++trustRootValidateSeqRef.current;
    setValidatingTrustRoot(true);
    void wasm.api.validateTrustRoot(trustRootJson).then(
      (result) => {
        if (!mountedRef.current || trustRootValidateSeqRef.current !== seq) return;
        setTrustRootValidation(result);
        setValidatingTrustRoot(false);
      },
      (error: unknown) => {
        if (!mountedRef.current || trustRootValidateSeqRef.current !== seq) return;
        setTrustRootValidation({
          ok: false,
          keyCount: 0,
          fingerprints: [],
          error: error instanceof Error ? error.message : String(error),
        });
        setValidatingTrustRoot(false);
      },
    );
  }, [wasm, trustRootJson]);

  const persistTrustRootState = useCallback(
    (nextProfiles: readonly TrustRootProfile[], nextActiveId: string) => {
      const result = saveTrustRootStore(
        { customProfiles: nextProfiles, activeProfileId: nextActiveId },
        undefined,
        catalogRef.current,
      );
      setTrustRootStorageNotice(result.notice);
    },
    [],
  );

  const onSelectTrustRootProfile = useCallback(
    (profileId: string) => {
      const target = findProfileById(customProfiles, profileId, catalogRef.current);
      if (!target) return;
      setActiveProfileId(target.id);
      setTrustRootJson(target.trustRootJson);
      setPendingDropzoneTrustRoot(null);
      persistTrustRootState(customProfiles, target.id);
    },
    [customProfiles, persistTrustRootState],
  );

  const onCreateTrustRootProfile = useCallback(
    (name: string, json: string) => {
      const created = createCustomProfile(name, json, undefined, catalogRef.current);
      const nextProfiles = [...customProfiles, created];
      setCustomProfiles(nextProfiles);
      setActiveProfileId(created.id);
      setTrustRootJson(created.trustRootJson);
      setPendingDropzoneTrustRoot(null);
      persistTrustRootState(nextProfiles, created.id);
    },
    [customProfiles, persistTrustRootState],
  );

  const onRenameTrustRootProfile = useCallback(
    (profileId: string, nextName: string) => {
      const nextProfiles = renameCustomProfile(customProfiles, profileId, nextName);
      setCustomProfiles(nextProfiles);
      persistTrustRootState(nextProfiles, activeProfileId);
    },
    [customProfiles, activeProfileId, persistTrustRootState],
  );

  const onUpdateTrustRootProfileJson = useCallback(
    (profileId: string, nextJson: string) => {
      const nextProfiles = updateCustomProfileJson(customProfiles, profileId, nextJson);
      setCustomProfiles(nextProfiles);
      persistTrustRootState(nextProfiles, activeProfileId);
    },
    [customProfiles, activeProfileId, persistTrustRootState],
  );

  const onDeleteTrustRootProfile = useCallback(
    (profileId: string) => {
      const nextProfiles = deleteCustomProfile(customProfiles, profileId);
      const fallback = getDefaultPreset(catalogRef.current);
      setCustomProfiles(nextProfiles);
      setActiveProfileId(DEFAULT_PRESET_ID);
      setTrustRootJson(fallback.trustRootJson);
      setPendingDropzoneTrustRoot(null);
      persistTrustRootState(nextProfiles, DEFAULT_PRESET_ID);
    },
    [customProfiles, persistTrustRootState],
  );

  const onSaveDropzoneProfile = useCallback(() => {
    if (!pendingDropzoneTrustRoot) return;
    onCreateTrustRootProfile(pendingDropzoneTrustRoot.suggestedName, pendingDropzoneTrustRoot.json);
  }, [pendingDropzoneTrustRoot, onCreateTrustRootProfile]);

  const onValidateImportJson = useMemo(
    () => (wasm.kind === 'ready' ? (json: string) => wasm.api.validateTrustRoot(json) : undefined),
    [wasm],
  );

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
        const trustRootFile = [...result.attached]
          .reverse()
          .find((item) => item.role === 'trust-root' || item.role === 'bundle');
        setPendingDropzoneTrustRoot({
          json: result.trustRootJson,
          suggestedName: suggestProfileNameFromFilename(trustRootFile?.name ?? '', activeCatalog),
        });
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
    setActiveProfileId(DEV_LOCAL_PRESET_ID);
    setTrustRootJson(VALID_SAMPLE_TRUST_ROOT_JSON);
    setPendingDropzoneTrustRoot(null);
    persistTrustRootState(customProfiles, DEV_LOCAL_PRESET_ID);
    if (wasm.kind === 'ready' && !legacyVerifying) {
      runLegacyVerification(wasm.api, VALID_SAMPLE_ATTESTATION_JSON, VALID_SAMPLE_TRUST_ROOT_JSON);
    }
  }, [wasm, legacyVerifying, customProfiles, persistTrustRootState, runLegacyVerification]);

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

  const targetReceipt =
    ovbReport?.receipts[TARGET_TAMPER_RECEIPT_INDEX] ?? ovbReport?.receipts[0] ?? null;
  const receiptCount = ovbReport?.metadata.receiptCount ?? 12;
  const targetReceiptNumber = String((targetReceipt?.index ?? 3) + 1).padStart(2, '0');

  return (
    <div className="ovb-app">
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
                onClick={() => setMode('ovb')}
              >
                {catalog.app.ovb.navVerifier}
              </button>
              <button
                type="button"
                className={`ovb-nav__item ${mode === 'legacy-json' ? 'ovb-nav__item--active' : ''}`}
                aria-current={mode === 'legacy-json' ? 'page' : undefined}
                onClick={() => setMode(mode === 'ovb' ? 'legacy-json' : 'ovb')}
              >
                {catalog.app.ovb.navSwitchMode}
              </button>
            </nav>
          </div>
          <div className="ovb-topbar__right">
            <span className="ovb-topbar__icon" title={catalog.app.ovb.topbarShieldTitle}>
              <ShieldCheck size={18} strokeWidth={1.75} aria-hidden="true" />
            </span>
            <LocaleSelector />
            <ThemeToggle />
          </div>
        </div>
      </header>

      {/* Main Workspace */}
      <main className="ovb-main">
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

          <div>
            <button
              type="button"
              className="ovb-mode-link"
              data-testid="toggle-legacy-mode"
              onClick={() => setMode(mode === 'ovb' ? 'legacy-json' : 'ovb')}
            >
              <ArrowLeftRight size={14} strokeWidth={1.75} aria-hidden="true" />
              <span>
                {mode === 'ovb' ? catalog.app.ovb.switchToLegacy : catalog.app.ovb.switchToOvb}
              </span>
            </button>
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
                  <button
                    type="button"
                    className="ovb-btn ovb-btn--secondary"
                    data-testid="btn-upload-ovb"
                    onClick={() => ovbFileInputRef.current?.click()}
                  >
                    <Upload size={16} strokeWidth={1.75} aria-hidden="true" />
                    <span>{catalog.app.ovb.loadAnotherButton}</span>
                  </button>
                  <input
                    ref={ovbFileInputRef}
                    type="file"
                    accept=".ovb,.zip,application/zip"
                    className="app__sr-only"
                    aria-label={catalog.app.ovb.loadAnotherButton}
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
                  <h2 className="ovb-card__title">{catalog.app.ovb.resultsTitle}</h2>
                  {ovbVerifying ? (
                    <span className="ovb-pill ovb-pill--pending">
                      {catalog.app.ovb.verifyingLabel}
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
                            {phaseDisplayLabel(phase, receiptCount, catalog)}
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
                    <Bug
                      size={18}
                      strokeWidth={1.75}
                      className="ovb-icon-danger"
                      aria-hidden="true"
                    />
                  </div>
                  <p className="ovb-text-muted">{catalog.app.ovb.tamperDescription}</p>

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

                <TrustRootSelector
                  builtInPresets={builtInPresets}
                  customProfiles={customProfiles}
                  activeProfile={activeTrustRootProfile}
                  trustRootJson={trustRootJson}
                  trustRootInputId={trustRootInputId}
                  validation={trustRootValidation}
                  validating={validatingTrustRoot}
                  storageNotice={trustRootStorageNotice}
                  pendingDropzoneProfile={pendingDropzoneTrustRoot}
                  onSelectProfile={onSelectTrustRootProfile}
                  onTrustRootJsonChange={(nextJson) => {
                    setTrustRootJson(nextJson);
                    setPendingDropzoneTrustRoot(null);
                  }}
                  onCreateProfile={onCreateTrustRootProfile}
                  onRenameProfile={onRenameTrustRootProfile}
                  onUpdateProfileJson={onUpdateTrustRootProfileJson}
                  onDeleteProfile={onDeleteTrustRootProfile}
                  onSaveDropzoneProfile={onSaveDropzoneProfile}
                  onValidateImportJson={onValidateImportJson}
                />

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
                <h3 className="ovb-card__title">{catalog.app.verificationFailureCard.title}</h3>
                <p className="ovb-text-muted">{legacyFailure.summary}</p>
              </div>
            )}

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
