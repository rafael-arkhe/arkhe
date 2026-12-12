import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  FileDropzone,
  IconButton,
  LocaleSelector,
  type MessageCatalog,
  StatusBadge,
  Textarea,
  ThemeToggle,
  useDocumentTitle,
  useLiveAnnouncer,
  useLocale,
} from '@arkhe/ui';
import {
  AlertCircle,
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  Package,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { type FormEvent, useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';

import type { MessageCatalog } from '../i18n/types';
import { type MappedError, mapVerificationError, mapWasmLoadError } from './error-mapper';
import { type GgufSessionModel, GgufWorkbenchView } from './GgufWorkbenchView';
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
import { TrustRootDrawer } from './TrustRootDrawer';
import { TrustRootProvider, useOptionalTrustRoots, useTrustRoots } from './TrustRootProvider';
import { DEV_LOCAL_PRESET_ID, suggestProfileNameFromFilename } from './trust-root-store';
import { UpdatesDrawer } from './UpdatesDrawer';
import { UPDATE_CHECK_TIMEOUT_MS, UpdatesPanel } from './UpdatesPanel';
import { useAppUpdater } from './useAppUpdater';
import {
  type AttestationReport,
  loadVerify,
  type OvbVerdictKind,
  type OvbVerificationReport,
  type VerifyApi,
} from './verify-adapter';

export { UPDATE_CHECK_TIMEOUT_MS };

type VerifierMode = 'ovb' | 'gguf' | 'tamper-lab' | 'legacy-json' | 'updates';

type WasmState =
  | { kind: 'loading' }
  | { kind: 'ready'; api: VerifyApi }
  | { kind: 'failed'; error: MappedError };

const MAX_UPLOAD_BYTES = 32 * 1024 * 1024;
const COPY_FEEDBACK_MS = 1600;
const SKELETON_PHASE_NUMBERS = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10] as const;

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

function formatOvbVerdictText(report: OvbVerificationReport, catalog: MessageCatalog): string {
  if (report.ok) {
    return catalog.app.ovb.verdictPassed(
      report.passedPhases,
      report.totalPhases,
      report.passedChecks,
      report.totalChecks,
    );
  }
  const failureKind = classifyOvbFailure(report);
  if (failureKind === 'invalid_format') {
    return catalog.app.ovb.verdictInvalidFormat(
      report.passedPhases,
      report.totalPhases,
      report.passedChecks,
      report.totalChecks,
    );
  }
  if (failureKind === 'policy_failure') {
    return catalog.app.ovb.verdictPolicyFailed(
      report.passedPhases,
      report.totalPhases,
      report.passedChecks,
      report.totalChecks,
    );
  }
  return catalog.app.ovb.verdictFailed(
    report.passedPhases,
    report.totalPhases,
    report.passedChecks,
    report.totalChecks,
  );
}

function formatOvbVerdictAnnouncement(
  report: OvbVerificationReport,
  catalog: MessageCatalog,
): string {
  return `${catalog.app.ovb.resultsTitle}: ${formatOvbVerdictText(report, catalog)}`;
}

function formatLegacyVerdictAnnouncement(
  report: AttestationReport,
  catalog: MessageCatalog,
): string {
  const verdictLabel = report.ok
    ? catalog.app.reportCard.verdicts.verified
    : catalog.app.reportCard.verdicts.error;
  const failedCount = [report.sha256, report.signature, report.inclusion, report.quorum].filter(
    (passed) => !passed,
  ).length;
  const detail =
    failedCount === 0
      ? catalog.app.reportCard.allStagesPassed
      : catalog.app.reportCard.stagesFailed(failedCount, 4);
  return `${catalog.app.reportCard.title}: ${verdictLabel}. ${detail}`;
}

export function App() {
  const existingTrustRoots = useOptionalTrustRoots();
  if (existingTrustRoots === null) {
    return (
      <TrustRootProvider>
        <AppWorkspace />
      </TrustRootProvider>
    );
  }
  return <AppWorkspace />;
}

function AppWorkspace() {
  const { catalog } = useLocale();
  const { announce, clear } = useLiveAnnouncer();
  const catalogRef = useRef(catalog);
  catalogRef.current = catalog;
  const { activeProfile, notice, selectProfile, createProfile } = useTrustRoots();

  const nativeGgufAvailable = nativeInspectionAvailable();
  const updatesAvailable = updaterRuntimeAvailable();

  const [mode, setMode] = useState<VerifierMode>('ovb');
  const effectiveMode: VerifierMode = mode === 'gguf' && !nativeGgufAvailable ? 'ovb' : mode;
  useDocumentTitle(
    effectiveMode === 'ovb' || effectiveMode === 'tamper-lab'
      ? 'ovb'
      : mode === 'gguf'
        ? (c) => `${c.app.workflows.gguf.title} — ${c.shell.brand}`
        : mode === 'updates'
          ? (c) => `${c.app.workflows.updates.title} — ${c.shell.brand}`
          : 'legacy',
  );
  const [wasm, setWasm] = useState<WasmState>({ kind: 'loading' });
  const [wasmAttempt, setWasmAttempt] = useState(0);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [updatesDrawerOpen, setUpdatesDrawerOpen] = useState(false);
  const [trustRootValidations, setTrustRootValidations] = useState<
    Record<string, TrustRootValidation>
  >({});
  const drawerTriggerRef = useRef<HTMLElement | null>(null);
  const updatesDrawerTriggerRef = useRef<HTMLElement | null>(null);
  const inFlightValidationsRef = useRef<Set<string>>(new Set());
  const updater = useAppUpdater();

  const openTrustRootDrawer = useCallback((trigger: HTMLElement | null) => {
    drawerTriggerRef.current = trigger;
    setUpdatesDrawerOpen(false);
    setDrawerOpen(true);
  }, []);

  const openUpdatesDrawer = useCallback((trigger: HTMLElement | null) => {
    updatesDrawerTriggerRef.current = trigger;
    setDrawerOpen(false);
    setUpdatesDrawerOpen(true);
  }, []);

  // --- GGUF Model Workbench (session-only in-memory history) ---
  const [ggufModels, setGgufModels] = useState<GgufSessionModel[]>([]);
  const [selectedGgufModelId, setSelectedGgufModelId] = useState<string | null>(null);

  const onAddOrUpdateGgufModel = useCallback((model: GgufSessionModel) => {
    setGgufModels((prev) => {
      const idx = prev.findIndex((item) => item.id === model.id);
      if (idx >= 0) {
        const next = [...prev];
        next[idx] = model;
        return next;
      }
      return [model, ...prev];
    });
  }, []);

  const openTrustRootDrawer = useCallback((trigger: HTMLElement | null) => {
    trustRootTriggerRef.current = trigger;
    setActiveDrawer('trust-roots');
  }, []);

  const openUpdatesDrawer = useCallback((trigger: HTMLElement | null) => {
    updatesTriggerRef.current = trigger;
    setActiveDrawer('updates');
  }, []);

  const closeDrawer = useCallback(() => {
    setActiveDrawer(null);
  }, []);

  // --- Primary workflow: Offline Verification Bundle (.ovb) ---
  const [bundleName, setBundleName] = useState<string | null>(null);
  const [originalBundleBytes, setOriginalBundleBytes] = useState<Uint8Array | null>(null);
  const [activeBundleBytes, setActiveBundleBytes] = useState<Uint8Array | null>(null);
  const [isSampleBundle, setIsSampleBundle] = useState(false);
  const [isTampered, setIsTampered] = useState(false);
  const [tamperedReceiptIndex, setTamperedReceiptIndex] = useState<number | null>(null);
  const [selectedTamperReceiptIndex, setSelectedTamperReceiptIndex] = useState(0);
  const [isTamperExpanded, setIsTamperExpanded] = useState(false);
  const [isDraggingOvb, setIsDraggingOvb] = useState(false);
  const [ovbVerifying, setOvbVerifying] = useState(false);
  const [ovbReport, setOvbReport] = useState<OvbVerificationReport | null>(null);
  const [ovbError, setOvbError] = useState<MappedError | null>(null);
  const [ovbDetailsOpen, setOvbDetailsOpen] = useState(false);
  const [expandedPhases, setExpandedPhases] = useState<ReadonlySet<number>>(() => new Set());
  const [failedOnlyReceipts, setFailedOnlyReceipts] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [ovbAnnouncement, setOvbAnnouncement] = useState('');
  const [shieldTooltipDismissed, setShieldTooltipDismissed] = useState(false);

  const ovbVerifySeqRef = useRef(0);
  const ovbFileInputRef = useRef<HTMLInputElement | null>(null);
  const tamperFileInputRef = useRef<HTMLInputElement | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const shieldTooltipId = useId();
  const tamperPanelId = useId();
  const tamperSelectId = useId();

  // --- Secondary workflow: Legacy 4-stage JSON Attestation ---
  const [attestationJson, setAttestationJson] = useState(VALID_SAMPLE_ATTESTATION_JSON);
  const [attachedFiles, setAttachedFiles] = useState<AttachedFileMeta[]>([]);
  const [intakeErrors, setIntakeErrors] = useState<string[]>([]);
  const [intakeAnnouncement, setIntakeAnnouncement] = useState('');
  const [legacyVerifying, setLegacyVerifying] = useState(false);
  const [legacyReport, setLegacyReport] = useState<AttestationReport | null>(null);
  const [legacyFailure, setLegacyFailure] = useState<MappedError | null>(null);

  const mountedRef = useRef(true);
  const legacySeqRef = useRef(0);
  const attestationInputId = useId();
  const ovbDetailsId = useId();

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
      activeApi?.dispose?.();
    };
  }, [wasmAttempt]);

  const runOvbVerification = useCallback(
    (api: VerifyApi, bytes: Uint8Array) => {
      const seq = ++ovbVerifySeqRef.current;
      setOvbVerifying(true);
      setOvbError(null);
      setOvbDetailsOpen(false);
      announce(catalogRef.current.app.ovb.verifyingLabel, 'polite');
      void api.verifyOvbBundle(bytes).then(
        (report) => {
          if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
          setOvbReport(report);
          setOvbVerifying(false);
          announce(formatOvbVerdictAnnouncement(report, catalogRef.current), 'polite');
        },
        (error: unknown) => {
          if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
          setOvbReport(null);
          setOvbError(mapVerificationError(error, catalogRef.current));
          setOvbDetailsOpen(false);
          setOvbVerifying(false);
          clear('polite');
        },
      );
    },
    [announce, clear],
  );

  // Verify a user-selected or sample bundle once WASM worker finishes loading
  useEffect(() => {
    if (
      wasm.kind === 'ready' &&
      activeBundleBytes !== null &&
      ovbReport === null &&
      !ovbVerifying &&
      ovbError === null
    ) {
      runOvbVerification(wasm.api, activeBundleBytes);
    }
  }, [wasm, activeBundleBytes, ovbReport, ovbVerifying, ovbError, runOvbVerification]);

  const onRetryWasm = useCallback(() => {
    if (wasm.kind === 'loading') return;
    setWasm({ kind: 'loading' });
    setWasmAttempt((n) => n + 1);
  }, [wasm.kind]);

  const onLoadSampleBundle = useCallback(() => {
    const demoBytes = getDemoOvbBytes();
    setBundleName(DEMO_OVB_FILENAME);
    setOriginalBundleBytes(demoBytes);
    setActiveBundleBytes(demoBytes);
    setIsSampleBundle(true);
    setIsTampered(false);
    setTamperedReceiptIndex(null);
    setSelectedTamperReceiptIndex(0);
    setIsTamperExpanded(false);
    setOvbReport(null);
    setOvbError(null);
    setOvbDetailsOpen(false);
    if (wasm.kind === 'ready') {
      runOvbVerification(wasm.api, demoBytes);
    }
  }, [wasm, runOvbVerification]);

  const loadOvbFile = useCallback(
    async (file: File) => {
      if (file.size === 0 || file.size > MAX_UPLOAD_BYTES) {
        const activeCatalog = catalogRef.current;
        setOvbError({
          category: 'verify-unknown',
          summary: activeCatalog.app.ovb.invalidFileError,
          hint: activeCatalog.errors.verification.unknown.hint,
          rawDetail: '',
        });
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
        setSelectedTamperReceiptIndex(0);
        setIsTamperExpanded(false);
        setOvbReport(null);
        setOvbError(null);
        if (wasm.kind === 'ready') {
          runOvbVerification(wasm.api, bytes);
        }
      } catch (error: unknown) {
        if (!mountedRef.current) return;
        setOvbError(mapVerificationError(error, catalogRef.current));
      }
    },
    [wasm, runOvbVerification],
  );

  const onOvbInputChange = useCallback(
    (event: ChangeEvent<HTMLInputElement>) => {
      const file = event.target.files?.[0];
      if (file) {
        void loadOvbFile(file);
      }
      event.target.value = '';
    },
    [loadOvbFile],
  );

  const onOvbDrop = useCallback(
    (event: DragEvent<HTMLElement>) => {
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
    if (wasm.kind !== 'ready' || ovbVerifying || !originalBundleBytes) return;
    setActiveBundleBytes(originalBundleBytes);
    setIsTampered(false);
    setTamperedReceiptIndex(null);
    runOvbVerification(wasm.api, originalBundleBytes);
  }, [wasm, ovbVerifying, originalBundleBytes, runOvbVerification]);

  const handleModeChange = useCallback(
    (nextMode: VerifierMode) => {
      if (nextMode === 'ovb' && isTampered && originalBundleBytes) {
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

  const openTrustRootDrawer = useCallback((trigger: HTMLElement | null) => {
    drawerTriggerRef.current = trigger;
    setDrawerOpen(true);
  }, []);

  const receipts = ovbReport?.receipts ?? [];
  const receiptCount = ovbReport?.metadata?.receiptCount ?? receipts.length;
  const hasReceipts = receipts.length > 0;
  const safeReceiptIndex = hasReceipts
    ? Math.min(Math.max(0, selectedTamperReceiptIndex), receipts.length - 1)
    : 0;
  const targetReceipt = hasReceipts ? receipts[safeReceiptIndex] : null;
  const targetReceiptNumber = targetReceipt
    ? String(targetReceipt.index + 1).padStart(2, '0')
    : '01';
  const isTargetReceiptTampered = isTampered && tamperedReceiptIndex === safeReceiptIndex;

  const onSimulateTamper = useCallback(() => {
    if (wasm.kind !== 'ready' || ovbVerifying || !originalBundleBytes || !hasReceipts) return;
    const receiptIdx = safeReceiptIndex;
    const seq = ++ovbVerifySeqRef.current;
    setOvbVerifying(true);
    setOvbError(null);
    setOvbDetailsOpen(false);
    announce(catalogRef.current.app.ovb.verifyingLabel, 'polite');
    void wasm.api
      .tamperOvbReceiptByte(originalBundleBytes, receiptIdx)
      .then((tamperedBytes) => {
        if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
        if (tamperedBytes.length === 0) {
          const activeCatalog = catalogRef.current;
          setOvbError({
            category: 'verify-unknown',
            summary: activeCatalog.app.ovb.tamperFailedError,
            hint: activeCatalog.errors.verification.unknown.hint,
            rawDetail: '',
          });
          setOvbDetailsOpen(false);
          setOvbVerifying(false);
          clear('polite');
          return;
        }
        setActiveBundleBytes(tamperedBytes);
        setIsTampered(true);
        setTamperedReceiptIndex(receiptIdx);
        return wasm.api.verifyOvbBundle(tamperedBytes).then((report) => {
          if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
          setOvbError(error instanceof Error ? error.message : String(error));
          setOvbVerifying(false);
          announce(formatOvbVerdictAnnouncement(report, catalogRef.current), 'polite');
        });
      })
      .catch((error: unknown) => {
        if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
        setOvbError(mapVerificationError(error, catalogRef.current));
        setOvbDetailsOpen(false);
        setOvbVerifying(false);
        clear('polite');
      });
  }, [wasm, ovbVerifying, hasReceipts, safeReceiptIndex, originalBundleBytes, announce, clear]);

  const ensureTrustRootValidated = useCallback(
    (rawTrustRootJson: string) => {
      if (wasm.kind !== 'ready') return;
      if (inFlightValidationsRef.current.has(rawTrustRootJson)) return;
      inFlightValidationsRef.current.add(rawTrustRootJson);
      void wasm.api.validateTrustRoot(rawTrustRootJson).then(
        (validation) => {
          if (!mountedRef.current) return;
          setTrustRootValidations((prev) => ({ ...prev, [rawTrustRootJson]: validation }));
        },
        (error: unknown) => {
          inFlightValidationsRef.current.delete(rawTrustRootJson);
          if (!mountedRef.current) return;
          setTrustRootValidations((prev) => ({
            ...prev,
            [rawTrustRootJson]: {
              ok: false,
              keyCount: 0,
              fingerprints: [],
              error: error instanceof Error ? error.message : String(error),
            },
          }));
        },
      );
    },
    [wasm],
  );

  useEffect(() => {
    if (wasm.kind !== 'ready') return;
    ensureTrustRootValidated(activeProfile.trustRootJson);
  }, [wasm, activeProfile.trustRootJson, ensureTrustRootValidated]);

  // --- Legacy JSON attestation handlers ---
  const runLegacyVerification = useCallback(
    (api: VerifyApi, nextAttestation: string, nextTrustRoot: string) => {
      const seq = ++legacySeqRef.current;
      setLegacyVerifying(true);
      announce(catalogRef.current.app.attestationForm.verifyingHint, 'polite');
      void api.verifyAttestation(nextAttestation, nextTrustRoot).then(
        (report) => {
          if (!mountedRef.current || legacySeqRef.current !== seq) return;
          setLegacyReport(report);
          setLegacyFailure(null);
          setLegacyVerifying(false);
          announce(formatLegacyVerdictAnnouncement(report, catalogRef.current), 'polite');
        },
        (error: unknown) => {
          if (!mountedRef.current || legacySeqRef.current !== seq) return;
          setLegacyReport(null);
          setLegacyFailure(mapVerificationError(error, catalogRef.current));
          setLegacyVerifying(false);
          clear('polite');
        },
      );
    },
    [announce, clear],
  );

  const onLegacyFilesSelected = useCallback(
    (files: File[]) => {
      const activeCatalog = catalogRef.current;
      void parseIntakeFiles(files, activeCatalog).then((result) => {
        if (!mountedRef.current) return;
        if (result.attestationJson !== undefined) {
          setAttestationJson(result.attestationJson);
        }
        if (result.trustRootJson !== undefined) {
          const trustRootFile = result.attached.find(
            (item) => item.role === 'trust-root' || item.role === 'bundle',
          );
          const profileName = trustRootFile
            ? suggestProfileNameFromFilename(trustRootFile.name, activeCatalog)
            : activeCatalog.trustRoots.defaultImportedName;
          createProfile(profileName, result.trustRootJson, undefined, true);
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
    },
    [createProfile],
  );

  const onRemoveAttachedFile = useCallback((file: AttachedFileMeta) => {
    setAttachedFiles((prev) => prev.filter((item) => item.id !== file.id));
    setIntakeAnnouncement(
      catalogRef.current.app.attestationForm.fileRemovedAnnouncement(file.name),
    );
  }, []);

  const onLegacySubmit = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (wasm.kind !== 'ready' || legacyVerifying) return;
      runLegacyVerification(wasm.api, attestationJson, activeProfile.trustRootJson);
    },
    [wasm, legacyVerifying, attestationJson, activeProfile.trustRootJson, runLegacyVerification],
  );

  const onLoadLegacySample = useCallback(() => {
    setAttestationJson(VALID_SAMPLE_ATTESTATION_JSON);
    selectProfile(DEV_LOCAL_PRESET_ID);
    if (wasm.kind === 'ready' && !legacyVerifying) {
      runLegacyVerification(wasm.api, VALID_SAMPLE_ATTESTATION_JSON, VALID_SAMPLE_TRUST_ROOT_JSON);
    }
  }, [wasm, legacyVerifying, selectProfile, runLegacyVerification]);

  const onTamperLegacySample = useCallback(() => {
    if (wasm.kind !== 'ready' || legacyVerifying) return;
    const base =
      attestationJson.trim() !== '' && canTamperAttestationJson(attestationJson)
        ? attestationJson
        : VALID_SAMPLE_ATTESTATION_JSON;
    const tampered = tamperAttestationJson(base);
    setAttestationJson(tampered);
    runLegacyVerification(wasm.api, tampered, activeProfile.trustRootJson);
  }, [wasm, legacyVerifying, attestationJson, activeProfile.trustRootJson, runLegacyVerification]);

  const activeValidation = trustRootValidations[activeProfile.trustRootJson];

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
    const { filename } = downloadOvbReportJson(ovbReport, bundleName ?? DEMO_OVB_FILENAME);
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

  const ovbFailureKind = ovbReport ? classifyOvbFailure(ovbReport) : null;

  const ovbErrorBanner =
    ovbError !== null ? (
      <div className="ovb-error-banner" role="alert" data-testid="ovb-error-banner">
        <AlertCircle
          size={18}
          strokeWidth={1.75}
          className="ovb-error-banner__icon"
          aria-hidden="true"
        />
        <div className="ovb-error-banner__body">
          <p className="ovb-error-banner__summary">{ovbError.summary}</p>
          <p className="ovb-error-banner__hint">{ovbError.hint}</p>
          {ovbError.rawDetail.trim() !== '' && (
            <div className="ovb-error-banner__disclosure">
              <button
                type="button"
                className="ovb-error-banner__toggle"
                data-testid="ovb-error-details-toggle"
                aria-expanded={ovbDetailsOpen}
                aria-controls={ovbDetailsId}
                onClick={() => setOvbDetailsOpen((open) => !open)}
              >
                <span>{catalog.app.technicalDetails.toggleLabel}</span>
                {ovbDetailsOpen ? (
                  <ChevronUp size={14} strokeWidth={2} aria-hidden="true" />
                ) : (
                  <ChevronDown size={14} strokeWidth={2} aria-hidden="true" />
                )}
              </button>
              <pre
                id={ovbDetailsId}
                className="ovb-error-banner__detail"
                data-testid="ovb-error-details-panel"
                hidden={!ovbDetailsOpen}
              >
                <code>{ovbError.rawDetail}</code>
              </pre>
            </div>
          )}
        </div>
      </div>
    ) : null;

  const isChecklistLoading =
    activeBundleBytes !== null &&
    ovbReport === null &&
    ovbError === null &&
    (wasm.kind === 'loading' || ovbVerifying);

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
                data-verdict={ovbReport.ok ? 'verified' : (ovbFailureKind ?? 'tampering')}
              >
                {ovbReport.ok ? (
                  <CheckCircle2 size={14} strokeWidth={2} aria-hidden="true" />
                ) : (
                  <AlertCircle size={14} strokeWidth={2} aria-hidden="true" />
                )}
                <span>{formatOvbVerdictText(ovbReport, catalog)}</span>
              </span>
            ) : ovbError ? (
              <span className="ovb-pill ovb-pill--error" data-testid="ovb-verification-failed">
                <AlertCircle size={14} strokeWidth={2} aria-hidden="true" />
                <span>{catalog.app.ovb.verificationFailedBadge}</span>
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

      {isChecklistLoading ? (
        <ol className="ovb-phases" data-testid="ovb-phases-list" aria-busy="true">
          {SKELETON_PHASE_NUMBERS.map((phaseNumber) => (
            <li
              key={`skeleton-${phaseNumber}`}
              className="ovb-phase ovb-phase--skeleton"
              data-testid={`ovb-phase-skeleton-${phaseNumber}`}
            >
              <div className="ovb-phase__row">
                <span className="ovb-skeleton-bar ovb-skeleton-bar--label" aria-hidden="true" />
                <span className="ovb-skeleton-bar ovb-skeleton-bar--status" aria-hidden="true" />
              </div>
            </li>
          ))}
        </ol>
      ) : ovbReport === null && ovbError !== null ? (
        <div className="ovb-phases-recovery" data-testid="ovb-phases-recovery">
          <p className="ovb-mono-strong">{catalog.app.ovb.checklistUnavailableTitle}</p>
          <p className="ovb-text-muted">{catalog.app.ovb.checklistUnavailableDescription}</p>
          <button
            type="button"
            className="ovb-btn ovb-btn--secondary"
            data-testid="btn-retry-ovb"
            disabled={wasm.kind !== 'ready' || ovbVerifying || !originalBundleBytes}
            onClick={onReverifyBundle}
          >
            <RefreshCw size={15} strokeWidth={1.75} aria-hidden="true" />
            <span>{catalog.app.ovb.reverifyButton}</span>
          </button>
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
          onTogglePhase={onTogglePhase}
          onToggleFailedOnly={setFailedOnlyReceipts}
          onCopy={onCopyValue}
        />
      )}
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
                className={`ovb-nav__item ${effectiveMode === 'ovb' ? 'ovb-nav__item--active' : ''}`}
                aria-current={effectiveMode === 'ovb' ? 'page' : undefined}
                data-testid="nav-tab-ovb"
                onClick={() => handleModeChange('ovb')}
              >
                {catalog.app.ovb.navVerifier}
              </button>
              <button
                type="button"
                className={`ovb-nav__item ${mode === 'gguf' ? 'ovb-nav__item--active' : ''}`}
                aria-current={mode === 'gguf' ? 'page' : undefined}
                data-testid="nav-tab-gguf"
                onClick={() => handleModeChange('gguf')}
              >
                {catalog.app.ovb.navGgufModel}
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
                className={`ovb-nav__item ${effectiveMode === 'legacy-json' ? 'ovb-nav__item--active' : ''}`}
                aria-current={effectiveMode === 'legacy-json' ? 'page' : undefined}
                data-testid="toggle-legacy-mode"
                onClick={() => handleModeChange('legacy-json')}
              >
                {catalog.app.ovb.navLegacyJson}
              </button>
              {nativeGgufAvailable && (
                <button
                  type="button"
                  className={`ovb-nav__item ${effectiveMode === 'gguf' ? 'ovb-nav__item--active' : ''}`}
                  aria-current={effectiveMode === 'gguf' ? 'page' : undefined}
                  data-testid="nav-gguf"
                  onClick={() => handleModeChange('gguf')}
                >
                  {catalog.app.workflows.gguf.navLabel}
                </button>
              )}
            </nav>
          </div>
          <div className="ovb-topbar__right">
            <button
              type="button"
              className={`ovb-update-pill ${updater.hasUpdateAvailable ? 'ovb-update-pill--available' : ''}`}
              data-testid="updates-topbar-trigger"
              aria-haspopup="dialog"
              aria-expanded={updatesDrawerOpen}
              aria-label={catalog.app.updatesDrawer.topbarAriaLabel(
                updater.currentVersion,
                updater.hasUpdateAvailable,
              )}
              onClick={(event) => openUpdatesDrawer(event.currentTarget)}
            >
              {updater.hasUpdateAvailable && (
                <span
                  className="ovb-update-pill__dot"
                  data-testid="updates-topbar-indicator"
                  aria-hidden="true"
                />
              )}
              <span className="ovb-update-pill__text">
                {updater.hasUpdateAvailable
                  ? catalog.app.updatesDrawer.topbarAvailableLabel(updater.currentVersion)
                  : catalog.app.updatesDrawer.topbarLabel(updater.currentVersion)}
              </span>
            </button>
            <button
              type="button"
              className="ovb-trust-pill"
              data-testid="trust-root-topbar-trigger"
              aria-haspopup="dialog"
              aria-expanded={activeDrawer === 'trust-roots'}
              aria-label={catalog.trustRoots.topbar.pillAriaLabel(activeProfile.name)}
              onClick={(event) => openTrustRootDrawer(event.currentTarget)}
            >
              <ShieldCheck
                size={16}
                strokeWidth={1.75}
                className="ovb-trust-pill__icon"
                aria-hidden="true"
              />
              <span className="ovb-trust-pill__text">
                {catalog.trustRoots.topbar.pillLabel(activeProfile.name)}
              </span>
            </button>
            {updatesAvailable && (
              <button
                type="button"
                className={`ovb-utility-btn ${activeDrawer === 'updates' ? 'ovb-utility-btn--active' : ''}`}
                data-testid="updates-topbar-trigger"
                aria-haspopup="dialog"
                aria-expanded={activeDrawer === 'updates'}
                aria-label={catalog.app.updatesCard.topbarTriggerAriaLabel}
                onClick={(event) => openUpdatesDrawer(event.currentTarget)}
              >
                <RefreshCw size={15} strokeWidth={1.75} aria-hidden="true" />
                <span>{catalog.app.workflows.updates.navLabel}</span>
              </button>
            )}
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
              <h1 className="ovb-header__title">
                {mode === 'updates' ? catalog.app.workflows.updates.title : catalog.app.ovb.title}
              </h1>
              <p className="ovb-header__subtitle">
                {mode === 'updates' ? catalog.app.workflows.updates.lede : catalog.app.ovb.subtitle}
              </p>
            </div>
            <div className="ovb-header__badges" role="status" aria-live="polite">
              <StatusBadge
                status={
                  wasm.kind === 'ready' ? 'verified' : wasm.kind === 'failed' ? 'error' : 'pending'
                }
                data-testid="wasm-status-badge"
              >
                {wasm.kind === 'ready'
                  ? catalog.app.ovb.wasmReady
                  : wasm.kind === 'failed'
                    ? catalog.app.ovb.wasmFailed
                    : catalog.app.ovb.wasmLoading}
              </StatusBadge>
              <Badge status="pending" className="ovb-badge--brand">
                {catalog.app.ovb.pqcBadge}
              </Badge>
            </div>
          </div>
        </section>

        {wasm.kind === 'failed' && (
          <Card padding="lg" className="ovb-panel ovb-panel--error" role="alert">
            <CardHeader className="ovb-panel__header">
              <CardTitle as="h2">{catalog.app.wasmFailedCard.title}</CardTitle>
              <Button type="button" variant="secondary" onClick={onRetryWasm}>
                {catalog.app.wasmFailedCard.retryButton}
              </Button>
            </CardHeader>
            <CardContent className="ovb-panel__stack">
              <p className="ovb-text-muted">{wasm.error.summary}</p>
              <p className="ovb-text-muted">{wasm.error.hint}</p>
            </CardContent>
          </Card>
        )}

        {effectiveMode === 'ovb' ? (
          <>
            {/* Top Card: Empty-First .ovb Drag-and-Drop Dropzone */}
            <Card padding="lg" className="ovb-panel">
              <CardHeader className="ovb-panel__header">
                <CardTitle as="h2">{catalog.app.ovb.bundleCardTitle}</CardTitle>
                <span className="ovb-mono-muted">{catalog.app.ovb.bundleFormatTag}</span>
              </CardHeader>
              <CardContent>
                {isSampleBundle && (
                  <div className="ovb-sample-banner" data-testid="ovb-sample-banner" role="status">
                    <div className="ovb-sample-banner__content">
                      <Info size={16} strokeWidth={1.75} aria-hidden="true" />
                      <span>{catalog.app.ovb.sampleNotice(bundleName)}</span>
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
                      <span>{ovbError.summary}</span>
                    </p>
                  )}
                </CardContent>
              </Card>
            </section>

            {/* Two-Column Results Area (8/4 Split) — rendered only once a bundle is loaded */}
            {activeBundleBytes !== null && (
              <section className="ovb-grid" data-testid="ovb-results-grid">
                {/* Left Column: 10-Phase Verification Checklist */}
                {verificationResultCard}

                {/* Right Column: Cryptographic Metadata (top) + Collapsible Tamper Test (below) */}
                <aside className="ovb-grid__side" data-testid="ovb-side-column">
                  <div data-testid="ovb-metadata-card">
                    <OvbMetadataCard
                      metadata={ovbReport?.metadata ?? null}
                      copiedKey={copiedKey}
                      catalog={catalog}
                      formatBundleSize={formatBundleSize}
                      onCopy={onCopyValue}
                    />
                  </div>

                  {/* Collapsible Tamper Test Disclosure Card */}
                  <div className="ovb-card ovb-disclosure-card" data-testid="ovb-tamper-card">
                    <button
                      type="button"
                      className="ovb-disclosure__trigger"
                      aria-expanded={isTamperExpanded}
                      aria-controls={tamperPanelId}
                      data-testid="tamper-disclosure-toggle"
                      onClick={() => setIsTamperExpanded((prev) => !prev)}
                    >
                      <span className="ovb-disclosure__titles">
                        <span className="ovb-card__title">{catalog.app.ovb.tamperTitle}</span>
                        <span className="ovb-text-muted">
                          {isTamperExpanded
                            ? catalog.app.ovb.tamperExpandedHint
                            : catalog.app.ovb.tamperCollapsedHint}
                        </span>
                      </span>
                      <ChevronDown
                        size={18}
                        strokeWidth={1.75}
                        className={`ovb-disclosure__chevron ${
                          isTamperExpanded ? 'ovb-disclosure__chevron--open' : ''
                        }`}
                        aria-hidden="true"
                      />
                    </button>

            {mode === 'ovb' ? (
              <>
                {/* Top Card: Empty-First .ovb Drag-and-Drop Dropzone */}
                <Card padding="lg" className="ovb-panel">
                  <CardHeader className="ovb-panel__header">
                    <CardTitle as="h2">{catalog.app.ovb.bundleCardTitle}</CardTitle>
                    <span className="ovb-mono-muted">{catalog.app.ovb.bundleFormatTag}</span>
                  </CardHeader>
                  <CardContent className="ovb-panel__stack">
                    <section
                      aria-label={
                        activeBundleBytes === null
                          ? catalog.app.ovb.emptyTitle
                          : catalog.app.ovb.dropHint
                      }
                      className={`ovb-dropzone ${activeBundleBytes === null ? 'ovb-dropzone--empty' : ''} ${isDraggingOvb ? 'ovb-dropzone--dragging' : ''}`}
                      data-testid="ovb-dropzone"
                      onDragOver={(e) => {
                        e.preventDefault();
                        setIsDraggingOvb(true);
                      }}
                      onDragLeave={() => setIsDraggingOvb(false)}
                      onDrop={onOvbDrop}
                    >
                      {activeBundleBytes === null ? (
                        <>
                          <div className="ovb-dropzone__info">
                            <div className="ovb-dropzone__icon" aria-hidden="true">
                              <Upload size={20} strokeWidth={1.75} />
                            </div>
                            <div className="ovb-dropzone__meta">
                              <span className="ovb-mono-strong" data-testid="ovb-empty-title">
                                {catalog.app.ovb.emptyTitle}
                              </span>
                              <span className="ovb-text-muted">{catalog.app.ovb.emptyHint}</span>
                            </div>
                          </div>

                          <div className="ovb-dropzone__actions">
                            <button
                              type="button"
                              className="ovb-btn ovb-btn--primary"
                              data-testid="btn-upload-ovb"
                              onClick={() => ovbFileInputRef.current?.click()}
                            >
                              <Upload size={16} strokeWidth={1.75} aria-hidden="true" />
                              <span>{catalog.app.ovb.selectBundleButton}</span>
                            </button>
                            <button
                              type="button"
                              className="ovb-btn ovb-btn--secondary"
                              data-testid="btn-try-sample-ovb"
                              disabled={ovbVerifying}
                              onClick={onLoadSampleBundle}
                            >
                              <Package size={16} strokeWidth={1.75} aria-hidden="true" />
                              <span>{catalog.app.ovb.trySampleButton}</span>
                            </button>
                          </div>
                        </>
                      ) : (
                        <>
                          <div className="ovb-dropzone__info">
                            <div className="ovb-dropzone__icon" aria-hidden="true">
                              <Package size={20} strokeWidth={1.75} />
                            </div>
                            <div className="ovb-dropzone__meta">
                              <div className="ovb-dropzone__summary-row">
                                <span className="ovb-mono-strong" data-testid="ovb-bundle-summary">
                                  {bundleName} ({formatBundleSize(activeBundleBytes.length)}
                                  {ovbReport !== null
                                    ? ` · ${receiptCount} ${catalog.app.ovb.receiptsUnit}`
                                    : ''}
                                  )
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
                          </div>
                        </>
                      )}

                      <input
                        ref={ovbFileInputRef}
                        type="file"
                        accept=".ovb,.zip,application/zip"
                        className="app__sr-only"
                        data-testid="ovb-file-input"
                        aria-label={
                          activeBundleBytes === null
                            ? catalog.app.ovb.selectBundleButton
                            : catalog.app.ovb.loadAnotherButton
                        }
                        onChange={onOvbInputChange}
                      />
                    </section>

                    {ovbErrorBanner}
                  </CardContent>
                </Card>

                {/* Two-Column Results Area (8/4 Split) — rendered only once a bundle is loaded */}
                {activeBundleBytes !== null && (
                  <section className="ovb-grid" data-testid="ovb-results-grid">
                    {/* Left Column: 10-Phase Verification Checklist */}
                    {verificationResultCard}

                    {/* Right Column: Cryptographic Metadata (top) + Collapsible Tamper Test (below) */}
                    <aside className="ovb-grid__side" data-testid="ovb-side-column">
                      <div data-testid="ovb-metadata-card">
                        <OvbMetadataCard
                          metadata={ovbReport?.metadata ?? null}
                          copiedKey={copiedKey}
                          catalog={catalog}
                          formatBundleSize={formatBundleSize}
                          onCopy={onCopyValue}
                        />
                      </div>

                      {/* Collapsible Tamper Test Disclosure Card */}
                      <div className="ovb-card ovb-disclosure-card" data-testid="ovb-tamper-card">
                        <button
                          type="button"
                          className="ovb-disclosure__trigger"
                          aria-expanded={isTamperExpanded}
                          aria-controls={tamperPanelId}
                          data-testid="tamper-disclosure-toggle"
                          onClick={() => setIsTamperExpanded((prev) => !prev)}
                        >
                          <span className="ovb-disclosure__titles">
                            <span className="ovb-card__title">{catalog.app.ovb.tamperTitle}</span>
                            <span className="ovb-text-muted">
                              {isTamperExpanded
                                ? catalog.app.ovb.tamperExpandedHint
                                : catalog.app.ovb.tamperCollapsedHint}
                            </span>
                          </span>
                          <ChevronDown
                            size={18}
                            strokeWidth={1.75}
                            className={`ovb-disclosure__chevron ${
                              isTamperExpanded ? 'ovb-disclosure__chevron--open' : ''
                            }`}
                            aria-hidden="true"
                          />
                        </button>

                        <div
                          id={tamperPanelId}
                          className="ovb-disclosure__panel"
                          hidden={!isTamperExpanded}
                          data-testid="tamper-disclosure-panel"
                        >
                          {hasReceipts ? (
                            <>
                              <p className="ovb-text-muted" data-testid="tamper-description">
                                {catalog.app.ovb.tamperDescription(targetReceiptNumber)}
                              </p>

                              <div className="ovb-field">
                                <label htmlFor={tamperSelectId} className="ovb-field__label">
                                  {catalog.app.ovb.tamperReceiptSelectLabel}
                                </label>
                                <select
                                  id={tamperSelectId}
                                  className="ovb-select"
                                  data-testid="tamper-receipt-select"
                                  value={String(safeReceiptIndex)}
                                  disabled={ovbVerifying}
                                  onChange={(event) => {
                                    const nextIndex = Number.parseInt(event.target.value, 10);
                                    if (!Number.isNaN(nextIndex)) {
                                      setSelectedTamperReceiptIndex(nextIndex);
                                    }
                                  }}
                                >
                                  {receipts.map((receipt, idx) => {
                                    const num = String(receipt.index + 1).padStart(2, '0');
                                    return (
                                      <option key={receipt.path || idx} value={String(idx)}>
                                        {catalog.app.ovb.tamperReceiptLabel(num)} · {receipt.path}
                                      </option>
                                    );
                                  })}
                                </select>
                              </div>

                              <div className="ovb-hash-preview">
                                <code
                                  className={`ovb-mono-code ${
                                    isTargetReceiptTampered ? 'ovb-mono-code--danger' : ''
                                  }`}
                                  data-testid="tamper-hash-preview"
                                >
                                  {catalog.app.ovb.tamperReceiptLabel(targetReceiptNumber)} ·{' '}
                                  {shortenReceiptDigest(targetReceipt?.blake3Hex ?? null)}
                                  {isTargetReceiptTampered
                                    ? ` ${catalog.app.ovb.tamperByteAltered}`
                                    : ''}
                                </code>
                                <span
                                  className={`ovb-status-dot ${
                                    isTargetReceiptTampered
                                      ? 'ovb-status-dot--error'
                                      : 'ovb-status-dot--verified'
                                  }`}
                                  aria-hidden="true"
                                />
                              </div>
                            </>
                          ) : ovbReport !== null && !ovbVerifying ? (
                            <p className="ovb-notice" data-testid="tamper-empty-notice">
                              {catalog.app.ovb.tamperNoReceiptsNotice}
                            </p>
                          ) : null}

                          <div className="ovb-disclosure__actions">
                            <button
                              type="button"
                              className="ovb-btn ovb-btn--outline-subtle"
                              data-testid="btn-tamper-ovb"
                              disabled={wasm.kind !== 'ready' || ovbVerifying || !hasReceipts}
                              onClick={onSimulateTamper}
                            >
                              <AlertTriangle size={15} strokeWidth={1.75} aria-hidden="true" />
                              <span>{catalog.app.ovb.tamperButton}</span>
                            </button>

                            {isTampered && (
                              <button
                                type="button"
                                className="ovb-btn ovb-btn--secondary"
                                data-testid="btn-restore-ovb"
                                disabled={wasm.kind !== 'ready' || ovbVerifying}
                                onClick={onReverifyBundle}
                              >
                                <RotateCcw size={15} strokeWidth={1.75} aria-hidden="true" />
                                <span>{catalog.app.ovb.restoreButton}</span>
                              </button>
                            )}
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
                </aside>
              </section>
            )}
          </>
        ) : mode === 'gguf' ? (
          <GgufWorkbenchView
            models={ggufModels}
            selectedModelId={selectedGgufModelId}
            onAddOrUpdateModel={onAddOrUpdateGgufModel}
            onSelectModel={setSelectedGgufModelId}
            defaultTrustRootJson={trustRootJson}
          />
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
              onChange={onOvbInputChange}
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
                    {activeBundleBytes !== null ? (
                      <div className="ovb-dropzone__summary-row">
                        <span className="ovb-mono-strong" data-testid="tamper-bundle-summary">
                          {bundleName} ({formatBundleSize(activeBundleBytes.length)}
                          {ovbReport !== null
                            ? ` · ${receiptCount} ${catalog.app.ovb.receiptsUnit}`
                            : ''}
                          )
                        </span>
                        {activeBundleBytes !== null ? (
                          <div className="ovb-dropzone__summary-row">
                            <span className="ovb-mono-strong" data-testid="tamper-bundle-summary">
                              {bundleName} ({formatBundleSize(activeBundleBytes.length)}
                              {ovbReport !== null
                                ? ` · ${receiptCount} ${catalog.app.ovb.receiptsUnit}`
                                : ''}
                              )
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
                        ) : (
                          <span className="ovb-text-muted">{catalog.app.ovb.emptyHint}</span>
                        )}
                      </div>
                    ) : (
                      <span className="ovb-text-muted">{catalog.app.ovb.emptyHint}</span>
                    )}
                  </div>
                </div>
                <div className="ovb-dropzone__actions">
                  {activeBundleBytes === null && (
                    <button
                      type="button"
                      className="ovb-btn ovb-btn--primary"
                      data-testid="btn-try-sample-ovb"
                      disabled={ovbVerifying}
                      onClick={onLoadSampleBundle}
                    >
                      <Package size={16} strokeWidth={1.75} aria-hidden="true" />
                      <span>{catalog.app.ovb.trySampleButton}</span>
                    </button>
                  )}
                  <button
                    type="button"
                    className="ovb-btn ovb-btn--secondary"
                    data-testid="btn-upload-ovb-tamper"
                    onClick={() => tamperFileInputRef.current?.click()}
                  >
                    <Upload size={16} strokeWidth={1.75} aria-hidden="true" />
                    <span>
                      {activeBundleBytes === null
                        ? catalog.app.ovb.selectBundleButton
                        : catalog.app.ovb.loadAnotherButton}
                    </span>
                  </button>
                </div>
              </div>
              {ovbErrorBanner}
            </section>

            <section className="ovb-grid">
              {verificationResultCard}

            <section className="ovb-grid">
              {/* Left Column: 10-Phase Verification Checklist */}
              {verificationResultCard}

              {/* Right Column: Tamper Controls + Cryptographic Metadata */}
              <aside className="ovb-grid__side">
                <Card padding="lg" className="ovb-panel" data-testid="tamper-lab-card">
                  <CardHeader className="ovb-panel__header">
                    <CardTitle as="h2">{catalog.app.ovb.tamperTitle}</CardTitle>
                    <span className="ovb-mono-muted">{catalog.app.ovb.bundleFormatTag}</span>
                  </CardHeader>
                  <CardContent className="ovb-panel__stack">
                    <p className="ovb-text-muted">
                      {catalog.app.ovb.tamperDescription(selectedReceiptNumber)}
                    </p>

                    {hasReceipts && (
                      <div className="app-form__field">
                        <label htmlFor={tamperReceiptSelectId} className="ovb-text-muted">
                          {catalog.app.ovb.tamperReceiptSelectLabel}
                        </label>
                        <select
                          id={tamperReceiptSelectId}
                          className="ovb-trust-input"
                          data-testid="tamper-receipt-select"
                          value={effectiveReceiptIndex}
                          onChange={(event) => setSelectedReceiptIndex(Number(event.target.value))}
                        >
                          {receipts.map((receipt) => {
                            const num = String(receipt.index + 1).padStart(2, '0');
                            return (
                              <option key={receipt.index} value={receipt.index}>
                                #{num} · {shortenReceiptDigest(receipt.blake3Hex)}
                              </option>
                            );
                          })}
                        </select>
                      </div>
                    )}

                    {isSelectedReceiptTampered && (
                      <p className="ovb-error-banner" role="status">
                        <AlertTriangle size={15} strokeWidth={1.75} aria-hidden="true" />
                        <span>{catalog.app.ovb.tamperByteAltered}</span>
                      </p>
                    )}

                  {isTampered && (
                    <Button
                      type="button"
                      variant="secondary"
                      className="ovb-btn-full"
                      data-testid="btn-tamper-ovb"
                      disabled={wasm.kind !== 'ready' || ovbVerifying || !hasReceipts}
                      onClick={onSimulateTamper}
                    >
                      <RotateCcw size={15} strokeWidth={1.75} aria-hidden="true" />
                      <span>{catalog.app.ovb.restoreButton}</span>
                    </Button>

                          {isTampered && (
                            <button
                              type="button"
                              className="ovb-btn ovb-btn--secondary"
                              data-testid="btn-restore-ovb"
                              disabled={wasm.kind !== 'ready' || ovbVerifying}
                              onClick={onReverifyBundle}
                            >
                              <RotateCcw size={15} strokeWidth={1.75} aria-hidden="true" />
                              <span>{catalog.app.ovb.restoreButton}</span>
                            </button>
                          )}
                        </div>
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
                )}
              </>
            ) : (
              /* Secondary Mode: Legacy 4-stage JSON Attestation Verification */
              <section className="ovb-legacy">
                <Card padding="lg" className="ovb-panel">
                  <CardHeader className="ovb-panel__header">
                    <CardTitle as="h2">{catalog.app.attestationForm.title}</CardTitle>
                    <span className="ovb-mono-muted">{catalog.app.ovb.legacySubtitle}</span>
                  </CardHeader>
                  <CardContent>
                    <form className="app-chamber__form" onSubmit={onLegacySubmit}>
                      <FileDropzone
                        accept=".json,application/json"
                        multiple
                        label={catalog.app.attestationForm.dropzoneLabel}
                        description={catalog.app.attestationForm.dropzoneDescription}
                        buttonLabel={catalog.app.attestationForm.dropzoneButton}
                        invalid={intakeErrors.length > 0}
                        statusAnnouncement={intakeAnnouncement}
                        errorAnnouncement={
                          intakeErrors.length > 0 ? intakeErrors.join(' ') : undefined
                        }
                        onFilesSelected={onLegacyFilesSelected}
                      />

                      {attachedFiles.length > 0 && (
                        <ul
                          className="ovb-file-list"
                          aria-label={catalog.app.attestationForm.loadedFilesAriaLabel}
                        >
                          {attachedFiles.map((file) => (
                            <li key={file.id} className="ovb-file-list__item app-intake__file-row">
                              <span className="ovb-mono-code app-intake__file-name">
                                {file.name}
                              </span>
                              <span className="ovb-mono-muted">
                                ({formatFileSize(file.size)} · {roleLabel(file.role, catalog)})
                              </span>
                              <button
                                type="button"
                                className="ovb-btn ovb-btn--compact ovb-btn--secondary"
                                aria-label={catalog.app.attestationForm.removeFileAriaLabel(
                                  file.name,
                                )}
                                onClick={() => onRemoveAttachedFile(file)}
                              >
                                ×
                              </button>
                            </li>
                          ))}
                        </ul>
                      )}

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
            )}
          </>
        ) : mode === 'updates' ? (
          <UpdatesPanel />
        ) : (
          /* Secondary Mode: Legacy 4-stage JSON Attestation Verification */
          <section className="ovb-legacy">
            <Card padding="lg" className="ovb-panel">
              <CardHeader className="ovb-panel__header">
                <CardTitle as="h2">{catalog.app.attestationForm.title}</CardTitle>
                <span className="ovb-mono-muted">{catalog.app.ovb.legacySubtitle}</span>
              </CardHeader>
              <CardContent>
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
                        <li key={file.id} className="ovb-file-list__item app-intake__file-row">
                          <span className="ovb-mono-code app-intake__file-name">{file.name}</span>
                          <span className="ovb-mono-muted">
                            ({formatFileSize(file.size)} · {roleLabel(file.role, catalog)})
                          </span>
                          <button
                            type="button"
                            className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                            data-testid="manage-trust-roots-btn"
                            aria-haspopup="dialog"
                            aria-expanded={drawerOpen}
                            onClick={(event) => openTrustRootDrawer(event.currentTarget)}
                          >
                            {catalog.trustRoots.summaryBar.manageButton}
                          </button>
                        </div>

                        {notice !== null && (
                          <p
                            className="ovb-drawer__banner ovb-drawer__banner--warning"
                            role="status"
                            data-testid="legacy-trust-root-notice"
                          >
                            <AlertTriangle size={15} strokeWidth={1.75} aria-hidden="true" />
                            <span>{notice}</span>
                          </p>
                        )}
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
                  </CardContent>
                </Card>

                {legacyFailure && (
                  <div className="ovb-card ovb-card--error" role="alert">
                    <h2 className="ovb-card__title">{catalog.app.verificationFailureCard.title}</h2>
                    <p className="ovb-text-muted">{legacyFailure.summary}</p>
                    <p className="ovb-text-muted">{legacyFailure.hint}</p>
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
                  <Card padding="lg" className="ovb-panel" data-testid="legacy-attestation-report">
                    <CardHeader className="ovb-panel__header ovb-panel__header--bordered">
                      <CardTitle as="h2">{catalog.app.reportCard.title}</CardTitle>
                      <Badge status={legacyReport.ok ? 'verified' : 'error'}>
                        {legacyReport.ok
                          ? catalog.app.reportCard.verdicts.verified
                          : catalog.app.reportCard.verdicts.error}
                      </Badge>
                    </CardHeader>
                    <CardContent>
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
                      {legacyReport.error && (
                        <p className="ovb-phase__error">{legacyReport.error}</p>
                      )}
                    </CardContent>
                  </Card>
                )}
              </section>
            )}
          </section>
        )}
      </main>

      <TrustRootDrawer
        open={activeDrawer === 'trust-roots'}
        mode={effectiveMode === 'legacy-json' ? 'legacy-json' : 'ovb'}
        verifyApi={wasm.kind === 'ready' ? wasm.api : null}
        validations={trustRootValidations}
        onEnsureValidated={ensureTrustRootValidated}
        onClose={closeDrawer}
        returnFocusRef={trustRootTriggerRef}
        restoreFocus={activeDrawer === null}
      />

      <UpdatesDrawer
        open={activeDrawer === 'updates'}
        onClose={closeDrawer}
        returnFocusRef={updatesTriggerRef}
        restoreFocus={activeDrawer === null}
      />

      <UpdatesDrawer
        open={updatesDrawerOpen}
        updater={updater}
        onClose={() => setUpdatesDrawerOpen(false)}
        returnFocusRef={updatesDrawerTriggerRef}
      />
    </div>
  );
}
