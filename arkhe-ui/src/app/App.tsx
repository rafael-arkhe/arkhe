import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  FileDropzone,
  type Mode,
  SideNav,
  type SideNavItem,
  StatusBadge,
  Textarea,
  ThemeToggle,
  TopNav,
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
  ChevronRight,
  ChevronUp,
  Copy,
  Cpu,
  Download,
  Info,
  KeyRound,
  Package,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Upload,
  X,
} from 'lucide-react';
import { type FormEvent, useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';

import type { MessageCatalog } from '../i18n';
import { type MappedError, mapVerificationError, mapWasmLoadError } from './error-mapper';
import { GgufPanel } from './GgufPanel';
import {
  type InspectionResult,
  inspectGgufModel,
  type ModelAttestationResult,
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
import { type PendingDropzoneTrustRoot, TrustRootSelector } from './TrustRootSelector';
import { DEV_LOCAL_PRESET_ID, suggestProfileNameFromFilename } from './trust-root-store';
import { UpdatesDrawer } from './UpdatesDrawer';
import { UPDATE_CHECK_TIMEOUT_MS, UpdatesPanel } from './UpdatesPanel';
import { useAppUpdater } from './useAppUpdater';
import {
  type AttestationReport,
  classifyOvbFailure,
  loadVerify,
  type OvbVerdictKind,
  type OvbVerificationReport,
  type TrustRootValidation,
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
const SKELETON_PHASES = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10] as const;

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

  useDocumentTitle(
    activeSection === 'verify'
      ? verificationMode === 'legacy-json'
        ? 'legacy'
        : 'ovb'
      : activeSection === 'gguf'
        ? (c) => `${c.app.workflows.gguf.title} — ${c.shell.brand}`
        : activeSection === 'trust-roots'
          ? (c) => `${c.app.workflows.trustRoots.title} — ${c.shell.brand}`
          : (c) => `${c.app.workflows.updates.title} — ${c.shell.brand}`,
  );

  const [wasm, setWasm] = useState<WasmState>({ kind: 'loading' });
  const [wasmAttempt, setWasmAttempt] = useState(0);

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
  const [ovbError, setOvbError] = useState<MappedError | null>(null);
  const [ovbDetailsOpen, setOvbDetailsOpen] = useState(false);
  const [ovbMultiFileNotice, setOvbMultiFileNotice] = useState<string | null>(null);
  const [expandedPhases, setExpandedPhases] = useState<ReadonlySet<number>>(() => new Set());
  const [failedOnlyReceipts, setFailedOnlyReceipts] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [ovbAnnouncement, setOvbAnnouncement] = useState('');

  // --- Secondary workflow: Legacy 4-stage JSON Attestation & Trust Roots ---
  const [attestationJson, setAttestationJson] = useState(VALID_SAMPLE_ATTESTATION_JSON);
  const [trustRootJson, setTrustRootJson] = useState<string>(
    () => activeTrustRootProfile.trustRootJson,
  );
  const [trustRootValidation, setTrustRootValidation] = useState<TrustRootValidation | null>(null);
  const [validatingTrustRoot, setValidatingTrustRoot] = useState(false);
  const [pendingDropzoneTrustRoot, setPendingDropzoneTrustRoot] =
    useState<PendingDropzoneTrustRoot | null>(null);

  useEffect(() => {
    setTrustRootJson(activeTrustRootProfile.trustRootJson);
  }, [activeTrustRootProfile.trustRootJson]);
  const [attachedFiles, setAttachedFiles] = useState<AttachedFileMeta[]>([]);
  const [intakeErrors, setIntakeErrors] = useState<string[]>([]);
  const [intakeAnnouncement, setIntakeAnnouncement] = useState('');
  const [manualEditorOpen, setManualEditorOpen] = useState(false);
  const [legacyVerifying, setLegacyVerifying] = useState(false);
  const [legacyReport, setLegacyReport] = useState<AttestationReport | null>(null);
  const [legacyVerifiedSnapshot, setLegacyVerifiedSnapshot] = useState<{
    attestation: string;
    trustRoot: string;
  } | null>(null);
  const [legacyFailure, setLegacyFailure] = useState<MappedError | null>(null);
  const [legacyFailureDetailsOpen, setLegacyFailureDetailsOpen] = useState(false);

  // --- GGUF Model workflow ---
  const [modelPath, setModelPath] = useState('');
  const [inspecting, setInspecting] = useState(false);
  const [picking, setPicking] = useState(false);
  const [pickError, setPickError] = useState<string | null>(null);
  const [ggufDragging, setGgufDragging] = useState(false);
  const [inspection, setInspection] = useState<InspectionResult | null>(null);
  const [inspectedPath, setInspectedPath] = useState<string | null>(null);
  const [verifyingModel, setVerifyingModel] = useState(false);
  const [modelAttestation, setModelAttestation] = useState<ModelAttestationResult | null>(null);

  const mountedRef = useRef(true);
  const ovbVerifySeqRef = useRef(0);
  const legacySeqRef = useRef(0);
  const trustRootValidateSeqRef = useRef(0);
  const ggufInspectSeqRef = useRef(0);
  const ggufVerifySeqRef = useRef(0);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const ovbDropzoneContainerRef = useRef<HTMLDivElement | null>(null);
  const tamperFileInputRef = useRef<HTMLInputElement | null>(null);

  const tamperReceiptSelectId = useId();
  const ovbDetailsId = useId();
  const legacyFailureDetailsId = useId();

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

  const navItems = useMemo<readonly SideNavItem<WorkspaceSection>[]>(
    () => [
      {
        id: 'verify',
        label: catalog.app.workflows.verify.navLabel,
        icon: <ShieldCheck size={16} strokeWidth={1.75} />,
      },
      {
        id: 'gguf',
        label: catalog.app.workflows.gguf.navLabel,
        icon: <Cpu size={16} strokeWidth={1.75} />,
      },
      {
        id: 'trust-roots',
        label: catalog.app.workflows.trustRoots.navLabel,
        icon: <KeyRound size={16} strokeWidth={1.75} />,
      },
      {
        id: 'updates',
        label: catalog.app.workflows.updates.navLabel,
        icon: <RefreshCw size={16} strokeWidth={1.75} />,
      },
    ],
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

  // Auto-expand failing phases whenever a new OVB report arrives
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
    loadVerify().then(
      (api) => {
        if (cancelled) return;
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
      if (typeof api.verifyOvbBundle !== 'function') {
        return;
      }
      const seq = ++ovbVerifySeqRef.current;
      setOvbVerifying(true);
      setOvbError(null);
      setOvbDetailsOpen(false);
      announce(catalogRef.current.app.ovb.verifyingLabel, 'polite');
      void Promise.resolve(api.verifyOvbBundle(bytes)).then(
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

  // Auto-verify initial demo.ovb as soon as WASM worker is ready (100% offline)
  useEffect(() => {
    if (
      wasm.kind === 'ready' &&
      typeof wasm.api.verifyOvbBundle === 'function' &&
      ovbReport === null &&
      !ovbVerifying &&
      ovbError === null
    ) {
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
      const activeCatalog = catalogRef.current;
      if (file.size === 0 || file.size > MAX_UPLOAD_BYTES) {
        const rawDetail =
          file.size === 0
            ? `Empty file: ${file.name} (0 bytes)`
            : `File too large: ${file.name} (${file.size} bytes)`;
        setOvbError({
          category: 'verify-unknown',
          summary: activeCatalog.app.ovb.invalidFileError,
          hint: activeCatalog.errors.verification.unknown.hint,
          rawDetail,
        });
        setOvbDetailsOpen(false);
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
        setOvbDetailsOpen(false);
        if (wasm.kind === 'ready') {
          runOvbVerification(wasm.api, bytes);
        }
      } catch (error: unknown) {
        if (!mountedRef.current) return;
        setOvbError(mapVerificationError(error, catalogRef.current));
        setOvbDetailsOpen(false);
      }
    },
    [wasm, runOvbVerification],
  );

  const onOvbFilesSelected = useCallback(
    (files: File[]) => {
      const primaryFile = files[0];
      if (!primaryFile) return;
      if (files.length > 1) {
        setOvbMultiFileNotice(
          catalogRef.current.app.ovb.multiFileNotice(primaryFile.name, files.length - 1),
        );
      } else {
        setOvbMultiFileNotice(null);
      }
      void loadOvbFile(primaryFile);
    },
    [loadOvbFile],
  );

  const onRestoreDemoBundle = useCallback(() => {
    const demoBytes = getDemoOvbBytes();
    setBundleName(DEMO_OVB_FILENAME);
    setIsSampleBundle(true);
    setOriginalBundleBytes(demoBytes);
    setActiveBundleBytes(demoBytes);
    setIsTampered(false);
    setTamperedReceiptIndex(null);
    setSelectedReceiptIndex(0);
    setOvbError(null);
    setOvbDetailsOpen(false);
    setOvbMultiFileNotice(null);
    if (wasm.kind === 'ready') {
      runOvbVerification(wasm.api, demoBytes);
    } else {
      setOvbReport(null);
    }
  }, [wasm, runOvbVerification]);

  const onReverifyBundle = useCallback(() => {
    if (wasm.kind !== 'ready' || ovbVerifying) return;
    setActiveBundleBytes(originalBundleBytes);
    setIsTampered(false);
    setTamperedReceiptIndex(null);
    runOvbVerification(wasm.api, originalBundleBytes);
  }, [wasm, ovbVerifying, originalBundleBytes, runOvbVerification]);

  const handleVerificationModeChange = useCallback(
    (nextMode: VerificationMode) => {
      if (nextMode === 'ovb' && isTampered) {
        setActiveBundleBytes(originalBundleBytes);
        setIsTampered(false);
        setTamperedReceiptIndex(null);
        if (wasm.kind === 'ready') {
          runOvbVerification(wasm.api, originalBundleBytes);
        }
      }
      setVerificationMode(nextMode);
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
    if (
      wasm.kind !== 'ready' ||
      typeof wasm.api.tamperOvbReceiptByte !== 'function' ||
      ovbVerifying ||
      !hasReceipts
    ) {
      return;
    }
    const targetIndex = effectiveReceiptIndex;
    const seq = ++ovbVerifySeqRef.current;
    setOvbVerifying(true);
    setOvbError(null);
    setOvbDetailsOpen(false);
    announce(catalogRef.current.app.ovb.verifyingLabel, 'polite');
    void Promise.resolve(wasm.api.tamperOvbReceiptByte(originalBundleBytes, targetIndex))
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
        setTamperedReceiptIndex(targetIndex);
        return Promise.resolve(wasm.api.verifyOvbBundle(tamperedBytes)).then((report) => {
          if (!mountedRef.current || ovbVerifySeqRef.current !== seq) return;
          setOvbReport(report);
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
      if (wasm.kind !== 'ready' || typeof wasm.api.validateTrustRoot !== 'function') return;
      if (inFlightValidationsRef.current.has(rawTrustRootJson)) return;
      inFlightValidationsRef.current.add(rawTrustRootJson);
      void Promise.resolve(wasm.api.validateTrustRoot(rawTrustRootJson)).then(
        (validation) => {
          inFlightValidationsRef.current.delete(rawTrustRootJson);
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

  // Validate active trust root JSON via WASM whenever it changes
  useEffect(() => {
    if (wasm.kind !== 'ready' || typeof wasm.api.validateTrustRoot !== 'function') return;
    const seq = ++trustRootValidateSeqRef.current;
    setValidatingTrustRoot(true);
    void Promise.resolve(wasm.api.validateTrustRoot(trustRootJson)).then(
      (result) => {
        if (!mountedRef.current || trustRootValidateSeqRef.current !== seq) return;
        setTrustRootValidation(result);
        setTrustRootValidations((prev) => ({ ...prev, [trustRootJson]: result }));
        setValidatingTrustRoot(false);
      },
      (error: unknown) => {
        if (!mountedRef.current || trustRootValidateSeqRef.current !== seq) return;
        const failed: TrustRootValidation = {
          ok: false,
          keyCount: 0,
          fingerprints: [],
          error: error instanceof Error ? error.message : String(error),
        };
        setTrustRootValidation(failed);
        setTrustRootValidations((prev) => ({ ...prev, [trustRootJson]: failed }));
        setValidatingTrustRoot(false);
      },
    );
  }, [wasm, trustRootJson]);

  const onSelectTrustRootProfile = useCallback(
    (profileId: string) => {
      selectContextProfile(profileId);
      setPendingDropzoneTrustRoot(null);
    },
    [selectContextProfile],
  );

  const onCreateTrustRootProfile = useCallback(
    (name: string, json: string) => {
      createContextProfile(name, json, undefined, true);
      setPendingDropzoneTrustRoot(null);
    },
    [createContextProfile],
  );

  const onRenameTrustRootProfile = useCallback(
    (profileId: string, nextName: string) => {
      renameContextProfile(profileId, nextName);
    },
    [renameContextProfile],
  );

  const onUpdateTrustRootProfileJson = useCallback(
    (profileId: string, nextJson: string) => {
      updateContextProfileJson(profileId, nextJson);
    },
    [updateContextProfileJson],
  );

  const onDeleteTrustRootProfile = useCallback(
    (profileId: string) => {
      deleteContextProfile(profileId);
      setPendingDropzoneTrustRoot(null);
    },
    [deleteContextProfile],
  );

  const onSaveDropzoneProfile = useCallback(() => {
    if (!pendingDropzoneTrustRoot) return;
    onCreateTrustRootProfile(pendingDropzoneTrustRoot.suggestedName, pendingDropzoneTrustRoot.json);
  }, [pendingDropzoneTrustRoot, onCreateTrustRootProfile]);

  const onValidateImportJson = useMemo(
    () =>
      wasm.kind === 'ready' && typeof wasm.api.validateTrustRoot === 'function'
        ? (json: string) => Promise.resolve(wasm.api.validateTrustRoot(json))
        : undefined,
    [wasm],
  );

  // --- Legacy JSON attestation handlers ---
  const runLegacyVerification = useCallback(
    (api: VerifyApi, nextAttestation: string, nextTrustRoot: string) => {
      const seq = ++legacySeqRef.current;
      setLegacyVerifying(true);
      announce(catalogRef.current.app.attestationForm.verifyingHint, 'polite');
      void Promise.resolve(api.verifyAttestation(nextAttestation, nextTrustRoot)).then(
        (report) => {
          if (!mountedRef.current || legacySeqRef.current !== seq) return;
          setLegacyReport(report);
          setLegacyVerifiedSnapshot({ attestation: nextAttestation, trustRoot: nextTrustRoot });
          setLegacyFailure(null);
          setLegacyFailureDetailsOpen(false);
          setLegacyVerifying(false);
          announce(formatLegacyVerdictAnnouncement(report, catalogRef.current), 'polite');
        },
        (error: unknown) => {
          if (!mountedRef.current || legacySeqRef.current !== seq) return;
          setLegacyReport(null);
          setLegacyFailure(mapVerificationError(error, catalogRef.current));
          setLegacyFailureDetailsOpen(false);
          setLegacyVerifying(false);
          clear('polite');
        },
      );
    },
    [announce, clear],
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

  const onRemoveAttachedFile = useCallback((file: AttachedFileMeta) => {
    setAttachedFiles((prev) => prev.filter((item) => item.id !== file.id));
    if (file.role === 'attestation') {
      setAttestationJson('');
    } else if (file.role === 'trust-root') {
      setTrustRootJson('');
      setPendingDropzoneTrustRoot(null);
    } else if (file.role === 'bundle') {
      setAttestationJson('');
      setTrustRootJson('');
      setPendingDropzoneTrustRoot(null);
    }
    setIntakeAnnouncement(
      catalogRef.current.app.attestationForm.fileRemovedAnnouncement(file.name),
    );
  }, []);

  const onRemoveAttachedFile = useCallback((file: AttachedFileMeta) => {
    setAttachedFiles((prev) => prev.filter((item) => item.id !== file.id));
    setIntakeAnnouncement(
      catalogRef.current.app.attestationForm.fileRemovedAnnouncement(file.name),
    );
  }, []);

  const onLegacySubmit = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (
        wasm.kind !== 'ready' ||
        legacyVerifying ||
        attestationJson.trim() === '' ||
        trustRootJson.trim() === '' ||
        trustRootValidation?.ok === false
      ) {
        return;
      }
      runLegacyVerification(wasm.api, attestationJson, trustRootJson);
    },
    [
      wasm,
      legacyVerifying,
      attestationJson,
      trustRootJson,
      trustRootValidation,
      runLegacyVerification,
    ],
  );

  const onLoadLegacySample = useCallback(() => {
    setAttestationJson(VALID_SAMPLE_ATTESTATION_JSON);
    selectContextProfile(DEV_LOCAL_PRESET_ID);
    setTrustRootJson(VALID_SAMPLE_TRUST_ROOT_JSON);
    setPendingDropzoneTrustRoot(null);
    setIntakeErrors([]);
    if (wasm.kind === 'ready' && !legacyVerifying) {
      runLegacyVerification(wasm.api, VALID_SAMPLE_ATTESTATION_JSON, VALID_SAMPLE_TRUST_ROOT_JSON);
    }
  }, [wasm, legacyVerifying, selectContextProfile, runLegacyVerification]);

  const onTamperLegacySample = useCallback(() => {
    if (wasm.kind !== 'ready' || legacyVerifying) return;
    const canTamperCurrent =
      attestationJson.trim() !== '' && canTamperAttestationJson(attestationJson);
    const base = canTamperCurrent ? attestationJson : VALID_SAMPLE_ATTESTATION_JSON;
    const nextTrustRoot = canTamperCurrent ? trustRootJson : VALID_SAMPLE_TRUST_ROOT_JSON;
    const tampered = tamperAttestationJson(base);
    setAttestationJson(tampered);
    if (!canTamperCurrent) {
      setTrustRootJson(nextTrustRoot);
    }
    runLegacyVerification(wasm.api, tampered, nextTrustRoot);
  }, [wasm, legacyVerifying, attestationJson, trustRootJson, runLegacyVerification]);

  // --- GGUF Model handlers ---
  const runGgufInspection = useCallback((targetPath: string) => {
    const trimmed = targetPath.trim();
    if (trimmed === '') return;
    const seq = ++ggufInspectSeqRef.current;
    setInspecting(true);
    setPickError(null);
    void inspectGgufModel(trimmed).then(
      (result) => {
        if (!mountedRef.current || ggufInspectSeqRef.current !== seq) return;
        setInspection(result);
        setInspectedPath(trimmed);
        setInspecting(false);
      },
      (error: unknown) => {
        if (!mountedRef.current || ggufInspectSeqRef.current !== seq) return;
        setInspection({
          kind: 'failed',
          message: error instanceof Error ? error.message : String(error),
        });
        setInspectedPath(trimmed);
        setInspecting(false);
      },
    );
  }, []);

  const onGgufInspectSubmit = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (!nativeAvailable || inspecting) return;
      runGgufInspection(modelPath);
    },
    [nativeAvailable, inspecting, modelPath, runGgufInspection],
  );

  const onPickModelFile = useCallback(() => {
    if (!nativeAvailable || picking) return;
    setPicking(true);
    setPickError(null);
    void pickGgufModelFile().then(
      (result) => {
        if (!mountedRef.current) return;
        setPicking(false);
        if (result.kind === 'selected') {
          setModelPath(result.path);
          runGgufInspection(result.path);
        } else if (result.kind === 'failed') {
          setPickError(result.message);
        }
      },
      (error: unknown) => {
        if (!mountedRef.current) return;
        setPicking(false);
        setPickError(error instanceof Error ? error.message : String(error));
      },
    );
  }, [nativeAvailable, picking, runGgufInspection]);

  const onVerifyModelAttestation = useCallback(() => {
    if (!nativeAvailable || verifyingModel || modelPath.trim() === '') return;
    const seq = ++ggufVerifySeqRef.current;
    setVerifyingModel(true);
    void verifyModelAttestation(modelPath.trim(), attestationJson, trustRootJson).then(
      (result) => {
        if (!mountedRef.current || ggufVerifySeqRef.current !== seq) return;
        setModelAttestation(result);
        setVerifyingModel(false);
      },
      (error: unknown) => {
        if (!mountedRef.current || ggufVerifySeqRef.current !== seq) return;
        setModelAttestation({
          kind: 'failed',
          message: error instanceof Error ? error.message : String(error),
        });
        setVerifyingModel(false);
      },
    );
  }, [nativeAvailable, verifyingModel, modelPath, attestationJson, trustRootJson]);

  // Subscribe to native Tauri GGUF drag-and-drop events
  useEffect(() => {
    if (!nativeAvailable || typeof subscribeGgufFileDrop !== 'function') return;
    const unsubscribe = subscribeGgufFileDrop({
      onEnter: () => {
        if (mountedRef.current) setGgufDragging(true);
      },
      onLeave: () => {
        if (mountedRef.current) setGgufDragging(false);
      },
      onDrop: (droppedPath) => {
        if (!mountedRef.current) return;
        setGgufDragging(false);
        setModelPath(droppedPath);
        setActiveSection('gguf');
        runGgufInspection(droppedPath);
      },
    });
    return () => {
      if (typeof unsubscribe === 'function') {
        unsubscribe();
      }
    };
  }, [nativeAvailable, runGgufInspection]);

  // --- OVB accordion & export helpers ---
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

  const isLegacyStale =
    legacyReport !== null &&
    (legacyVerifying ||
      (legacyVerifiedSnapshot !== null &&
        (legacyVerifiedSnapshot.attestation !== attestationJson ||
          legacyVerifiedSnapshot.trustRoot !== trustRootJson)));

  const ovbFailureKind = ovbReport && !ovbReport.ok ? classifyOvbFailure(ovbReport) : null;
  const ovbVerdictLabel = ovbReport
    ? ovbReport.ok
      ? catalog.app.ovb.verdictPassed(
          ovbReport.passedPhases,
          ovbReport.totalPhases,
          ovbReport.passedChecks,
          ovbReport.totalChecks,
        )
      : ovbFailureKind === 'invalid_format'
        ? catalog.app.ovb.verdictInvalidFormat(
            ovbReport.passedPhases,
            ovbReport.totalPhases,
            ovbReport.passedChecks,
            ovbReport.totalChecks,
          )
        : ovbFailureKind === 'policy_failure'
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
            )
    : null;

  const topNavRootStatus: 'verified' | 'pending' | 'error' =
    wasm.kind === 'failed'
      ? 'error'
      : trustRootValidation?.ok === false
        ? 'error'
        : wasm.kind === 'ready'
          ? 'verified'
          : 'pending';

  const topNavRootLabel =
    wasm.kind === 'ready'
      ? catalog.app.ovb.wasmReady
      : wasm.kind === 'failed'
        ? catalog.app.ovb.wasmFailed
        : catalog.app.ovb.wasmLoading;

  const renderOvbErrorPanel = () => {
    if (ovbError === null) return null;
    return (
      <div className="ovb-error-banner" role="alert" data-testid="ovb-error-banner">
        <div className="ovb-error-card" data-testid="ovb-error-card">
          <AlertCircle
            size={18}
            strokeWidth={1.75}
            className="ovb-error-banner__icon"
            aria-hidden="true"
          />
          <div className="ovb-error-banner__body">
            <p className="ovb-error-banner__summary">{ovbError.summary}</p>
            <p className="ovb-error-banner__hint app-error-hint">{ovbError.hint}</p>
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
            <div className="ovb-error-banner__actions">
              <Button
                type="button"
                variant="secondary"
                size="sm"
                data-testid="btn-restore-demo-ovb"
                onClick={onRestoreDemoBundle}
              >
                <RotateCcw size={14} strokeWidth={1.75} aria-hidden="true" />
                <span>{catalog.app.ovb.restoreDemoButton}</span>
              </Button>
            </div>
          </div>
        </div>
      </div>
    );
  };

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
                className={`ovb-pill ovb-pill--${verdictTone(resolveOvbVerdictKind(ovbReport))}`}
                data-testid="ovb-overall-verdict"
                data-verdict={ovbReport.ok ? 'verified' : (ovbFailureKind ?? 'tampering')}
                data-verdict-kind={resolveOvbVerdictKind(ovbReport)}
              >
                {resolveOvbVerdictKind(ovbReport) === 'verified' ? (
                  <CheckCircle2 size={14} strokeWidth={2} aria-hidden="true" />
                ) : resolveOvbVerdictKind(ovbReport) === 'integrity_violation' ? (
                  <AlertCircle size={14} strokeWidth={2} aria-hidden="true" />
                ) : (
                  <AlertTriangle size={14} strokeWidth={2} aria-hidden="true" />
                )}
                <span>{ovbVerdictLabel ?? formatOvbVerdictText(ovbReport, catalog)}</span>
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

      {wasm.kind === 'loading' || (ovbVerifying && ovbReport === null) ? (
        <ol className="ovb-phases" data-testid="ovb-phases-list" aria-busy="true">
          {SKELETON_PHASES.map((n) => (
            <li
              key={n}
              className="ovb-phase ovb-phase--skeleton"
              data-testid={`ovb-phase-skeleton-${n}`}
            >
              <div className="ovb-phase__row">
                <span className="ovb-skeleton-bar" aria-hidden="true" />
              </div>
            </li>
          ))}
        </ol>
      ) : ovbError !== null && ovbReport === null ? (
        <div className="ovb-recovery" data-testid="ovb-phases-recovery">
          <p className="ovb-card__title">{catalog.app.ovb.checklistUnavailableTitle}</p>
          <p className="ovb-text-muted">{catalog.app.ovb.checklistUnavailableDescription}</p>
          <div className="ovb-bundle-actions">
            <Button
              type="button"
              variant="secondary"
              data-testid="btn-retry-ovb"
              disabled={wasm.kind !== 'ready' || ovbVerifying}
              onClick={onReverifyBundle}
            >
              <RefreshCw size={15} strokeWidth={1.75} aria-hidden="true" />
              <span>{catalog.app.ovb.reverifyButton}</span>
            </Button>
          </div>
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
                {catalog.trustRoots.topbar.pillLabel(activeTrustRootProfile.name)}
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
          </>
        }
      />

      <div className="app-shell__body">
        <SideNav
          className="app-shell__sidenav"
          items={navItems}
          active={activeSection}
          onSelect={handleSelectSection}
          footer={
            <div className="app-shell__rail-footer">
              <span className="app-shell__rail-brand">{catalog.shell.brand}</span>
              <span className="app-shell__rail-runtime">
                {nativeAvailable
                  ? catalog.app.shell.runtimeDesktop
                  : catalog.app.shell.runtimeBrowser}
              </span>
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

        <main id="ovb-main" tabIndex={-1} className="app__main">
          <div className="app__workspace">
            {activeSection === 'verify' && (
              <>
                <header className="app__view-header app__view-header--row">
                  <div className="ovb-header__titles">
                    <h1 className="app__title">{catalog.app.ovb.title}</h1>
                    <p className="app__lede">{catalog.app.ovb.subtitle}</p>
                  </div>
                  <div className="ovb-header__badges" role="status" aria-live="polite">
                    <StatusBadge
                      status={
                        wasm.kind === 'ready'
                          ? 'verified'
                          : wasm.kind === 'failed'
                            ? 'error'
                            : 'pending'
                      }
                      data-testid="wasm-status-badge"
                    >
                      {topNavRootLabel}
                    </StatusBadge>
                    <Badge status="pending" className="ovb-badge--brand">
                      {catalog.app.ovb.pqcBadge}
                    </Badge>
                  </div>
                </header>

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
                        )}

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
                                {bundleName} ({formatBundleSize(activeBundleBytes.length)} ·{' '}
                                {receiptCount} {catalog.app.ovb.receiptsUnit})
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

            {activeSection === 'trust-roots' && (
              <>
                <header className="app__view-header">
                  <h1 className="app__title">{catalog.app.workflows.trustRoots.title}</h1>
                  <p className="app__lede">{catalog.app.workflows.trustRoots.lede}</p>
                </header>

                <Card padding="lg" className="ovb-panel">
                  <CardContent className="ovb-panel__stack">
                    <TrustRootSelector
                      builtInPresets={builtInPresets}
                      customProfiles={customProfiles}
                      activeProfile={activeTrustRootProfile}
                      trustRootJson={trustRootJson}
                      trustRootInputId="trust-root"
                      validation={trustRootValidation}
                      validating={validatingTrustRoot}
                      storageNotice={trustRootStorageNotice}
                      pendingDropzoneProfile={pendingDropzoneTrustRoot}
                      onSelectProfile={onSelectTrustRootProfile}
                      onTrustRootJsonChange={setTrustRootJson}
                      onCreateProfile={onCreateTrustRootProfile}
                      onRenameProfile={onRenameTrustRootProfile}
                      onUpdateProfileJson={onUpdateTrustRootProfileJson}
                      onDeleteProfile={onDeleteTrustRootProfile}
                      onSaveDropzoneProfile={onSaveDropzoneProfile}
                      onValidateImportJson={onValidateImportJson}
                    />
                  </CardContent>
                </Card>
              </>
            )}

            {activeSection === 'updates' && (
              <>
                <header className="app__view-header">
                  <h1 className="app__title">{catalog.app.workflows.updates.title}</h1>
                  <p className="app__lede">{catalog.app.workflows.updates.lede}</p>
                </header>

                <UpdatesPanel />
              </>
            )}
          </div>
        </main>
      </div>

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
