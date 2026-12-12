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
  Bug,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Info,
  Package,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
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
  type OvbVerdictKind,
  type OvbVerificationReport,
  type TrustRootValidation,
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

function resolveVerdictKind(report: OvbVerificationReport): OvbVerdictKind {
  if (report.verdictKind) return report.verdictKind;
  if (report.ok) return 'verified';
  const firstFailed =
    report.phases.find((phase) => !phase.ok && phase.key !== 'final_verdict') ??
    report.phases.find((phase) => !phase.ok);
  if (firstFailed?.key === 'zip_parse' || firstFailed?.key === 'manifest_cbor') {
    return 'invalid_format';
  }
  if (firstFailed?.key === 'wasm_digest' || firstFailed?.key === 'execution_policy') {
    return 'policy_violation';
  }
  return 'integrity_violation';
}

function verdictTone(kind: OvbVerdictKind): 'verified' | 'warning' | 'error' {
  if (kind === 'verified') return 'verified';
  if (kind === 'invalid_format' || kind === 'policy_violation') return 'warning';
  return 'error';
}

function verdictBadgeText(report: OvbVerificationReport, catalog: MessageCatalog): string {
  const { passedPhases, totalPhases, passedChecks, totalChecks } = report;
  const verdictKind = resolveVerdictKind(report);
  switch (verdictKind) {
    case 'verified':
      return catalog.app.ovb.verdictPassed(passedPhases, totalPhases, passedChecks, totalChecks);
    case 'invalid_format':
      return catalog.app.ovb.verdictInvalidFormat(
        passedPhases,
        totalPhases,
        passedChecks,
        totalChecks,
      );
    case 'policy_violation':
      return catalog.app.ovb.verdictPolicyViolation(
        passedPhases,
        totalPhases,
        passedChecks,
        totalChecks,
      );
    case 'integrity_violation':
      return catalog.app.ovb.verdictFailed(passedPhases, totalPhases, passedChecks, totalChecks);
  }
}

function formatOvbVerdictAnnouncement(
  report: OvbVerificationReport,
  catalog: MessageCatalog,
): string {
  return `${catalog.app.ovb.resultsTitle}: ${verdictBadgeText(report, catalog)}`;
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
  const { catalog } = useLocale();
  const { announce, clear } = useLiveAnnouncer();
  const catalogRef = useRef(catalog);
  catalogRef.current = catalog;

  const [mode, setMode] = useState<VerifierMode>('ovb');
  useDocumentTitle(mode === 'ovb' ? 'ovb' : 'legacy');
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
  const ovbDetailsId = useId();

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

  const runOvbVerification = useCallback(
    (api: VerifyApi, bytes: Uint8Array) => {
      const seq = ++ovbVerifySeqRef.current;
      setOvbVerifying(true);
      setOvbError(null);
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
          setOvbError(error instanceof Error ? error.message : String(error));
          setOvbVerifying(false);
          clear('polite');
        },
      );
    },
    [announce, clear],
  );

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
        setSelectedReceiptIndex(0);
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

  const onOvbFilesSelected = useCallback(
    (files: File[]) => {
      const file = files[0];
      if (file) {
        void loadOvbFile(file);
      }
    },
    [loadOvbFile],
  );

  const onRestoreDemoBundle = useCallback(() => {
    const demoBytes = getDemoOvbBytes();
    setBundleName(DEMO_OVB_FILENAME);
    setOriginalBundleBytes(demoBytes);
    setActiveBundleBytes(demoBytes);
    setIsTampered(false);
    setOvbError(null);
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
    announce(catalogRef.current.app.ovb.verifyingLabel, 'polite');
    void wasm.api
      .tamperOvbReceiptByte(originalBundleBytes, targetIndex)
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
        return wasm.api.verifyOvbBundle(tamperedBytes).then((report) => {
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
  }, [wasm, ovbVerifying, hasReceipts, effectiveReceiptIndex, originalBundleBytes]);

  // Validate active trust root JSON via WASM whenever it changes
  useEffect(() => {
    if (wasm.kind !== 'ready') return;
    if (typeof wasm.api.validateTrustRoot !== 'function') {
      setValidatingTrustRoot(false);
      return;
    }
    const seq = ++trustRootValidateSeqRef.current;
    setValidatingTrustRoot(true);
    void Promise.resolve(wasm.api.validateTrustRoot(trustRootJson)).then(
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
    setIntakeAnnouncement(
      catalogRef.current.app.attestationForm.fileRemovedAnnouncement(file.name),
    );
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
              (() => {
                const kind = resolveVerdictKind(ovbReport);
                return (
                  <span
                    className={`ovb-pill ovb-pill--${verdictTone(kind)}`}
                    data-testid="ovb-overall-verdict"
                    data-verdict-kind={kind}
                    data-verdict={kind === 'integrity_violation' ? 'tampering' : kind}
                  >
                    {kind === 'verified' ? (
                      <CheckCircle2 size={14} strokeWidth={2} aria-hidden="true" />
                    ) : kind === 'integrity_violation' ? (
                      <AlertCircle size={14} strokeWidth={2} aria-hidden="true" />
                    ) : (
                      <AlertTriangle size={14} strokeWidth={2} aria-hidden="true" />
                    )}
                    <span>{verdictBadgeText(ovbReport, catalog)}</span>
                  </span>
                );
              })()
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

      {!ovbVerifying &&
        ovbReport &&
        (() => {
          const kind = resolveVerdictKind(ovbReport);
          return (
            <div
              className={`ovb-verdict-banner ovb-verdict-banner--${verdictTone(kind)}`}
              data-testid="ovb-verdict-banner"
              data-verdict-kind={kind}
              role={kind === 'verified' ? 'status' : 'alert'}
            >
              <span className="ovb-verdict-banner__icon" aria-hidden="true">
                {kind === 'verified' ? (
                  <CheckCircle2 size={20} strokeWidth={2} />
                ) : kind === 'integrity_violation' ? (
                  <AlertCircle size={20} strokeWidth={2} />
                ) : (
                  <AlertTriangle size={20} strokeWidth={2} />
                )}
              </span>
              <div className="ovb-verdict-banner__body">
                <h3 className="ovb-verdict-banner__title">
                  {catalog.app.ovb.verdicts[kind].title}
                </h3>
                <p className="ovb-verdict-banner__desc">
                  {catalog.app.ovb.verdicts[kind].description}
                </p>
              </div>
            </div>
          );
        })()}

      <OvbPhaseAccordion
        phases={ovbReport?.phases ?? []}
        receipts={ovbReport?.receipts ?? []}
        receiptCount={receiptCount}
        expandedPhases={expandedPhases}
        failedOnlyReceipts={failedOnlyReceipts}
        copiedKey={copiedKey}
        catalog={catalog}
        failTone={
          ovbReport && verdictTone(resolveVerdictKind(ovbReport)) === 'warning'
            ? 'warning'
            : 'error'
        }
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

        {mode === 'ovb' ? (
          <>
            {/* Top Card: .ovb Drag-and-Drop Dropzone */}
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
                    <span>{ovbError.summary}</span>
                  </p>
                )}
              </CardContent>
            </Card>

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
                    disabled={
                      wasm.kind !== 'ready' ||
                      ovbVerifying ||
                      !hasReceipts ||
                      ovbReport?.verdictKind === 'invalid_format'
                    }
                    onClick={onSimulateTamper}
                  >
                    <AlertTriangle size={16} strokeWidth={1.75} aria-hidden="true" />
                    <span>{catalog.app.ovb.tamperButton}</span>
                  </button>

                  {isTampered && (
                    <Button
                      type="button"
                      variant="secondary"
                      className="ovb-btn-full"
                      data-testid="btn-restore-ovb"
                      disabled={wasm.kind !== 'ready' || ovbVerifying}
                      onClick={onReverifyBundle}
                    >
                      <RotateCcw size={15} strokeWidth={1.75} aria-hidden="true" />
                      <span>{catalog.app.ovb.restoreButton}</span>
                    </Button>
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
                        <li key={file.id} className="ovb-file-list__item">
                          <span className="ovb-mono-code">
                            {file.name} ({formatFileSize(file.size)} ·{' '}
                            {roleLabel(file.role, catalog)})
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
                  {legacyReport.error && <p className="ovb-phase__error">{legacyReport.error}</p>}
                </CardContent>
              </Card>
            )}
          </section>
        )}
      </main>
    </div>
  );
}
