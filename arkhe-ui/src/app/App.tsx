import {
  Badge,
  Button,
  Chamber,
  FileDropzone,
  IconButton,
  Input,
  SideNav,
  type SideNavItem,
  Textarea,
  ThemeToggle,
  TopNav,
} from '@arkhe/ui';
import {
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Cpu,
  Download,
  FileCode2,
  FolderOpen,
  ShieldCheck,
  Upload,
  X,
  XCircle,
} from 'lucide-react';
import { type FormEvent, useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';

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

type WorkflowId = 'verify' | 'gguf' | 'updates';

/** Limite de tempo por omissão para inspecção nativa GGUF (30 s). */
export const GGUF_INSPECT_TIMEOUT_MS = 30_000;

/** Limite de tempo por omissão para consulta de actualizações (15 s). */
export const UPDATE_CHECK_TIMEOUT_MS = 15_000;

/** Os quatro estágios do pipeline, na ordem em que o verificador os reporta. */
const STAGES = [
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

interface VerifiedInputsSnapshot {
  attestationJson: string;
  trustRootJson: string;
}

/** Extrai o nome do ficheiro de um caminho POSIX ou Windows para o strip de confirmação. */
function basenameFromPath(path: string): string {
  const trimmed = path.trim();
  if (trimmed === '') return '';
  const parts = trimmed.split(/[\\/]+/).filter(Boolean);
  return parts[parts.length - 1] ?? trimmed;
}

function validateAttestationField(value: string): string | null {
  if (value.trim() === '') {
    return 'Informe a atestação em JSON.';
  }
  try {
    JSON.parse(value);
  } catch {
    return 'JSON inválido na atestação.';
  }
  return null;
}

function validateTrustRootField(value: string): string | null {
  if (value.trim() === '') {
    return 'Informe o trust root em JSON (array de chaves públicas em hex).';
  }
  try {
    JSON.parse(value);
  } catch {
    return 'JSON inválido no trust root. Informe um array de chaves públicas em hex.';
  }
  return null;
}

function formatTimeoutMessage(operation: string, timeoutMs: number): string {
  const duration =
    timeoutMs >= 1000 && timeoutMs % 1000 === 0 ? `${timeoutMs / 1000}s` : `${timeoutMs}ms`;
  return `${operation} excedeu o tempo limite (${duration}, timeout).`;
}

function ArkheBrandMark() {
  return (
    <span className="app__brand-mark" aria-hidden="true">
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true">
        <path
          d="M12 2L20 6.5V17.5L12 22L4 17.5V6.5L12 2Z"
          stroke="#06b6d4"
          strokeWidth="1.75"
          strokeLinejoin="round"
        />
        <path
          d="M12 7L16 9.25V14.75L12 17L8 14.75V9.25L12 7Z"
          fill="#06b6d4"
          fillOpacity="0.22"
          stroke="#4cd7f6"
          strokeWidth="1.5"
          strokeLinejoin="round"
        />
        <circle cx="12" cy="12" r="1.5" fill="#4cd7f6" />
      </svg>
    </span>
  );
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
  const [attestationTouched, setAttestationTouched] = useState(false);
  const [trustRootTouched, setTrustRootTouched] = useState(false);
  const [attachedFiles, setAttachedFiles] = useState<AttachedFileMeta[]>([]);
  const [intakeErrors, setIntakeErrors] = useState<string[]>([]);
  const [intakeAnnouncement, setIntakeAnnouncement] = useState('');
  const [manualOpen, setManualOpen] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [report, setReport] = useState<AttestationReport | null>(null);
  const [verifiedInputs, setVerifiedInputs] = useState<VerifiedInputsSnapshot | null>(null);
  const [reportAnnouncementSeq, setReportAnnouncementSeq] = useState(0);
  const [failure, setFailure] = useState<MappedError | null>(null);

  const [nativeAvailable] = useState(nativeInspectionAvailable);
  const [modelPath, setModelPath] = useState('');
  const [picking, setPicking] = useState(false);
  const [pickError, setPickError] = useState<string | null>(null);
  const [ggufDragging, setGgufDragging] = useState(false);
  const [inspection, setInspection] = useState<InspectionResult | null>(null);
  const [inspectedPath, setInspectedPath] = useState<string | null>(null);
  const [inspectCancelNotice, setInspectCancelNotice] = useState<string | null>(null);
  const inspectAsync = useGuardedAsync<InspectionResult>(GGUF_INSPECT_TIMEOUT_MS);
  const [modelAttestation, setModelAttestation] = useState<ModelAttestationResult | null>(null);
  const [verifyingModel, setVerifyingModel] = useState(false);

  const [updaterAvailable] = useState(updaterRuntimeAvailable);
  const [updateCheck, setUpdateCheck] = useState<UpdateCheck | null>(null);
  const [updateCancelNotice, setUpdateCancelNotice] = useState<string | null>(null);
  const updateAsync = useGuardedAsync<UpdateCheck>(UPDATE_CHECK_TIMEOUT_MS);
  const [updateInstall, setUpdateInstall] = useState<UpdateInstallState>({ kind: 'idle' });

  const [activeWorkflow, setActiveWorkflow] = useState<WorkflowId>('verify');

  const mountedRef = useRef(true);
  const verifySeqRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const workflowItems = useMemo<readonly SideNavItem<WorkflowId>[]>(() => {
    const items: SideNavItem<WorkflowId>[] = [
      {
        id: 'verify',
        label: PT_PT.app.workflows.verify.navLabel,
        icon: <ShieldCheck size={16} strokeWidth={1.75} />,
      },
    ];
    if (nativeAvailable) {
      items.push({
        id: 'gguf',
        label: PT_PT.app.workflows.gguf.navLabel,
        icon: <Cpu size={16} strokeWidth={1.75} />,
      });
    }
    if (updaterAvailable) {
      items.push({
        id: 'updates',
        label: PT_PT.app.workflows.updates.navLabel,
        icon: <Download size={16} strokeWidth={1.75} />,
      });
    }
    return items;
  }, [nativeAvailable, updaterAvailable]);

  const resolvedWorkflow: WorkflowId =
    activeWorkflow === 'gguf' && !nativeAvailable
      ? 'verify'
      : activeWorkflow === 'updates' && !updaterAvailable
        ? 'verify'
        : activeWorkflow;

  // biome-ignore lint/correctness/useExhaustiveDependencies: wasmAttempt intentionally re-triggers local verifier load on retry
  useEffect(() => {
    let cancelled = false;
    let activeApi: VerifyApi | null = null;
    loadVerify().then(
      (api) => {
        if (cancelled) {
          api.dispose?.();
          return;
        }
        activeApi = api;
        setWasm({ kind: 'ready', api });
      },
      (error: unknown) => {
        if (!cancelled) {
          setWasm({
            kind: 'failed',
            error: mapWasmLoadError(error),
          });
        }
      },
    );
    return () => {
      cancelled = true;
      activeApi?.dispose?.();
    };
  }, [wasmAttempt]);

  const onRetryWasm = useCallback(() => {
    if (wasm.kind === 'loading') return;
    setWasm({ kind: 'loading' });
    setWasmAttempt((attempt) => attempt + 1);
  }, [wasm.kind]);

  const onFilesSelected = useCallback((files: File[]) => {
    void parseIntakeFiles(files).then((result) => {
      if (!mountedRef.current) return;
      if (result.attestationJson !== undefined) {
        setAttestationJson(result.attestationJson);
        setAttestationTouched(false);
      }
      if (result.trustRootJson !== undefined) {
        setTrustRootJson(result.trustRootJson);
        setTrustRootTouched(false);
      }

      if (result.attached.length > 0) {
        setAttachedFiles((previous) => {
          let next = [...previous];
          for (const item of result.attached) {
            if (item.role === 'bundle') {
              next = [item];
            } else {
              next = next.filter(
                (existing) => existing.role !== 'bundle' && existing.role !== item.role,
              );
              next.push(item);
            }
          }
          return next;
        });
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

  const onRemoveFile = useCallback((file: AttachedFileMeta) => {
    setAttachedFiles((previous) => previous.filter((item) => item.id !== file.id));
    if (file.role === 'attestation' || file.role === 'bundle') {
      setAttestationJson('');
    }
    if (file.role === 'trust-root' || file.role === 'bundle') {
      setTrustRootJson('');
    }
    setIntakeErrors([]);
    setIntakeAnnouncement(PT_PT.app.attestationForm.fileRemovedAnnouncement(file.name));
  }, []);

  const verifyAttestationNow = useCallback(
    (api: VerifyApi, nextAttestation: string, nextTrustRoot: string) => {
      const seq = ++verifySeqRef.current;
      setVerifying(true);
      let pending: Promise<AttestationReport>;
      try {
        pending = Promise.resolve(api.verifyAttestation(nextAttestation, nextTrustRoot));
      } catch (error: unknown) {
        if (!mountedRef.current || verifySeqRef.current !== seq) return;
        setReport(null);
        setVerifiedInputs(null);
        setFailure(mapVerificationError(error));
        setVerifying(false);
        return;
      }
      pending.then(
        (nextReport) => {
          if (!mountedRef.current || verifySeqRef.current !== seq) return;
          setReport(nextReport);
          setVerifiedInputs({
            attestationJson: nextAttestation,
            trustRootJson: nextTrustRoot,
          });
          setFailure(null);
          setReportAnnouncementSeq((prev) => prev + 1);
          setVerifying(false);
        },
        (error: unknown) => {
          if (!mountedRef.current || verifySeqRef.current !== seq) return;
          setReport(null);
          setVerifiedInputs(null);
          setFailure(mapVerificationError(error));
          setVerifying(false);
        },
      );
    },
    [],
  );

  const attestationError = attestationTouched ? validateAttestationField(attestationJson) : null;
  const trustRootError = trustRootTouched ? validateTrustRootField(trustRootJson) : null;
  const trustRootValid = validateTrustRootField(trustRootJson) === null;
  const canVerify =
    wasm.kind === 'ready' && !verifying && attestationJson.trim() !== '' && trustRootValid;

  const onSubmit = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (!canVerify || wasm.kind !== 'ready') return;
      verifyAttestationNow(wasm.api, attestationJson, trustRootJson);
    },
    [canVerify, wasm, attestationJson, trustRootJson, verifyAttestationNow],
  );

  const onRetryVerification = useCallback(() => {
    if (!canVerify || wasm.kind !== 'ready') return;
    verifyAttestationNow(wasm.api, attestationJson, trustRootJson);
  }, [canVerify, wasm, attestationJson, trustRootJson, verifyAttestationNow]);

  const onClearVerificationFailure = useCallback(() => {
    setFailure(null);
  }, []);

  const onLoadSample = useCallback(() => {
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

  const runInspectPath = useCallback(
    (targetPath: string) => {
      const trimmed = targetPath.trim();
      if (!nativeAvailable || trimmed === '' || inspectAsync.isRunning) return;

      setInspectCancelNotice(null);
      setModelAttestation(null);
      void inspectAsync
        .run(({ signal, timeoutMs }) => inspectGgufModel(trimmed, { signal, timeoutMs }))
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
            setInspectedPath(targetPath);
            return;
          }
          if (outcome.value.kind === 'cancelled') {
            setInspectCancelNotice('Inspecção cancelada. Pode tentar novamente.');
            return;
          }
          setInspection(outcome.value);
          setInspectedPath(targetPath);
        });
    },
    [nativeAvailable, inspectAsync],
  );

  const onInspect = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      runInspectPath(modelPath);
    },
    [modelPath, runInspectPath],
  );

  const onCancelInspect = useCallback(() => {
    inspectAsync.cancel();
  }, [inspectAsync]);

  const onRetryInspection = useCallback(() => {
    runInspectPath(modelPath);
  }, [modelPath, runInspectPath]);

  const onClearInspection = useCallback(() => {
    setInspection(null);
    setInspectedPath(null);
  }, []);

  const onPickModelFile = useCallback(() => {
    if (!nativeAvailable || picking || inspectAsync.isRunning) return;
    setPicking(true);
    setPickError(null);
    void pickGgufModelFile().then((result) => {
      if (!mountedRef.current) return;
      setPicking(false);
      if (result.kind === 'selected') {
        setModelPath(result.path);
        runInspectPath(result.path);
      } else if (result.kind === 'failed') {
        setPickError(result.message);
      }
    });
  }, [nativeAvailable, picking, inspectAsync.isRunning, runInspectPath]);

  useEffect(() => {
    if (!nativeAvailable) return;
    return subscribeGgufFileDrop({
      onEnter: () => setGgufDragging(true),
      onLeave: () => setGgufDragging(false),
      onDrop: (droppedPath) => {
        setGgufDragging(false);
        setPickError(null);
        setModelPath(droppedPath);
        setActiveWorkflow('gguf');
        runInspectPath(droppedPath);
      },
      onError: (message) => {
        setGgufDragging(false);
        setPickError(message);
      },
    });
  }, [nativeAvailable, runInspectPath]);

  const onVerifyModel = useCallback(() => {
    if (!nativeAvailable || verifyingModel || inspection?.kind !== 'inspected') return;
    if (attestationJson.trim() === '') return;

    setVerifyingModel(true);
    void verifyModelAttestation(inspection.inspection.path, attestationJson, trustRootJson).then(
      (result) => {
        if (!mountedRef.current) return;
        setModelAttestation(result);
        setVerifyingModel(false);
      },
    );
  }, [nativeAvailable, verifyingModel, inspection, attestationJson, trustRootJson]);

  const checking = updateAsync.isRunning;
  const installingUpdate = updateInstall.kind === 'installing';

  const onCheckUpdate = useCallback(() => {
    if (!updaterAvailable || updateAsync.isRunning || installingUpdate) return;
    setUpdateCancelNotice(null);
    setUpdateInstall({ kind: 'idle' });
    void updateAsync
      .run(({ signal, timeoutMs }) => checkForUpdate({ signal, timeoutMs }))
      .then((outcome) => {
        if (outcome.status === 'unmounted') return;
        if (outcome.status === 'cancelled') {
          setUpdateCancelNotice('Consulta de actualizações cancelada. Pode tentar novamente.');
          return;
        }
        if (outcome.status === 'timed-out') {
          setUpdateCheck({
            kind: 'failed',
            message: formatTimeoutMessage('A consulta de actualizações', outcome.timeoutMs),
          });
          return;
        }
        if (outcome.value.kind === 'cancelled') {
          setUpdateCancelNotice('Consulta de actualizações cancelada. Pode tentar novamente.');
          return;
        }
        setUpdateCheck(outcome.value);
      });
  }, [updaterAvailable, updateAsync, installingUpdate]);

  const onCancelUpdate = useCallback(() => {
    updateAsync.cancel();
  }, [updateAsync]);

  const onClearUpdateCheck = useCallback(() => {
    setUpdateCheck(null);
  }, []);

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
      if (!mountedRef.current) return;
      setUpdateInstall({ kind: 'installing', progress });
    }).then((result) => {
      if (!mountedRef.current) return;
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

  const reportStatus = failure === null && report !== null ? formatReportStatus(report) : '';
  const inspectionStatus =
    !inspecting && inspection !== null ? formatInspectionStatus(inspection) : '';
  const updateStatus =
    !checking && updateCheck !== null ? formatUpdateCheckStatus(updateCheck) : '';

  const topNavRootStatus =
    wasm.kind === 'ready' ? 'verified' : wasm.kind === 'failed' ? 'error' : 'pending';
  const isDesktopRuntime = nativeAvailable || updaterAvailable;
  const selectedFileName = basenameFromPath(modelPath);

  return (
    <div className="app-shell">
      <TopNav
        rootStatus={topNavRootStatus}
        rootLabel={PT_PT.app.header.verifierStatus[wasm.kind]}
        actions={<ThemeToggle />}
      />

      <div className="app-shell__body">
        <SideNav
          className="app-shell__sidenav"
          items={workflowItems}
          active={resolvedWorkflow}
          onSelect={setActiveWorkflow}
          footer={
            <div className="app-shell__rail-footer">
              <div className="app-shell__rail-brand">{PT_PT.shell.brand}</div>
              <div className="app-shell__rail-runtime">
                {isDesktopRuntime ? PT_PT.app.shell.runtimeDesktop : PT_PT.app.shell.runtimeBrowser}
              </div>
            </div>
          }
        />

        <main className="app__main">
          <div className="app__workspace">
            {resolvedWorkflow === 'verify' && (
              <>
                <header className="app__view-header">
                  <div className="app__brand">
                    <ArkheBrandMark />
                    <h1 className="app__title">{PT_PT.app.workflows.verify.title}</h1>
                  </div>
                  <p className="app__lede">{PT_PT.app.workflows.verify.lede}</p>
                  <div
                    className="app__badge-row"
                    role="status"
                    aria-live="polite"
                    aria-atomic="true"
                  >
                    <WasmStatusBadge state={wasm} />
                  </div>
                  {!isDesktopRuntime && (
                    <p className="app__hint app__capability-note" role="note">
                      {PT_PT.app.shell.browserCapabilitiesNote}
                    </p>
                  )}
                </header>

                {wasm.kind === 'failed' && (
                  <Chamber
                    level="canvas"
                    accent="danger"
                    role="alert"
                    heading={PT_PT.app.wasmFailedCard.title}
                    subheading={wasm.error.summary}
                    footer={
                      <Button onClick={onRetryWasm}>{PT_PT.app.wasmFailedCard.retryButton}</Button>
                    }
                  >
                    <div className="app-failure__body">
                      <p className="app-error-hint">{wasm.error.hint}</p>
                      <TechnicalDetails
                        detail={wasm.error.rawDetail}
                        ariaLabel={PT_PT.app.wasmFailedCard.detailsAriaLabel}
                      />
                    </div>
                  </Chamber>
                )}

                <Chamber
                  className={attestationBusy ? 'app-card--busy' : undefined}
                  heading={PT_PT.app.attestationForm.title}
                  subheading={PT_PT.app.attestationForm.description}
                >
                  <form
                    className="app-chamber__form"
                    onSubmit={onSubmit}
                    aria-busy={attestationBusy}
                  >
                    <div className="app-form__fields">
                      <FileDropzone
                        accept=".json,application/json"
                        multiple
                        label={PT_PT.app.attestationForm.dropzoneLabel}
                        description={PT_PT.app.attestationForm.dropzoneDescription}
                        buttonLabel={PT_PT.app.attestationForm.dropzoneButton}
                        invalid={intakeErrors.length > 0}
                        statusAnnouncement={intakeAnnouncement}
                        onFilesSelected={onFilesSelected}
                      />

                      {intakeErrors.length > 0 && (
                        <div className="app-intake__errors" role="alert">
                          {intakeErrors.map((message) => (
                            <p key={message} className="app-intake__error-item">
                              {message}
                            </p>
                          ))}
                        </div>
                      )}

                      {attachedFiles.length > 0 && (
                        <ul
                          className="app-intake__files"
                          aria-label={PT_PT.app.attestationForm.loadedFilesAriaLabel}
                        >
                          {attachedFiles.map((file) => (
                            <li key={file.id} className="app-intake__file-row">
                              <div className="app-intake__file-info">
                                <span className="app-intake__file-name">{file.name}</span>
                                <span className="app-intake__file-size">
                                  {formatFileSize(file.size)}
                                </span>
                                <Badge status="verified">{roleLabel(file.role)}</Badge>
                              </div>
                              <IconButton
                                size="sm"
                                aria-label={PT_PT.app.attestationForm.removeFileAriaLabel(
                                  file.name,
                                )}
                                onClick={() => onRemoveFile(file)}
                              >
                                <X size={15} strokeWidth={1.75} aria-hidden="true" />
                              </IconButton>
                            </li>
                          ))}
                        </ul>
                      )}

                      <div className="app-disclosure">
                        <button
                          type="button"
                          className="app-disclosure__trigger"
                          aria-expanded={manualOpen}
                          aria-controls="manual-json-editor"
                          onClick={() => setManualOpen((open) => !open)}
                        >
                          <span>{PT_PT.app.attestationForm.manualEditorToggle}</span>
                          {manualOpen ? (
                            <ChevronDown
                              size={15}
                              strokeWidth={1.75}
                              className="app-disclosure__chevron"
                              aria-hidden="true"
                            />
                          ) : (
                            <ChevronRight
                              size={15}
                              strokeWidth={1.75}
                              className="app-disclosure__chevron"
                              aria-hidden="true"
                            />
                          )}
                        </button>

                        <div
                          id="manual-json-editor"
                          className="app-disclosure__panel"
                          hidden={!manualOpen}
                        >
                          <div className="app-form__field">
                            <label htmlFor="attestation" className="app-form__label">
                              {PT_PT.app.attestationForm.attestationLabel}
                            </label>
                            <Textarea
                              id="attestation"
                              name="attestation"
                              monospace
                              rows={6}
                              value={attestationJson}
                              onChange={(event) => setAttestationJson(event.target.value)}
                              onBlur={() => setAttestationTouched(true)}
                              aria-invalid={attestationError !== null ? 'true' : undefined}
                              aria-describedby={
                                attestationError !== null ? 'attestation-error' : undefined
                              }
                              placeholder={PT_PT.app.attestationForm.attestationPlaceholder}
                              autoComplete="off"
                              spellCheck={false}
                            />
                            {attestationError !== null && (
                              <p id="attestation-error" className="app-form__error">
                                {attestationError}
                              </p>
                            )}
                          </div>
                          <div className="app-form__field">
                            <label htmlFor="trust-root" className="app-form__label">
                              {PT_PT.app.attestationForm.trustRootLabel}
                            </label>
                            <Textarea
                              id="trust-root"
                              name="trust-root"
                              monospace
                              rows={4}
                              value={trustRootJson}
                              onChange={(event) => setTrustRootJson(event.target.value)}
                              onBlur={() => setTrustRootTouched(true)}
                              aria-invalid={trustRootError !== null ? 'true' : undefined}
                              aria-describedby={
                                trustRootError !== null ? 'trust-root-error' : undefined
                              }
                              placeholder={PT_PT.app.attestationForm.trustRootPlaceholder}
                              autoComplete="off"
                              spellCheck={false}
                            />
                            {trustRootError !== null && (
                              <p id="trust-root-error" className="app-form__error">
                                {trustRootError}
                              </p>
                            )}
                          </div>
                        </div>
                      </div>
                    </div>

                    <div className="app-chamber__footer-actions">
                      <Button type="submit" disabled={!canVerify} aria-busy={attestationBusy}>
                        {attestationBusy && <Spinner />}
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
                        {attestationBusyHint}
                      </span>
                    </div>
                  </form>
                  {attestationBusy && attestationBusyHint !== null && (
                    <IndeterminateProgressBar label={attestationBusyHint} />
                  )}
                </Chamber>

                {failure !== null && (
                  <Chamber
                    level="canvas"
                    accent="danger"
                    role="alert"
                    heading={PT_PT.app.verificationFailureCard.title}
                    subheading={failure.summary}
                    footer={
                      <div className="app-failure__actions">
                        <Button type="button" variant="ghost" onClick={onClearVerificationFailure}>
                          Limpar
                        </Button>
                        <Button type="button" onClick={onRetryVerification} disabled={!canVerify}>
                          Tentar novamente
                        </Button>
                      </div>
                    }
                  >
                    <div className="app-failure__body">
                      <p className="app-error-hint">{failure.hint}</p>
                      <TechnicalDetails
                        detail={failure.rawDetail}
                        ariaLabel={PT_PT.app.verificationFailureCard.detailsAriaLabel}
                      />
                    </div>
                  </Chamber>
                )}

                {report !== null && <ReportCard report={report} stale={reportStale} />}
              </>
            )}

            {resolvedWorkflow === 'gguf' && nativeAvailable && (
              <>
                <header className="app__view-header">
                  <div className="app__brand">
                    <ArkheBrandMark />
                    <h1 className="app__title">{PT_PT.app.workflows.gguf.title}</h1>
                  </div>
                  <p className="app__lede">{PT_PT.app.workflows.gguf.lede}</p>
                </header>

                <Chamber
                  className={inspecting ? 'app-card--busy' : undefined}
                  heading={PT_PT.app.ggufForm.title}
                  subheading={PT_PT.app.ggufForm.description}
                  actions={<Badge status="verified">{PT_PT.app.ggufForm.badgeAvailable}</Badge>}
                >
                  <form
                    className="app-chamber__form"
                    onSubmit={onInspect}
                    aria-busy={inspecting || picking}
                  >
                    <div className="app-form__fields">
                      <div
                        data-slot="gguf-dropzone"
                        data-dragging={ggufDragging ? 'true' : 'false'}
                        data-disabled="false"
                        className={`app-gguf-dropzone${ggufDragging ? ' app-gguf-dropzone--dragging' : ''}`}
                      >
                        <span className="app-gguf-dropzone__icon" aria-hidden="true">
                          <Upload size={18} strokeWidth={1.75} />
                        </span>
                        <div className="app-gguf-dropzone__copy">
                          <p className="app-gguf-dropzone__title">
                            {ggufDragging
                              ? 'Largue o ficheiro .gguf aqui para inspeccionar'
                              : 'Arraste um ficheiro .gguf para esta janela ou escolha do disco'}
                          </p>
                          <p className="app-gguf-dropzone__subtitle">
                            A leitura corre localmente no processo nativo — os bytes nunca saem do
                            dispositivo.
                          </p>
                        </div>
                        <Button
                          type="button"
                          variant="secondary"
                          onClick={onPickModelFile}
                          disabled={picking || inspecting}
                        >
                          <FolderOpen size={15} strokeWidth={1.75} aria-hidden="true" />
                          <span>Escolher ficheiro…</span>
                        </Button>
                      </div>

                      {selectedFileName !== '' && (
                        <div data-slot="gguf-selected-file" className="app-gguf-selected">
                          <div className="app-gguf-selected__info">
                            <FileCode2
                              size={16}
                              strokeWidth={1.75}
                              className="app-gguf-selected__icon"
                              aria-hidden="true"
                            />
                            <span className="app-gguf-selected__name">{selectedFileName}</span>
                          </div>
                        </div>
                      )}

                      {pickError !== null && (
                        <div className="app-intake__errors" role="alert">
                          <p className="app-intake__error-item">{pickError}</p>
                        </div>
                      )}

                      <div className="app-form__field">
                        <label htmlFor="model-path" className="app-form__label">
                          {PT_PT.app.ggufForm.pathLabel}
                        </label>
                        <Input
                          id="model-path"
                          name="model-path"
                          value={modelPath}
                          onChange={(event) => setModelPath(event.target.value)}
                          placeholder={PT_PT.app.ggufForm.pathPlaceholder}
                          autoComplete="off"
                          spellCheck={false}
                        />
                      </div>
                    </div>

                    <div className="app-chamber__footer-actions">
                      <Button
                        type="submit"
                        disabled={modelPath.trim() === '' || inspecting}
                        aria-busy={inspecting}
                      >
                        {inspecting && <Spinner />}
                        {PT_PT.app.ggufForm.submitButton}
                      </Button>
                      {inspecting && (
                        <Button type="button" variant="secondary" onClick={onCancelInspect}>
                          Cancelar
                        </Button>
                      )}
                      <span className="app__hint" role="status" aria-live="polite">
                        {inspecting ? PT_PT.app.ggufForm.inspectingHint : inspectCancelNotice}
                      </span>
                    </div>
                  </form>
                  {inspecting && (
                    <IndeterminateProgressBar label={PT_PT.app.ggufForm.inspectingHint} />
                  )}
                </Chamber>

                {inspection !== null && inspection.kind !== 'cancelled' && (
                  <InspectionCard
                    result={inspection}
                    stale={inspectionStale}
                    nativeAvailable={nativeAvailable}
                    hasAttestation={attestationJson.trim() !== ''}
                    verifyingModel={verifyingModel}
                    modelAttestation={modelAttestation}
                    onVerifyModel={onVerifyModel}
                    onRetry={onRetryInspection}
                    onClear={onClearInspection}
                    canRetry={nativeAvailable && modelPath.trim() !== '' && !inspecting}
                  />
                )}
              </>
            )}

            {resolvedWorkflow === 'updates' && updaterAvailable && (
              <>
                <header className="app__view-header">
                  <div className="app__brand">
                    <ArkheBrandMark />
                    <h1 className="app__title">{PT_PT.app.workflows.updates.title}</h1>
                  </div>
                  <p className="app__lede">{PT_PT.app.workflows.updates.lede}</p>
                </header>

                <Chamber
                  className={checking ? 'app-card--busy' : undefined}
                  heading={PT_PT.app.updatesCard.title}
                  subheading={PT_PT.app.updatesCard.description}
                  actions={<Badge status="verified">{PT_PT.app.updatesCard.badgeAvailable}</Badge>}
                >
                  <div className="app-form__actions">
                    <div className="app-form__actions-group">
                      <Button
                        type="button"
                        onClick={onCheckUpdate}
                        disabled={checking || installingUpdate}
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
                    </div>
                    <span className="app__hint" role="status" aria-live="polite">
                      {checking
                        ? PT_PT.app.updatesCard.checkingHint
                        : updateInstall.kind === 'installing'
                          ? PT_PT.app.updatesCard.installingHint
                          : updateCancelNotice}
                    </span>
                  </div>
                  {checking && (
                    <IndeterminateProgressBar label={PT_PT.app.updatesCard.checkingHint} />
                  )}
                </Chamber>

                {updateCheck !== null && updateCheck.kind !== 'cancelled' && (
                  <UpdateResultCard
                    result={updateCheck}
                    onRetry={onCheckUpdate}
                    onClear={onClearUpdateCheck}
                    checking={checking}
                    installState={updateInstall}
                    onRequestInstall={onRequestInstallUpdate}
                    onConfirmInstall={onConfirmInstallUpdate}
                    onCancelInstall={onCancelInstallUpdate}
                  />
                )}
              </>
            )}

            <div className="app__sr-only" role="status" aria-live="polite" aria-atomic="true">
              {reportStatus !== '' ? <span key={reportAnnouncementSeq}>{reportStatus}</span> : null}
            </div>
            {nativeAvailable && (
              <div className="app__sr-only" role="status" aria-live="polite" aria-atomic="true">
                {inspectionStatus}
              </div>
            )}
            {updaterAvailable && (
              <div className="app__sr-only" role="status" aria-live="polite" aria-atomic="true">
                {updateStatus}
              </div>
            )}
          </div>
        </main>
      </div>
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

function getReportVerdict(report: AttestationReport) {
  const failed = STAGES.filter((stage) => !report[stage.key]).length;
  const verdict = report.ok
    ? VERDICTS.verified
    : failed === STAGES.length
      ? VERDICTS.error
      : VERDICTS.partial;
  const summary = report.ok
    ? PT_PT.app.reportCard.allStagesPassed
    : PT_PT.app.reportCard.stagesFailed(failed, STAGES.length);
  return { verdict, summary };
}

function formatReportStatus(report: AttestationReport): string {
  const { verdict, summary } = getReportVerdict(report);
  return `${PT_PT.app.reportCard.title}: ${verdict.label}. ${summary}`;
}

function formatInspectionStatus(result: InspectionResult): string {
  if (result.kind === 'failed' || result.kind === 'cancelled') return '';
  if (result.kind === 'unavailable') {
    return `${PT_PT.app.inspectionCard.unavailableTitle}.`;
  }
  const badge = result.inspection.header.ok
    ? PT_PT.app.inspectionCard.headerValidBadge
    : PT_PT.app.inspectionCard.headerInvalidBadge;
  return `${PT_PT.app.inspectionCard.reportTitle}: ${badge}.`;
}

function formatUpdateCheckStatus(result: UpdateCheck): string {
  if (result.kind === 'failed' || result.kind === 'cancelled') return '';
  if (result.kind === 'unavailable') {
    return `${PT_PT.app.updateResultCard.unavailableTitle}.`;
  }
  if (result.kind === 'no-release') {
    return `${PT_PT.app.updateResultCard.noReleaseTitle}.`;
  }
  const available = result.kind === 'available';
  const title = available
    ? PT_PT.app.updateResultCard.availableTitle
    : PT_PT.app.updateResultCard.currentTitle;
  const badge = available
    ? PT_PT.app.updateResultCard.availableBadge(result.update.version)
    : PT_PT.app.updateResultCard.currentBadge;
  return `${title}: ${badge}. ${updateSummary(result.update, available)}`;
}

function ReportCard({ report, stale = false }: { report: AttestationReport; stale?: boolean }) {
  const { verdict, summary } = getReportVerdict(report);
  const mappedError = report.error !== null ? mapVerificationError(report.error) : null;

  return (
    <Chamber
      className={stale ? 'app-result-card app-result-card--stale' : 'app-result-card'}
      data-stale={stale ? 'true' : undefined}
      heading={PT_PT.app.reportCard.title}
      subheading={summary}
      actions={
        <div className="app-result__badges">
          {stale && <Badge status="partial">{PT_PT.app.staleBadge}</Badge>}
          <Badge status={verdict.status}>{verdict.label}</Badge>
        </div>
      }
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

interface InspectionCardProps {
  result: Exclude<InspectionResult, { kind: 'cancelled' }>;
  stale?: boolean;
  nativeAvailable: boolean;
  hasAttestation: boolean;
  verifyingModel: boolean;
  modelAttestation: ModelAttestationResult | null;
  onVerifyModel: () => void;
  onRetry: () => void;
  onClear: () => void;
  canRetry: boolean;
}

function InspectionCard({
  result,
  stale = false,
  nativeAvailable,
  hasAttestation,
  verifyingModel,
  modelAttestation,
  onVerifyModel,
  onRetry,
  onClear,
  canRetry,
}: InspectionCardProps) {
  const staleClass = stale ? 'app-result-card app-result-card--stale' : 'app-result-card';
  const staleAttr = stale ? 'true' : undefined;

  if (result.kind === 'unavailable') {
    return (
      <Chamber
        level="canvas"
        className={staleClass}
        data-stale={staleAttr}
        heading={PT_PT.app.inspectionCard.unavailableTitle}
        subheading={PT_PT.app.inspectionCard.unavailableDescription}
        actions={stale ? <Badge status="partial">{PT_PT.app.staleBadge}</Badge> : undefined}
      >
        <p className="app__hint">{PT_PT.app.inspectionCard.unavailableDescription}</p>
      </Chamber>
    );
  }

  if (result.kind === 'failed') {
    const mapped = mapGgufError(result.message);
    return (
      <Chamber
        level="canvas"
        accent="danger"
        role="alert"
        className={staleClass}
        data-stale={staleAttr}
        heading={PT_PT.app.inspectionCard.failedTitle}
        subheading={mapped.summary}
        actions={stale ? <Badge status="partial">{PT_PT.app.staleBadge}</Badge> : undefined}
        footer={
          <div className="app-failure__actions">
            <Button type="button" variant="ghost" onClick={onClear}>
              Limpar
            </Button>
            <Button type="button" onClick={onRetry} disabled={!canRetry}>
              Tentar novamente
            </Button>
          </div>
        }
      >
        <div className="app-failure__body">
          <p className="app-error-hint">{mapped.hint}</p>
          <TechnicalDetails
            detail={mapped.rawDetail}
            ariaLabel={PT_PT.app.inspectionCard.failedDetailsAriaLabel}
          />
        </div>
      </Chamber>
    );
  }

  return (
    <InspectionReportCard
      inspection={result.inspection}
      stale={stale}
      nativeAvailable={nativeAvailable}
      hasAttestation={hasAttestation}
      verifyingModel={verifyingModel}
      modelAttestation={modelAttestation}
      onVerifyModel={onVerifyModel}
    />
  );
}

interface InspectionReportCardProps {
  inspection: ModelInspection;
  stale?: boolean;
  nativeAvailable: boolean;
  hasAttestation: boolean;
  verifyingModel: boolean;
  modelAttestation: ModelAttestationResult | null;
  onVerifyModel: () => void;
}

function InspectionReportCard({
  inspection,
  stale = false,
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

  return (
    <Chamber
      className={stale ? 'app-result-card app-result-card--stale' : 'app-result-card'}
      data-stale={stale ? 'true' : undefined}
      heading={PT_PT.app.inspectionCard.reportTitle}
      subheading={
        <>
          {PT_PT.app.inspectionCard.readFromPrefix}{' '}
          <code className="app__code">{inspection.path}</code>
        </>
      }
      actions={
        <div className="app-result__badges">
          {stale && <Badge status="partial">{PT_PT.app.staleBadge}</Badge>}
          <Badge status={header.ok ? 'verified' : 'error'}>
            {header.ok
              ? PT_PT.app.inspectionCard.headerValidBadge
              : PT_PT.app.inspectionCard.headerInvalidBadge}
          </Badge>
        </div>
      }
      footer={
        <div className="app-inspect__footer">
          {mappedHeaderError !== null && (
            <div className="app-failure__body">
              <p className="app-result__cause">
                <span className="app-result__cause-term">
                  {PT_PT.app.inspectionCard.headerCauseLabel}{' '}
                </span>
                {mappedHeaderError.summary}
              </p>
              <p className="app-error-hint">{mappedHeaderError.hint}</p>
              <TechnicalDetails
                detail={mappedHeaderError.rawDetail}
                ariaLabel={PT_PT.app.inspectionCard.headerDetailsAriaLabel}
              />
            </div>
          )}

          <div className="app-inspect__actions">
            <Button
              type="button"
              variant="secondary"
              disabled={!nativeAvailable || !hasAttestation || verifyingModel}
              onClick={onVerifyModel}
            >
              Verificar atestação deste modelo
            </Button>
          </div>

          {modelAttestation !== null && <LinkedModelAttestationSummary result={modelAttestation} />}
        </div>
      }
    >
      <dl className="app-inspect__facts">
        <div className="app-inspect__fact">
          <dt className="app-inspect__fact-term">{PT_PT.app.inspectionCard.facts.digest}</dt>
          <dd className="app-inspect__fact-value">
            <div className="app-inspect__digest-row">
              <code className="app-inspect__digest-code">{inspection.digest_hex}</code>
              <Button type="button" variant="ghost" size="sm" onClick={onCopyDigest}>
                {copied ? (
                  <Check size={14} strokeWidth={1.75} aria-hidden="true" />
                ) : (
                  <Copy size={14} strokeWidth={1.75} aria-hidden="true" />
                )}
                <span>{copied ? 'Copiado' : 'Copiar'}</span>
              </Button>
            </div>
          </dd>
        </div>
        <div className="app-inspect__fact">
          <dt className="app-inspect__fact-term">{PT_PT.app.inspectionCard.facts.bytes}</dt>
          <dd className="app-inspect__fact-value">{formatByteCount(inspection.bytes)}</dd>
        </div>
        <div className="app-inspect__fact">
          <dt className="app-inspect__fact-term">{PT_PT.app.inspectionCard.facts.magic}</dt>
          <dd className="app-inspect__fact-value">
            {header.magic_ok
              ? PT_PT.app.inspectionCard.facts.magicValid
              : PT_PT.app.inspectionCard.facts.magicInvalid}
          </dd>
        </div>
        <div className="app-inspect__fact">
          <dt className="app-inspect__fact-term">{PT_PT.app.inspectionCard.facts.version}</dt>
          <dd className="app-inspect__fact-value">
            {formatLocaleCount(header.version, PT_PT.app.inspectionCard.absentValue)}
          </dd>
        </div>
        <div className="app-inspect__fact">
          <dt className="app-inspect__fact-term">{PT_PT.app.inspectionCard.facts.tensors}</dt>
          <dd className="app-inspect__fact-value">
            {formatLocaleCount(header.tensor_count, PT_PT.app.inspectionCard.absentValue)}
          </dd>
        </div>
        <div className="app-inspect__fact">
          <dt className="app-inspect__fact-term">{PT_PT.app.inspectionCard.facts.metadataKv}</dt>
          <dd className="app-inspect__fact-value">
            {formatLocaleCount(header.metadata_kv_count, PT_PT.app.inspectionCard.absentValue)}
          </dd>
        </div>
      </dl>

      <div className="app__sr-only" role="status" aria-live="polite" aria-atomic="true">
        {copyAnnouncement}
      </div>
    </Chamber>
  );
}

function LinkedModelAttestationSummary({ result }: { result: ModelAttestationResult }) {
  if (result.kind === 'unavailable') {
    return (
      <div className="app-linked" role="status" aria-live="polite">
        <p className="app-result__cause">
          A verificação ligada modelo-atestação requer o runtime Tauri.
        </p>
      </div>
    );
  }

  if (result.kind === 'failed') {
    return (
      <div className="app-linked" data-status="error" role="alert">
        <p className="app-result__cause">
          <span className="app-result__cause-term">Falha ao verificar ligação do modelo: </span>
        </p>
        {/* biome-ignore lint/a11y/useSemanticElements: scrollable <pre> keeps region role for axe scrollable-region-focusable */}
        <pre
          className="app-failure__detail"
          // biome-ignore lint/a11y/noNoninteractiveTabindex: scrollable <pre> must be keyboard-focusable
          tabIndex={0}
          role="region"
          aria-label="Detalhes do erro: ligação do modelo"
        >
          {result.message}
        </pre>
      </div>
    );
  }

  return <LinkedModelReportView report={result.report} />;
}

function LinkedModelReportView({ report }: { report: GgufAttestationReport }) {
  const linkOk = report.link?.ok === true;
  const passedStages = STAGES.filter((stage) => report.attestation[stage.key]).length;

  const checks = [
    { key: 'header', label: 'Cabeçalho GGUF', ok: report.header.ok },
    { key: 'link', label: 'Digest SHA-256', ok: linkOk },
    { key: 'bytes', label: 'Identidade dos bytes', ok: report.payload_is_model },
    {
      key: 'pipeline',
      label: `Pipeline (${passedStages}/${STAGES.length} estágios)`,
      ok: report.attestation.ok,
    },
  ];

  return (
    <div
      className="app-linked"
      data-status={report.ok ? 'verified' : 'error'}
      role="status"
      aria-live="polite"
    >
      <div className="app-linked__summary">
        <span className="app-linked__verdict">
          {report.ok ? (
            <CheckCircle2 size={16} aria-hidden="true" />
          ) : (
            <XCircle size={16} aria-hidden="true" />
          )}
          Ligação modelo-atestação: {report.ok ? 'Verificada' : 'Rejeitada'}
        </span>
        <ul className="app-linked__checks">
          {checks.map((check) => (
            <li key={check.key} className="app-linked__check" data-ok={check.ok ? 'true' : 'false'}>
              {check.ok ? (
                <CheckCircle2 size={14} aria-hidden="true" />
              ) : (
                <XCircle size={14} aria-hidden="true" />
              )}
              <span>{check.label}</span>
            </li>
          ))}
        </ul>
      </div>
      <ul className="app-linked__stages">
        {STAGES.map((stage) => {
          const passed = report.attestation[stage.key];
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
      {report.error !== null && (
        <p className="app-result__cause">
          <span className="app-result__cause-term">Causa: </span>
          {report.error}
        </p>
      )}
    </div>
  );
}

/**
 * O resultado da consulta de actualizações — os cinco casos do
 * [`UpdateCheck`](./updater-adapter.ts), cada um com o **seu próprio** texto.
 */
export interface UpdateResultCardProps {
  result: Exclude<UpdateCheck, { kind: 'cancelled' }>;
  onRetry: () => void;
  onClear?: () => void;
  checking: boolean;
  installState?: UpdateInstallState;
  onRequestInstall?: () => void;
  onConfirmInstall?: () => void;
  onCancelInstall?: () => void;
}

function formatUpdateBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1).replace('.', ',')} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1).replace('.', ',')} MB`;
}

function formatUpdateProgressStats(progress: UpdateDownloadProgress | null): string | null {
  if (progress === null) return null;
  if (progress.total !== null && progress.total > 0) {
    const clamped = Math.min(progress.downloaded, progress.total);
    const percent = Math.min(100, Math.round((clamped / progress.total) * 100));
    return `${percent}% · ${formatUpdateBytes(clamped)} / ${formatUpdateBytes(progress.total)}`;
  }
  if (progress.downloaded > 0) {
    return formatUpdateBytes(progress.downloaded);
  }
  return null;
}

const DEFAULT_INSTALL_STATE: UpdateInstallState = { kind: 'idle' };

export function UpdateResultCard({
  result,
  onRetry,
  onClear,
  checking,
  installState = DEFAULT_INSTALL_STATE,
  onRequestInstall,
  onConfirmInstall,
  onCancelInstall,
}: UpdateResultCardProps) {
  const staleClass = checking ? 'app-result-card app-result-card--stale' : 'app-result-card';
  const staleAttr = checking ? 'true' : undefined;

  if (result.kind === 'failed') {
    const mapped = mapUpdateError(result.message);
    return (
      <Chamber
        level="canvas"
        accent="danger"
        role="alert"
        className={staleClass}
        data-stale={staleAttr}
        heading={PT_PT.app.updateResultCard.failedTitle}
        subheading={mapped.summary}
        actions={
          <div className="app-result__badges">
            {checking && <Badge status="partial">{PT_PT.app.staleBadge}</Badge>}
            <Badge status="error">{PT_PT.app.updateResultCard.failedBadge}</Badge>
          </div>
        }
        footer={
          <div className="app-failure__actions">
            {onClear && (
              <Button type="button" variant="ghost" onClick={onClear}>
                Limpar
              </Button>
            )}
            <Button
              type="button"
              variant="secondary"
              onClick={onRetry}
              disabled={checking || installState.kind === 'installing'}
            >
              {PT_PT.app.updateResultCard.retryButton}
            </Button>
          </div>
        }
      >
        <div className="app-failure__body">
          <p className="app-error-hint">{mapped.hint}</p>
          <TechnicalDetails
            detail={mapped.rawDetail}
            ariaLabel={PT_PT.app.updateResultCard.failedDetailsAriaLabel}
          />
        </div>
      </Chamber>
    );
  }

  if (result.kind === 'unavailable') {
    return (
      <Chamber
        level="canvas"
        className={staleClass}
        data-stale={staleAttr}
        heading={PT_PT.app.updateResultCard.unavailableTitle}
        subheading={PT_PT.app.updateResultCard.unavailableDescription}
        actions={
          <div className="app-result__badges">
            {checking && <Badge status="partial">{PT_PT.app.staleBadge}</Badge>}
            <Badge status="pending">{PT_PT.app.updateResultCard.unavailableBadge}</Badge>
          </div>
        }
      >
        <p className="app__hint">{PT_PT.app.updateResultCard.unavailableDescription}</p>
      </Chamber>
    );
  }

  if (result.kind === 'no-release') {
    return (
      <Chamber
        level="canvas"
        className={staleClass}
        data-stale={staleAttr}
        heading={PT_PT.app.updateResultCard.noReleaseTitle}
        subheading={PT_PT.app.updateResultCard.noReleaseDescription}
        actions={
          <div className="app-result__badges">
            {checking && <Badge status="partial">{PT_PT.app.staleBadge}</Badge>}
            <Badge status="pending">{PT_PT.app.updateResultCard.noReleaseBadge}</Badge>
          </div>
        }
      >
        <p className="app__hint">{PT_PT.app.updateResultCard.noReleaseDescription}</p>
      </Chamber>
    );
  }

  const available = result.kind === 'available';
  const progress = installState.kind === 'installing' ? installState.progress : null;
  const progressTotal =
    progress !== null && progress.total !== null && progress.total > 0 ? progress.total : null;
  const progressValue =
    progress !== null && progressTotal !== null
      ? Math.min(progress.downloaded, progressTotal)
      : undefined;
  const progressLabel =
    progress === null
      ? PT_PT.app.updateResultCard.startingDownloadLabel
      : progress.phase === 'finished'
        ? PT_PT.app.updateResultCard.finalizingInstallLabel
        : PT_PT.app.updateResultCard.downloadingLabel;
  const progressStats = formatUpdateProgressStats(progress);
  const mappedInstallError =
    installState.kind === 'failed' ? mapUpdateError(installState.message) : null;

  return (
    <Chamber
      className={staleClass}
      data-stale={staleAttr}
      heading={
        available
          ? PT_PT.app.updateResultCard.availableTitle
          : PT_PT.app.updateResultCard.currentTitle
      }
      subheading={updateSummary(result.update, available)}
      actions={
        <div className="app-result__badges">
          {checking && <Badge status="partial">{PT_PT.app.staleBadge}</Badge>}
          <Badge status={available ? 'partial' : 'verified'}>
            {available
              ? PT_PT.app.updateResultCard.availableBadge(result.update.version)
              : PT_PT.app.updateResultCard.currentBadge}
          </Badge>
        </div>
      }
      footer={
        available ? (
          <div className="app-update__footer">
            {installState.kind === 'idle' && (
              <div className="app-update__actions">
                <Button type="button" onClick={onRequestInstall} disabled={checking}>
                  {PT_PT.app.updateResultCard.installButton}
                </Button>
              </div>
            )}

            {installState.kind === 'confirming' && (
              <>
                <div className="app-update__notice" role="status" aria-live="polite">
                  <p className="app-result__cause">
                    {PT_PT.app.updateResultCard.confirmInstallNotice(result.update.version)}
                  </p>
                </div>
                <div className="app-update__actions">
                  <Button type="button" onClick={onConfirmInstall} disabled={checking}>
                    {PT_PT.app.updateResultCard.confirmInstallButton}
                  </Button>
                  <Button type="button" variant="secondary" onClick={onCancelInstall}>
                    {PT_PT.app.updateResultCard.cancelInstallButton}
                  </Button>
                </div>
              </>
            )}

            {installState.kind === 'installing' && (
              <>
                <div className="app-update__progress-section" role="status" aria-live="polite">
                  <div className="app-update__progress-header">
                    <span className="app-update__progress-label">{progressLabel}</span>
                    {progressStats !== null && (
                      <span className="app-update__progress-stats">{progressStats}</span>
                    )}
                  </div>
                  <progress
                    className="app-update__progress"
                    value={progressValue}
                    max={progressTotal ?? undefined}
                    aria-label={PT_PT.app.updateResultCard.progressAriaLabel}
                  />
                </div>
                <div className="app-update__actions">
                  <Button type="button" disabled aria-busy="true">
                    {PT_PT.app.updateResultCard.installButton}
                  </Button>
                </div>
              </>
            )}

            {installState.kind === 'installed' && (
              <div
                className="app-update__notice app-update__notice--installed"
                role="status"
                aria-live="polite"
              >
                <div className="app-result__heading">
                  <span className="app-update__progress-label">
                    {PT_PT.app.updateResultCard.installedRestartNotice(installState.update.version)}
                  </span>
                  <Badge status="verified">{PT_PT.app.updateResultCard.installedBadge}</Badge>
                </div>
              </div>
            )}

            {installState.kind === 'failed' && mappedInstallError !== null && (
              <>
                <div className="app-update__error" role="alert">
                  <p className="app-result__cause">
                    <span className="app-result__cause-term">
                      {PT_PT.app.updateResultCard.installFailedTitle}:{' '}
                    </span>
                    {mappedInstallError.summary}
                  </p>
                  <p className="app-error-hint">{mappedInstallError.hint}</p>
                  <TechnicalDetails
                    detail={mappedInstallError.rawDetail}
                    ariaLabel={PT_PT.app.updateResultCard.installFailedDetailsAriaLabel}
                  />
                </div>
                <div className="app-update__actions">
                  <Button type="button" onClick={onConfirmInstall} disabled={checking}>
                    {PT_PT.app.updateResultCard.retryButton}
                  </Button>
                  <Button type="button" variant="secondary" onClick={onCancelInstall}>
                    {PT_PT.app.updateResultCard.cancelInstallButton}
                  </Button>
                </div>
              </>
            )}
          </div>
        ) : undefined
      }
    >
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
          <dt className="app-inspect__fact-term">{PT_PT.app.updateResultCard.facts.publishedAt}</dt>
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
    </Chamber>
  );
}

function updateSummary(update: UpdateInfo, available: boolean): string {
  return available
    ? PT_PT.app.updateResultCard.availableSummary(update.currentVersion, update.version)
    : PT_PT.app.updateResultCard.currentSummary(update.currentVersion, update.version);
}
