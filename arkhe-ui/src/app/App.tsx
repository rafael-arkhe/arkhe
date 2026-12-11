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
import { ChevronDown, ChevronRight, X } from 'lucide-react';
import { type FormEvent, useCallback, useEffect, useId, useRef, useState } from 'react';

import { PT_PT } from '../i18n/pt-PT';
import {
  type MappedError,
  mapGgufError,
  mapUpdateError,
  mapVerificationError,
  mapWasmLoadError,
} from './error-mapper';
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
  type UpdateInstallProgress,
  updaterRuntimeAvailable,
} from './updater-adapter';
import { useGuardedAsync } from './useGuardedAsync';
import { type AttestationReport, loadVerify, type VerifyApi } from './verify-adapter';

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

type VerificationMode = 'attestation' | 'model-attestation';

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

function readFileAsText(file: File): Promise<string> {
  if (typeof file.text === 'function') {
    return file.text();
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

function formatTrustRootValidationError(validation: TrustRootValidation): string | null {
  if (!validation.ok) {
    const detail = validation.error ? ` (${validation.error})` : '';
    return `Trust root inválido${detail}. Forneça um array JSON de chaves públicas Ed25519 de 32 bytes em hexadecimal.`;
  }
  if (validation.keyCount === 0) {
    return 'O trust root está vazio. Adicione pelo menos uma chave pública Ed25519 de 32 bytes em hexadecimal.';
  }
  return null;
}

function triggerJsonDownload(filename: string, content: string): void {
  const blob = new Blob([content], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

export function App() {
  const [initialStore] = useState(() => loadTrustRootStore());

  const [wasm, setWasm] = useState<WasmState>({ kind: 'loading' });
  const [wasmAttempt, setWasmAttempt] = useState(0);
  const [attestationJson, setAttestationJson] = useState('');

  const [customProfiles, setCustomProfiles] = useState<TrustRootProfile[]>(
    initialStore.customProfiles,
  );
  const [activeProfileId, setActiveProfileId] = useState<string>(initialStore.activeProfileId);
  const [isDraft, setIsDraft] = useState(false);
  const [trustRootJson, setTrustRootJson] = useState<string>(() => {
    const active = findProfileById(initialStore.customProfiles, initialStore.activeProfileId);
    return active ? active.trustRootJson : getDefaultPreset().trustRootJson;
  });
  const [storageAvailable, setStorageAvailable] = useState(initialStore.storageAvailable);
  const [storageNotice, setStorageNotice] = useState<string | null>(initialStore.notice);
  const [importError, setImportError] = useState<string | null>(null);
  const [profileFormMode, setProfileFormMode] = useState<ProfileFormMode>('closed');
  const [profileNameDraft, setProfileNameDraft] = useState('');

  const importInputRef = useRef<HTMLInputElement | null>(null);

  const [attachedFiles, setAttachedFiles] = useState<AttachedFileMeta[]>([]);
  const [intakeErrors, setIntakeErrors] = useState<string[]>([]);
  const [intakeAnnouncement, setIntakeAnnouncement] = useState('');
  const [manualOpen, setManualOpen] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [report, setReport] = useState<AttestationReport | null>(null);
  const [reportAnnouncementSeq, setReportAnnouncementSeq] = useState(0);
  const [failure, setFailure] = useState<MappedError | null>(null);

  const [nativeAvailable] = useState(nativeInspectionAvailable);
  const [modelPath, setModelPath] = useState('');
  const [inspection, setInspection] = useState<InspectionResult | null>(null);
  const [inspectCancelNotice, setInspectCancelNotice] = useState<string | null>(null);
  const inspectAsync = useGuardedAsync<InspectionResult>(GGUF_INSPECT_TIMEOUT_MS);

  const [updaterAvailable] = useState(updaterRuntimeAvailable);
  const [updateCheck, setUpdateCheck] = useState<UpdateCheck | null>(null);
  const [checking, setChecking] = useState(false);
  const [updateInstall, setUpdateInstall] = useState<UpdateInstallState>({ kind: 'idle' });

  const [activeWorkflow, setActiveWorkflow] = useState<WorkflowId>('verify');

  const mountedRef = useRef(true);
  const verifySeqRef = useRef(0);
  const inspectingRef = useRef(false);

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

  const allProfiles = useMemo(
    () => [...BUILT_IN_TRUST_ROOT_PRESETS, ...customProfiles],
    [customProfiles],
  );

  const activeProfile = useMemo(
    () => findProfileById(customProfiles, activeProfileId) ?? getDefaultPreset(),
    [customProfiles, activeProfileId],
  );

  const persistStore = useCallback(
    (nextCustomProfiles: TrustRootProfile[], nextActiveId: string) => {
      const result = saveTrustRootStore({
        customProfiles: nextCustomProfiles,
        activeProfileId: nextActiveId,
      });
      setStorageAvailable(result.ok);
      if (result.notice !== null) {
        setStorageNotice(result.notice);
      }
    },
    [],
  );

  const trustRootValidation: TrustRootValidation | null = useMemo(() => {
    if (wasm.kind !== 'ready') return null;
    try {
      return wasm.api.validateTrustRoot(trustRootJson);
    } catch (error: unknown) {
      return {
        ok: false,
        keyCount: 0,
        fingerprints: [],
        error: error instanceof Error ? error.message : String(error),
      };
    }
  }, [wasm, trustRootJson]);

  const trustRootValid = Boolean(trustRootValidation?.ok && trustRootValidation.keyCount > 0);

  const trustRootError = useMemo(() => {
    if (importError !== null) return importError;
    if (trustRootValidation === null) return null;
    return formatTrustRootValidationError(trustRootValidation);
  }, [importError, trustRootValidation]);

  const onRetryWasm = useCallback(() => {
    if (wasm.kind === 'loading') return;
    setWasm({ kind: 'loading' });
    setWasmAttempt((attempt) => attempt + 1);
  }, [wasm.kind]);

  const verifyAttestationNow = useCallback(
    (api: VerifyApi, nextAttestation: string, nextTrustRoot: string) => {
      try {
        setReport(api.verifyAttestation(nextAttestation, nextTrustRoot));
        setFailure(null);
      } catch (error: unknown) {
        // O crate não lança sobre bytes não confiáveis; o que pode falhar aqui
        // é a interpretação do relatório — e isso é um bug, não um veredito.
        setReport(null);
        setFailure(error instanceof Error ? error.message : String(error));
      }
    },
    [],
  );

  const onSelectProfile = useCallback(
    (profile: TrustRootProfile) => {
      setActiveProfileId(profile.id);
      setTrustRootJson(profile.trustRootJson);
      setIsDraft(false);
      setImportError(null);
      setProfileFormMode('closed');
      persistStore(customProfiles, profile.id);
    },
    [customProfiles, persistStore],
  );

  const onTrustRootJsonChange = useCallback(
    (nextValue: string) => {
      setTrustRootJson(nextValue);
      setImportError(null);
      if (!activeProfile.readonly && !isDraft) {
        const nextProfiles = updateCustomProfileJson(customProfiles, activeProfile.id, nextValue);
        setCustomProfiles(nextProfiles);
        persistStore(nextProfiles, activeProfile.id);
      } else {
        setIsDraft(true);
      }
    },
    [activeProfile, customProfiles, isDraft, persistStore],
  );

  const onOpenCreateProfile = useCallback(() => {
    setProfileNameDraft(isDraft ? '' : `${activeProfile.name} (cópia)`);
    setProfileFormMode('create');
  }, [activeProfile.name, isDraft]);

  const onOpenRenameProfile = useCallback(() => {
    if (activeProfile.readonly || isDraft) return;
    setProfileNameDraft(activeProfile.name);
    setProfileFormMode('rename');
  }, [activeProfile, isDraft]);

  const onSaveProfileForm = useCallback(() => {
    const trimmedName = profileNameDraft.trim();
    if (trimmedName === '') return;

    if (profileFormMode === 'create') {
      if (!trustRootValid) return;
      const created = createCustomProfile(trimmedName, trustRootJson);
      const nextProfiles = [...customProfiles, created];
      setCustomProfiles(nextProfiles);
      setActiveProfileId(created.id);
      setIsDraft(false);
      setImportError(null);
      setProfileFormMode('closed');
      setProfileNameDraft('');
      persistStore(nextProfiles, created.id);
      return;
    }

    if (profileFormMode === 'rename' && !activeProfile.readonly) {
      const nextProfiles = renameCustomProfile(customProfiles, activeProfile.id, trimmedName);
      setCustomProfiles(nextProfiles);
      setProfileFormMode('closed');
      setProfileNameDraft('');
      persistStore(nextProfiles, activeProfile.id);
    }
  }, [
    activeProfile,
    customProfiles,
    persistStore,
    profileFormMode,
    profileNameDraft,
    trustRootJson,
    trustRootValid,
  ]);

  const onDeleteActiveProfile = useCallback(() => {
    if (activeProfile.readonly || isDraft) return;
    const nextProfiles = deleteCustomProfile(customProfiles, activeProfile.id);
    const fallbackPreset = getDefaultPreset();
    setCustomProfiles(nextProfiles);
    setActiveProfileId(fallbackPreset.id);
    setTrustRootJson(fallbackPreset.trustRootJson);
    setIsDraft(false);
    setImportError(null);
    setProfileFormMode('closed');
    persistStore(nextProfiles, fallbackPreset.id);
  }, [activeProfile, customProfiles, isDraft, persistStore]);

  const onExportActiveProfile = useCallback(() => {
    const label = isDraft ? 'trust-root-personalizado' : activeProfile.name;
    triggerJsonDownload(buildExportFilename(label), formatTrustRootForExport(trustRootJson));
  }, [activeProfile.name, isDraft, trustRootJson]);

  const onImportProfileFileChange = useCallback(
    (event: ChangeEvent<HTMLInputElement>) => {
      const file = event.target.files?.[0];
      event.target.value = '';
      if (!file) return;

      void readTrustRootImportFile(file).then((result) => {
        if (!result.ok) {
          setImportError(result.error);
          return;
        }

        if (wasm.kind === 'ready') {
          const validation = wasm.api.validateTrustRoot(result.text);
          const errorMessage = formatTrustRootValidationError(validation);
          if (errorMessage !== null) {
            setTrustRootJson(result.text);
            setIsDraft(true);
            setImportError(`Ficheiro "${file.name}": ${errorMessage}`);
            return;
          }

          const created = createCustomProfile(result.suggestedName, result.text);
          const nextProfiles = [...customProfiles, created];
          setCustomProfiles(nextProfiles);
          setActiveProfileId(created.id);
          setTrustRootJson(created.trustRootJson);
          setIsDraft(false);
          setImportError(null);
          setProfileFormMode('closed');
          persistStore(nextProfiles, created.id);
          return;
        }

        setTrustRootJson(result.text);
        setIsDraft(true);
        setImportError(null);
      });
    },
    [customProfiles, persistStore, wasm],
  );

  const onFilesSelected = useCallback((files: File[]) => {
    void parseIntakeFiles(files).then((result) => {
      if (!mountedRef.current) return;
      if (result.attestationJson !== undefined) {
        setAttestationJson(result.attestationJson);
      }
      if (result.trustRootJson !== undefined) {
        setTrustRootJson(result.trustRootJson);
        setIsDraft(true);
        setImportError(null);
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
      let invocation: Promise<AttestationReport> | AttestationReport;
      try {
        invocation = api.verifyAttestation(nextAttestation, nextTrustRoot);
      } catch (error: unknown) {
        if (!mountedRef.current || verifySeqRef.current !== seq) return;
        setReport(null);
        setFailure(mapVerificationError(error));
        setVerifying(false);
        return;
      }
      if (file.role === 'trust-root' || file.role === 'bundle') {
        const fallback = findProfileById(customProfiles, activeProfileId) ?? getDefaultPreset();
        setTrustRootJson(fallback.trustRootJson);
        setIsDraft(false);
        setImportError(null);
      }
      setIntakeErrors([]);
      setIntakeAnnouncement(`${file.name} removido.`);
    },
    [],
  );

  const canVerify = wasm.kind === 'ready' && attestationJson.trim() !== '' && trustRootValid;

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
    setActiveProfileId(DEV_LOCAL_PRESET_ID);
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
      setActiveProfileId(DEV_LOCAL_PRESET_ID);
      setTrustRootJson(nextTrustRoot);
      setIsDraft(false);
      setImportError(null);
      persistStore(customProfiles, DEV_LOCAL_PRESET_ID);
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
    <div className="app">
      <header className="app__header">
        <div className="app__header-top">
          <h1 className="app__title">{PT_PT.app.header.title}</h1>
          <ThemeToggle />
        </div>
        <p className="app__lede">
          O veredito é calculado localmente por um módulo WebAssembly derivado do crate{' '}
          <code className="app__code">arkhe-verify-wasm</code> (alvo{' '}
          <code className="app__code">web</code>) ou pelo núcleo nativo Tauri. Nada do que se
          escreve abaixo é enviado a um servidor.
        </p>
        <div className="app__badge-row" role="status" aria-live="polite" aria-atomic="true">
          <WasmStatusBadge state={wasm} />
          <Badge status={nativeAvailable ? 'verified' : 'pending'}>
            {nativeAvailable ? 'núcleo nativo: disponível' : 'núcleo nativo: indisponível'}
          </Badge>
        </div>
      </header>

      <main className="app__main">
        {wasm.kind === 'failed' && (
          <Card variant="surface" role="alert" className="app-failure-card">
            <CardHeader>
              <CardTitle as="h2">{PT_PT.app.wasmFailedCard.title}</CardTitle>
              <CardDescription>{wasm.error.summary}</CardDescription>
            </CardHeader>
            <CardContent className="app-failure__body">
              <p className="app-error-hint">{wasm.error.hint}</p>
              <TechnicalDetails
                detail={wasm.error.rawDetail}
                ariaLabel={PT_PT.app.wasmFailedCard.detailsAriaLabel}
              />
            </CardContent>
            <CardFooter className="app-failure__actions">
              <Button type="button" variant="secondary" onClick={onRetryWasm}>
                {PT_PT.app.wasmFailedCard.retryButton}
              </Button>
            </CardFooter>
          </Card>
        )}

        <Card>
          <form onSubmit={onSubmit} aria-busy={wasm.kind === 'loading' || verifying}>
            <CardHeader>
              <CardTitle as="h2">{PT_PT.app.attestationForm.title}</CardTitle>
              <CardDescription>{PT_PT.app.attestationForm.description}</CardDescription>
            </CardHeader>
            <CardContent className="app-form__fields">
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

        <main className="app__main">
          <div className="app__workspace">
            {resolvedWorkflow === 'verify' && (
              <>
                <header className="app__view-header">
                  <h1 className="app__title">{PT_PT.app.workflows.verify.title}</h1>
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
                  heading={PT_PT.app.attestationForm.title}
                  subheading={PT_PT.app.attestationForm.description}
                >
                  <form
                    className="app-chamber__form"
                    onSubmit={onSubmit}
                    aria-busy={wasm.kind === 'loading' || verifying}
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
                        <span className="app-intake__file-size">{formatFileSize(file.size)}</span>
                        <Badge status="verified">{roleLabel(file.role)}</Badge>
                      </div>
                      <IconButton
                        size="sm"
                        aria-label={PT_PT.app.attestationForm.removeFileAriaLabel(file.name)}
                        onClick={() => onRemoveFile(file)}
                      >
                        {PT_PT.app.attestationForm.tamperDemoButton}
                      </Button>
                      <span className="app__hint" role="status" aria-live="polite">
                        {wasm.kind === 'loading'
                          ? PT_PT.app.attestationForm.loadingHint
                          : verifying
                            ? PT_PT.app.attestationForm.verifyingHint
                            : null}
                      </span>
                    </div>
                  </form>
                </Chamber>

                {failure !== null && (
                  <Chamber
                    level="canvas"
                    accent="danger"
                    role="alert"
                    heading={PT_PT.app.verificationFailureCard.title}
                    subheading={failure.summary}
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

                {report !== null && <ReportCard report={report} />}
              </>
            )}

            {resolvedWorkflow === 'gguf' && nativeAvailable && (
              <>
                <header className="app__view-header">
                  <h1 className="app__title">{PT_PT.app.workflows.gguf.title}</h1>
                  <p className="app__lede">{PT_PT.app.workflows.gguf.lede}</p>
                </header>

                <Chamber
                  heading={PT_PT.app.ggufForm.title}
                  subheading={PT_PT.app.ggufForm.description}
                  actions={<Badge status="verified">{PT_PT.app.ggufForm.badgeAvailable}</Badge>}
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

                <div id="manual-json-editor" className="app-disclosure__panel" hidden={!manualOpen}>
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
                      aria-describedby={attestationError !== null ? 'attestation-error' : undefined}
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
                      aria-describedby={trustRootError !== null ? 'trust-root-error' : undefined}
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

        <Card>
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
              <CardDescription>{PT_PT.app.ggufForm.description}</CardDescription>
            </CardHeader>
            <CardContent className="app-form__fields">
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

        <Card>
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
    : failed === STAGES.length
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
          <CardTitle as="h2">{PT_PT.app.inspectionCard.failedTitle}</CardTitle>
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

  return (
    <Chamber
      heading={PT_PT.app.inspectionCard.reportTitle}
      subheading={
        <>
          {PT_PT.app.inspectionCard.readFromPrefix}{' '}
          <code className="app__code">{inspection.path}</code>
        </>
      }
      actions={
        <Badge status={header.ok ? 'verified' : 'error'}>
          {header.ok
            ? PT_PT.app.inspectionCard.headerValidBadge
            : PT_PT.app.inspectionCard.headerInvalidBadge}
        </Badge>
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
          <dd className="app-inspect__fact-value">{inspection.bytes}</dd>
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
          <dd className="app-inspect__fact-value">{ausenteOu(header.version)}</dd>
        </div>
        <div className="app-inspect__fact">
          <dt className="app-inspect__fact-term">{PT_PT.app.inspectionCard.facts.tensors}</dt>
          <dd className="app-inspect__fact-value">{ausenteOu(header.tensor_count)}</dd>
        </div>
        <div className="app-inspect__fact">
          <dt className="app-inspect__fact-term">{PT_PT.app.inspectionCard.facts.metadataKv}</dt>
          <dd className="app-inspect__fact-value">{ausenteOu(header.metadata_kv_count)}</dd>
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
              <Badge status={passed ? 'verified' : 'error'}>{passed ? 'confere' : 'falha'}</Badge>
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
  result: UpdateCheck;
  onRetry: () => void;
  checking: boolean;
  installState: UpdateInstallState;
  onRequestInstall: () => void;
  onConfirmInstall: () => void;
  onCancelInstall: () => void;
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

export function UpdateResultCard({
  result,
  onRetry,
  checking,
  installState,
  onRequestInstall,
  onConfirmInstall,
  onCancelInstall,
}: UpdateResultCardProps) {
  if (result.kind === 'failed') {
    const mapped = mapUpdateError(result.message);
    return (
      <Card variant="surface" role="alert" className="app-failure-card">
        <CardHeader>
          <div className="app-result__heading">
            <CardTitle as="h2">{PT_PT.app.updateResultCard.failedTitle}</CardTitle>
            <Badge status="error">{PT_PT.app.updateResultCard.failedBadge}</Badge>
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
    <Card>
      <CardHeader>
        <div className="app-result__heading">
          <CardTitle as="h2">
            {available
              ? PT_PT.app.updateResultCard.availableTitle
              : PT_PT.app.updateResultCard.currentTitle}
          </CardTitle>
          <Badge status={available ? 'partial' : 'verified'}>
            {available
              ? PT_PT.app.updateResultCard.availableBadge(result.update.version)
              : PT_PT.app.updateResultCard.currentBadge}
          </Badge>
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
              {result.update.publishedAt ?? PT_PT.app.updateResultCard.facts.notDeclared}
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
        </CardFooter>
      )}
    </Card>
  );
}

function updateSummary(update: UpdateInfo, available: boolean): string {
  return available
    ? PT_PT.app.updateResultCard.availableSummary(update.currentVersion, update.version)
    : PT_PT.app.updateResultCard.currentSummary(update.currentVersion, update.version);
}
