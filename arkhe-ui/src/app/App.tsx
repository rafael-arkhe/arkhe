import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
  FileDropzone,
  IconButton,
  Input,
  Textarea,
  ThemeToggle,
} from '@arkhe/ui';
import {
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  FileText,
  FileUp,
  Pencil,
  Save,
  ShieldCheck,
  Trash2,
  Upload,
  X,
  XCircle,
} from 'lucide-react';
import {
  type ChangeEvent,
  type FormEvent,
  useCallback,
  useEffect,
  useId,
  useMemo,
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
  BUILT_IN_TRUST_ROOT_PRESETS,
  buildExportFilename,
  createCustomProfile,
  DEV_LOCAL_PRESET_ID,
  deleteCustomProfile,
  findProfileById,
  formatTrustRootForExport,
  getDefaultPreset,
  loadTrustRootStore,
  readTrustRootImportFile,
  renameCustomProfile,
  saveTrustRootStore,
  type TrustRootProfile,
  updateCustomProfileJson,
} from './trust-root-store';
import {
  checkForUpdate,
  type UpdateCheck,
  type UpdateInfo,
  updaterRuntimeAvailable,
} from './updater-adapter';
import {
  type AttestationReport,
  loadVerify,
  type TrustRootValidation,
  type VerifyApi,
} from './verify-adapter';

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

type ProfileFormMode = 'closed' | 'create' | 'rename';

/** Extrai o nome do ficheiro de um caminho POSIX ou Windows para o strip de confirmação. */
function basenameFromPath(path: string): string {
  const trimmed = path.trim();
  if (trimmed === '') return '';
  const parts = trimmed.split(/[\\/]+/).filter(Boolean);
  return parts[parts.length - 1] ?? trimmed;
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
  const [report, setReport] = useState<AttestationReport | null>(null);
  const [reportAnnouncementSeq, setReportAnnouncementSeq] = useState(0);
  const [failure, setFailure] = useState<MappedError | null>(null);

  const [nativeAvailable] = useState(nativeInspectionAvailable);
  const [modelPath, setModelPath] = useState('');
  const [pickingModel, setPickingModel] = useState(false);
  const [pickError, setPickError] = useState<string | null>(null);
  const [isDraggingGguf, setIsDraggingGguf] = useState(false);
  const [inspection, setInspection] = useState<InspectionResult | null>(null);
  const [inspecting, setInspecting] = useState(false);
  const inspectingRef = useRef(false);
  const [modelAttestation, setModelAttestation] = useState<ModelAttestationResult | null>(null);
  const [verifyingModel, setVerifyingModel] = useState(false);

  const [updaterAvailable] = useState(updaterRuntimeAvailable);
  const [updateCheck, setUpdateCheck] = useState<UpdateCheck | null>(null);
  const [checking, setChecking] = useState(false);

  // biome-ignore lint/correctness/useExhaustiveDependencies: wasmAttempt intentionally re-triggers local verifier load on retry
  useEffect(() => {
    let cancelled = false;
    loadVerify().then(
      (api) => {
        if (!cancelled) setWasm({ kind: 'ready', api });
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
        setReportAnnouncementSeq((seq) => seq + 1);
        setFailure(null);
      } catch (error: unknown) {
        setReport(null);
        setFailure(mapVerificationError(error));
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

  const onRemoveFile = useCallback(
    (file: AttachedFileMeta) => {
      setAttachedFiles((previous) => previous.filter((item) => item.id !== file.id));
      if (file.role === 'attestation' || file.role === 'bundle') {
        setAttestationJson('');
      }
      if (file.role === 'trust-root' || file.role === 'bundle') {
        const fallback = findProfileById(customProfiles, activeProfileId) ?? getDefaultPreset();
        setTrustRootJson(fallback.trustRootJson);
        setIsDraft(false);
        setImportError(null);
      }
      setIntakeErrors([]);
      setIntakeAnnouncement(PT_PT.app.attestationForm.fileRemovedAnnouncement(file.name));
    },
    [activeProfileId, customProfiles],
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

  const onLoadSample = useCallback(() => {
    setAttestationJson(VALID_SAMPLE_ATTESTATION_JSON);
    setActiveProfileId(DEV_LOCAL_PRESET_ID);
    setTrustRootJson(VALID_SAMPLE_TRUST_ROOT_JSON);
    setIsDraft(false);
    setImportError(null);
    persistStore(customProfiles, DEV_LOCAL_PRESET_ID);
    if (wasm.kind === 'ready') {
      verifyAttestationNow(wasm.api, VALID_SAMPLE_ATTESTATION_JSON, VALID_SAMPLE_TRUST_ROOT_JSON);
    }
  }, [customProfiles, persistStore, wasm, verifyAttestationNow]);

  const onTamperDemo = useCallback(() => {
    if (wasm.kind !== 'ready') return;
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
    verifyAttestationNow(wasm.api, nextAttestation, nextTrustRoot);
  }, [wasm, attestationJson, trustRootJson, customProfiles, persistStore, verifyAttestationNow]);

  const runInspect = useCallback(
    (targetPath: string) => {
      if (!nativeAvailable || targetPath.trim() === '' || inspectingRef.current) return;

      inspectingRef.current = true;
      setInspecting(true);
      setModelAttestation(null);
      inspectGgufModel(targetPath).then((result) => {
        setInspection(result);
        inspectingRef.current = false;
        setInspecting(false);
      });
    },
    [nativeAvailable],
  );

  const onInspect = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      runInspect(modelPath);
    },
    [modelPath, runInspect],
  );

  const onPickModelFile = useCallback(() => {
    if (!nativeAvailable || inspectingRef.current || pickingModel) return;

    setPickingModel(true);
    setPickError(null);
    pickGgufModelFile().then((result) => {
      setPickingModel(false);
      if (result.kind === 'selected') {
        setModelPath(result.path);
        runInspect(result.path);
      } else if (result.kind === 'failed') {
        setPickError(result.message);
      }
    });
  }, [nativeAvailable, pickingModel, runInspect]);

  useEffect(() => {
    if (!nativeAvailable) return;

    return subscribeGgufFileDrop({
      onEnter: () => setIsDraggingGguf(true),
      onLeave: () => setIsDraggingGguf(false),
      onDrop: (droppedPath) => {
        setPickError(null);
        setModelPath(droppedPath);
        runInspect(droppedPath);
      },
    });
  }, [nativeAvailable, runInspect]);

  const onVerifyModel = useCallback(
    (targetPath: string) => {
      if (!nativeAvailable || verifyingModel || attestationJson.trim() === '') return;
      setVerifyingModel(true);
      verifyModelAttestation(targetPath, attestationJson, trustRootJson).then((result) => {
        setModelAttestation(result);
        setVerifyingModel(false);
      });
    },
    [nativeAvailable, verifyingModel, attestationJson, trustRootJson],
  );

  const onCheckUpdate = useCallback(() => {
    if (!updaterAvailable || checking) return;
    setChecking(true);
    checkForUpdate().then((result) => {
      setUpdateCheck(result);
      setChecking(false);
    });
  }, [updaterAvailable, checking]);

  const selectedModelName = basenameFromPath(modelPath);
  const inspectedModelSize =
    inspection?.kind === 'inspected' && inspection.inspection.path === modelPath
      ? formatFileSize(inspection.inspection.bytes)
      : null;

  const reportStatus = failure === null && report !== null ? formatReportStatus(report) : '';
  const inspectionStatus =
    !inspecting && inspection !== null ? formatInspectionStatus(inspection) : '';
  const updateStatus =
    !checking && updateCheck !== null ? formatUpdateCheckStatus(updateCheck) : '';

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

      <main className="app__main">
        {wasm.kind === 'failed' && (
          <Card variant="surface" role="alert">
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
            <CardFooter>
              <Button onClick={onRetryWasm}>{PT_PT.app.wasmFailedCard.retryButton}</Button>
            </CardFooter>
          </Card>
        )}

        <Card>
          <form onSubmit={onSubmit} aria-busy={wasm.kind === 'loading'}>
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
                        <X size={15} strokeWidth={1.75} aria-hidden="true" />
                      </IconButton>
                    </li>
                  ))}
                </ul>
              )}

              {/* Secção: Perfil de trust root */}
              <div className="app-trust-root">
                <div className="app-trust-root__header">
                  <span className="app-form__label" id="trust-root-profile-label">
                    Perfil de trust root
                  </span>
                  <span className="app-trust-root__description">
                    {isDraft
                      ? 'Alterações locais não guardadas (o perfil predefinido permanece inalterado).'
                      : activeProfile.description}
                  </span>
                </div>

                <div className="app-trust-root__bar">
                  {/* biome-ignore lint/a11y/useSemanticElements: segmented preset buttons form an explicit ARIA group */}
                  <div
                    className="app-trust-root__presets"
                    role="group"
                    aria-labelledby="trust-root-profile-label"
                  >
                    {allProfiles.map((profile) => {
                      const selected = !isDraft && activeProfile.id === profile.id;
                      return (
                        <button
                          key={profile.id}
                          type="button"
                          className={`app-trust-root__preset-btn${selected ? ' app-trust-root__preset-btn--active' : ''}`}
                          aria-pressed={selected}
                          onClick={() => onSelectProfile(profile)}
                        >
                          {profile.name}
                        </button>
                      );
                    })}
                  </div>

                  <div className="app-trust-root__actions">
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      onClick={onOpenCreateProfile}
                      disabled={!trustRootValid}
                    >
                      <Save size={14} strokeWidth={1.75} aria-hidden="true" />
                      Guardar perfil
                    </Button>
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      onClick={() => importInputRef.current?.click()}
                    >
                      <Upload size={14} strokeWidth={1.75} aria-hidden="true" />
                      Importar JSON
                    </Button>
                    <input
                      ref={importInputRef}
                      type="file"
                      accept=".json,application/json"
                      className="app-trust-root__file-input"
                      aria-label="Importar trust root JSON"
                      onChange={onImportProfileFileChange}
                    />
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      onClick={onExportActiveProfile}
                      aria-label="Exportar JSON do perfil activo"
                    >
                      <Download size={14} strokeWidth={1.75} aria-hidden="true" />
                      Exportar
                    </Button>
                    {!activeProfile.readonly && !isDraft && (
                      <>
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          onClick={onOpenRenameProfile}
                          aria-label={`Renomear perfil ${activeProfile.name}`}
                        >
                          <Pencil size={14} strokeWidth={1.75} aria-hidden="true" />
                          Renomear
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          onClick={onDeleteActiveProfile}
                          aria-label={`Eliminar perfil ${activeProfile.name}`}
                        >
                          <Trash2 size={14} strokeWidth={1.75} aria-hidden="true" />
                          Eliminar
                        </Button>
                      </>
                    )}
                  </div>
                </div>

                {profileFormMode !== 'closed' && (
                  <div className="app-trust-root__inline-form">
                    <Input
                      id="trust-root-profile-name"
                      aria-label="Nome do perfil de trust root"
                      value={profileNameDraft}
                      onChange={(event) => setProfileNameDraft(event.target.value)}
                      placeholder="Ex.: Equipa Auditoria"
                      autoComplete="off"
                    />
                    <Button
                      type="button"
                      size="sm"
                      onClick={onSaveProfileForm}
                      disabled={
                        profileNameDraft.trim() === '' ||
                        (profileFormMode === 'create' && !trustRootValid)
                      }
                    >
                      {profileFormMode === 'create' ? 'Guardar' : 'Confirmar'}
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      onClick={() => {
                        setProfileFormMode('closed');
                        setProfileNameDraft('');
                      }}
                    >
                      Cancelar
                    </Button>
                  </div>
                )}

                {storageNotice !== null && (
                  <p className="app-trust-root__notice" role="status">
                    {storageNotice}
                  </p>
                )}

                <div className="app-trust-root__summary">
                  <div className="app-trust-root__summary-left">
                    <TrustRootValidationBadge
                      wasmReady={wasm.kind === 'ready'}
                      validation={trustRootValidation}
                    />
                    {trustRootValidation !== null &&
                      trustRootValidation.fingerprints.length > 0 && (
                        <ul
                          className="app-trust-root__fingerprints"
                          aria-label="Impressões digitais das chaves"
                        >
                          {trustRootValidation.fingerprints.map((fingerprint) => (
                            <li key={fingerprint}>
                              <code className="app-trust-root__fingerprint">{fingerprint}</code>
                            </li>
                          ))}
                        </ul>
                      )}
                  </div>

                  <button
                    type="button"
                    className="app-disclosure__inline-trigger"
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
                </div>

                {trustRootError !== null && (
                  <div className="app-intake__errors" role="alert">
                    <p className="app-intake__error-item">{trustRootError}</p>
                  </div>
                )}
              </div>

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
                    placeholder={PT_PT.app.attestationForm.attestationPlaceholder}
                    autoComplete="off"
                    spellCheck={false}
                  />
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
                    onChange={(event) => onTrustRootJsonChange(event.target.value)}
                    placeholder={PT_PT.app.attestationForm.trustRootPlaceholder}
                    autoComplete="off"
                    spellCheck={false}
                    aria-invalid={trustRootError !== null}
                  />
                </div>
              </div>
            </CardContent>
            <CardFooter className="app-form__actions">
              <div className="app-form__actions-group">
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
                  disabled={wasm.kind !== 'ready'}
                >
                  {PT_PT.app.attestationForm.tamperDemoButton}
                </Button>
                <span className="app__hint" role="status" aria-live="polite">
                  {wasm.kind === 'loading' ? PT_PT.app.attestationForm.loadingHint : null}
                </span>
              </div>
              <span className="app-trust-root__storage-label">
                {storageAvailable
                  ? 'Guardado localmente no navegador'
                  : 'Sessão local sem persistência'}
              </span>
            </CardFooter>
          </form>
        </Card>

        <div className="app__sr-only" role="status" aria-live="polite" aria-atomic="true">
          {reportStatus !== '' ? <span key={reportAnnouncementSeq}>{reportStatus}</span> : null}
        </div>

        {failure !== null && (
          <Card variant="surface" role="alert">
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
          </Card>
        )}

        {report !== null && <ReportCard report={report} />}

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
              <div
                data-slot="gguf-dropzone"
                data-dragging={isDraggingGguf ? 'true' : 'false'}
                data-disabled={!nativeAvailable ? 'true' : 'false'}
                className={[
                  'app-gguf-dropzone',
                  isDraggingGguf ? 'app-gguf-dropzone--dragging' : '',
                  !nativeAvailable ? 'app-gguf-dropzone--disabled' : '',
                ]
                  .filter(Boolean)
                  .join(' ')}
              >
                <span className="app-gguf-dropzone__icon" aria-hidden="true">
                  <FileUp size={20} strokeWidth={1.75} />
                </span>
                <div className="app-gguf-dropzone__copy">
                  <p className="app-gguf-dropzone__title">
                    {isDraggingGguf
                      ? 'Largue o ficheiro .gguf para inspeccionar'
                      : 'Arraste um ficheiro .gguf para aqui'}
                  </p>
                  <p className="app-gguf-dropzone__subtitle">
                    {isDraggingGguf
                      ? 'O caminho será preenchido e a inspecção iniciará automaticamente'
                      : 'ou seleccione um modelo local através do diálogo do sistema'}
                  </p>
                </div>
                <Button
                  type="button"
                  variant="secondary"
                  disabled={!nativeAvailable || inspecting || pickingModel}
                  onClick={onPickModelFile}
                >
                  Escolher ficheiro…
                </Button>
              </div>

              {pickError !== null && (
                <div className="app-intake__errors" role="alert">
                  <p className="app-intake__error-item">{pickError}</p>
                </div>
              )}

              {selectedModelName !== '' && (
                <div className="app-gguf-selected" data-slot="gguf-selected-file">
                  <div className="app-gguf-selected__info">
                    <FileText
                      size={16}
                      strokeWidth={1.75}
                      className="app-gguf-selected__icon"
                      aria-hidden="true"
                    />
                    <span className="app-gguf-selected__name">{selectedModelName}</span>
                  </div>
                  {inspectedModelSize !== null && (
                    <span className="app-gguf-selected__size">{inspectedModelSize}</span>
                  )}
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
              {!nativeAvailable && (
                <p className="app__hint" role="note">
                  {PT_PT.app.ggufForm.desktopRequiredNote}
                </p>
              )}
            </CardContent>
            <CardFooter>
              <Button
                type="submit"
                disabled={!nativeAvailable || modelPath.trim() === '' || inspecting}
              >
                {PT_PT.app.ggufForm.submitButton}
              </Button>
              <span className="app__hint" role="status" aria-live="polite">
                {inspecting ? PT_PT.app.ggufForm.inspectingHint : null}
              </span>
            </CardFooter>
          </form>
        </Card>

        <div className="app__sr-only" role="status" aria-live="polite" aria-atomic="true">
          {inspectionStatus}
        </div>

        {inspection !== null && (
          <InspectionCard
            result={inspection}
            nativeAvailable={nativeAvailable}
            hasAttestation={attestationJson.trim() !== ''}
            verifyingModel={verifyingModel}
            modelAttestation={modelAttestation}
            onVerifyModel={onVerifyModel}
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
          <CardFooter>
            <Button
              onClick={onCheckUpdate}
              disabled={!updaterAvailable || checking}
              aria-busy={checking}
            >
              {PT_PT.app.updatesCard.checkButton}
            </Button>
            <span className="app__hint" role="status" aria-live="polite">
              {checking ? PT_PT.app.updatesCard.checkingHint : null}
            </span>
          </CardFooter>
        </Card>

        <div className="app__sr-only" role="status" aria-live="polite" aria-atomic="true">
          {updateStatus}
        </div>

        {updateCheck !== null && (
          <UpdateResultCard result={updateCheck} onRetry={onCheckUpdate} checking={checking} />
        )}
      </main>
    </div>
  );
}

function TrustRootValidationBadge({
  wasmReady,
  validation,
}: {
  wasmReady: boolean;
  validation: TrustRootValidation | null;
}) {
  if (!wasmReady || validation === null) {
    return <Badge status="pending">a validar trust root…</Badge>;
  }
  if (!validation.ok) {
    return <Badge status="error">trust root inválido</Badge>;
  }
  if (validation.keyCount === 0) {
    return <Badge status="error">0 chaves Ed25519</Badge>;
  }
  const label =
    validation.keyCount === 1
      ? '1 chave Ed25519 válida'
      : `${validation.keyCount} chaves Ed25519 válidas`;
  return <Badge status="verified">{label}</Badge>;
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
  if (result.kind === 'failed') return '';
  if (result.kind === 'unavailable') {
    return `${PT_PT.app.inspectionCard.unavailableTitle}.`;
  }
  return `${PT_PT.app.inspectionCard.reportTitle}: ${
    result.inspection.header.ok
      ? PT_PT.app.inspectionCard.headerValidBadge
      : PT_PT.app.inspectionCard.headerInvalidBadge
  }.`;
}

function formatUpdateCheckStatus(result: UpdateCheck): string {
  if (result.kind === 'failed') return '';
  if (result.kind === 'unavailable') {
    return `${PT_PT.app.updateResultCard.unavailableTitle}: ${PT_PT.app.updateResultCard.unavailableBadge}.`;
  }
  if (result.kind === 'no-release') {
    return `${PT_PT.app.updateResultCard.noReleaseTitle}: ${PT_PT.app.updateResultCard.noReleaseBadge}.`;
  }
  const available = result.kind === 'available';
  const heading = available
    ? PT_PT.app.updateResultCard.availableTitle
    : PT_PT.app.updateResultCard.currentTitle;
  const badge = available
    ? PT_PT.app.updateResultCard.availableBadge(result.update.version)
    : PT_PT.app.updateResultCard.currentBadge;
  return `${heading}: ${badge}. ${updateSummary(result.update, available)}`;
}

function ReportCard({ report }: { report: AttestationReport }) {
  const { verdict, summary } = getReportVerdict(report);
  const mappedError = report.error !== null ? mapVerificationError(report.error) : null;

  return (
    <Card>
      <CardHeader>
        <div className="app-result__heading">
          <CardTitle as="h2">{PT_PT.app.reportCard.title}</CardTitle>
          <Badge status={verdict.status}>{verdict.label}</Badge>
        </div>
        <CardDescription>{summary}</CardDescription>
      </CardHeader>
      <CardContent>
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
      </CardContent>
      {mappedError !== null && (
        <CardFooter className="app-failure__body">
          <p className="app-result__cause">
            <span className="app-result__cause-term">{PT_PT.app.reportCard.causeLabel} </span>
            {mappedError.summary}
          </p>
          <p className="app-error-hint">{mappedError.hint}</p>
          <TechnicalDetails
            detail={mappedError.rawDetail}
            ariaLabel={PT_PT.app.reportCard.detailsAriaLabel}
          />
        </CardFooter>
      )}
    </Card>
  );
}

interface InspectionCardProps {
  result: InspectionResult;
  nativeAvailable: boolean;
  hasAttestation: boolean;
  verifyingModel: boolean;
  modelAttestation: ModelAttestationResult | null;
  onVerifyModel: (path: string) => void;
}

function InspectionCard({
  result,
  nativeAvailable,
  hasAttestation,
  verifyingModel,
  modelAttestation,
  onVerifyModel,
}: InspectionCardProps) {
  if (result.kind === 'unavailable') {
    return (
      <Card variant="surface">
        <CardHeader>
          <CardTitle as="h2">{PT_PT.app.inspectionCard.unavailableTitle}</CardTitle>
          <CardDescription>{PT_PT.app.inspectionCard.unavailableDescription}</CardDescription>
        </CardHeader>
      </Card>
    );
  }

  if (result.kind === 'failed') {
    const mapped = mapGgufError(result.message);
    return (
      <Card variant="surface" role="alert">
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
      </Card>
    );
  }

  return (
    <InspectionReportCard
      inspection={result.inspection}
      nativeAvailable={nativeAvailable}
      hasAttestation={hasAttestation}
      verifyingModel={verifyingModel}
      modelAttestation={modelAttestation}
      onVerifyModel={onVerifyModel}
    />
  );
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
  onVerifyModel: (path: string) => void;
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
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  // biome-ignore lint/correctness/useExhaustiveDependencies: reset copy state when inspecting a different digest
  useEffect(() => {
    setCopied(false);
    setCopyAnnouncement('');
    return () => {
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, [inspection.digest_hex]);

  const onCopyDigest = useCallback(() => {
    if (copyTimerRef.current !== null) {
      clearTimeout(copyTimerRef.current);
    }
    const clipboard = navigator.clipboard;
    if (!clipboard || typeof clipboard.writeText !== 'function') {
      setCopyAnnouncement('Não foi possível copiar o digest SHA-256.');
      return;
    }
    clipboard.writeText(inspection.digest_hex).then(
      () => {
        setCopied(true);
        setCopyAnnouncement('Digest SHA-256 copiado para a área de transferência.');
        copyTimerRef.current = setTimeout(() => {
          setCopied(false);
          copyTimerRef.current = null;
        }, 1800);
      },
      () => {
        setCopied(false);
        setCopyAnnouncement('Não foi possível copiar o digest SHA-256.');
      },
    );
  }, [inspection.digest_hex]);

  const canVerifyModel = nativeAvailable && hasAttestation && !verifyingModel;

  return (
    <Card>
      <CardHeader>
        <div className="app-result__heading">
          <CardTitle as="h2">{PT_PT.app.inspectionCard.reportTitle}</CardTitle>
          <Badge status={header.ok ? 'verified' : 'error'}>
            {header.ok
              ? PT_PT.app.inspectionCard.headerValidBadge
              : PT_PT.app.inspectionCard.headerInvalidBadge}
          </Badge>
        </div>
        <CardDescription>
          {PT_PT.app.inspectionCard.readFromPrefix}{' '}
          <code className="app__code">{inspection.path}</code>
        </CardDescription>
      </CardHeader>
      <CardContent>
        <dl className="app-inspect__facts">
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">{PT_PT.app.inspectionCard.facts.digest}</dt>
            <dd className="app-inspect__fact-value">
              <div className="app-inspect__digest-row">
                <code className="app-inspect__digest-code">{inspection.digest_hex}</code>
                <Button variant="secondary" size="sm" onClick={onCopyDigest}>
                  {copied ? (
                    <Check size={14} aria-hidden="true" />
                  ) : (
                    <Copy size={14} aria-hidden="true" />
                  )}
                  {copied ? 'Copiado' : 'Copiar'}
                </Button>
                <span className="app__sr-only" role="status" aria-live="polite">
                  {copyAnnouncement}
                </span>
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
      </CardContent>
      <CardFooter className="app-inspect__footer">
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
            onClick={() => onVerifyModel(inspection.path)}
            disabled={!canVerifyModel}
            aria-busy={verifyingModel}
          >
            <ShieldCheck size={16} aria-hidden="true" />
            Verificar atestação deste modelo
          </Button>
          {verifyingModel && (
            <span className="app-result__cause" role="status" aria-live="polite">
              a verificar ligação modelo-atestação…
            </span>
          )}
          {!verifyingModel && !hasAttestation && (
            <span className="app-result__cause">
              Preencha a atestação acima para verificar a ligação deste modelo.
            </span>
          )}
        </div>
        {modelAttestation !== null && <LinkedModelAttestationSummary result={modelAttestation} />}
      </CardFooter>
    </Card>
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
          <span className="app-result__cause-term">{PT_PT.app.reportCard.causeLabel} </span>
          {report.error}
        </p>
      )}
    </div>
  );
}

interface UpdateResultCardProps {
  result: UpdateCheck;
  onRetry: () => void;
  checking: boolean;
}

function UpdateResultCard({ result, onRetry, checking }: UpdateResultCardProps) {
  if (result.kind === 'failed') {
    const mapped = mapUpdateError(result.message);
    return (
      <Card variant="surface" role="alert">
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
          <Button type="button" variant="secondary" onClick={onRetry} disabled={checking}>
            {PT_PT.app.updateResultCard.retryButton}
          </Button>
        </CardFooter>
      </Card>
    );
  }

  if (result.kind === 'unavailable') {
    return (
      <Card variant="surface">
        <CardHeader>
          <div className="app-result__heading">
            <CardTitle as="h2">{PT_PT.app.updateResultCard.unavailableTitle}</CardTitle>
            <Badge status="pending">{PT_PT.app.updateResultCard.unavailableBadge}</Badge>
          </div>
          <CardDescription>{PT_PT.app.updateResultCard.unavailableDescription}</CardDescription>
        </CardHeader>
      </Card>
    );
  }

  if (result.kind === 'no-release') {
    return (
      <Card variant="surface">
        <CardHeader>
          <div className="app-result__heading">
            <CardTitle as="h2">{PT_PT.app.updateResultCard.noReleaseTitle}</CardTitle>
            <Badge status="pending">{PT_PT.app.updateResultCard.noReleaseBadge}</Badge>
          </div>
          <CardDescription>{PT_PT.app.updateResultCard.noReleaseDescription}</CardDescription>
        </CardHeader>
      </Card>
    );
  }

  const available = result.kind === 'available';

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
      </CardContent>
      {result.update.notes !== null && (
        <CardFooter>
          <p className="app-result__cause">
            <span className="app-result__cause-term">{PT_PT.app.updateResultCard.notesLabel} </span>
            {result.update.notes}
          </p>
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
