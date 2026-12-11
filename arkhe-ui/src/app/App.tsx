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
import { ChevronDown, ChevronRight, X } from 'lucide-react';
import { type FormEvent, useCallback, useEffect, useState } from 'react';

import { PT_PT } from '../i18n/pt-PT';
import {
  type MappedError,
  mapGgufError,
  mapUpdateError,
  mapVerificationError,
  mapWasmLoadError,
} from './error-mapper';
import {
  type InspectionResult,
  inspectGgufModel,
  type ModelInspection,
  nativeInspectionAvailable,
} from './gguf-adapter';
import {
  type AttachedFileMeta,
  formatFileSize,
  parseIntakeFiles,
  roleLabel,
} from './intake-parser';
import { SAMPLE_ATTESTATION_JSON, SAMPLE_TRUST_ROOT_JSON } from './sample-fixture';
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
import { type AttestationReport, loadVerify, type VerifyApi } from './verify-adapter';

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
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(typeof reader.result === 'string' ? reader.result : '');
    reader.onerror = () => reject(reader.error ?? new Error('falha ao ler o ficheiro'));
    reader.readAsText(file);
  });
}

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
  const [failure, setFailure] = useState<string | null>(null);
  const [draggingField, setDraggingField] = useState<'attestation' | 'trust-root' | null>(null);

  const attestationFileRef = useRef<HTMLInputElement>(null);
  const trustRootFileRef = useRef<HTMLInputElement>(null);

  const [nativeAvailable] = useState(nativeInspectionAvailable);
  const [modelPath, setModelPath] = useState('');
  const [picking, setPicking] = useState(false);
  const [pickError, setPickError] = useState<string | null>(null);
  const [inspection, setInspection] = useState<InspectionResult | null>(null);
  const [inspecting, setInspecting] = useState(false);
  const [modelAttestation, setModelAttestation] = useState<ModelAttestationResult | null>(null);
  const [verifyingModel, setVerifyingModel] = useState(false);

  const [updaterAvailable] = useState(updaterRuntimeAvailable);
  const [updateCheck, setUpdateCheck] = useState<UpdateCheck | null>(null);
  const [checking, setChecking] = useState(false);
  const [updateInstall, setUpdateInstall] = useState<UpdateInstallState>({ kind: 'idle' });

  // biome-ignore lint/correctness/useExhaustiveDependencies: wasmAttempt intentionally re-triggers local verifier load on retry
  useEffect(() => {
    let cancelled = false;
    let activeApi: VerifyApi | null = null;
    loadVerify().then(
      (api) => {
        if (cancelled) return;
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
      activeApi?.dispose();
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
      try {
        setReport(api.verifyAttestation(nextAttestation, nextTrustRoot));
        setFailure(null);
      } catch (error: unknown) {
        setReport(null);
        setFailure(mapVerificationError(error));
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
    [verifying],
  );

  const canVerify = wasm.kind === 'ready' && attestationJson.trim() !== '' && trustRootValid;

  const onSubmit = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (wasm.kind !== 'ready' || verifying) return;
      verifyAttestationNow(wasm.api, attestationJson, trustRootJson);
    },
    [wasm, verifying, attestationJson, trustRootJson, verifyAttestationNow],
  );

  const onLoadSample = useCallback(() => {
    setAttestationJson(VALID_SAMPLE_ATTESTATION_JSON);
    setActiveProfileId(DEV_LOCAL_PRESET_ID);
    setTrustRootJson(VALID_SAMPLE_TRUST_ROOT_JSON);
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
    verifyAttestationNow(wasm.api, nextAttestation, nextTrustRoot);
  }, [wasm, verifying, attestationJson, trustRootJson, verifyAttestationNow]);

  const canVerify = wasm.kind === 'ready' && !verifying && attestationJson.trim() !== '';

  const onInspect = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (!nativeAvailable || modelPath.trim() === '' || inspecting) return;

      inspectingRef.current = true;
      setInspecting(true);
      inspectGgufModel(modelPath).then((result) => {
        setInspection(result);
        inspectingRef.current = false;
        setInspecting(false);
      });
    },
    [nativeAvailable],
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

  return (
    <div className="app">
      <header className="app__header">
        <div className="app__header-top">
          <h1 className="app__title">Verificação de atestações</h1>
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
                label="Arraste os ficheiros de atestação e trust root (.json) ou selecione do computador"
                description="Classificação automática de atestação e trust root · Máx. 5 MB por ficheiro"
                buttonLabel="Selecionar ficheiros"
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
                <ul className="app-intake__files" aria-label="Ficheiros carregados">
                  {attachedFiles.map((file) => (
                    <li key={file.id} className="app-intake__file-row">
                      <div className="app-intake__file-info">
                        <span className="app-intake__file-name">{file.name}</span>
                        <span className="app-intake__file-size">{formatFileSize(file.size)}</span>
                        <Badge status="verified">{roleLabel(file.role)}</Badge>
                      </div>
                      <IconButton
                        size="sm"
                        aria-label={`Remover ${file.name}`}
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
                  <span>Editar JSON manualmente</span>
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
                      Atestação (JSON)
                    </label>
                    <Textarea
                      id="attestation"
                      name="attestation"
                      monospace
                      rows={6}
                      value={attestationJson}
                      onChange={(event) => setAttestationJson(event.target.value)}
                      placeholder='{"payload_b64":"…","merkle_root_hex":"…", …}'
                      autoComplete="off"
                      spellCheck={false}
                    />
                  </div>
                  <div className="app-form__field">
                    <label htmlFor="trust-root" className="app-form__label">
                      Trust root (JSON)
                    </label>
                    <Textarea
                      id="trust-root"
                      name="trust-root"
                      monospace
                      rows={4}
                      value={trustRootJson}
                      onChange={(event) => setTrustRootJson(event.target.value)}
                      placeholder='["1f8f…c2","a30b…77"]'
                      autoComplete="off"
                      spellCheck={false}
                    />
                  </div>
                </div>
              </div>
            </CardContent>
            <CardFooter className="app-form__actions">
              <Button type="submit" disabled={!canVerify}>
                Verificar
              </Button>
              <Button type="button" variant="secondary" onClick={onLoadSample}>
                Carregar exemplo válido
              </Button>
              <Button
                type="button"
                variant="ghost"
                onClick={onTamperDemo}
                disabled={wasm.kind !== 'ready'}
              >
                Simular adulteração
              </Button>
              <span className="app__hint" role="status" aria-live="polite">
                {wasm.kind === 'loading' ? 'a carregar o verificador…' : null}
              </span>
            </CardFooter>
          </form>
        </Card>

        {failure !== null && (
          <Card variant="surface" role="alert">
            <CardHeader>
              <CardTitle as="h2">Falha ao verificar</CardTitle>
              <CardDescription>
                Isto não é um veredito: o verificador não chegou a produzir um relatório.
              </CardDescription>
            </CardHeader>
            <CardContent>
              {/* biome-ignore lint/a11y/useSemanticElements: scrollable <pre> keeps region role for axe scrollable-region-focusable */}
              <pre
                className="app-failure__detail"
                // biome-ignore lint/a11y/noNoninteractiveTabindex: scrollable <pre> must be keyboard-focusable
                tabIndex={0}
                role="region"
                aria-label="Detalhes do erro — verificação"
              >
                {failure}
              </pre>
            </CardContent>
          </Card>
        )}

        {report !== null && <ReportCard report={report} />}

        <Card>
          <form onSubmit={onInspect} aria-busy={inspecting}>
            <CardHeader>
              <div className="app-result__heading">
                <CardTitle as="h2">Modelo GGUF — núcleo nativo</CardTitle>
                <Badge status={nativeAvailable ? 'verified' : 'pending'}>
                  {nativeAvailable ? 'núcleo nativo: disponível' : 'núcleo nativo: indisponível'}
                </Badge>
              </div>
              <CardDescription>
                Lê o arquivo <em>no processo Rust</em> e devolve o SHA-256 e o cabeçalho dos{' '}
                <strong>mesmos</strong> bytes, pelo comando{' '}
                <code className="app__code">inspect_gguf_model</code>. Os bytes não atravessam o IPC
                — é por isso que esta rota existe ao lado da do WASM.
              </CardDescription>
            </CardHeader>
            <CardContent className="app-form__fields">
              <div className="app-form__field">
                <label htmlFor="model-path" className="app-form__label">
                  Caminho do modelo
                </label>
                <Input
                  id="model-path"
                  name="model-path"
                  value={modelPath}
                  onChange={(event) => setModelPath(event.target.value)}
                  placeholder="C:\modelos\modelo.gguf"
                  autoComplete="off"
                  spellCheck={false}
                />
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
            <CardFooter>
              <Button
                type="submit"
                disabled={!nativeAvailable || modelPath.trim() === '' || inspecting}
              >
                Inspecionar
              </Button>
              <Button type="button" variant="secondary" onClick={onLoadSample}>
                Carregar exemplo válido
              </Button>
              <Button
                type="button"
                variant="ghost"
                onClick={onTamperDemo}
                disabled={wasm.kind !== 'ready'}
              >
                Simular adulteração
              </Button>
              <span className="app__hint" role="status" aria-live="polite">
                {inspecting ? 'a ler o arquivo…' : null}
              </span>
            </CardFooter>
          </form>
        </Card>

        {inspection !== null && <InspectionCard result={inspection} />}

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
                Não há processo nativo a atender o IPC: esta página está a correr fora do Tauri (no
                navegador), onde não existe o runtime que fala com os relays. A verificação de
                atestações acima continua a funcionar — é WASM. Para procurar actualizações, correr{' '}
                <code className="app__code">npm run tauri:dev</code>.
              </p>
            </CardContent>
          )}
          <CardFooter>
            <Button
              onClick={onCheckUpdate}
              disabled={!updaterAvailable || checking || installingUpdate}
              aria-busy={checking}
            >
              {PT_PT.app.updatesCard.checkButton}
            </Button>
            <span className="app__hint" role="status" aria-live="polite">
              {checking
                ? PT_PT.app.updatesCard.checkingHint
                : installingUpdate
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

function getReportVerdict(report: AttestationReport) {
  const failed = STAGES.filter((stage) => !report[stage.key]).length;
  const verdict = report.ok
    ? VERDICTS.verified
    : failed === STAGES.length
      ? VERDICTS.error
      : VERDICTS.partial;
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

function InspectionCard({ result }: { result: InspectionResult }) {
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

function InspectionReportCard({ inspection }: { inspection: ModelInspection }) {
  const { header } = inspection;
  const mappedHeaderError = header.error !== null ? mapGgufError(header.error) : null;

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
            <dd className="app-inspect__fact-value">{inspection.digest_hex}</dd>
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
      {mappedHeaderError !== null && (
        <CardFooter className="app-failure__body">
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
        </CardFooter>
      )}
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
        <pre
          className="app-failure__detail"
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
 *
 * A separação que importa é entre `failed` e os dois "não há novidade"
 * (`current` e `no-release`). Com os relays a não responder, o `check()`
 * rejeita; apresentar isso como "está actualizado" seria trocar "não consegui
 * perguntar" por "confirmei que não há nada" — a única resposta que este ecrã
 * não pode dar. Os cartões de erro usam `role="alert"`, enquanto os restantes
 * desfechos são anunciados pela região live pré-montada com `role="status"`.
 *
 * `no-release` tem cartão próprio por uma segunda razão, mais fina: o plugin
 * devolve `Ok(None)` tanto para "nada publicado" como para "nenhum asset serve
 * este alvo", e o README dele recomenda tratá-lo como "sem novidade" e ficar
 * calado — bom conselho para um banner automático, insuficiente para uma
 * consulta que o utilizador pediu. Aqui diz-se o que se sabe: não houve nada
 * aplicável, e portanto não houve comparação de versões nenhuma.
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
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1).replace('.', ',')} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(1).replace('.', ',')} MB`;
  const gb = mb / 1024;
  return `${gb.toFixed(2).replace('.', ',')} GB`;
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
                <p className="app-update__restart-hint">
                  {PT_PT.app.updateResultCard.restartHint(result.update.version)}
                </p>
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
