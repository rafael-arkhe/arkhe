import {
  type ChangeEvent,
  type FormEvent,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { ChevronDown, ChevronRight, Download, Pencil, Save, Trash2, Upload, X } from 'lucide-react';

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
} from '@arkhe/ui';

import {
  inspectGgufModel,
  nativeInspectionAvailable,
  type InspectionResult,
  type ModelInspection,
} from './gguf-adapter';
import {
  formatFileSize,
  parseIntakeFiles,
  roleLabel,
  type AttachedFileMeta,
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
  updaterRuntimeAvailable,
  type UpdateCheck,
  type UpdateInfo,
} from './updater-adapter';
import {
  loadVerify,
  type AttestationReport,
  type TrustRootValidation,
  type VerifyApi,
} from './verify-adapter';

/** Os quatro estágios do pipeline, na ordem em que o crate os reporta. */
const STAGES = [
  { key: 'sha256', label: 'Digest SHA-256 do payload' },
  { key: 'signature', label: 'Assinatura Ed25519 contra o trust root' },
  { key: 'inclusion', label: 'Inclusão Merkle (RFC 6962)' },
  { key: 'quorum', label: 'Quórum de testemunhas distintas (≥ 2)' },
] as const;

/**
 * O estado do carregamento do WASM. Três estados explícitos em vez de
 * `api | null` + `error | null`: com dois `null` é possível representar
 * "carregado e falhado ao mesmo tempo", que não existe.
 */
type WasmState =
  | { kind: 'loading' }
  | { kind: 'ready'; api: VerifyApi }
  | { kind: 'failed'; message: string };

type ProfileFormMode = 'closed' | 'create' | 'rename';

/**
 * Mensagem de recurso quando `loadVerify()` rejeita sem texto utilizável
 * (por exemplo, `new Error('')` ou `undefined`). Mantém a região de erro
 * legível e nunca vazia.
 */
const WASM_ERROR_FALLBACK = 'Erro desconhecido ao carregar o verificador WASM.';

function formatWasmLoadError(error: unknown): string {
  const raw =
    error instanceof Error
      ? error.message
      : typeof error === 'string'
        ? error
        : error == null
          ? ''
          : String(error);
  const trimmed = raw.trim();
  return trimmed === '' ? WASM_ERROR_FALLBACK : trimmed;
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
  const [failure, setFailure] = useState<string | null>(null);

  // O núcleo nativo é uma capacidade do ambiente, não um estado que a app
  // controla: pergunta-se uma vez, no primeiro render, e a resposta não muda
  // durante a vida da página.
  const [nativeAvailable] = useState(nativeInspectionAvailable);
  const [modelPath, setModelPath] = useState('');
  const [inspection, setInspection] = useState<InspectionResult | null>(null);
  const [inspecting, setInspecting] = useState(false);

  // O mesmo critério para o updater: é uma capacidade do ambiente. Lido à parte
  // do `nativeAvailable` porque são fronteiras diferentes — o updater é um
  // plugin de terceiros e esta fase só consulta; não descarrega nem instala.
  const [updaterAvailable] = useState(updaterRuntimeAvailable);
  const [updateCheck, setUpdateCheck] = useState<UpdateCheck | null>(null);
  const [checking, setChecking] = useState(false);

  // biome-ignore lint/correctness/useExhaustiveDependencies: wasmAttempt intentionally re-triggers WASM load on retry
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
            message: formatWasmLoadError(error),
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
          .map((item) => `${item.name} carregado como ${roleLabel(item.role)}`)
          .join('; ');
        setIntakeAnnouncement(`${summary}.`);
      } else if (result.errors.length > 0) {
        setIntakeAnnouncement('Nenhum ficheiro válido foi carregado.');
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
      setIntakeAnnouncement(`${file.name} removido.`);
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

  /**
   * O botão fica desactivado durante o pedido, portanto há no máximo um em voo —
   * e não é preciso correlacionar respostas fora de ordem pelo `path` que o
   * comando ecoa. (O eco continua a valer: mostra *que* ficheiro foi lido.)
   */
  const onInspect = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (!nativeAvailable || modelPath.trim() === '' || inspecting) return;

      setInspecting(true);
      // `inspectGgufModel` nunca lança: as três saídas vêm no resultado.
      inspectGgufModel(modelPath).then((result) => {
        setInspection(result);
        setInspecting(false);
      });
    },
    [nativeAvailable, modelPath, inspecting],
  );

  /**
   * A consulta ao plugin de actualização.
   *
   * O botão fica desactivado durante o pedido, portanto há no máximo um em voo —
   * a mesma razão do formulário do modelo acima. E `checkForUpdate` **nunca
   * lança**: as cinco saídas vêm no resultado, incluindo a de "não há runtime
   * Tauri", que é o que um `dist-app` servido no navegador recebe.
   */
  const onCheckUpdate = useCallback(() => {
    if (checking) return;
    setChecking(true);
    checkForUpdate().then((result) => {
      setUpdateCheck(result);
      setChecking(false);
    });
  }, [checking]);

  return (
    <div className="app">
      <header className="app__header">
        <h1 className="app__title">Verificação de atestações</h1>
        <p className="app__lede">
          O veredito é calculado localmente por um módulo WebAssembly derivado do crate{' '}
          <code className="app__code">arkhe-verify-wasm</code> (alvo{' '}
          <code className="app__code">web</code>). Nada do que se escreve abaixo é enviado a um
          servidor.
        </p>
        <div className="app__badge-row" role="status" aria-live="polite" aria-atomic="true">
          <WasmStatusBadge state={wasm} />
        </div>
      </header>

      <main className="app__main">
        {wasm.kind === 'failed' && (
          <Card variant="surface" role="alert">
            <CardHeader>
              <CardTitle as="h2">Falha ao carregar o verificador WASM</CardTitle>
              <CardDescription>
                A verificação de atestações está bloqueada até o módulo WebAssembly carregar.
                Verifique a ligação ou o suporte a WebAssembly e tente novamente.
              </CardDescription>
            </CardHeader>
            <CardContent>
              {/* biome-ignore lint/a11y/useSemanticElements: scrollable <pre> keeps region role for axe scrollable-region-focusable */}
              <pre
                className="app-failure__detail"
                // biome-ignore lint/a11y/noNoninteractiveTabindex: scrollable <pre> must be keyboard-focusable
                tabIndex={0}
                role="region"
                aria-label="Detalhes do erro"
              >
                {wasm.message}
              </pre>
            </CardContent>
            <CardFooter>
              <Button onClick={onRetryWasm}>Tentar novamente</Button>
            </CardFooter>
          </Card>
        )}

        <Card>
          <form onSubmit={onSubmit} aria-busy={wasm.kind === 'loading'}>
            <CardHeader>
              <CardTitle as="h2">Atestação e trust root</CardTitle>
              <CardDescription>
                O JSON da atestação e o perfil de chaves públicas Ed25519 em que se confia.
              </CardDescription>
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
                    onChange={(event) => onTrustRootJsonChange(event.target.value)}
                    placeholder='["1f8f…c2","a30b…77"]'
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
              </div>
              <span className="app-trust-root__storage-label">
                {storageAvailable
                  ? 'Guardado localmente no navegador'
                  : 'Sessão local sem persistência'}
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
              <CardTitle as="h2">Actualizações da aplicação</CardTitle>
              <Badge status={updaterAvailable ? 'verified' : 'pending'}>
                {updaterAvailable ? 'runtime: disponível' : 'runtime: indisponível'}
              </Badge>
            </div>
            <CardDescription>
              Resolve a referência de release publicada em hashtree e diz se há versão mais recente
              para esta plataforma, pelo comando{' '}
              <code className="app__code">plugin:hashtree-updater|check</code>. Este controlo{' '}
              <strong>só lê o manifesto</strong>: não descarrega nem substitui nada.
            </CardDescription>
          </CardHeader>
          {/*
          O botão continua activo fora do Tauri, ao contrário do de inspecção.
          É deliberado: se estivesse desactivado, o estado "indisponível fora do
          Tauri" nunca seria mostrado — e é um dos desfechos que a interface tem
          de saber dizer. Carregar aqui é o que o torna observável no navegador.
        */}
          {!updaterAvailable && (
            <CardContent>
              <p className="app__hint" role="note">
                Não há processo nativo a atender o IPC: esta página está a correr fora do Tauri (no
                navegador), onde não existe o runtime que fala com os relays. O botão funciona na
                mesma e diz isso mesmo — não é um erro de rede nem um "não há novidade". Para
                consultar a sério, correr <code className="app__code">npm run tauri:dev</code>.
              </p>
            </CardContent>
          )}
          <CardFooter>
            <Button onClick={onCheckUpdate} disabled={checking} aria-busy={checking}>
              Procurar actualizações
            </Button>
            <span className="app__hint" role="status" aria-live="polite">
              {checking ? 'a ler o manifesto publicado…' : null}
            </span>
          </CardFooter>
        </Card>

        {updateCheck !== null && <UpdateResultCard result={updateCheck} />}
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

function WasmStatusBadge({ state }: { state: WasmState }) {
  if (state.kind === 'loading') {
    return <Badge status="pending">verificador WASM: a carregar</Badge>;
  }
  if (state.kind === 'failed') {
    return <Badge status="error">verificador WASM: indisponível</Badge>;
  }
  return <Badge status="verified">verificador WASM: pronto</Badge>;
}

const VERDICTS = {
  verified: { status: 'verified', label: 'Verificada' },
  partial: { status: 'partial', label: 'Parcial' },
  error: { status: 'error', label: 'Rejeitada' },
} as const;

function ReportCard({ report }: { report: AttestationReport }) {
  const failed = STAGES.filter((stage) => !report[stage.key]).length;
  const verdict = report.ok
    ? VERDICTS.verified
    : failed === STAGES.length
      ? VERDICTS.error
      : VERDICTS.partial;

  return (
    <Card role="status" aria-live="polite">
      <CardHeader>
        <div className="app-result__heading">
          <CardTitle as="h2">Resultado</CardTitle>
          {/* O texto do badge carrega o significado; a cor só reforça. */}
          <Badge status={verdict.status}>{verdict.label}</Badge>
        </div>
        <CardDescription>
          {report.ok
            ? 'Os quatro estágios do pipeline concordam.'
            : `${failed} de ${STAGES.length} estágios falharam.`}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <ul className="app-result__stages">
          {STAGES.map((stage) => {
            const passed = report[stage.key];
            return (
              <li key={stage.key} className="app-result__stage">
                <span className="app-result__stage-label">{stage.label}</span>
                <Badge status={passed ? 'verified' : 'error'}>{passed ? 'confere' : 'falha'}</Badge>
              </li>
            );
          })}
        </ul>
      </CardContent>
      {report.error !== null && (
        <CardFooter>
          <p className="app-result__cause">
            <span className="app-result__cause-term">Causa: </span>
            {report.error}
          </p>
        </CardFooter>
      )}
    </Card>
  );
}

/**
 * O resultado de uma inspecção nativa — os três casos do [`InspectionResult`].
 *
 * `unavailable` não devia ser alcançável (o botão está desactivado quando não há
 * runtime), mas está tratado por inteiro de propósito: um caso por omissão numa
 * união é exactamente o sítio onde um estado impossível se torna um ecrã em
 * branco. Aqui, se acontecer, diz-se o que aconteceu — e diz-se que **não** é
 * uma falha de leitura, porque não é.
 */
function InspectionCard({ result }: { result: InspectionResult }) {
  if (result.kind === 'unavailable') {
    return (
      <Card variant="surface" role="status">
        <CardHeader>
          <CardTitle as="h2">Inspecção indisponível</CardTitle>
          <CardDescription>
            O pedido foi feito sem um runtime Tauri, portanto não houve processo nativo que pudesse
            ler o arquivo. Isto não é um erro de leitura nem um veredito sobre o modelo.
          </CardDescription>
        </CardHeader>
      </Card>
    );
  }

  if (result.kind === 'failed') {
    return (
      <Card variant="surface" role="alert">
        <CardHeader>
          <CardTitle as="h2">Inspecção não produziu resultado</CardTitle>
          <CardDescription>
            Isto não é um veredito sobre o modelo: o comando não chegou a devolver uma inspecção.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {/* biome-ignore lint/a11y/useSemanticElements: scrollable <pre> keeps region role for axe scrollable-region-focusable */}
          <pre
            className="app-failure__detail"
            // biome-ignore lint/a11y/noNoninteractiveTabindex: scrollable <pre> must be keyboard-focusable
            tabIndex={0}
            role="region"
            aria-label="Detalhes do erro — inspecção"
          >
            {result.message}
          </pre>
        </CardContent>
      </Card>
    );
  }

  return <InspectionReportCard inspection={result.inspection} />;
}

/** `null` é "o byte não estava lá", não zero — e escreve-se assim. */
function ausenteOu(value: number | null): string {
  return value === null ? 'ausente' : String(value);
}

/**
 * O relatório, com os quatro factos **separados**.
 *
 * O digest e o cabeçalho aparecem lado a lado mesmo quando um deles falha: um
 * ficheiro truncado tem um digest perfeitamente calculável e um cabeçalho que
 * não interpreta, e esconder o digest por causa do cabeçalho esconderia o único
 * dado que existe.
 */
function InspectionReportCard({ inspection }: { inspection: ModelInspection }) {
  const { header } = inspection;

  return (
    <Card role="status" aria-live="polite">
      <CardHeader>
        <div className="app-result__heading">
          <CardTitle as="h2">Inspecção do modelo</CardTitle>
          <Badge status={header.ok ? 'verified' : 'error'}>
            {header.ok ? 'cabeçalho GGUF válido' : 'cabeçalho recusado'}
          </Badge>
        </div>
        <CardDescription>
          Lido de <code className="app__code">{inspection.path}</code>
        </CardDescription>
      </CardHeader>
      <CardContent>
        <dl className="app-inspect__facts">
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Digest SHA-256 do modelo</dt>
            <dd className="app-inspect__fact-value">{inspection.digest_hex}</dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Bytes entregues ao parser</dt>
            <dd className="app-inspect__fact-value">{inspection.bytes}</dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Magic `GGUF`</dt>
            <dd className="app-inspect__fact-value">
              {header.magic_ok ? 'confere' : 'não confere'}
            </dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Versão declarada</dt>
            <dd className="app-inspect__fact-value">{ausenteOu(header.version)}</dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Tensores</dt>
            <dd className="app-inspect__fact-value">{ausenteOu(header.tensor_count)}</dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Pares chave-valor</dt>
            <dd className="app-inspect__fact-value">{ausenteOu(header.metadata_kv_count)}</dd>
          </div>
        </dl>
      </CardContent>
      {header.error !== null && (
        <CardFooter>
          <p className="app-result__cause">
            <span className="app-result__cause-term">Causa: </span>
            {header.error}
          </p>
        </CardFooter>
      )}
    </Card>
  );
}

/**
 * O resultado da consulta de actualizações — os cinco casos do
 * [`UpdateCheck`](./updater-adapter.ts), cada um com o **seu próprio** texto.
 */
function UpdateResultCard({ result }: { result: UpdateCheck }) {
  if (result.kind === 'failed') {
    return (
      <Card variant="surface" role="alert">
        <CardHeader>
          <div className="app-result__heading">
            <CardTitle as="h2">Não foi possível consultar</CardTitle>
            <Badge status="error">falha na consulta</Badge>
          </div>
          <CardDescription>
            Isto <strong>não</strong> é "não há novidade": a consulta não chegou a produzir um
            veredito. A causa está abaixo, no texto que o plugin devolveu — hoje é a resolução da
            árvore de releases, que nenhum dos relays responde.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {/* biome-ignore lint/a11y/useSemanticElements: scrollable <pre> keeps region role for axe scrollable-region-focusable */}
          <pre
            className="app-failure__detail"
            // biome-ignore lint/a11y/noNoninteractiveTabindex: scrollable <pre> must be keyboard-focusable
            tabIndex={0}
            role="region"
            aria-label="Detalhes do erro — actualizações"
          >
            {result.message}
          </pre>
        </CardContent>
      </Card>
    );
  }

  if (result.kind === 'unavailable') {
    return (
      <Card variant="surface" role="status">
        <CardHeader>
          <div className="app-result__heading">
            <CardTitle as="h2">Consulta indisponível</CardTitle>
            <Badge status="pending">fora do Tauri</Badge>
          </div>
          <CardDescription>
            O pedido foi feito sem runtime Tauri, portanto não houve processo nativo que pudesse
            falar com os relays. Isto não é um erro de rede nem um "não há novidade" — é uma
            consulta que <strong>não foi feita</strong>. A verificação de atestações acima continua
            a funcionar: é WASM.
          </CardDescription>
        </CardHeader>
      </Card>
    );
  }

  if (result.kind === 'no-release') {
    return (
      <Card variant="surface" role="status">
        <CardHeader>
          <div className="app-result__heading">
            <CardTitle as="h2">Nada publicado</CardTitle>
            <Badge status="pending">sem release</Badge>
          </div>
          <CardDescription>
            O plugin não encontrou release nem manifesto no caminho declarado — é o que responde
            quando ainda não se publicou nada. Deliberadamente distinto de "já actualizado": aqui
            não houve comparação de versões nenhuma, e portanto não há nada a afirmar sobre estar ou
            não em dia. (Um manifesto que exista mas não tenha asset para esta plataforma{' '}
            <strong>não</strong> cai aqui: chega como falha, com a causa em texto.)
          </CardDescription>
        </CardHeader>
      </Card>
    );
  }

  const available = result.kind === 'available';

  return (
    <Card role="status" aria-live="polite">
      <CardHeader>
        <div className="app-result__heading">
          <CardTitle as="h2">{available ? 'Actualização disponível' : 'Sem novidade'}</CardTitle>
          <Badge status={available ? 'partial' : 'verified'}>
            {available ? `versão ${result.update.version}` : 'já actualizado'}
          </Badge>
        </div>
        <CardDescription>{updateSummary(result.update, available)}</CardDescription>
      </CardHeader>
      <CardContent>
        <dl className="app-inspect__facts">
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Versão em execução</dt>
            <dd className="app-inspect__fact-value">{result.update.currentVersion}</dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Versão publicada</dt>
            <dd className="app-inspect__fact-value">{result.update.version}</dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Asset seleccionado</dt>
            <dd className="app-inspect__fact-value">{result.update.assetName}</dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Tipo</dt>
            <dd className="app-inspect__fact-value">{result.update.assetKind}</dd>
          </div>
          <div className="app-inspect__fact">
            <dt className="app-inspect__fact-term">Publicado em</dt>
            <dd className="app-inspect__fact-value">
              {result.update.publishedAt ?? 'não declarado'}
            </dd>
          </div>
        </dl>
      </CardContent>
      {result.update.notes !== null && (
        <CardFooter>
          <p className="app-result__cause">
            <span className="app-result__cause-term">Notas: </span>
            {result.update.notes}
          </p>
        </CardFooter>
      )}
    </Card>
  );
}

/**
 * A frase de estado, com os números dentro.
 */
function updateSummary(update: UpdateInfo, available: boolean): string {
  return available
    ? `Corre a ${update.currentVersion}; está publicado ${update.version}, que é mais recente.`
    : `Corre a ${update.currentVersion}; a versão publicada (${update.version}) não é mais recente.`;
}
