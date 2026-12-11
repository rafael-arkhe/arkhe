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
  Upload,
  X,
  XCircle,
} from 'lucide-react';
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
  type GgufModelAttestationResult,
  type InspectionResult,
  inspectGgufModel,
  type ModelAttestation,
  type ModelAttestationResult,
  type ModelInspection,
  nativeInspectionAvailable,
  pickGgufModelFile,
  subscribeGgufFileDrop,
  verifyGgufAttestation,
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
  type UpdateCheck,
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

/** Extrai o nome do ficheiro de um caminho POSIX ou Windows para o strip de confirmação. */
function basenameFromPath(path: string): string {
  const trimmed = path.trim();
  if (trimmed === '') return '';
  const parts = trimmed.split(/[\\/]+/).filter(Boolean);
  return parts[parts.length - 1] ?? trimmed;
}

export function App() {
  const [wasm, setWasm] = useState<WasmState>({ kind: 'loading' });
  const [wasmAttempt, setWasmAttempt] = useState(0);
  const [mode, setMode] = useState<VerificationMode>('attestation');
  const [unifiedModelPath, setUnifiedModelPath] = useState('');
  const [attestationJson, setAttestationJson] = useState('');
  const [trustRootJson, setTrustRootJson] = useState('');
  const [attachedFiles, setAttachedFiles] = useState<AttachedFileMeta[]>([]);
  const [intakeErrors, setIntakeErrors] = useState<string[]>([]);
  const [intakeAnnouncement, setIntakeAnnouncement] = useState('');
  const [manualOpen, setManualOpen] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [report, setReport] = useState<AttestationReport | null>(null);
  const [reportAnnouncementSeq, setReportAnnouncementSeq] = useState(0);
  const [failure, setFailure] = useState<MappedError | null>(null);
  const [unifiedModelAttestation, setUnifiedModelAttestation] =
    useState<GgufModelAttestationResult | null>(null);
  const [verifyingUnifiedModel, setVerifyingUnifiedModel] = useState(false);

  const [nativeAvailable] = useState(nativeInspectionAvailable);
  const [modelPath, setModelPath] = useState('');
  const [picking, setPicking] = useState(false);
  const [pickError, setPickError] = useState<string | null>(null);
  const [ggufDragging, setGgufDragging] = useState(false);
  const [inspection, setInspection] = useState<InspectionResult | null>(null);
  const [inspecting, setInspecting] = useState(false);
  const [linkedModelAttestation, setLinkedModelAttestation] =
    useState<ModelAttestationResult | null>(null);
  const [verifyingLinkedModel, setVerifyingLinkedModel] = useState(false);

  const [updaterAvailable] = useState(updaterRuntimeAvailable);
  const [updateCheck, setUpdateCheck] = useState<UpdateCheck | null>(null);
  const [checking, setChecking] = useState(false);

  const mountedRef = useRef(true);
  const inspectingRef = useRef(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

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
      }
      if (result.trustRootJson !== undefined) {
        setTrustRootJson(result.trustRootJson);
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
      if (verifying) return;
      setVerifying(true);
      let pending: Promise<AttestationReport>;
      try {
        pending = Promise.resolve(api.verifyAttestation(nextAttestation, nextTrustRoot));
      } catch (error: unknown) {
        if (!mountedRef.current) return;
        setVerifying(false);
        setReport(null);
        setFailure(mapVerificationError(error));
        return;
      }
      pending.then(
        (nextReport) => {
          if (!mountedRef.current) return;
          setVerifying(false);
          setReport(nextReport);
          setReportAnnouncementSeq((seq) => seq + 1);
          setFailure(null);
        },
        (error: unknown) => {
          if (!mountedRef.current) return;
          setVerifying(false);
          setReport(null);
          setFailure(mapVerificationError(error));
        },
      );
    },
    [verifying],
  );

  const onSubmit = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();

      if (mode === 'model-attestation') {
        if (
          !nativeAvailable ||
          unifiedModelPath.trim() === '' ||
          attestationJson.trim() === '' ||
          trustRootJson.trim() === '' ||
          verifyingUnifiedModel
        ) {
          return;
        }
        setVerifyingUnifiedModel(true);
        verifyGgufAttestation(unifiedModelPath, attestationJson, trustRootJson).then((result) => {
          if (!mountedRef.current) return;
          setUnifiedModelAttestation(result);
          setVerifyingUnifiedModel(false);
        });
        return;
      }

      if (wasm.kind !== 'ready' || verifying) return;
      verifyAttestationNow(wasm.api, attestationJson, trustRootJson);
    },
    [
      mode,
      nativeAvailable,
      unifiedModelPath,
      attestationJson,
      trustRootJson,
      verifyingUnifiedModel,
      wasm,
      verifying,
      verifyAttestationNow,
    ],
  );

  const onLoadSample = useCallback(() => {
    setAttestationJson(VALID_SAMPLE_ATTESTATION_JSON);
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
      setTrustRootJson(nextTrustRoot);
    }
    verifyAttestationNow(wasm.api, nextAttestation, nextTrustRoot);
  }, [wasm, verifying, attestationJson, trustRootJson, verifyAttestationNow]);

  const canVerify =
    mode === 'attestation'
      ? wasm.kind === 'ready' && !verifying && attestationJson.trim() !== ''
      : nativeAvailable &&
        unifiedModelPath.trim() !== '' &&
        attestationJson.trim() !== '' &&
        trustRootJson.trim() !== '' &&
        !verifyingUnifiedModel;

  const primaryBusy =
    mode === 'attestation' ? wasm.kind === 'loading' || verifying : verifyingUnifiedModel;

  const primaryHint =
    mode === 'attestation'
      ? wasm.kind === 'loading'
        ? PT_PT.app.attestationForm.loadingHint
        : verifying
          ? 'a verificar a atestação…'
          : null
      : verifyingUnifiedModel
        ? 'a verificar o modelo e a atestação…'
        : null;

  const runInspect = useCallback(
    (pathToInspect: string) => {
      if (!nativeAvailable || pathToInspect.trim() === '' || inspectingRef.current) return;

      inspectingRef.current = true;
      setInspecting(true);
      setLinkedModelAttestation(null);
      inspectGgufModel(pathToInspect).then((result) => {
        if (!mountedRef.current) return;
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
    if (!nativeAvailable || picking || inspectingRef.current) return;
    setPicking(true);
    setPickError(null);
    pickGgufModelFile().then((result) => {
      if (!mountedRef.current) return;
      setPicking(false);
      if (result.kind === 'selected') {
        setModelPath(result.path);
        runInspect(result.path);
      } else if (result.kind === 'failed') {
        setPickError(result.message);
      }
    });
  }, [nativeAvailable, picking, runInspect]);

  useEffect(() => {
    if (!nativeAvailable) return;
    let subscribe: typeof subscribeGgufFileDrop | null = null;
    try {
      subscribe = typeof subscribeGgufFileDrop === 'function' ? subscribeGgufFileDrop : null;
    } catch {
      subscribe = null;
    }
    if (subscribe === null) return;
    return subscribe({
      onEnter: () => setGgufDragging(true),
      onLeave: () => setGgufDragging(false),
      onDrop: (droppedPath) => {
        setGgufDragging(false);
        setPickError(null);
        setModelPath(droppedPath);
        runInspect(droppedPath);
      },
    });
  }, [nativeAvailable, runInspect]);

  const onVerifyLinkedModel = useCallback(() => {
    if (
      !nativeAvailable ||
      inspection === null ||
      inspection.kind !== 'inspected' ||
      attestationJson.trim() === '' ||
      verifyingLinkedModel
    ) {
      return;
    }
    setVerifyingLinkedModel(true);
    verifyModelAttestation(inspection.inspection.path, attestationJson, trustRootJson).then(
      (result) => {
        if (!mountedRef.current) return;
        setLinkedModelAttestation(result);
        setVerifyingLinkedModel(false);
      },
    );
  }, [nativeAvailable, inspection, attestationJson, trustRootJson, verifyingLinkedModel]);

  const onCheckUpdate = useCallback(() => {
    if (!updaterAvailable || checking) return;
    setChecking(true);
    checkForUpdate().then((result) => {
      if (!mountedRef.current) return;
      setUpdateCheck(result);
      setChecking(false);
    });
  }, [updaterAvailable, checking]);

  const reportStatus =
    mode === 'attestation' && failure === null && report !== null ? formatReportStatus(report) : '';
  const inspectionStatus =
    !inspecting && inspection !== null ? formatInspectionStatus(inspection) : '';
  const updateStatus =
    !checking && updateCheck !== null ? formatUpdateCheckStatus(updateCheck) : '';

  const selectedFileName = basenameFromPath(modelPath);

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
          <Badge status={nativeAvailable ? 'verified' : 'pending'}>
            {nativeAvailable
              ? PT_PT.app.ggufForm.badgeAvailable
              : PT_PT.app.ggufForm.badgeUnavailable}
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
          <div className="app-mode__tabs" role="tablist" aria-label="Modo de verificação">
            <button
              id="tab-attestation"
              type="button"
              role="tab"
              className="app-mode__tab"
              aria-selected={mode === 'attestation'}
              onClick={() => setMode('attestation')}
            >
              Atestação
            </button>
            <button
              id="tab-model-attestation"
              type="button"
              role="tab"
              className="app-mode__tab"
              aria-selected={mode === 'model-attestation'}
              disabled={!nativeAvailable}
              aria-describedby={!nativeAvailable ? 'model-attestation-unavailable-note' : undefined}
              onClick={() => {
                if (nativeAvailable) setMode('model-attestation');
              }}
            >
              Modelo GGUF + Atestação
            </button>
          </div>
          {!nativeAvailable && (
            <p id="model-attestation-unavailable-note" className="app-mode__note">
              O modo <strong>Modelo GGUF + Atestação</strong> está indisponível fora do Tauri
              (requer núcleo nativo). A verificação de atestações por WASM continua funcional.
            </p>
          )}
          <form onSubmit={onSubmit} aria-busy={primaryBusy}>
            <CardHeader>
              <CardTitle as="h2">
                {mode === 'attestation'
                  ? PT_PT.app.attestationForm.title
                  : 'Modelo GGUF + Atestação'}
              </CardTitle>
              <CardDescription>
                {mode === 'attestation' ? (
                  PT_PT.app.attestationForm.description
                ) : (
                  <>
                    Lê o modelo GGUF no processo Rust (até 64 MiB) e valida o cabeçalho, a ligação
                    ao payload e os quatro estágios da atestação pelo comando{' '}
                    <code className="app__code">verify_gguf_attestation</code>.
                  </>
                )}
              </CardDescription>
            </CardHeader>
            <CardContent className="app-form__fields">
              {mode === 'attestation' ? (
                <>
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
                            aria-label={PT_PT.app.attestationForm.removeFileAriaLabel(file.name)}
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
                          onChange={(event) => setTrustRootJson(event.target.value)}
                          placeholder={PT_PT.app.attestationForm.trustRootPlaceholder}
                          autoComplete="off"
                          spellCheck={false}
                        />
                      </div>
                    </div>
                  </div>
                </>
              ) : (
                <>
                  <div className="app-form__field">
                    <label htmlFor="attestation-model-path" className="app-form__label">
                      Caminho do modelo
                    </label>
                    <Input
                      id="attestation-model-path"
                      name="attestation-model-path"
                      value={unifiedModelPath}
                      onChange={(event) => setUnifiedModelPath(event.target.value)}
                      placeholder="/modelos/arkhe-q4.gguf"
                      autoComplete="off"
                      spellCheck={false}
                    />
                  </div>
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
                      onChange={(event) => setTrustRootJson(event.target.value)}
                      placeholder={PT_PT.app.attestationForm.trustRootPlaceholder}
                      autoComplete="off"
                      spellCheck={false}
                    />
                  </div>
                </>
              )}
            </CardContent>
            <CardFooter className="app-form__actions">
              <Button type="submit" disabled={!canVerify}>
                {mode === 'attestation'
                  ? PT_PT.app.attestationForm.submitButton
                  : 'Verificar modelo'}
              </Button>
              {mode === 'attestation' && (
                <>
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
                </>
              )}
              <span className="app__hint" role="status" aria-live="polite">
                {primaryHint}
              </span>
            </CardFooter>
          </form>
        </Card>

        <div className="app__sr-only" role="status" aria-live="polite" aria-atomic="true">
          {reportStatus !== '' ? <span key={reportAnnouncementSeq}>{reportStatus}</span> : null}
        </div>

        {mode === 'attestation' && failure !== null && (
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

        {mode === 'attestation' && report !== null && <ReportCard report={report} />}

        {mode === 'model-attestation' && unifiedModelAttestation !== null && (
          <ModelAttestationCard result={unifiedModelAttestation} />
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
              <div
                className="app-gguf-dropzone"
                data-slot="gguf-dropzone"
                data-dragging={ggufDragging ? 'true' : 'false'}
                data-disabled={nativeAvailable ? 'false' : 'true'}
              >
                <Upload size={18} aria-hidden="true" className="app-gguf-dropzone__icon" />
                <div className="app-gguf-dropzone__copy">
                  <p className="app-gguf-dropzone__title">
                    {ggufDragging
                      ? 'Largue o ficheiro .gguf aqui para inspeccionar'
                      : 'Arraste um ficheiro .gguf para a janela ou escolha no disco'}
                  </p>
                  <p className="app-gguf-dropzone__subtitle">
                    O ficheiro é lido localmente em Rust sem atravessar o IPC.
                  </p>
                </div>
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  disabled={!nativeAvailable || picking || inspecting}
                  onClick={onPickModelFile}
                >
                  Escolher ficheiro…
                </Button>
              </div>

              {selectedFileName !== '' && (
                <div className="app-gguf-selected" data-slot="gguf-selected-file">
                  <span className="app-gguf-selected__name">{selectedFileName}</span>
                  <code className="app-gguf-selected__path">{modelPath}</code>
                </div>
              )}

              {pickError !== null && (
                <p className="app-intake__error-item" role="alert">
                  {pickError}
                </p>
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
            verifyingModel={verifyingLinkedModel}
            modelAttestation={linkedModelAttestation}
            onVerifyModel={onVerifyLinkedModel}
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
  return { verdict, summary, failed };
}

function formatReportStatus(report: AttestationReport): string {
  const { verdict, failed } = getReportVerdict(report);
  if (report.ok) {
    return `Resultado: ${verdict.label}. Os quatro estágios do pipeline concordam.`;
  }
  return `Resultado: ${verdict.label}. ${failed} de ${STAGES.length} estágios falharam.`;
}

function formatInspectionStatus(result: InspectionResult): string {
  if (result.kind === 'failed') return '';
  if (result.kind === 'unavailable') {
    return 'Inspecção indisponível: sem runtime Tauri.';
  }
  const badge = result.inspection.header.ok
    ? PT_PT.app.inspectionCard.headerValidBadge
    : PT_PT.app.inspectionCard.headerInvalidBadge;
  return `${PT_PT.app.inspectionCard.reportTitle}: ${badge}.`;
}

function formatUpdateCheckStatus(result: UpdateCheck): string {
  if (result.kind === 'failed') return '';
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
  onVerifyModel: () => void;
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

function CopyDigestButton({ digest, label }: { digest: string; label: string }) {
  const [copyState, setCopyState] = useState<'idle' | 'copied' | 'error'>('idle');
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) clearTimeout(timerRef.current);
    };
  }, []);

  const onCopy = useCallback(() => {
    const scheduleReset = () => {
      if (timerRef.current !== null) clearTimeout(timerRef.current);
      timerRef.current = setTimeout(() => {
        setCopyState('idle');
        timerRef.current = null;
      }, 2000);
    };

    if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
      setCopyState('error');
      scheduleReset();
      return;
    }

    navigator.clipboard.writeText(digest).then(
      () => {
        setCopyState('copied');
        scheduleReset();
      },
      () => {
        setCopyState('error');
        scheduleReset();
      },
    );
  }, [digest]);

  const statusText =
    copyState === 'copied'
      ? `${label} copiado para a área de transferência.`
      : copyState === 'error'
        ? `Não foi possível copiar ${label.toLowerCase()}.`
        : '';

  return (
    <span className="app-copy">
      <Button
        type="button"
        variant="secondary"
        size="sm"
        onClick={onCopy}
        aria-label={`Copiar ${label}`}
      >
        {copyState === 'copied' ? (
          <Check size={14} aria-hidden="true" />
        ) : (
          <Copy size={14} aria-hidden="true" />
        )}
        <span>{copyState === 'copied' ? 'Copiado' : 'Copiar'}</span>
      </Button>
      <span className="app-copy__status" role="status" aria-live="polite">
        {statusText}
      </span>
    </span>
  );
}

function ModelAttestationCard({ result }: { result: GgufModelAttestationResult }) {
  if (result.kind === 'unavailable') {
    return (
      <Card variant="surface" role="status">
        <CardHeader>
          <CardTitle as="h2">Verificação de modelo indisponível</CardTitle>
          <CardDescription>
            O pedido foi feito sem um runtime Tauri, portanto não houve processo nativo para ler o
            modelo no disco. Isto não é um veredito sobre o modelo nem sobre a atestação.
          </CardDescription>
        </CardHeader>
      </Card>
    );
  }

  if (result.kind === 'failed') {
    return (
      <Card variant="surface" role="alert">
        <CardHeader>
          <CardTitle as="h2">Verificação não produziu resultado</CardTitle>
          <CardDescription>
            Isto não é um veredito sobre o modelo: o comando não chegou a devolver um relatório de
            atestação.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {/* biome-ignore lint/a11y/useSemanticElements: scrollable <pre> keeps region role for axe scrollable-region-focusable */}
          <pre
            className="app-failure__detail"
            // biome-ignore lint/a11y/noNoninteractiveTabindex: scrollable <pre> must be keyboard-focusable
            tabIndex={0}
            role="region"
            aria-label="Detalhes do erro da verificação do modelo"
          >
            {result.message}
          </pre>
        </CardContent>
      </Card>
    );
  }

  return <ModelAttestationReportCard report={result.report} />;
}

function ModelAttestationReportCard({ report }: { report: ModelAttestation }) {
  const { header, attestation } = report;
  const linkOk = report.link?.ok === true;
  const checks = [
    header.ok,
    linkOk,
    report.payload_is_model,
    attestation.sha256,
    attestation.signature,
    attestation.inclusion,
    attestation.quorum,
  ];
  const passedCount = checks.filter(Boolean).length;
  const verdict = report.ok
    ? VERDICTS.verified
    : passedCount === 0
      ? VERDICTS.error
      : VERDICTS.partial;

  const showDeclaredDigest =
    report.declared_payload_digest_hex !== null &&
    report.declared_payload_digest_hex !== report.model_digest_hex;

  return (
    <Card role="status" aria-live="polite">
      <CardHeader>
        <div className="app-result__heading">
          <CardTitle as="h2">Verificação do modelo e atestação</CardTitle>
          <Badge status={verdict.status}>{verdict.label}</Badge>
        </div>
        <CardDescription>
          Lido de <code className="app__code">{report.path}</code> —{' '}
          {report.ok
            ? 'todos os controlos concordam.'
            : `${checks.length - passedCount} de ${checks.length} controlos falharam.`}
        </CardDescription>
      </CardHeader>
      <CardContent className="app-report__sections">
        <section className="app-report__section" aria-labelledby="section-gguf-header">
          <h3 id="section-gguf-header" className="app-report__section-title">
            Cabeçalho GGUF
          </h3>
          <dl className="app-inspect__facts app-report__group">
            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">Digest SHA-256 do modelo</dt>
              <dd className="app-inspect__fact-value app-digest">
                <code className="app-digest__code">{report.model_digest_hex}</code>
                <CopyDigestButton
                  digest={report.model_digest_hex}
                  label="Digest SHA-256 do modelo"
                />
              </dd>
            </div>
            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">Bytes entregues ao parser</dt>
              <dd className="app-inspect__fact-value">{report.bytes}</dd>
            </div>
            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">Magic GGUF</dt>
              <dd className="app-inspect__fact-value">
                <Badge status={header.magic_ok ? 'verified' : 'error'}>
                  {header.magic_ok ? 'confere' : 'não confere'}
                </Badge>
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
        </section>

        <section className="app-report__section" aria-labelledby="section-model-link">
          <h3 id="section-model-link" className="app-report__section-title">
            Ligação modelo ↔ atestação
          </h3>
          <div className="app-report__group">
            <ul className="app-result__stages">
              <li className="app-result__stage">
                <span className="app-result__stage-label">
                  Digest do modelo coincide com a atestação
                </span>
                <Badge status={linkOk ? 'verified' : 'error'}>{linkOk ? 'confere' : 'falha'}</Badge>
              </li>
              <li className="app-result__stage">
                <span className="app-result__stage-label">
                  Identidade exacta dos bytes do payload
                </span>
                <Badge status={report.payload_is_model ? 'verified' : 'error'}>
                  {report.payload_is_model ? 'confere' : 'falha'}
                </Badge>
              </li>
            </ul>
            {showDeclaredDigest && report.declared_payload_digest_hex !== null && (
              <dl className="app-inspect__facts app-report__declared">
                <div className="app-inspect__fact">
                  <dt className="app-inspect__fact-term">Digest declarado na atestação</dt>
                  <dd className="app-inspect__fact-value app-digest">
                    <code className="app-digest__code">{report.declared_payload_digest_hex}</code>
                    <CopyDigestButton
                      digest={report.declared_payload_digest_hex}
                      label="Digest declarado na atestação"
                    />
                  </dd>
                </div>
              </dl>
            )}
          </div>
        </section>

        <section className="app-report__section" aria-labelledby="section-attestation-pipeline">
          <h3 id="section-attestation-pipeline" className="app-report__section-title">
            Pipeline da atestação
          </h3>
          <ul className="app-result__stages app-report__group">
            {STAGES.map((stage) => {
              const passed = attestation[stage.key];
              return (
                <li key={stage.key} className="app-result__stage">
                  <span className="app-result__stage-label">{stage.label}</span>
                  <Badge status={passed ? 'verified' : 'error'}>
                    {passed ? 'confere' : 'falha'}
                  </Badge>
                </li>
              );
            })}
          </ul>
        </section>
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
            <dd className="app-inspect__fact-value app-digest">
              <code className="app-digest__code">{inspection.digest_hex}</code>
              <CopyDigestButton digest={inspection.digest_hex} label="Digest SHA-256 do modelo" />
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

        <div className="app-linked__actions">
          <Button
            type="button"
            variant="secondary"
            size="sm"
            disabled={!nativeAvailable || !hasAttestation || verifyingModel}
            onClick={onVerifyModel}
          >
            Verificar atestação deste modelo
          </Button>
        </div>

        {modelAttestation !== null && <LinkedModelAttestationSummary result={modelAttestation} />}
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

function UpdateResultCard({
  result,
  onRetry,
  checking,
}: {
  result: UpdateCheck;
  onRetry: () => void;
  checking: boolean;
}) {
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
