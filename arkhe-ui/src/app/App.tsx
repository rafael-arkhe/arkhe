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
import { type FormEvent, useCallback, useEffect, useId, useState } from 'react';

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
  const [attachedFiles, setAttachedFiles] = useState<AttachedFileMeta[]>([]);
  const [intakeErrors, setIntakeErrors] = useState<string[]>([]);
  const [intakeAnnouncement, setIntakeAnnouncement] = useState('');
  const [manualOpen, setManualOpen] = useState(false);

  const [verifying, setVerifying] = useState(false);
  const [report, setReport] = useState<AttestationReport | null>(null);
  const [verifiedInputs, setVerifiedInputs] = useState<VerifiedInputsSnapshot | null>(null);
  const [failure, setFailure] = useState<MappedError | null>(null);

  const [nativeAvailable] = useState(nativeInspectionAvailable);
  const [modelPath, setModelPath] = useState('');
  const [inspection, setInspection] = useState<InspectionResult | null>(null);
  const [inspectedPath, setInspectedPath] = useState<string | null>(null);
  const [inspecting, setInspecting] = useState(false);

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

  const onRetryWasm = useCallback(() => {
    if (wasm.kind === 'loading') return;
    setWasm({ kind: 'loading' });
    setWasmAttempt((attempt) => attempt + 1);
  }, [wasm.kind]);

  const verifyAttestationNow = useCallback(
    (api: VerifyApi, nextAttestation: string, nextTrustRoot: string) => {
      setVerifying(true);
      let pending: Promise<AttestationReport>;
      try {
        pending = Promise.resolve(api.verifyAttestation(nextAttestation, nextTrustRoot));
      } catch (error: unknown) {
        setReport(null);
        setVerifiedInputs(null);
        setFailure(mapVerificationError(error));
        setVerifying(false);
        return;
      }
      pending.then(
        (nextReport) => {
          setReport(nextReport);
          setVerifiedInputs({
            attestationJson: nextAttestation,
            trustRootJson: nextTrustRoot,
          });
          setFailure(null);
          setVerifying(false);
        },
        (error: unknown) => {
          setReport(null);
          setVerifiedInputs(null);
          setFailure(mapVerificationError(error));
          setVerifying(false);
        },
      );
    },
    [],
  );

  const onFilesSelected = useCallback((files: File[]) => {
    void parseIntakeFiles(files).then((result) => {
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

  const canVerify = wasm.kind === 'ready' && !verifying && attestationJson.trim() !== '';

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

  const onInspect = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (!nativeAvailable || modelPath.trim() === '' || inspecting) return;

      const targetPath = modelPath;
      setInspecting(true);
      inspectGgufModel(targetPath).then((result) => {
        setInspection(result);
        setInspectedPath(targetPath);
        setInspecting(false);
      });
    },
    [nativeAvailable, modelPath, inspecting],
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

  return (
    <div className="app">
      <header className="app__header">
        <div className="app__header-top">
          <div className="app__brand">
            <ArkheBrandMark />
            <h1 className="app__title">{PT_PT.app.header.title}</h1>
          </div>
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

        <Card className={attestationBusy ? 'app-card--busy' : undefined}>
          <form onSubmit={onSubmit} aria-busy={attestationBusy}>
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
                      onChange={(event) => setTrustRootJson(event.target.value)}
                      placeholder={PT_PT.app.attestationForm.trustRootPlaceholder}
                      autoComplete="off"
                      spellCheck={false}
                    />
                  </div>
                </div>
              </div>
            </CardContent>
            <CardFooter className="app-form__actions">
              <div className="app-form__actions-group">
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
              </div>
              <span className="app__hint" role="status" aria-live="polite">
                {attestationBusyHint}
              </span>
            </CardFooter>
          </form>
          {attestationBusy && attestationBusyHint !== null && (
            <IndeterminateProgressBar label={attestationBusyHint} />
          )}
        </Card>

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

        {report !== null && <ReportCard report={report} stale={reportStale} />}

        <Card className={inspecting ? 'app-card--busy' : undefined}>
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
                aria-busy={inspecting}
              >
                {inspecting && <Spinner />}
                {PT_PT.app.ggufForm.submitButton}
              </Button>
              <span className="app__hint" role="status" aria-live="polite">
                {inspecting ? PT_PT.app.ggufForm.inspectingHint : null}
              </span>
            </CardFooter>
          </form>
          {inspecting && <IndeterminateProgressBar label={PT_PT.app.ggufForm.inspectingHint} />}
        </Card>

        {inspection !== null && <InspectionCard result={inspection} stale={inspectionStale} />}

        <Card className={checking ? 'app-card--busy' : undefined}>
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
              onClick={onCheckUpdate}
              disabled={!updaterAvailable || checking || installingUpdate}
              aria-busy={checking}
            >
              {checking && <Spinner />}
              {PT_PT.app.updatesCard.checkButton}
            </Button>
            <span className="app__hint" role="status" aria-live="polite">
              {checking
                ? PT_PT.app.updatesCard.checkingHint
                : updateInstall.kind === 'installing'
                  ? PT_PT.app.updatesCard.installingHint
                  : null}
            </span>
          </CardFooter>
          {checking && <IndeterminateProgressBar label={PT_PT.app.updatesCard.checkingHint} />}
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

function ReportCard({ report, stale = false }: { report: AttestationReport; stale?: boolean }) {
  const failed = STAGES.filter((stage) => !report[stage.key]).length;
  const verdict = report.ok
    ? VERDICTS.verified
    : failed === STAGES.length
      ? VERDICTS.error
      : VERDICTS.partial;
  const summary = report.ok
    ? PT_PT.app.reportCard.allStagesPassed
    : PT_PT.app.reportCard.stagesFailed(failed, STAGES.length);
  const mappedError = report.error !== null ? mapVerificationError(report.error) : null;

  return (
    <Card
      className={stale ? 'app-result-card app-result-card--stale' : 'app-result-card'}
      data-stale={stale ? 'true' : undefined}
    >
      <CardHeader>
        <div className="app-result__heading">
          <CardTitle as="h2">{PT_PT.app.reportCard.title}</CardTitle>
          <div className="app-result__badges">
            {stale && <Badge status="partial">{PT_PT.app.staleBadge}</Badge>}
            <Badge status={verdict.status}>{verdict.label}</Badge>
          </div>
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

function InspectionCard({ result, stale = false }: { result: InspectionResult; stale?: boolean }) {
  const staleClass = stale ? 'app-result-card app-result-card--stale' : 'app-result-card';

  if (result.kind === 'unavailable') {
    return (
      <Card variant="surface" className={staleClass} data-stale={stale ? 'true' : undefined}>
        <CardHeader>
          <div className="app-result__heading">
            <CardTitle as="h2">{PT_PT.app.inspectionCard.unavailableTitle}</CardTitle>
            {stale && <Badge status="partial">{PT_PT.app.staleBadge}</Badge>}
          </div>
          <CardDescription>{PT_PT.app.inspectionCard.unavailableDescription}</CardDescription>
        </CardHeader>
      </Card>
    );
  }

  if (result.kind === 'failed') {
    const mapped = mapGgufError(result.message);
    return (
      <Card
        variant="surface"
        role="alert"
        className={staleClass}
        data-stale={stale ? 'true' : undefined}
      >
        <CardHeader>
          <div className="app-result__heading">
            <CardTitle as="h2">{PT_PT.app.inspectionCard.failedTitle}</CardTitle>
            {stale && <Badge status="partial">{PT_PT.app.staleBadge}</Badge>}
          </div>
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

  return <InspectionReportCard inspection={result.inspection} stale={stale} />;
}

function InspectionReportCard({
  inspection,
  stale = false,
}: {
  inspection: ModelInspection;
  stale?: boolean;
}) {
  const { header } = inspection;
  const mappedHeaderError = header.error !== null ? mapGgufError(header.error) : null;

  return (
    <Card
      className={stale ? 'app-result-card app-result-card--stale' : 'app-result-card'}
      data-stale={stale ? 'true' : undefined}
    >
      <CardHeader>
        <div className="app-result__heading">
          <CardTitle as="h2">{PT_PT.app.inspectionCard.reportTitle}</CardTitle>
          <div className="app-result__badges">
            {stale && <Badge status="partial">{PT_PT.app.staleBadge}</Badge>}
            <Badge status={header.ok ? 'verified' : 'error'}>
              {header.ok
                ? PT_PT.app.inspectionCard.headerValidBadge
                : PT_PT.app.inspectionCard.headerInvalidBadge}
            </Badge>
          </div>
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
  const staleClass = checking ? 'app-result-card app-result-card--stale' : 'app-result-card';
  const staleAttr = checking ? 'true' : undefined;

  if (result.kind === 'failed') {
    const mapped = mapUpdateError(result.message);
    return (
      <Card variant="surface" role="alert" className={staleClass} data-stale={staleAttr}>
        <CardHeader>
          <div className="app-result__heading">
            <CardTitle as="h2">{PT_PT.app.updateResultCard.failedTitle}</CardTitle>
            <div className="app-result__badges">
              {checking && <Badge status="partial">{PT_PT.app.staleBadge}</Badge>}
              <Badge status="error">{PT_PT.app.updateResultCard.failedBadge}</Badge>
            </div>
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
      <Card variant="surface" className={staleClass} data-stale={staleAttr}>
        <CardHeader>
          <div className="app-result__heading">
            <CardTitle as="h2">{PT_PT.app.updateResultCard.unavailableTitle}</CardTitle>
            <div className="app-result__badges">
              {checking && <Badge status="partial">{PT_PT.app.staleBadge}</Badge>}
              <Badge status="pending">{PT_PT.app.updateResultCard.unavailableBadge}</Badge>
            </div>
          </div>
          <CardDescription>{PT_PT.app.updateResultCard.unavailableDescription}</CardDescription>
        </CardHeader>
      </Card>
    );
  }

  if (result.kind === 'no-release') {
    return (
      <Card variant="surface" className={staleClass} data-stale={staleAttr}>
        <CardHeader>
          <div className="app-result__heading">
            <CardTitle as="h2">{PT_PT.app.updateResultCard.noReleaseTitle}</CardTitle>
            <div className="app-result__badges">
              {checking && <Badge status="partial">{PT_PT.app.staleBadge}</Badge>}
              <Badge status="pending">{PT_PT.app.updateResultCard.noReleaseBadge}</Badge>
            </div>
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
    <Card className={staleClass} data-stale={staleAttr}>
      <CardHeader>
        <div className="app-result__heading">
          <CardTitle as="h2">
            {available
              ? PT_PT.app.updateResultCard.availableTitle
              : PT_PT.app.updateResultCard.currentTitle}
          </CardTitle>
          <div className="app-result__badges">
            {checking && <Badge status="partial">{PT_PT.app.staleBadge}</Badge>}
            <Badge status={available ? 'partial' : 'verified'}>
              {available
                ? PT_PT.app.updateResultCard.availableBadge(result.update.version)
                : PT_PT.app.updateResultCard.currentBadge}
            </Badge>
          </div>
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
