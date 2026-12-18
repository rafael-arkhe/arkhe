import {
  Badge,
  Button,
  DiagnosticText,
  FileDropzone,
  IconButton,
  Textarea,
  useLocale,
} from '@arkhe/ui';
import { Check, ChevronDown, ChevronRight, Copy, Download, X } from 'lucide-react';
import {
  type FormEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';

import { mapVerificationError } from '../error-mapper';
import {
  type AttachedFileMeta,
  formatFileSize,
  parseIntakeFiles,
  roleLabel,
} from '../intake-parser';
import {
  canTamperAttestationJson,
  tamperAttestationJson,
  VALID_SAMPLE_ATTESTATION_JSON,
  VALID_SAMPLE_TRUST_ROOT_JSON,
} from '../sample-fixtures';
import {
  type LegacyAttestationSessionController,
  useLegacyAttestationSessionController,
  useOptionalVerificationSession,
} from '../VerificationSessionProvider';
import type { AttestationReport, VerifyApi } from '../verify-adapter';
import {
  IndeterminateProgress,
  Spinner,
  TechnicalDetails,
  TroubleshootingLink,
  type WasmState,
} from './shared-ui';
import { useVerdictStaleness } from './useVerdictStaleness';

export interface LegacyAttachedFile extends AttachedFileMeta {
  /** Optional session profile ID associated with a dropped trust root file. */
  sessionProfileId?: string;
}

export interface LegacyAttestationPanelProps {
  wasm: WasmState;
  /** Initial value for attestation JSON when uncontrolled (defaults to empty string). */
  initialAttestationJson?: string;
  /** Initial value for trust root JSON when uncontrolled (defaults to empty string). */
  initialTrustRootJson?: string;
  /** Optional controlled attestation JSON (used by shells to preserve state across tabs). */
  attestationJson?: string;
  onAttestationJsonChange?: (value: string) => void;
  /** Optional controlled trust root JSON (used by shells with TrustRootStore). */
  trustRootJson?: string;
  onTrustRootJsonChange?: (value: string) => void;
  /** Callback acionado ao importar um arquivo de trust root ou pacote combinado via dropzone. */
  onImportTrustRootFile?: (name: string, trustRootJson: string) => void;
  /** Callback acionado ao remover um arquivo de trust root ou pacote combinado para restaurar o perfil anterior. */
  onRevertTrustRootOverride?: () => void;
  /** Callback acionado ao carregar o exemplo oficial para selecionar o preset de demonstração no shell. */
  onSelectSampleTrustRoot?: () => void;
  /** External trust root validation error (e.g., from WASM validateTrustRoot). */
  externalTrustRootError?: string | null;
  /** Optional slot rendered above the manual editor (e.g., `ActiveTrustRootStrip`). */
  trustRootProfilesSlot?: ReactNode;
  /** Optional slot rendered at the top of the card (e.g., verification mode tabs). */
  headerSlot?: ReactNode;
  /** Whether the manual JSON editor starts expanded (default: false). */
  defaultManualEditorOpen?: boolean;
  /** Hide the raw trust root textarea when managed via the Trust Roots tab. */
  hideTrustRootEditor?: boolean;
  /** Callback to announce verification results in a polite live region. */
  onAnnounceResult?: (announcement: string) => void;
}

export function LegacyAttestationPanel(props: LegacyAttestationPanelProps) {
  const verificationSession = useOptionalVerificationSession();
  if (verificationSession !== null) {
    return <LegacyAttestationPanelView {...props} session={verificationSession.legacy} />;
  }
  return <StandaloneLegacyAttestationPanel {...props} />;
}

function StandaloneLegacyAttestationPanel(props: LegacyAttestationPanelProps) {
  const session = useLegacyAttestationSessionController(
    props.attestationJson ?? props.initialAttestationJson ?? '',
  );
  return <LegacyAttestationPanelView {...props} session={session} />;
}

function LegacyAttestationPanelView({
  session,
  wasm,
  initialTrustRootJson = '',
  attestationJson: controlledAttestation,
  onAttestationJsonChange,
  trustRootJson: controlledTrustRoot,
  onTrustRootJsonChange,
  onImportTrustRootFile,
  onRevertTrustRootOverride,
  onSelectSampleTrustRoot,
  externalTrustRootError = null,
  trustRootProfilesSlot,
  headerSlot,
  defaultManualEditorOpen = false,
  hideTrustRootEditor = false,
  onAnnounceResult,
}: LegacyAttestationPanelProps & { session: LegacyAttestationSessionController }) {
  const {
    attestationJson: sessionAttestationJson,
    setAttestationJson: setSessionAttestationJson,
    attachedFiles,
    setAttachedFiles,
    intakeErrors,
    setIntakeErrors,
    intakeAnnouncement,
    setIntakeAnnouncement,
    verifying,
    setVerifying,
    report,
    setReport,
    reportInputsSnapshot,
    setReportInputsSnapshot,
    failure,
    setFailure,
    mountedRef,
    seqRef,
  } = session;

  const { catalog } = useLocale();
  const catalogRef = useRef(catalog);
  catalogRef.current = catalog;

  const isAttestationControlled =
    controlledAttestation !== undefined && onAttestationJsonChange !== undefined;
  const isTrustRootExternallyManaged = hideTrustRootEditor && controlledTrustRoot !== undefined;
  const isTrustRootControlled =
    controlledTrustRoot !== undefined &&
    (onTrustRootJsonChange !== undefined || hideTrustRootEditor);

  const [uncontrolledTrustRoot, setUncontrolledTrustRoot] = useState(
    controlledTrustRoot ?? initialTrustRootJson,
  );

  useEffect(() => {
    if (!isAttestationControlled && controlledAttestation !== undefined) {
      setSessionAttestationJson(controlledAttestation);
    }
  }, [isAttestationControlled, controlledAttestation, setSessionAttestationJson]);

  useEffect(() => {
    if (!isTrustRootControlled && controlledTrustRoot !== undefined) {
      setUncontrolledTrustRoot(controlledTrustRoot);
    }
  }, [isTrustRootControlled, controlledTrustRoot]);

  const attestationJson = isAttestationControlled ? controlledAttestation : sessionAttestationJson;
  const trustRootJson = isTrustRootControlled ? controlledTrustRoot : uncontrolledTrustRoot;

  const setAttestationJson = useCallback(
    (next: string) => {
      if (onAttestationJsonChange) {
        onAttestationJsonChange(next);
      } else {
        setSessionAttestationJson(next);
      }
    },
    [onAttestationJsonChange, setSessionAttestationJson],
  );

  const setTrustRootJson = useCallback(
    (next: string) => {
      if (onTrustRootJsonChange) {
        onTrustRootJsonChange(next);
      } else if (!isTrustRootExternallyManaged) {
        setUncontrolledTrustRoot(next);
      }
    },
    [onTrustRootJsonChange, isTrustRootExternallyManaged],
  );

  const [manualEditorOpen, setManualEditorOpen] = useState(defaultManualEditorOpen);
  const [copiedReport, setCopiedReport] = useState(false);
  const [exportAnnouncement, setExportAnnouncement] = useState('');

  const [attestationTouched, setAttestationTouched] = useState(false);
  const [trustRootTouched, setTrustRootTouched] = useState(false);

  const panelMountedRef = useRef(true);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    panelMountedRef.current = true;
    return () => {
      panelMountedRef.current = false;
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
        copyTimerRef.current = null;
      }
    };
  }, []);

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

  const attestationValidationError = useMemo(() => {
    if (attestationJson.trim() === '') {
      return catalog.app.desktop.validation.attestationEmpty;
    }
    try {
      JSON.parse(attestationJson);
      return null;
    } catch {
      return catalog.app.desktop.validation.attestationInvalidJson;
    }
  }, [attestationJson, catalog]);

  const trustRootValidationError = useMemo(() => {
    if (externalTrustRootError) return externalTrustRootError;
    if (trustRootJson.trim() === '') {
      return catalog.app.desktop.validation.trustRootEmpty;
    }
    try {
      JSON.parse(trustRootJson);
      return null;
    } catch {
      return catalog.app.desktop.validation.trustRootInvalidJson;
    }
  }, [trustRootJson, externalTrustRootError, catalog]);

  const showAttestationError = attestationTouched && attestationValidationError !== null;
  const showTrustRootError =
    (trustRootTouched || externalTrustRootError !== null) && trustRootValidationError !== null;

  const { isStale: isReportStale } = useVerdictStaleness({
    hasVerdict: report !== null,
    attestationJson,
    trustRootJson,
    verifiedSnapshot: reportInputsSnapshot,
  });

  const canSubmit =
    wasm.kind === 'ready' &&
    !verifying &&
    attestationJson.trim() !== '' &&
    trustRootJson.trim() !== '' &&
    externalTrustRootError === null &&
    trustRootValidationError === null;

  const runVerification = useCallback(
    (api: VerifyApi, nextAttestation: string, nextTrustRoot: string) => {
      const seq = ++seqRef.current;
      const handleSuccess = (nextReport: AttestationReport) => {
        if (!mountedRef.current || seqRef.current !== seq) return;
        setReport(nextReport);
        setReportInputsSnapshot({
          attestationJson: nextAttestation,
          trustRootJson: nextTrustRoot,
        });
        if (panelMountedRef.current) {
          setCopiedReport(false);
          setExportAnnouncement('');
        }
        if (copyTimerRef.current !== null) {
          clearTimeout(copyTimerRef.current);
          copyTimerRef.current = null;
        }
        setFailure(null);
        setVerifying(false);

        if (onAnnounceResult) {
          const c = catalogRef.current;
          const stageValues = [
            nextReport.sha256,
            nextReport.signature,
            nextReport.inclusion,
            nextReport.quorum,
          ];
          const failedCount = stageValues.filter((v) => !v).length;
          const verdict = nextReport.ok
            ? c.app.reportCard.verdicts.verified
            : failedCount === stageValues.length
              ? c.app.reportCard.verdicts.error
              : c.app.reportCard.verdicts.partial;
          const detail = nextReport.ok
            ? c.app.reportCard.allStagesPassed
            : c.app.reportCard.stagesFailed(failedCount, stageValues.length);
          onAnnounceResult(`${c.app.reportCard.title}: ${verdict}. ${detail}`);
        }
      };

      const handleError = (error: unknown) => {
        if (!mountedRef.current || seqRef.current !== seq) return;
        setReport(null);
        setReportInputsSnapshot(null);
        if (panelMountedRef.current) {
          setCopiedReport(false);
          setExportAnnouncement('');
        }
        if (copyTimerRef.current !== null) {
          clearTimeout(copyTimerRef.current);
          copyTimerRef.current = null;
        }
        setFailure(mapVerificationError(error, catalogRef.current));
        setVerifying(false);
        onAnnounceResult?.('');
      };

      setVerifying(true);
      setFailure(null);
      try {
        const result = api.verifyAttestation(nextAttestation, nextTrustRoot) as
          | AttestationReport
          | Promise<AttestationReport>;
        if (result && typeof (result as Promise<AttestationReport>).then === 'function') {
          void (result as Promise<AttestationReport>).then(handleSuccess, handleError);
        } else {
          handleSuccess(result as AttestationReport);
        }
      } catch (error: unknown) {
        handleError(error);
      }
    },
    [
      onAnnounceResult,
      mountedRef,
      setFailure,
      setReportInputsSnapshot,
      setVerifying,
      setReport,
      seqRef,
    ],
  );

  const onFilesSelected = useCallback(
    (files: File[]) => {
      const activeCatalog = catalogRef.current;
      void parseIntakeFiles(files, activeCatalog).then((result) => {
        if (!mountedRef.current) return;
        if (result.attestationJson !== undefined) {
          setAttestationJson(result.attestationJson);
        }
        if (result.trustRootJson !== undefined) {
          if (onImportTrustRootFile) {
            const trustRootFile = [...result.attached]
              .reverse()
              .find((item) => item.role === 'trust-root' || item.role === 'bundle');
            const profileName = trustRootFile?.name ?? activeCatalog.trustRoots.defaultImportedName;
            onImportTrustRootFile(profileName, result.trustRootJson);
          } else if (!isTrustRootExternallyManaged) {
            setTrustRootJson(result.trustRootJson);
          }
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
    [
      setAttestationJson,
      setTrustRootJson,
      onImportTrustRootFile,
      isTrustRootExternallyManaged,
      setIntakeAnnouncement,
      setIntakeErrors,
      setAttachedFiles,
      mountedRef,
    ],
  );

  const onRemoveFile = useCallback(
    (file: AttachedFileMeta) => {
      setAttachedFiles((prev) => prev.filter((item) => item.id !== file.id));
      if (file.role === 'attestation' || file.role === 'bundle') {
        setAttestationJson('');
      }
      if (file.role === 'trust-root' || file.role === 'bundle') {
        if (onRevertTrustRootOverride) {
          onRevertTrustRootOverride();
        } else if (!isTrustRootExternallyManaged) {
          setTrustRootJson('');
        }
      }
      setIntakeAnnouncement(
        catalogRef.current.app.attestationForm.fileRemovedAnnouncement(file.name),
      );
    },
    [
      setAttestationJson,
      setTrustRootJson,
      onRevertTrustRootOverride,
      isTrustRootExternallyManaged,
      setIntakeAnnouncement,
      setAttachedFiles,
    ],
  );

  const onSubmit = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (!canSubmit || wasm.kind !== 'ready') return;
      runVerification(wasm.api, attestationJson, trustRootJson);
    },
    [canSubmit, wasm, attestationJson, trustRootJson, runVerification],
  );

  const onLoadSample = useCallback(() => {
    setAttestationJson(VALID_SAMPLE_ATTESTATION_JSON);
    setIntakeErrors([]);
    setFailure(null);
    if (onSelectSampleTrustRoot) {
      onSelectSampleTrustRoot();
      if (wasm.kind === 'ready' && !verifying) {
        runVerification(wasm.api, VALID_SAMPLE_ATTESTATION_JSON, VALID_SAMPLE_TRUST_ROOT_JSON);
      }
      return;
    }
    if (isTrustRootExternallyManaged) {
      if (
        wasm.kind === 'ready' &&
        !verifying &&
        trustRootJson.trim() !== '' &&
        trustRootValidationError === null
      ) {
        runVerification(wasm.api, VALID_SAMPLE_ATTESTATION_JSON, trustRootJson);
      }
      return;
    }
    setTrustRootJson(VALID_SAMPLE_TRUST_ROOT_JSON);
    if (wasm.kind === 'ready' && !verifying) {
      runVerification(wasm.api, VALID_SAMPLE_ATTESTATION_JSON, VALID_SAMPLE_TRUST_ROOT_JSON);
    }
  }, [
    wasm,
    verifying,
    setAttestationJson,
    setTrustRootJson,
    onSelectSampleTrustRoot,
    isTrustRootExternallyManaged,
    trustRootJson,
    trustRootValidationError,
    runVerification,
    setFailure,
    setIntakeErrors,
  ]);

  const onTamperSample = useCallback(() => {
    if (wasm.kind !== 'ready' || verifying) return;
    const canTamperCurrent =
      attestationJson.trim() !== '' && canTamperAttestationJson(attestationJson);
    const base = canTamperCurrent ? attestationJson : VALID_SAMPLE_ATTESTATION_JSON;
    const keepCurrentTrustRoot = trustRootJson.trim() !== '' && canTamperCurrent;
    const tampered = tamperAttestationJson(base);
    setAttestationJson(tampered);
    setFailure(null);

    if (keepCurrentTrustRoot) {
      if (trustRootValidationError !== null) return;
      runVerification(wasm.api, tampered, trustRootJson);
      return;
    }

    if (onSelectSampleTrustRoot) {
      onSelectSampleTrustRoot();
      runVerification(wasm.api, tampered, VALID_SAMPLE_TRUST_ROOT_JSON);
      return;
    }

    if (isTrustRootExternallyManaged) {
      if (trustRootJson.trim() !== '' && trustRootValidationError === null) {
        runVerification(wasm.api, tampered, trustRootJson);
      }
      return;
    }

    setTrustRootJson(VALID_SAMPLE_TRUST_ROOT_JSON);
    runVerification(wasm.api, tampered, VALID_SAMPLE_TRUST_ROOT_JSON);
  }, [
    wasm,
    verifying,
    attestationJson,
    trustRootJson,
    trustRootValidationError,
    setAttestationJson,
    setTrustRootJson,
    onSelectSampleTrustRoot,
    isTrustRootExternallyManaged,
    runVerification,
    setFailure,
  ]);

  const onRetryVerification = useCallback(() => {
    if (wasm.kind !== 'ready' || verifying) return;
    runVerification(wasm.api, attestationJson, trustRootJson);
  }, [wasm, verifying, attestationJson, trustRootJson, runVerification]);

  const isBusy = wasm.kind === 'loading' || verifying;
  const busyHint =
    wasm.kind === 'loading'
      ? catalog.app.attestationForm.loadingHint
      : verifying
        ? catalog.app.attestationForm.verifyingHint
        : '';

  const reportVerdict = useMemo(() => {
    if (!report) return null;
    if (report.ok) {
      return { status: 'verified' as const, label: catalog.app.reportCard.verdicts.verified };
    }
    const stageValues = [report.sha256, report.signature, report.inclusion, report.quorum];
    const allFailed = stageValues.every((v) => !v);
    return allFailed
      ? { status: 'error' as const, label: catalog.app.reportCard.verdicts.error }
      : { status: 'partial' as const, label: catalog.app.reportCard.verdicts.partial };
  }, [report, catalog]);

  const serializeReportJson = useCallback(() => {
    if (!report || !reportVerdict) return null;
    return JSON.stringify(
      {
        ok: report.ok,
        verdict: reportVerdict.status,
        stale: isReportStale,
        stages: {
          sha256: report.sha256,
          signature: report.signature,
          inclusion: report.inclusion,
          quorum: report.quorum,
        },
        error: report.error,
      },
      null,
      2,
    );
  }, [report, reportVerdict, isReportStale]);

  const onCopyReportJson = useCallback(() => {
    const serialized = serializeReportJson();
    if (!serialized) return;

    const announceFailure = () => {
      if (!panelMountedRef.current) return;
      setCopiedReport(false);
      const message = catalogRef.current.app.reportCard.copyJsonErrorAnnouncement;
      setExportAnnouncement(message);
      onAnnounceResult?.(message);
    };

    const announceSuccess = () => {
      if (!panelMountedRef.current) return;
      setCopiedReport(true);
      const message = catalogRef.current.app.reportCard.copyJsonSuccessAnnouncement;
      setExportAnnouncement(message);
      onAnnounceResult?.(message);
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = setTimeout(() => {
        if (panelMountedRef.current) {
          setCopiedReport(false);
        }
      }, 1500);
    };

    if (typeof navigator === 'undefined' || typeof navigator.clipboard?.writeText !== 'function') {
      announceFailure();
      return;
    }

    try {
      void Promise.resolve(navigator.clipboard.writeText(serialized)).then(
        announceSuccess,
        announceFailure,
      );
    } catch {
      announceFailure();
    }
  }, [serializeReportJson, onAnnounceResult]);

  const onDownloadReportJson = useCallback(() => {
    const serialized = serializeReportJson();
    if (!serialized) return;
    const filename = 'arkhe-attestation-report.json';
    const blob = new Blob([serialized], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.click();
    URL.revokeObjectURL(url);
    const message = catalogRef.current.app.reportCard.downloadJsonAnnouncement(filename);
    setExportAnnouncement(message);
    onAnnounceResult?.(message);
  }, [serializeReportJson, onAnnounceResult]);

  return (
    <section className="ovb-legacy">
      <div className={`ovb-card ${isBusy ? 'app-card--busy' : ''}`}>
        {headerSlot}
        <div className="ovb-card__header">
          <h2 className="ovb-card__title">{catalog.app.attestationForm.title}</h2>
          <span className="ovb-mono-muted">{catalog.app.ovb.legacySubtitle}</span>
        </div>

        <form
          className="app-chamber__form"
          aria-busy={isBusy ? 'true' : 'false'}
          onSubmit={onSubmit}
        >
          <FileDropzone
            accept=".json,application/json"
            multiple
            label={catalog.app.attestationForm.dropzoneLabel}
            description={catalog.app.attestationForm.dropzoneDescription}
            buttonLabel={catalog.app.attestationForm.dropzoneButton}
            invalid={intakeErrors.length > 0}
            errorAnnouncement={intakeErrors.length > 0 ? intakeErrors.join(' ') : undefined}
            statusAnnouncement={intakeAnnouncement}
            onFilesSelected={onFilesSelected}
          />

          {attachedFiles.length > 0 && (
            <ul
              className="app-intake__files"
              aria-label={catalog.app.attestationForm.loadedFilesAriaLabel}
            >
              {attachedFiles.map((file) => (
                <li key={file.id} className="app-intake__file-row">
                  <div className="app-intake__file-info">
                    <span className="app-intake__file-name">{file.name}</span>
                    <span className="app-intake__file-size">{formatFileSize(file.size)}</span>
                    <Badge status="verified">{roleLabel(file.role, catalog)}</Badge>
                  </div>
                  <IconButton
                    type="button"
                    aria-label={catalog.app.attestationForm.removeFileAriaLabel(file.name)}
                    onClick={() => onRemoveFile(file)}
                  >
                    <X size={14} aria-hidden="true" />
                  </IconButton>
                </li>
              ))}
            </ul>
          )}

          {intakeErrors.length > 0 && (
            <div className="app-intake__errors" data-testid="legacy-intake-errors" role="alert">
              {intakeErrors.map((err) => (
                <p key={err} className="app-intake__error-item">
                  {err}
                </p>
              ))}
            </div>
          )}

          {trustRootProfilesSlot}

          <div className="app-disclosure">
            <button
              type="button"
              className="app-disclosure__trigger"
              aria-expanded={manualEditorOpen}
              aria-controls="manual-json-editor"
              onClick={() => setManualEditorOpen((prev) => !prev)}
            >
              <span>{catalog.app.attestationForm.manualEditorToggle}</span>
              {manualEditorOpen ? (
                <ChevronDown size={16} className="app-disclosure__chevron" aria-hidden="true" />
              ) : (
                <ChevronRight size={16} className="app-disclosure__chevron" aria-hidden="true" />
              )}
            </button>

            <div
              id="manual-json-editor"
              className="app-disclosure__panel"
              hidden={!manualEditorOpen}
            >
              <div className="app-form__field">
                <label htmlFor="attestation" className="app-form__label">
                  {catalog.app.attestationForm.attestationLabel}
                </label>
                <Textarea
                  id="attestation"
                  rows={5}
                  value={attestationJson}
                  aria-invalid={showAttestationError ? 'true' : undefined}
                  aria-describedby={showAttestationError ? 'attestation-error' : undefined}
                  onChange={(e) => setAttestationJson(e.target.value)}
                  onBlur={() => setAttestationTouched(true)}
                  placeholder={catalog.app.attestationForm.attestationPlaceholder}
                />
                {showAttestationError && (
                  <p id="attestation-error" className="app-form__error" role="alert">
                    {attestationValidationError}
                  </p>
                )}
              </div>

              {!hideTrustRootEditor && (
                <div className="app-form__field">
                  <label htmlFor="trust-root" className="app-form__label">
                    {catalog.app.attestationForm.trustRootLabel}
                  </label>
                  <Textarea
                    id="trust-root"
                    rows={3}
                    value={trustRootJson}
                    aria-invalid={showTrustRootError ? 'true' : undefined}
                    aria-describedby={showTrustRootError ? 'trust-root-error' : undefined}
                    onChange={(e) => setTrustRootJson(e.target.value)}
                    onBlur={() => setTrustRootTouched(true)}
                    placeholder={catalog.app.attestationForm.trustRootPlaceholder}
                  />
                  {showTrustRootError && (
                    <p id="trust-root-error" className="app-form__error" role="alert">
                      {trustRootValidationError}
                    </p>
                  )}
                </div>
              )}
            </div>
          </div>

          {hideTrustRootEditor && trustRootValidationError !== null && (
            <p
              id="trust-root-error"
              className="app-form__error"
              data-testid="legacy-hidden-trust-root-error"
              role="alert"
            >
              {trustRootValidationError}
            </p>
          )}

          <div className="app-chamber__footer-actions">
            <Button type="submit" disabled={!canSubmit} aria-busy={isBusy ? 'true' : 'false'}>
              {isBusy && <Spinner />}
              <span>{catalog.app.attestationForm.submitButton}</span>
            </Button>
            <Button type="button" variant="secondary" disabled={verifying} onClick={onLoadSample}>
              {catalog.app.attestationForm.loadSampleButton}
            </Button>
            <Button
              type="button"
              variant="secondary"
              disabled={wasm.kind !== 'ready' || verifying}
              onClick={onTamperSample}
            >
              {catalog.app.attestationForm.tamperDemoButton}
            </Button>
            <span className="app__hint" role="status" aria-live="polite" aria-atomic="true">
              {busyHint}
            </span>
            <span
              className="sr-only"
              data-testid="legacy-verification-status"
              role="status"
              aria-live="polite"
              aria-atomic="true"
            >
              {busyHint || (reportVerdict ? reportVerdict.label : '')}
            </span>
          </div>
        </form>

        {isBusy && (
          <IndeterminateProgress label={busyHint || catalog.app.attestationForm.loadingHint} />
        )}
      </div>

      {failure && (
        <div
          className="ovb-card ovb-card--error app-failure-card"
          data-testid="legacy-failure-card"
          role="alert"
        >
          <div className="ovb-card__header">
            <h2 className="ovb-card__title">{catalog.app.verificationFailureCard.title}</h2>
            <div className="app-failure__actions">
              <Button
                type="button"
                variant="secondary"
                disabled={wasm.kind !== 'ready' || verifying}
                onClick={onRetryVerification}
              >
                {catalog.app.wasmFailedCard.retryButton}
              </Button>
              <Button
                type="button"
                variant="secondary"
                data-testid="btn-legacy-failure-load-sample"
                disabled={verifying}
                onClick={onLoadSample}
              >
                {catalog.app.attestationForm.loadSampleButton}
              </Button>
              <Button type="button" variant="secondary" onClick={() => setFailure(null)}>
                {catalog.app.desktop.clearButton}
              </Button>
            </div>
          </div>
          <p className="app-result__cause">{failure.summary}</p>
          <p className="app-error-hint">{failure.hint}</p>
          <div className="ovb-error-meta">
            {failure.docsUrl && (
              <TroubleshootingLink href={failure.docsUrl} testId="legacy-error-docs-link" />
            )}
            <TechnicalDetails
              detail={failure.rawDetail}
              ariaLabel={catalog.app.verificationFailureCard.detailsAriaLabel}
            />
          </div>
        </div>
      )}

      {report && reportVerdict && (
        <div
          className={`ovb-card app-result-card ${isReportStale ? 'app-result-card--stale' : ''}`}
          data-testid="legacy-attestation-report"
          data-stale={isReportStale ? 'true' : undefined}
        >
          <div className="ovb-card__header ovb-card__header--bordered">
            <h2 className="ovb-card__title">{catalog.app.reportCard.title}</h2>
            <div className="app-result__badges">
              <button
                type="button"
                className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                data-testid="btn-copy-legacy-report-json"
                onClick={onCopyReportJson}
              >
                {copiedReport ? (
                  <Check size={14} strokeWidth={1.75} aria-hidden="true" />
                ) : (
                  <Copy size={14} strokeWidth={1.75} aria-hidden="true" />
                )}
                <span>
                  {copiedReport
                    ? catalog.app.reportCard.copiedJsonButton
                    : catalog.app.reportCard.copyJsonButton}
                </span>
              </button>
              <button
                type="button"
                className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                data-testid="btn-download-legacy-report-json"
                onClick={onDownloadReportJson}
              >
                <Download size={14} strokeWidth={1.75} aria-hidden="true" />
                <span>{catalog.app.reportCard.downloadJsonButton}</span>
              </button>
              {isReportStale && <Badge status="pending">{catalog.app.desktop.staleBadge}</Badge>}
              <Badge status={reportVerdict.status}>{reportVerdict.label}</Badge>
            </div>
            <span
              className="sr-only"
              data-testid="legacy-report-export-status"
              role="status"
              aria-live="polite"
              aria-atomic="true"
            >
              {exportAnnouncement}
            </span>
          </div>
          <ol className="ovb-phases">
            {legacyStages.map((stage) => {
              const passed = report[stage.key];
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
          {report.error && (
            <>
              <p className="app-result__cause">
                <span className="app-result__cause-term">{catalog.app.reportCard.causeLabel}</span>{' '}
                <DiagnosticText message={report.error} />
              </p>
              <TechnicalDetails
                detail={report.error}
                ariaLabel={catalog.app.reportCard.detailsAriaLabel}
              />
            </>
          )}
        </div>
      )}
    </section>
  );
}
