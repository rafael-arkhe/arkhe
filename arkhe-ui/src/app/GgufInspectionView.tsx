import {
  Badge,
  Button,
  FileDropzone,
  Input,
  Textarea,
  useLiveAnnouncer,
  useLocale,
} from '@arkhe/ui';
import {
  AlertCircle,
  AlertTriangle,
  Box,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  FileText,
  FolderOpen,
  KeyRound,
  XCircle,
} from 'lucide-react';
import { type FormEvent, useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';

import { mapGgufError } from './error-mapper';
import { formatByteCount, formatLocaleCount } from './formatters';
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
import { copyTextToClipboard } from './ovb-report-export';
import { useOptionalTrustRoots } from './TrustRootProvider';
import { useGuardedAsync } from './useGuardedAsync';

/** Limite de 256 MiB para verificação vinculada de atestação (`MAX_VERIFY_MODEL_BYTES`). */
export const MAX_VERIFY_MODEL_BYTES = 256 * 1024 * 1024;
export const GGUF_INSPECT_TIMEOUT_MS = 60_000;
export const GGUF_VERIFY_TIMEOUT_MS = 60_000;
const COPY_FEEDBACK_MS = 1600;

function formatTimeoutDuration(timeoutMs: number): string {
  if (timeoutMs >= 1000 && timeoutMs % 1000 === 0) {
    return `${timeoutMs / 1000}s`;
  }
  return `${timeoutMs}ms`;
}

function extractFileName(filePath: string): string {
  const normalized = filePath.replace(/\\/g, '/').trim();
  const segments = normalized.split('/').filter((segment) => segment.length > 0);
  return segments[segments.length - 1] ?? normalized;
}

interface TechnicalDetailsProps {
  toggleLabel: string;
  ariaLabel: string;
  rawDetail: string;
  open: boolean;
  onToggle: () => void;
  testIdPrefix: string;
}

function TechnicalDetails({
  toggleLabel,
  ariaLabel,
  rawDetail,
  open,
  onToggle,
  testIdPrefix,
}: TechnicalDetailsProps) {
  const panelId = useId();
  return (
    <div className="app-tech-details" data-testid={`${testIdPrefix}-details`}>
      <button
        type="button"
        className="app-tech-details__trigger"
        aria-expanded={open}
        aria-controls={panelId}
        data-testid={`${testIdPrefix}-details-toggle`}
        onClick={onToggle}
      >
        {open ? (
          <ChevronDown
            size={14}
            strokeWidth={2}
            className="app-tech-details__chevron"
            aria-hidden="true"
          />
        ) : (
          <ChevronRight
            size={14}
            strokeWidth={2}
            className="app-tech-details__chevron"
            aria-hidden="true"
          />
        )}
        <span>{toggleLabel}</span>
      </button>
      <div
        id={panelId}
        className="app-tech-details__panel"
        hidden={!open}
        data-testid={`${testIdPrefix}-details-panel`}
      >
        {/* biome-ignore lint/a11y/useSemanticElements: scrollable <pre> keeps region role for axe scrollable-region-focusable */}
        <pre
          className="app-failure__detail"
          // biome-ignore lint/a11y/noNoninteractiveTabindex: scrollable <pre> must be keyboard-focusable
          tabIndex={0}
          role="region"
          aria-label={ariaLabel}
        >
          {rawDetail}
        </pre>
      </div>
    </div>
  );
}

/**
 * Painel modular de inspeção local de modelos `.gguf` e verificação de
 * atestação vinculada no aplicativo desktop Tauri.
 *
 * - Fora do runtime Tauri (`nativeInspectionAvailable() === false`), desabilita
 *   ações nativas e apresenta o cartão localizado de indisponibilidade sem
 *   nunca invocar IPC.
 * - No desktop, suporta diálogo nativo de arquivo, arrasto nativo na janela e
 *   envio manual de caminho local, sempre passando apenas o caminho do SO
 *   (nenhum byte do modelo atravessa o heap da webview).
 * - Todas as chamadas IPC assíncronas são protegidas por `useGuardedAsync`.
 */
export function GgufInspectionView() {
  const { locale, catalog } = useLocale();
  const { announce } = useLiveAnnouncer();
  const trustRoots = useOptionalTrustRoots();
  const catalogRef = useRef(catalog);
  catalogRef.current = catalog;

  const desktopAvailable = nativeInspectionAvailable();

  const {
    isRunning: isInspecting,
    run: runInspectAsync,
    cancel: cancelInspect,
  } = useGuardedAsync<InspectionResult>(GGUF_INSPECT_TIMEOUT_MS);

  const {
    isRunning: isVerifyingAttestation,
    run: runVerifyAsync,
    cancel: cancelVerify,
  } = useGuardedAsync<ModelAttestationResult>(GGUF_VERIFY_TIMEOUT_MS);

  const [modelPath, setModelPath] = useState('');
  const [isDragging, setIsDragging] = useState(false);
  const [inspection, setInspection] = useState<ModelInspection | null>(null);
  const [inspectionError, setInspectionError] = useState<string | null>(null);
  const [inspectionDetailsOpen, setInspectionDetailsOpen] = useState(false);
  const [headerDetailsOpen, setHeaderDetailsOpen] = useState(false);
  const [digestCopied, setDigestCopied] = useState(false);
  const [liveAnnouncement, setLiveAnnouncement] = useState('');

  // --- Bound model attestation state ---
  const [attestationJson, setAttestationJson] = useState('');
  const [trustRootJson, setTrustRootJson] = useState(
    () => trustRoots?.activeProfile.trustRootJson ?? '',
  );
  const [attachedJsonFiles, setAttachedJsonFiles] = useState<AttachedFileMeta[]>([]);
  const [jsonIntakeErrors, setJsonIntakeErrors] = useState<string[]>([]);
  const [jsonIntakeAnnouncement, setJsonIntakeAnnouncement] = useState('');
  const [attestationReport, setAttestationReport] = useState<GgufAttestationReport | null>(null);
  const [attestationError, setAttestationError] = useState<string | null>(null);
  const [attestationDetailsOpen, setAttestationDetailsOpen] = useState(false);

  const mountedRef = useRef(true);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pathInputId = useId();
  const attestationInputId = useId();
  const trustRootInputId = useId();

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  // Sincroniza o perfil ativo de raiz de confiança se o campo estiver vazio
  useEffect(() => {
    if (trustRoots && trustRootJson.trim() === '') {
      setTrustRootJson(trustRoots.activeProfile.trustRootJson);
    }
  }, [trustRoots, trustRootJson]);

  const attestationStages = useMemo(
    () =>
      [
        { key: 'sha256', label: catalog.app.reportCard.stages.sha256 },
        { key: 'signature', label: catalog.app.reportCard.stages.signature },
        { key: 'inclusion', label: catalog.app.reportCard.stages.inclusion },
        { key: 'quorum', label: catalog.app.reportCard.stages.quorum },
      ] as const,
    [catalog],
  );

  const runInspectPath = useCallback(
    async (rawPath: string) => {
      const trimmedPath = rawPath.trim();
      if (trimmedPath === '' || !nativeInspectionAvailable()) return;

      cancelVerify();
      setInspectionError(null);
      setInspectionDetailsOpen(false);
      setHeaderDetailsOpen(false);
      setAttestationReport(null);
      setAttestationError(null);
      setAttestationDetailsOpen(false);
      announce(catalogRef.current.app.ggufForm.inspectingHint, 'polite');

      const outcome = await runInspectAsync(({ signal, timeoutMs }) =>
        inspectGgufModel(trimmedPath, {
          signal,
          timeoutMs,
          catalog: catalogRef.current,
        }),
      );

      if (outcome.status === 'unmounted' || outcome.status === 'cancelled') {
        return;
      }

      if (outcome.status === 'timed-out') {
        setInspection(null);
        setInspectionError(
          catalogRef.current.errors.adapter.ggufTimeout(formatTimeoutDuration(outcome.timeoutMs)),
        );
        return;
      }

      const result = outcome.value;
      if (result.kind === 'cancelled' || result.kind === 'unavailable') {
        return;
      }

      if (result.kind === 'failed') {
        setInspection(null);
        setInspectionError(result.message);
        return;
      }

      setInspection(result.inspection);
      setInspectionError(null);
      announce(
        `${catalogRef.current.app.inspectionCard.reportTitle}: ${
          result.inspection.header.ok
            ? catalogRef.current.app.inspectionCard.headerValidBadge
            : catalogRef.current.app.inspectionCard.headerInvalidBadge
        }`,
        'polite',
      );
    },
    [announce, cancelVerify, runInspectAsync],
  );

  // Subscreve arrasto nativo apenas enquanto a aba GGUF está montada no desktop
  useEffect(() => {
    if (!desktopAvailable) return;
    return subscribeGgufFileDrop({
      onEnter: () => setIsDragging(true),
      onLeave: () => setIsDragging(false),
      onDrop: (droppedPath) => {
        setIsDragging(false);
        setModelPath(droppedPath);
        void runInspectPath(droppedPath);
      },
      onError: (message) => {
        setIsDragging(false);
        setInspectionError(message);
        setInspectionDetailsOpen(false);
      },
    });
  }, [desktopAvailable, runInspectPath]);

  const handleChooseFile = useCallback(async () => {
    if (!nativeInspectionAvailable() || isInspecting) return;
    const picked = await pickGgufModelFile();
    if (!mountedRef.current) return;
    if (picked.kind === 'selected') {
      setModelPath(picked.path);
      void runInspectPath(picked.path);
    } else if (picked.kind === 'failed') {
      setInspectionError(picked.message);
      setInspectionDetailsOpen(false);
    }
  }, [isInspecting, runInspectPath]);

  const handleInspectSubmit = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (!desktopAvailable || isInspecting) return;
      void runInspectPath(modelPath);
    },
    [desktopAvailable, isInspecting, modelPath, runInspectPath],
  );

  const handleCopyDigest = useCallback(() => {
    if (!inspection) return;
    void copyTextToClipboard(inspection.digest_hex).then((ok) => {
      if (!mountedRef.current) return;
      if (ok) {
        setDigestCopied(true);
        const msg = catalogRef.current.app.ggufForm.copyDigestAnnouncement;
        setLiveAnnouncement(msg);
        announce(msg, 'polite');
        if (copyTimerRef.current !== null) {
          clearTimeout(copyTimerRef.current);
        }
        copyTimerRef.current = setTimeout(() => {
          if (mountedRef.current) {
            setDigestCopied(false);
          }
        }, COPY_FEEDBACK_MS);
      } else {
        setLiveAnnouncement(catalogRef.current.app.ggufForm.copyFailedAnnouncement);
      }
    });
  }, [inspection, announce]);

  const handleJsonFilesSelected = useCallback((files: File[]) => {
    const activeCatalog = catalogRef.current;
    void parseIntakeFiles(files, activeCatalog).then((result) => {
      if (!mountedRef.current) return;
      if (result.attestationJson !== undefined) {
        setAttestationJson(result.attestationJson);
      }
      if (result.trustRootJson !== undefined) {
        setTrustRootJson(result.trustRootJson);
      }
      if (result.attached.length > 0) {
        setAttachedJsonFiles((prev) => {
          const byRole = new Map<string, AttachedFileMeta>();
          for (const item of prev) {
            byRole.set(item.role, item);
          }
          for (const item of result.attached) {
            byRole.set(item.role, item);
          }
          return Array.from(byRole.values());
        });
        const summary = result.attached
          .map((item) =>
            activeCatalog.app.attestationForm.fileLoadedAnnouncement(
              item.name,
              roleLabel(item.role, activeCatalog),
            ),
          )
          .join('; ');
        setJsonIntakeAnnouncement(`${summary}.`);
      } else if (result.errors.length > 0) {
        setJsonIntakeAnnouncement(activeCatalog.app.attestationForm.noValidFileAnnouncement);
      }
      setJsonIntakeErrors(result.errors);
    });
  }, []);

  const trimmedPath = modelPath.trim();
  const exceedsAttestationSizeCap =
    inspection !== null &&
    inspection.path === trimmedPath &&
    inspection.bytes > MAX_VERIFY_MODEL_BYTES;

  const handleVerifyAttestation = useCallback(
    async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (!nativeInspectionAvailable() || isVerifyingAttestation) return;
      if (trimmedPath === '' || attestationJson.trim() === '' || trustRootJson.trim() === '') {
        return;
      }

      setAttestationError(null);
      setAttestationDetailsOpen(false);

      // Aplica o limite de 256 MiB antes de chamar o IPC `verifyModelAttestation`
      if (exceedsAttestationSizeCap && inspection !== null) {
        setAttestationReport(null);
        setAttestationError(
          `[ARKHE_GGUF_FILE_TOO_LARGE] ${trimmedPath}: ${inspection.bytes} bytes exceeds 256 MiB (${MAX_VERIFY_MODEL_BYTES} bytes)`,
        );
        return;
      }

      announce(catalogRef.current.app.ggufAttestation.verifyingHint, 'polite');

      const outcome = await runVerifyAsync(() =>
        verifyModelAttestation(trimmedPath, attestationJson, trustRootJson, catalogRef.current),
      );

      if (outcome.status === 'unmounted' || outcome.status === 'cancelled') {
        return;
      }

      if (outcome.status === 'timed-out') {
        setAttestationReport(null);
        setAttestationError(
          catalogRef.current.errors.adapter.ggufTimeout(formatTimeoutDuration(outcome.timeoutMs)),
        );
        return;
      }

      const result = outcome.value;
      if (result.kind === 'unavailable') {
        return;
      }

      if (result.kind === 'failed') {
        setAttestationReport(null);
        setAttestationError(result.message);
        return;
      }

      setAttestationReport(result.report);
      setAttestationError(null);
      announce(
        `${catalogRef.current.app.ggufAttestation.title}: ${
          result.report.ok
            ? catalogRef.current.app.reportCard.verdicts.verified
            : catalogRef.current.app.reportCard.verdicts.error
        }`,
        'polite',
      );
    },
    [
      announce,
      attestationJson,
      exceedsAttestationSizeCap,
      inspection,
      isVerifyingAttestation,
      runVerifyAsync,
      trimmedPath,
      trustRootJson,
    ],
  );

  const handleResetAttestation = useCallback(() => {
    cancelVerify();
    setAttestationReport(null);
    setAttestationError(null);
    setAttestationDetailsOpen(false);
  }, [cancelVerify]);

  // Cancela operações pendentes ao desmontar explicitamente
  useEffect(() => {
    return () => {
      cancelInspect();
      cancelVerify();
    };
  }, [cancelInspect, cancelVerify]);

  const { ggufForm, ggufAttestation, inspectionCard, reportCard, attestationForm } = catalog.app;
  const mappedInspectionError =
    inspectionError !== null ? mapGgufError(inspectionError, catalog) : null;
  const mappedAttestationError =
    attestationError !== null ? mapGgufError(attestationError, catalog) : null;

  const selectedFileName = trimmedPath !== '' ? extractFileName(trimmedPath) : null;
  const inspectedSizeText =
    inspection !== null && inspection.path === trimmedPath
      ? formatByteCount(inspection.bytes, locale)
      : null;

  return (
    <div className="app-gguf" data-testid="gguf-inspection-view">
      <output className="app__sr-only" aria-live="polite" data-testid="gguf-live-announcement">
        {liveAnnouncement}
      </output>

      {/* Top Full-Width Card: GGUF model intake */}
      <section
        className={`ovb-card ${isInspecting ? 'app-card--busy' : ''}`}
        aria-busy={isInspecting || undefined}
        data-testid="gguf-intake-card"
      >
        <div className="ovb-card__header">
          <h2 className="ovb-card__title">{ggufForm.title}</h2>
          <Badge
            status={desktopAvailable ? 'verified' : 'pending'}
            data-testid="gguf-runtime-badge"
          >
            {desktopAvailable ? ggufForm.badgeAvailable : ggufForm.badgeUnavailable}
          </Badge>
        </div>

        <form className="app-gguf-form" onSubmit={handleInspectSubmit}>
          {/* Native Dropzone & Selected Model Summary Bar */}
          <div
            className={`app-gguf-intake-bar ${
              isDragging ? 'app-gguf-dropzone--dragging' : ''
            } ${!desktopAvailable ? 'app-gguf-dropzone--disabled' : ''}`}
            data-testid="gguf-dropzone-bar"
          >
            <div className="app-gguf-intake-bar__info">
              <div className="app-gguf-dropzone__icon" aria-hidden="true">
                <Box size={20} strokeWidth={1.75} />
              </div>
              <div className="app-gguf-intake-bar__meta">
                {selectedFileName !== null ? (
                  <>
                    <span className="ovb-mono-strong" data-testid="gguf-selected-summary">
                      {selectedFileName}
                      {inspectedSizeText !== null ? ` (${inspectedSizeText})` : ''}
                    </span>
                    <span className="ovb-mono-muted app-gguf-intake-bar__path">{trimmedPath}</span>
                  </>
                ) : (
                  <>
                    <p className="app-gguf-dropzone__title">{ggufForm.dropzoneTitle}</p>
                    <p className="app-gguf-dropzone__subtitle">{ggufForm.dropzoneSubtitle}</p>
                  </>
                )}
              </div>
            </div>

            <div className="app-gguf-intake-bar__actions">
              <Button
                type="button"
                variant="secondary"
                data-testid="btn-choose-gguf"
                disabled={!desktopAvailable || isInspecting}
                onClick={() => {
                  void handleChooseFile();
                }}
              >
                <FolderOpen size={15} strokeWidth={1.75} aria-hidden="true" />
                <span>{ggufForm.chooseFileButton}</span>
              </Button>
              <Button
                type="submit"
                variant="primary"
                data-testid="btn-inspect-gguf"
                disabled={!desktopAvailable || isInspecting || trimmedPath === ''}
              >
                <span>{ggufForm.submitButton}</span>
              </Button>
            </div>
          </div>

          {/* Manual Local File Path Input */}
          <div className="app-form__field">
            <label htmlFor={pathInputId} className="ovb-text-muted">
              {ggufForm.pathLabel}
            </label>
            <Input
              id={pathInputId}
              type="text"
              data-testid="gguf-path-input"
              value={modelPath}
              disabled={!desktopAvailable}
              placeholder={ggufForm.pathPlaceholder}
              onChange={(event) => setModelPath(event.target.value)}
            />
          </div>

          {!desktopAvailable && (
            <p className="app__capability-note" data-testid="gguf-desktop-required-note">
              {ggufForm.desktopRequiredNote}
            </p>
          )}

          {isInspecting && (
            <div className="app-gguf-status" role="status" aria-live="polite">
              <p className="app__hint" data-testid="gguf-inspecting-hint">
                {ggufForm.inspectingHint}
              </p>
              <div className="app-progress-bar" aria-hidden="true">
                <div className="app-progress-bar__indicator" />
              </div>
            </div>
          )}
        </form>
      </section>

      {/* Browser Fallback Card */}
      {!desktopAvailable ? (
        <section className="ovb-card" data-testid="gguf-unavailable-card">
          <div className="ovb-card__header">
            <h2 className="ovb-card__title">{inspectionCard.unavailableTitle}</h2>
            <Badge status="pending" data-testid="gguf-unavailable-badge">
              {ggufForm.badgeUnavailable}
            </Badge>
          </div>
          <p className="ovb-text-muted">{inspectionCard.unavailableDescription}</p>
        </section>
      ) : (
        /* Desktop Two-Column Split (8/4) */
        <div className="ovb-grid" data-testid="gguf-results-grid">
          {/* Left Column (Two-Thirds): Model Inspection Report or Error */}
          <div className="ovb-grid__main app-gguf-col">
            {mappedInspectionError !== null && (
              <section
                className="ovb-card ovb-card--error"
                role="alert"
                data-testid="gguf-inspection-error"
              >
                <div className="ovb-card__header">
                  <h2 className="ovb-card__title">{inspectionCard.failedTitle}</h2>
                  <Badge status="error">
                    <AlertCircle size={12} strokeWidth={2} aria-hidden="true" />
                    <span>{reportCard.verdicts.error}</span>
                  </Badge>
                </div>
                <div className="app-failure__body">
                  <p className="app-result__cause" data-testid="gguf-inspection-error-summary">
                    {mappedInspectionError.summary}
                  </p>
                  <p className="app-error-hint" data-testid="gguf-inspection-error-hint">
                    {mappedInspectionError.hint}
                  </p>
                  <TechnicalDetails
                    toggleLabel={catalog.app.technicalDetails.toggleLabel}
                    ariaLabel={inspectionCard.failedDetailsAriaLabel}
                    rawDetail={mappedInspectionError.rawDetail}
                    open={inspectionDetailsOpen}
                    onToggle={() => setInspectionDetailsOpen((prev) => !prev)}
                    testIdPrefix="gguf-inspection-error"
                  />
                </div>
              </section>
            )}

            {inspection !== null ? (
              <section className="ovb-card" data-testid="gguf-inspection-report">
                <div className="ovb-card__header ovb-card__header--bordered">
                  <h2 className="ovb-card__title">{inspectionCard.reportTitle}</h2>
                  <span
                    className={`ovb-pill ovb-pill--compact ${
                      inspection.header.ok ? 'ovb-pill--verified' : 'ovb-pill--error'
                    }`}
                    data-testid="gguf-header-status-badge"
                  >
                    {inspection.header.ok ? (
                      <CheckCircle2 size={13} strokeWidth={2} aria-hidden="true" />
                    ) : (
                      <XCircle size={13} strokeWidth={2} aria-hidden="true" />
                    )}
                    <span>
                      {inspection.header.ok
                        ? inspectionCard.headerValidBadge
                        : inspectionCard.headerInvalidBadge}
                    </span>
                  </span>
                </div>

                <dl className="app-gguf-facts" data-testid="gguf-facts-list">
                  <div className="app-gguf-facts__row">
                    <dt className="app-inspect__fact-term">{inspectionCard.facts.digest}</dt>
                    <dd className="app-inspect__digest-row">
                      <code className="app-inspect__digest-code" data-testid="gguf-fact-digest">
                        {inspection.digest_hex}
                      </code>
                      <button
                        type="button"
                        className="ovb-btn ovb-btn--compact ovb-btn--secondary"
                        data-testid="btn-copy-gguf-digest"
                        aria-label={
                          digestCopied ? ggufForm.copiedDigestLabel : ggufForm.copyDigestLabel
                        }
                        title={digestCopied ? ggufForm.copiedDigestLabel : ggufForm.copyDigestLabel}
                        onClick={handleCopyDigest}
                      >
                        {digestCopied ? (
                          <Check size={14} strokeWidth={2} aria-hidden="true" />
                        ) : (
                          <Copy size={14} strokeWidth={1.75} aria-hidden="true" />
                        )}
                      </button>
                    </dd>
                  </div>

                  <div className="app-gguf-facts__row">
                    <dt className="app-inspect__fact-term">{inspectionCard.facts.bytes}</dt>
                    <dd className="app-inspect__fact-value" data-testid="gguf-fact-bytes">
                      {formatByteCount(inspection.bytes, locale)}
                    </dd>
                  </div>

                  <div className="app-gguf-facts__row">
                    <dt className="app-inspect__fact-term">{inspectionCard.facts.magic}</dt>
                    <dd className="app-inspect__fact-value" data-testid="gguf-fact-magic">
                      GGUF (
                      {inspection.header.magic_ok
                        ? inspectionCard.facts.magicValid
                        : inspectionCard.facts.magicInvalid}
                      )
                    </dd>
                  </div>

                  <div className="app-gguf-facts__row">
                    <dt className="app-inspect__fact-term">{inspectionCard.facts.version}</dt>
                    <dd className="app-inspect__fact-value" data-testid="gguf-fact-version">
                      {formatLocaleCount(
                        inspection.header.version,
                        inspectionCard.absentValue,
                        locale,
                      )}
                    </dd>
                  </div>

                  <div className="app-gguf-facts__row">
                    <dt className="app-inspect__fact-term">{inspectionCard.facts.tensors}</dt>
                    <dd className="app-inspect__fact-value" data-testid="gguf-fact-tensors">
                      {formatLocaleCount(
                        inspection.header.tensor_count,
                        inspectionCard.absentValue,
                        locale,
                      )}
                    </dd>
                  </div>

                  <div className="app-gguf-facts__row">
                    <dt className="app-inspect__fact-term">{inspectionCard.facts.metadataKv}</dt>
                    <dd className="app-inspect__fact-value" data-testid="gguf-fact-metadata-kv">
                      {formatLocaleCount(
                        inspection.header.metadata_kv_count,
                        inspectionCard.absentValue,
                        locale,
                      )}
                    </dd>
                  </div>
                </dl>

                {!inspection.header.ok && inspection.header.error && (
                  <div className="app-gguf-header-cause" role="alert">
                    <p className="app-result__cause">
                      <strong className="app-result__cause-term">
                        {inspectionCard.headerCauseLabel}
                      </strong>{' '}
                      {mapGgufError(inspection.header.error, catalog).summary}
                    </p>
                    <TechnicalDetails
                      toggleLabel={catalog.app.technicalDetails.toggleLabel}
                      ariaLabel={inspectionCard.headerDetailsAriaLabel}
                      rawDetail={inspection.header.error}
                      open={headerDetailsOpen}
                      onToggle={() => setHeaderDetailsOpen((prev) => !prev)}
                      testIdPrefix="gguf-header-error"
                    />
                  </div>
                )}
              </section>
            ) : (
              mappedInspectionError === null && (
                <section className="ovb-card" data-testid="gguf-inspection-empty">
                  <div className="ovb-card__header">
                    <h2 className="ovb-card__title">{inspectionCard.reportTitle}</h2>
                  </div>
                  <p className="ovb-text-muted">{ggufForm.description}</p>
                </section>
              )
            )}
          </div>

          {/* Right Column (One-Third): Bound Model Attestation */}
          <aside className="ovb-grid__side">
            <section
              className={`ovb-card ${isVerifyingAttestation ? 'app-card--busy' : ''}`}
              aria-busy={isVerifyingAttestation || undefined}
              data-testid="gguf-attestation-card"
            >
              <div className="ovb-card__header">
                <h2 className="ovb-card__title">{ggufAttestation.title}</h2>
                {attestationReport !== null && (
                  <span
                    className={`ovb-pill ovb-pill--compact ${
                      attestationReport.ok ? 'ovb-pill--verified' : 'ovb-pill--error'
                    }`}
                    data-testid="gguf-attestation-verdict"
                  >
                    {attestationReport.ok ? (
                      <CheckCircle2 size={13} strokeWidth={2} aria-hidden="true" />
                    ) : (
                      <XCircle size={13} strokeWidth={2} aria-hidden="true" />
                    )}
                    <span>
                      {attestationReport.ok
                        ? reportCard.verdicts.verified
                        : reportCard.verdicts.error}
                    </span>
                  </span>
                )}
              </div>

              {/* Attached JSON Chips */}
              {attachedJsonFiles.length > 0 && (
                <div className="app-gguf-chips" data-testid="gguf-attached-json-chips">
                  {attachedJsonFiles.map((file) => (
                    <span key={file.id} className="app-gguf-chip">
                      {file.role === 'trust-root' ? (
                        <KeyRound size={13} strokeWidth={1.75} aria-hidden="true" />
                      ) : (
                        <FileText size={13} strokeWidth={1.75} aria-hidden="true" />
                      )}
                      <span>{file.name}</span>
                      <span className="ovb-mono-muted">({formatFileSize(file.size)})</span>
                    </span>
                  ))}
                </div>
              )}

              <p className="ovb-text-muted" data-testid="gguf-size-cap-note">
                {ggufAttestation.sizeCapNote}
              </p>

              {exceedsAttestationSizeCap && (
                <div
                  className="ovb-sample-banner"
                  role="status"
                  data-testid="gguf-size-cap-warning"
                >
                  <div className="ovb-sample-banner__content">
                    <AlertTriangle size={16} strokeWidth={1.75} aria-hidden="true" />
                    <span>{ggufAttestation.sizeCapExceededBanner}</span>
                  </div>
                </div>
              )}

              {mappedAttestationError !== null && (
                <div
                  className="app-update__error"
                  role="alert"
                  data-testid="gguf-attestation-error"
                >
                  <p className="app-result__cause">
                    <strong className="app-result__cause-term">
                      {ggufAttestation.failedTitle}
                    </strong>
                  </p>
                  <p className="app-result__cause" data-testid="gguf-attestation-error-summary">
                    {mappedAttestationError.summary}
                  </p>
                  <p className="app-error-hint" data-testid="gguf-attestation-error-hint">
                    {mappedAttestationError.hint}
                  </p>
                  <TechnicalDetails
                    toggleLabel={catalog.app.technicalDetails.toggleLabel}
                    ariaLabel={ggufAttestation.failedDetailsAriaLabel}
                    rawDetail={mappedAttestationError.rawDetail}
                    open={attestationDetailsOpen}
                    onToggle={() => setAttestationDetailsOpen((prev) => !prev)}
                    testIdPrefix="gguf-attestation-error"
                  />
                </div>
              )}

              {attestationReport !== null ? (
                <div className="app-gguf-attestation-result" data-testid="gguf-attestation-report">
                  {/* 4-Stage Attestation Checklist */}
                  <ul className="app-gguf-stage-list" data-testid="gguf-attestation-stages">
                    {attestationStages.map((stage) => {
                      const passed = attestationReport.attestation[stage.key];
                      return (
                        <li
                          key={stage.key}
                          className="app-gguf-stage-list__item"
                          data-testid={`gguf-stage-${stage.key}`}
                        >
                          <span className="app-gguf-stage-list__label">
                            {passed ? (
                              <CheckCircle2
                                size={16}
                                strokeWidth={2}
                                className="ovb-mono-verified"
                                aria-hidden="true"
                              />
                            ) : (
                              <XCircle
                                size={16}
                                strokeWidth={2}
                                className="ovb-icon-danger"
                                aria-hidden="true"
                              />
                            )}
                            <span>{stage.label}</span>
                          </span>
                          <Badge status={passed ? 'verified' : 'error'}>
                            {passed ? reportCard.stagePassed : reportCard.stageFailed}
                          </Badge>
                        </li>
                      );
                    })}
                  </ul>

                  {/* Header, Link & Payload Binding Box */}
                  <dl className="app-gguf-binding-box" data-testid="gguf-binding-summary">
                    <div className="app-gguf-binding-box__row">
                      <dt className="ovb-text-muted">{ggufAttestation.headerLabel}</dt>
                      <dd
                        className={`ovb-mono-code ${
                          attestationReport.header.ok ? 'ovb-mono-verified' : 'ovb-icon-danger'
                        }`}
                        data-testid="gguf-binding-header"
                      >
                        {attestationReport.header.ok
                          ? inspectionCard.headerValidBadge
                          : inspectionCard.headerInvalidBadge}
                      </dd>
                    </div>
                    <div className="app-gguf-binding-box__row">
                      <dt className="ovb-text-muted">{ggufAttestation.linkLabel}</dt>
                      <dd
                        className={`ovb-mono-code ${
                          attestationReport.link?.ok ? 'ovb-mono-verified' : 'ovb-icon-danger'
                        }`}
                        data-testid="gguf-binding-link"
                      >
                        {attestationReport.link === null
                          ? ggufAttestation.linkAbsent
                          : attestationReport.link.ok
                            ? ggufAttestation.linkMatches
                            : ggufAttestation.linkMismatch}
                      </dd>
                    </div>
                    <div className="app-gguf-binding-box__row">
                      <dt className="ovb-text-muted">{ggufAttestation.payloadIsModelLabel}</dt>
                      <dd
                        className={`ovb-mono-code ${
                          attestationReport.payload_is_model
                            ? 'ovb-mono-verified'
                            : 'ovb-icon-danger'
                        }`}
                        data-testid="gguf-binding-payload-is-model"
                      >
                        {attestationReport.payload_is_model
                          ? ggufAttestation.yesLabel
                          : ggufAttestation.noLabel}
                      </dd>
                    </div>
                  </dl>

                  {(attestationReport.error || attestationReport.attestation.error) && (
                    <p className="ovb-phase__error" data-testid="gguf-attestation-report-error">
                      {attestationReport.error ?? attestationReport.attestation.error}
                    </p>
                  )}

                  <Button
                    type="button"
                    variant="secondary"
                    className="ovb-btn-full"
                    data-testid="btn-reset-gguf-attestation"
                    onClick={handleResetAttestation}
                  >
                    {ggufAttestation.verifyAnotherButton}
                  </Button>
                </div>
              ) : (
                <form className="app-gguf-form" onSubmit={handleVerifyAttestation}>
                  <FileDropzone
                    accept=".json,application/json"
                    multiple
                    data-testid="gguf-attestation-dropzone"
                    label={attestationForm.dropzoneLabel}
                    description={attestationForm.dropzoneDescription}
                    buttonLabel={attestationForm.dropzoneButton}
                    invalid={jsonIntakeErrors.length > 0}
                    statusAnnouncement={jsonIntakeAnnouncement}
                    errorAnnouncement={
                      jsonIntakeErrors.length > 0 ? jsonIntakeErrors.join(' ') : undefined
                    }
                    onFilesSelected={handleJsonFilesSelected}
                  />

                  <div className="app-form__field">
                    <label htmlFor={attestationInputId} className="ovb-text-muted">
                      {attestationForm.attestationLabel}
                    </label>
                    <Textarea
                      id={attestationInputId}
                      rows={4}
                      data-testid="gguf-attestation-json"
                      value={attestationJson}
                      placeholder={attestationForm.attestationPlaceholder}
                      onChange={(event) => setAttestationJson(event.target.value)}
                    />
                  </div>

                  <div className="app-form__field">
                    <label htmlFor={trustRootInputId} className="ovb-text-muted">
                      {attestationForm.trustRootLabel}
                    </label>
                    <Textarea
                      id={trustRootInputId}
                      rows={2}
                      data-testid="gguf-trust-root-json"
                      value={trustRootJson}
                      placeholder={attestationForm.trustRootPlaceholder}
                      onChange={(event) => setTrustRootJson(event.target.value)}
                    />
                  </div>

                  <Button
                    type="submit"
                    variant="primary"
                    className="ovb-btn-full"
                    data-testid="btn-verify-gguf-attestation"
                    disabled={
                      !desktopAvailable ||
                      isVerifyingAttestation ||
                      trimmedPath === '' ||
                      attestationJson.trim() === '' ||
                      trustRootJson.trim() === ''
                    }
                  >
                    {isVerifyingAttestation
                      ? ggufAttestation.verifyingHint
                      : ggufAttestation.verifyButton}
                  </Button>
                </form>
              )}
            </section>
          </aside>
        </div>
      )}
    </div>
  );
}
