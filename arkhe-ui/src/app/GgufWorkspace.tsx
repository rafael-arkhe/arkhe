import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  Textarea,
  useLocale,
} from '@arkhe/ui';
import {
  AlertCircle,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  FileCode2,
  FolderOpen,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { type FormEvent, useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';

import { mapGgufError } from './error-mapper';
import { formatByteCount, formatLocaleCount } from './formatters';
import {
  type InspectionResult,
  inspectGgufModel,
  type ModelAttestationResult,
  nativeInspectionAvailable,
  pickGgufModelFile,
  subscribeGgufFileDrop,
  verifyModelAttestation,
} from './gguf-adapter';
import { copyTextToClipboard } from './ovb-report-export';
import { useTrustRoots } from './TrustRootProvider';

export interface GgufWorkspaceProps {
  onOpenTrustRoots: (trigger: HTMLElement | null) => void;
}

function extractFilename(filePath: string): string {
  const normalized = filePath.replace(/\\/g, '/');
  const parts = normalized.split('/');
  return parts[parts.length - 1] || filePath;
}

const COPY_RESET_MS = 1600;

export function GgufWorkspace({ onOpenTrustRoots }: GgufWorkspaceProps) {
  const { locale, catalog } = useLocale();
  const catalogRef = useRef(catalog);
  catalogRef.current = catalog;
  const { activeProfile } = useTrustRoots();

  const nativeAvailable = nativeInspectionAvailable();

  // --- Inspection state ---
  const [modelPath, setModelPath] = useState('');
  const [inspectedPath, setInspectedPath] = useState<string | null>(null);
  const [inspecting, setInspecting] = useState(false);
  const [inspectionResult, setInspectionResult] = useState<InspectionResult | null>(null);
  const [pickerError, setPickerError] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [inspectDetailsOpen, setInspectDetailsOpen] = useState(false);
  const [headerDetailsOpen, setHeaderDetailsOpen] = useState(false);

  // --- Model + Attestation state ---
  const [attestationModelPath, setAttestationModelPath] = useState('');
  const [attestationJson, setAttestationJson] = useState('');
  const [verifyingModel, setVerifyingModel] = useState(false);
  const [modelAttestationResult, setModelAttestationResult] =
    useState<ModelAttestationResult | null>(null);

  // --- Copy feedback ---
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [copyStatusText, setCopyStatusText] = useState('');
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const mountedRef = useRef(true);
  const inspectSeqRef = useRef(0);
  const attestSeqRef = useRef(0);

  const inspectDetailsId = useId();
  const headerDetailsId = useId();

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const runInspection = useCallback(async (targetPath: string) => {
    const trimmed = targetPath.trim();
    if (trimmed === '') return;

    const seq = ++inspectSeqRef.current;
    setInspecting(true);
    setPickerError(null);
    setInspectDetailsOpen(false);
    setHeaderDetailsOpen(false);

    const result = await inspectGgufModel(trimmed, { catalog: catalogRef.current });
    if (!mountedRef.current || inspectSeqRef.current !== seq) return;

    setInspectionResult(result);
    setInspectedPath(trimmed);
    setInspecting(false);
  }, []);

  // Subscribe to native Tauri drag-and-drop events when running in desktop mode
  useEffect(() => {
    if (!nativeAvailable) return;
    return subscribeGgufFileDrop({
      onEnter: () => setIsDragging(true),
      onLeave: () => setIsDragging(false),
      onDrop: (droppedPath) => {
        setIsDragging(false);
        setModelPath(droppedPath);
        setAttestationModelPath((prev) => (prev.trim() === '' ? droppedPath : prev));
        void runInspection(droppedPath);
      },
      onError: (message) => {
        setIsDragging(false);
        setPickerError(message);
      },
    });
  }, [nativeAvailable, runInspection]);

  const handleBrowseFile = useCallback(async () => {
    setPickerError(null);
    const pick = await pickGgufModelFile();
    if (!mountedRef.current) return;

    if (pick.kind === 'selected') {
      setModelPath(pick.path);
      setAttestationModelPath((prev) => (prev.trim() === '' ? pick.path : prev));
      await runInspection(pick.path);
      return;
    }

    if (pick.kind === 'failed') {
      setPickerError(pick.message);
    }
    // 'cancelled' and 'unavailable' preserve existing path and report without error
  }, [runInspection]);

  const handleInspectSubmit = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (inspecting || modelPath.trim() === '') return;
      void runInspection(modelPath);
    },
    [inspecting, modelPath, runInspection],
  );

  const handleVerifyModelAttestation = useCallback(
    async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      const targetPath = (attestationModelPath || modelPath).trim();
      if (verifyingModel || targetPath === '' || attestationJson.trim() === '') return;

      const seq = ++attestSeqRef.current;
      setVerifyingModel(true);

      const result = await verifyModelAttestation(
        targetPath,
        attestationJson,
        activeProfile.trustRootJson,
        catalogRef.current,
      );
      if (!mountedRef.current || attestSeqRef.current !== seq) return;

      setModelAttestationResult(result);
      setVerifyingModel(false);
    },
    [attestationModelPath, modelPath, verifyingModel, attestationJson, activeProfile.trustRootJson],
  );

  const handleCopyDigest = useCallback((key: string, value: string, label: string) => {
    void copyTextToClipboard(value).then((ok) => {
      if (!mountedRef.current || !ok) return;
      setCopiedKey(key);
      setCopyStatusText(catalogRef.current.app.ggufForm.copiedAnnouncement(label));
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = setTimeout(() => {
        if (mountedRef.current) {
          setCopiedKey((current) => (current === key ? null : current));
        }
      }, COPY_RESET_MS);
    });
  }, []);

  const isInspectionStale =
    inspectionResult !== null &&
    (inspecting || (inspectedPath !== null && modelPath.trim() !== inspectedPath));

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

  const { ggufForm, inspectionCard, technicalDetails, reportCard } = catalog.app;

  return (
    <div className="ovb-legacy" data-testid="gguf-workspace">
      {/* Card 1: GGUF File Selection, Native Drag-and-Drop & Path Input */}
      <Card padding="lg" className={`ovb-panel ${inspecting ? 'app-card--busy' : ''}`}>
        <CardHeader className="ovb-panel__header">
          <CardTitle as="h2">{ggufForm.title}</CardTitle>
          <Badge status={nativeAvailable ? 'verified' : 'pending'}>
            {nativeAvailable ? ggufForm.badgeAvailable : ggufForm.badgeUnavailable}
          </Badge>
        </CardHeader>
        <CardContent>
          <p className="ovb-text-muted">{ggufForm.description}</p>

          <form className="app-chamber__form" onSubmit={handleInspectSubmit}>
            <div
              className={`app-gguf-dropzone ${isDragging ? 'app-gguf-dropzone--dragging' : ''}`}
              data-slot="gguf-dropzone"
              data-dragging={isDragging ? 'true' : 'false'}
            >
              <div className="app-gguf-dropzone__icon" aria-hidden="true">
                <Upload size={20} strokeWidth={1.75} />
              </div>
              <div className="app-gguf-dropzone__copy">
                <span className="app-gguf-dropzone__title">
                  {isDragging ? ggufForm.dropzoneActiveTitle : ggufForm.dropzoneTitle}
                </span>
                <span className="app-gguf-dropzone__subtitle">{ggufForm.dropzoneSubtitle}</span>
              </div>
              <Button
                type="button"
                variant="secondary"
                data-testid="btn-gguf-browse"
                disabled={!nativeAvailable || inspecting}
                onClick={() => {
                  void handleBrowseFile();
                }}
              >
                <FolderOpen size={16} strokeWidth={1.75} aria-hidden="true" />
                <span>{ggufForm.chooseFileButton}</span>
              </Button>
            </div>

            {modelPath.trim() !== '' && (
              <div className="app-gguf-selected" data-slot="gguf-selected-file">
                <div className="app-gguf-selected__info">
                  <FileCode2
                    size={16}
                    strokeWidth={1.75}
                    className="app-gguf-selected__icon"
                    aria-hidden="true"
                  />
                  <span className="app-gguf-selected__name">{extractFilename(modelPath)}</span>
                </div>
                {inspectionResult?.kind === 'inspected' &&
                  inspectionResult.inspection.path === modelPath.trim() && (
                    <span className="app-gguf-selected__size">
                      {formatByteCount(inspectionResult.inspection.bytes, locale)}
                    </span>
                  )}
              </div>
            )}

            <div className="app-form__field">
              <label htmlFor="model-path" className="ovb-text-muted">
                {ggufForm.pathLabel}
              </label>
              <input
                id="model-path"
                type="text"
                className="ovb-trust-input"
                value={modelPath}
                placeholder={ggufForm.pathPlaceholder}
                onChange={(event) => setModelPath(event.target.value)}
              />
            </div>

            {pickerError !== null && (
              <p className="ovb-error-banner" role="alert">
                <AlertCircle size={16} strokeWidth={1.75} aria-hidden="true" />
                <span>{pickerError}</span>
              </p>
            )}

            <div className="app-chamber__footer-actions">
              <Button
                type="submit"
                disabled={inspecting || modelPath.trim() === ''}
                aria-busy={inspecting ? 'true' : 'false'}
              >
                {inspecting && <span className="app-spinner" aria-hidden="true" />}
                <span>{ggufForm.submitButton}</span>
              </Button>
              {inspecting && (
                <p className="app__hint" role="status" aria-live="polite">
                  {ggufForm.inspectingHint}
                </p>
              )}
            </div>

            {inspecting && (
              <div
                className="app-progress-bar"
                role="progressbar"
                aria-label={ggufForm.inspectingHint}
              >
                <div className="app-progress-bar__indicator" />
              </div>
            )}
          </form>
        </CardContent>
      </Card>

      {/* Inspection Result Card */}
      {inspectionResult?.kind === 'inspected' && (
        <section
          className={`ovb-card app-result-card ${isInspectionStale ? 'app-result-card--stale' : ''}`}
          data-testid="gguf-inspection-report"
          data-stale={isInspectionStale ? 'true' : undefined}
        >
          <div className="ovb-card__header">
            <h2 className="ovb-card__title">{inspectionCard.reportTitle}</h2>
            <div className="app-result__badges">
              {isInspectionStale && <Badge status="pending">{ggufForm.staleBadge}</Badge>}
              <Badge status={inspectionResult.inspection.header.ok ? 'verified' : 'error'}>
                {inspectionResult.inspection.header.ok
                  ? inspectionCard.headerValidBadge
                  : inspectionCard.headerInvalidBadge}
              </Badge>
            </div>
          </div>

          <p className="ovb-text-muted">
            {inspectionCard.readFromPrefix}{' '}
            <span className="ovb-mono-code">{inspectionResult.inspection.path}</span>
          </p>

          <dl className="app-inspect__facts">
            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">{inspectionCard.facts.digest}</dt>
              <dd className="app-inspect__fact-value">
                <div className="app-inspect__digest-row">
                  <code className="app-inspect__digest-code">
                    {inspectionResult.inspection.digest_hex}
                  </code>
                  <button
                    type="button"
                    className="ovb-btn ovb-btn--compact ovb-btn--secondary"
                    aria-label={ggufForm.copyDigestAriaLabel(inspectionCard.facts.digest)}
                    onClick={() =>
                      handleCopyDigest(
                        'inspect-model-digest',
                        inspectionResult.inspection.digest_hex,
                        inspectionCard.facts.digest,
                      )
                    }
                  >
                    {copiedKey === 'inspect-model-digest' ? (
                      <Check size={14} strokeWidth={2} aria-hidden="true" />
                    ) : (
                      <Copy size={14} strokeWidth={1.75} aria-hidden="true" />
                    )}
                    <span>
                      {copiedKey === 'inspect-model-digest'
                        ? ggufForm.copiedDigestButton
                        : ggufForm.copyDigestButton}
                    </span>
                  </button>
                  <span className="app-copy__status app__sr-only" role="status" aria-live="polite">
                    {copiedKey === 'inspect-model-digest' ? copyStatusText : ''}
                  </span>
                </div>
              </dd>
            </div>

            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">{inspectionCard.facts.bytes}</dt>
              <dd className="app-inspect__fact-value">
                {formatByteCount(inspectionResult.inspection.bytes, locale)}
              </dd>
            </div>

            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">{inspectionCard.facts.magic}</dt>
              <dd className="app-inspect__fact-value">
                {inspectionResult.inspection.header.magic_ok
                  ? inspectionCard.facts.magicValid
                  : inspectionCard.facts.magicInvalid}
              </dd>
            </div>

            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">{inspectionCard.facts.version}</dt>
              <dd className="app-inspect__fact-value">
                {formatLocaleCount(
                  inspectionResult.inspection.header.version,
                  inspectionCard.absentValue,
                  locale,
                )}
              </dd>
            </div>

            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">{inspectionCard.facts.tensors}</dt>
              <dd className="app-inspect__fact-value">
                {formatLocaleCount(
                  inspectionResult.inspection.header.tensor_count,
                  inspectionCard.absentValue,
                  locale,
                )}
              </dd>
            </div>

            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">{inspectionCard.facts.metadataKv}</dt>
              <dd className="app-inspect__fact-value">
                {formatLocaleCount(
                  inspectionResult.inspection.header.metadata_kv_count,
                  inspectionCard.absentValue,
                  locale,
                )}
              </dd>
            </div>
          </dl>

          {inspectionResult.inspection.header.error && (
            <div className="app-tech-details">
              <p className="app-result__cause">
                <strong className="app-result__cause-term">
                  {inspectionCard.headerCauseLabel}
                </strong>{' '}
                {inspectionResult.inspection.header.error}
              </p>
              <button
                type="button"
                className="app-tech-details__trigger"
                aria-expanded={headerDetailsOpen}
                aria-controls={headerDetailsId}
                onClick={() => setHeaderDetailsOpen((open) => !open)}
              >
                {headerDetailsOpen ? (
                  <ChevronDown size={14} strokeWidth={2} aria-hidden="true" />
                ) : (
                  <ChevronRight size={14} strokeWidth={2} aria-hidden="true" />
                )}
                <span>{technicalDetails.toggleLabel}</span>
              </button>
              <div
                id={headerDetailsId}
                className="app-tech-details__panel"
                hidden={!headerDetailsOpen}
              >
                {/* biome-ignore lint/a11y/useSemanticElements: scrollable <pre> keeps region role for axe scrollable-region-focusable */}
                <pre
                  className="app-failure__detail"
                  // biome-ignore lint/a11y/noNoninteractiveTabindex: scrollable <pre> must be keyboard-focusable
                  tabIndex={0}
                  role="region"
                  aria-label={inspectionCard.headerDetailsAriaLabel}
                >
                  {inspectionResult.inspection.header.error}
                </pre>
              </div>
            </div>
          )}
        </section>
      )}

      {inspectionResult?.kind === 'unavailable' && (
        <section className="ovb-card app-result-card" data-testid="gguf-inspection-unavailable">
          <div className="ovb-card__header">
            <h2 className="ovb-card__title">{inspectionCard.unavailableTitle}</h2>
            <Badge status="pending">{ggufForm.badgeUnavailable}</Badge>
          </div>
          <p className="ovb-text-muted">{inspectionCard.unavailableDescription}</p>
        </section>
      )}

      {inspectionResult?.kind === 'failed' &&
        (() => {
          const mapped = mapGgufError(inspectionResult.message, catalog);
          return (
            <section
              className="ovb-card ovb-card--error app-result-card"
              role="alert"
              data-testid="gguf-inspection-failed"
            >
              <div className="ovb-card__header">
                <h2 className="ovb-card__title">{inspectionCard.failedTitle}</h2>
                <Badge status="error">
                  <AlertCircle size={12} strokeWidth={2} aria-hidden="true" />
                  <span>{reportCard.verdicts.error}</span>
                </Badge>
              </div>
              <div className="app-failure__body">
                <p className="app-result__cause">{mapped.summary}</p>
                <p className="app-error-hint">{mapped.hint}</p>
                <div className="app-tech-details">
                  <button
                    type="button"
                    className="app-tech-details__trigger"
                    aria-expanded={inspectDetailsOpen}
                    aria-controls={inspectDetailsId}
                    onClick={() => setInspectDetailsOpen((open) => !open)}
                  >
                    {inspectDetailsOpen ? (
                      <ChevronDown size={14} strokeWidth={2} aria-hidden="true" />
                    ) : (
                      <ChevronRight size={14} strokeWidth={2} aria-hidden="true" />
                    )}
                    <span>{technicalDetails.toggleLabel}</span>
                  </button>
                  <div
                    id={inspectDetailsId}
                    className="app-tech-details__panel"
                    hidden={!inspectDetailsOpen}
                  >
                    {/* biome-ignore lint/a11y/useSemanticElements: scrollable <pre> keeps region role for axe scrollable-region-focusable */}
                    <pre
                      className="app-failure__detail"
                      // biome-ignore lint/a11y/noNoninteractiveTabindex: scrollable <pre> must be keyboard-focusable
                      tabIndex={0}
                      role="region"
                      aria-label={inspectionCard.failedDetailsAriaLabel}
                    >
                      {mapped.rawDetail}
                    </pre>
                  </div>
                </div>
              </div>
            </section>
          );
        })()}

      {/* Card 2: Unified Model + Attestation Verification */}
      <Card padding="lg" className="ovb-panel" data-testid="gguf-attestation-card">
        <CardHeader className="ovb-panel__header">
          <CardTitle as="h2">{ggufForm.attestationSectionTitle}</CardTitle>
        </CardHeader>
        <CardContent>
          <p className="ovb-text-muted">{ggufForm.attestationSectionDescription}</p>

          <form
            className="app-chamber__form"
            data-testid="gguf-attestation-form"
            onSubmit={handleVerifyModelAttestation}
          >
            <div className="app-form__field">
              <label htmlFor="attestation-model-path" className="ovb-text-muted">
                {ggufForm.pathLabel}
              </label>
              <input
                id="attestation-model-path"
                type="text"
                className="ovb-trust-input"
                value={attestationModelPath}
                placeholder={modelPath || ggufForm.pathPlaceholder}
                onChange={(event) => setAttestationModelPath(event.target.value)}
              />
            </div>

            <div className="app-form__field">
              <label htmlFor="gguf-attestation-json" className="ovb-text-muted">
                {catalog.app.attestationForm.attestationLabel}
              </label>
              <Textarea
                id="gguf-attestation-json"
                rows={4}
                value={attestationJson}
                placeholder={catalog.app.attestationForm.attestationPlaceholder}
                onChange={(event) => setAttestationJson(event.target.value)}
              />
            </div>

            <div className="ovb-trust-summary">
              <div className="ovb-trust-summary__info">
                <ShieldCheck
                  size={18}
                  strokeWidth={1.75}
                  className="ovb-trust-summary__icon"
                  aria-hidden="true"
                />
                <div className="ovb-trust-summary__text">
                  <span className="ovb-trust-summary__label">
                    {catalog.trustRoots.summaryBar.label}
                  </span>
                  <span className="ovb-trust-summary__value">{activeProfile.name}</span>
                </div>
              </div>
              <button
                type="button"
                className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                onClick={(event) => onOpenTrustRoots(event.currentTarget)}
              >
                {catalog.trustRoots.summaryBar.manageButton}
              </button>
            </div>

            <div className="app-chamber__footer-actions">
              <Button
                type="submit"
                data-testid="btn-verify-model-attestation"
                disabled={
                  verifyingModel ||
                  (attestationModelPath || modelPath).trim() === '' ||
                  attestationJson.trim() === ''
                }
              >
                {ggufForm.attestationSubmitButton}
              </Button>
              {verifyingModel && (
                <p className="app__hint" role="status" aria-live="polite">
                  {ggufForm.attestationVerifyingHint}
                </p>
              )}
            </div>
          </form>
        </CardContent>
      </Card>

      {/* Model Attestation Result */}
      {modelAttestationResult?.kind === 'verified' && (
        <section
          className="ovb-card app-result-card app-linked"
          data-testid="gguf-attestation-report"
        >
          <div className="ovb-card__header">
            <h2 className="ovb-card__title">{ggufForm.attestationResultTitle}</h2>
            <Badge
              status={
                modelAttestationResult.report.ok
                  ? 'verified'
                  : modelAttestationResult.report.attestation.ok ||
                      modelAttestationResult.report.header.ok
                    ? 'partial'
                    : 'error'
              }
            >
              {modelAttestationResult.report.ok
                ? reportCard.verdicts.verified
                : modelAttestationResult.report.attestation.ok ||
                    modelAttestationResult.report.header.ok
                  ? reportCard.verdicts.partial
                  : reportCard.verdicts.error}
            </Badge>
          </div>

          <dl className="app-inspect__facts">
            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">{ggufForm.attestationHeaderLabel}</dt>
              <dd className="app-inspect__fact-value">
                {modelAttestationResult.report.header.ok
                  ? inspectionCard.headerValidBadge
                  : inspectionCard.headerInvalidBadge}
              </dd>
            </div>

            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">{ggufForm.attestationLinkLabel}</dt>
              <dd className="app-inspect__fact-value">
                {modelAttestationResult.report.payload_is_model
                  ? reportCard.stagePassed
                  : reportCard.stageFailed}
              </dd>
            </div>

            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">{inspectionCard.facts.digest}</dt>
              <dd className="app-inspect__fact-value">
                <div className="app-inspect__digest-row">
                  <code className="app-inspect__digest-code">
                    {modelAttestationResult.report.model_digest_hex}
                  </code>
                  <button
                    type="button"
                    className="ovb-btn ovb-btn--compact ovb-btn--secondary"
                    aria-label={ggufForm.copyDigestAriaLabel(inspectionCard.facts.digest)}
                    onClick={() =>
                      handleCopyDigest(
                        'attest-model-digest',
                        modelAttestationResult.report.model_digest_hex,
                        inspectionCard.facts.digest,
                      )
                    }
                  >
                    {copiedKey === 'attest-model-digest' ? (
                      <Check size={14} strokeWidth={2} aria-hidden="true" />
                    ) : (
                      <Copy size={14} strokeWidth={1.75} aria-hidden="true" />
                    )}
                    <span>
                      {copiedKey === 'attest-model-digest'
                        ? ggufForm.copiedDigestButton
                        : ggufForm.copyDigestButton}
                    </span>
                  </button>
                  <span className="app-copy__status app__sr-only" role="status" aria-live="polite">
                    {copiedKey === 'attest-model-digest' ? copyStatusText : ''}
                  </span>
                </div>
              </dd>
            </div>

            {modelAttestationResult.report.declared_payload_digest_hex && (
              <div className="app-inspect__fact">
                <dt className="app-inspect__fact-term">
                  {ggufForm.attestationDeclaredDigestLabel}
                </dt>
                <dd className="app-inspect__fact-value">
                  <div className="app-inspect__digest-row">
                    <code className="app-inspect__digest-code">
                      {modelAttestationResult.report.declared_payload_digest_hex}
                    </code>
                    <button
                      type="button"
                      className="ovb-btn ovb-btn--compact ovb-btn--secondary"
                      aria-label={ggufForm.copyDigestAriaLabel(
                        ggufForm.attestationDeclaredDigestLabel,
                      )}
                      onClick={() =>
                        handleCopyDigest(
                          'attest-declared-digest',
                          modelAttestationResult.report.declared_payload_digest_hex ?? '',
                          ggufForm.attestationDeclaredDigestLabel,
                        )
                      }
                    >
                      {copiedKey === 'attest-declared-digest' ? (
                        <Check size={14} strokeWidth={2} aria-hidden="true" />
                      ) : (
                        <Copy size={14} strokeWidth={1.75} aria-hidden="true" />
                      )}
                      <span>
                        {copiedKey === 'attest-declared-digest'
                          ? ggufForm.copiedDigestButton
                          : ggufForm.copyDigestButton}
                      </span>
                    </button>
                    <span
                      className="app-copy__status app__sr-only"
                      role="status"
                      aria-live="polite"
                    >
                      {copiedKey === 'attest-declared-digest' ? copyStatusText : ''}
                    </span>
                  </div>
                </dd>
              </div>
            )}
          </dl>

          <div className="app-linked__stages">
            <h3 className="ovb-card__eyebrow">{ggufForm.attestationPipelineLabel}</h3>
            <ol className="ovb-phases">
              {legacyStages.map((stage) => {
                const passed = modelAttestationResult.report.attestation[stage.key];
                return (
                  <li key={stage.key} className="ovb-phase">
                    <div className="ovb-phase__row">
                      <span className="ovb-phase__label">{stage.label}</span>
                      <Badge status={passed ? 'verified' : 'error'}>
                        {passed ? reportCard.stagePassed : reportCard.stageFailed}
                      </Badge>
                    </div>
                  </li>
                );
              })}
            </ol>
          </div>

          {modelAttestationResult.report.error && (
            <p className="ovb-phase__error">{modelAttestationResult.report.error}</p>
          )}
        </section>
      )}

      {modelAttestationResult?.kind === 'failed' && (
        <section
          className="ovb-card ovb-card--error app-result-card"
          role="alert"
          data-testid="gguf-attestation-failed"
        >
          <h2 className="ovb-card__title">{ggufForm.attestationFailedTitle}</h2>
          <p className="ovb-text-muted">{modelAttestationResult.message}</p>
        </section>
      )}

      {modelAttestationResult?.kind === 'unavailable' && (
        <section className="ovb-card app-result-card" data-testid="gguf-attestation-unavailable">
          <h2 className="ovb-card__title">{ggufForm.attestationUnavailableTitle}</h2>
          <p className="ovb-text-muted">{inspectionCard.unavailableDescription}</p>
        </section>
      )}
    </div>
  );
}
