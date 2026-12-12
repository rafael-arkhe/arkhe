import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  Input,
  useLocale,
} from '@arkhe/ui';
import {
  AlertCircle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  FileCheck2,
  FolderOpen,
  Upload,
} from 'lucide-react';
import { type FormEvent, useCallback, useEffect, useId, useRef, useState } from 'react';

import { mapGgufError } from './error-mapper';
import { formatByteCount, formatLocaleCount } from './formatters';
import type {
  GgufAttestationReport,
  InspectionResult,
  ModelAttestationResult,
} from './gguf-adapter';
import { copyTextToClipboard } from './ovb-report-export';

const COPY_FEEDBACK_MS = 1600;

function basenameFromPath(filePath: string): string {
  const trimmed = filePath.trim();
  if (trimmed === '') return '';
  const parts = trimmed.split(/[\\/]/);
  return parts[parts.length - 1] ?? trimmed;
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

interface CopyDigestButtonProps {
  value: string;
  label: string;
  copyLabel: string;
  copiedLabel: string;
  copyAriaLabel: string;
  copiedAnnouncement: string;
}

function CopyDigestButton({
  value,
  copyLabel,
  copiedLabel,
  copyAriaLabel,
  copiedAnnouncement,
}: CopyDigestButtonProps) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        clearTimeout(timerRef.current);
      }
    };
  }, []);

  const handleCopy = useCallback(() => {
    void copyTextToClipboard(value).then((ok) => {
      if (!ok) return;
      setCopied(true);
      if (timerRef.current !== null) {
        clearTimeout(timerRef.current);
      }
      timerRef.current = setTimeout(() => {
        setCopied(false);
      }, COPY_FEEDBACK_MS);
    });
  }, [value]);

  return (
    <span className="app-copy">
      <button
        type="button"
        className="app-copy__btn"
        aria-label={copyAriaLabel}
        onClick={handleCopy}
      >
        {copied ? (
          <Check size={14} strokeWidth={2} aria-hidden="true" />
        ) : (
          <Copy size={14} strokeWidth={1.75} aria-hidden="true" />
        )}
        <span>{copied ? copiedLabel : copyLabel}</span>
      </button>
      <span className="app-copy__status app__sr-only" role="status" aria-live="polite">
        {copied ? copiedAnnouncement : ''}
      </span>
    </span>
  );
}

interface TechnicalDetailsProps {
  toggleLabel: string;
  ariaLabel: string;
  rawDetail: string;
  testIdPrefix: string;
}

function TechnicalDetails({
  toggleLabel,
  ariaLabel,
  rawDetail,
  testIdPrefix,
}: TechnicalDetailsProps) {
  const [open, setOpen] = useState(false);
  const panelId = useId();
  return (
    <div className="app-tech-details" data-testid={`${testIdPrefix}-details`}>
      <button
        type="button"
        className="app-tech-details__trigger"
        aria-expanded={open}
        aria-controls={panelId}
        data-testid={`${testIdPrefix}-details-toggle`}
        onClick={() => setOpen((prev) => !prev)}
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

export interface GgufPanelProps {
  nativeAvailable: boolean;
  modelPath: string;
  onModelPathChange: (nextPath: string) => void;
  inspecting: boolean;
  picking: boolean;
  pickError: string | null;
  ggufDragging: boolean;
  inspection: InspectionResult | null;
  inspectedPath: string | null;
  onInspectSubmit: (event: FormEvent<HTMLFormElement>) => void;
  onPickModelFile: () => void;
  attestationJson: string;
  trustRootJson: string;
  verifyingModel: boolean;
  modelAttestation: ModelAttestationResult | null;
  onVerifyModelAttestation: () => void;
}

export function GgufPanel({
  nativeAvailable,
  modelPath,
  onModelPathChange,
  inspecting,
  picking,
  pickError,
  ggufDragging,
  inspection,
  inspectedPath,
  onInspectSubmit,
  onPickModelFile,
  attestationJson,
  trustRootJson,
  verifyingModel,
  modelAttestation,
  onVerifyModelAttestation,
}: GgufPanelProps) {
  const { locale, catalog } = useLocale();
  const { ggufForm, inspectionCard, technicalDetails, reportCard } = catalog.app;
  const selectedFileName = basenameFromPath(modelPath);
  const isInspectionStale =
    inspection !== null &&
    (inspecting || (inspectedPath !== null && modelPath.trim() !== inspectedPath));

  const formatBytesWithExact = (bytes: number): string =>
    `${formatByteCount(bytes, locale)} (${formatLocaleCount(bytes, locale)} bytes)`;

  const renderModelAttestationReport = (report: GgufAttestationReport) => {
    const verdictKey = report.ok
      ? 'verified'
      : report.header.ok || report.attestation.ok
        ? 'partial'
        : 'error';
    const verdictStatus = report.ok ? 'verified' : verdictKey === 'partial' ? 'partial' : 'error';
    const stages = [
      { key: 'sha256', label: reportCard.stages.sha256, passed: report.attestation.sha256 },
      {
        key: 'signature',
        label: reportCard.stages.signature,
        passed: report.attestation.signature,
      },
      {
        key: 'inclusion',
        label: reportCard.stages.inclusion,
        passed: report.attestation.inclusion,
      },
      { key: 'quorum', label: reportCard.stages.quorum, passed: report.attestation.quorum },
    ] as const;

    return (
      <Card
        padding="lg"
        className="ovb-panel app-result-card"
        data-testid="model-attestation-report"
      >
        <CardHeader className="ovb-panel__header ovb-panel__header--bordered">
          <CardTitle as="h2">{ggufForm.verifyModelReportTitle}</CardTitle>
          <Badge status={verdictStatus}>{reportCard.verdicts[verdictKey]}</Badge>
        </CardHeader>
        <CardContent className="ovb-panel__stack">
          <dl className="app-inspect__facts">
            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">{ggufForm.headerCheckLabel}</dt>
              <dd className="app-inspect__fact-value">
                <Badge status={report.header.ok ? 'verified' : 'error'}>
                  {report.header.ok
                    ? inspectionCard.headerValidBadge
                    : inspectionCard.headerInvalidBadge}
                </Badge>
              </dd>
            </div>

            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">{ggufForm.linkCheckLabel}</dt>
              <dd className="app-inspect__fact-value">
                <Badge status={report.link?.ok ? 'verified' : 'error'}>
                  {report.link?.ok ? reportCard.stagePassed : reportCard.stageFailed}
                </Badge>
              </dd>
            </div>

            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">{inspectionCard.facts.digest}</dt>
              <dd className="app-inspect__fact-value app-inspect__digest-row">
                <code className="app-inspect__digest-code">{report.model_digest_hex}</code>
                <CopyDigestButton
                  value={report.model_digest_hex}
                  label={inspectionCard.facts.digest}
                  copyLabel={inspectionCard.copyButton}
                  copiedLabel={inspectionCard.copiedButton}
                  copyAriaLabel={inspectionCard.copyDigestAriaLabel(inspectionCard.facts.digest)}
                  copiedAnnouncement={inspectionCard.copiedAnnouncement(
                    inspectionCard.facts.digest,
                  )}
                />
              </dd>
            </div>

            {report.declared_payload_digest_hex !== null && (
              <div className="app-inspect__fact">
                <dt className="app-inspect__fact-term">{ggufForm.declaredDigestLabel}</dt>
                <dd className="app-inspect__fact-value app-inspect__digest-row">
                  <code className="app-inspect__digest-code">
                    {report.declared_payload_digest_hex}
                  </code>
                  <CopyDigestButton
                    value={report.declared_payload_digest_hex}
                    label={ggufForm.declaredDigestLabel}
                    copyLabel={inspectionCard.copyButton}
                    copiedLabel={inspectionCard.copiedButton}
                    copyAriaLabel={inspectionCard.copyDigestAriaLabel(ggufForm.declaredDigestLabel)}
                    copiedAnnouncement={inspectionCard.copiedAnnouncement(
                      ggufForm.declaredDigestLabel,
                    )}
                  />
                </dd>
              </div>
            )}

            <div className="app-inspect__fact">
              <dt className="app-inspect__fact-term">{ggufForm.attestationPipelineLabel}</dt>
              <dd className="app-inspect__fact-value">
                <ol className="ovb-phases">
                  {stages.map((stage) => (
                    <li key={stage.key} className="ovb-phase">
                      <div className="ovb-phase__row">
                        <span className="ovb-phase__label">{stage.label}</span>
                        <Badge status={stage.passed ? 'verified' : 'error'}>
                          {stage.passed ? reportCard.stagePassed : reportCard.stageFailed}
                        </Badge>
                      </div>
                    </li>
                  ))}
                </ol>
              </dd>
            </div>
          </dl>

          {report.error !== null && (
            <p className="app-result__cause">
              <strong className="app-result__cause-term">{reportCard.causeLabel}</strong>{' '}
              {report.error}
            </p>
          )}
        </CardContent>
      </Card>
    );
  };

  return (
    <div className="app-gguf" data-testid="gguf-panel">
      <header className="app__view-header app__view-header--row">
        <div className="app__view-header-copy">
          <h1 className="app__title">{catalog.app.workflows.gguf.title}</h1>
          <p className="app__lede">{catalog.app.workflows.gguf.lede}</p>
        </div>
        <Badge status={nativeAvailable ? 'verified' : 'pending'} data-testid="gguf-runtime-badge">
          {nativeAvailable ? ggufForm.badgeAvailable : ggufForm.badgeUnavailable}
        </Badge>
      </header>

      {!nativeAvailable ? (
        <>
          <p className="app__capability-note" role="note" data-testid="gguf-desktop-required-note">
            {ggufForm.desktopRequiredNote}
          </p>
          <Card padding="lg" className="ovb-panel" data-testid="gguf-unavailable-card">
            <CardHeader className="ovb-panel__header">
              <CardTitle as="h2">{inspectionCard.unavailableTitle}</CardTitle>
              <Badge status="pending">{ggufForm.badgeUnavailable}</Badge>
            </CardHeader>
            <CardContent>
              <p className="ovb-text-muted">{inspectionCard.unavailableDescription}</p>
            </CardContent>
          </Card>
        </>
      ) : (
        <>
          {/* Input Card matching Stitch mockup */}
          <Card
            padding="lg"
            className={`ovb-panel ${inspecting ? 'app-card--busy' : ''}`}
            data-testid="gguf-input-card"
          >
            <CardHeader className="ovb-panel__header">
              <CardTitle as="h2">{ggufForm.title}</CardTitle>
              <span className="ovb-mono-muted">SHA-256 + Header v3</span>
            </CardHeader>
            <CardContent className="ovb-panel__stack">
              <form
                className="app-chamber__form"
                onSubmit={onInspectSubmit}
                aria-busy={inspecting || picking}
              >
                <div className="app-form__field">
                  <label htmlFor="model-path" className="app-form__label">
                    {ggufForm.pathLabel}
                  </label>
                  <div className="app-gguf__input-row">
                    <Input
                      id="model-path"
                      name="model-path"
                      className="ovb-mono-code"
                      value={modelPath}
                      onChange={(event) => onModelPathChange(event.target.value)}
                      placeholder={ggufForm.pathPlaceholder}
                      autoComplete="off"
                      spellCheck={false}
                      data-testid="gguf-path-input"
                    />
                    <Button
                      type="button"
                      variant="secondary"
                      data-testid="btn-gguf-select-file"
                      onClick={onPickModelFile}
                      disabled={picking || inspecting}
                    >
                      <FolderOpen size={15} strokeWidth={1.75} aria-hidden="true" />
                      <span>{ggufForm.selectFileButton}</span>
                    </Button>
                    <Button
                      type="submit"
                      variant="primary"
                      data-testid="btn-gguf-inspect"
                      aria-busy={inspecting}
                      disabled={inspecting || modelPath.trim() === ''}
                    >
                      {inspecting && <Spinner />}
                      <span>{ggufForm.submitButton}</span>
                    </Button>
                  </div>
                </div>

                {/* Drag-and-drop strip */}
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
                      {ggufDragging ? ggufForm.dropzoneTitleDragging : ggufForm.dropzoneTitle}
                    </p>
                    <p className="app-gguf-dropzone__subtitle">{ggufForm.dropzoneSubtitle}</p>
                  </div>
                </div>

                {selectedFileName !== '' && (
                  <div className="app-gguf-selected" data-slot="gguf-selected-file">
                    <FileCheck2
                      size={16}
                      strokeWidth={1.75}
                      className="app-gguf-selected__icon"
                      aria-hidden="true"
                    />
                    <div className="app-gguf-selected__info">
                      <span className="app-gguf-selected__name">{selectedFileName}</span>
                      <span className="app-gguf-selected__size">{modelPath}</span>
                    </div>
                  </div>
                )}

                {pickError !== null && (
                  <p className="app-form__error" role="alert" data-testid="gguf-pick-error">
                    <AlertCircle size={15} strokeWidth={1.75} aria-hidden="true" />
                    <span>{pickError}</span>
                  </p>
                )}

                {inspecting && (
                  <>
                    <p className="app__hint" role="status" aria-live="polite">
                      {ggufForm.inspectingHint}
                    </p>
                    <div
                      className="app-progress-bar"
                      role="progressbar"
                      aria-label={ggufForm.inspectingHint}
                    >
                      <div className="app-progress-bar__indicator" />
                    </div>
                  </>
                )}
              </form>
            </CardContent>
          </Card>

          {/* Inspection Result Card */}
          {inspection !== null && inspection.kind === 'inspected' && (
            <Card
              padding="lg"
              className={`ovb-panel app-result-card ${isInspectionStale ? 'app-result-card--stale' : ''}`}
              data-stale={isInspectionStale ? 'true' : undefined}
              data-testid="gguf-inspection-result"
            >
              <CardHeader className="ovb-panel__header ovb-panel__header--bordered">
                <CardTitle as="h2">{inspectionCard.reportTitle}</CardTitle>
                <div className="app-result__badges">
                  {isInspectionStale && (
                    <Badge status="pending" data-testid="gguf-stale-badge">
                      {inspectionCard.staleBadge}
                    </Badge>
                  )}
                  <Badge
                    status={inspection.inspection.header.ok ? 'verified' : 'error'}
                    data-testid="gguf-header-status-badge"
                  >
                    {inspection.inspection.header.ok ? (
                      <CheckCircle2 size={12} strokeWidth={2} aria-hidden="true" />
                    ) : (
                      <AlertCircle size={12} strokeWidth={2} aria-hidden="true" />
                    )}
                    <span>
                      {inspection.inspection.header.ok
                        ? inspectionCard.headerValidBadge
                        : inspectionCard.headerInvalidBadge}
                    </span>
                  </Badge>
                </div>
              </CardHeader>
              <CardContent className="ovb-panel__stack">
                <dl className="app-inspect__facts">
                  <div className="app-inspect__fact">
                    <dt className="app-inspect__fact-term">{inspectionCard.facts.digest}</dt>
                    <dd className="app-inspect__fact-value app-inspect__digest-row">
                      <code className="app-inspect__digest-code" data-testid="gguf-digest-value">
                        {inspection.inspection.digest_hex}
                      </code>
                      <CopyDigestButton
                        value={inspection.inspection.digest_hex}
                        label={inspectionCard.facts.digest}
                        copyLabel={inspectionCard.copyButton}
                        copiedLabel={inspectionCard.copiedButton}
                        copyAriaLabel={inspectionCard.copyDigestAriaLabel(
                          inspectionCard.facts.digest,
                        )}
                        copiedAnnouncement={inspectionCard.copiedAnnouncement(
                          inspectionCard.facts.digest,
                        )}
                      />
                    </dd>
                  </div>

                  <div className="app-inspect__fact">
                    <dt className="app-inspect__fact-term">{inspectionCard.facts.bytes}</dt>
                    <dd className="app-inspect__fact-value" data-testid="gguf-bytes-value">
                      {formatBytesWithExact(inspection.inspection.bytes)}
                    </dd>
                  </div>

                  <div className="app-inspect__fact">
                    <dt className="app-inspect__fact-term">{inspectionCard.facts.magic}</dt>
                    <dd
                      className={`app-inspect__fact-value ${
                        inspection.inspection.header.magic_ok
                          ? 'app-inspect__fact-value--ok'
                          : 'app-inspect__fact-value--error'
                      }`}
                      data-testid="gguf-magic-value"
                    >
                      {inspection.inspection.header.magic_ok
                        ? inspectionCard.facts.magicValid
                        : inspectionCard.facts.magicInvalid}
                    </dd>
                  </div>

                  <div className="app-inspect__fact">
                    <dt className="app-inspect__fact-term">{inspectionCard.facts.version}</dt>
                    <dd className="app-inspect__fact-value" data-testid="gguf-version-value">
                      {inspection.inspection.header.version !== null
                        ? `v${inspection.inspection.header.version}`
                        : inspectionCard.absentValue}
                    </dd>
                  </div>

                  <div className="app-inspect__fact">
                    <dt className="app-inspect__fact-term">{inspectionCard.facts.tensors}</dt>
                    <dd className="app-inspect__fact-value" data-testid="gguf-tensors-value">
                      {inspection.inspection.header.tensor_count !== null
                        ? formatLocaleCount(inspection.inspection.header.tensor_count, locale)
                        : inspectionCard.absentValue}
                    </dd>
                  </div>

                  <div className="app-inspect__fact">
                    <dt className="app-inspect__fact-term">{inspectionCard.facts.metadataKv}</dt>
                    <dd className="app-inspect__fact-value" data-testid="gguf-kv-value">
                      {inspection.inspection.header.metadata_kv_count !== null
                        ? formatLocaleCount(inspection.inspection.header.metadata_kv_count, locale)
                        : inspectionCard.absentValue}
                    </dd>
                  </div>
                </dl>

                {!inspection.inspection.header.ok &&
                  inspection.inspection.header.error !== null && (
                    <div className="app-failure__body">
                      <p className="app-result__cause">
                        <strong className="app-result__cause-term">
                          {inspectionCard.headerCauseLabel}
                        </strong>{' '}
                        {inspection.inspection.header.error}
                      </p>
                      <TechnicalDetails
                        toggleLabel={technicalDetails.toggleLabel}
                        ariaLabel={inspectionCard.headerDetailsAriaLabel}
                        rawDetail={inspection.inspection.header.error}
                        testIdPrefix="gguf-header-error"
                      />
                    </div>
                  )}

                <div className="app-inspect__footer">
                  <div className="app-inspect__actions">
                    <Button
                      type="button"
                      variant="secondary"
                      data-testid="btn-verify-model-attestation"
                      disabled={
                        verifyingModel ||
                        attestationJson.trim() === '' ||
                        trustRootJson.trim() === ''
                      }
                      onClick={onVerifyModelAttestation}
                    >
                      {verifyingModel && <Spinner />}
                      <span>{ggufForm.verifyModelButton}</span>
                    </Button>
                  </div>
                </div>
              </CardContent>
            </Card>
          )}

          {inspection !== null && inspection.kind === 'unavailable' && (
            <Card padding="lg" className="ovb-panel" data-testid="gguf-result-unavailable">
              <CardHeader className="ovb-panel__header">
                <CardTitle as="h2">{inspectionCard.unavailableTitle}</CardTitle>
                <Badge status="pending">{ggufForm.badgeUnavailable}</Badge>
              </CardHeader>
              <CardContent>
                <p className="ovb-text-muted">{inspectionCard.unavailableDescription}</p>
              </CardContent>
            </Card>
          )}

          {inspection !== null &&
            inspection.kind === 'failed' &&
            (() => {
              const mapped = mapGgufError(inspection.message, catalog);
              return (
                <Card
                  padding="lg"
                  className="ovb-panel ovb-panel--error"
                  role="alert"
                  data-testid="gguf-result-failed"
                >
                  <CardHeader className="ovb-panel__header">
                    <CardTitle as="h2">{inspectionCard.failedTitle}</CardTitle>
                  </CardHeader>
                  <CardContent className="app-failure__body">
                    <p className="app-result__cause">{mapped.summary}</p>
                    <p className="app-error-hint">{mapped.hint}</p>
                    <TechnicalDetails
                      toggleLabel={technicalDetails.toggleLabel}
                      ariaLabel={inspectionCard.failedDetailsAriaLabel}
                      rawDetail={mapped.rawDetail}
                      testIdPrefix="gguf-error"
                    />
                  </CardContent>
                </Card>
              );
            })()}

          {/* Model + Attestation Verification Result */}
          {modelAttestation !== null &&
            modelAttestation.kind === 'verified' &&
            renderModelAttestationReport(modelAttestation.report)}

          {modelAttestation !== null && modelAttestation.kind === 'failed' && (
            <Card
              padding="lg"
              className="ovb-panel ovb-panel--error"
              role="alert"
              data-testid="model-attestation-failed"
            >
              <CardHeader className="ovb-panel__header">
                <CardTitle as="h2">{ggufForm.verifyModelFailedTitle}</CardTitle>
              </CardHeader>
              <CardContent className="app-failure__body">
                <p className="app-result__cause">{modelAttestation.message}</p>
              </CardContent>
            </Card>
          )}

          {modelAttestation !== null && modelAttestation.kind === 'unavailable' && (
            <Card padding="lg" className="ovb-panel" data-testid="model-attestation-unavailable">
              <CardHeader className="ovb-panel__header">
                <CardTitle as="h2">{ggufForm.verifyModelUnavailableTitle}</CardTitle>
              </CardHeader>
              <CardContent>
                <p className="ovb-text-muted">{ggufForm.verifyModelUnavailableDescription}</p>
              </CardContent>
            </Card>
          )}
        </>
      )}
    </div>
  );
}
