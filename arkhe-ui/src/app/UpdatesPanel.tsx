import { Badge, Button, TechnicalDetails, useLocale } from '@arkhe/ui';
import { AlertCircle, CheckCircle2, Download, RefreshCw, RotateCcw } from 'lucide-react';
import { useCallback, useState } from 'react';

import { mapUpdateError } from './error-mapper';
import { formatByteCount, formatPublishedAt } from './formatters';
import {
  type UpdatesSessionContextValue,
  useOptionalUpdatesSession,
  useUpdatesSessionController,
} from './UpdatesSessionProvider';
import type { UpdateCheck, UpdateDownloadProgress, UpdateInfo } from './updater-adapter';
import { TroubleshootingLink } from './verification/shared-ui';

interface ReleaseFactsProps {
  update: UpdateInfo;
  highlightPublishedVersion?: boolean;
}

function ReleaseFacts({ update, highlightPublishedVersion = false }: ReleaseFactsProps) {
  const { locale, catalog } = useLocale();
  const { facts, notesLabel } = catalog.app.updateResultCard;
  const publishedAtText = formatPublishedAt(update.publishedAt, facts.notDeclared, locale);

  return (
    <>
      <dl className="ovb-meta-list" data-testid="update-release-facts">
        <div className="ovb-meta-list__row">
          <dt className="ovb-text-muted">{facts.currentVersion}</dt>
          <dd className="ovb-mono-code" data-testid="update-fact-current-version">
            {update.currentVersion}
          </dd>
        </div>
        <div className="ovb-meta-list__row">
          <dt className="ovb-text-muted">{facts.publishedVersion}</dt>
          <dd
            className={`ovb-mono-code ${highlightPublishedVersion ? 'app-update__version-highlight' : ''}`}
            data-testid="update-fact-published-version"
          >
            {update.version}
          </dd>
        </div>
        <div className="ovb-meta-list__row">
          <dt className="ovb-text-muted">{facts.assetName}</dt>
          <dd className="ovb-mono-code" data-testid="update-fact-asset-name">
            {update.assetName}
          </dd>
        </div>
        <div className="ovb-meta-list__row">
          <dt className="ovb-text-muted">{facts.assetKind}</dt>
          <dd className="ovb-mono-code" data-testid="update-fact-asset-kind">
            {update.assetKind}
          </dd>
        </div>
        <div className="ovb-meta-list__row">
          <dt className="ovb-text-muted">{facts.publishedAt}</dt>
          <dd className="ovb-mono-code" data-testid="update-fact-published-at">
            {publishedAtText}
          </dd>
        </div>
      </dl>

      {update.notes !== null && update.notes.trim() !== '' && (
        <div className="app-update__notes" data-testid="update-release-notes">
          <div className="app-update__notes-box">
            <span className="app-update__notes-label">{notesLabel}</span>
            <p className="app-update__notes-text">{update.notes}</p>
          </div>
        </div>
      )}
    </>
  );
}

export interface UpdatesPanelProps {
  /** Sessão opcional injetada pelo shell; usa `useOptionalUpdatesSession()` por padrão. */
  session?: UpdatesSessionContextValue;
}

/**
 * Painel dedicado de atualizações do aplicativo desktop.
 *
 * Mantém a postura offline-first do Arkhe: nenhuma consulta de rede é
 * disparada ao montar o componente. Quando montado dentro de
 * `UpdatesSessionProvider`, o ciclo de vida assíncrono sobrevive às trocas
 * de aba; fora do provedor, usa um controlador local isolado.
 */
export function UpdatesPanel({ session: explicitSession }: UpdatesPanelProps = {}) {
  const contextSession = useOptionalUpdatesSession();
  const resolvedSession = explicitSession ?? contextSession;
  if (resolvedSession !== null) {
    return <UpdatesPanelView session={resolvedSession} />;
  }
  return <StandaloneUpdatesPanel />;
}

function StandaloneUpdatesPanel() {
  const session = useUpdatesSessionController();
  return <UpdatesPanelView session={session} />;
}

function UpdatesPanelView({ session }: { session: UpdatesSessionContextValue }) {
  const { locale, catalog } = useLocale();
  const {
    runtimeAvailable,
    isChecking,
    checkResult,
    installState,
    relaunchState,
    checkForUpdates,
    beginInstallConfirmation,
    cancelInstallConfirmation,
    runInstall,
    relaunch,
  } = session;

  const [checkDetailsOpen, setCheckDetailsOpen] = useState(false);
  const [installDetailsOpen, setInstallDetailsOpen] = useState(false);

  const isInstalling = installState.kind === 'installing';

  const handleCheckForUpdates = useCallback(async () => {
    if (isInstalling) return;
    setCheckDetailsOpen(false);
    setInstallDetailsOpen(false);
    await checkForUpdates();
  }, [isInstalling, checkForUpdates]);

  const handleRunInstall = useCallback(
    async (update: UpdateInfo) => {
      setInstallDetailsOpen(false);
      await runInstall(update);
    },
    [runInstall],
  );

  const handleRelaunch = useCallback(async () => {
    await relaunch();
  }, [relaunch]);

  const { updatesCard, updateResultCard, technicalDetails } = catalog.app;

  // Em navegador (sem runtime Tauri), exibe imediatamente o estado indisponível.
  const effectiveResult: UpdateCheck | null =
    checkResult ?? (!runtimeAvailable ? { kind: 'unavailable' } : null);

  const checkStatusHint = isChecking
    ? updatesCard.checkingHint
    : isInstalling
      ? updatesCard.installingHint
      : '';

  const renderProgressStats = (progress: UpdateDownloadProgress | null): string => {
    if (!progress) return '';
    if (progress.total !== null && progress.total > 0) {
      const percent = Math.min(100, Math.round((progress.downloaded / progress.total) * 100));
      return `${formatByteCount(progress.downloaded, locale)} / ${formatByteCount(progress.total, locale)} (${percent}%)`;
    }
    if (progress.downloaded > 0) {
      return formatByteCount(progress.downloaded, locale);
    }
    return '';
  };

  const renderProgressPhaseLabel = (progress: UpdateDownloadProgress | null): string => {
    if (!progress || progress.phase === 'started') {
      return updateResultCard.startingDownloadLabel;
    }
    if (progress.phase === 'finished') {
      return updateResultCard.finalizingInstallLabel;
    }
    return updateResultCard.downloadingLabel;
  };

  const renderAvailableFooter = (update: UpdateInfo) => {
    if (installState.kind === 'idle') {
      return (
        <div className="app-update__footer">
          <div className="app-update__actions">
            <Button
              type="button"
              variant="primary"
              data-testid="btn-start-install"
              disabled={isChecking}
              onClick={beginInstallConfirmation}
            >
              <Download size={16} strokeWidth={1.75} aria-hidden="true" />
              <span>{updateResultCard.installButton}</span>
            </Button>
          </div>
        </div>
      );
    }

    if (installState.kind === 'confirming') {
      return (
        <div className="app-update__footer" data-testid="update-install-confirmation">
          <div className="app-update__notice" role="status" aria-live="polite">
            <p className="ovb-text-muted">
              {updateResultCard.confirmInstallNotice(update.version)}
            </p>
          </div>
          <div className="app-update__actions">
            <Button
              type="button"
              variant="primary"
              data-testid="btn-confirm-install"
              onClick={() => {
                void handleRunInstall(update);
              }}
            >
              {updateResultCard.confirmInstallButton}
            </Button>
            <Button
              type="button"
              variant="secondary"
              data-testid="btn-cancel-install"
              onClick={cancelInstallConfirmation}
            >
              {updateResultCard.cancelInstallButton}
            </Button>
          </div>
        </div>
      );
    }

    if (installState.kind === 'installing') {
      const { progress } = installState;
      const isDeterminate = progress !== null && progress.total !== null && progress.total > 0;
      const statsText = renderProgressStats(progress);

      return (
        <div className="app-update__footer">
          <div
            className="app-update__progress-section"
            role="status"
            aria-live="polite"
            data-testid="update-install-progress"
          >
            <div className="app-update__progress-header">
              <span className="app-update__progress-label">
                {renderProgressPhaseLabel(progress)}
              </span>
              {statsText !== '' && (
                <span className="app-update__progress-stats" data-testid="update-progress-stats">
                  {statsText}
                </span>
              )}
            </div>
            {isDeterminate ? (
              <progress
                className="app-update__progress"
                aria-label={updateResultCard.progressAriaLabel}
                value={Math.min(progress.downloaded, progress.total as number)}
                max={progress.total as number}
              />
            ) : (
              <progress
                className="app-update__progress"
                aria-label={updateResultCard.progressAriaLabel}
              />
            )}
          </div>
        </div>
      );
    }

    if (installState.kind === 'installed') {
      const isRestarting = relaunchState === 'restarting';
      return (
        <div className="app-update__footer">
          <div
            className="app-update__notice app-update__notice--installed"
            role="status"
            aria-live="polite"
            data-testid="update-installed-notice"
          >
            <span className="app-update__progress-label">
              {updateResultCard.installedRestartNotice(installState.version)}
            </span>
            <div className="app-update__actions app-update__actions--inline">
              <Button
                type="button"
                variant="primary"
                data-testid="btn-restart-now"
                disabled={isRestarting}
                aria-busy={isRestarting ? 'true' : undefined}
                onClick={() => {
                  void handleRelaunch();
                }}
              >
                <RotateCcw
                  size={15}
                  strokeWidth={1.75}
                  className={isRestarting ? 'app-spinner' : undefined}
                  aria-hidden="true"
                />
                <span>
                  {isRestarting
                    ? updateResultCard.restartingLabel
                    : updateResultCard.restartNowButton}
                </span>
              </Button>
            </div>
          </div>
          {relaunchState === 'failed' && (
            <div
              className="app-update__notice app-update__notice--restart-fallback"
              role="alert"
              data-testid="update-restart-failed-notice"
            >
              <p className="ovb-text-muted">{updateResultCard.restartFailedNotice}</p>
            </div>
          )}
        </div>
      );
    }

    if (installState.kind === 'unavailable') {
      return (
        <div className="app-update__footer">
          <div className="app-update__notice" role="status" aria-live="polite">
            <p className="ovb-text-muted">{updateResultCard.installUnavailable}</p>
          </div>
        </div>
      );
    }

    const mappedInstallError = mapUpdateError(installState.message, catalog);
    return (
      <div className="app-update__footer">
        <div className="app-update__error" role="alert" data-testid="update-install-error">
          <p className="app-result__cause">
            <strong className="app-result__cause-term">
              {updateResultCard.installFailedTitle}
            </strong>
          </p>
          <p className="app-result__cause">{mappedInstallError.summary}</p>
          <p className="app-error-hint">{mappedInstallError.hint}</p>
          <div className="app-update__actions">
            <Button
              type="button"
              variant="secondary"
              data-testid="btn-retry-install"
              onClick={() => {
                void handleRunInstall(update);
              }}
            >
              <RotateCcw size={15} strokeWidth={1.75} aria-hidden="true" />
              <span>{updateResultCard.retryButton}</span>
            </Button>
          </div>
          <div className="ovb-error-meta">
            {mappedInstallError.docsUrl && (
              <TroubleshootingLink
                href={mappedInstallError.docsUrl}
                testId="install-error-docs-link"
              />
            )}
            <TechnicalDetails
              toggleLabel={technicalDetails.toggleLabel}
              ariaLabel={updateResultCard.installFailedDetailsAriaLabel}
              detail={mappedInstallError.rawDetail}
              open={installDetailsOpen}
              onToggle={() => setInstallDetailsOpen((prev) => !prev)}
              testIdPrefix="install-error"
            />
          </div>
        </div>
      </div>
    );
  };

  return (
    <div className="app-updates" data-testid="updates-panel">
      {/* Cartão de controle de verificação de atualizações */}
      <section
        className={`ovb-card ${isChecking ? 'app-card--busy' : ''}`}
        aria-busy={isChecking || undefined}
        data-testid="updates-control-card"
      >
        <div className="ovb-card__header">
          <h2 className="ovb-card__title">{updatesCard.title}</h2>
          <Badge
            status={runtimeAvailable ? 'verified' : 'pending'}
            data-testid="updates-runtime-badge"
          >
            {runtimeAvailable ? updatesCard.badgeAvailable : updatesCard.badgeUnavailable}
          </Badge>
        </div>

        <p className="ovb-text-muted">{updatesCard.description}</p>

        {!runtimeAvailable && (
          <p
            className="app__capability-note"
            role="note"
            data-testid="updates-desktop-required-note"
          >
            {updatesCard.desktopRequiredNote}
          </p>
        )}

        <div className="app-update__actions">
          <Button
            type="button"
            variant="primary"
            data-testid="btn-check-updates"
            aria-busy={isChecking ? 'true' : 'false'}
            disabled={isChecking || isInstalling}
            onClick={() => {
              void handleCheckForUpdates();
            }}
          >
            <RefreshCw
              size={16}
              strokeWidth={1.75}
              className={isChecking ? 'app-spinner' : undefined}
              aria-hidden="true"
            />
            <span>{updatesCard.checkButton}</span>
          </Button>
          <p
            className="app__hint"
            role="status"
            aria-live="polite"
            data-testid="updates-status-hint"
          >
            {checkStatusHint}
          </p>
        </div>

        {isChecking && (
          <div
            className="app-progress-bar"
            role="progressbar"
            aria-label={updatesCard.checkingHint}
          >
            <div className="app-progress-bar__indicator" />
          </div>
        )}
      </section>

      {/* Cartão de resultado distinto para cada variante de UpdateCheck */}
      {effectiveResult !== null && effectiveResult.kind === 'available' && (
        <section
          className={`ovb-card app-result-card ${isChecking ? 'app-result-card--stale' : ''}`}
          data-stale={isChecking ? 'true' : undefined}
          data-testid="update-result-available"
        >
          <div className="ovb-card__header">
            <h2 className="ovb-card__title">{updateResultCard.availableTitle}</h2>
            <div className="app-result__badges">
              {isChecking && <Badge status="pending">{updatesCard.staleBadge}</Badge>}
              <span
                className="ovb-pill ovb-pill--brand"
                data-testid="update-available-version-badge"
              >
                {updateResultCard.availableBadge(effectiveResult.update.version)}
              </span>
              {installState.kind === 'installed' && (
                <Badge status="verified" data-testid="update-installed-badge">
                  <CheckCircle2 size={12} strokeWidth={2} aria-hidden="true" />
                  <span>{updateResultCard.installedBadge}</span>
                </Badge>
              )}
            </div>
          </div>

          <p className="ovb-text-muted">
            {updateResultCard.availableSummary(
              effectiveResult.update.currentVersion,
              effectiveResult.update.version,
            )}
          </p>

          <ReleaseFacts update={effectiveResult.update} highlightPublishedVersion />

          {renderAvailableFooter(effectiveResult.update)}
        </section>
      )}

      {effectiveResult !== null && effectiveResult.kind === 'current' && (
        <section
          className={`ovb-card app-result-card ${isChecking ? 'app-result-card--stale' : ''}`}
          data-stale={isChecking ? 'true' : undefined}
          data-testid="update-result-current"
        >
          <div className="ovb-card__header">
            <h2 className="ovb-card__title">{updateResultCard.currentTitle}</h2>
            <Badge status="verified" data-testid="update-current-badge">
              {updateResultCard.currentBadge}
            </Badge>
          </div>

          <p className="ovb-text-muted">
            {updateResultCard.currentSummary(
              effectiveResult.update.currentVersion,
              effectiveResult.update.version,
            )}
          </p>

          <ReleaseFacts update={effectiveResult.update} />
        </section>
      )}

      {effectiveResult !== null && effectiveResult.kind === 'no-release' && (
        <section
          className={`ovb-card app-result-card ${isChecking ? 'app-result-card--stale' : ''}`}
          data-stale={isChecking ? 'true' : undefined}
          data-testid="update-result-no-release"
        >
          <div className="ovb-card__header">
            <h2 className="ovb-card__title">{updateResultCard.noReleaseTitle}</h2>
            <Badge status="partial" data-testid="update-no-release-badge">
              {updateResultCard.noReleaseBadge}
            </Badge>
          </div>
          <p className="ovb-text-muted">{updateResultCard.noReleaseDescription}</p>
        </section>
      )}

      {effectiveResult !== null && effectiveResult.kind === 'unavailable' && (
        <section
          className={`ovb-card app-result-card ${isChecking ? 'app-result-card--stale' : ''}`}
          data-stale={isChecking ? 'true' : undefined}
          data-testid="update-result-unavailable"
        >
          <div className="ovb-card__header">
            <h2 className="ovb-card__title">{updateResultCard.unavailableTitle}</h2>
            <Badge status="pending" data-testid="update-unavailable-badge">
              {updateResultCard.unavailableBadge}
            </Badge>
          </div>
          <p className="ovb-text-muted">{updateResultCard.unavailableDescription}</p>
        </section>
      )}

      {effectiveResult !== null &&
        effectiveResult.kind === 'failed' &&
        (() => {
          const mappedError = mapUpdateError(effectiveResult.message, catalog);
          return (
            <section
              className="ovb-card ovb-card--error app-result-card"
              role="alert"
              data-testid="update-result-failed"
            >
              <div className="ovb-card__header">
                <h2 className="ovb-card__title">{updateResultCard.failedTitle}</h2>
                <Badge status="error" data-testid="update-failed-badge">
                  <AlertCircle size={12} strokeWidth={2} aria-hidden="true" />
                  <span>{updateResultCard.failedBadge}</span>
                </Badge>
              </div>

              <div className="app-failure__body">
                <p className="app-result__cause">{mappedError.summary}</p>
                <p className="app-error-hint">{mappedError.hint}</p>

                <div className="app-update__actions">
                  <Button
                    type="button"
                    variant="secondary"
                    data-testid="btn-retry-check-updates"
                    disabled={isChecking || isInstalling}
                    onClick={() => {
                      void handleCheckForUpdates();
                    }}
                  >
                    <RotateCcw size={15} strokeWidth={1.75} aria-hidden="true" />
                    <span>{updateResultCard.retryButton}</span>
                  </Button>
                </div>

                <div className="ovb-error-meta">
                  {mappedError.docsUrl && (
                    <TroubleshootingLink
                      href={mappedError.docsUrl}
                      testId="check-error-docs-link"
                    />
                  )}
                  <TechnicalDetails
                    toggleLabel={technicalDetails.toggleLabel}
                    ariaLabel={updateResultCard.failedDetailsAriaLabel}
                    detail={mappedError.rawDetail}
                    open={checkDetailsOpen}
                    onToggle={() => setCheckDetailsOpen((prev) => !prev)}
                    testIdPrefix="check-error"
                  />
                </div>
              </div>
            </section>
          );
        })()}
    </div>
  );
}
