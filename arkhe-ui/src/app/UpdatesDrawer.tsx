import { Badge, Button, useLocale } from '@arkhe/ui';
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Download,
  RefreshCw,
  RotateCcw,
  X,
} from 'lucide-react';
import { type RefObject, useEffect, useId, useRef, useState } from 'react';

import { mapUpdateError } from './error-mapper';
import { formatByteCount, formatPublishedAt } from './formatters';
import type { UpdateDownloadProgress, UpdateInfo } from './updater-adapter';
import type { AppUpdaterController } from './useAppUpdater';

export interface UpdatesDrawerProps {
  open: boolean;
  updater: AppUpdaterController;
  onClose: () => void;
  returnFocusRef: RefObject<HTMLElement | null>;
}

const FOCUSABLE_SELECTOR = [
  'button:not([disabled])',
  'input:not([disabled])',
  'textarea:not([disabled])',
  'select:not([disabled])',
  'a[href]',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) => !el.hasAttribute('aria-hidden') && el.tabIndex !== -1,
  );
}

interface TechnicalDetailsProps {
  toggleLabel: string;
  ariaLabel: string;
  rawDetail: string;
  open: boolean;
  onToggle: () => void;
  testIdPrefix: string;
}

function DrawerTechnicalDetails({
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

interface DrawerReleaseFactsProps {
  update: UpdateInfo;
}

function DrawerReleaseFacts({ update }: DrawerReleaseFactsProps) {
  const { locale, catalog } = useLocale();
  const { facts } = catalog.app.updateResultCard;
  const { releaseNotesLabel } = catalog.app.updatesDrawer;
  const publishedAtText = formatPublishedAt(update.publishedAt, facts.notDeclared, locale);

  return (
    <>
      <dl className="ovb-updates-facts" data-testid="updates-drawer-release-facts">
        <div className="ovb-updates-facts__block">
          <dt className="ovb-updates-facts__label">{facts.assetName}</dt>
          <dd className="ovb-updates-facts__value" data-testid="updates-drawer-asset-name">
            {update.assetName}
          </dd>
        </div>
        <div className="ovb-updates-facts__row">
          <dt className="ovb-updates-facts__label">{facts.assetKind}</dt>
          <dd className="ovb-updates-facts__value" data-testid="updates-drawer-asset-kind">
            {update.assetKind}
          </dd>
        </div>
        <div className="ovb-updates-facts__row">
          <dt className="ovb-updates-facts__label">{facts.publishedAt}</dt>
          <dd className="ovb-updates-facts__value" data-testid="updates-drawer-published-at">
            {publishedAtText}
          </dd>
        </div>
        <div className="ovb-updates-facts__row">
          <dt className="ovb-updates-facts__label">{facts.currentVersion}</dt>
          <dd className="ovb-updates-facts__value" data-testid="updates-drawer-current-version">
            {update.currentVersion}
          </dd>
        </div>
        <div className="ovb-updates-facts__row">
          <dt className="ovb-updates-facts__label">{facts.publishedVersion}</dt>
          <dd className="ovb-updates-facts__value" data-testid="updates-drawer-published-version">
            {update.version}
          </dd>
        </div>
      </dl>

      {update.notes !== null && update.notes.trim() !== '' && (
        <div className="ovb-updates-notes" data-testid="updates-drawer-release-notes">
          <span className="ovb-updates-facts__label">{releaseNotesLabel}</span>
          <p className="ovb-updates-notes__text">{update.notes}</p>
        </div>
      )}
    </>
  );
}

/**
 * Accessible right-hand slide-over drawer for checking, installing, and
 * relaunching desktop updates without unmounting the underlying `.ovb` or
 * legacy JSON verification workspace.
 */
export function UpdatesDrawer({ open, updater, onClose, returnFocusRef }: UpdatesDrawerProps) {
  const { locale, catalog } = useLocale();
  const drawerRef = useRef<HTMLDivElement | null>(null);
  const closeButtonRef = useRef<HTMLButtonElement | null>(null);
  const wasOpenRef = useRef(false);

  const titleId = useId();
  const subtitleId = useId();
  const startupSwitchId = useId();

  const [checkDetailsOpen, setCheckDetailsOpen] = useState(false);
  const [installDetailsOpen, setInstallDetailsOpen] = useState(false);

  // Focus close button on open and restore focus to trigger button on close.
  useEffect(() => {
    if (open) {
      wasOpenRef.current = true;
      closeButtonRef.current?.focus();
    } else if (wasOpenRef.current) {
      wasOpenRef.current = false;
      setCheckDetailsOpen(false);
      setInstallDetailsOpen(false);
      returnFocusRef.current?.focus();
    }
  }, [open, returnFocusRef]);

  // Escape dismissal and Tab/Shift+Tab focus trap while open.
  useEffect(() => {
    if (!open) return;

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
        return;
      }

      if (event.key !== 'Tab') return;
      const container = drawerRef.current;
      if (!container) return;

      const focusable = getFocusableElements(container);
      if (focusable.length === 0) {
        event.preventDefault();
        return;
      }

      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      const active = document.activeElement as HTMLElement | null;

      if (event.shiftKey) {
        if (!active || active === first || !container.contains(active)) {
          event.preventDefault();
          last.focus();
        }
      } else if (!active || active === last || !container.contains(active)) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [open, onClose]);

  if (!open) return null;

  const { updatesCard, updateResultCard, updatesDrawer, technicalDetails } = catalog.app;
  const {
    runtimeAvailable,
    currentVersion,
    checkOnStartup,
    setCheckOnStartup,
    isChecking,
    isInstalling,
    effectiveResult,
    installState,
    relaunchState,
    checkNow,
    requestInstall,
    cancelConfirmInstall,
    confirmInstall,
    cancelInstall,
    restartNow,
  } = updater;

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
        <div className="ovb-updates-drawer__footer" data-testid="updates-drawer-footer">
          <div className="ovb-updates-drawer__footer-actions">
            <Button
              type="button"
              variant="primary"
              data-testid="updates-drawer-install-btn"
              disabled={isChecking}
              onClick={requestInstall}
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
        <div
          className="ovb-updates-drawer__footer"
          data-testid="updates-drawer-install-confirmation"
        >
          <p className="ovb-updates-drawer__confirm-text" role="status" aria-live="polite">
            {updateResultCard.confirmInstallNotice(update.version)}
          </p>
          <div className="ovb-updates-drawer__footer-actions">
            <Button
              type="button"
              variant="primary"
              data-testid="updates-drawer-confirm-install-btn"
              onClick={() => {
                setInstallDetailsOpen(false);
                void confirmInstall(update);
              }}
            >
              {updateResultCard.confirmInstallButton}
            </Button>
            <Button
              type="button"
              variant="secondary"
              data-testid="updates-drawer-cancel-confirm-btn"
              onClick={cancelConfirmInstall}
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
        <div
          className="ovb-updates-drawer__footer"
          role="status"
          aria-live="polite"
          data-testid="updates-drawer-install-progress"
        >
          <div className="app-update__progress-header">
            <span className="app-update__progress-label">{renderProgressPhaseLabel(progress)}</span>
            {statsText !== '' && (
              <span
                className="ovb-updates-drawer__progress-stats"
                data-testid="updates-drawer-progress-stats"
              >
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
          <div className="ovb-updates-drawer__footer-actions ovb-updates-drawer__footer-actions--end">
            <Button
              type="button"
              variant="secondary"
              data-testid="updates-drawer-cancel-install-btn"
              onClick={cancelInstall}
            >
              {updateResultCard.cancelInstallButton}
            </Button>
          </div>
        </div>
      );
    }

    if (installState.kind === 'installed') {
      const isRelaunching = relaunchState.kind === 'relaunching';
      return (
        <div className="ovb-updates-drawer__footer" data-testid="updates-drawer-installed-footer">
          <div
            className="app-update__notice app-update__notice--installed"
            role="status"
            aria-live="polite"
            data-testid="updates-drawer-installed-notice"
          >
            <span className="app-update__progress-label">
              {updateResultCard.installedRestartNotice(installState.version)}
            </span>
          </div>

          {relaunchState.kind === 'failed' && (
            <p
              className="ovb-drawer__banner ovb-drawer__banner--error"
              role="alert"
              data-testid="updates-drawer-restart-error"
            >
              <AlertCircle size={15} strokeWidth={1.75} aria-hidden="true" />
              <span>{updateResultCard.restartFailedNotice}</span>
            </p>
          )}

          <div className="ovb-updates-drawer__footer-actions">
            <Button
              type="button"
              variant="primary"
              data-testid="updates-drawer-restart-btn"
              disabled={isRelaunching}
              onClick={() => {
                void restartNow();
              }}
            >
              <RotateCcw
                size={15}
                strokeWidth={1.75}
                className={isRelaunching ? 'app-spinner' : undefined}
                aria-hidden="true"
              />
              <span>
                {isRelaunching
                  ? updateResultCard.restartingLabel
                  : updateResultCard.restartNowButton}
              </span>
            </Button>
          </div>
        </div>
      );
    }

    if (installState.kind === 'unavailable') {
      return (
        <div
          className="ovb-updates-drawer__footer"
          data-testid="updates-drawer-install-unavailable"
        >
          <p className="ovb-text-muted" role="status" aria-live="polite">
            {updateResultCard.installUnavailable}
          </p>
        </div>
      );
    }

    const mappedInstallError = mapUpdateError(installState.message, catalog);
    return (
      <div className="ovb-updates-drawer__footer">
        <div className="app-update__error" role="alert" data-testid="updates-drawer-install-error">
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
              data-testid="updates-drawer-retry-install-btn"
              onClick={() => {
                setInstallDetailsOpen(false);
                void confirmInstall(update);
              }}
            >
              <RotateCcw size={15} strokeWidth={1.75} aria-hidden="true" />
              <span>{updateResultCard.retryButton}</span>
            </Button>
          </div>
          <DrawerTechnicalDetails
            toggleLabel={technicalDetails.toggleLabel}
            ariaLabel={updateResultCard.installFailedDetailsAriaLabel}
            rawDetail={mappedInstallError.rawDetail}
            open={installDetailsOpen}
            onToggle={() => setInstallDetailsOpen((prev) => !prev)}
            testIdPrefix="drawer-install-error"
          />
        </div>
      </div>
    );
  };

  return (
    <div className="ovb-drawer-layer" data-testid="updates-drawer-layer">
      <button
        type="button"
        className="ovb-drawer-backdrop"
        aria-label={updatesDrawer.closeAriaLabel}
        data-testid="updates-drawer-backdrop"
        tabIndex={-1}
        onClick={onClose}
      />

      <div
        ref={drawerRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={subtitleId}
        className="ovb-drawer ovb-updates-drawer"
        data-testid="updates-drawer"
      >
        <div className="ovb-drawer__header">
          <div className="ovb-drawer__titles">
            <h2 id={titleId} className="ovb-drawer__title">
              {updatesCard.title}
            </h2>
            <p
              id={subtitleId}
              className="ovb-drawer__subtitle ovb-mono-code"
              data-testid="updates-drawer-subtitle"
            >
              {runtimeAvailable
                ? updatesDrawer.subtitleDesktop(currentVersion)
                : updatesDrawer.subtitleBrowser(currentVersion)}
            </p>
          </div>
          <button
            ref={closeButtonRef}
            type="button"
            className="ovb-drawer__close"
            aria-label={updatesDrawer.closeAriaLabel}
            data-testid="updates-drawer-close"
            onClick={onClose}
          >
            <X size={20} strokeWidth={1.75} aria-hidden="true" />
          </button>
        </div>

        <div className="ovb-drawer__body">
          {/* Startup toggle & manual check control bar */}
          <div
            className={`ovb-updates-control-bar ${isChecking ? 'app-card--busy' : ''}`}
            aria-busy={isChecking || undefined}
            data-testid="updates-drawer-control-bar"
          >
            <div className="ovb-updates-control-bar__toggle">
              <button
                id={startupSwitchId}
                type="button"
                role="switch"
                aria-checked={checkOnStartup}
                className={`ovb-switch ${checkOnStartup ? 'ovb-switch--checked' : ''}`}
                data-testid="updates-startup-toggle"
                onClick={() => setCheckOnStartup(!checkOnStartup)}
              >
                <span className="ovb-switch__thumb" aria-hidden="true" />
              </button>
              <label htmlFor={startupSwitchId} className="ovb-updates-control-bar__label">
                {updatesDrawer.checkOnStartupLabel}
              </label>
            </div>
            <button
              type="button"
              className="ovb-btn ovb-btn--secondary ovb-btn--compact ovb-updates-control-bar__btn"
              data-testid="updates-drawer-check-btn"
              disabled={isChecking || isInstalling}
              onClick={() => {
                setCheckDetailsOpen(false);
                void checkNow();
              }}
            >
              <RefreshCw
                size={14}
                strokeWidth={1.75}
                className={isChecking ? 'app-spinner' : undefined}
                aria-hidden="true"
              />
              <span>{updatesDrawer.checkNowButton}</span>
            </button>
            {isChecking && (
              <div className="app-progress-bar" aria-hidden="true">
                <div className="app-progress-bar__indicator" />
              </div>
            )}
          </div>

          {isChecking && (
            <p
              className="ovb-text-muted"
              role="status"
              aria-live="polite"
              data-testid="updates-drawer-checking-hint"
            >
              {updatesCard.checkingHint}
            </p>
          )}

          {/* Idle state on desktop before first check */}
          {effectiveResult === null && !isChecking && (
            <section className="ovb-updates-card" data-testid="updates-drawer-idle">
              <div className="ovb-updates-card__header">
                <h3 className="ovb-updates-card__title">{updatesDrawer.idleTitle}</h3>
                <Badge status="verified" data-testid="updates-drawer-runtime-badge">
                  {updatesCard.badgeAvailable}
                </Badge>
              </div>
              <p className="ovb-text-muted">{updatesDrawer.idleDescription}</p>
            </section>
          )}

          {/* State 1: Available */}
          {effectiveResult !== null && effectiveResult.kind === 'available' && (
            <section
              className={`ovb-updates-card ${isChecking ? 'app-result-card--stale' : ''}`}
              data-testid="updates-drawer-result-available"
            >
              <div className="ovb-updates-card__header">
                <h3 className="ovb-updates-card__title">{updateResultCard.availableTitle}</h3>
                <div className="app-result__badges">
                  <span
                    className="ovb-pill ovb-pill--brand ovb-mono-code"
                    data-testid="updates-drawer-version-badge"
                  >
                    {updateResultCard.availableBadge(effectiveResult.update.version)}
                  </span>
                  {installState.kind === 'installed' && (
                    <Badge status="verified" data-testid="updates-drawer-installed-badge">
                      <CheckCircle2 size={12} strokeWidth={2} aria-hidden="true" />
                      <span>{updateResultCard.installedBadge}</span>
                    </Badge>
                  )}
                </div>
              </div>

              <DrawerReleaseFacts update={effectiveResult.update} />
            </section>
          )}

          {/* State 2: Current */}
          {effectiveResult !== null && effectiveResult.kind === 'current' && (
            <section
              className={`ovb-updates-card ${isChecking ? 'app-result-card--stale' : ''}`}
              data-testid="updates-drawer-result-current"
            >
              <div className="ovb-updates-card__header">
                <h3 className="ovb-updates-card__title">{updateResultCard.currentTitle}</h3>
                <Badge status="verified" data-testid="updates-drawer-current-badge">
                  {updateResultCard.currentBadge}
                </Badge>
              </div>
              <p className="ovb-text-muted">
                {updateResultCard.currentSummary(
                  effectiveResult.update.currentVersion,
                  effectiveResult.update.version,
                )}
              </p>
              <DrawerReleaseFacts update={effectiveResult.update} />
            </section>
          )}

          {/* State 3: No release */}
          {effectiveResult !== null && effectiveResult.kind === 'no-release' && (
            <section
              className={`ovb-updates-card ${isChecking ? 'app-result-card--stale' : ''}`}
              data-testid="updates-drawer-result-no-release"
            >
              <div className="ovb-updates-card__header">
                <h3 className="ovb-updates-card__title">{updateResultCard.noReleaseTitle}</h3>
                <Badge status="partial" data-testid="updates-drawer-no-release-badge">
                  {updateResultCard.noReleaseBadge}
                </Badge>
              </div>
              <p className="ovb-text-muted">{updateResultCard.noReleaseDescription}</p>
            </section>
          )}

          {/* State 4: Unavailable (browser runtime) */}
          {effectiveResult !== null && effectiveResult.kind === 'unavailable' && (
            <section
              className={`ovb-updates-card ${isChecking ? 'app-result-card--stale' : ''}`}
              data-testid="updates-drawer-result-unavailable"
            >
              <div className="ovb-updates-card__header">
                <h3 className="ovb-updates-card__title">{updateResultCard.unavailableTitle}</h3>
                <Badge status="pending" data-testid="updates-drawer-unavailable-badge">
                  {updateResultCard.unavailableBadge}
                </Badge>
              </div>
              <p className="ovb-text-muted">{updateResultCard.unavailableDescription}</p>
            </section>
          )}

          {/* State 5: Failed */}
          {effectiveResult !== null &&
            effectiveResult.kind === 'failed' &&
            (() => {
              const mappedError = mapUpdateError(effectiveResult.message, catalog);
              return (
                <section
                  className="ovb-updates-card ovb-updates-card--error"
                  role="alert"
                  data-testid="updates-drawer-result-failed"
                >
                  <div className="ovb-updates-card__header">
                    <h3 className="ovb-updates-card__title">{updateResultCard.failedTitle}</h3>
                    <Badge status="error" data-testid="updates-drawer-failed-badge">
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
                        data-testid="updates-drawer-retry-check-btn"
                        disabled={isChecking || isInstalling}
                        onClick={() => {
                          setCheckDetailsOpen(false);
                          void checkNow();
                        }}
                      >
                        <RotateCcw size={15} strokeWidth={1.75} aria-hidden="true" />
                        <span>{updateResultCard.retryButton}</span>
                      </Button>
                    </div>

                    <DrawerTechnicalDetails
                      toggleLabel={technicalDetails.toggleLabel}
                      ariaLabel={updateResultCard.failedDetailsAriaLabel}
                      rawDetail={mappedError.rawDetail}
                      open={checkDetailsOpen}
                      onToggle={() => setCheckDetailsOpen((prev) => !prev)}
                      testIdPrefix="drawer-check-error"
                    />
                  </div>
                </section>
              );
            })()}
        </div>

        {/* Sticky bottom action/progress footer when an update is available */}
        {effectiveResult !== null &&
          effectiveResult.kind === 'available' &&
          renderAvailableFooter(effectiveResult.update)}
      </div>
    </div>
  );
}
