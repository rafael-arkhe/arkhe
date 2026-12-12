import { LocaleProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import { PT_PT } from '../i18n/pt-PT';
import type { MessageCatalog } from '../i18n/types';
import { formatByteCount, formatPublishedAt } from './formatters';
import type {
  CheckForUpdateOptions,
  UpdateCheck,
  UpdateDownloadProgress,
  UpdateInfo,
  UpdateInstallResult,
} from './updater-adapter';
import type { VerifyApi } from './verify-adapter';

const mocks = vi.hoisted(() => ({
  updaterRuntimeAvailable: vi.fn<() => boolean>(),
  checkForUpdate: vi.fn<(options?: CheckForUpdateOptions) => Promise<UpdateCheck>>(),
  installUpdate:
    vi.fn<
      (
        info: UpdateInfo,
        onProgress?: (progress: UpdateDownloadProgress) => void,
        catalog?: MessageCatalog,
      ) => Promise<UpdateInstallResult>
    >(),
  loadVerify: vi.fn<() => Promise<VerifyApi>>(),
}));

vi.mock('./updater-adapter', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./updater-adapter')>();
  return {
    ...actual,
    updaterRuntimeAvailable: () => mocks.updaterRuntimeAvailable(),
    checkForUpdate: (options?: CheckForUpdateOptions) => mocks.checkForUpdate(options),
    installUpdate: (
      info: UpdateInfo,
      onProgress?: (progress: UpdateDownloadProgress) => void,
      catalog?: MessageCatalog,
    ) => mocks.installUpdate(info, onProgress, catalog),
  };
});

vi.mock('./verify-adapter', () => ({
  loadVerify: () => mocks.loadVerify(),
}));

import { App } from './App';
import { UpdatesPanel } from './UpdatesPanel';

const SAMPLE_UPDATE: UpdateInfo = {
  currentVersion: '0.2.3',
  version: '0.3.0',
  assetName: 'arkhe-desktop-0.3.0-linux-x86_64.AppImage',
  assetKind: 'appimage',
  notes: 'Improved offline bundle verification speed and relay timeout diagnostics.',
  publishedAt: '2026-12-10T14:30:00Z',
  updateAvailable: true,
};

const CURRENT_UPDATE: UpdateInfo = {
  ...SAMPLE_UPDATE,
  version: '0.2.3',
  notes: null,
  updateAvailable: false,
};

const RELAY_ERROR =
  'hashtree resolver: Failed to get events from configured relays: wss://relay.damus.io: recv message response timeout';

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
  });
}

describe('App Updates navigation mode & UpdatesPanel', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
    mocks.updaterRuntimeAvailable.mockReturnValue(true);
    mocks.loadVerify.mockReturnValue(new Promise<VerifyApi>(() => {}));
  });

  afterEach(() => {
    cleanupAll();
  });

  it('opens Updates slide-over drawer from topbar trigger, traps focus, restores focus on Escape, and makes zero auto network calls', () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <App />
      </LocaleProvider>,
    );

    const updatesTrigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="updates-topbar-trigger"]',
    );
    expect(updatesTrigger).not.toBeNull();
    expect(updatesTrigger?.textContent).toContain(EN.app.workflows.updates.navLabel);
    expect(updatesTrigger?.getAttribute('aria-expanded')).toBe('false');
    expect(container.querySelector('[data-testid="updates-drawer"]')).toBeNull();
    expect(mocks.checkForUpdate).not.toHaveBeenCalled();

    click(updatesTrigger as HTMLButtonElement);

    expect(updatesTrigger?.getAttribute('aria-expanded')).toBe('true');
    const drawer = container.querySelector<HTMLElement>('[data-testid="updates-drawer"]');
    expect(drawer).not.toBeNull();
    expect(drawer?.getAttribute('role')).toBe('dialog');
    expect(drawer?.getAttribute('aria-modal')).toBe('true');
    expect(container.querySelector('[data-testid="updates-panel"]')).not.toBeNull();
    expect(mocks.checkForUpdate).not.toHaveBeenCalled();

    // Focus trap cycles Tab/Shift+Tab inside the drawer
    const closeBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="updates-drawer-close"]',
    );
    const checkBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-check-updates"]',
    );
    expect(closeBtn).not.toBeNull();
    expect(checkBtn).not.toBeNull();

    act(() => {
      checkBtn?.focus();
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', bubbles: true }));
    });
    expect(document.activeElement).toBe(closeBtn);

    act(() => {
      closeBtn?.focus();
      document.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true }),
      );
    });
    expect(document.activeElement).toBe(checkBtn);

    // Escape closes drawer and restores focus to trigger
    act(() => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(container.querySelector('[data-testid="updates-drawer"]')).toBeNull();
    expect(updatesTrigger?.getAttribute('aria-expanded')).toBe('false');
    expect(document.activeElement).toBe(updatesTrigger);
  });

  it('hides the Updates topbar trigger in browser runtime and enforces mutual exclusion with Trust Roots drawer', () => {
    mocks.updaterRuntimeAvailable.mockReturnValue(false);
    const browserRender = render(
      <LocaleProvider defaultLocale="en">
        <App />
      </LocaleProvider>,
    );
    expect(
      browserRender.container.querySelector('[data-testid="updates-topbar-trigger"]'),
    ).toBeNull();
    expect(
      browserRender.container.querySelector('[data-testid="trust-root-topbar-trigger"]'),
    ).not.toBeNull();
    cleanupAll();

    mocks.updaterRuntimeAvailable.mockReturnValue(true);
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <App />
      </LocaleProvider>,
    );
    const trustTrigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-topbar-trigger"]',
    );
    const updatesTrigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="updates-topbar-trigger"]',
    );
    expect(trustTrigger).not.toBeNull();
    expect(updatesTrigger).not.toBeNull();

    click(trustTrigger as HTMLButtonElement);
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="updates-drawer"]')).toBeNull();

    click(updatesTrigger as HTMLButtonElement);
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
    expect(container.querySelector('[data-testid="updates-drawer"]')).not.toBeNull();

    click(trustTrigger as HTMLButtonElement);
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="updates-drawer"]')).toBeNull();
  });

  it('shows desktop-required state immediately in browser runtime and never invokes Tauri IPC', async () => {
    mocks.updaterRuntimeAvailable.mockReturnValue(false);

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <UpdatesPanel />
      </LocaleProvider>,
    );

    expect(container.querySelector('[data-testid="updates-runtime-badge"]')?.textContent).toBe(
      EN.app.updatesCard.badgeUnavailable,
    );
    expect(
      container.querySelector('[data-testid="updates-desktop-required-note"]')?.textContent,
    ).toBe(EN.app.updatesCard.desktopRequiredNote);
    expect(container.querySelector('[data-testid="update-result-unavailable"]')).not.toBeNull();
    expect(mocks.checkForUpdate).not.toHaveBeenCalled();

    const checkBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-check-updates"]',
    );
    expect(checkBtn).not.toBeNull();
    click(checkBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(mocks.checkForUpdate).not.toHaveBeenCalled();
    expect(container.querySelector('[data-testid="update-result-unavailable"]')).not.toBeNull();
  });

  it('shows loading state during check and aborts stale check on unmount', async () => {
    const deferred = createDeferred<UpdateCheck>();
    let receivedSignal: AbortSignal | undefined;
    mocks.checkForUpdate.mockImplementation((options) => {
      receivedSignal = options?.signal;
      return deferred.promise;
    });

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <UpdatesPanel />
      </LocaleProvider>,
    );

    const checkBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-check-updates"]',
    );
    click(checkBtn as HTMLButtonElement);

    expect(mocks.checkForUpdate).toHaveBeenCalledTimes(1);
    expect(checkBtn?.disabled).toBe(true);
    expect(
      container.querySelector('[data-testid="updates-control-card"]')?.getAttribute('aria-busy'),
    ).toBe('true');
    expect(container.querySelector('[data-testid="updates-status-hint"]')?.textContent).toBe(
      EN.app.updatesCard.checkingHint,
    );
    expect(receivedSignal?.aborted).toBe(false);

    // Unmount while check is in-flight
    cleanupAll();
    expect(receivedSignal?.aborted).toBe(true);

    // Late resolution must not throw
    deferred.resolve({ kind: 'available', update: SAMPLE_UPDATE });
    await flushMicrotasks();
  });

  it('renders distinct cards and metadata for available, current, no-release, and unavailable variants', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <UpdatesPanel />
      </LocaleProvider>,
    );
    const checkBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-check-updates"]',
    );

    // 1. available
    mocks.checkForUpdate.mockResolvedValueOnce({ kind: 'available', update: SAMPLE_UPDATE });
    click(checkBtn as HTMLButtonElement);
    await flushMicrotasks();

    const availableCard = container.querySelector('[data-testid="update-result-available"]');
    expect(availableCard).not.toBeNull();
    expect(availableCard?.textContent).toContain(EN.app.updateResultCard.availableTitle);
    expect(
      container.querySelector('[data-testid="update-available-version-badge"]')?.textContent,
    ).toBe(EN.app.updateResultCard.availableBadge('0.3.0'));
    expect(
      container.querySelector('[data-testid="update-fact-current-version"]')?.textContent,
    ).toBe('0.2.3');
    expect(
      container.querySelector('[data-testid="update-fact-published-version"]')?.textContent,
    ).toBe('0.3.0');
    expect(container.querySelector('[data-testid="update-fact-asset-name"]')?.textContent).toBe(
      SAMPLE_UPDATE.assetName,
    );
    expect(container.querySelector('[data-testid="update-fact-asset-kind"]')?.textContent).toBe(
      SAMPLE_UPDATE.assetKind,
    );
    expect(container.querySelector('[data-testid="update-fact-published-at"]')?.textContent).toBe(
      formatPublishedAt(SAMPLE_UPDATE.publishedAt, EN.app.updateResultCard.facts.notDeclared, 'en'),
    );
    expect(container.querySelector('[data-testid="update-release-notes"]')?.textContent).toContain(
      SAMPLE_UPDATE.notes as string,
    );

    // 2. current
    mocks.checkForUpdate.mockResolvedValueOnce({ kind: 'current', update: CURRENT_UPDATE });
    click(checkBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="update-result-current"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="update-current-badge"]')?.textContent).toBe(
      EN.app.updateResultCard.currentBadge,
    );
    expect(container.querySelector('[data-testid="btn-start-install"]')).toBeNull();

    // 3. no-release
    mocks.checkForUpdate.mockResolvedValueOnce({ kind: 'no-release' });
    click(checkBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="update-result-no-release"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="update-no-release-badge"]')?.textContent).toBe(
      EN.app.updateResultCard.noReleaseBadge,
    );

    // 4. unavailable
    mocks.checkForUpdate.mockResolvedValueOnce({ kind: 'unavailable' });
    click(checkBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="update-result-unavailable"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="update-unavailable-badge"]')?.textContent).toBe(
      EN.app.updateResultCard.unavailableBadge,
    );
  });

  it('renders mapped error summary, hint, retry button, and collapsible technical details for failed checks', async () => {
    mocks.checkForUpdate
      .mockResolvedValueOnce({ kind: 'failed', message: RELAY_ERROR })
      .mockResolvedValueOnce({ kind: 'no-release' });

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <UpdatesPanel />
      </LocaleProvider>,
    );

    const checkBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-check-updates"]',
    );
    click(checkBtn as HTMLButtonElement);
    await flushMicrotasks();

    const failedCard = container.querySelector('[data-testid="update-result-failed"]');
    expect(failedCard).not.toBeNull();
    expect(failedCard?.getAttribute('role')).toBe('alert');
    expect(failedCard?.textContent).toContain(EN.errors.updater.networkTimeout.summary);
    expect(failedCard?.textContent).toContain(EN.errors.updater.networkTimeout.hint);

    // Technical details start collapsed and expand on click
    const detailsToggle = container.querySelector<HTMLButtonElement>(
      '[data-testid="check-error-details-toggle"]',
    );
    const detailsPanel = container.querySelector<HTMLElement>(
      '[data-testid="check-error-details-panel"]',
    );
    expect(detailsToggle?.getAttribute('aria-expanded')).toBe('false');
    expect(detailsPanel?.hidden).toBe(true);

    click(detailsToggle as HTMLButtonElement);
    expect(detailsToggle?.getAttribute('aria-expanded')).toBe('true');
    expect(detailsPanel?.hidden).toBe(false);
    expect(detailsPanel?.textContent).toContain(RELAY_ERROR);

    // Retry button triggers a fresh check
    const retryBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-retry-check-updates"]',
    );
    click(retryBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(mocks.checkForUpdate).toHaveBeenCalledTimes(2);
    expect(container.querySelector('[data-testid="update-result-no-release"]')).not.toBeNull();
  });

  it('enforces two-step confirmation, reports determinate and indeterminate progress, blocks concurrent checks, and shows restart notice', async () => {
    mocks.checkForUpdate.mockResolvedValueOnce({ kind: 'available', update: SAMPLE_UPDATE });

    const installDeferred = createDeferred<UpdateInstallResult>();
    let progressCallback: ((progress: UpdateDownloadProgress) => void) | undefined;
    mocks.installUpdate.mockImplementation((_info, onProgress) => {
      progressCallback = onProgress;
      return installDeferred.promise;
    });

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <UpdatesPanel />
      </LocaleProvider>,
    );

    const checkBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-check-updates"]',
    );
    click(checkBtn as HTMLButtonElement);
    await flushMicrotasks();

    // Step 1: Click Download and install -> shows confirmation without calling installUpdate
    const startInstallBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-start-install"]',
    );
    click(startInstallBtn as HTMLButtonElement);

    expect(mocks.installUpdate).not.toHaveBeenCalled();
    expect(container.querySelector('[data-testid="update-install-confirmation"]')).not.toBeNull();

    // Cancel returns to idle
    const cancelBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-cancel-install"]',
    );
    click(cancelBtn as HTMLButtonElement);
    expect(container.querySelector('[data-testid="btn-start-install"]')).not.toBeNull();
    expect(mocks.installUpdate).not.toHaveBeenCalled();

    // Re-open confirmation and confirm installation
    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-start-install"]',
      ) as HTMLElement,
    );
    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-confirm-install"]',
      ) as HTMLElement,
    );

    expect(mocks.installUpdate).toHaveBeenCalledTimes(1);
    expect(checkBtn?.disabled).toBe(true);
    expect(container.querySelector('[data-testid="updates-status-hint"]')?.textContent).toBe(
      EN.app.updatesCard.installingHint,
    );

    // Indeterminate progress initially
    const progressEl = container.querySelector<HTMLProgressElement>(
      'progress.app-update__progress',
    );
    expect(progressEl).not.toBeNull();
    expect(progressEl?.getAttribute('aria-label')).toBe(EN.app.updateResultCard.progressAriaLabel);
    expect(progressEl?.hasAttribute('value')).toBe(false);

    // Indeterminate downloading progress (total === null)
    act(() => {
      progressCallback?.({ phase: 'downloading', downloaded: 2048, total: null });
    });
    expect(container.querySelector('[data-testid="update-progress-stats"]')?.textContent).toBe(
      formatByteCount(2048, 'en'),
    );
    expect(container.querySelector('progress.app-update__progress')?.hasAttribute('value')).toBe(
      false,
    );

    // Determinate downloading progress
    act(() => {
      progressCallback?.({ phase: 'downloading', downloaded: 5120, total: 10240 });
    });
    const detProgress = container.querySelector<HTMLProgressElement>(
      'progress.app-update__progress',
    );
    expect(detProgress?.getAttribute('value')).toBe('5120');
    expect(detProgress?.getAttribute('max')).toBe('10240');
    expect(container.querySelector('[data-testid="update-progress-stats"]')?.textContent).toContain(
      '50%',
    );

    // Finish install
    installDeferred.resolve({ kind: 'installed', update: SAMPLE_UPDATE });
    await flushMicrotasks();

    expect(checkBtn?.disabled).toBe(false);
    expect(
      container.querySelector('[data-testid="update-installed-badge"]')?.textContent,
    ).toContain(EN.app.updateResultCard.installedBadge);
    expect(container.querySelector('[data-testid="update-installed-notice"]')?.textContent).toBe(
      EN.app.updateResultCard.installedRestartNotice('0.3.0'),
    );
  });

  it('displays mapped install error with retry button and collapsible technical details', async () => {
    mocks.checkForUpdate.mockResolvedValueOnce({ kind: 'available', update: SAMPLE_UPDATE });
    mocks.installUpdate
      .mockResolvedValueOnce({ kind: 'failed', message: 'manifest signature invalid' })
      .mockResolvedValueOnce({ kind: 'installed', update: SAMPLE_UPDATE });

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <UpdatesPanel />
      </LocaleProvider>,
    );

    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-check-updates"]',
      ) as HTMLElement,
    );
    await flushMicrotasks();

    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-start-install"]',
      ) as HTMLElement,
    );
    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-confirm-install"]',
      ) as HTMLElement,
    );
    await flushMicrotasks();

    const installError = container.querySelector('[data-testid="update-install-error"]');
    expect(installError).not.toBeNull();
    expect(installError?.getAttribute('role')).toBe('alert');
    expect(installError?.textContent).toContain(EN.app.updateResultCard.installFailedTitle);
    expect(installError?.textContent).toContain(EN.errors.updater.invalidManifest.summary);
    expect(installError?.textContent).toContain(EN.errors.updater.invalidManifest.hint);

    const detailsToggle = container.querySelector<HTMLButtonElement>(
      '[data-testid="install-error-details-toggle"]',
    );
    click(detailsToggle as HTMLButtonElement);
    expect(
      container.querySelector('[data-testid="install-error-details-panel"]')?.textContent,
    ).toContain('manifest signature invalid');

    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-retry-install"]',
      ) as HTMLElement,
    );
    await flushMicrotasks();

    expect(mocks.installUpdate).toHaveBeenCalledTimes(2);
    expect(container.querySelector('[data-testid="update-installed-notice"]')).not.toBeNull();
  });

  it.each([
    { locale: 'pt-BR' as const, catalog: PT_BR },
    { locale: 'pt-PT' as const, catalog: PT_PT },
    { locale: 'en' as const, catalog: EN },
  ])(
    'renders localized copy and date formatting for locale $locale',
    async ({ locale, catalog }) => {
      mocks.checkForUpdate.mockResolvedValueOnce({ kind: 'available', update: SAMPLE_UPDATE });

      const { container } = render(
        <LocaleProvider defaultLocale={locale}>
          <App />
        </LocaleProvider>,
      );

      const updatesTrigger = container.querySelector<HTMLButtonElement>(
        '[data-testid="updates-topbar-trigger"]',
      );
      expect(updatesTrigger?.textContent).toContain(catalog.app.workflows.updates.navLabel);
      click(updatesTrigger as HTMLButtonElement);

      expect(container.querySelector('[data-testid="updates-drawer"] h2')?.textContent).toBe(
        catalog.app.workflows.updates.title,
      );
      expect(
        container.querySelector('[data-testid="updates-control-card"]')?.textContent,
      ).toContain(catalog.app.updatesCard.title);

      click(
        container.querySelector<HTMLButtonElement>(
          '[data-testid="btn-check-updates"]',
        ) as HTMLElement,
      );
      await flushMicrotasks();

      expect(
        container.querySelector('[data-testid="update-result-available"]')?.textContent,
      ).toContain(catalog.app.updateResultCard.availableTitle);
      expect(container.querySelector('[data-testid="update-fact-published-at"]')?.textContent).toBe(
        formatPublishedAt(
          SAMPLE_UPDATE.publishedAt,
          catalog.app.updateResultCard.facts.notDeclared,
          locale,
        ),
      );
      expect(container.querySelector('[data-testid="btn-start-install"]')?.textContent).toContain(
        catalog.app.updateResultCard.installButton,
      );
    },
  );

  it('makes <pre className="app-failure__detail"> keyboard-focusable with region role, aria-label, and zero axe violations', async () => {
    mocks.checkForUpdate.mockResolvedValueOnce({ kind: 'failed', message: RELAY_ERROR });

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <UpdatesPanel />
      </LocaleProvider>,
    );

    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-check-updates"]',
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();

    const toggle = container.querySelector<HTMLButtonElement>(
      '[data-testid="check-error-details-toggle"]',
    );
    expect(toggle).not.toBeNull();
    click(toggle as HTMLButtonElement);

    const pre = container.querySelector<HTMLPreElement>(
      '[data-testid="check-error-details-panel"] pre.app-failure__detail',
    );
    expect(pre).not.toBeNull();
    expect(pre?.tabIndex).toBe(0);
    expect(pre?.getAttribute('role')).toBe('region');
    expect(pre?.getAttribute('aria-label')).toBe(EN.app.updateResultCard.failedDetailsAriaLabel);

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });
});
