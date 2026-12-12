import { LocaleProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import { PT_PT } from '../i18n/pt-PT';
import type { MessageCatalog } from '../i18n/types';
import { formatByteCount } from './formatters';
import type {
  CheckForUpdateOptions,
  UpdateCheck,
  UpdateDownloadProgress,
  UpdateInfo,
  UpdateInstallResult,
  UpdateRelaunchResult,
} from './updater-adapter';
import { UPDATE_CHECK_ON_STARTUP_STORAGE_KEY } from './useAppUpdater';
import type { OvbVerificationReport, VerifyApi } from './verify-adapter';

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
  relaunchApp: vi.fn<() => Promise<UpdateRelaunchResult>>(),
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
    relaunchApp: () => mocks.relaunchApp(),
  };
});

vi.mock('./verify-adapter', () => ({
  loadVerify: () => mocks.loadVerify(),
}));

import { App } from './App';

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
  'hashtree resolver: Failed to get events from configured relays: wss://relay.snort.social: recv message response timeout';

const SAMPLE_OVB_REPORT: OvbVerificationReport = {
  ok: true,
  passedPhases: 10,
  totalPhases: 10,
  passedChecks: 18,
  totalChecks: 18,
  phases: [
    {
      number: 1,
      key: 'zip_parse',
      label: 'ZIP Parse',
      ok: true,
      passedChecks: 2,
      totalChecks: 2,
      error: null,
      checks: [],
    },
  ],
  receipts: [
    {
      index: 0,
      path: 'receipts/00.json',
      receiptId: 'rcpt-01',
      blake3Hex: '9f84c2e1b04a7d91c6e8f2a41d09b3e7c5a1f8d2',
      expectedBlake3Hex: '9f84c2e1b04a7d91c6e8f2a41d09b3e7c5a1f8d2',
      ok: true,
      error: null,
    },
  ],
  metadata: {
    bundleId: 'demo-bundle-001',
    formatVersion: '2',
    algorithm: 'ML-DSA-65 + MMR',
    mmrRoot: 'abcd1234',
    computedMmrRoot: 'abcd1234',
    wasmDigest: 'ef567890',
    policyDigest: '11223344',
    receiptCount: 1,
    archiveBytes: 2048,
  },
  error: null,
};

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
  });
}

function makeMockVerifyApi(): VerifyApi {
  return {
    verifyAttestation: vi.fn().mockResolvedValue({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    }),
    verifyOvbBundle: vi.fn().mockResolvedValue(SAMPLE_OVB_REPORT),
    tamperOvbReceiptByte: vi.fn().mockResolvedValue(new Uint8Array([1, 2, 3])),
    validateTrustRoot: vi.fn().mockResolvedValue({
      ok: true,
      keyCount: 1,
      fingerprints: ['fp-01'],
      error: null,
    }),
    dispose: vi.fn(),
  };
}

describe('Topbar update indicator and slide-over UpdatesDrawer', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
    mocks.updaterRuntimeAvailable.mockReturnValue(true);
    mocks.loadVerify.mockResolvedValue(makeMockVerifyApi());
    mocks.relaunchApp.mockResolvedValue({ kind: 'relaunching' });
  });

  afterEach(() => {
    cleanupAll();
  });

  it('opens UpdatesDrawer from topbar without unmounting .ovb workspace, supports backdrop & Escape dismissal, and restores focus', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <App />
      </LocaleProvider>,
    );
    await flushMicrotasks();

    // Verify loaded .ovb workspace verdict is visible before opening drawer
    const verdictBefore = container.querySelector('[data-testid="ovb-overall-verdict"]');
    expect(verdictBefore).not.toBeNull();
    expect(mocks.checkForUpdate).not.toHaveBeenCalled();

    const trigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="updates-topbar-trigger"]',
    );
    expect(trigger).not.toBeNull();
    expect(trigger?.textContent).toContain('v0.2.3');
    expect(trigger?.getAttribute('aria-expanded')).toBe('false');
    expect(container.querySelector('[data-testid="updates-drawer"]')).toBeNull();

    // Open drawer
    click(trigger as HTMLButtonElement);

    const drawer = container.querySelector<HTMLElement>('[data-testid="updates-drawer"]');
    expect(drawer).not.toBeNull();
    expect(drawer?.getAttribute('role')).toBe('dialog');
    expect(drawer?.getAttribute('aria-modal')).toBe('true');
    expect(trigger?.getAttribute('aria-expanded')).toBe('true');

    // Underlying .ovb workspace remains mounted and intact
    expect(container.querySelector('[data-testid="ovb-overall-verdict"]')).toBe(verdictBefore);

    // Focus moves to close button
    const closeBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="updates-drawer-close"]',
    );
    expect(document.activeElement).toBe(closeBtn);

    // Accessibility check (axe-core) on open drawer
    const axeResults = await axe.run(drawer as HTMLElement);
    expect(axeResults.violations).toEqual([]);

    // Dismiss via Escape and confirm focus returns to topbar trigger
    act(() => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(container.querySelector('[data-testid="updates-drawer"]')).toBeNull();
    expect(document.activeElement).toBe(trigger);

    // Re-open and dismiss via backdrop click
    click(trigger as HTMLButtonElement);
    const backdrop = container.querySelector<HTMLButtonElement>(
      '[data-testid="updates-drawer-backdrop"]',
    );
    expect(backdrop).not.toBeNull();
    click(backdrop as HTMLButtonElement);
    expect(container.querySelector('[data-testid="updates-drawer"]')).toBeNull();
    expect(document.activeElement).toBe(trigger);
  });

  it('defaults startup check to off, persists toggle in localStorage, and runs one silent desktop-only check on mount when enabled', async () => {
    mocks.checkForUpdate.mockResolvedValue({ kind: 'available', update: SAMPLE_UPDATE });

    const first = render(
      <LocaleProvider defaultLocale="en">
        <App />
      </LocaleProvider>,
    );
    await flushMicrotasks();

    // Zero network calls by default
    expect(mocks.checkForUpdate).not.toHaveBeenCalled();

    const trigger = first.container.querySelector<HTMLButtonElement>(
      '[data-testid="updates-topbar-trigger"]',
    );
    click(trigger as HTMLButtonElement);

    const toggle = first.container.querySelector<HTMLButtonElement>(
      '[data-testid="updates-startup-toggle"]',
    );
    expect(toggle?.getAttribute('role')).toBe('switch');
    expect(toggle?.getAttribute('aria-checked')).toBe('false');

    // Enable startup check toggle -> persists in localStorage
    click(toggle as HTMLButtonElement);
    expect(toggle?.getAttribute('aria-checked')).toBe('true');
    expect(window.localStorage.getItem(UPDATE_CHECK_ON_STARTUP_STORAGE_KEY)).toBe('true');

    cleanupAll();

    // Re-mount App: should run exactly one desktop-only checkForUpdate and light up topbar indicator
    const second = render(
      <LocaleProvider defaultLocale="en">
        <App />
      </LocaleProvider>,
    );
    await flushMicrotasks();

    expect(mocks.checkForUpdate).toHaveBeenCalledTimes(1);
    const secondTrigger = second.container.querySelector<HTMLButtonElement>(
      '[data-testid="updates-topbar-trigger"]',
    );
    expect(secondTrigger?.textContent).toContain(
      EN.app.updatesDrawer.topbarAvailableLabel('0.2.3'),
    );
    expect(
      second.container.querySelector('[data-testid="updates-topbar-indicator"]'),
    ).not.toBeNull();

    // Opening drawer immediately shows the already-discovered available update
    click(secondTrigger as HTMLButtonElement);
    expect(
      second.container.querySelector('[data-testid="updates-drawer-result-available"]'),
    ).not.toBeNull();
  });

  it('never calls checkForUpdate in browser runtime even when startup toggle is persisted, and displays unavailableDescription', async () => {
    window.localStorage.setItem(UPDATE_CHECK_ON_STARTUP_STORAGE_KEY, 'true');
    mocks.updaterRuntimeAvailable.mockReturnValue(false);

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <App />
      </LocaleProvider>,
    );
    await flushMicrotasks();

    expect(mocks.checkForUpdate).not.toHaveBeenCalled();

    const trigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="updates-topbar-trigger"]',
    );
    click(trigger as HTMLButtonElement);

    const unavailableCard = container.querySelector(
      '[data-testid="updates-drawer-result-unavailable"]',
    );
    expect(unavailableCard).not.toBeNull();
    expect(unavailableCard?.textContent).toContain(EN.app.updateResultCard.unavailableDescription);

    // Clicking Check now in browser still makes zero IPC calls
    const checkBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="updates-drawer-check-btn"]',
    );
    click(checkBtn as HTMLButtonElement);
    await flushMicrotasks();
    expect(mocks.checkForUpdate).not.toHaveBeenCalled();
  });

  it('renders distinct localized states for current, no-release, failed (with mapUpdateError & retry), and available', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <App />
      </LocaleProvider>,
    );
    await flushMicrotasks();

    const trigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="updates-topbar-trigger"]',
    );
    click(trigger as HTMLButtonElement);

    const checkBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="updates-drawer-check-btn"]',
    );

    // 1. current
    mocks.checkForUpdate.mockResolvedValueOnce({ kind: 'current', update: CURRENT_UPDATE });
    click(checkBtn as HTMLButtonElement);
    await flushMicrotasks();
    expect(container.querySelector('[data-testid="updates-drawer-result-current"]')).not.toBeNull();
    expect(
      container.querySelector('[data-testid="updates-drawer-current-badge"]')?.textContent,
    ).toBe(EN.app.updateResultCard.currentBadge);

    // 2. no-release
    mocks.checkForUpdate.mockResolvedValueOnce({ kind: 'no-release' });
    click(checkBtn as HTMLButtonElement);
    await flushMicrotasks();
    expect(
      container.querySelector('[data-testid="updates-drawer-result-no-release"]'),
    ).not.toBeNull();
    expect(
      container.querySelector('[data-testid="updates-drawer-result-no-release"]')?.textContent,
    ).toContain(EN.app.updateResultCard.noReleaseDescription);

    // 3. failed with mapUpdateError + technical details + retry
    mocks.checkForUpdate.mockResolvedValueOnce({ kind: 'failed', message: RELAY_ERROR });
    click(checkBtn as HTMLButtonElement);
    await flushMicrotasks();
    const failedCard = container.querySelector('[data-testid="updates-drawer-result-failed"]');
    expect(failedCard).not.toBeNull();
    expect(failedCard?.textContent).toContain(EN.errors.updater.networkTimeout.summary);
    expect(failedCard?.textContent).toContain(EN.errors.updater.networkTimeout.hint);

    const detailsToggle = container.querySelector<HTMLButtonElement>(
      '[data-testid="drawer-check-error-details-toggle"]',
    );
    const detailsPanel = container.querySelector<HTMLElement>(
      '[data-testid="drawer-check-error-details-panel"]',
    );
    expect(detailsPanel?.hidden).toBe(true);
    click(detailsToggle as HTMLButtonElement);
    expect(detailsPanel?.hidden).toBe(false);
    expect(detailsPanel?.textContent).toContain(RELAY_ERROR);

    // Retry button resolves to available
    mocks.checkForUpdate.mockResolvedValueOnce({ kind: 'available', update: SAMPLE_UPDATE });
    const retryBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="updates-drawer-retry-check-btn"]',
    );
    click(retryBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(
      container.querySelector('[data-testid="updates-drawer-result-available"]'),
    ).not.toBeNull();
    expect(container.querySelector('[data-testid="updates-drawer-asset-name"]')?.textContent).toBe(
      SAMPLE_UPDATE.assetName,
    );
    expect(
      container.querySelector('[data-testid="updates-drawer-release-notes"]')?.textContent,
    ).toContain(SAMPLE_UPDATE.notes as string);
  });

  it('supports two-step install confirmation, live progress with formatByteCount, install error retry, and Restart now relaunch with manual fallback', async () => {
    mocks.checkForUpdate.mockResolvedValue({ kind: 'available', update: SAMPLE_UPDATE });

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <App />
      </LocaleProvider>,
    );
    await flushMicrotasks();

    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="updates-topbar-trigger"]',
      ) as HTMLButtonElement,
    );
    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="updates-drawer-check-btn"]',
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();

    // Step 1: Click Download and install -> enters confirmation
    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="updates-drawer-install-btn"]',
      ) as HTMLButtonElement,
    );
    expect(
      container.querySelector('[data-testid="updates-drawer-install-confirmation"]'),
    ).not.toBeNull();
    expect(mocks.installUpdate).not.toHaveBeenCalled();

    // First install attempt fails -> shows mapUpdateError + Try again
    mocks.installUpdate.mockResolvedValueOnce({
      kind: 'failed',
      message: 'manifest signature verification failed',
    });
    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="updates-drawer-confirm-install-btn"]',
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();

    const installError = container.querySelector('[data-testid="updates-drawer-install-error"]');
    expect(installError).not.toBeNull();
    expect(installError?.textContent).toContain(EN.errors.updater.invalidManifest.summary);

    // Retry install -> streams progress and finishes installed
    const deferredInstall = createDeferred<UpdateInstallResult>();
    let emitProgress: ((progress: UpdateDownloadProgress) => void) | undefined;
    mocks.installUpdate.mockImplementationOnce((_info, onProgress) => {
      emitProgress = onProgress;
      return deferredInstall.promise;
    });

    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="updates-drawer-retry-install-btn"]',
      ) as HTMLButtonElement,
    );

    act(() => {
      emitProgress?.({ phase: 'downloading', downloaded: 14_889_779, total: 29_779_558 });
    });

    const statsEl = container.querySelector('[data-testid="updates-drawer-progress-stats"]');
    expect(statsEl?.textContent).toBe(
      `${formatByteCount(14_889_779, 'en')} / ${formatByteCount(29_779_558, 'en')} (50%)`,
    );

    deferredInstall.resolve({ kind: 'installed', update: SAMPLE_UPDATE });
    await flushMicrotasks();

    // Installed state shows manual restart instructions + Restart now button
    const installedNotice = container.querySelector(
      '[data-testid="updates-drawer-installed-notice"]',
    );
    expect(installedNotice?.textContent).toBe(
      EN.app.updateResultCard.installedRestartNotice(SAMPLE_UPDATE.version),
    );

    const restartBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="updates-drawer-restart-btn"]',
    );
    expect(restartBtn).not.toBeNull();
    expect(restartBtn?.textContent).toContain(EN.app.updateResultCard.restartNowButton);

    // If relaunch fails, shows fallback error while retaining manual restart instructions
    mocks.relaunchApp.mockResolvedValueOnce({ kind: 'failed', message: 'IPC unavailable' });
    click(restartBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(mocks.relaunchApp).toHaveBeenCalledTimes(1);
    expect(container.querySelector('[data-testid="updates-drawer-restart-error"]')).not.toBeNull();
    expect(
      container.querySelector('[data-testid="updates-drawer-installed-notice"]')?.textContent,
    ).toBe(EN.app.updateResultCard.installedRestartNotice(SAMPLE_UPDATE.version));

    // Retry Restart now -> succeeds
    mocks.relaunchApp.mockResolvedValueOnce({ kind: 'relaunching' });
    click(
      container.querySelector<HTMLButtonElement>(
        '[data-testid="updates-drawer-restart-btn"]',
      ) as HTMLButtonElement,
    );
    await flushMicrotasks();
    expect(mocks.relaunchApp).toHaveBeenCalledTimes(2);
  });

  it('renders localized drawer copy across pt-BR, pt-PT, and en', async () => {
    const cases = [
      { locale: 'pt-BR' as const, catalog: PT_BR },
      { locale: 'pt-PT' as const, catalog: PT_PT },
      { locale: 'en' as const, catalog: EN },
    ];

    for (const { locale, catalog } of cases) {
      const { container } = render(
        <LocaleProvider defaultLocale={locale}>
          <App />
        </LocaleProvider>,
      );
      await flushMicrotasks();

      const trigger = container.querySelector<HTMLButtonElement>(
        '[data-testid="updates-topbar-trigger"]',
      );
      expect(trigger?.textContent).toBe(catalog.app.updatesDrawer.topbarLabel('0.2.3'));

      click(trigger as HTMLButtonElement);

      expect(container.querySelector('[data-testid="updates-drawer-subtitle"]')?.textContent).toBe(
        catalog.app.updatesDrawer.subtitleDesktop('0.2.3'),
      );
      expect(container.querySelector('[data-testid="updates-drawer-check-btn"]')?.textContent).toBe(
        catalog.app.updatesDrawer.checkNowButton,
      );
      expect(container.querySelector('[data-testid="updates-drawer"]')?.textContent).toContain(
        catalog.app.updatesDrawer.checkOnStartupLabel,
      );

      cleanupAll();
    }
  });
});

describe('UpdatesDrawer technical details focus attributes', () => {
  it('makes <pre className="app-failure__detail"> keyboard-focusable with region role, aria-label, and zero axe violations', async () => {
    const { UpdatesDrawer } = await import('./UpdatesDrawer');
    const returnFocusRef = { current: null };
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <UpdatesDrawer
          open={true}
          onClose={vi.fn()}
          returnFocusRef={returnFocusRef}
          updater={{
            runtimeAvailable: true,
            currentVersion: '0.2.3',
            checkOnStartup: false,
            setCheckOnStartup: vi.fn(),
            isChecking: false,
            isInstalling: false,
            checkResult: { kind: 'failed', message: RELAY_ERROR },
            effectiveResult: { kind: 'failed', message: RELAY_ERROR },
            hasUpdateAvailable: false,
            availableVersion: null,
            installState: { kind: 'idle' },
            relaunchState: { kind: 'idle' },
            checkNow: vi.fn(async () => undefined),
            requestInstall: vi.fn(),
            cancelConfirmInstall: vi.fn(),
            confirmInstall: vi.fn(async () => undefined),
            cancelInstall: vi.fn(),
            restartNow: vi.fn(async () => undefined),
          }}
        />
      </LocaleProvider>,
    );

    const toggle = container.querySelector<HTMLButtonElement>(
      '[data-testid="drawer-check-error-details-toggle"]',
    );
    expect(toggle).not.toBeNull();
    click(toggle as HTMLButtonElement);

    const pre = container.querySelector<HTMLPreElement>(
      '[data-testid="drawer-check-error-details-panel"] pre.app-failure__detail',
    );
    expect(pre).not.toBeNull();
    expect(pre?.tabIndex).toBe(0);
    expect(pre?.getAttribute('role')).toBe('region');
    expect(pre?.getAttribute('aria-label')).toBe(EN.app.updateResultCard.failedDetailsAriaLabel);

    const results = await axe.run(container, {
      runOnly: {
        type: 'tag',
        values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'],
      },
    });
    expect(results.violations).toEqual([]);
  });
});
