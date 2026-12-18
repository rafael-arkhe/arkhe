import { LocaleProvider } from '@arkhe/ui';
import { act, useState } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { PT_BR } from '../i18n/pt-BR';
import type {
  UpdateCheck,
  UpdateDownloadProgress,
  UpdateInfo,
  UpdateInstallResult,
  UpdateRelaunchResult,
} from './updater-adapter';

const mockUpdaterRuntimeAvailable = vi.fn<() => boolean>();
const mockCheckForUpdate = vi.fn<() => Promise<UpdateCheck>>();
const mockInstallUpdate =
  vi.fn<
    (
      info: UpdateInfo,
      onProgress?: (progress: UpdateDownloadProgress) => void,
    ) => Promise<UpdateInstallResult>
  >();
const mockRelaunchApp = vi.fn<() => Promise<UpdateRelaunchResult>>();

vi.mock('./verify-adapter', () => ({
  loadVerify: vi.fn(),
}));

vi.mock('./updater-adapter', () => ({
  updaterRuntimeAvailable: () => mockUpdaterRuntimeAvailable(),
  checkForUpdate: () => mockCheckForUpdate(),
  installUpdate: (info: UpdateInfo, onProgress?: (progress: UpdateDownloadProgress) => void) =>
    mockInstallUpdate(info, onProgress),
  relaunchApp: () => mockRelaunchApp(),
}));

import { UpdatesPanel } from './UpdatesPanel';
import { UpdatesSessionProvider } from './UpdatesSessionProvider';

function ToggleableUpdatesPanelHarness() {
  const [mounted, setMounted] = useState(true);
  return (
    <LocaleProvider>
      <UpdatesSessionProvider>
        <button
          type="button"
          data-testid="toggle-updates-panel"
          onClick={() => setMounted((prev) => !prev)}
        >
          toggle
        </button>
        {mounted && <UpdatesPanel />}
      </UpdatesSessionProvider>
    </LocaleProvider>
  );
}

const SAMPLE_UPDATE: UpdateInfo = {
  updateAvailable: true,
  version: '0.2.0',
  currentVersion: '0.1.0',
  publishedAt: '2026-06-01T12:00:00Z',
  notes: 'Security and verifier improvements.',
  assetName: 'arkhe-0.2.0.AppImage',
  assetKind: 'appimage',
};

async function flushMicrotasks(): Promise<void> {
  for (let i = 0; i < 4; i += 1) {
    await act(async () => {
      await Promise.resolve();
    });
  }
}

async function driveToInstalledState(container: HTMLElement): Promise<void> {
  const checkBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-check-updates"]');
  expect(checkBtn).not.toBeNull();
  if (checkBtn) click(checkBtn);
  await flushMicrotasks();

  const startBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-start-install"]');
  expect(startBtn).not.toBeNull();
  if (startBtn) click(startBtn);

  const confirmBtn = container.querySelector<HTMLButtonElement>(
    '[data-testid="btn-confirm-install"]',
  );
  expect(confirmBtn).not.toBeNull();
  if (confirmBtn) click(confirmBtn);
  await flushMicrotasks();
}

describe('UpdatesPanel restart flow', () => {
  beforeEach(() => {
    mockUpdaterRuntimeAvailable.mockReturnValue(true);
    mockCheckForUpdate.mockResolvedValue({ kind: 'available', update: SAMPLE_UPDATE });
    mockInstallUpdate.mockResolvedValue({ kind: 'installed', update: SAMPLE_UPDATE });
    mockRelaunchApp.mockResolvedValue({ kind: 'relaunching' });
  });

  afterEach(() => {
    cleanupAll();
    vi.clearAllMocks();
  });

  it('renders Restart now button after install, disables with restarting label, and calls relaunchApp', async () => {
    let resolveRelaunch!: (value: UpdateRelaunchResult) => void;
    mockRelaunchApp.mockImplementation(
      () =>
        new Promise<UpdateRelaunchResult>((resolve) => {
          resolveRelaunch = resolve;
        }),
    );

    const { container } = render(
      <LocaleProvider>
        <UpdatesPanel />
      </LocaleProvider>,
    );

    await driveToInstalledState(container);

    const installedNotice = container.querySelector('[data-testid="update-installed-notice"]');
    expect(installedNotice).not.toBeNull();
    expect(installedNotice?.textContent).toContain(
      PT_BR.app.updateResultCard.installedRestartNotice(SAMPLE_UPDATE.version),
    );

    const restartBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-restart-now"]',
    );
    expect(restartBtn).not.toBeNull();
    expect(restartBtn?.disabled).toBe(false);
    expect(restartBtn?.textContent).toContain(PT_BR.app.updateResultCard.restartNowButton);

    if (restartBtn) click(restartBtn);

    expect(mockRelaunchApp).toHaveBeenCalledTimes(1);
    expect(restartBtn?.disabled).toBe(true);
    expect(restartBtn?.getAttribute('aria-busy')).toBe('true');
    expect(restartBtn?.textContent).toContain(PT_BR.app.updateResultCard.restartingLabel);

    await act(async () => {
      resolveRelaunch({ kind: 'relaunching' });
      await Promise.resolve();
    });

    expect(container.querySelector('[data-testid="update-restart-failed-notice"]')).toBeNull();
    expect(restartBtn?.disabled).toBe(true);
  });

  it('displays restartFailedNotice and re-enables button when relaunchApp fails', async () => {
    mockRelaunchApp.mockResolvedValue({ kind: 'failed', message: 'IPC failure' });

    const { container } = render(
      <LocaleProvider>
        <UpdatesPanel />
      </LocaleProvider>,
    );

    await driveToInstalledState(container);

    const restartBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-restart-now"]',
    );
    expect(restartBtn).not.toBeNull();
    if (restartBtn) click(restartBtn);
    await flushMicrotasks();

    const failedNotice = container.querySelector('[data-testid="update-restart-failed-notice"]');
    expect(failedNotice).not.toBeNull();
    expect(failedNotice?.textContent).toContain(PT_BR.app.updateResultCard.restartFailedNotice);
    expect(restartBtn?.disabled).toBe(false);
    expect(restartBtn?.textContent).toContain(PT_BR.app.updateResultCard.restartNowButton);
  });

  it('displays restartFailedNotice when relaunchApp reports unavailable runtime', async () => {
    mockRelaunchApp.mockResolvedValue({ kind: 'unavailable' });

    const { container } = render(
      <LocaleProvider>
        <UpdatesPanel />
      </LocaleProvider>,
    );

    await driveToInstalledState(container);

    const restartBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-restart-now"]',
    );
    expect(restartBtn).not.toBeNull();
    if (restartBtn) click(restartBtn);
    await flushMicrotasks();

    const failedNotice = container.querySelector('[data-testid="update-restart-failed-notice"]');
    expect(failedNotice).not.toBeNull();
    expect(failedNotice?.textContent).toContain(PT_BR.app.updateResultCard.restartFailedNotice);
    expect(restartBtn?.disabled).toBe(false);
  });

  it('persists active check, download progress, and installed restart state across unmount/remount inside UpdatesSessionProvider', async () => {
    let resolveCheck!: (value: UpdateCheck) => void;
    mockCheckForUpdate.mockImplementation(
      () =>
        new Promise<UpdateCheck>((resolve) => {
          resolveCheck = resolve;
        }),
    );

    let emitProgress: ((progress: UpdateDownloadProgress) => void) | undefined;
    let resolveInstall!: (value: UpdateInstallResult) => void;
    mockInstallUpdate.mockImplementation(
      (_info, onProgress) =>
        new Promise<UpdateInstallResult>((resolve) => {
          emitProgress = onProgress;
          resolveInstall = resolve;
        }),
    );

    const { container } = render(<ToggleableUpdatesPanelHarness />);
    const toggleBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="toggle-updates-panel"]',
    );
    expect(toggleBtn).not.toBeNull();

    // Offline-first: never calls checkForUpdate on mount
    expect(mockCheckForUpdate).not.toHaveBeenCalled();

    // Start check, unmount UpdatesPanel, resolve check while unmounted, remount
    click(container.querySelector('[data-testid="btn-check-updates"]') as HTMLElement);
    expect(mockCheckForUpdate).toHaveBeenCalledTimes(1);

    click(toggleBtn as HTMLElement);
    expect(container.querySelector('[data-testid="updates-panel"]')).toBeNull();

    await act(async () => {
      resolveCheck({ kind: 'available', update: SAMPLE_UPDATE });
      await Promise.resolve();
    });
    await flushMicrotasks();

    click(toggleBtn as HTMLElement);
    expect(container.querySelector('[data-testid="update-result-available"]')).not.toBeNull();

    // Confirm install, emit progress, unmount, finish install while unmounted, remount
    click(container.querySelector('[data-testid="btn-start-install"]') as HTMLElement);
    click(container.querySelector('[data-testid="btn-confirm-install"]') as HTMLElement);

    await act(async () => {
      emitProgress?.({ phase: 'downloading', downloaded: 512, total: 1024 });
      await Promise.resolve();
    });
    expect(container.querySelector('[data-testid="update-progress-stats"]')?.textContent).toContain(
      '50%',
    );

    click(toggleBtn as HTMLElement);
    expect(container.querySelector('[data-testid="updates-panel"]')).toBeNull();

    await act(async () => {
      emitProgress?.({ phase: 'finished', downloaded: 1024, total: 1024 });
      resolveInstall({ kind: 'installed', update: SAMPLE_UPDATE });
      await Promise.resolve();
    });
    await flushMicrotasks();

    click(toggleBtn as HTMLElement);
    expect(container.querySelector('[data-testid="update-installed-notice"]')).not.toBeNull();
    const restartBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-restart-now"]',
    );
    expect(restartBtn).not.toBeNull();
    expect(restartBtn?.disabled).toBe(false);
  });
});
