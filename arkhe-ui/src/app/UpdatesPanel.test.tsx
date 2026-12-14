import { LocaleProvider } from '@arkhe/ui';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { PT_BR } from '../i18n/pt-BR';
import type {
  UpdateCheck,
  UpdateInfo,
  UpdateInstallResult,
  UpdateRelaunchResult,
} from './updater-adapter';

const mockUpdaterRuntimeAvailable = vi.fn<() => boolean>();
const mockCheckForUpdate = vi.fn<() => Promise<UpdateCheck>>();
const mockInstallUpdate = vi.fn<() => Promise<UpdateInstallResult>>();
const mockRelaunchApp = vi.fn<() => Promise<UpdateRelaunchResult>>();

vi.mock('./verify-adapter', () => ({
  loadVerify: vi.fn(),
}));

vi.mock('./updater-adapter', () => ({
  updaterRuntimeAvailable: () => mockUpdaterRuntimeAvailable(),
  checkForUpdate: () => mockCheckForUpdate(),
  installUpdate: () => mockInstallUpdate(),
  relaunchApp: () => mockRelaunchApp(),
}));

import { UpdatesPanel } from './UpdatesPanel';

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
});
