import { LiveAnnouncerProvider, LocaleProvider } from '@arkhe/ui';
import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { UpdatesPanel } from './UpdatesPanel';
import * as updaterAdapter from './updater-adapter';

afterEach(() => {
  cleanupAll();
  vi.restoreAllMocks();
});

async function reachInstalledState(container: HTMLElement): Promise<void> {
  const updateInfo = {
    currentVersion: '2.4.0',
    version: '2.5.0',
    assetName: 'arkhe-2.5.0.dmg',
    assetKind: 'dmg',
    publishedAt: '2026-12-14T00:00:00Z',
    notes: 'Security and verification improvements',
  };
  vi.spyOn(updaterAdapter, 'updaterRuntimeAvailable').mockReturnValue(true);
  vi.spyOn(updaterAdapter, 'checkForUpdate').mockResolvedValue({
    kind: 'available',
    update: updateInfo,
  });
  vi.spyOn(updaterAdapter, 'installUpdate').mockResolvedValue({
    kind: 'installed',
    update: updateInfo,
  });

  const checkBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-check-updates"]');
  expect(checkBtn).not.toBeNull();
  await act(async () => {
    click(checkBtn as HTMLElement);
    await Promise.resolve();
    await Promise.resolve();
  });

  const startInstallBtn = container.querySelector<HTMLButtonElement>(
    '[data-testid="btn-start-install"]',
  );
  expect(startInstallBtn).not.toBeNull();
  click(startInstallBtn as HTMLElement);

  const confirmInstallBtn = container.querySelector<HTMLButtonElement>(
    '[data-testid="btn-confirm-install"]',
  );
  expect(confirmInstallBtn).not.toBeNull();
  await act(async () => {
    click(confirmInstallBtn as HTMLElement);
    await Promise.resolve();
    await Promise.resolve();
  });
}

describe('UpdatesPanel restart now action', () => {
  it('renders Restart now button on installed state, enters busy state while relaunching, and calls relaunchApp', async () => {
    let resolveRelaunch: ((value: updaterAdapter.UpdateRelaunchResult) => void) | null = null;
    const relaunchSpy = vi.spyOn(updaterAdapter, 'relaunchApp').mockImplementation(
      () =>
        new Promise<updaterAdapter.UpdateRelaunchResult>((resolve) => {
          resolveRelaunch = resolve;
        }),
    );

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <UpdatesPanel />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    await reachInstalledState(container);

    const restartBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-restart-now"]',
    );
    expect(restartBtn).not.toBeNull();
    expect(restartBtn?.disabled).toBe(false);
    expect(restartBtn?.textContent).toContain(EN.app.updateResultCard.restartNowButton);

    click(restartBtn as HTMLElement);
    expect(relaunchSpy).toHaveBeenCalledTimes(1);
    expect(restartBtn?.disabled).toBe(true);
    expect(restartBtn?.getAttribute('aria-busy')).toBe('true');
    expect(restartBtn?.textContent).toContain(EN.app.updateResultCard.restartingLabel);
    expect(container.querySelector('[data-testid="update-restart-failed-notice"]')).toBeNull();

    await act(async () => {
      resolveRelaunch?.({ kind: 'relaunching' });
      await Promise.resolve();
    });

    expect(container.querySelector('[data-testid="update-restart-failed-notice"]')).toBeNull();
  });

  it('shows manual restart fallback alert and re-enables button when relaunchApp fails or is unavailable', async () => {
    const relaunchSpy = vi
      .spyOn(updaterAdapter, 'relaunchApp')
      .mockResolvedValue({ kind: 'failed', message: 'IPC relaunch blocked' });

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <UpdatesPanel />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    await reachInstalledState(container);

    const restartBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-restart-now"]',
    );
    expect(restartBtn).not.toBeNull();

    await act(async () => {
      click(restartBtn as HTMLElement);
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(relaunchSpy).toHaveBeenCalledTimes(1);
    const notice = container.querySelector('[data-testid="update-restart-failed-notice"]');
    expect(notice).not.toBeNull();
    expect(notice?.getAttribute('role')).toBe('alert');
    expect(notice?.textContent).toContain(EN.app.updateResultCard.restartFailedNotice);
    expect(restartBtn?.disabled).toBe(false);
    expect(restartBtn?.getAttribute('aria-busy')).toBe('false');
  });
});
