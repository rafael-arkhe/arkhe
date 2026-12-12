import axe from 'axe-core';
import { act, useId, useRef, useState } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanupAll, click, render } from '../../../test/render';
import { EN, LocaleProvider, PT_BR, PT_PT } from '../../i18n';
import { LOCALE_STORAGE_KEY } from '../../i18n/types';
import { SideNav } from './SideNav';
import { TopNav } from './TopNav';

vi.mock('../../app/verify-adapter', () => ({
  loadVerify: vi.fn(async () => ({
    verifyAttestation: vi.fn(async () => ({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    })),
    validateTrustRoot: vi.fn(async () => ({
      ok: true,
      keyCount: 1,
      fingerprints: ['aabbcc'],
      error: null,
    })),
    verifyOvbBundle: vi.fn(async () => ({
      ok: true,
      passedPhases: 10,
      totalPhases: 10,
      passedChecks: 44,
      totalChecks: 44,
      phases: [],
      receipts: [],
      metadata: {
        formatVersion: 2,
        bundleId: 'deadbeef',
        algorithm: 'ML-DSA-65 / BLAKE3',
        mmrRoot: 'cafebabe',
        computedMmrRoot: 'cafebabe',
        wasmDigest: null,
        policyDigest: null,
        receiptCount: 0,
        archiveBytes: 128,
      },
      error: null,
    })),
    tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
    dispose: vi.fn(),
  })),
}));

import { DesktopApp } from '../../app/DesktopApp';

function ControlledShellHarness() {
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [active, setActive] = useState<'overview' | 'models' | 'settings'>('overview');
  const drawerId = useId();
  const triggerRef = useRef<HTMLButtonElement | null>(null);

  return (
    <LocaleProvider>
      <TopNav
        skipToMainHref="#harness-main"
        menuExpanded={drawerOpen}
        menuControlsId={drawerId}
        menuTriggerRef={triggerRef}
        onMenuClick={() => setDrawerOpen((open) => !open)}
        showModeToggle={false}
        showSearch={false}
        statusSlot={null}
      />
      <SideNav
        items={[
          { id: 'overview', label: 'Overview' },
          { id: 'models', label: 'Models' },
          { id: 'settings', label: 'Settings' },
        ]}
        active={active}
        onSelect={setActive}
        drawerId={drawerId}
        drawerOpen={drawerOpen}
        onDrawerOpenChange={setDrawerOpen}
        returnFocusRef={triggerRef}
        showMobileTrigger={false}
      />
      <main id="harness-main" tabIndex={-1}>
        <span data-testid="active-tab">{active}</span>
      </main>
    </LocaleProvider>
  );
}

describe('TopNav and responsive SideNav drawer accessibility', () => {
  beforeEach(() => {
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
  });

  afterEach(() => {
    cleanupAll();
    document.body.style.overflow = '';
  });

  it('opens drawer from TopNav trigger, traps focus, closes on Escape or selection, and restores focus', async () => {
    const { container } = render(<ControlledShellHarness />);

    const trigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="topnav-menu-trigger"]',
    );
    expect(trigger).not.toBeNull();
    expect(trigger?.getAttribute('aria-expanded')).toBe('false');
    expect(trigger?.getAttribute('aria-label')).toBe(PT_BR.shell.sideNav.openDrawerAriaLabel);
    const controlsId = trigger?.getAttribute('aria-controls');
    expect(controlsId).toBeTruthy();

    // Open drawer
    click(trigger as HTMLButtonElement);
    expect(trigger?.getAttribute('aria-expanded')).toBe('true');

    const drawer = container.querySelector<HTMLElement>('[data-testid="sidenav-drawer"]');
    expect(drawer).not.toBeNull();
    expect(drawer?.id).toBe(controlsId);
    expect(drawer?.getAttribute('role')).toBe('dialog');
    expect(drawer?.getAttribute('aria-modal')).toBe('true');

    const closeBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="sidenav-drawer-close"]',
    );
    expect(document.activeElement).toBe(closeBtn);

    // Tab wraps around inside drawer
    const lastTabBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-drawer-settings"]',
    );
    act(() => {
      lastTabBtn?.focus();
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', bubbles: true }));
    });
    expect(document.activeElement).toBe(closeBtn);

    // Shift+Tab from first element wraps to last
    act(() => {
      document.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true }),
      );
    });
    expect(document.activeElement).toBe(lastTabBtn);

    // axe-core passes while drawer is open
    const openAxe = await axe.run(container);
    expect(openAxe.violations).toEqual([]);

    // Escape closes drawer and restores focus to trigger
    act(() => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(container.querySelector('[data-testid="sidenav-drawer"]')).toBeNull();
    expect(trigger?.getAttribute('aria-expanded')).toBe('false');
    expect(document.activeElement).toBe(trigger);

    // Reopen and select item -> closes drawer, updates active tab, restores focus
    click(trigger as HTMLButtonElement);
    const modelsBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-drawer-models"]',
    );
    expect(modelsBtn).not.toBeNull();
    click(modelsBtn as HTMLButtonElement);

    expect(container.querySelector('[data-testid="sidenav-drawer"]')).toBeNull();
    expect(container.querySelector('[data-testid="active-tab"]')?.textContent).toBe('models');
    expect(document.activeElement).toBe(trigger);
  });

  it('translates skip link and drawer labels across pt-BR, en, and pt-PT in DesktopApp and passes axe-core', async () => {
    const { container } = render(
      <LocaleProvider>
        <DesktopApp />
      </LocaleProvider>,
    );

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    const skipLink = container.querySelector<HTMLAnchorElement>('[data-testid="topnav-skip-link"]');
    const main = container.querySelector<HTMLElement>('main#desktop-main');
    const trigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="topnav-menu-trigger"]',
    );

    expect(skipLink).not.toBeNull();
    expect(skipLink?.getAttribute('href')).toBe('#desktop-main');
    expect(skipLink?.textContent?.trim()).toBe(PT_BR.shell.topNav.skipToMain);
    expect(main).not.toBeNull();
    expect(main?.getAttribute('tabindex')).toBe('-1');
    expect(trigger).not.toBeNull();

    // First focusable element is the skip link
    const focusables = container.querySelectorAll<HTMLElement>(
      'a[href], button:not([disabled]), select:not([disabled]), input:not([disabled]):not([tabindex="-1"]), [tabindex="0"]',
    );
    expect(focusables[0]).toBe(skipLink);

    // Open drawer and check pt-BR labels
    click(trigger as HTMLButtonElement);
    expect(container.querySelector('[data-testid="sidenav-drawer"]')?.textContent).toContain(
      PT_BR.shell.sideNav.drawerTitle,
    );
    expect(
      container.querySelector('[data-testid="sidenav-drawer-close"]')?.getAttribute('aria-label'),
    ).toBe(PT_BR.shell.sideNav.closeDrawerAriaLabel);

    // Select Trust Roots from drawer
    const trustRootsBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-drawer-trust-roots"]',
    );
    expect(trustRootsBtn).not.toBeNull();
    click(trustRootsBtn as HTMLButtonElement);
    expect(container.querySelector('[data-testid="sidenav-drawer"]')).toBeNull();
    expect(document.activeElement).toBe(trigger);

    // Switch to English and check labels
    const select = container.querySelector<HTMLSelectElement>('[data-testid="locale-selector"]');
    expect(select).not.toBeNull();
    act(() => {
      if (select) {
        select.value = 'en';
        select.dispatchEvent(new Event('change', { bubbles: true }));
      }
    });
    expect(skipLink?.textContent?.trim()).toBe(EN.shell.topNav.skipToMain);
    expect(trigger?.getAttribute('aria-label')).toBe(EN.shell.sideNav.openDrawerAriaLabel);

    // Switch to pt-PT and check labels
    act(() => {
      if (select) {
        select.value = 'pt-PT';
        select.dispatchEvent(new Event('change', { bubbles: true }));
      }
    });
    expect(skipLink?.textContent?.trim()).toBe(PT_PT.shell.topNav.skipToMain);
    expect(trigger?.getAttribute('aria-label')).toBe(PT_PT.shell.sideNav.openDrawerAriaLabel);

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });
});
