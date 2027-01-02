import axe from 'axe-core';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanupAll, click, render } from '../../../test/render';
import { EN, LocaleProvider, PT_BR, PT_PT } from '../../i18n';
import { LOCALE_STORAGE_KEY } from '../../i18n/types';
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

describe('TopNav and DesktopApp navigation accessibility', () => {
  beforeEach(() => {
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
  });

  afterEach(() => {
    cleanupAll();
    document.body.style.overflow = '';
  });

  it('translates skip link and tab labels across pt-BR, en, and pt-PT in DesktopApp and passes axe-core', async () => {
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
    const main = container.querySelector<HTMLElement>('main#ovb-main');
    const ggufTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-gguf"]');

    expect(skipLink).not.toBeNull();
    expect(skipLink?.getAttribute('href')).toBe('#ovb-main');
    expect(skipLink?.textContent?.trim()).toBe(PT_BR.app.ovb.skipToMain);
    expect(main).not.toBeNull();
    expect(main?.getAttribute('tabindex')).toBe('-1');
    expect(ggufTab).not.toBeNull();
    expect(ggufTab?.textContent?.trim()).toBe(PT_BR.app.workflows.gguf.navLabel);
    const trustRootsTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-trust-roots"]',
    );
    expect(trustRootsTab).not.toBeNull();
    expect(trustRootsTab?.textContent?.trim()).toBe(PT_BR.app.workflows.trustRoots.navLabel);

    // First focusable element is the skip link
    const focusables = container.querySelectorAll<HTMLElement>(
      'a[href], button:not([disabled]), select:not([disabled]), input:not([disabled]):not([tabindex="-1"]), [tabindex="0"]',
    );
    expect(focusables[0]).toBe(skipLink);

    // Select GGUF tab
    click(ggufTab as HTMLButtonElement);
    expect(ggufTab?.getAttribute('aria-selected')).toBe('true');

    // Switch to English and check labels
    const select = container.querySelector<HTMLSelectElement>('[data-testid="locale-selector"]');
    expect(select).not.toBeNull();
    act(() => {
      if (select) {
        select.value = 'en';
        select.dispatchEvent(new Event('change', { bubbles: true }));
      }
    });
    expect(skipLink?.textContent?.trim()).toBe(EN.app.ovb.skipToMain);
    expect(ggufTab?.textContent?.trim()).toBe(EN.app.workflows.gguf.navLabel);

    // Switch to pt-PT and check labels
    act(() => {
      if (select) {
        select.value = 'pt-PT';
        select.dispatchEvent(new Event('change', { bubbles: true }));
      }
    });
    expect(skipLink?.textContent?.trim()).toBe(PT_PT.app.ovb.skipToMain);
    expect(ggufTab?.textContent?.trim()).toBe(PT_PT.app.workflows.gguf.navLabel);

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('renders no non-interactive fallback action buttons in TopNav when actions prop is omitted', () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <TopNav showSearch={false} showLocaleSelector={false} />
      </LocaleProvider>,
    );

    expect(
      container.querySelector(`[aria-label="${EN.shell.topNav.actions.terminal}"]`),
    ).toBeNull();
    expect(container.querySelector(`[aria-label="${EN.shell.topNav.actions.shield}"]`)).toBeNull();
    expect(container.querySelector(`[aria-label="${EN.shell.topNav.actions.vault}"]`)).toBeNull();
  });
});
