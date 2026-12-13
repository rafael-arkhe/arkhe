import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { DEV_LOCAL_PRESET_ID, OFFICIAL_RELEASE_TRUST_ROOT_JSON } from './trust-root-store';
import type {
  AttestationReport,
  OvbVerificationReport,
  TrustRootValidation,
  VerifyApi,
} from './verify-adapter';

const mockVerifyOvbBundle =
  vi.fn<(bytes: Uint8Array, trustRootJson?: string) => Promise<OvbVerificationReport>>();
const mockValidateTrustRoot = vi.fn<(json: string) => Promise<TrustRootValidation>>();
const mockVerifyAttestation = vi.fn<(att: string, tr: string) => Promise<AttestationReport>>();
const mockLoadVerify = vi.fn<() => Promise<VerifyApi>>();

vi.mock('./verify-adapter', () => ({
  loadVerify: () => mockLoadVerify(),
}));

import { App } from './App';
import { DesktopApp } from './DesktopApp';

function buildOvbReport(opts: {
  ok: boolean;
  verdictKind?: 'verified' | 'untrusted_signer' | 'integrity_violation';
}): OvbVerificationReport {
  return {
    ok: opts.ok,
    verdictKind: opts.verdictKind ?? (opts.ok ? 'verified' : 'integrity_violation'),
    passedPhases: opts.ok ? 10 : 9,
    totalPhases: 10,
    passedChecks: opts.ok ? 44 : 43,
    totalChecks: 44,
    phases: [
      {
        number: 3,
        key: 'mldsa65_signature',
        label: '3. Assinatura ML-DSA-65',
        ok: opts.ok,
        passedChecks: opts.ok ? 6 : 5,
        totalChecks: 6,
        checks: [
          {
            id: '3.6',
            label: 'Chave do signatário autorizada na raiz de confiança',
            ok: opts.ok,
            detail: opts.ok
              ? 'Autorizada.'
              : 'Assinante não autorizado na raiz de confiança configurada.',
          },
        ],
        error: opts.ok ? null : 'Assinante não confiável.',
      },
    ],
    receipts: [],
    metadata: {
      formatVersion: 2,
      bundleId: 'aaaa1111bbbb2222',
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: 'cccc3333dddd4444',
      computedMmrRoot: 'cccc3333dddd4444',
      wasmDigest: null,
      policyDigest: null,
      receiptCount: 12,
      archiveBytes: 2048,
    },
    error: opts.ok ? null : 'Assinante não confiável.',
  };
}

function makeMockApi(): VerifyApi {
  return {
    verifyOvbBundle: (bytes, trustRootJson) => mockVerifyOvbBundle(bytes, trustRootJson),
    tamperOvbReceiptByte: async (bytes) => bytes,
    verifyAttestation: (att, tr) => mockVerifyAttestation(att, tr),
    validateTrustRoot: (json) => mockValidateTrustRoot(json),
    dispose: vi.fn(),
  };
}

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await new Promise((resolve) => setTimeout(resolve, 15));
  });
}

describe('Global Trust Root topbar pill, TrustRootDrawer & Unified VerifierShell', () => {
  beforeEach(() => {
    window.localStorage.clear();
    mockVerifyOvbBundle.mockReset();
    mockVerifyOvbBundle.mockResolvedValue(buildOvbReport({ ok: true }));
    mockValidateTrustRoot.mockReset();
    mockValidateTrustRoot.mockImplementation(async (json: string) => {
      if (json.includes('invalid')) {
        return { ok: false, keyCount: 0, fingerprints: [], error: 'Invalid trust root JSON' };
      }
      return {
        ok: true,
        keyCount: 3,
        fingerprints: ['43a7…fd3c', '66be…473a', '0b51…9f2d'],
        error: null,
      };
    });
    mockVerifyAttestation.mockReset();
    mockVerifyAttestation.mockResolvedValue({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    });
    mockLoadVerify.mockReset();
    mockLoadVerify.mockResolvedValue(makeMockApi());
  });

  afterEach(() => {
    cleanupAll();
    vi.restoreAllMocks();
  });

  it('opens TrustRootDrawer from top-bar pill, traps focus, switches profiles to auto-reverify .ovb, restores focus on Escape, and passes axe-core', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <App />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await flushMicrotasks();

    const trigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-topbar-trigger"]',
    );
    expect(trigger).not.toBeNull();
    expect(trigger?.textContent).toContain(EN.trustRoots.presets.officialName);
    expect(trigger?.getAttribute('aria-haspopup')).toBe('dialog');
    expect(trigger?.getAttribute('aria-expanded')).toBe('false');

    // Initial verification used the default active profile from TrustRootProvider
    expect(mockVerifyOvbBundle).toHaveBeenCalledTimes(1);
    expect(mockVerifyOvbBundle.mock.calls[0]?.[1]).toBe(OFFICIAL_RELEASE_TRUST_ROOT_JSON);

    // Open TrustRootDrawer from top-bar pill
    trigger?.focus();
    click(trigger as HTMLElement);
    await flushMicrotasks();

    const drawer = container.querySelector<HTMLElement>('[data-testid="trust-root-drawer"]');
    expect(drawer).not.toBeNull();
    expect(drawer?.getAttribute('role')).toBe('dialog');
    expect(drawer?.getAttribute('aria-modal')).toBe('true');
    expect(trigger?.getAttribute('aria-expanded')).toBe('true');

    const closeBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-drawer-close"]',
    );
    expect(document.activeElement).toBe(closeBtn);

    // Keyboard focus trap: Shift+Tab from first focusable wraps to last focusable inside drawer
    act(() => {
      document.dispatchEvent(
        new KeyboardEvent('keydown', {
          key: 'Tab',
          shiftKey: true,
          bubbles: true,
          cancelable: true,
        }),
      );
    });
    expect(drawer?.contains(document.activeElement)).toBe(true);

    // Axe check with drawer open
    const openAxeResults = await axe.run(container);
    expect(openAxeResults.violations).toEqual([]);

    // Switch profile via drawer -> updates top-bar pill and automatically re-verifies .ovb
    const devLocalBtn = container.querySelector<HTMLButtonElement>(
      `[data-testid="trust-root-use-${DEV_LOCAL_PRESET_ID}"]`,
    );
    expect(devLocalBtn).not.toBeNull();
    click(devLocalBtn as HTMLElement);
    await flushMicrotasks();

    expect(trigger?.textContent).toContain(EN.trustRoots.presets.devLocalName);
    expect(mockVerifyOvbBundle).toHaveBeenCalledTimes(2);
    expect(mockVerifyOvbBundle.mock.calls[1]?.[1]).not.toBe(OFFICIAL_RELEASE_TRUST_ROOT_JSON);

    // Escape closes drawer and restores focus to the top-bar pill
    act(() => {
      document.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }),
      );
    });
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
    expect(trigger?.getAttribute('aria-expanded')).toBe('false');
    expect(document.activeElement).toBe(trigger);
  });

  it('opens TrustRootDrawer from the untrusted signer warning banner button and restores focus on close', async () => {
    mockVerifyOvbBundle.mockResolvedValue(
      buildOvbReport({ ok: false, verdictKind: 'untrusted_signer' }),
    );

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <App />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await flushMicrotasks();

    const warningBanner = container.querySelector('[data-testid="ovb-untrusted-signer-warning"]');
    expect(warningBanner).not.toBeNull();

    const manageBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-untrusted-manage-trust-roots-btn"]',
    );
    expect(manageBtn).not.toBeNull();
    expect(manageBtn?.textContent).toContain(EN.trustRoots.summaryBar.manageButton);

    manageBtn?.focus();
    click(manageBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="trust-root-drawer"]')).not.toBeNull();

    // Closing via Escape restores focus to the banner button when still mounted
    act(() => {
      document.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }),
      );
    });
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
    expect(document.activeElement).toBe(manageBtn);
  });

  it('renders App via VerifierShell with single #ovb-main skip link, persistent topbar pill across tabs, Tabs switching, and zero axe violations', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <App />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await flushMicrotasks();

    // Single skip link pointing to #ovb-main
    const skipLinks = container.querySelectorAll('a[href="#ovb-main"]');
    expect(skipLinks.length).toBe(1);
    expect(container.querySelectorAll('main#ovb-main').length).toBe(1);

    // Retired legacy toggle is absent; topbar pill is present and drawer is closed by default
    expect(container.querySelector('[data-testid="toggle-legacy-mode"]')).toBeNull();
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
    expect(container.querySelector('[data-testid="trust-root-topbar-trigger"]')).not.toBeNull();

    // Deterministic @arkhe/ui Tabs in TopNav
    const ovbTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    const legacyTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );
    expect(ovbTab?.getAttribute('role')).toBe('tab');
    expect(ovbTab?.getAttribute('aria-selected')).toBe('true');
    expect(legacyTab?.getAttribute('role')).toBe('tab');
    expect(legacyTab?.getAttribute('aria-selected')).toBe('false');

    // Keyboard ArrowRight switches deterministically to Legacy JSON tab while keeping topbar pill visible
    ovbTab?.focus();
    act(() => {
      ovbTab?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true, cancelable: true }),
      );
    });
    await flushMicrotasks();

    expect(legacyTab?.getAttribute('aria-selected')).toBe('true');
    expect(container.querySelector('form.app-chamber__form')).not.toBeNull();
    expect(container.querySelector('[data-testid="trust-root-topbar-trigger"]')).not.toBeNull();

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('renders DesktopApp via VerifierShell with top-bar pill across all 5 tabs, TrustRootDrawer, TrustRootsView validation, and zero axe violations', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <DesktopApp />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await flushMicrotasks();

    // Single skip link pointing to #ovb-main
    expect(container.querySelectorAll('a[href="#ovb-main"]').length).toBe(1);
    expect(container.querySelectorAll('main#ovb-main').length).toBe(1);

    // Persistent top-bar trust root pill is visible on DesktopApp
    const desktopTrigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-topbar-trigger"]',
    );
    expect(desktopTrigger).not.toBeNull();
    expect(desktopTrigger?.textContent).toContain(EN.trustRoots.presets.officialName);

    // Open and close drawer on DesktopApp
    click(desktopTrigger as HTMLElement);
    await flushMicrotasks();
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).not.toBeNull();
    act(() => {
      document.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }),
      );
    });
    await flushMicrotasks();
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();

    // All 5 tabs exist
    expect(container.querySelector('[data-testid="nav-tab-ovb"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-legacy-json"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-gguf"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-trust-roots"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-updates"]')).not.toBeNull();

    // Switch to Trust Roots view and verify WASM validation error linkage (preserving TrustRootsView)
    click(container.querySelector('[data-testid="nav-tab-trust-roots"]') as HTMLElement);
    await flushMicrotasks();
    expect(container.querySelector('[data-testid="trust-root-topbar-trigger"]')).not.toBeNull();

    const textarea = container.querySelector<HTMLTextAreaElement>('#trust-root-manager-json');
    expect(textarea).not.toBeNull();
    const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set;
    act(() => {
      if (textarea) {
        setter?.call(textarea, '{invalid');
        textarea.dispatchEvent(new Event('input', { bubbles: true }));
        textarea.dispatchEvent(new Event('change', { bubbles: true }));
      }
    });
    await flushMicrotasks();

    const errorEl = container.querySelector('#trust-root-manager-json-error');
    expect(errorEl?.getAttribute('role')).toBe('alert');
    expect(textarea?.getAttribute('aria-invalid')).toBe('true');
    expect(textarea?.getAttribute('aria-describedby')).toBe('trust-root-manager-json-error');

    // Switch to Updates view
    click(container.querySelector('[data-testid="nav-tab-updates"]') as HTMLElement);
    await flushMicrotasks();
    expect(container.querySelector('[data-testid="updates-view"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="trust-root-topbar-trigger"]')).not.toBeNull();

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });
});
