import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { DEV_LOCAL_PRESET_ID, OFFICIAL_RELEASE_TRUST_ROOT_JSON } from './trust-root-store';
import type {
  AttestationReport,
  OvbBundleInput,
  OvbVerificationReport,
  TrustRootValidation,
  VerifyApi,
} from './verify-adapter';
import { readOvbBundleBytes } from './verify-protocol';

const mockVerifyOvbBundle =
  vi.fn<(bytes: OvbBundleInput, trustRootJson?: string) => Promise<OvbVerificationReport>>();
const mockValidateTrustRoot = vi.fn<(json: string) => Promise<TrustRootValidation>>();
const mockVerifyAttestation = vi.fn<(att: string, tr: string) => Promise<AttestationReport>>();
const mockLoadVerify = vi.fn<() => Promise<VerifyApi>>();

vi.mock('./verify-adapter', () => ({
  loadVerify: () => mockLoadVerify(),
}));

import { App } from './App';
import { DesktopApp } from './DesktopApp';
import { TrustRootProvider } from './TrustRootProvider';
import { OvbVerifierPanel } from './verification/OvbVerifierPanel';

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
    tamperOvbReceiptByte: async (bytes) => readOvbBundleBytes(bytes),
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

describe('Inline Trust Root bar & Unified VerifierShell', () => {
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

  it('renders collapsible Trust Root bar above .ovb dropzone, collapsed by default, and re-verifies on profile switch', async () => {
    const api = makeMockApi();
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <TrustRootProvider>
            <OvbVerifierPanel wasm={{ kind: 'ready', api }} />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    await flushMicrotasks();

    const trustRootBar = container.querySelector<HTMLElement>(
      '[data-testid="trust-root-selector"]',
    );
    const dropzone = container.querySelector<HTMLElement>('[data-testid="ovb-dropzone"]');
    const toggleBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-toggle-btn"]',
    );
    const expandedBody = container.querySelector<HTMLElement>(
      '[data-testid="trust-root-expanded-body"]',
    );

    expect(trustRootBar).not.toBeNull();
    expect(dropzone).not.toBeNull();
    expect(toggleBtn?.getAttribute('aria-expanded')).toBe('false');
    expect(expandedBody?.hidden).toBe(true);

    // Trust Root bar appears before the .ovb dropzone in DOM order
    expect(
      (trustRootBar as HTMLElement).compareDocumentPosition(dropzone as HTMLElement) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();

    // Initial verification used the default active profile from TrustRootProvider
    expect(mockVerifyOvbBundle).toHaveBeenCalledTimes(1);
    expect(mockVerifyOvbBundle.mock.calls[0]?.[1]).toBe(OFFICIAL_RELEASE_TRUST_ROOT_JSON);

    // Switch profile via inline <select> -> triggers re-verification automatically
    const select = container.querySelector<HTMLSelectElement>(
      '[data-testid="trust-root-profile-select"]',
    );
    expect(select).not.toBeNull();
    act(() => {
      if (select) {
        select.value = DEV_LOCAL_PRESET_ID;
        select.dispatchEvent(new Event('change', { bubbles: true }));
      }
    });
    await flushMicrotasks();

    expect(mockVerifyOvbBundle).toHaveBeenCalledTimes(2);
    expect(mockVerifyOvbBundle.mock.calls[1]?.[1]).not.toBe(OFFICIAL_RELEASE_TRUST_ROOT_JSON);
  });

  it('expands and focuses the Trust Root profile select when clicking Configure trust root in untrusted signer warning', async () => {
    mockVerifyOvbBundle.mockResolvedValue(
      buildOvbReport({ ok: false, verdictKind: 'untrusted_signer' }),
    );
    const api = makeMockApi();

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <TrustRootProvider>
            <OvbVerifierPanel wasm={{ kind: 'ready', api }} />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    await flushMicrotasks();

    const warningBanner = container.querySelector('[data-testid="ovb-untrusted-signer-warning"]');
    expect(warningBanner).not.toBeNull();

    const configureBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-configure-trust-root-btn"]',
    );
    expect(configureBtn).not.toBeNull();
    expect(configureBtn?.textContent).toContain(EN.app.ovb.configureTrustRootButton);

    const toggleBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-toggle-btn"]',
    );
    expect(toggleBtn?.getAttribute('aria-expanded')).toBe('false');

    click(configureBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(toggleBtn?.getAttribute('aria-expanded')).toBe('true');
    const select = container.querySelector<HTMLSelectElement>(
      '[data-testid="trust-root-profile-select"]',
    );
    expect(document.activeElement).toBe(select);
  });

  it('renders App via VerifierShell with single #ovb-main skip link, Tabs switching, no toggle-legacy-mode, no TrustRootDrawer, and zero axe violations', async () => {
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

    // Retired legacy toggle and TrustRootDrawer are absent
    expect(container.querySelector('[data-testid="toggle-legacy-mode"]')).toBeNull();
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
    expect(container.querySelector('[data-testid="trust-root-topbar-trigger"]')).toBeNull();

    // Deterministic @arkhe/ui Tabs in TopNav
    const ovbTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    const legacyTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );
    expect(ovbTab?.getAttribute('role')).toBe('tab');
    expect(ovbTab?.getAttribute('aria-selected')).toBe('true');
    expect(legacyTab?.getAttribute('role')).toBe('tab');
    expect(legacyTab?.getAttribute('aria-selected')).toBe('false');

    // Keyboard ArrowRight switches deterministically to Legacy JSON tab
    ovbTab?.focus();
    act(() => {
      ovbTab?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true, cancelable: true }),
      );
    });
    await flushMicrotasks();

    expect(legacyTab?.getAttribute('aria-selected')).toBe('true');
    expect(container.querySelector('form.app-chamber__form')).not.toBeNull();

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('renders DesktopApp via VerifierShell with single #ovb-main skip link, 5 modular workflow tabs, TrustRootsView validation, and zero axe violations', async () => {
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

    // All 5 tabs exist
    expect(container.querySelector('[data-testid="nav-tab-ovb"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-legacy-json"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-gguf"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-trust-roots"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-updates"]')).not.toBeNull();

    // Switch to Trust Roots view and verify WASM validation error linkage
    click(container.querySelector('[data-testid="nav-tab-trust-roots"]') as HTMLElement);
    await flushMicrotasks();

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

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });
});
