import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { EN } from '../i18n/en';
import {
  DEFAULT_PRESET_ID,
  DEV_LOCAL_PRESET_ID,
  OFFICIAL_RELEASE_TRUST_ROOT_JSON,
} from './trust-root-store';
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
  verdictKind?: OvbVerificationReport['verdictKind'];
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

describe('Shared Trust Roots tab & Unified VerifierShell', () => {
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
        keyCount: 4,
        fingerprints: ['43a7…fd3c', '66be…473a', '0b51…9f2d', '9f1e…2a4b'],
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

  it('renders a compact read-only active trust root strip above .ovb dropzone with Manage profiles action', async () => {
    const api = makeMockApi();
    const onOpenTrustRoots = vi.fn();
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <TrustRootProvider>
            <OvbVerifierPanel wasm={{ kind: 'ready', api }} onOpenTrustRoots={onOpenTrustRoots} />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    await flushMicrotasks();

    const strip = container.querySelector<HTMLElement>(
      '[data-testid="ovb-active-trust-root-strip"]',
    );
    const dropzone = container.querySelector<HTMLElement>('[data-testid="ovb-dropzone"]');
    const profileName = container.querySelector<HTMLElement>(
      '[data-testid="ovb-active-trust-root-name"]',
    );
    const statusBadge = container.querySelector<HTMLElement>(
      '[data-testid="ovb-active-trust-root-status"]',
    );
    const manageBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-active-trust-root-manage-btn"]',
    );

    expect(strip).not.toBeNull();
    expect(dropzone).not.toBeNull();
    expect(profileName?.textContent).toBe(EN.trustRoots.presets.officialName);
    expect(statusBadge?.textContent).toBe(EN.trustRoots.summaryBar.validKeys(4));
    expect(manageBtn?.textContent).toBe(EN.trustRoots.summaryBar.manageButton);

    // Active trust root strip appears before the .ovb dropzone in DOM order
    expect(
      (strip as HTMLElement).compareDocumentPosition(dropzone as HTMLElement) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();

    // No inline TrustRootSelector CRUD controls embedded inside OvbVerifierPanel
    expect(container.querySelector('[data-testid="trust-root-selector"]')).toBeNull();

    // Initial verification used the default active profile from TrustRootProvider
    expect(mockVerifyOvbBundle).toHaveBeenCalledTimes(1);
    expect(mockVerifyOvbBundle.mock.calls[0]?.[1]).toBe(OFFICIAL_RELEASE_TRUST_ROOT_JSON);

    click(manageBtn as HTMLButtonElement);
    expect(onOpenTrustRoots).toHaveBeenCalledTimes(1);
  });

  it('invokes onOpenTrustRoots when clicking Manage profiles in the untrusted signer warning banner', async () => {
    mockVerifyOvbBundle.mockResolvedValue(
      buildOvbReport({ ok: false, verdictKind: 'untrusted_signer' }),
    );
    const api = makeMockApi();
    const onOpenTrustRoots = vi.fn();

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <TrustRootProvider>
            <OvbVerifierPanel wasm={{ kind: 'ready', api }} onOpenTrustRoots={onOpenTrustRoots} />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    await flushMicrotasks();

    const warningBanner = container.querySelector('[data-testid="ovb-untrusted-signer-warning"]');
    expect(warningBanner).not.toBeNull();

    const manageBtn = warningBanner?.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-untrusted-manage-trust-roots-btn"]',
    );
    expect(manageBtn).not.toBeNull();
    expect(manageBtn?.textContent).toBe(EN.trustRoots.summaryBar.manageButton);

    click(manageBtn as HTMLButtonElement);
    expect(onOpenTrustRoots).toHaveBeenCalledTimes(1);
  });

  it('renders App via VerifierShell with 2 tabs (no Trust Roots tab), opens TrustRootDrawer from untrusted warning, marks stale on profile switch, and passes axe', async () => {
    mockVerifyOvbBundle.mockImplementation(async (_bytes, trustRootJson) =>
      trustRootJson === OFFICIAL_RELEASE_TRUST_ROOT_JSON
        ? buildOvbReport({ ok: false, verdictKind: 'untrusted_signer' })
        : buildOvbReport({ ok: true }),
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

    // Single skip link pointing to #ovb-main
    expect(container.querySelectorAll('a[href="#ovb-main"]').length).toBe(1);
    expect(container.querySelectorAll('main#ovb-main').length).toBe(1);

    // Retired legacy toggle and trust-roots tab are absent; topbar pill is present and drawer is closed by default
    expect(container.querySelector('[data-testid="toggle-legacy-mode"]')).toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-trust-roots"]')).toBeNull();
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
    expect(container.querySelector('[data-testid="trust-root-topbar-trigger"]')).not.toBeNull();

    // Deterministic @arkhe/ui Tabs in TopNav (2 tabs: OVB, Legacy JSON)
    const ovbTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    const legacyTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );
    expect(ovbTab?.getAttribute('role')).toBe('tab');
    expect(ovbTab?.getAttribute('aria-selected')).toBe('true');
    expect(legacyTab?.getAttribute('role')).toBe('tab');
    expect(legacyTab?.getAttribute('aria-selected')).toBe('false');

    // Clicking Manage profiles in the untrusted signer warning opens TrustRootDrawer over the current screen
    const untrustedManageBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-untrusted-manage-trust-roots-btn"]',
    );
    expect(untrustedManageBtn).not.toBeNull();
    click(untrustedManageBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="trust-root-drawer"]')).not.toBeNull();
    expect(ovbTab?.getAttribute('aria-selected')).toBe('true');

    // Switch profile in TrustRootDrawer to dev-local
    const useDevLocalBtn = container.querySelector<HTMLButtonElement>(
      `[data-testid="trust-root-use-${DEV_LOCAL_PRESET_ID}"]`,
    );
    expect(useDevLocalBtn).not.toBeNull();
    click(useDevLocalBtn as HTMLButtonElement);
    await flushMicrotasks();

    // Close drawer -> active profile updates and single-bundle auto re-verification clears untrusted warning
    const closeBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-drawer-close"]',
    );
    expect(closeBtn).not.toBeNull();
    click(closeBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
    expect(container.querySelector('[data-testid="ovb-active-trust-root-name"]')?.textContent).toBe(
      EN.trustRoots.presets.devLocalName,
    );
    expect(container.querySelector('[data-testid="ovb-stale-trust-root-banner"]')).toBeNull();
    expect(container.querySelector('[data-testid="ovb-untrusted-signer-warning"]')).toBeNull();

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
    expect(container.querySelector('#trust-root')).toBeNull();
    expect(
      container.querySelector('[data-testid="legacy-active-trust-root-strip"]'),
    ).not.toBeNull();
    expect(container.querySelector('[data-testid="trust-root-topbar-trigger"]')).not.toBeNull();

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('renders DesktopApp via VerifierShell with 4 workflow tabs (no Trust Roots tab), opens TrustRootDrawer, validates JSON with DiagnosticText, and passes axe', async () => {
    mockVerifyOvbBundle.mockResolvedValue(
      buildOvbReport({ ok: false, verdictKind: 'untrusted_signer' }),
    );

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

    // 4 workflow tabs exist; trust-roots tab is removed
    expect(container.querySelector('[data-testid="nav-tab-ovb"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-legacy-json"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-gguf"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-trust-roots"]')).toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-updates"]')).not.toBeNull();

    // Clicking Manage profiles in the untrusted signer warning opens TrustRootDrawer
    const untrustedManageBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-untrusted-manage-trust-roots-btn"]',
    );
    expect(untrustedManageBtn).not.toBeNull();
    click(untrustedManageBtn as HTMLButtonElement);
    await flushMicrotasks();
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).not.toBeNull();

    // Duplicate read-only preset into an editable custom profile and validate invalid JSON via DiagnosticText
    const duplicateBtn = container.querySelector<HTMLButtonElement>(
      `[data-testid="trust-root-duplicate-${DEFAULT_PRESET_ID}"]`,
    );
    expect(duplicateBtn).not.toBeNull();
    click(duplicateBtn as HTMLButtonElement);
    await flushMicrotasks();

    const textarea = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="trust-root-drawer-editor-json"]',
    );
    expect(textarea).not.toBeNull();
    const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set;
    act(() => {
      if (textarea) {
        setter?.call(textarea, '{invalid');
        textarea.dispatchEvent(new Event('input', { bubbles: true }));
        textarea.dispatchEvent(new Event('change', { bubbles: true }));
      }
    });
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 300));
    });
    await flushMicrotasks();

    const errorEl = container.querySelector(
      '[data-testid="trust-root-drawer-editor-validation-error"]',
    );
    expect(errorEl?.getAttribute('role')).toBe('alert');
    expect(textarea?.getAttribute('aria-invalid')).toBe('true');

    // Close drawer and switch to Updates view
    click(container.querySelector('[data-testid="trust-root-drawer-close"]') as HTMLElement);
    await flushMicrotasks();
    click(container.querySelector('[data-testid="nav-tab-updates"]') as HTMLElement);
    await flushMicrotasks();
    expect(container.querySelector('[data-testid="updates-view"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="trust-root-topbar-trigger"]')).not.toBeNull();

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });
});
