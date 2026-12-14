import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { VALID_SAMPLE_ATTESTATION_JSON, VALID_SAMPLE_TRUST_ROOT_JSON } from './sample-fixtures';
import {
  BUILT_IN_TRUST_ROOT_PRESETS,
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
import { LegacyAttestationPanel } from './verification/LegacyAttestationPanel';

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

  it('renders App via VerifierShell with 3 tabs including Trust Roots, switches from untrusted warning to TrustRootsView, marks stale on return, and passes axe', async () => {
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

    // Retired legacy toggle is absent; topbar pill is present and drawer is closed by default
    expect(container.querySelector('[data-testid="toggle-legacy-mode"]')).toBeNull();
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
    expect(container.querySelector('[data-testid="trust-root-topbar-trigger"]')).not.toBeNull();

    // Deterministic @arkhe/ui Tabs in TopNav (3 tabs: OVB, Legacy JSON, Trust Roots)
    const ovbTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    const legacyTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );
    const trustRootsTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-trust-roots"]',
    );
    expect(ovbTab?.getAttribute('role')).toBe('tab');
    expect(ovbTab?.getAttribute('aria-selected')).toBe('true');
    expect(legacyTab?.getAttribute('role')).toBe('tab');
    expect(trustRootsTab?.getAttribute('role')).toBe('tab');
    expect(trustRootsTab?.getAttribute('aria-selected')).toBe('false');

    // Clicking Manage profiles in the untrusted signer warning opens the Trust Roots tab
    const untrustedManageBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-untrusted-manage-trust-roots-btn"]',
    );
    expect(untrustedManageBtn).not.toBeNull();
    click(untrustedManageBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(trustRootsTab?.getAttribute('aria-selected')).toBe('true');
    expect(container.querySelector('[data-testid="trust-roots-view"]')).not.toBeNull();

    // Switch profile in TrustRootsView to dev-local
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

    // Return to .ovb tab -> stale banner is shown and Re-verify all updates verdict
    click(ovbTab as HTMLButtonElement);
    await flushMicrotasks();

    expect(ovbTab?.getAttribute('aria-selected')).toBe('true');
    expect(container.querySelector('[data-testid="ovb-active-trust-root-name"]')?.textContent).toBe(
      EN.trustRoots.presets.devLocalName,
    );
    const staleBanner = container.querySelector('[data-testid="ovb-stale-trust-root-banner"]');
    expect(staleBanner).not.toBeNull();

    const reverifyStaleBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-reverify-stale-all"]',
    );
    expect(reverifyStaleBtn).not.toBeNull();
    click(reverifyStaleBtn as HTMLButtonElement);
    await flushMicrotasks();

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
    expect(container.querySelector('[data-testid="trust-root-topbar-trigger"]')).not.toBeNull();

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('renders DesktopApp via VerifierShell with 5 workflow tabs, wires onOpenTrustRoots to TrustRootsView, validates JSON, and passes axe', async () => {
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

    // Clicking topbar pill on DesktopApp switches to the Trust Roots tab without opening a drawer
    expect(desktopTrigger?.getAttribute('aria-haspopup')).toBeNull();
    click(desktopTrigger as HTMLElement);
    await flushMicrotasks();
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
    expect(
      container.querySelector('[data-testid="nav-tab-trust-roots"]')?.getAttribute('aria-selected'),
    ).toBe('true');

    // Return to OVB tab to verify untrusted signer Manage button also routes to Trust Roots
    click(container.querySelector('[data-testid="nav-tab-ovb"]') as HTMLElement);
    await flushMicrotasks();

    // All 5 tabs exist
    expect(container.querySelector('[data-testid="nav-tab-ovb"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-legacy-json"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-gguf"]')).not.toBeNull();
    const trustRootsTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-trust-roots"]',
    );
    expect(trustRootsTab).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-updates"]')).not.toBeNull();

    // Clicking Manage profiles in the untrusted signer warning opens Trust Roots tab
    const untrustedManageBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-untrusted-manage-trust-roots-btn"]',
    );
    expect(untrustedManageBtn).not.toBeNull();
    click(untrustedManageBtn as HTMLButtonElement);
    await flushMicrotasks();
    expect(container.querySelector('[data-testid="trust-root-topbar-trigger"]')).not.toBeNull();

    expect(trustRootsTab?.getAttribute('aria-selected')).toBe('true');
    expect(container.querySelector('[data-testid="trust-roots-view"]')).not.toBeNull();

    // Built-in preset locks #trust-root-manager-json until duplicated as a custom profile
    const textarea = container.querySelector<HTMLTextAreaElement>('#trust-root-manager-json');
    expect(textarea).not.toBeNull();
    expect(textarea?.readOnly).toBe(true);
    expect(container.querySelector('[data-testid="trust-root-readonly-banner"]')).not.toBeNull();

    const duplicateBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-duplicate-btn"]',
    );
    expect(duplicateBtn).not.toBeNull();
    click(duplicateBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(textarea?.readOnly).toBe(false);
    expect(container.querySelector('[data-testid="trust-root-readonly-banner"]')).toBeNull();

    // Verify WASM validation error linkage in TrustRootsView on editable custom profile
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

    const errorEl = container.querySelector('#trust-root-manager-json-error');
    expect(errorEl?.getAttribute('role')).toBe('alert');
    expect(textarea?.getAttribute('aria-invalid')).toBe('true');
    expect(textarea?.getAttribute('aria-describedby')).toBe('trust-root-manager-json-error');

    // Verify active profile select switches back to default preset
    const select = container.querySelector<HTMLSelectElement>(
      '[data-testid="trust-root-profile-select"]',
    );
    expect(select).not.toBeNull();
    act(() => {
      if (select) {
        select.value = DEFAULT_PRESET_ID;
        select.dispatchEvent(new Event('change', { bubbles: true }));
      }
    });
    await flushMicrotasks();
    expect(select?.value).toBe(DEFAULT_PRESET_ID);
    expect(textarea?.readOnly).toBe(true);

    // Switch to Updates view
    click(container.querySelector('[data-testid="nav-tab-updates"]') as HTMLElement);
    await flushMicrotasks();
    expect(container.querySelector('[data-testid="updates-view"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="trust-root-topbar-trigger"]')).not.toBeNull();

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });
});

describe('Legacy trust root draft state & report exports', () => {
  const customTrustRootJson =
    '["1111111111111111111111111111111111111111111111111111111111111111"]';
  const devLocalTrustRootJson =
    BUILT_IN_TRUST_ROOT_PRESETS.find((preset) => preset.id === DEV_LOCAL_PRESET_ID)
      ?.trustRootJson ?? '';

  function setTextareaValue(textarea: HTMLTextAreaElement, value: string): void {
    const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set;
    act(() => {
      setter?.call(textarea, value);
      textarea.dispatchEvent(new Event('input', { bubbles: true }));
      textarea.dispatchEvent(new Event('change', { bubbles: true }));
    });
  }

  beforeEach(() => {
    window.localStorage.clear();
    mockVerifyOvbBundle.mockReset();
    mockVerifyOvbBundle.mockResolvedValue(buildOvbReport({ ok: true }));
    mockValidateTrustRoot.mockReset();
    mockValidateTrustRoot.mockResolvedValue({
      ok: true,
      keyCount: 3,
      fingerprints: ['8a88…6f5c', '8139…b394', 'ed49…37d1'],
      error: null,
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

  it('supports textarea edits, file drops, non-stale Load sample, and profile switching on web App', async () => {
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

    // Switch to Legacy JSON tab
    const legacyTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );
    expect(legacyTab).not.toBeNull();
    click(legacyTab as HTMLButtonElement);
    await flushMicrotasks();

    // Expand manual JSON editor
    const manualToggle = container.querySelector<HTMLButtonElement>(
      'button[aria-controls="manual-json-editor"]',
    );
    expect(manualToggle).not.toBeNull();
    click(manualToggle as HTMLButtonElement);
    await flushMicrotasks();

    // Edit trust root textarea -> updates both LegacyAttestationPanel and TrustRootSelector
    const trustRootTextarea = container.querySelector<HTMLTextAreaElement>('#trust-root');
    expect(trustRootTextarea).not.toBeNull();
    expect(trustRootTextarea?.value).toBe(OFFICIAL_RELEASE_TRUST_ROOT_JSON);

    setTextareaValue(trustRootTextarea as HTMLTextAreaElement, customTrustRootJson);
    await flushMicrotasks();

    expect(trustRootTextarea?.value).toBe(customTrustRootJson);
    // TrustRootSelector sees the dirty draft and renders Save as profile
    expect(container.querySelector('[data-testid="trust-root-save-manual-btn"]')).not.toBeNull();

    // Submit form -> verifyAttestation receives edited trust root JSON and creates non-stale report
    const submitBtn = container.querySelector<HTMLButtonElement>('button[type="submit"]');
    expect(submitBtn).not.toBeNull();
    click(submitBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(mockVerifyAttestation).toHaveBeenCalledWith(
      VALID_SAMPLE_ATTESTATION_JSON,
      customTrustRootJson,
    );
    const reportCard = container.querySelector<HTMLElement>(
      '[data-testid="legacy-attestation-report"]',
    );
    expect(reportCard).not.toBeNull();
    expect(reportCard?.getAttribute('data-stale')).toBeNull();

    // Switching active profile in TrustRootSelector overwrites draft and marks prior report stale
    const profileSelect = container.querySelector<HTMLSelectElement>(
      '[data-testid="trust-root-profile-select"]',
    );
    expect(profileSelect).not.toBeNull();
    act(() => {
      if (profileSelect) {
        profileSelect.value = DEV_LOCAL_PRESET_ID;
        profileSelect.dispatchEvent(new Event('change', { bubbles: true }));
      }
    });
    await flushMicrotasks();

    expect(trustRootTextarea?.value).toBe(devLocalTrustRootJson);
    expect(reportCard?.getAttribute('data-stale')).toBe('true');

    // Drop a trust root .json file -> updates draft trust root
    const droppedTrustRootJson =
      '["2222222222222222222222222222222222222222222222222222222222222222"]';
    const fileInput = container.querySelector<HTMLInputElement>(
      '.ovb-legacy input[type="file"][multiple]',
    );
    expect(fileInput).not.toBeNull();
    const droppedFile = new File([droppedTrustRootJson], 'custom-trust-root.json', {
      type: 'application/json',
    });
    if (typeof droppedFile.text !== 'function') {
      Object.defineProperty(droppedFile, 'text', {
        value: async () => droppedTrustRootJson,
      });
    }
    Object.defineProperty(fileInput, 'files', {
      value: [droppedFile],
      configurable: true,
    });
    act(() => {
      fileInput?.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await flushMicrotasks();

    expect(trustRootTextarea?.value).toBe(droppedTrustRootJson);

    // Click Load valid sample -> updates trust root to sample fixture and produces a non-stale report
    const loadSampleBtn = Array.from(container.querySelectorAll<HTMLButtonElement>('button')).find(
      (btn) => btn.textContent?.trim() === EN.app.attestationForm.loadSampleButton,
    );
    expect(loadSampleBtn).not.toBeNull();
    click(loadSampleBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(trustRootTextarea?.value).toBe(VALID_SAMPLE_TRUST_ROOT_JSON);
    expect(reportCard?.getAttribute('data-stale')).toBeNull();

    // Switching active profile in TrustRootDrawer overwrites draft and marks prior report stale
    const topbarTrigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-topbar-trigger"]',
    );
    expect(topbarTrigger).not.toBeNull();
    click(topbarTrigger as HTMLButtonElement);
    await flushMicrotasks();

    const drawer = container.querySelector<HTMLElement>('[data-testid="trust-root-drawer"]');
    expect(drawer).not.toBeNull();
    const drawerUseOfficialBtn = drawer?.querySelector<HTMLButtonElement>(
      `[data-testid="trust-root-use-${DEFAULT_PRESET_ID}"]`,
    );
    expect(drawerUseOfficialBtn).not.toBeNull();
    click(drawerUseOfficialBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(trustRootTextarea?.value).toBe(OFFICIAL_RELEASE_TRUST_ROOT_JSON);
    expect(reportCard?.getAttribute('data-stale')).toBe('true');
  });

  it('supports textarea edits, non-stale Load sample, and report JSON copy/download on DesktopApp', async () => {
    const writeText = vi.fn<(text: string) => Promise<void>>().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    const createdUrls: string[] = [];
    const revokedUrls: string[] = [];
    const origCreateObjectURL = URL.createObjectURL;
    const origRevokeObjectURL = URL.revokeObjectURL;
    URL.createObjectURL = vi.fn(() => {
      const url = 'blob:legacy-report-test';
      createdUrls.push(url);
      return url;
    });
    URL.revokeObjectURL = vi.fn((url: string) => {
      revokedUrls.push(url);
    });
    const anchorClickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(() => undefined);

    try {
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

      const legacyTab = container.querySelector<HTMLButtonElement>(
        '[data-testid="nav-tab-legacy-json"]',
      );
      click(legacyTab as HTMLButtonElement);
      await flushMicrotasks();

      // DesktopApp opens manual editor by default
      const trustRootTextarea = container.querySelector<HTMLTextAreaElement>('#trust-root');
      expect(trustRootTextarea).not.toBeNull();
      setTextareaValue(trustRootTextarea as HTMLTextAreaElement, customTrustRootJson);
      await flushMicrotasks();
      expect(trustRootTextarea?.value).toBe(customTrustRootJson);

      // Load valid sample -> non-stale report
      const loadSampleBtn = Array.from(
        container.querySelectorAll<HTMLButtonElement>('button'),
      ).find((btn) => btn.textContent?.trim() === EN.app.attestationForm.loadSampleButton);
      click(loadSampleBtn as HTMLButtonElement);
      await flushMicrotasks();

      const reportCard = container.querySelector<HTMLElement>(
        '[data-testid="legacy-attestation-report"]',
      );
      expect(reportCard).not.toBeNull();
      expect(reportCard?.getAttribute('data-stale')).toBeNull();

      // Copy JSON
      const copyBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-copy-legacy-report-json"]',
      );
      expect(copyBtn).not.toBeNull();
      click(copyBtn as HTMLButtonElement);
      await flushMicrotasks();

      expect(writeText).toHaveBeenCalledTimes(1);
      const copiedPayload = JSON.parse(writeText.mock.calls[0]?.[0] ?? '{}') as Record<
        string,
        unknown
      >;
      expect(copiedPayload).toEqual({
        ok: true,
        verdict: 'verified',
        stale: false,
        stages: {
          sha256: true,
          signature: true,
          inclusion: true,
          quorum: true,
        },
        error: null,
      });
      expect(copyBtn?.textContent).toContain(EN.app.reportCard.copiedJsonButton);
      expect(
        container.querySelector('[data-testid="legacy-report-export-status"]')?.textContent,
      ).toBe(EN.app.reportCard.copyJsonSuccessAnnouncement);

      // Download JSON
      const downloadBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-download-legacy-report-json"]',
      );
      expect(downloadBtn).not.toBeNull();
      click(downloadBtn as HTMLButtonElement);
      await flushMicrotasks();

      expect(createdUrls).toEqual(['blob:legacy-report-test']);
      expect(anchorClickSpy).toHaveBeenCalledTimes(1);
      expect(revokedUrls).toEqual(['blob:legacy-report-test']);
      expect(
        container.querySelector('[data-testid="legacy-report-export-status"]')?.textContent,
      ).toBe(EN.app.reportCard.downloadJsonAnnouncement('arkhe-attestation-report.json'));
    } finally {
      URL.createObjectURL = origCreateObjectURL;
      URL.revokeObjectURL = origRevokeObjectURL;
    }
  });

  it('guards uncontrolled fallback when onTrustRootJsonChange is omitted and handles missing clipboard gracefully', async () => {
    Object.defineProperty(navigator, 'clipboard', {
      value: undefined,
      configurable: true,
    });

    const api = makeMockApi();
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LegacyAttestationPanel
          wasm={{ kind: 'ready', api }}
          initialAttestationJson={VALID_SAMPLE_ATTESTATION_JSON}
          trustRootJson={OFFICIAL_RELEASE_TRUST_ROOT_JSON}
          defaultManualEditorOpen
        />
      </LocaleProvider>,
    );

    const trustRootTextarea = container.querySelector<HTMLTextAreaElement>('#trust-root');
    expect(trustRootTextarea?.value).toBe(OFFICIAL_RELEASE_TRUST_ROOT_JSON);

    // Editing works even without onTrustRootJsonChange
    setTextareaValue(trustRootTextarea as HTMLTextAreaElement, customTrustRootJson);
    await flushMicrotasks();
    expect(trustRootTextarea?.value).toBe(customTrustRootJson);

    // Load valid sample produces non-stale report
    const loadSampleBtn = Array.from(container.querySelectorAll<HTMLButtonElement>('button')).find(
      (btn) => btn.textContent?.trim() === EN.app.attestationForm.loadSampleButton,
    );
    click(loadSampleBtn as HTMLButtonElement);
    await flushMicrotasks();

    const reportCard = container.querySelector<HTMLElement>(
      '[data-testid="legacy-attestation-report"]',
    );
    expect(reportCard?.getAttribute('data-stale')).toBeNull();

    // Copy JSON without navigator.clipboard does not throw and announces failure politely
    const copyBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-copy-legacy-report-json"]',
    );
    expect(() => click(copyBtn as HTMLButtonElement)).not.toThrow();
    await flushMicrotasks();

    expect(copyBtn?.textContent).toContain(EN.app.reportCard.copyJsonButton);
    expect(
      container.querySelector('[data-testid="legacy-report-export-status"]')?.textContent,
    ).toBe(EN.app.reportCard.copyJsonErrorAnnouncement);
  });
});
