import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { VALID_SAMPLE_ATTESTATION_JSON, VALID_SAMPLE_TRUST_ROOT_JSON } from './sample-fixtures';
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
import { TrustRootProvider, useTrustRoots } from './TrustRootProvider';
import { LegacyAttestationPanel } from './verification/LegacyAttestationPanel';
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

async function waitForCondition(predicate: () => boolean, timeoutMs = 4000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 20));
    });
  }
  throw new Error('Timed out waiting for condition');
}

function SessionProfileHarness({ api }: { api: VerifyApi }) {
  const { createSessionProfile } = useTrustRoots();
  return (
    <>
      <button
        type="button"
        data-testid="activate-empty-session"
        onClick={() => createSessionProfile('Empty Session', '[]', true)}
      >
        Empty
      </button>
      <button
        type="button"
        data-testid="activate-malformed-session"
        onClick={() => createSessionProfile('Malformed Session', '["not-a-valid-key"]', true)}
      >
        Malformed
      </button>
      <button
        type="button"
        data-testid="activate-valid-session"
        onClick={() =>
          createSessionProfile('Partner Session', '["valid-key-1","valid-key-2"]', true)
        }
      >
        Valid
      </button>
      <OvbVerifierPanel wasm={{ kind: 'ready', api }} onOpenTrustRoots={vi.fn()} />
    </>
  );
}

describe('Shared Trust Roots tab & Unified VerifierShell', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', '/');
    window.localStorage.clear();
    window.history.replaceState(null, '', '/');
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
    window.history.replaceState(null, '', '/');
    vi.restoreAllMocks();
  });

  it('renders a compact read-only active trust root strip above .ovb dropzone with Manage profiles action', async () => {
    const api = makeMockApi();
    const onOpenTrustRoots = vi.fn();
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <TrustRootProvider verifyApi={api}>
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
    await waitForCondition(() => mockVerifyOvbBundle.mock.calls.length > 0);
    expect(mockVerifyOvbBundle).toHaveBeenCalledTimes(1);
    expect(mockVerifyOvbBundle.mock.calls[0]?.[1]).toBe(OFFICIAL_RELEASE_TRUST_ROOT_JSON);

    click(manageBtn as HTMLButtonElement);
    expect(onOpenTrustRoots).toHaveBeenCalledTimes(1);
  });

  it('gates valid badge on completed WASM validation and renders session-only controls in OvbVerifierPanel', async () => {
    // 1. wasm.kind === 'loading' -> neutral pending badge, never green verified
    const { container: loadingContainer } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <TrustRootProvider wasmLoading={true}>
            <OvbVerifierPanel wasm={{ kind: 'loading' }} />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    const loadingBadge = loadingContainer.querySelector<HTMLElement>(
      '[data-testid="ovb-active-trust-root-status"]',
    );
    expect(loadingBadge).not.toBeNull();
    expect(loadingBadge?.classList.contains('ovb-pill--pending')).toBe(true);
    expect(loadingBadge?.classList.contains('ovb-pill--verified')).toBe(false);
    expect(loadingBadge?.textContent).toBe(EN.trustRoots.summaryBar.validating);
    cleanupAll();

    // 2. wasm.kind === 'failed' -> unverified non-green badge
    const { container: errorContainer } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <TrustRootProvider verifyApi={null} wasmLoading={false}>
            <OvbVerifierPanel
              wasm={{
                kind: 'failed',
                error: {
                  category: 'wasm-fetch-failed',
                  summary: 'WASM failed to initialize',
                  hint: 'Reload the verifier.',
                  rawDetail: 'WebAssembly instantiation failed',
                },
              }}
            />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    const errorBadge = errorContainer.querySelector<HTMLElement>(
      '[data-testid="ovb-active-trust-root-status"]',
    );
    expect(errorBadge).not.toBeNull();
    expect(errorBadge?.classList.contains('ovb-pill--warning')).toBe(true);
    expect(errorBadge?.classList.contains('ovb-pill--verified')).toBe(false);
    expect(errorBadge?.textContent).toBe(EN.trustRoots.summaryBar.unverified);
    cleanupAll();

    // 3. validateTrustRoot rejects -> unverified non-green badge
    const rejectingApi = makeMockApi();
    mockValidateTrustRoot.mockRejectedValueOnce(new Error('WASM worker crashed'));
    const { container: rejectContainer } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <TrustRootProvider verifyApi={rejectingApi}>
            <OvbVerifierPanel wasm={{ kind: 'ready', api: rejectingApi }} />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    const rejectBadge = rejectContainer.querySelector<HTMLElement>(
      '[data-testid="ovb-active-trust-root-status"]',
    );
    expect(rejectBadge).not.toBeNull();
    expect(rejectBadge?.classList.contains('ovb-pill--warning')).toBe(true);
    expect(rejectBadge?.classList.contains('ovb-pill--verified')).toBe(false);
    expect(rejectBadge?.textContent).toBe(EN.trustRoots.summaryBar.unverified);
    cleanupAll();

    // 4. Empty array [] (keyCount === 0), malformed ["not-a-valid-key"] (!ok), and session-only controls
    const api = makeMockApi();
    mockValidateTrustRoot.mockImplementation(async (json: string) => {
      if (json === '[]') {
        return { ok: true, keyCount: 0, fingerprints: [], error: null };
      }
      if (json.includes('not-a-valid-key')) {
        return { ok: false, keyCount: 0, fingerprints: [], error: 'Malformed public key' };
      }
      return {
        ok: true,
        keyCount: 2,
        fingerprints: ['aaaa…1111', 'bbbb…2222'],
        error: null,
      };
    });

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <TrustRootProvider verifyApi={api}>
            <SessionProfileHarness api={api} />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    // Activate empty [] session profile -> ovb-pill--error (never green) + session-only controls
    click(container.querySelector('[data-testid="activate-empty-session"]') as HTMLButtonElement);
    await flushMicrotasks();

    const emptyStatus = container.querySelector<HTMLElement>(
      '[data-testid="ovb-active-trust-root-status"]',
    );
    expect(emptyStatus?.classList.contains('ovb-pill--error')).toBe(true);
    expect(emptyStatus?.classList.contains('ovb-pill--verified')).toBe(false);
    expect(emptyStatus?.textContent).toBe(EN.trustRoots.summaryBar.invalidProfile);
    expect(
      container.querySelector('[data-testid="ovb-active-trust-root-session-badge"]')?.textContent,
    ).toBe(EN.trustRoots.summaryBar.sessionOnlyBadge);
    expect(
      container.querySelector('[data-testid="ovb-active-trust-root-promote-btn"]'),
    ).not.toBeNull();
    expect(
      container.querySelector('[data-testid="ovb-active-trust-root-switch-back-btn"]'),
    ).not.toBeNull();
    expect(
      container.querySelector('[data-testid="ovb-active-trust-root-session-note"]')?.textContent,
    ).toBe(EN.trustRoots.summaryBar.sessionScopeNote);

    // Activate malformed ["not-a-valid-key"] -> ovb-pill--error (never green)
    click(
      container.querySelector('[data-testid="activate-malformed-session"]') as HTMLButtonElement,
    );
    await flushMicrotasks();

    const malformedStatus = container.querySelector<HTMLElement>(
      '[data-testid="ovb-active-trust-root-status"]',
    );
    expect(malformedStatus?.classList.contains('ovb-pill--error')).toBe(true);
    expect(malformedStatus?.classList.contains('ovb-pill--verified')).toBe(false);
    expect(malformedStatus?.textContent).toBe(EN.trustRoots.summaryBar.invalidProfile);

    // Activate valid session profile -> green verified badge only after WASM confirms keyCount > 0
    click(container.querySelector('[data-testid="activate-valid-session"]') as HTMLButtonElement);
    await flushMicrotasks();

    const validStatus = container.querySelector<HTMLElement>(
      '[data-testid="ovb-active-trust-root-status"]',
    );
    expect(validStatus?.classList.contains('ovb-pill--verified')).toBe(true);
    expect(validStatus?.textContent).toBe(EN.trustRoots.summaryBar.validKeys(2));

    const results = await axe.run(
      container.querySelector('[data-testid="ovb-active-trust-root-strip"]') as HTMLElement,
    );
    expect(results.violations).toEqual([]);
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

  it('renders App via VerifierShell with 5 tabs (including Trust Roots), opens TrustRootDrawer from untrusted warning, re-verifies on profile switch, and passes axe', async () => {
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

    // Deterministic @arkhe/ui Tabs in TopNav (5 tabs: OVB, GGUF, Legacy JSON, Trust Roots, USF P7 Studio)
    const ovbTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    const ggufTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-gguf"]');
    const legacyTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );
    const trustRootsTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-trust-roots"]',
    );
    const usfStudioTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-usf-studio"]',
    );
    expect(container.querySelectorAll('header[data-slot="top-nav"] [role="tab"]').length).toBe(5);
    expect(ovbTab?.getAttribute('role')).toBe('tab');
    expect(ovbTab?.getAttribute('aria-selected')).toBe('true');
    expect(ggufTab?.getAttribute('role')).toBe('tab');
    expect(ggufTab?.getAttribute('aria-selected')).toBe('false');
    expect(legacyTab?.getAttribute('role')).toBe('tab');
    expect(legacyTab?.getAttribute('aria-selected')).toBe('false');
    expect(trustRootsTab?.getAttribute('role')).toBe('tab');
    expect(trustRootsTab?.getAttribute('aria-selected')).toBe('false');
    expect(usfStudioTab?.getAttribute('role')).toBe('tab');
    expect(usfStudioTab?.getAttribute('aria-selected')).toBe('false');

    // Clicking Manage profiles in the untrusted signer warning opens TrustRootDrawer over the current screen
    await waitForCondition(
      () =>
        container.querySelector('[data-testid="ovb-untrusted-manage-trust-roots-btn"]') !== null,
    );
    const untrustedManageBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-untrusted-manage-trust-roots-btn"]',
    );
    expect(untrustedManageBtn).not.toBeNull();
    click(untrustedManageBtn as HTMLButtonElement);
    await waitForCondition(
      () => container.querySelector('[data-testid="trust-root-drawer"]') !== null,
    );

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

    // Keyboard ArrowRight switches deterministically: OVB -> GGUF -> Legacy JSON while keeping topbar pill visible
    ovbTab?.focus();
    act(() => {
      ovbTab?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true, cancelable: true }),
      );
    });
    expect(ggufTab?.getAttribute('aria-selected')).toBe('true');
    act(() => {
      ggufTab?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true, cancelable: true }),
      );
    });
    await waitForCondition(() => container.querySelector('form.app-chamber__form') !== null);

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

  it('renders DesktopApp via VerifierShell with 6 workflow tabs (including Trust Roots & USF Studio), opens TrustRootDrawer, validates JSON with DiagnosticText, and passes axe', async () => {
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

    // Clicking topbar pill on DesktopApp opens TrustRootDrawer
    expect(desktopTrigger?.getAttribute('aria-haspopup')).toBe('dialog');
    click(desktopTrigger as HTMLElement);
    await waitForCondition(
      () => container.querySelector('[data-testid="trust-root-drawer"]') !== null,
    );
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).not.toBeNull();
    click(container.querySelector('[data-testid="trust-root-drawer-close"]') as HTMLElement);
    await flushMicrotasks();
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();

    // All 7 workflow tabs exist on DesktopApp (including Cognitive Composer)
    expect(container.querySelectorAll('header[data-slot="top-nav"] [role="tab"]').length).toBe(7);
    expect(container.querySelector('[data-testid="nav-tab-ovb"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-legacy-json"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-gguf"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-trust-roots"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-updates"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-usf-studio"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-tab-cognitive-composer"]')).not.toBeNull();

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

    // Verify WASM validation error linkage in TrustRootDrawer on editable custom profile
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
    await waitForCondition(() => container.querySelector('[data-testid="updates-view"]') !== null);
    expect(container.querySelector('[data-testid="updates-view"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="trust-root-topbar-trigger"]')).not.toBeNull();

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });
});

describe('Legacy trust root draft state & report exports', () => {
  const customTrustRootJson =
    '["1111111111111111111111111111111111111111111111111111111111111111"]';

  function setTextareaValue(textarea: HTMLTextAreaElement, value: string): void {
    const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set;
    act(() => {
      setter?.call(textarea, value);
      textarea.dispatchEvent(new Event('input', { bubbles: true }));
      textarea.dispatchEvent(new Event('change', { bubbles: true }));
    });
  }

  beforeEach(() => {
    window.history.replaceState(null, '', '/');
    window.localStorage.clear();
    window.history.replaceState(null, '', '/');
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
    window.history.replaceState(null, '', '/');
    vi.restoreAllMocks();
  });

  it('supports Legacy JSON verification, non-stale Load sample, and TrustRootDrawer profile switching on web App', async () => {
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

    // Compact ActiveTrustRootStrip is shown and standalone #trust-root textarea is hidden
    expect(container.querySelector('#trust-root')).toBeNull();
    expect(
      container.querySelector('[data-testid="legacy-active-trust-root-strip"]'),
    ).not.toBeNull();

    // Expand manual JSON editor and submit form -> verifyAttestation receives active profile trust root JSON
    const manualToggle = container.querySelector<HTMLButtonElement>(
      'button[aria-controls="manual-json-editor"]',
    );
    expect(manualToggle).not.toBeNull();
    click(manualToggle as HTMLButtonElement);
    await flushMicrotasks();

    const submitBtn = container.querySelector<HTMLButtonElement>('button[type="submit"]');
    expect(submitBtn).not.toBeNull();
    click(submitBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(mockVerifyAttestation).toHaveBeenCalledWith(
      VALID_SAMPLE_ATTESTATION_JSON,
      OFFICIAL_RELEASE_TRUST_ROOT_JSON,
    );
    const reportCard = container.querySelector<HTMLElement>(
      '[data-testid="legacy-attestation-report"]',
    );
    expect(reportCard).not.toBeNull();
    expect(reportCard?.getAttribute('data-stale')).toBeNull();

    // Switching active profile in TrustRootDrawer updates active profile and marks prior report stale
    const manageBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="legacy-active-trust-root-manage-btn"]',
    );
    expect(manageBtn).not.toBeNull();
    click(manageBtn as HTMLButtonElement);
    await flushMicrotasks();

    const drawer = container.querySelector<HTMLElement>('[data-testid="trust-root-drawer"]');
    expect(drawer).not.toBeNull();
    const drawerUseDevBtn = drawer?.querySelector<HTMLButtonElement>(
      `[data-testid="trust-root-use-${DEV_LOCAL_PRESET_ID}"]`,
    );
    expect(drawerUseDevBtn).not.toBeNull();
    click(drawerUseDevBtn as HTMLButtonElement);
    await flushMicrotasks();

    click(container.querySelector('[data-testid="trust-root-drawer-close"]') as HTMLElement);
    await flushMicrotasks();

    expect(reportCard?.getAttribute('data-stale')).toBe('true');

    // Click Load valid sample -> produces a non-stale report
    const loadSampleBtn = Array.from(container.querySelectorAll<HTMLButtonElement>('button')).find(
      (btn) => btn.textContent?.trim() === EN.app.attestationForm.loadSampleButton,
    );
    expect(loadSampleBtn).not.toBeNull();
    click(loadSampleBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(reportCard?.getAttribute('data-stale')).toBeNull();

    // Switching active profile back to official in TrustRootDrawer marks prior report stale
    const topbarTrigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-topbar-trigger"]',
    );
    expect(topbarTrigger).not.toBeNull();
    click(topbarTrigger as HTMLButtonElement);
    await flushMicrotasks();

    const reopenedDrawer = container.querySelector<HTMLElement>(
      '[data-testid="trust-root-drawer"]',
    );
    expect(reopenedDrawer).not.toBeNull();
    const drawerUseOfficialBtn = reopenedDrawer?.querySelector<HTMLButtonElement>(
      `[data-testid="trust-root-use-${DEFAULT_PRESET_ID}"]`,
    );
    expect(drawerUseOfficialBtn).not.toBeNull();
    click(drawerUseOfficialBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(reportCard?.getAttribute('data-stale')).toBe('true');
  });

  it('supports non-stale Load sample and report JSON copy/download on DesktopApp', async () => {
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
      await waitForCondition(
        () => container.querySelector('[data-testid="legacy-active-trust-root-strip"]') !== null,
      );

      // DesktopApp opens manual editor by default, with standalone #trust-root hidden
      expect(container.querySelector('#trust-root')).toBeNull();
      expect(
        container.querySelector('[data-testid="legacy-active-trust-root-strip"]'),
      ).not.toBeNull();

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
      vi.useFakeTimers();
      try {
        click(downloadBtn as HTMLButtonElement);
        expect(createdUrls).toEqual(['blob:legacy-report-test']);
        expect(anchorClickSpy).toHaveBeenCalledTimes(1);
        expect(revokedUrls).toEqual([]);
        vi.advanceTimersByTime(1000);
        expect(revokedUrls).toEqual(['blob:legacy-report-test']);
      } finally {
        vi.useRealTimers();
      }
      await flushMicrotasks();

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

  it('enforces fail-closed trust-root validation across App and OvbVerifierPanel (validating -> unverified -> invalid -> valid)', async () => {
    // 1. While WASM loads, strips show validating (pending), never premature green verified.
    let resolveLoadVerify!: (api: VerifyApi) => void;
    mockLoadVerify.mockImplementationOnce(
      () =>
        new Promise<VerifyApi>((resolve) => {
          resolveLoadVerify = resolve;
        }),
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

    const ovbStatusLoading = container.querySelector<HTMLElement>(
      '[data-testid="ovb-active-trust-root-status"]',
    );
    expect(ovbStatusLoading?.textContent).toBe(EN.trustRoots.summaryBar.validating);
    expect(ovbStatusLoading?.className).toContain('ovb-pill--pending');
    expect(ovbStatusLoading?.className).not.toContain('ovb-pill--verified');

    const legacyTabLoading = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );
    const ovbTabLoading = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    click(legacyTabLoading as HTMLButtonElement);
    await waitForCondition(
      () => container.querySelector('[data-testid="legacy-active-trust-root-status"]') !== null,
    );
    const legacyStatusLoading = container.querySelector<HTMLElement>(
      '[data-testid="legacy-active-trust-root-status"]',
    );
    expect(legacyStatusLoading?.textContent).toBe(EN.trustRoots.summaryBar.validating);
    expect(legacyStatusLoading?.className).not.toContain('ovb-pill--verified');
    click(ovbTabLoading as HTMLButtonElement);

    // Allow dynamic import('../verify-adapter') in useWasmVerifier to invoke mockLoadVerify
    await flushMicrotasks();
    expect(typeof resolveLoadVerify).toBe('function');

    // 2. Once WASM resolves and confirms keyCount > 0, both strips transition to valid (verified)
    //    using a single provider-level validation call.
    const api = makeMockApi();
    await act(async () => {
      resolveLoadVerify(api);
      await Promise.resolve();
    });
    await flushMicrotasks();

    const ovbStatusValid = container.querySelector<HTMLElement>(
      '[data-testid="ovb-active-trust-root-status"]',
    );
    expect(ovbStatusValid?.textContent).toBe(EN.trustRoots.summaryBar.validKeys(3));
    expect(ovbStatusValid?.className).toContain('ovb-pill--verified');
    click(legacyTabLoading as HTMLButtonElement);
    const legacyStatusValid = container.querySelector<HTMLElement>(
      '[data-testid="legacy-active-trust-root-status"]',
    );
    expect(legacyStatusValid?.textContent).toBe(EN.trustRoots.summaryBar.validKeys(3));
    expect(legacyStatusValid?.className).toContain('ovb-pill--verified');
    expect(mockValidateTrustRoot).toHaveBeenCalledTimes(1);
    cleanupAll();
    window.history.replaceState(null, '', '/');

    // 3. On WASM load failure, strips show unverified (warning), never verified.
    mockLoadVerify.mockRejectedValueOnce(new Error('wasm init failed'));
    const { container: failedContainer } = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <App />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    const failedOvbStatus = failedContainer.querySelector<HTMLElement>(
      '[data-testid="ovb-active-trust-root-status"]',
    );
    expect(failedOvbStatus?.textContent).toBe(EN.trustRoots.summaryBar.unverified);
    expect(failedOvbStatus?.className).toContain('ovb-pill--warning');
    expect(failedOvbStatus?.className).not.toContain('ovb-pill--verified');
    const failedLegacyTab = failedContainer.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );
    click(failedLegacyTab as HTMLButtonElement);
    await waitForCondition(
      () =>
        failedContainer.querySelector('[data-testid="legacy-active-trust-root-status"]') !== null,
    );
    const failedLegacyStatus = failedContainer.querySelector<HTMLElement>(
      '[data-testid="legacy-active-trust-root-status"]',
    );
    expect(failedLegacyStatus?.textContent).toBe(EN.trustRoots.summaryBar.unverified);
    expect(failedLegacyStatus?.className).not.toContain('ovb-pill--verified');
    cleanupAll();

    // 4. Empty key list (keyCount === 0) and malformed keys render invalid (error), never verified.
    const emptyKeysApi: VerifyApi = {
      ...makeMockApi(),
      validateTrustRoot: vi.fn(async () => ({
        ok: true,
        keyCount: 0,
        fingerprints: [],
        error: null,
      })),
    };
    const { container: emptyContainer } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <TrustRootProvider verifyApi={emptyKeysApi}>
            <OvbVerifierPanel wasm={{ kind: 'ready', api: emptyKeysApi }} />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    const emptyStatus = emptyContainer.querySelector<HTMLElement>(
      '[data-testid="ovb-active-trust-root-status"]',
    );
    expect(emptyStatus?.textContent).toBe(EN.trustRoots.summaryBar.invalidProfile);
    expect(emptyStatus?.className).toContain('ovb-pill--error');
    expect(emptyStatus?.className).not.toContain('ovb-pill--verified');
    cleanupAll();

    const malformedApi: VerifyApi = {
      ...makeMockApi(),
      validateTrustRoot: vi.fn(async () => ({
        ok: false,
        keyCount: 0,
        fingerprints: [],
        error: 'Malformed key hex',
      })),
    };
    const { container: malformedContainer } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <TrustRootProvider verifyApi={malformedApi}>
            <OvbVerifierPanel wasm={{ kind: 'ready', api: malformedApi }} />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    const malformedStatus = malformedContainer.querySelector<HTMLElement>(
      '[data-testid="ovb-active-trust-root-status"]',
    );
    expect(malformedStatus?.textContent).toBe(EN.trustRoots.summaryBar.invalidProfile);
    expect(malformedStatus?.className).toContain('ovb-pill--error');
    expect(malformedStatus?.className).not.toContain('ovb-pill--verified');
  });

  function selectDropzoneFile(container: HTMLElement, file: File): void {
    const legacySection = container.querySelector<HTMLElement>('.ovb-legacy');
    const input = legacySection?.querySelector<HTMLInputElement>('input[type="file"]');
    expect(input).not.toBeNull();
    Object.defineProperty(input as HTMLInputElement, 'files', {
      value: [file],
      configurable: true,
    });
    act(() => {
      input?.dispatchEvent(new Event('change', { bubbles: true }));
    });
  }

  it.each([
    { shellName: 'App', ShellComponent: App },
    { shellName: 'DesktopApp', ShellComponent: DesktopApp },
  ])(
    'synchronizes ActiveTrustRootStrip on trust-root drop, file removal, bundle removal, and Load Sample in $shellName Legacy JSON mode',
    async ({ ShellComponent }) => {
      const { container } = render(
        <LocaleProvider defaultLocale="en">
          <ThemeProvider>
            <LiveAnnouncerProvider>
              <ShellComponent />
            </LiveAnnouncerProvider>
          </ThemeProvider>
        </LocaleProvider>,
      );

      await flushMicrotasks();

      const legacyTab = container.querySelector<HTMLButtonElement>(
        '[data-testid="nav-tab-legacy-json"]',
      );
      expect(legacyTab).not.toBeNull();
      click(legacyTab as HTMLButtonElement);
      await flushMicrotasks();

      const getStripName = () =>
        container.querySelector<HTMLElement>('[data-testid="legacy-active-trust-root-name"]')
          ?.textContent;
      const getSessionBadge = () =>
        container.querySelector<HTMLElement>(
          '[data-testid="legacy-active-trust-root-session-badge"]',
        );
      const getSubmitBtn = () =>
        container.querySelector<HTMLButtonElement>('.ovb-legacy button[type="submit"]');

      // Starts on Official Arkhe preset with no session override
      expect(getStripName()).toBe(EN.trustRoots.presets.officialName);
      expect(getSessionBadge()).toBeNull();
      expect(getSubmitBtn()?.disabled).toBe(false);

      // 1. Drop a trust-root file -> activates session profile and updates ActiveTrustRootStrip
      const droppedFile = new File([customTrustRootJson], 'partner-root.json', {
        type: 'application/json',
      });
      selectDropzoneFile(container, droppedFile);
      await flushMicrotasks();

      expect(getStripName()).toBe('partner-root.json');
      expect(getSessionBadge()?.textContent).toBe(EN.trustRoots.summaryBar.sessionOnlyBadge);
      expect(
        container.querySelector('[data-testid="legacy-active-trust-root-promote-btn"]'),
      ).not.toBeNull();
      expect(
        container.querySelector('[data-testid="legacy-active-trust-root-switch-back-btn"]'),
      ).not.toBeNull();

      click(getSubmitBtn() as HTMLButtonElement);
      await flushMicrotasks();
      expect(mockVerifyAttestation).toHaveBeenLastCalledWith(
        VALID_SAMPLE_ATTESTATION_JSON,
        customTrustRootJson,
      );

      // 2. Remove the dropped trust-root file -> reverts to previous profile and keeps Verify enabled
      const removeDroppedBtn = container.querySelector<HTMLButtonElement>(
        `button[aria-label="${EN.app.attestationForm.removeFileAriaLabel('partner-root.json')}"]`,
      );
      expect(removeDroppedBtn).not.toBeNull();
      click(removeDroppedBtn as HTMLButtonElement);
      await flushMicrotasks();

      expect(getStripName()).toBe(EN.trustRoots.presets.officialName);
      expect(getSessionBadge()).toBeNull();
      expect(getSubmitBtn()?.disabled).toBe(false);
      expect(container.querySelector('#trust-root-error')).toBeNull();

      click(getSubmitBtn() as HTMLButtonElement);
      await flushMicrotasks();
      expect(mockVerifyAttestation).toHaveBeenLastCalledWith(
        VALID_SAMPLE_ATTESTATION_JSON,
        OFFICIAL_RELEASE_TRUST_ROOT_JSON,
      );

      // 3. Click Load Sample -> selects DEV_LOCAL_PRESET_ID in ActiveTrustRootStrip and produces non-stale verdict
      const loadSampleBtn = Array.from(
        container.querySelectorAll<HTMLButtonElement>('.ovb-legacy button'),
      ).find((btn) => btn.textContent?.trim() === EN.app.attestationForm.loadSampleButton);
      expect(loadSampleBtn).not.toBeNull();
      click(loadSampleBtn as HTMLButtonElement);
      await flushMicrotasks();

      expect(getStripName()).toBe(EN.trustRoots.presets.devLocalName);
      expect(mockVerifyAttestation).toHaveBeenLastCalledWith(
        VALID_SAMPLE_ATTESTATION_JSON,
        VALID_SAMPLE_TRUST_ROOT_JSON,
      );
      const reportCard = container.querySelector<HTMLElement>(
        '[data-testid="legacy-attestation-report"]',
      );
      expect(reportCard?.getAttribute('data-stale')).toBeNull();

      // 4. Drop and remove a combined bundle -> restores previous profile (dev-local)
      const bundlePayload = JSON.stringify({
        attestation: JSON.parse(VALID_SAMPLE_ATTESTATION_JSON),
        trust_root: JSON.parse(customTrustRootJson),
      });
      const bundleFile = new File([bundlePayload], 'partner-bundle.json', {
        type: 'application/json',
      });
      selectDropzoneFile(container, bundleFile);
      await flushMicrotasks();

      expect(getStripName()).toBe('partner-bundle.json');
      expect(getSessionBadge()).not.toBeNull();

      const removeBundleBtn = container.querySelector<HTMLButtonElement>(
        `button[aria-label="${EN.app.attestationForm.removeFileAriaLabel('partner-bundle.json')}"]`,
      );
      expect(removeBundleBtn).not.toBeNull();
      click(removeBundleBtn as HTMLButtonElement);
      await flushMicrotasks();

      expect(getStripName()).toBe(EN.trustRoots.presets.devLocalName);
      expect(getSessionBadge()).toBeNull();
    },
  );

  it('enforces read-only hidden-editor guard and renders visible role="alert" when hideTrustRootEditor={true} omits callbacks', async () => {
    const api = makeMockApi();

    // Case A: Empty trustRootJson with hideTrustRootEditor={true} renders visible alert instead of silent disabled Verify
    const { container: emptyContainer } = render(
      <LocaleProvider defaultLocale="en">
        <LegacyAttestationPanel
          wasm={{ kind: 'ready', api }}
          initialAttestationJson={VALID_SAMPLE_ATTESTATION_JSON}
          trustRootJson=""
          hideTrustRootEditor={true}
        />
      </LocaleProvider>,
    );

    const submitBtnEmpty = emptyContainer.querySelector<HTMLButtonElement>('button[type="submit"]');
    expect(submitBtnEmpty?.disabled).toBe(true);

    const alertEl = emptyContainer.querySelector<HTMLElement>(
      '[data-testid="legacy-hidden-trust-root-error"]',
    );
    expect(alertEl).not.toBeNull();
    expect(alertEl?.getAttribute('role')).toBe('alert');
    expect(alertEl?.id).toBe('trust-root-error');
    expect(alertEl?.textContent).toBe(EN.app.desktop.validation.trustRootEmpty);

    // Load Sample without onSelectSampleTrustRoot must not mutate hidden trustRootJson or verify with sample root
    const loadSampleBtn = Array.from(
      emptyContainer.querySelectorAll<HTMLButtonElement>('button'),
    ).find((btn) => btn.textContent?.trim() === EN.app.attestationForm.loadSampleButton);
    click(loadSampleBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(mockVerifyAttestation).not.toHaveBeenCalled();
    expect(
      emptyContainer.querySelector('[data-testid="legacy-hidden-trust-root-error"]'),
    ).not.toBeNull();
    cleanupAll();

    // Case B: Valid read-only trustRootJson with hideTrustRootEditor={true} refuses drop/remove mutations
    const { container: readonlyContainer } = render(
      <LocaleProvider defaultLocale="en">
        <LegacyAttestationPanel
          wasm={{ kind: 'ready', api }}
          initialAttestationJson={VALID_SAMPLE_ATTESTATION_JSON}
          trustRootJson={OFFICIAL_RELEASE_TRUST_ROOT_JSON}
          hideTrustRootEditor={true}
        />
      </LocaleProvider>,
    );

    const submitBtnReadonly =
      readonlyContainer.querySelector<HTMLButtonElement>('button[type="submit"]');
    expect(submitBtnReadonly?.disabled).toBe(false);
    expect(readonlyContainer.querySelector('#trust-root-error')).toBeNull();

    const droppedFile = new File([customTrustRootJson], 'ignored-root.json', {
      type: 'application/json',
    });
    selectDropzoneFile(readonlyContainer, droppedFile);
    await flushMicrotasks();

    click(submitBtnReadonly as HTMLButtonElement);
    await flushMicrotasks();
    expect(mockVerifyAttestation).toHaveBeenLastCalledWith(
      VALID_SAMPLE_ATTESTATION_JSON,
      OFFICIAL_RELEASE_TRUST_ROOT_JSON,
    );

    const removeBtn = readonlyContainer.querySelector<HTMLButtonElement>(
      `button[aria-label="${EN.app.attestationForm.removeFileAriaLabel('ignored-root.json')}"]`,
    );
    expect(removeBtn).not.toBeNull();
    click(removeBtn as HTMLButtonElement);
    await flushMicrotasks();

    // Removing the file does NOT clear read-only trustRootJson or lock Verify disabled
    expect(submitBtnReadonly?.disabled).toBe(false);
    expect(readonlyContainer.querySelector('#trust-root-error')).toBeNull();
  });
});
