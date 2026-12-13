import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import { PT_PT } from '../i18n/pt-PT';
import { LOCALE_STORAGE_KEY } from '../i18n/types';
import { TrustRootProvider } from './TrustRootProvider';
import { DEV_LOCAL_PRESET_ID, OFFICIAL_RELEASE_TRUST_ROOT_JSON } from './trust-root-store';
import type { OvbVerificationReport, TrustRootValidation, VerifyApi } from './verify-adapter';

function makeOvbReport(authorized: boolean): OvbVerificationReport {
  return {
    ok: authorized,
    verdictKind: authorized ? 'verified' : 'untrusted_signer',
    passedPhases: authorized ? 10 : 8,
    totalPhases: 10,
    passedChecks: authorized ? 45 : 42,
    totalChecks: 45,
    phases: [
      {
        number: 3,
        key: 'mldsa65_signature',
        label: '3. ML-DSA-65 signature',
        ok: authorized,
        passedChecks: authorized ? 6 : 5,
        totalChecks: 6,
        checks: [],
        error: authorized ? null : 'untrusted signer',
      },
    ],
    metadata: {
      formatVersion: 2,
      bundleId: '11'.repeat(32),
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: '22'.repeat(32),
      computedMmrRoot: '22'.repeat(32),
      wasmDigest: null,
      policyDigest: null,
      receiptCount: 12,
      archiveBytes: 2048,
    },
    receipts: [],
    error: authorized ? null : 'untrusted signer',
  };
}

const { mockVerifyOvbBundle, mockValidateTrustRoot } = vi.hoisted(() => ({
  mockVerifyOvbBundle:
    vi.fn<(bytes: Uint8Array, trustRootJson?: string) => Promise<OvbVerificationReport>>(),
  mockValidateTrustRoot: vi.fn<(json: string) => Promise<TrustRootValidation>>(),
}));

vi.mock('./verify-adapter', () => ({
  loadVerify: vi.fn(
    async (): Promise<VerifyApi> => ({
      verifyAttestation: async () => ({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      }),
      validateTrustRoot: (json: string) => mockValidateTrustRoot(json),
      verifyOvbBundle: (bytes: Uint8Array, trustRootJson?: string) =>
        mockVerifyOvbBundle(bytes, trustRootJson),
      tamperOvbReceiptByte: async (bytes: Uint8Array) => bytes,
      dispose: () => undefined,
    }),
  ),
}));

import { App } from './App';

async function waitForCondition(predicate: () => boolean, timeoutMs = 3000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await act(async () => {
      await new Promise((r) => setTimeout(r, 15));
    });
  }
  throw new Error('Timed out waiting for condition');
}

describe('App shell navigation, inline trust root CTA, and i18n scope parity', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
    window.localStorage.setItem(LOCALE_STORAGE_KEY, 'en');
    mockValidateTrustRoot.mockResolvedValue({
      ok: true,
      keyCount: 1,
      fingerprints: ['aaaa…aaaa'],
      error: null,
    });
    mockVerifyOvbBundle.mockImplementation(async (_bytes, trustRootJson) =>
      makeOvbReport(trustRootJson !== OFFICIAL_RELEASE_TRUST_ROOT_JSON),
    );
  });

  afterEach(() => {
    cleanupAll();
    window.localStorage.clear();
  });

  it('renders a single #ovb-main skip link, deterministic mode tabs, and zero toggle-legacy-mode buttons', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <TrustRootProvider>
              <App />
            </TrustRootProvider>
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await waitForCondition(
      () => container.querySelector('[data-testid="ovb-overall-verdict"]') !== null,
    );

    // Exactly one skip link pointing to #ovb-main
    const skipLinks = container.querySelectorAll('a[href="#ovb-main"]');
    expect(skipLinks).toHaveLength(1);
    expect(skipLinks[0]?.getAttribute('data-testid')).toBe('topnav-skip-link');

    // No duplicate toggle-legacy-mode button
    expect(container.querySelector('[data-testid="toggle-legacy-mode"]')).toBeNull();

    // Deterministic mode tabs: clicking Legacy JSON twice keeps Legacy JSON active
    const legacyTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );
    const ovbTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    expect(legacyTab).not.toBeNull();
    expect(ovbTab).not.toBeNull();

    click(legacyTab as HTMLElement);
    expect(legacyTab?.getAttribute('aria-selected')).toBe('true');
    expect(container.querySelector('form.app-chamber__form')).not.toBeNull();

    // Clicking Legacy JSON again while already active keeps legacy-json selected
    click(legacyTab as HTMLElement);
    expect(legacyTab?.getAttribute('aria-selected')).toBe('true');
    expect(container.querySelector('form.app-chamber__form')).not.toBeNull();

    // Clicking Offline Verifier returns to OVB mode
    click(ovbTab as HTMLElement);
    expect(ovbTab?.getAttribute('aria-selected')).toBe('true');
  });

  it('expands inline TrustRootSelector from untrusted-signer CTA and re-verifies on profile switch', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <TrustRootProvider>
              <App />
            </TrustRootProvider>
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    // Initial verification against official preset returns untrusted_signer
    await waitForCondition(
      () => container.querySelector('[data-testid="ovb-untrusted-signer-warning"]') !== null,
    );
    expect(mockVerifyOvbBundle).toHaveBeenCalledWith(
      expect.any(Uint8Array),
      OFFICIAL_RELEASE_TRUST_ROOT_JSON,
    );

    // Click inline "Configure trust root" CTA inside untrusted-signer warning
    const configureBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-configure-trust-root-btn"]',
    );
    expect(configureBtn).not.toBeNull();
    expect(configureBtn?.textContent?.trim()).toBe(EN.app.ovb.configureTrustRootButton);
    click(configureBtn as HTMLElement);

    const toggleBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-toggle-btn"]',
    );
    expect(toggleBtn?.getAttribute('aria-expanded')).toBe('true');

    // Switch active profile -> OvbVerifierPanel automatically re-verifies and clears warning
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

    await waitForCondition(
      () => container.querySelector('[data-testid="ovb-untrusted-signer-warning"]') === null,
    );
  });

  it('keeps ovbScopeNote accurate across en, pt-BR, and pt-PT catalogs', () => {
    expect(EN.trustRoots.drawer.ovbScopeNote).toContain('.ovb');
    expect(EN.trustRoots.drawer.ovbScopeNote).toContain('ML-DSA-65');
    expect(EN.trustRoots.drawer.ovbScopeNote).toContain('Ed25519');
    expect(PT_BR.trustRoots.drawer.ovbScopeNote).toContain('.ovb');
    expect(PT_BR.trustRoots.drawer.ovbScopeNote).toContain('ML-DSA-65');
    expect(PT_BR.trustRoots.drawer.ovbScopeNote).toContain('Ed25519');
    expect(PT_PT.trustRoots.drawer.ovbScopeNote).toContain('.ovb');
    expect(PT_PT.trustRoots.drawer.ovbScopeNote).toContain('ML-DSA-65');
    expect(PT_PT.trustRoots.drawer.ovbScopeNote).toContain('Ed25519');
  });
});
