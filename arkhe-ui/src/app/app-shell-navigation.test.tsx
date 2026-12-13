import { LocaleProvider } from '@arkhe/ui';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import { PT_PT } from '../i18n/pt-PT';
import { LOCALE_STORAGE_KEY } from '../i18n/types';
import { TrustRootProvider } from './TrustRootProvider';
import { OFFICIAL_RELEASE_TRUST_ROOT_JSON } from './trust-root-store';
import type { OvbVerificationReport, TrustRootValidation, VerifyApi } from './verify-adapter';

const CUSTOM_KEY_HEX = 'a'.repeat(64);
const CUSTOM_TRUST_ROOT_JSON = JSON.stringify([CUSTOM_KEY_HEX]);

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

function setInputValue(el: HTMLInputElement | HTMLTextAreaElement, value: string): void {
  const proto =
    el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
  act(() => {
    setter?.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

describe('App shell navigation, TopNav trust root trigger, and untrusted-signer CTA', () => {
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
      makeOvbReport(trustRootJson === CUSTOM_TRUST_ROOT_JSON),
    );
  });

  afterEach(() => {
    cleanupAll();
    window.localStorage.clear();
  });

  it('renders a single #ovb-main skip link, deterministic mode tabs, and zero toggle-legacy-mode buttons', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <TrustRootProvider>
          <App />
        </TrustRootProvider>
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
    const legacyTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-legacy"]');
    const ovbTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    expect(legacyTab).not.toBeNull();
    expect(ovbTab).not.toBeNull();
    expect(legacyTab?.textContent?.trim()).toBe(EN.app.ovb.navLegacyJson);

    click(legacyTab as HTMLElement);
    expect(legacyTab?.getAttribute('aria-current')).toBe('page');
    expect(container.querySelector('form.app-chamber__form')).not.toBeNull();

    // Clicking Legacy JSON again while already active must keep legacy-json selected
    click(legacyTab as HTMLElement);
    expect(legacyTab?.getAttribute('aria-current')).toBe('page');
    expect(container.querySelector('form.app-chamber__form')).not.toBeNull();

    // Clicking Offline Verifier returns to OVB mode
    click(ovbTab as HTMLElement);
    expect(ovbTab?.getAttribute('aria-current')).toBe('page');
  });

  it('opens TrustRootDrawer from TopNav trigger, restores focus on Escape, and opens from untrusted-signer CTA to re-verify on custom profile activation', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <TrustRootProvider>
          <App />
        </TrustRootProvider>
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

    // TopNav trigger shows pillLabel and manages aria-expanded + focus restoration
    const trigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-topbar-trigger"]',
    );
    expect(trigger).not.toBeNull();
    expect(trigger?.textContent).toContain(
      EN.trustRoots.topbar.pillLabel(EN.trustRoots.presets.officialName),
    );
    expect(trigger?.getAttribute('aria-expanded')).toBe('false');

    click(trigger as HTMLElement);
    expect(trigger?.getAttribute('aria-expanded')).toBe('true');
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).not.toBeNull();

    // Press Escape to close drawer and restore focus to TopNav trigger
    act(() => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
    expect(trigger?.getAttribute('aria-expanded')).toBe('false');
    expect(document.activeElement).toBe(trigger);

    // Click inline "Configure trust root" CTA inside untrusted-signer warning
    const configureBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-configure-trust-root"]',
    );
    expect(configureBtn).not.toBeNull();
    expect(configureBtn?.textContent?.trim()).toBe(
      EN.app.ovb.verdicts.untrusted_signer.configureTrustRootButton,
    );
    click(configureBtn as HTMLElement);
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).not.toBeNull();

    // Create & activate a custom trust root profile -> OvbVerifierPanel automatically re-verifies
    const newProfileBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-new-btn"]',
    );
    expect(newProfileBtn).not.toBeNull();
    click(newProfileBtn as HTMLElement);

    const nameInput = container.querySelector<HTMLInputElement>(
      '[data-testid="trust-root-editor-name"]',
    );
    const jsonTextarea = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="trust-root-editor-json"]',
    );
    expect(nameInput).not.toBeNull();
    expect(jsonTextarea).not.toBeNull();
    setInputValue(nameInput as HTMLInputElement, 'Production Signer');
    setInputValue(jsonTextarea as HTMLTextAreaElement, CUSTOM_TRUST_ROOT_JSON);

    const saveBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-editor-save"]',
    );
    await waitForCondition(() => saveBtn !== null && !saveBtn.disabled);
    click(saveBtn as HTMLElement);

    // OvbVerifierPanel re-verifies automatically and clears the untrusted-signer warning
    await waitForCondition(() => {
      const verdict = container.querySelector('[data-testid="ovb-overall-verdict"]');
      return verdict?.className.includes('ovb-pill--verified') ?? false;
    });
    expect(container.querySelector('[data-testid="ovb-untrusted-signer-warning"]')).toBeNull();
    expect(trigger?.textContent).toContain(EN.trustRoots.topbar.pillLabel('Production Signer'));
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
