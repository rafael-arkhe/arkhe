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
import type {
  OvbVerificationReport,
  TrustRootValidation,
  VerifyApi,
  VerifyRequestOptions,
} from './verify-adapter';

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

const { mockVerifyOvbBundle, mockValidateTrustRoot, mockVerifyAttestation } = vi.hoisted(() => ({
  mockVerifyOvbBundle:
    vi.fn<
      (
        bytes: Uint8Array,
        trustRootJson?: string,
        options?: VerifyRequestOptions,
      ) => Promise<OvbVerificationReport>
    >(),
  mockValidateTrustRoot: vi.fn<(json: string) => Promise<TrustRootValidation>>(),
  mockVerifyAttestation:
    vi.fn<
      (
        attestationJson: string,
        trustRootJson: string,
      ) => Promise<{
        ok: boolean;
        sha256: boolean;
        signature: boolean;
        inclusion: boolean;
        quorum: boolean;
        error: string | null;
      }>
    >(),
}));

vi.mock('./verify-adapter', () => ({
  loadVerify: vi.fn(
    async (): Promise<VerifyApi> => ({
      verifyAttestation: (attestationJson: string, trustRootJson: string) =>
        mockVerifyAttestation(attestationJson, trustRootJson),
      validateTrustRoot: (json: string) => mockValidateTrustRoot(json),
      verifyOvbBundle: (
        bytes: Uint8Array,
        trustRootJson?: string,
        options?: VerifyRequestOptions,
      ) => mockVerifyOvbBundle(bytes, trustRootJson, options),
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
    mockVerifyAttestation.mockResolvedValue({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    });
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

  it('opens TrustRootDrawer from untrusted-signer CTA and re-verifies on profile switch', async () => {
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
      expect.any(Blob),
      OFFICIAL_RELEASE_TRUST_ROOT_JSON,
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    );

    // Click inline "Manage profiles" CTA inside untrusted-signer warning
    const configureBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-untrusted-manage-trust-roots-btn"]',
    );
    expect(configureBtn).not.toBeNull();
    click(configureBtn as HTMLElement);

    // TrustRootDrawer opens in-place without leaving the verification view
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).not.toBeNull();

    // Activate Dev Local preset -> OvbVerifierPanel automatically re-verifies and clears warning
    const useDevBtn = container.querySelector<HTMLButtonElement>(
      `[data-testid="trust-root-use-${DEV_LOCAL_PRESET_ID}"]`,
    );
    expect(useDevBtn).not.toBeNull();
    click(useDevBtn as HTMLElement);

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

  it('unmounts ovb DOM on tab switch while keeping in-flight OVB verification alive and restoring verdict on return', async () => {
    let resolveVerify!: (report: OvbVerificationReport) => void;
    let capturedSignal: AbortSignal | undefined;
    mockVerifyOvbBundle.mockImplementation(
      (_bytes, _trustRootJson, options) =>
        new Promise<OvbVerificationReport>((resolve) => {
          capturedSignal = options?.signal;
          resolveVerify = resolve;
        }),
    );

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

    await waitForCondition(() => mockVerifyOvbBundle.mock.calls.length === 1);
    expect(container.querySelector('[data-testid="ovb-dropzone"]')).not.toBeNull();

    const legacyTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );
    const ovbTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    expect(legacyTab).not.toBeNull();
    expect(ovbTab).not.toBeNull();

    // Switch away while OVB verification is still in flight
    click(legacyTab as HTMLElement);
    expect(container.querySelector('[data-testid="ovb-dropzone"]')).toBeNull();
    expect(capturedSignal?.aborted).toBe(false);

    // Complete verification while OvbVerifierPanel is unmounted
    await act(async () => {
      resolveVerify(makeOvbReport(true));
      await Promise.resolve();
      await Promise.resolve();
    });

    // Return to OVB tab: completed verdict is rendered immediately without re-running verification
    click(ovbTab as HTMLElement);
    expect(container.querySelector('[data-testid="ovb-dropzone"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="ovb-overall-verdict"]')).not.toBeNull();
    expect(mockVerifyOvbBundle).toHaveBeenCalledTimes(1);
  });

  it('unmounts legacy-json DOM on tab switch and restores attestationJson, attachedFiles, and report on return', async () => {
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

    const legacyTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );
    const ovbTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    click(legacyTab as HTMLElement);

    // Attach an attestation JSON file via FileDropzone
    const fileInput = container.querySelector<HTMLInputElement>('input[type="file"]');
    expect(fileInput).not.toBeNull();
    const customAttestation = JSON.stringify({
      payload_sha256_hex: 'aa'.repeat(32),
      signature_hex: 'bb'.repeat(64),
      signer_public_key_hex: 'cc'.repeat(32),
    });
    const attestationFile = new File([customAttestation], 'session-audit.json', {
      type: 'application/json',
    });
    Object.defineProperty(fileInput, 'files', {
      configurable: true,
      value: [attestationFile],
    });
    await act(async () => {
      fileInput?.dispatchEvent(new Event('change', { bubbles: true }));
      await new Promise((r) => setTimeout(r, 20));
    });

    await waitForCondition(() =>
      (container.querySelector('.app-intake__files')?.textContent ?? '').includes(
        'session-audit.json',
      ),
    );

    // Submit verification
    const submitBtn = container.querySelector<HTMLButtonElement>(
      'form.app-chamber__form button[type="submit"]',
    );
    expect(submitBtn).not.toBeNull();
    click(submitBtn as HTMLElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="legacy-attestation-report"]') !== null,
    );

    // Switch to OVB tab -> legacy DOM unmounts
    click(ovbTab as HTMLElement);
    expect(container.querySelector('form.app-chamber__form')).toBeNull();
    expect(container.querySelector('[data-testid="legacy-attestation-report"]')).toBeNull();

    // Switch back to legacy-json -> attachedFiles, attestationJson, and report rehydrate immediately
    click(legacyTab as HTMLElement);
    expect(container.querySelector('.app-intake__files')?.textContent).toContain(
      'session-audit.json',
    );
    const textarea = container.querySelector<HTMLTextAreaElement>('#attestation');
    expect(textarea?.value).toBe(customAttestation);
    expect(container.querySelector('[data-testid="legacy-attestation-report"]')).not.toBeNull();
  });
});
