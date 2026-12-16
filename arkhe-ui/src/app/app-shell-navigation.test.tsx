import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import { PT_PT } from '../i18n/pt-PT';
import { LOCALE_STORAGE_KEY } from '../i18n/types';
import { DEMO_GGUF_DIGEST_HEX, DEMO_GGUF_FILENAME } from './gguf-demo-fixture';
import { TrustRootProvider } from './TrustRootProvider';
import { DEV_LOCAL_PRESET_ID, OFFICIAL_RELEASE_TRUST_ROOT_JSON } from './trust-root-store';
import type {
  GgufAttestationReport,
  GgufStreamInspection,
  OvbVerificationReport,
  TrustRootValidation,
  VerifyApi,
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

const {
  mockVerifyOvbBundle,
  mockValidateTrustRoot,
  mockInspectGgufStream,
  mockVerifyGgufAttestationDigest,
} = vi.hoisted(() => ({
  mockVerifyOvbBundle:
    vi.fn<(bytes: Uint8Array, trustRootJson?: string) => Promise<OvbVerificationReport>>(),
  mockValidateTrustRoot: vi.fn<(json: string) => Promise<TrustRootValidation>>(),
  mockInspectGgufStream: vi.fn<(file: Blob) => Promise<GgufStreamInspection>>(),
  mockVerifyGgufAttestationDigest: vi.fn<() => Promise<GgufAttestationReport>>(),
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
      inspectGgufStream: (file: Blob) => mockInspectGgufStream(file),
      verifyGgufAttestationDigest: () => mockVerifyGgufAttestationDigest(),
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
    mockInspectGgufStream.mockResolvedValue({
      bytes: 374,
      digest_hex: DEMO_GGUF_DIGEST_HEX,
      header: {
        ok: true,
        magic_ok: true,
        available_bytes: 374,
        version: 3,
        tensor_count: 4,
        metadata_kv_count: 6,
        error: null,
      },
      metadata_entries: [
        { key: 'general.architecture', value_type: 'string', value: 'llama', truncated: false },
      ],
      metadata_truncated: false,
      metadata_error: null,
    });
    mockVerifyGgufAttestationDigest.mockResolvedValue({
      ok: true,
      header: {
        ok: true,
        magic_ok: true,
        available_bytes: 374,
        version: 3,
        tensor_count: 4,
        metadata_kv_count: 6,
        error: null,
      },
      model_digest_hex: DEMO_GGUF_DIGEST_HEX,
      declared_payload_digest_hex: DEMO_GGUF_DIGEST_HEX,
      link: {
        ok: true,
        expected_hex: DEMO_GGUF_DIGEST_HEX,
        computed_hex: DEMO_GGUF_DIGEST_HEX,
        error: null,
      },
      payload_is_model: true,
      binding_mode: 'full_payload',
      attestation: {
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      },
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

  it('exposes the GGUF tab in web mode without browser fallback gate and streams the bundled sample model', async () => {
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

    await waitForCondition(() => container.querySelector('[data-testid="nav-tab-gguf"]') !== null);

    const ggufTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-gguf"]');
    expect(ggufTab).not.toBeNull();
    click(ggufTab as HTMLElement);

    expect(ggufTab?.getAttribute('aria-selected')).toBe('true');
    expect(container.querySelector('[data-testid="gguf-workbench"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="gguf-browser-fallback"]')).toBeNull();
    expect(container.querySelector('[data-testid="gguf-empty-state"]')).not.toBeNull();

    const loadSampleBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-load-sample-gguf"]',
    );
    expect(loadSampleBtn).not.toBeNull();
    click(loadSampleBtn as HTMLElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="gguf-active-model-name"]') !== null,
    );

    expect(mockInspectGgufStream).toHaveBeenCalledTimes(1);
    expect(mockVerifyGgufAttestationDigest).toHaveBeenCalledTimes(1);
    expect(container.querySelector('[data-testid="gguf-active-model-name"]')?.textContent).toBe(
      DEMO_GGUF_FILENAME,
    );
    expect(container.querySelector('[data-testid="btn-export-gguf-sarif"]')).not.toBeNull();
  });
});
