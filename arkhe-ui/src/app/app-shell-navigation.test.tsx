import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import axe from 'axe-core';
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
  UpdateCheck,
  UpdateDownloadProgress,
  UpdateInfo,
  UpdateInstallResult,
  UpdateRelaunchResult,
} from './updater-adapter';
import type {
  GgufAttestationReport,
  GgufStreamInspection,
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

const {
  mockVerifyOvbBundle,
  mockValidateTrustRoot,
  mockInspectGgufStream,
  mockVerifyGgufAttestationDigest,
  mockVerifyAttestation,
  mockUpdaterRuntimeAvailable,
  mockCheckForUpdate,
  mockInstallUpdate,
  mockRelaunchApp,
  mockNativeInspectionAvailable,
  mockSubscribeGgufFileDrop,
  mockDispose,
} = vi.hoisted(() => ({
  mockVerifyOvbBundle:
    vi.fn<
      (
        bytes: Uint8Array,
        trustRootJson?: string,
        options?: VerifyRequestOptions,
      ) => Promise<OvbVerificationReport>
    >(),
  mockValidateTrustRoot: vi.fn<(json: string) => Promise<TrustRootValidation>>(),
  mockInspectGgufStream: vi.fn<(file: Blob) => Promise<GgufStreamInspection>>(),
  mockVerifyGgufAttestationDigest: vi.fn<() => Promise<GgufAttestationReport>>(),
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
  mockUpdaterRuntimeAvailable: vi.fn<() => boolean>(() => false),
  mockCheckForUpdate: vi.fn<() => Promise<UpdateCheck>>(),
  mockInstallUpdate:
    vi.fn<
      (
        update: UpdateInfo,
        onProgress?: (progress: UpdateDownloadProgress) => void,
      ) => Promise<UpdateInstallResult>
    >(),
  mockRelaunchApp: vi.fn<() => Promise<UpdateRelaunchResult>>(),
  mockNativeInspectionAvailable: vi.fn<() => boolean>(() => true),
  mockSubscribeGgufFileDrop: vi.fn<() => () => void>(() => () => undefined),
  mockDispose: vi.fn<() => void>(),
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
      inspectGgufStream: (file: Blob) => mockInspectGgufStream(file),
      verifyGgufAttestationDigest: () => mockVerifyGgufAttestationDigest(),
      dispose: () => mockDispose(),
    }),
  ),
}));

vi.mock('./updater-adapter', () => ({
  updaterRuntimeAvailable: () => mockUpdaterRuntimeAvailable(),
  checkForUpdate: () => mockCheckForUpdate(),
  installUpdate: (update: UpdateInfo, onProgress?: (progress: UpdateDownloadProgress) => void) =>
    mockInstallUpdate(update, onProgress),
  relaunchApp: () => mockRelaunchApp(),
}));

vi.mock('./gguf-adapter', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./gguf-adapter')>();
  return {
    ...actual,
    nativeInspectionAvailable: () => mockNativeInspectionAvailable(),
    subscribeGgufFileDrop: () => mockSubscribeGgufFileDrop(),
  };
});

import { App } from './App';
import { DesktopApp } from './DesktopApp';
import { buildVerifierModeSearch, parseVerifierMode } from './verifier-mode';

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
    await waitForCondition(() => container.querySelector('form.app-chamber__form') !== null);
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
    await waitForCondition(
      () => container.querySelector('[data-testid="trust-root-drawer"]') !== null,
    );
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
    await waitForCondition(
      () => container.querySelector('[data-testid="gguf-workbench"]') !== null,
    );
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

  it('supports removing individual GGUF models and clearing the session in web App', async () => {
    mockNativeInspectionAvailable.mockReturnValue(false);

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
    click(container.querySelector('[data-testid="nav-tab-gguf"]') as HTMLElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="btn-load-sample-gguf"]') !== null,
    );
    click(container.querySelector('[data-testid="btn-load-sample-gguf"]') as HTMLElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="gguf-session-count"]')?.textContent === '1',
    );

    // Add a second GGUF file via the hidden web file input
    const fileInput = container.querySelector<HTMLInputElement>('[data-testid="gguf-file-input"]');
    expect(fileInput).not.toBeNull();
    const extraFile = new File([new Uint8Array([0x47, 0x47, 0x55, 0x46])], 'extra-model.gguf', {
      type: 'application/octet-stream',
    });
    Object.defineProperty(fileInput, 'files', {
      configurable: true,
      value: [extraFile],
    });
    await act(async () => {
      fileInput?.dispatchEvent(new Event('change', { bubbles: true }));
    });

    await waitForCondition(
      () => container.querySelector('[data-testid="gguf-session-count"]')?.textContent === '2',
    );
    expect(container.querySelector('[data-testid="gguf-active-model-name"]')?.textContent).toBe(
      'extra-model.gguf',
    );

    // Remove the newly added model -> selection falls back to the demo model
    const removeExtraBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="gguf-remove-model-extra-model.gguf"]',
    );
    expect(removeExtraBtn).not.toBeNull();
    click(removeExtraBtn as HTMLElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="gguf-session-count"]')?.textContent === '1',
    );
    expect(container.querySelector('[data-testid="gguf-active-model-name"]')?.textContent).toBe(
      DEMO_GGUF_FILENAME,
    );

    // Clear the remaining session -> returns to empty state
    const clearBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-clear-gguf-models"]',
    );
    expect(clearBtn).not.toBeNull();
    click(clearBtn as HTMLElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="gguf-empty-state"]') !== null,
    );
    expect(container.querySelector('[data-testid="gguf-session-count"]')?.textContent).toBe('0');
    expect(container.querySelector('[data-testid="btn-clear-gguf-models"]')).toBeNull();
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
    expect(container.querySelector<HTMLElement>('#web-shell-panel-ovb')?.hidden).toBe(true);
    expect(capturedSignal?.aborted).toBe(false);

    // Complete verification while OvbVerifierPanel is hidden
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
    await waitForCondition(
      () => container.querySelector('#web-shell-panel-legacy-json input[type="file"]') !== null,
    );
    const fileInput = container.querySelector<HTMLInputElement>(
      '#web-shell-panel-legacy-json input[type="file"]',
    );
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

    // Switch to OVB tab -> legacy panel hides while preserving aria-controls
    click(ovbTab as HTMLElement);
    expect(container.querySelector<HTMLElement>('#web-shell-panel-legacy-json')?.hidden).toBe(true);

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

function collectDuplicateIds(root: HTMLElement): string[] {
  const seen = new Set<string>();
  const duplicates: string[] = [];
  for (const el of root.querySelectorAll('[id]')) {
    const id = el.getAttribute('id');
    if (!id) continue;
    if (seen.has(id)) {
      duplicates.push(id);
    } else {
      seen.add(id);
    }
  }
  return duplicates;
}

function setTextareaValue(textarea: HTMLTextAreaElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set;
  act(() => {
    setter?.call(textarea, value);
    textarea.dispatchEvent(new Event('input', { bubbles: true }));
    textarea.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

const SAMPLE_UPDATE: UpdateInfo = {
  updateAvailable: true,
  version: '0.2.0',
  currentVersion: '0.1.0',
  publishedAt: '2026-06-01T12:00:00Z',
  notes: 'Verifier stability and background tab persistence.',
  assetName: 'arkhe-0.2.0.AppImage',
  assetKind: 'appimage',
};

describe('Workflow TabPanel persistence across tab switches', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
    window.localStorage.setItem(LOCALE_STORAGE_KEY, 'en');
    mockUpdaterRuntimeAvailable.mockReturnValue(true);
    mockValidateTrustRoot.mockResolvedValue({
      ok: true,
      keyCount: 1,
      fingerprints: ['aaaa…aaaa'],
      error: null,
    });
    mockVerifyOvbBundle.mockResolvedValue(makeOvbReport(true));
    mockVerifyAttestation.mockResolvedValue({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    });
    mockCheckForUpdate.mockResolvedValue({ kind: 'available', update: SAMPLE_UPDATE });
    mockInstallUpdate.mockResolvedValue({ kind: 'installed', update: SAMPLE_UPDATE });
    mockRelaunchApp.mockResolvedValue({ kind: 'relaunching' });
  });

  afterEach(() => {
    cleanupAll();
    window.localStorage.clear();
  });

  it('unmounts inactive TabPanels in App while preserving OVB session, Legacy JSON edits, attached files, and report across tab switches', async () => {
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

    expect(container.querySelector<HTMLElement>('#web-shell-panel-ovb')?.hidden).toBe(false);
    const initialLegacyPanel = container.querySelector<HTMLElement>('#web-shell-panel-legacy-json');
    expect(initialLegacyPanel).not.toBeNull();
    expect(initialLegacyPanel?.hidden).toBe(true);
    expect(initialLegacyPanel?.childElementCount).toBe(0);
    expect(collectDuplicateIds(container)).toEqual([]);

    expect(container.querySelector('[data-testid="ovb-dropzone"]')).not.toBeNull();
    const initialVerifyCalls = mockVerifyOvbBundle.mock.calls.length;

    const legacyTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );
    const ovbTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    expect(legacyTab).not.toBeNull();
    expect(ovbTab).not.toBeNull();

    // Switch to Legacy JSON -> OVB panel hides cleanly
    click(legacyTab as HTMLElement);
    expect(container.querySelector<HTMLElement>('#web-shell-panel-ovb')?.hidden).toBe(true);
    const legacyPanel = container.querySelector<HTMLElement>('#web-shell-panel-legacy-json');
    expect(legacyPanel).not.toBeNull();
    expect(legacyPanel?.hidden).toBe(false);
    await waitForCondition(() => legacyPanel?.querySelector('input[type="file"]') !== null);

    // Attach a JSON attestation file, edit attestation JSON, and produce a verification report
    const fileInput = legacyPanel?.querySelector<HTMLInputElement>('input[type="file"]');
    expect(fileInput).not.toBeNull();
    const customAttestationJson = JSON.stringify({
      artifact_sha256: 'ab'.repeat(32),
      signature_hex: 'cd'.repeat(64),
      quorum: 1,
    });
    const attachedFile = new File([customAttestationJson], 'custom-attestation.json', {
      type: 'application/json',
    });
    await act(async () => {
      Object.defineProperty(fileInput, 'files', {
        value: [attachedFile],
        configurable: true,
      });
      fileInput?.dispatchEvent(new Event('change', { bubbles: true }));
      await new Promise((r) => setTimeout(r, 30));
    });

    const manualToggle = legacyPanel?.querySelector<HTMLButtonElement>(
      'button[aria-controls="manual-json-editor"]',
    );
    if (manualToggle && manualToggle.getAttribute('aria-expanded') !== 'true') {
      click(manualToggle);
    }

    const attestationTextarea = legacyPanel?.querySelector<HTMLTextAreaElement>('#attestation');
    expect(attestationTextarea).not.toBeNull();
    const editedJson = JSON.stringify({ edited: true, artifact_sha256: 'ff'.repeat(32) });
    setTextareaValue(attestationTextarea as HTMLTextAreaElement, editedJson);

    const submitBtn = legacyPanel?.querySelector<HTMLButtonElement>('button[type="submit"]');
    expect(submitBtn).not.toBeNull();
    click(submitBtn as HTMLElement);

    await waitForCondition(
      () => legacyPanel?.querySelector('[data-testid="legacy-attestation-report"]') !== null,
    );

    // Switch back to OVB -> legacy panel hides, OVB verdict remains intact with no re-verification
    click(ovbTab as HTMLElement);
    expect(container.querySelector<HTMLElement>('#web-shell-panel-ovb')?.hidden).toBe(false);
    expect(container.querySelector<HTMLElement>('#web-shell-panel-legacy-json')?.hidden).toBe(true);
    expect(container.querySelector('[data-testid="ovb-overall-verdict"]')).not.toBeNull();
    expect(mockVerifyOvbBundle.mock.calls.length).toBe(initialVerifyCalls);

    // Switch back to Legacy JSON -> edited JSON, attached file, and report remain intact
    click(legacyTab as HTMLElement);
    const remountedLegacyPanel = container.querySelector<HTMLElement>(
      '#web-shell-panel-legacy-json',
    );
    expect(remountedLegacyPanel).not.toBeNull();
    expect(remountedLegacyPanel?.querySelector<HTMLTextAreaElement>('#attestation')?.value).toBe(
      editedJson,
    );
    expect(remountedLegacyPanel?.querySelector('.app-intake__file-name')?.textContent).toBe(
      'custom-attestation.json',
    );
    expect(
      remountedLegacyPanel?.querySelector('[data-testid="legacy-attestation-report"]'),
    ).not.toBeNull();
    expect(collectDuplicateIds(container)).toEqual([]);

    const axeResults = await axe.run(container);
    expect(axeResults.violations).toEqual([]);
  });

  it('unmounts inactive workflow TabPanels in DesktopApp without auto-checking updates, preserving OVB, Legacy JSON, and in-flight update state', async () => {
    let resolveCheck!: (value: UpdateCheck) => void;
    mockCheckForUpdate.mockImplementation(
      () =>
        new Promise<UpdateCheck>((resolve) => {
          resolveCheck = resolve;
        }),
    );

    let emitProgress: ((progress: UpdateDownloadProgress) => void) | undefined;
    let resolveInstall!: (value: UpdateInstallResult) => void;
    mockInstallUpdate.mockImplementation(
      (_update, onProgress) =>
        new Promise<UpdateInstallResult>((resolve) => {
          emitProgress = onProgress;
          resolveInstall = resolve;
        }),
    );

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <TrustRootProvider>
              <DesktopApp />
            </TrustRootProvider>
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await waitForCondition(
      () => container.querySelector('[data-testid="ovb-overall-verdict"]') !== null,
    );

    // Offline-first guarantee: mounting UpdatesSessionProvider triggers zero update checks
    expect(mockCheckForUpdate).not.toHaveBeenCalled();

    expect(container.querySelector<HTMLElement>('#desktop-shell-panel-ovb')?.hidden).toBe(false);
    for (const inactiveId of [
      '#desktop-shell-panel-legacy-json',
      '#desktop-shell-panel-gguf',
      '#desktop-shell-panel-updates',
    ]) {
      const inactivePanel = container.querySelector<HTMLElement>(inactiveId);
      expect(inactivePanel).not.toBeNull();
      expect(inactivePanel?.hidden).toBe(true);
      expect(inactivePanel?.childElementCount).toBe(0);
    }
    expect(collectDuplicateIds(container)).toEqual([]);

    expect(container.querySelector('[data-testid="ovb-dropzone"]')).not.toBeNull();
    const initialVerifyCalls = mockVerifyOvbBundle.mock.calls.length;

    const ovbTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    const legacyTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );
    const ggufTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-gguf"]');
    const updatesTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-updates"]',
    );

    // Switch OVB -> Legacy JSON, edit JSON and submit report
    click(legacyTab as HTMLElement);
    expect(container.querySelector<HTMLElement>('#desktop-shell-panel-ovb')?.hidden).toBe(true);
    const legacyPanel = container.querySelector<HTMLElement>('#desktop-shell-panel-legacy-json');
    expect(legacyPanel).not.toBeNull();
    expect(legacyPanel?.hidden).toBe(false);
    await waitForCondition(() => legacyPanel?.querySelector('#attestation') !== null);

    await waitForCondition(() => legacyPanel?.querySelector('#attestation') !== null);
    const attestationTextarea = legacyPanel?.querySelector<HTMLTextAreaElement>('#attestation');
    expect(attestationTextarea).not.toBeNull();
    const desktopEditedJson = JSON.stringify({ desktopEdited: true });
    setTextareaValue(attestationTextarea as HTMLTextAreaElement, desktopEditedJson);

    const submitBtn = legacyPanel?.querySelector<HTMLButtonElement>('button[type="submit"]');
    click(submitBtn as HTMLElement);
    await waitForCondition(
      () => legacyPanel?.querySelector('[data-testid="legacy-attestation-report"]') !== null,
    );

    // Switch Legacy JSON -> GGUF -> Legacy JSON -> state preserved across hide/show
    click(ggufTab as HTMLElement);
    expect(container.querySelector<HTMLElement>('#desktop-shell-panel-gguf')?.hidden).toBe(false);
    expect(container.querySelector<HTMLElement>('#desktop-shell-panel-legacy-json')?.hidden).toBe(
      true,
    );

    click(legacyTab as HTMLElement);
    const remountedLegacyPanel = container.querySelector<HTMLElement>(
      '#desktop-shell-panel-legacy-json',
    );
    expect(remountedLegacyPanel?.querySelector<HTMLTextAreaElement>('#attestation')?.value).toBe(
      desktopEditedJson,
    );
    expect(
      remountedLegacyPanel?.querySelector('[data-testid="legacy-attestation-report"]'),
    ).not.toBeNull();

    // Switch back to OVB -> verdict preserved without re-verification
    click(ovbTab as HTMLElement);
    expect(container.querySelector('[data-testid="ovb-overall-verdict"]')).not.toBeNull();
    expect(mockVerifyOvbBundle.mock.calls.length).toBe(initialVerifyCalls);

    // Switch to Updates, start checkForUpdate, switch away to OVB while in flight
    click(updatesTab as HTMLElement);
    const updatesPanel = container.querySelector<HTMLElement>('#desktop-shell-panel-updates');
    expect(updatesPanel).not.toBeNull();
    await waitForCondition(
      () => updatesPanel?.querySelector('[data-testid="btn-check-updates"]') !== null,
    );
    const checkBtn = updatesPanel?.querySelector<HTMLButtonElement>(
      '[data-testid="btn-check-updates"]',
    );
    expect(checkBtn).not.toBeNull();
    click(checkBtn as HTMLElement);
    expect(mockCheckForUpdate).toHaveBeenCalledTimes(1);

    click(ovbTab as HTMLElement);
    expect(container.querySelector<HTMLElement>('#desktop-shell-panel-updates')?.hidden).toBe(true);

    // Resolve checkForUpdate while Updates tab is hidden
    await act(async () => {
      resolveCheck({ kind: 'available', update: SAMPLE_UPDATE });
      await Promise.resolve();
      await Promise.resolve();
    });

    // Return to Updates -> checkResult is preserved and install button is ready
    click(updatesTab as HTMLElement);
    const updatesAfterCheck = container.querySelector<HTMLElement>('#desktop-shell-panel-updates');
    expect(updatesAfterCheck).not.toBeNull();
    const startInstallBtn = updatesAfterCheck?.querySelector<HTMLButtonElement>(
      '[data-testid="btn-start-install"]',
    );
    expect(startInstallBtn).not.toBeNull();
    click(startInstallBtn as HTMLElement);

    const confirmInstallBtn = updatesAfterCheck?.querySelector<HTMLButtonElement>(
      '[data-testid="btn-confirm-install"]',
    );
    expect(confirmInstallBtn).not.toBeNull();
    click(confirmInstallBtn as HTMLElement);
    expect(mockInstallUpdate).toHaveBeenCalledTimes(1);

    // Switch away to OVB during download & install
    click(ovbTab as HTMLElement);
    expect(container.querySelector<HTMLElement>('#desktop-shell-panel-updates')?.hidden).toBe(true);

    // Emit download progress while Updates tab is hidden
    await act(async () => {
      emitProgress?.({
        phase: 'downloading',
        downloaded: 512,
        total: 1024,
      });
      await Promise.resolve();
    });

    // Return to Updates mid-download -> progress state is preserved
    click(updatesTab as HTMLElement);
    const updatesMidDownload = container.querySelector<HTMLElement>('#desktop-shell-panel-updates');
    expect(updatesMidDownload).not.toBeNull();
    expect(
      updatesMidDownload?.querySelector('[data-testid="update-install-progress"]'),
    ).not.toBeNull();
    const progressEl = updatesMidDownload?.querySelector<HTMLProgressElement>('progress');
    expect(progressEl?.value).toBe(512);
    expect(progressEl?.max).toBe(1024);

    // Switch back to OVB and finish install while Updates tab is hidden
    click(ovbTab as HTMLElement);
    expect(container.querySelector<HTMLElement>('#desktop-shell-panel-updates')?.hidden).toBe(true);

    await act(async () => {
      resolveInstall({ kind: 'installed', update: SAMPLE_UPDATE });
      await Promise.resolve();
      await Promise.resolve();
    });

    // Return to Updates -> installed notice and Restart now action are ready
    click(updatesTab as HTMLElement);
    const updatesInstalled = container.querySelector<HTMLElement>('#desktop-shell-panel-updates');
    expect(updatesInstalled).not.toBeNull();
    expect(
      updatesInstalled?.querySelector('[data-testid="update-installed-notice"]'),
    ).not.toBeNull();
    expect(updatesInstalled?.querySelector('[data-testid="btn-restart-now"]')).not.toBeNull();
    expect(collectDuplicateIds(container)).toEqual([]);

    const axeResults = await axe.run(container);
    expect(axeResults.violations).toEqual([]);
  });

  it('defers hidden tab mount effects until first visit and preserves state afterward', async () => {
    mockNativeInspectionAvailable.mockReturnValue(true);
    mockUpdaterRuntimeAvailable.mockReturnValue(true);
    let resolveCheck!: (result: UpdateCheck) => void;
    mockCheckForUpdate.mockImplementation(
      () =>
        new Promise<UpdateCheck>((resolve) => {
          resolveCheck = resolve;
        }),
    );

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <TrustRootProvider>
              <DesktopApp />
            </TrustRootProvider>
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await waitForCondition(
      () => container.querySelector('[data-testid="ovb-overall-verdict"]') !== null,
    );

    // Hidden GGUF tab must not register native file drop listeners on startup.
    expect(mockSubscribeGgufFileDrop).toHaveBeenCalledTimes(0);

    const ovbTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    const legacyTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );
    const ggufTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-gguf"]');
    const updatesTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-updates"]',
    );
    // Visiting GGUF for the first time mounts GgufWorkbenchView and subscribes once.
    click(ggufTab as HTMLElement);
    await waitForCondition(() => mockSubscribeGgufFileDrop.mock.calls.length === 1);
    expect(mockSubscribeGgufFileDrop).toHaveBeenCalledTimes(1);
    expect(container.querySelector('#desktop-shell-panel-gguf')).not.toBeNull();

    // Visiting Legacy JSON mounts it and preserves edits across tab switches via VerificationSessionProvider.
    click(legacyTab as HTMLElement);
    await waitForCondition(
      () => container.querySelector('#desktop-shell-panel-legacy-json #attestation') !== null,
    );
    const textarea = container.querySelector<HTMLTextAreaElement>(
      '#desktop-shell-panel-legacy-json #attestation',
    );
    expect(textarea).not.toBeNull();
    const editedValue = JSON.stringify({ lazyPreserved: true });
    setTextareaValue(textarea as HTMLTextAreaElement, editedValue);

    click(ovbTab as HTMLElement);
    expect(container.querySelector<HTMLElement>('#desktop-shell-panel-legacy-json')?.hidden).toBe(
      true,
    );
    click(legacyTab as HTMLElement);
    await waitForCondition(
      () => container.querySelector('#desktop-shell-panel-legacy-json #attestation') !== null,
    );
    expect(
      container.querySelector<HTMLTextAreaElement>('#desktop-shell-panel-legacy-json #attestation')
        ?.value,
    ).toBe(editedValue);

    // Visiting Updates mounts it and preserves in-flight checkForUpdate across tab switches via UpdatesSessionProvider.
    click(updatesTab as HTMLElement);
    await waitForCondition(
      () =>
        container.querySelector(
          '#desktop-shell-panel-updates [data-testid="btn-check-updates"]',
        ) !== null,
    );
    click(
      container.querySelector(
        '#desktop-shell-panel-updates [data-testid="btn-check-updates"]',
      ) as HTMLElement,
    );
    expect(mockCheckForUpdate).toHaveBeenCalledTimes(1);

    click(ovbTab as HTMLElement);
    expect(container.querySelector<HTMLElement>('#desktop-shell-panel-updates')?.hidden).toBe(true);

    await act(async () => {
      resolveCheck({ kind: 'available', update: SAMPLE_UPDATE });
      await Promise.resolve();
      await Promise.resolve();
    });

    click(updatesTab as HTMLElement);
    await waitForCondition(
      () =>
        container.querySelector(
          '#desktop-shell-panel-updates [data-testid="btn-start-install"]',
        ) !== null,
    );
    expect(
      container.querySelector('#desktop-shell-panel-updates [data-testid="btn-start-install"]'),
    ).not.toBeNull();
  });

  it('web_gguf_workbench_removes_single_model_and_clears_session', async () => {
    mockNativeInspectionAvailable.mockReturnValue(false);

    const { container } = render(
      <ThemeProvider>
        <LocaleProvider>
          <LiveAnnouncerProvider>
            <App />
          </LiveAnnouncerProvider>
        </LocaleProvider>
      </ThemeProvider>,
    );

    const ggufTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-gguf"]');
    expect(ggufTab).not.toBeNull();
    click(ggufTab as HTMLButtonElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="btn-load-sample-gguf-sidebar"]') !== null,
    );

    // 1. Load first model (demo)
    click(
      container.querySelector('[data-testid="btn-load-sample-gguf-sidebar"]') as HTMLButtonElement,
    );
    await waitForCondition(
      () => container.querySelector('[data-testid="gguf-session-count"]')?.textContent === '1',
    );

    // 2. Load second model via browser file input
    const fileInput = container.querySelector<HTMLInputElement>('[data-testid="gguf-file-input"]');
    expect(fileInput).not.toBeNull();
    const secondFile = new File([new Uint8Array([0x47, 0x47, 0x55, 0x46])], 'second-model.gguf', {
      type: 'application/octet-stream',
    });
    Object.defineProperty(fileInput as HTMLInputElement, 'files', {
      configurable: true,
      value: [secondFile],
    });
    act(() => {
      (fileInput as HTMLInputElement).dispatchEvent(new Event('change', { bubbles: true }));
    });

    await waitForCondition(
      () => container.querySelector('[data-testid="gguf-session-count"]')?.textContent === '2',
    );

    // 3. Remove the currently selected model (second-model.gguf) -> demo model remains selected
    const removeSecondBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="gguf-remove-model-second-model.gguf"]',
    );
    expect(removeSecondBtn).not.toBeNull();
    click(removeSecondBtn as HTMLButtonElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="gguf-session-count"]')?.textContent === '1',
    );
    expect(
      container.querySelector('[data-testid="gguf-session-item-second-model.gguf"]'),
    ).toBeNull();
    const demoItem = container.querySelector(
      `[data-testid="gguf-session-item-${DEMO_GGUF_FILENAME}"]`,
    );
    expect(demoItem).not.toBeNull();
    expect(demoItem?.getAttribute('aria-current')).toBe('true');

    // 4. Clear all remaining models from the session
    const clearBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-clear-gguf-models"]',
    );
    expect(clearBtn).not.toBeNull();
    click(clearBtn as HTMLButtonElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="gguf-session-count"]')?.textContent === '0',
    );
    expect(container.querySelector('[data-testid="gguf-empty-state"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="btn-clear-gguf-models"]')).toBeNull();
  });
});

describe('VerifierMode URL query string synchronization (?mode=)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.history.replaceState(null, '', '/');
    window.localStorage.clear();
    window.localStorage.setItem(LOCALE_STORAGE_KEY, 'en');
    mockValidateTrustRoot.mockResolvedValue({
      ok: true,
      keyCount: 1,
      fingerprints: ['aaaa…aaaa'],
      error: null,
    });
    mockVerifyOvbBundle.mockResolvedValue(makeOvbReport(true));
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
    window.history.replaceState(null, '', '/');
  });

  it('parseVerifierMode parses valid modes and falls back fail-closed to ovb', () => {
    expect(parseVerifierMode('')).toBe('ovb');
    expect(parseVerifierMode('?mode=ovb')).toBe('ovb');
    expect(parseVerifierMode('?mode=gguf')).toBe('gguf');
    expect(parseVerifierMode('?mode=trust-roots')).toBe('trust-roots');
    expect(parseVerifierMode('?foo=1&mode=legacy-json&bar=2')).toBe('legacy-json');
    expect(parseVerifierMode('?mode=invalido')).toBe('ovb');
    expect(parseVerifierMode('?mode=GGUF')).toBe('ovb');
    expect(parseVerifierMode('?other=value')).toBe('ovb');
  });

  it('buildVerifierModeSearch updates mode, normalizes ovb, and preserves unrelated query params', () => {
    expect(buildVerifierModeSearch('', 'legacy-json')).toBe('?mode=legacy-json');
    expect(buildVerifierModeSearch('', 'gguf')).toBe('?mode=gguf');
    expect(buildVerifierModeSearch('', 'trust-roots')).toBe('?mode=trust-roots');
    expect(buildVerifierModeSearch('?mode=legacy-json', 'ovb')).toBe('');
    expect(buildVerifierModeSearch('?foo=1&mode=gguf&lang=pt-BR', 'legacy-json')).toBe(
      '?foo=1&mode=legacy-json&lang=pt-BR',
    );
    expect(buildVerifierModeSearch('?foo=1&mode=gguf&lang=pt-BR', 'ovb')).toBe('?foo=1&lang=pt-BR');
    expect(buildVerifierModeSearch('?mode=invalido', 'ovb')).toBe('');
  });

  it('opens directly in GGUF Workbench when initialized with ?mode=gguf', async () => {
    window.history.replaceState(null, '', '/?mode=gguf');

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
      () => container.querySelector('[data-testid="gguf-workbench"]') !== null,
    );

    const tablist = container.querySelector('[role="tablist"]');
    expect(tablist).not.toBeNull();
    const ggufTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-gguf"]');
    const ovbTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    expect(ggufTab?.getAttribute('aria-selected')).toBe('true');
    expect(ovbTab?.getAttribute('aria-selected')).toBe('false');
    expect(container.querySelector('[data-testid="gguf-workbench"]')).not.toBeNull();
  });

  it('updates window.location.search on tab click and keyboard navigation, preserving other params and normalizing ovb', async () => {
    window.history.replaceState(null, '', '/?ref=audit#section');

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
    const ggufTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-gguf"]');
    expect(legacyTab).not.toBeNull();
    expect(ovbTab).not.toBeNull();
    expect(ggufTab).not.toBeNull();

    click(legacyTab as HTMLElement);
    expect(window.location.search).toBe('?ref=audit&mode=legacy-json');
    expect(window.location.hash).toBe('#section');
    expect(legacyTab?.getAttribute('aria-selected')).toBe('true');

    // Keyboard navigation keeps focus and updates URL query param
    act(() => {
      legacyTab?.focus();
      legacyTab?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(ggufTab);
    expect(ggufTab?.getAttribute('aria-selected')).toBe('true');
    expect(window.location.search).toBe('?ref=audit&mode=gguf');

    // Returning to OVB removes the mode param while preserving unrelated params
    click(ovbTab as HTMLElement);
    expect(window.location.search).toBe('?ref=audit');
    expect(window.location.hash).toBe('#section');
    expect(ovbTab?.getAttribute('aria-selected')).toBe('true');

    // Without other params, clicking legacy-json -> ovb normalizes to empty search
    window.history.replaceState(null, '', '/');
    click(legacyTab as HTMLElement);
    expect(window.location.search).toBe('?mode=legacy-json');
    click(ovbTab as HTMLElement);
    expect(window.location.search).toBe('');
  });

  it('falls back safely to ovb when initialized with invalid ?mode=invalido and responds to popstate', async () => {
    window.history.replaceState(null, '', '/?mode=invalido');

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

    const ovbTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    const ggufTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-gguf"]');
    expect(ovbTab?.getAttribute('aria-selected')).toBe('true');
    expect(container.querySelector('[data-testid="gguf-workbench"]')).toBeNull();

    // Browser history navigation (popstate) updates the active mode
    act(() => {
      window.history.replaceState(null, '', '/?mode=gguf');
      window.dispatchEvent(new PopStateEvent('popstate'));
    });

    await waitForCondition(
      () => container.querySelector('[data-testid="gguf-workbench"]') !== null,
    );
    expect(ggufTab?.getAttribute('aria-selected')).toBe('true');
    expect(ovbTab?.getAttribute('aria-selected')).toBe('false');
  });

  it('renders TrustRootsView in the dedicated trust-roots tab of App and supports inspecting, duplicating, editing JSON, and gated deletion', async () => {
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
      () => container.querySelector('[data-testid="nav-tab-trust-roots"]') !== null,
    );

    const trustRootsTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-trust-roots"]',
    );
    expect(trustRootsTab).not.toBeNull();
    click(trustRootsTab as HTMLButtonElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="trust-roots-view"]') !== null,
    );
    expect(trustRootsTab?.getAttribute('aria-selected')).toBe('true');
    expect(window.location.search).toBe('?mode=trust-roots');
    expect(document.title).toBe(EN.app.documentTitles.trustRoots);

    // Inspect read-only built-in preset JSON
    const managerJson = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="trust-root-manager-json"]',
    );
    expect(managerJson).not.toBeNull();
    expect(managerJson?.readOnly).toBe(true);
    expect(container.querySelector('[data-testid="trust-root-readonly-banner"]')).not.toBeNull();

    // Duplicate read-only preset into an editable custom profile
    const duplicateBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-duplicate-btn"]',
    );
    expect(duplicateBtn).not.toBeNull();
    click(duplicateBtn as HTMLButtonElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="trust-root-readonly-banner"]') === null,
    );
    const editableJson = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="trust-root-manager-json"]',
    );
    expect(editableJson?.readOnly).toBe(false);

    // Edit custom profile JSON directly in TrustRootsView
    const updatedJson = JSON.stringify(['bb'.repeat(32)]);
    const textareaSetter = Object.getOwnPropertyDescriptor(
      HTMLTextAreaElement.prototype,
      'value',
    )?.set;
    act(() => {
      textareaSetter?.call(editableJson, updatedJson);
      editableJson?.dispatchEvent(new Event('input', { bubbles: true }));
      editableJson?.dispatchEvent(new Event('change', { bubbles: true }));
    });
    expect(editableJson?.value).toBe(updatedJson);

    // Delete in TrustRootsView's TrustRootSelector requires confirmation modal
    const deleteBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-delete-btn"]',
    );
    expect(deleteBtn?.disabled).toBe(false);
    click(deleteBtn as HTMLButtonElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="trust-root-delete-dialog"]') !== null,
    );
    // Cancel keeps custom profile active
    click(
      container.querySelector(
        '[data-testid="trust-root-delete-dialog-cancel"]',
      ) as HTMLButtonElement,
    );
    expect(container.querySelector('[data-testid="trust-root-delete-dialog"]')).toBeNull();
    expect(
      container.querySelector<HTMLTextAreaElement>('[data-testid="trust-root-manager-json"]')
        ?.value,
    ).toBe(updatedJson);

    // Confirm removes custom profile and returns to read-only default preset
    click(deleteBtn as HTMLButtonElement);
    await waitForCondition(
      () => container.querySelector('[data-testid="trust-root-delete-dialog"]') !== null,
    );
    click(
      container.querySelector(
        '[data-testid="trust-root-delete-dialog-confirm"]',
      ) as HTMLButtonElement,
    );
    await waitForCondition(
      () => container.querySelector('[data-testid="trust-root-readonly-banner"]') !== null,
    );
  });

  it('renders TrustRootsView in the dedicated trust-roots tab of DesktopApp', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <TrustRootProvider>
              <DesktopApp />
            </TrustRootProvider>
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await waitForCondition(
      () => container.querySelector('[data-testid="nav-tab-trust-roots"]') !== null,
    );

    const trustRootsTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-trust-roots"]',
    );
    click(trustRootsTab as HTMLButtonElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="trust-roots-view"]') !== null,
    );
    expect(trustRootsTab?.getAttribute('aria-selected')).toBe('true');
    expect(container.querySelector('[data-testid="trust-root-manager-json"]')).not.toBeNull();
  });
});

interface BundleBudgetResult {
  ok: boolean;
  distDir: string;
  entryFile: string | null;
  entryRawBytes: number;
  entryGzipBytes: number;
  vendorFile: string | null;
  ovbFile: string | null;
  ovbBytes: number;
  errors: string[];
}

async function runValidateBundleBudget(
  distDir: string,
  options?: { maxEntryRawBytes?: number; maxEntryGzipBytes?: number; checkSeo?: boolean },
): Promise<BundleBudgetResult> {
  const scriptUrl = pathToFileURL(
    path.resolve(import.meta.dirname, '../../scripts/check-bundle-budget.mjs'),
  ).href;
  const mod = (await import(/* @vite-ignore */ scriptUrl)) as {
    validateBundleBudget: (
      dir: string,
      opts?: { maxEntryRawBytes?: number; maxEntryGzipBytes?: number; checkSeo?: boolean },
    ) => BundleBudgetResult;
  };
  return mod.validateBundleBudget(distDir, options);
}

describe('check-bundle-budget.mjs CI gate', () => {
  function createSyntheticDist(options?: {
    entrySource?: string;
    extraJs?: Record<string, string>;
    includeVendor?: boolean;
    includeOvb?: boolean;
  }): string {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'arkhe-bundle-budget-'));
    const assetsDir = path.join(dir, 'assets');
    mkdirSync(assetsDir, { recursive: true });
    writeFileSync(
      path.join(dir, 'index.html'),
      '<!doctype html><html><head><script type="module" src="/assets/index-abc123.js"></script></head><body></body></html>',
      'utf8',
    );
    writeFileSync(
      path.join(assetsDir, 'index-abc123.js'),
      options?.entrySource ?? 'console.log("ok");',
      'utf8',
    );
    if (options?.includeVendor !== false) {
      writeFileSync(path.join(assetsDir, 'vendor-def456.js'), 'export const v = 1;', 'utf8');
    }
    if (options?.includeOvb !== false) {
      const ovbBuf = Buffer.alloc(49_765, 0);
      ovbBuf[0] = 0x50;
      ovbBuf[1] = 0x4b;
      ovbBuf[2] = 0x03;
      ovbBuf[3] = 0x04;
      writeFileSync(path.join(assetsDir, 'demo-xyz789.ovb'), ovbBuf);
    }
    for (const [name, content] of Object.entries(options?.extraJs ?? {})) {
      writeFileSync(path.join(assetsDir, name), content, 'utf8');
    }
    return dir;
  }

  it('passes when entry chunk is under budget, vendor chunk and demo.ovb exist, and no excluded modules leak', async () => {
    const dir = createSyntheticDist({
      entrySource:
        'const f=["assets/TrustRootDrawer-1234.js"];const d=()=>import("./GgufWorkbenchView-5678.js").then(e=>({default:e.GgufWorkbenchView}));export{f,d};',
    });
    try {
      const result = await runValidateBundleBudget(dir);
      expect(result.ok).toBe(true);
      expect(result.errors).toEqual([]);
      expect(result.ovbBytes).toBe(49_765);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('fails when entry chunk exceeds the configured byte limit', async () => {
    const dir = createSyntheticDist({
      entrySource: 'x'.repeat(2048),
    });
    try {
      const result = await runValidateBundleBudget(dir, { maxEntryRawBytes: 1024 });
      expect(result.ok).toBe(false);
      expect(result.errors.some((err) => err.includes('excede o limite bruto'))).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('fails when entry chunk statically contains TrustRootDrawer or GgufWorkbenchView', async () => {
    const dir = createSyntheticDist({
      entrySource:
        'function TrustRootDrawer(){return null;} function GgufWorkbenchView(){return null;}',
    });
    try {
      const result = await runValidateBundleBudget(dir);
      expect(result.ok).toBe(false);
      expect(result.errors.some((err) => err.includes('TrustRootDrawer'))).toBe(true);
      expect(result.errors.some((err) => err.includes('GgufWorkbenchView'))).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('fails when DEMO_OVB_BASE64 leaks into any JS chunk or demo.ovb asset is missing', async () => {
    const dir = createSyntheticDist({
      includeOvb: false,
      extraJs: { 'chunk-leak.js': 'export const DEMO_OVB_BASE64 = "UEsDBBQAAAAIAAAAIQASf753";' },
    });
    try {
      const result = await runValidateBundleBudget(dir);
      expect(result.ok).toBe(false);
      expect(result.errors.some((err) => err.includes('DEMO_OVB_BASE64'))).toBe(true);
      expect(result.errors.some((err) => err.includes('demo-*.ovb'))).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('enforces robots.txt Sitemap, sitemap.xml, and lighthouserc.json staticDistDir when checkSeo is enabled', async () => {
    const dir = createSyntheticDist();
    try {
      const missingResult = await runValidateBundleBudget(dir, { checkSeo: true });
      expect(missingResult.ok).toBe(false);
      expect(missingResult.errors.some((err) => err.includes('robots.txt'))).toBe(true);
      expect(missingResult.errors.some((err) => err.includes('sitemap.xml'))).toBe(true);

      writeFileSync(
        path.join(dir, 'index.html'),
        [
          '<!doctype html><html><head>',
          '<link rel="canonical" href="https://arkhe.org/" />',
          '<meta property="og:title" content="Arkhe" />',
          '<meta property="og:description" content="Arkhe" />',
          '<meta property="og:type" content="website" />',
          '<meta name="twitter:card" content="summary" />',
          '<script type="module" src="/assets/index-abc123.js"></script>',
          '</head><body></body></html>',
        ].join(''),
        'utf8',
      );
      writeFileSync(
        path.join(dir, 'robots.txt'),
        'User-agent: *\nAllow: /\n\nSitemap: https://arkhe.org/sitemap.xml\n',
        'utf8',
      );
      writeFileSync(
        path.join(dir, 'sitemap.xml'),
        '<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://arkhe.org/</loc></url></urlset>\n',
        'utf8',
      );

      const validResult = await runValidateBundleBudget(dir, { checkSeo: true });
      expect(validResult.ok).toBe(true);
      expect(validResult.errors).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('fails validateLhciContract when @lhci/cli is missing or unpinned in devDependencies', async () => {
    const scriptUrl = pathToFileURL(
      path.resolve(import.meta.dirname, '../../scripts/check-bundle-budget.mjs'),
    ).href;
    const mod = (await import(/* @vite-ignore */ scriptUrl)) as {
      validateLhciContract: (rootDir?: string) => string[];
    };
    const fakeRoot = mkdtempSync(path.join(os.tmpdir(), 'arkhe-lhci-contract-'));
    try {
      writeFileSync(
        path.join(fakeRoot, 'lighthouserc.json'),
        JSON.stringify({
          ci: {
            collect: { staticDistDir: './dist-app' },
            assert: {
              assertions: {
                'largest-contentful-paint': ['error', { maxNumericValue: 2500 }],
                'cumulative-layout-shift': ['error', { maxNumericValue: 0.1 }],
                'max-potential-fid': ['error', { maxNumericValue: 200 }],
                'categories:seo': ['error', { minScore: 0.9 }],
              },
            },
          },
        }),
        'utf8',
      );

      writeFileSync(
        path.join(fakeRoot, 'package.json'),
        JSON.stringify({
          scripts: { 'check:lhci': 'lhci autorun --config=./lighthouserc.json' },
          devDependencies: {},
        }),
        'utf8',
      );
      const missingDepErrors = mod.validateLhciContract(fakeRoot);
      expect(missingDepErrors.some((err) => err.includes('@lhci/cli'))).toBe(true);

      writeFileSync(
        path.join(fakeRoot, 'package.json'),
        JSON.stringify({
          scripts: { 'check:lhci': 'lhci autorun --config=./lighthouserc.json' },
          devDependencies: { '@lhci/cli': '^0.18.0' },
        }),
        'utf8',
      );
      const unpinnedDepErrors = mod.validateLhciContract(fakeRoot);
      expect(unpinnedDepErrors.some((err) => err.includes('@lhci/cli'))).toBe(true);

      writeFileSync(
        path.join(fakeRoot, 'package.json'),
        JSON.stringify({
          scripts: { 'check:lhci': 'lhci autorun --config=./lighthouserc.json' },
          devDependencies: { '@lhci/cli': '0.18.0' },
        }),
        'utf8',
      );
      expect(mod.validateLhciContract(fakeRoot)).toEqual([]);
    } finally {
      rmSync(fakeRoot, { recursive: true, force: true });
    }
  });
});

describe('USF P7 · Unified Studio (?mode=usf-studio) integration & fail-closed contracts', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
    window.localStorage.setItem(LOCALE_STORAGE_KEY, 'pt-BR');
    window.history.replaceState(null, '', '/');
    mockValidateTrustRoot.mockResolvedValue({
      ok: true,
      keyCount: 1,
      fingerprints: ['aaaa…aaaa'],
      error: null,
    });
    mockVerifyOvbBundle.mockResolvedValue(makeOvbReport(true));
  });

  afterEach(() => {
    cleanupAll();
    window.localStorage.clear();
    window.history.replaceState(null, '', '/');
  });

  it('parses and serializes ?mode=usf-studio in verifier-mode helpers', () => {
    expect(parseVerifierMode('?mode=usf-studio')).toBe('usf-studio');
    expect(buildVerifierModeSearch('', 'usf-studio')).toBe('?mode=usf-studio');
    expect(buildVerifierModeSearch('?foo=1', 'usf-studio')).toBe('?foo=1&mode=usf-studio');
  });

  it('renders USF P7 Studio in Web App and DesktopApp preserving no-security-authority invariants and WCAG 2.2 a11y', async () => {
    window.history.replaceState(null, '', '/?mode=usf-studio');
    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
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
      () => container.querySelector('[data-testid="usf-studio-view"]') !== null,
    );

    expect(
      container.querySelector('[data-testid="nav-tab-usf-studio"]')?.getAttribute('aria-selected'),
    ).toBe('true');
    expect(
      container.querySelector('[data-testid="usf-no-security-authority"]')?.textContent,
    ).toContain('Sem autoridade de segurança');
    expect(container.querySelector('[data-testid="usf-policy-authority"]')?.textContent).toContain(
      'USF-FND-003',
    );
    expect(container.querySelector('[data-testid="usf-freeze-gate-badge"]')?.textContent).toContain(
      'NOT_AUTHORIZED',
    );

    // Modal acessível: abre Nova execução isolada, verifica role="dialog"/aria-modal e fecha com Escape
    click(container.querySelector('[data-testid="btn-usf-new-execution"]') as HTMLElement);
    const modalBackdrop = container.querySelector(
      '[data-testid="usf-modal-new-execution-backdrop"]',
    );
    expect(modalBackdrop?.getAttribute('role')).toBe('dialog');
    expect(modalBackdrop?.getAttribute('aria-modal')).toBe('true');

    await act(async () => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(container.querySelector('[data-testid="usf-modal-new-execution"]')).toBeNull();

    // Reabre e submete -> incrementa execuções confinadas
    click(container.querySelector('[data-testid="btn-usf-new-execution"]') as HTMLElement);
    click(container.querySelector('[data-testid="btn-submit-new-execution"]') as HTMLElement);
    expect(container.querySelector('[data-testid="usf-kpi-active-execs"]')?.textContent).toBe(
      '4 ativas',
    );

    // 2. Grafo de Dependências + Validação I5 + Modal Schema I5
    click(container.querySelector('[data-testid="usf-nav-dependency-graph"]') as HTMLElement);
    expect(container.querySelector('[data-testid="usf-cycle-count"]')?.textContent).toContain('0');
    click(container.querySelector('[data-testid="btn-usf-validate-i5"]') as HTMLElement);
    expect(container.querySelector('[data-testid="usf-i5-result"]')?.textContent).toContain(
      'Contrato I5 válido',
    );
    click(container.querySelector('[data-testid="btn-usf-schema-i5"]') as HTMLElement);
    expect(container.querySelector('[data-testid="usf-modal-contract-i5"]')).not.toBeNull();
    click(container.querySelector('[data-testid="usf-modal-contract-i5-close"]') as HTMLElement);

    // 3. Debugger USF-EXEC-002 + Simular Violação FS-CONF-001
    click(container.querySelector('[data-testid="usf-nav-execution-debugger"]') as HTMLElement);
    expect(container.querySelector('[data-testid="usf-dbg-blocked-count"]')?.textContent).toBe(
      '2 eventos',
    );
    click(container.querySelector('[data-testid="btn-usf-simulate-escape"]') as HTMLElement);
    click(container.querySelector('[data-testid="btn-confirm-simulate-escape"]') as HTMLElement);
    expect(container.querySelector('[data-testid="usf-dbg-blocked-count"]')?.textContent).toBe(
      '3 eventos',
    );

    // 4. Policy & Mount Manager: Bind Mount Cego + Bloqueio fail-closed FS-TMP-002
    click(container.querySelector('[data-testid="usf-nav-policy-mount"]') as HTMLElement);
    click(container.querySelector('[data-testid="usf-pm-tab-projections"]') as HTMLElement);
    click(container.querySelector('[data-testid="btn-usf-sim-blind-mount"]') as HTMLElement);
    expect(container.querySelector('[data-testid="usf-blind-mount-alert"]')?.textContent).toContain(
      'FS-CONF-001',
    );
    click(container.querySelector('[data-testid="usf-pm-tab-leases"]') as HTMLElement);
    click(container.querySelector('[data-testid="btn-cleanup-tmp-obj-688"]') as HTMLElement);
    expect(
      container.querySelector('[data-testid="usf-lease-cleanup-banner"]')?.textContent,
    ).toContain('REJECTED (FS-TMP-002 / 9.2)');

    // 5. Artefatos e Evidências WORM: Simular GC FS-EVD-002 + Reconciliação
    click(container.querySelector('[data-testid="usf-nav-artifacts-worm"]') as HTMLElement);
    click(container.querySelector('[data-testid="btn-usf-sim-gc"]') as HTMLElement);
    expect(container.querySelector('[data-testid="usf-gc-alert-banner"]')?.textContent).toContain(
      'FS-EVD-002',
    );
    click(container.querySelector('[data-testid="usf-worm-tab-quarantine"]') as HTMLElement);
    click(container.querySelector('[data-testid="btn-reconcile-rec-q-402"]') as HTMLElement);
    click(container.querySelector('[data-testid="btn-submit-reconcile"]') as HTMLElement);
    expect(
      container.querySelector('[data-testid="usf-quarantine-state-rec-q-402"]')?.textContent,
    ).toBe('EFFECT_CONFIRMED');

    // 6. Executor de Conformidade: 14 FS-* + 35 NEG + ConformanceReport 4.9
    click(container.querySelector('[data-testid="usf-nav-conformance"]') as HTMLElement);
    click(container.querySelector('[data-testid="btn-usf-conformance-report"]') as HTMLElement);
    expect(container.querySelector('[data-testid="usf-cr-json-preview"]')?.textContent).toContain(
      'NOT_CONFORMANT',
    );
    click(
      container.querySelector('[data-testid="usf-modal-conformance-report-close"]') as HTMLElement,
    );
    click(container.querySelector('[data-testid="btn-usf-run-fs-suite"]') as HTMLElement);
    expect(container.querySelector('[data-testid="usf-kpi-fs-pass"]')?.textContent).toBe(
      '14 / 14 PASS',
    );
    click(container.querySelector('[data-testid="usf-conf-tab-neg"]') as HTMLElement);
    click(container.querySelector('[data-testid="btn-usf-sim-35-neg"]') as HTMLElement);
    expect(container.querySelector('[data-testid="usf-kpi-neg-pass"]')?.textContent).toBe(
      '35 / 35 PASS',
    );

    // 7. Revisão XCF-001..009: filtro BLOCKER, drawer parecer e exportação JSON
    click(container.querySelector('[data-testid="usf-nav-xcf-review"]') as HTMLElement);
    click(container.querySelector('[data-testid="usf-xcf-filter-BLOCKER"]') as HTMLElement);
    click(container.querySelector('[data-testid="btn-inspect-XCF-001"]') as HTMLElement);
    expect(container.querySelector('[data-testid="usf-xcf-drawer"]')).not.toBeNull();
    click(container.querySelector('[data-testid="btn-usf-xcf-mark-reviewed"]') as HTMLElement);
    click(container.querySelector('[data-testid="btn-usf-xcf-export"]') as HTMLElement);
    expect(container.querySelector('[data-testid="usf-xcf-export-json"]')?.textContent).toContain(
      'USF-XCF-REVIEW-v0.1',
    );

    // 8. Trust & Identidade: TRUST-001..012 e simulação de rotação
    click(container.querySelector('[data-testid="usf-nav-trust-identity"]') as HTMLElement);
    click(container.querySelector('[data-testid="usf-trust-tab-tests"]') as HTMLElement);
    expect(container.textContent).toContain('TRUST-012');
    click(container.querySelector('[data-testid="btn-usf-trust-sim"]') as HTMLElement);
    click(container.querySelector('[data-testid="btn-run-trust-sim"]') as HTMLElement);
    expect(container.querySelector('[data-testid="usf-trust-sim-output"]')?.textContent).toContain(
      'TRUST-009',
    );
    click(container.querySelector('[data-testid="usf-modal-trust-sim-close"]') as HTMLElement);

    // 9. Protocolo IPC/RPC: Avançar Etapa, Simular Queda & UNKNOWN e Validação RPC
    click(container.querySelector('[data-testid="usf-nav-ipc-rpc"]') as HTMLElement);
    click(container.querySelector('[data-testid="btn-usf-idem-advance"]') as HTMLElement);
    expect(container.querySelector('[data-testid="usf-idem-badge"]')?.textContent).toBe(
      'Etapa 5 / 8',
    );
    click(container.querySelector('[data-testid="btn-usf-idem-crash"]') as HTMLElement);
    expect(container.querySelector('[data-testid="usf-idem-badge"]')?.textContent).toContain(
      'UNKNOWN',
    );
    click(container.querySelector('[data-testid="btn-usf-rpc-sim"]') as HTMLElement);
    click(container.querySelector('[data-testid="btn-run-rpc-sim"]') as HTMLElement);
    expect(container.querySelector('[data-testid="usf-rpc-sim-output"]')?.textContent).toContain(
      'INTENT_DURABLE',
    );
    click(container.querySelector('[data-testid="usf-modal-rpc-sim-close"]') as HTMLElement);

    const axeResults = await axe.run(container);
    expect(axeResults.violations).toEqual([]);

    // Verifica aba USF P7 Studio também no DesktopApp
    cleanupAll();
    const desktop = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <TrustRootProvider>
              <DesktopApp />
            </TrustRootProvider>
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );
    await waitForCondition(
      () => desktop.container.querySelector('[data-testid="nav-tab-usf-studio"]') !== null,
    );
    click(desktop.container.querySelector('[data-testid="nav-tab-usf-studio"]') as HTMLElement);
    await waitForCondition(
      () => desktop.container.querySelector('[data-testid="usf-studio-view"]') !== null,
    );
    expect(desktop.container.querySelector('[data-testid="usf-studio-view"]')).not.toBeNull();
    expect(
      desktop.container
        .querySelector('[data-testid="usf-epistemic-tau-badge"]')
        ?.getAttribute('data-epistemic-tau'),
    ).toBe('INDETERMINATE');
  });

  it('connects cockpit epistemic tau, surfaces URL helpers, elements custom tag, public exports, and P7 audit export', async () => {
    const publicApi = await import('../index');
    expect(publicApi.USF_STUDIO_CONTRACT_VERSION).toBe('usf-p7-contract/v1');
    expect(publicApi.USF_AUDIT_BUNDLE_SCHEMA).toBe('USF-P7-AUDIT-BUNDLE-v1');
    expect(publicApi.USF_AUTHORITY_BANNER.freezeGateStatus).toBe('NOT_AUTHORIZED');
    expect(publicApi.USF_AUTHORITY_BANNER.policyAuthorityId).toBe('USF-FND-003');
    expect(publicApi.buildUsfStudioUrl('/studio', 'ipc-rpc')).toBe(
      '/studio?mode=usf-studio&usfView=ipc-rpc',
    );
    expect(publicApi.isUsfStudioSearch('?mode=usf-studio')).toBe(true);
    expect(publicApi.isUsfStudioSearch('?mode=ovb')).toBe(false);

    // Contrato fail-closed de envelope RPC (1 MiB / 768 KiB)
    const invalidRpc = publicApi.validateUsfRpcEnvelopeContract({ protocol: 'USF-RPC/1' });
    expect(invalidRpc.accepted).toBe(false);
    expect(invalidRpc.code).toBe('RPC_INVALID_MESSAGE');

    // Contrato fail-closed do registro epistêmico τ (nunca promove para VERIFICADO)
    const tauRecord = publicApi.createUsfStudioEpistemicRecord({
      freezeGateStatus: 'NOT_AUTHORIZED',
      policyAuthorityId: 'USF-FND-003',
      activeView: 'workspace',
      quarantinedCount: 0,
    });
    expect(tauRecord.state).toBe('HOLD');
    expect(tauRecord.canonicalTau).toBe('HIPÓTESE');
    expect(tauRecord.provenance.cryptographicallyVerified).toBe(false);

    // Custom Element <arkhe-usf-authority-banner>
    publicApi.registerArkheElements();
    const bannerEl = document.createElement('arkhe-usf-authority-banner');
    document.body.appendChild(bannerEl);
    expect(bannerEl.shadowRoot?.textContent).toContain('Sem autoridade de segurança');
    expect(bannerEl.shadowRoot?.textContent).toContain('USF-FND-003');
    expect(bannerEl.shadowRoot?.textContent).toContain('Freeze Gate: NOT_AUTHORIZED');
    bannerEl.remove();

    // Atalho de navegação entre USF P7 Studio e verificador OVB no App
    window.history.replaceState(null, '', '/?mode=usf-studio');
    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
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
      () => container.querySelector('[data-testid="usf-studio-view"]') !== null,
    );
    expect(container.querySelector('[data-testid="btn-usf-export-audit"]')).not.toBeNull();
    expect(
      container.querySelector('[data-testid="usf-contract-docs-link"]')?.getAttribute('href'),
    ).toContain('governance/usf-p7-contract.v1.json');
    click(container.querySelector('[data-testid="btn-usf-goto-ovb"]') as HTMLElement);
    expect(
      container.querySelector('[data-testid="nav-tab-ovb"]')?.getAttribute('aria-selected'),
    ).toBe('true');
  });

  it('lifts ?usfView= URL state in App and DesktopApp, cleans usfView on leaving usf-studio, and syncs on popstate', async () => {
    // 1. Web App: inicializa com ?mode=usf-studio&usfView=ipc-rpc
    window.history.replaceState(null, '', '/?ref=audit&mode=usf-studio&usfView=ipc-rpc');
    const web = render(
      <LocaleProvider defaultLocale="pt-BR">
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
      () => web.container.querySelector('[data-testid="usf-studio-view"]') !== null,
    );
    expect(
      web.container.querySelector('[data-testid="usf-nav-ipc-rpc"]')?.getAttribute('aria-current'),
    ).toBe('page');

    // Troca de visão pelo rail atualiza ?usfView= na URL preservando parâmetros existentes
    click(web.container.querySelector('[data-testid="usf-nav-conformance"]') as HTMLElement);
    expect(
      web.container
        .querySelector('[data-testid="usf-nav-conformance"]')
        ?.getAttribute('aria-current'),
    ).toBe('page');
    expect(window.location.search).toBe('?ref=audit&mode=usf-studio&usfView=conformance');

    // Voltar para workspace normaliza removendo ?usfView=
    click(web.container.querySelector('[data-testid="usf-nav-workspace"]') as HTMLElement);
    expect(window.location.search).toBe('?ref=audit&mode=usf-studio');

    // popstate atualiza visão controlada dentro de usf-studio
    await act(async () => {
      window.history.replaceState(null, '', '/?ref=audit&mode=usf-studio&usfView=xcf-review');
      window.dispatchEvent(new PopStateEvent('popstate'));
    });
    expect(
      web.container
        .querySelector('[data-testid="usf-nav-xcf-review"]')
        ?.getAttribute('aria-current'),
    ).toBe('page');

    // Trocar para gguf limpa automaticamente usfView da URL
    click(web.container.querySelector('[data-testid="nav-tab-gguf"]') as HTMLElement);
    expect(window.location.search).toBe('?ref=audit&mode=gguf');

    // Voltar para usf-studio reinicia em workspace (sem vazar usfView anterior)
    click(web.container.querySelector('[data-testid="nav-tab-usf-studio"]') as HTMLElement);
    expect(window.location.search).toBe('?ref=audit&mode=usf-studio');
    expect(
      web.container
        .querySelector('[data-testid="usf-nav-workspace"]')
        ?.getAttribute('aria-current'),
    ).toBe('page');

    // Trocar para ovb limpa mode e usfView
    click(web.container.querySelector('[data-testid="usf-nav-ipc-rpc"]') as HTMLElement);
    expect(window.location.search).toBe('?ref=audit&mode=usf-studio&usfView=ipc-rpc');
    click(web.container.querySelector('[data-testid="nav-tab-ovb"]') as HTMLElement);
    expect(window.location.search).toBe('?ref=audit');

    cleanupAll();

    // 2. DesktopApp: lê ?mode=usf-studio&usfView=trust-identity e limpa usfView ao sair
    window.history.replaceState(null, '', '/?mode=usf-studio&usfView=trust-identity');
    const desktop = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <TrustRootProvider>
              <DesktopApp />
            </TrustRootProvider>
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await waitForCondition(
      () => desktop.container.querySelector('[data-testid="usf-studio-view"]') !== null,
    );
    expect(
      desktop.container
        .querySelector('[data-testid="usf-nav-trust-identity"]')
        ?.getAttribute('aria-current'),
    ).toBe('page');

    // Navegar no rail do DesktopApp sincroniza ?usfView=
    click(desktop.container.querySelector('[data-testid="usf-nav-artifacts-worm"]') as HTMLElement);
    expect(window.location.search).toBe('?mode=usf-studio&usfView=artifacts-worm');

    // Sair de usf-studio para ovb no DesktopApp limpa usfView automaticamente
    click(desktop.container.querySelector('[data-testid="nav-tab-ovb"]') as HTMLElement);
    expect(window.location.search).toBe('');
  });
});

describe('Browser vs Desktop capability parity and worker unmount cleanup', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
    window.localStorage.setItem(LOCALE_STORAGE_KEY, 'en');
    window.history.replaceState(null, '', '/');
    mockValidateTrustRoot.mockResolvedValue({
      ok: true,
      keyCount: 1,
      fingerprints: ['aaaa…aaaa'],
      error: null,
    });
    mockVerifyOvbBundle.mockResolvedValue(makeOvbReport(true));
  });

  afterEach(() => {
    cleanupAll();
    window.localStorage.clear();
    window.history.replaceState(null, '', '/');
  });

  it('omits desktop-only Updates tab and tauri:dev hints in web App while exposing Updates tab in DesktopApp', async () => {
    const web = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <App />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await waitForCondition(
      () => web.container.querySelector('[data-testid="nav-tab-ovb"]') !== null,
    );

    expect(web.container.querySelector('[data-slot="theme-toggle"]')).not.toBeNull();
    expect(web.container.querySelector('[data-testid="nav-tab-updates"]')).toBeNull();
    expect(web.container.textContent).not.toContain('npm run tauri:dev');

    cleanupAll();

    const desktop = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <DesktopApp />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await waitForCondition(
      () => desktop.container.querySelector('[data-testid="nav-tab-updates"]') !== null,
    );
    expect(desktop.container.querySelector('[data-testid="nav-tab-updates"]')).not.toBeNull();
  });

  it('disposes the WASM worker on unmount during an in-flight verification and ignores late resolutions', async () => {
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    let resolveInFlight!: (report: OvbVerificationReport) => void;
    mockVerifyOvbBundle.mockImplementationOnce(
      () =>
        new Promise<OvbVerificationReport>((resolve) => {
          resolveInFlight = resolve;
        }),
    );

    try {
      render(
        <LocaleProvider defaultLocale="en">
          <ThemeProvider>
            <LiveAnnouncerProvider>
              <DesktopApp />
            </LiveAnnouncerProvider>
          </ThemeProvider>
        </LocaleProvider>,
      );

      await waitForCondition(() => mockVerifyOvbBundle.mock.calls.length === 1);

      cleanupAll();
      expect(mockDispose).toHaveBeenCalledTimes(1);

      await act(async () => {
        resolveInFlight(makeOvbReport(true));
        await Promise.resolve();
        await Promise.resolve();
      });

      expect(consoleErrorSpy).not.toHaveBeenCalled();
    } finally {
      consoleErrorSpy.mockRestore();
    }
  });

  it('switches isolated workspace, probes BitLLM fail-closed, and navigates 9+4 views via Cmd/Ctrl+K Command Palette with zero axe violations', async () => {
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <DesktopApp />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    await waitForCondition(
      () => container.querySelector('[data-testid="agi-epistemic-topbar"]') !== null,
    );

    // BitLLM loopback probe fails closed to OFFLINE outside Tauri runtime
    await waitForCondition(
      () =>
        container
          .querySelector('[data-testid="agi-endpoint-bitllm"]')
          ?.textContent?.includes('OFFLINE') ?? false,
    );

    expect(
      container
        .querySelector('[data-testid="agi-epistemic-topbar"]')
        ?.getAttribute('data-workspace-id'),
    ).toBe('ws-local-studio');

    // Open Command Palette with Ctrl+K and switch to isolated workspace ws-audit-sandbox
    act(() => {
      window.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true }),
      );
    });
    const workspaceOption = container.querySelector<HTMLElement>(
      '[data-testid="agi-cmd-session:workspace:ws-audit-sandbox"]',
    );
    expect(workspaceOption).not.toBeNull();
    click(workspaceOption as HTMLElement);
    expect(
      container
        .querySelector('[data-testid="agi-epistemic-topbar"]')
        ?.getAttribute('data-workspace-id'),
    ).toBe('ws-audit-sandbox');

    // Open Command Palette and jump to AGI L10 Governance view (9+4 navigation)
    act(() => {
      window.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true }),
      );
    });
    const agiGovOption = container.querySelector<HTMLElement>(
      '[data-testid="agi-cmd-nav:usf:agi-governance"]',
    );
    expect(agiGovOption).not.toBeNull();
    click(agiGovOption as HTMLElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="usf-nav-agi-governance"]') !== null,
    );
    expect(
      container
        .querySelector('[data-testid="usf-nav-agi-governance"]')
        ?.getAttribute('aria-current'),
    ).toBe('page');
    expect(container.querySelector('[data-testid="agi-epistemic-topbar"]')).not.toBeNull();

    // Open Command Palette and check axe-core accessibility
    act(() => {
      window.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true }),
      );
    });
    expect(container.querySelector('[data-testid="agi-command-palette"]')).not.toBeNull();
    const axeResults = await axe.run(container);
    expect(axeResults.violations).toEqual([]);
  });
});
