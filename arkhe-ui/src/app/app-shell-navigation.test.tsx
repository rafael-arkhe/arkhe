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
  mockUpdaterRuntimeAvailable,
  mockCheckForUpdate,
  mockInstallUpdate,
  mockRelaunchApp,
} = vi.hoisted(() => ({
  mockVerifyOvbBundle:
    vi.fn<(bytes: Uint8Array, trustRootJson?: string) => Promise<OvbVerificationReport>>(),
  mockValidateTrustRoot: vi.fn<(json: string) => Promise<TrustRootValidation>>(),
  mockInspectGgufStream: vi.fn<(file: Blob) => Promise<GgufStreamInspection>>(),
  mockVerifyGgufAttestationDigest: vi.fn<() => Promise<GgufAttestationReport>>(),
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

vi.mock('./updater-adapter', () => ({
  updaterRuntimeAvailable: () => mockUpdaterRuntimeAvailable(),
  checkForUpdate: () => mockCheckForUpdate(),
  installUpdate: (update: UpdateInfo, onProgress?: (progress: UpdateDownloadProgress) => void) =>
    mockInstallUpdate(update, onProgress),
  relaunchApp: () => mockRelaunchApp(),
}));

import { App } from './App';
import { DesktopApp } from './DesktopApp';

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
    mockCheckForUpdate.mockResolvedValue({ kind: 'available', update: SAMPLE_UPDATE });
    mockInstallUpdate.mockResolvedValue({ kind: 'installed', update: SAMPLE_UPDATE });
    mockRelaunchApp.mockResolvedValue({ kind: 'relaunching' });
  });

  afterEach(() => {
    cleanupAll();
    window.localStorage.clear();
  });

  it('keeps OVB and Legacy JSON TabPanels mounted in App, preserving DOM instance, edits, attached files, and report with hidden inactive panels', async () => {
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

    const ovbPanel = container.querySelector<HTMLElement>('#web-shell-panel-ovb');
    const legacyPanel = container.querySelector<HTMLElement>('#web-shell-panel-legacy-json');
    expect(ovbPanel).not.toBeNull();
    expect(legacyPanel).not.toBeNull();
    expect(ovbPanel?.hidden).toBe(false);
    expect(legacyPanel?.hidden).toBe(true);
    expect(collectDuplicateIds(container)).toEqual([]);

    const ovbDropzoneBefore = container.querySelector<HTMLElement>('[data-testid="ovb-dropzone"]');
    expect(ovbDropzoneBefore).not.toBeNull();
    const initialVerifyCalls = mockVerifyOvbBundle.mock.calls.length;

    const legacyTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );
    const ovbTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    expect(legacyTab).not.toBeNull();
    expect(ovbTab).not.toBeNull();

    // Switch to Legacy JSON -> OVB panel stays mounted and hidden
    click(legacyTab as HTMLElement);
    expect(ovbPanel?.hidden).toBe(true);
    expect(legacyPanel?.hidden).toBe(false);
    expect(ovbDropzoneBefore?.isConnected).toBe(true);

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

    // Switch back to OVB -> exact OVB DOM instance preserved, no re-verification
    click(ovbTab as HTMLElement);
    expect(ovbPanel?.hidden).toBe(false);
    expect(legacyPanel?.hidden).toBe(true);
    expect(container.querySelector('[data-testid="ovb-dropzone"]')).toBe(ovbDropzoneBefore);
    expect(mockVerifyOvbBundle.mock.calls.length).toBe(initialVerifyCalls);

    // Switch back to Legacy JSON -> edited JSON, attached file, and report remain intact
    click(legacyTab as HTMLElement);
    expect(legacyPanel?.hidden).toBe(false);
    expect(legacyPanel?.querySelector<HTMLTextAreaElement>('#attestation')?.value).toBe(editedJson);
    expect(legacyPanel?.querySelector('.app-intake__file-name')?.textContent).toBe(
      'custom-attestation.json',
    );
    expect(legacyPanel?.querySelector('[data-testid="legacy-attestation-report"]')).not.toBeNull();
    expect(collectDuplicateIds(container)).toEqual([]);

    const axeResults = await axe.run(container);
    expect(axeResults.violations).toEqual([]);
  });

  it('keeps all workflow TabPanels mounted in DesktopApp without auto-checking updates, preserving OVB, Legacy JSON, and in-flight update state', async () => {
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

    // Offline-first guarantee: mounting UpdatesView in a hidden TabPanel triggers zero update checks
    expect(mockCheckForUpdate).not.toHaveBeenCalled();

    const ovbPanel = container.querySelector<HTMLElement>('#desktop-shell-panel-ovb');
    const legacyPanel = container.querySelector<HTMLElement>('#desktop-shell-panel-legacy-json');
    const ggufPanel = container.querySelector<HTMLElement>('#desktop-shell-panel-gguf');
    const updatesPanel = container.querySelector<HTMLElement>('#desktop-shell-panel-updates');
    expect(ovbPanel).not.toBeNull();
    expect(legacyPanel).not.toBeNull();
    expect(ggufPanel).not.toBeNull();
    expect(updatesPanel).not.toBeNull();
    expect(ovbPanel?.hidden).toBe(false);
    expect(legacyPanel?.hidden).toBe(true);
    expect(ggufPanel?.hidden).toBe(true);
    expect(updatesPanel?.hidden).toBe(true);
    expect(collectDuplicateIds(container)).toEqual([]);

    const ovbDropzoneBefore = container.querySelector<HTMLElement>('[data-testid="ovb-dropzone"]');
    expect(ovbDropzoneBefore).not.toBeNull();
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
    expect(ovbPanel?.hidden).toBe(true);
    expect(legacyPanel?.hidden).toBe(false);

    const attestationTextarea = legacyPanel?.querySelector<HTMLTextAreaElement>('#attestation');
    expect(attestationTextarea).not.toBeNull();
    const desktopEditedJson = JSON.stringify({ desktopEdited: true });
    setTextareaValue(attestationTextarea as HTMLTextAreaElement, desktopEditedJson);

    const submitBtn = legacyPanel?.querySelector<HTMLButtonElement>('button[type="submit"]');
    click(submitBtn as HTMLElement);
    await waitForCondition(
      () => legacyPanel?.querySelector('[data-testid="legacy-attestation-report"]') !== null,
    );

    // Switch Legacy JSON -> GGUF -> Legacy JSON -> state preserved
    click(ggufTab as HTMLElement);
    expect(ggufPanel?.hidden).toBe(false);
    expect(legacyPanel?.hidden).toBe(true);

    click(legacyTab as HTMLElement);
    expect(legacyPanel?.querySelector<HTMLTextAreaElement>('#attestation')?.value).toBe(
      desktopEditedJson,
    );
    expect(legacyPanel?.querySelector('[data-testid="legacy-attestation-report"]')).not.toBeNull();

    // Switch back to OVB -> exact DOM instance preserved, no re-verification
    click(ovbTab as HTMLElement);
    expect(container.querySelector('[data-testid="ovb-dropzone"]')).toBe(ovbDropzoneBefore);
    expect(mockVerifyOvbBundle.mock.calls.length).toBe(initialVerifyCalls);

    // Switch to Updates, start checkForUpdate, switch away to OVB while in flight
    click(updatesTab as HTMLElement);
    expect(updatesPanel?.hidden).toBe(false);
    const checkBtn = updatesPanel?.querySelector<HTMLButtonElement>(
      '[data-testid="btn-check-updates"]',
    );
    expect(checkBtn).not.toBeNull();
    click(checkBtn as HTMLElement);
    expect(mockCheckForUpdate).toHaveBeenCalledTimes(1);

    click(ovbTab as HTMLElement);
    expect(updatesPanel?.hidden).toBe(true);

    // Resolve checkForUpdate while Updates tab is hidden
    await act(async () => {
      resolveCheck({ kind: 'available', update: SAMPLE_UPDATE });
      await Promise.resolve();
      await Promise.resolve();
    });

    // Return to Updates -> checkResult is preserved and install button is ready
    click(updatesTab as HTMLElement);
    expect(updatesPanel?.hidden).toBe(false);
    const startInstallBtn = updatesPanel?.querySelector<HTMLButtonElement>(
      '[data-testid="btn-start-install"]',
    );
    expect(startInstallBtn).not.toBeNull();
    click(startInstallBtn as HTMLElement);

    const confirmInstallBtn = updatesPanel?.querySelector<HTMLButtonElement>(
      '[data-testid="btn-confirm-install"]',
    );
    expect(confirmInstallBtn).not.toBeNull();
    click(confirmInstallBtn as HTMLElement);
    expect(mockInstallUpdate).toHaveBeenCalledTimes(1);

    // Switch away to OVB during download & install
    click(ovbTab as HTMLElement);
    expect(updatesPanel?.hidden).toBe(true);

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
    expect(updatesPanel?.hidden).toBe(false);
    expect(updatesPanel?.querySelector('[data-testid="update-install-progress"]')).not.toBeNull();
    const progressEl = updatesPanel?.querySelector<HTMLProgressElement>('progress');
    expect(progressEl?.value).toBe(512);
    expect(progressEl?.max).toBe(1024);

    // Switch back to OVB and finish install while Updates tab is hidden
    click(ovbTab as HTMLElement);
    expect(updatesPanel?.hidden).toBe(true);

    await act(async () => {
      resolveInstall({ kind: 'installed', update: SAMPLE_UPDATE });
      await Promise.resolve();
      await Promise.resolve();
    });

    // Return to Updates -> installed notice and Restart now action are ready
    click(updatesTab as HTMLElement);
    expect(updatesPanel?.hidden).toBe(false);
    expect(updatesPanel?.querySelector('[data-testid="update-installed-notice"]')).not.toBeNull();
    expect(updatesPanel?.querySelector('[data-testid="btn-restart-now"]')).not.toBeNull();
    expect(collectDuplicateIds(container)).toEqual([]);

    const axeResults = await axe.run(container);
    expect(axeResults.violations).toEqual([]);
  });
});
