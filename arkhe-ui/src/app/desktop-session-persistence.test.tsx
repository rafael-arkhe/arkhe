import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import type {
  UpdateCheck,
  UpdateDownloadProgress,
  UpdateInfo,
  UpdateInstallResult,
  UpdateRelaunchResult,
} from './updater-adapter';
import type {
  AttestationReport,
  OvbBundleInput,
  OvbVerificationReport,
  TrustRootValidation,
  VerifyApi,
  VerifyRequestOptions,
} from './verify-adapter';
import type { VerifyWorkerRequest, VerifyWorkerResponse } from './verify-protocol';

const mocks = vi.hoisted(() => ({
  loadVerify: vi.fn<() => Promise<VerifyApi>>(),
  verifyOvbBundle:
    vi.fn<
      (
        bytes: OvbBundleInput,
        trustRootJson?: string,
        options?: string | VerifyRequestOptions,
      ) => Promise<OvbVerificationReport>
    >(),
  verifyAttestation:
    vi.fn<(attestationJson: string, trustRootJson: string) => Promise<AttestationReport>>(),
  validateTrustRoot: vi.fn<(json: string) => Promise<TrustRootValidation>>(),
  updaterRuntimeAvailable: vi.fn<() => boolean>(),
  checkForUpdate: vi.fn<() => Promise<UpdateCheck>>(),
  installUpdate:
    vi.fn<
      (
        info: UpdateInfo,
        onProgress?: (progress: UpdateDownloadProgress) => void,
      ) => Promise<UpdateInstallResult>
    >(),
  relaunchApp: vi.fn<() => Promise<UpdateRelaunchResult>>(),
}));

vi.mock('./verify-adapter', () => ({
  loadVerify: () => mocks.loadVerify(),
}));

vi.mock('./gguf-adapter', async () => {
  const actual = await vi.importActual<typeof import('./gguf-adapter')>('./gguf-adapter');
  return {
    ...actual,
    nativeInspectionAvailable: () => false,
    subscribeGgufFileDrop: () => () => {},
  };
});

vi.mock('./updater-adapter', () => ({
  updaterRuntimeAvailable: () => mocks.updaterRuntimeAvailable(),
  checkForUpdate: () => mocks.checkForUpdate(),
  installUpdate: (info: UpdateInfo, onProgress?: (progress: UpdateDownloadProgress) => void) =>
    mocks.installUpdate(info, onProgress),
  relaunchApp: () => mocks.relaunchApp(),
}));

import { DesktopApp } from './DesktopApp';

const SAMPLE_UPDATE: UpdateInfo = {
  updateAvailable: true,
  version: '0.3.0',
  currentVersion: '0.2.0',
  publishedAt: '2026-07-01T12:00:00Z',
  notes: 'Persistent session updates.',
  assetName: 'arkhe-0.3.0.AppImage',
  assetKind: 'appimage',
};

function makeOvbReport(ok = true): OvbVerificationReport {
  return {
    ok,
    verdictKind: ok ? 'verified' : 'untrusted_signer',
    passedPhases: ok ? 10 : 8,
    totalPhases: 10,
    passedChecks: ok ? 45 : 40,
    totalChecks: 45,
    phases: [],
    metadata: {
      formatVersion: 2,
      bundleId: '11'.repeat(32),
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: '22'.repeat(32),
      computedMmrRoot: '22'.repeat(32),
      wasmDigest: null,
      policyDigest: null,
      receiptCount: 4,
      archiveBytes: 1024,
    },
    receipts: [],
    error: ok ? null : 'verification failed',
  };
}

async function flushMicrotasks(): Promise<void> {
  for (let i = 0; i < 6; i += 1) {
    await act(async () => {
      await Promise.resolve();
    });
  }
}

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

interface PendingWorkerJob {
  worker: ControlledFakeWorker;
  request: VerifyWorkerRequest;
}

class ControlledFakeWorker {
  static instances: ControlledFakeWorker[] = [];
  static pendingJobs: PendingWorkerJob[] = [];
  static terminatedCount = 0;

  private messageListeners = new Set<(event: MessageEvent<VerifyWorkerResponse>) => void>();
  terminated = false;

  constructor() {
    ControlledFakeWorker.instances.push(this);
    queueMicrotask(() => {
      if (!this.terminated) {
        this.emitMessage({ type: 'ready' });
      }
    });
  }

  private emitMessage(data: VerifyWorkerResponse): void {
    const event = { data } as MessageEvent<VerifyWorkerResponse>;
    for (const listener of this.messageListeners) {
      listener(event);
    }
  }

  addEventListener(type: string, listener: EventListenerOrEventListenerObject): void {
    if (type === 'message' && typeof listener === 'function') {
      this.messageListeners.add(listener as (event: MessageEvent<VerifyWorkerResponse>) => void);
    }
  }

  removeEventListener(type: string, listener: EventListenerOrEventListenerObject): void {
    if (type === 'message' && typeof listener === 'function') {
      this.messageListeners.delete(listener as (event: MessageEvent<VerifyWorkerResponse>) => void);
    }
  }

  postMessage(message: VerifyWorkerRequest): void {
    if (this.terminated) return;
    ControlledFakeWorker.pendingJobs.push({ worker: this, request: message });
  }

  resolveJob(request: VerifyWorkerRequest, report: OvbVerificationReport): void {
    if (this.terminated || request.type !== 'verify-ovb') return;
    this.emitMessage({
      type: 'ovb-result',
      id: request.id,
      report,
    });
  }

  terminate(): void {
    if (!this.terminated) {
      this.terminated = true;
      this.messageListeners.clear();
      ControlledFakeWorker.terminatedCount += 1;
    }
  }
}

describe('DesktopApp tab-switch session persistence', () => {
  const originalWorker = globalThis.Worker;

  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
    ControlledFakeWorker.instances = [];
    ControlledFakeWorker.pendingJobs = [];
    ControlledFakeWorker.terminatedCount = 0;

    mocks.updaterRuntimeAvailable.mockReturnValue(true);
    mocks.checkForUpdate.mockResolvedValue({ kind: 'available', update: SAMPLE_UPDATE });
    mocks.installUpdate.mockResolvedValue({ kind: 'installed', update: SAMPLE_UPDATE });
    mocks.relaunchApp.mockResolvedValue({ kind: 'relaunching' });

    mocks.validateTrustRoot.mockResolvedValue({
      ok: true,
      keyCount: 1,
      fingerprints: ['aaaa…aaaa'],
      error: null,
    });
    mocks.verifyOvbBundle.mockResolvedValue(makeOvbReport(true));
    mocks.verifyAttestation.mockResolvedValue({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    });
    mocks.loadVerify.mockResolvedValue({
      verifyAttestation: (a, t) => mocks.verifyAttestation(a, t),
      validateTrustRoot: (j) => mocks.validateTrustRoot(j),
      verifyOvbBundle: (b, t, o) => mocks.verifyOvbBundle(b, t, o),
      tamperOvbReceiptByte: async (bytes) =>
        new Uint8Array(bytes instanceof Uint8Array ? bytes : []),
      dispose: () => undefined,
    });
  });

  afterEach(() => {
    cleanupAll();
    globalThis.Worker = originalWorker;
    window.localStorage.clear();
  });

  it('persists desktop update check, download progress, and installed restart state across updates -> ovb -> updates tab switches', async () => {
    let resolveCheck!: (value: UpdateCheck) => void;
    mocks.checkForUpdate.mockImplementation(
      () =>
        new Promise<UpdateCheck>((resolve) => {
          resolveCheck = resolve;
        }),
    );

    let emitProgress: ((progress: UpdateDownloadProgress) => void) | undefined;
    let resolveInstall!: (value: UpdateInstallResult) => void;
    mocks.installUpdate.mockImplementation(
      (_info, onProgress) =>
        new Promise<UpdateInstallResult>((resolve) => {
          emitProgress = onProgress;
          resolveInstall = resolve;
        }),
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

    // Offline-first: never calls checkForUpdate on mount
    expect(mocks.checkForUpdate).not.toHaveBeenCalled();

    const updatesTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-updates"]',
    );
    const ovbTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    expect(updatesTab).not.toBeNull();
    expect(ovbTab).not.toBeNull();

    // Switch to updates tab and start an update check
    click(updatesTab as HTMLElement);
    await waitForCondition(() => container.querySelector('[data-testid="updates-panel"]') !== null);
    expect(container.querySelector('[data-testid="updates-panel"]')).not.toBeNull();

    click(container.querySelector('[data-testid="btn-check-updates"]') as HTMLElement);
    expect(mocks.checkForUpdate).toHaveBeenCalledTimes(1);

    // Switch away to OVB while check is active -> updates panel hides while preserving aria-controls
    click(ovbTab as HTMLElement);
    expect(container.querySelector<HTMLElement>('#desktop-shell-panel-updates')?.hidden).toBe(true);

    // Resolve check while hidden
    await act(async () => {
      resolveCheck({ kind: 'available', update: SAMPLE_UPDATE });
      await Promise.resolve();
    });
    await flushMicrotasks();

    // Return to updates tab -> available result is rendered immediately
    click(updatesTab as HTMLElement);
    expect(container.querySelector('[data-testid="update-result-available"]')).not.toBeNull();

    // Confirm install and emit intermediate download progress
    click(container.querySelector('[data-testid="btn-start-install"]') as HTMLElement);
    click(container.querySelector('[data-testid="btn-confirm-install"]') as HTMLElement);

    await act(async () => {
      emitProgress?.({ phase: 'downloading', downloaded: 256, total: 1024 });
      await Promise.resolve();
    });
    expect(container.querySelector('[data-testid="update-progress-stats"]')?.textContent).toContain(
      '25%',
    );

    // Switch to OVB -> updates panel hides, then resolve install while hidden
    click(ovbTab as HTMLElement);
    expect(container.querySelector<HTMLElement>('#desktop-shell-panel-updates')?.hidden).toBe(true);

    await act(async () => {
      emitProgress?.({ phase: 'finished', downloaded: 1024, total: 1024 });
      resolveInstall({ kind: 'installed', update: SAMPLE_UPDATE });
      await Promise.resolve();
    });
    await flushMicrotasks();

    // Return to updates tab -> installed state with enabled Restart now button
    click(updatesTab as HTMLElement);
    expect(container.querySelector('[data-testid="update-installed-notice"]')).not.toBeNull();
    const restartBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-restart-now"]',
    );
    expect(restartBtn).not.toBeNull();
    expect(restartBtn?.disabled).toBe(false);
  });

  it('keeps VerifyWorkerPool running across ovb -> legacy-json -> ovb switches and disposes workers on DesktopApp teardown', async () => {
    globalThis.Worker = ControlledFakeWorker as unknown as typeof Worker;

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
      () => container.querySelector('[data-testid="ovb-overall-verdict"]') !== null,
    );

    // Queue 2 .ovb files to trigger VerifyWorkerPool batch execution
    const fileInput = container.querySelector<HTMLInputElement>('[data-testid="ovb-file-input"]');
    expect(fileInput).not.toBeNull();
    const batchFiles = [
      new File([new Uint8Array([1, 2, 3, 4])], 'batch-a.ovb', { type: 'application/zip' }),
      new File([new Uint8Array([5, 6, 7, 8])], 'batch-b.ovb', { type: 'application/zip' }),
    ];
    Object.defineProperty(fileInput, 'files', {
      configurable: true,
      value: batchFiles,
    });
    await act(async () => {
      fileInput?.dispatchEvent(new Event('change', { bubbles: true }));
    });

    await waitForCondition(() => ControlledFakeWorker.pendingJobs.length >= 1);
    const activeWorkerCount = ControlledFakeWorker.instances.length;
    expect(activeWorkerCount).toBeGreaterThan(0);

    // Switch to legacy-json while batch workers are active -> ovb panel hides, workers stay alive
    const legacyTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );
    const ovbTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    click(legacyTab as HTMLElement);
    expect(container.querySelector<HTMLElement>('#desktop-shell-panel-ovb')?.hidden).toBe(true);
    expect(ControlledFakeWorker.terminatedCount).toBe(0);

    // Drain all pending worker jobs while OvbVerifierPanel is hidden
    await waitForCondition(() => {
      while (ControlledFakeWorker.pendingJobs.length > 0) {
        const job = ControlledFakeWorker.pendingJobs.shift();
        if (job) {
          job.worker.resolveJob(job.request, makeOvbReport(true));
        }
      }
      return ControlledFakeWorker.instances.every((w) => !w.terminated);
    });
    await flushMicrotasks();

    // Return to ovb tab -> batch entries and completed verdicts are immediately present
    click(ovbTab as HTMLElement);
    expect(container.querySelector('[data-testid="ovb-dropzone"]')).not.toBeNull();
    await waitForCondition(() => {
      const text = container.textContent ?? '';
      return text.includes('batch-a.ovb') && text.includes('batch-b.ovb');
    });
    expect(ControlledFakeWorker.terminatedCount).toBe(0);

    // Full application teardown disposes VerifyWorkerPool
    cleanupAll();
    expect(ControlledFakeWorker.terminatedCount).toBe(activeWorkerCount);
  });

  it('restores legacy attestationJson, attachedFiles, and report across legacy-json -> gguf -> legacy-json switches', async () => {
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
      () => container.querySelector('[data-testid="ovb-overall-verdict"]') !== null,
    );

    const legacyTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-legacy-json"]',
    );
    const ggufTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-gguf"]');
    click(legacyTab as HTMLElement);

    await waitForCondition(
      () => container.querySelector('#desktop-shell-panel-legacy-json input[type="file"]') !== null,
    );
    const fileInput = container.querySelector<HTMLInputElement>(
      '#desktop-shell-panel-legacy-json input[type="file"]',
    );
    expect(fileInput).not.toBeNull();
    const customAttestation = JSON.stringify({
      payload_sha256_hex: 'dd'.repeat(32),
      signature_hex: 'ee'.repeat(64),
      signer_public_key_hex: 'ff'.repeat(32),
    });
    const attestationFile = new File([customAttestation], 'desktop-audit.json', {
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
        'desktop-audit.json',
      ),
    );

    const submitBtn = container.querySelector<HTMLButtonElement>(
      'form.app-chamber__form button[type="submit"]',
    );
    click(submitBtn as HTMLElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="legacy-attestation-report"]') !== null,
    );

    // Switch to gguf -> legacy panel hides while preserving aria-controls
    click(ggufTab as HTMLElement);
    expect(container.querySelector<HTMLElement>('#desktop-shell-panel-legacy-json')?.hidden).toBe(
      true,
    );

    // Return to legacy-json -> inputs, attached files, and report are restored
    click(legacyTab as HTMLElement);
    expect(container.querySelector('.app-intake__files')?.textContent).toContain(
      'desktop-audit.json',
    );
    const textarea = container.querySelector<HTMLTextAreaElement>('#attestation');
    expect(textarea?.value).toBe(customAttestation);
    expect(container.querySelector('[data-testid="legacy-attestation-report"]')).not.toBeNull();
  });
});
