import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { click, render } from '../../test/render';
import { PT_BR } from '../i18n/pt-BR';
import type {
  AttestationReport,
  OvbVerificationReport,
  VerifyApi,
  VerifyWorkerLifecycleListener,
} from './verify-adapter';

const VALID_OVB_REPORT: OvbVerificationReport = {
  ok: true,
  passedPhases: 10,
  totalPhases: 10,
  passedChecks: 44,
  totalChecks: 44,
  phases: [
    {
      number: 10,
      key: 'final_verdict',
      label: '10. Veredito final',
      ok: true,
      passedChecks: 1,
      totalChecks: 1,
      checks: [],
      error: null,
    },
  ],
  metadata: {
    formatVersion: 2,
    bundleId: 'abcd1234ef567890',
    algorithm: 'ML-DSA-65 / BLAKE3',
    mmrRoot: '1234567890abcdef',
    computedMmrRoot: '1234567890abcdef',
    wasmDigest: null,
    policyDigest: null,
    receiptCount: 12,
    archiveBytes: 4096,
  },
  receipts: [],
  error: null,
};

const VALID_LEGACY_REPORT: AttestationReport = {
  ok: true,
  sha256: true,
  signature: true,
  inclusion: true,
  quorum: true,
  error: null,
};

const verifyOvbBundleMock = vi.fn<(bytes: Uint8Array) => Promise<OvbVerificationReport>>();
const verifyAttestationMock =
  vi.fn<(attestationJson: string, trustRootJson: string) => Promise<AttestationReport>>();
const tamperOvbReceiptByteMock =
  vi.fn<(bytes: Uint8Array, receiptIndex: number) => Promise<Uint8Array>>();
const lifecycleListeners = new Set<VerifyWorkerLifecycleListener>();
const restartMock = vi.fn(async () => {
  for (const listener of [...lifecycleListeners]) {
    listener({ kind: 'ready' });
  }
});

vi.mock('./verify-adapter', () => ({
  loadVerify: vi.fn(
    async (): Promise<VerifyApi> => ({
      verifyOvbBundle: verifyOvbBundleMock,
      verifyAttestation: verifyAttestationMock,
      tamperOvbReceiptByte: tamperOvbReceiptByteMock,
      validateTrustRoot: vi.fn(async () => ({
        ok: true,
        keyCount: 1,
        fingerprints: ['abcd'],
        error: null,
      })),
      onLifecycleChange: (listener: VerifyWorkerLifecycleListener) => {
        lifecycleListeners.add(listener);
        return () => {
          lifecycleListeners.delete(listener);
        };
      },
      restart: restartMock,
      dispose: () => undefined,
    }),
  ),
}));

import { App } from './App';

async function waitForCondition(predicate: () => boolean, timeoutMs = 4000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await act(async () => {
      await new Promise((r) => setTimeout(r, 15));
    });
  }
  throw new Error('Timed out waiting for condition');
}

describe('App error hints, technical details, and recovery actions', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    verifyOvbBundleMock.mockResolvedValue(VALID_OVB_REPORT);
    verifyAttestationMock.mockResolvedValue(VALID_LEGACY_REPORT);
    tamperOvbReceiptByteMock.mockResolvedValue(new Uint8Array([1, 2, 3]));
  });

  it('displays multi-file notice, mapped .ovb error hint + collapsible details, and restores demo bundle', async () => {
    const { container } = render(<App />);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    verifyOvbBundleMock.mockRejectedValueOnce(
      new Error('Invalid ZIP central directory signature at byte 0'),
    );

    const dropzone = container.querySelector<HTMLElement>('[data-testid="ovb-dropzone"]');
    expect(dropzone).not.toBeNull();

    const corrupted = new File([new Uint8Array([0, 1, 2, 3])], 'corrupted-proof.ovb', {
      type: 'application/zip',
    });
    Object.defineProperty(corrupted, 'arrayBuffer', {
      value: async () => new Uint8Array([0, 1, 2, 3]).buffer,
    });
    const extra1 = new File([new Uint8Array([5])], 'extra-1.ovb', { type: 'application/zip' });
    const extra2 = new File([new Uint8Array([6])], 'extra-2.ovb', { type: 'application/zip' });

    act(() => {
      const dropEvent = new Event('drop', { bubbles: true, cancelable: true });
      Object.defineProperty(dropEvent, 'dataTransfer', {
        value: { files: [corrupted, extra1, extra2] },
      });
      dropzone?.dispatchEvent(dropEvent);
    });

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-error-card"]') !== null;
    });

    // Multi-file notice shows loaded file and ignored count
    const notice = container.querySelector('[data-testid="ovb-multifile-notice"]');
    expect(notice?.textContent).toBe(PT_BR.app.ovb.multiFileNotice('corrupted-proof.ovb', 2));

    // Error card shows mapped summary and recovery hint
    const errorCard = container.querySelector('[data-testid="ovb-error-card"]');
    expect(errorCard?.textContent).toContain(PT_BR.errors.ovb.invalidArchive.summary);
    expect(errorCard?.querySelector('.app-error-hint')?.textContent).toBe(
      PT_BR.errors.ovb.invalidArchive.hint,
    );

    // Collapsible technical details toggle reveals raw error
    const detailsPanel = container.querySelector<HTMLElement>(
      '[data-testid="ovb-error-details-panel"]',
    );
    const detailsToggle = container.querySelector<HTMLElement>(
      '[data-testid="ovb-error-details-toggle"]',
    );
    expect(detailsPanel?.hidden).toBe(true);
    expect(detailsToggle?.getAttribute('aria-expanded')).toBe('false');

    click(detailsToggle as HTMLElement);
    expect(detailsPanel?.hidden).toBe(false);
    expect(detailsToggle?.getAttribute('aria-expanded')).toBe('true');
    expect(detailsPanel?.textContent).toContain(
      'Invalid ZIP central directory signature at byte 0',
    );

    // Restore demo bundle clears both error and multi-file notice and re-verifies
    const restoreBtn = container.querySelector<HTMLElement>('[data-testid="btn-restore-demo-ovb"]');
    expect(restoreBtn?.textContent).toContain(PT_BR.app.ovb.restoreDemoButton);
    click(restoreBtn as HTMLElement);

    await waitForCondition(() => {
      return (
        container.querySelector('[data-testid="ovb-error-card"]') === null &&
        container.querySelector('[data-testid="ovb-multifile-notice"]') === null &&
        container.querySelector('[data-testid="ovb-overall-verdict"]') !== null
      );
    });

    expect(container.querySelector('[data-testid="ovb-bundle-summary"]')?.textContent).toContain(
      'demo.ovb',
    );
  });

  it('announces and renders legacy intakeErrors and clears them on sample load', async () => {
    const { container } = render(<App />);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    click(
      container.querySelector<HTMLElement>('[data-testid="nav-tab-legacy-json"]') as HTMLElement,
    );

    const fileInput = container.querySelector<HTMLInputElement>(
      '[data-slot="file-dropzone-input"]',
    );
    expect(fileInput).not.toBeNull();

    const invalidJsonFile = new File(['{bad json'], 'broken.json', { type: 'application/json' });
    Object.defineProperty(invalidJsonFile, 'text', {
      value: async () => '{bad json',
    });
    Object.defineProperty(fileInput, 'files', {
      value: [invalidJsonFile],
      configurable: true,
    });

    act(() => {
      fileInput?.dispatchEvent(new Event('change', { bubbles: true }));
    });

    await waitForCondition(() => {
      return container.querySelector('[data-testid="legacy-intake-errors"]') !== null;
    });

    const expectedError = PT_BR.intake.errors.invalidJson('broken.json');
    expect(container.querySelector('[data-slot="file-dropzone-error"]')?.textContent).toBe(
      expectedError,
    );
    expect(container.querySelector('.app-intake__error-item')?.textContent).toBe(expectedError);

    const loadSampleBtn = Array.from(container.querySelectorAll<HTMLButtonElement>('button')).find(
      (btn) => btn.textContent?.includes(PT_BR.app.attestationForm.loadSampleButton),
    );
    expect(loadSampleBtn).toBeDefined();
    click(loadSampleBtn as HTMLElement);

    await waitForCondition(() => {
      return (
        container.querySelector('[data-testid="legacy-intake-errors"]') === null &&
        container.querySelector('[data-slot="file-dropzone-error"]') === null
      );
    });
  });

  it('renders legacyFailure hint, collapsible technical details, and recovers via sample button', async () => {
    const { container } = render(<App />);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    click(
      container.querySelector<HTMLElement>('[data-testid="nav-tab-legacy-json"]') as HTMLElement,
    );

    verifyAttestationMock.mockRejectedValueOnce(new Error('EOF while parsing JSON at line 1'));

    const submitBtn = container.querySelector<HTMLButtonElement>('button[type="submit"]');
    expect(submitBtn).not.toBeNull();
    click(submitBtn as HTMLElement);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="legacy-failure-card"]') !== null;
    });

    const failureCard = container.querySelector('[data-testid="legacy-failure-card"]');
    expect(failureCard?.textContent).toContain(PT_BR.errors.verification.malformedJson.summary);
    expect(failureCard?.querySelector('.app-error-hint')?.textContent).toBe(
      PT_BR.errors.verification.malformedJson.hint,
    );

    const detailsPanel = container.querySelector<HTMLElement>(
      '[data-testid="legacy-failure-details-panel"]',
    );
    const detailsToggle = container.querySelector<HTMLElement>(
      '[data-testid="legacy-failure-details-toggle"]',
    );
    expect(detailsPanel?.hidden).toBe(true);
    click(detailsToggle as HTMLElement);
    expect(detailsPanel?.hidden).toBe(false);
    expect(detailsPanel?.textContent).toContain('EOF while parsing JSON at line 1');

    const recoverBtn = container.querySelector<HTMLElement>(
      '[data-testid="btn-legacy-failure-load-sample"]',
    );
    expect(recoverBtn).not.toBeNull();
    click(recoverBtn as HTMLElement);

    await waitForCondition(() => {
      return (
        container.querySelector('[data-testid="legacy-failure-card"]') === null &&
        container.querySelector('[data-testid="legacy-attestation-report"]') !== null
      );
    });
  });

  it('tracks supervised worker lifecycle transitions (ready -> recovering -> failed -> manual restart)', async () => {
    lifecycleListeners.clear();
    restartMock.mockClear();

    const { container } = render(<App />);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    const badge = () => container.querySelector('[data-testid="wasm-status-badge"]');
    expect(badge()?.textContent).toContain(PT_BR.app.ovb.wasmReady);

    // Emit recovering lifecycle event
    act(() => {
      for (const listener of [...lifecycleListeners]) {
        listener({ kind: 'recovering', reason: 'worker crashed', attempt: 1, maxAttempts: 3 });
      }
    });
    expect(badge()?.textContent).toContain(PT_BR.app.ovb.wasmRecovering);

    // Emit failed (circuit open) lifecycle event
    act(() => {
      for (const listener of [...lifecycleListeners]) {
        listener({ kind: 'failed', reason: 'circuit breaker open', circuitOpen: true });
      }
    });
    expect(badge()?.textContent).toContain(PT_BR.app.ovb.wasmFailed);

    // Trigger manual restart via the failed card retry button or banner restart
    const retryWasmBtn = Array.from(container.querySelectorAll<HTMLButtonElement>('button')).find(
      (btn) => btn.textContent?.includes(PT_BR.app.wasmFailedCard.retryButton),
    );
    expect(retryWasmBtn).toBeDefined();
    click(retryWasmBtn as HTMLElement);

    await waitForCondition(() => {
      return (badge()?.textContent ?? '').includes(PT_BR.app.ovb.wasmReady);
    });
  });
});
