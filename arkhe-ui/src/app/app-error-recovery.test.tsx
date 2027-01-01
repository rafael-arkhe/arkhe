import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { click, render } from '../../test/render';
import { PT_BR } from '../i18n/pt-BR';
import { DOCS_URLS, ERROR_CATEGORY_DOCS_URLS } from './docs-links';
import { VERIFIER_A11Y_TEST_IDS, VERIFIER_SHELL_TAB_TEST_IDS } from './verification/shared-ui';
import type {
  AttestationReport,
  OvbBundleInput,
  OvbVerificationReport,
  VerifyApi,
} from './verify-adapter';
import { readOvbBundleBytes } from './verify-protocol';
import type { VerifyWorkerLifecycleListener } from './verify-worker-supervisor';

const VALID_OVB_REPORT: OvbVerificationReport = {
  ok: true,
  verdictKind: 'verified',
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
      verifyOvbBundle: async (bundleInput: OvbBundleInput) =>
        verifyOvbBundleMock(await readOvbBundleBytes(bundleInput)),
      verifyAttestation: verifyAttestationMock,
      tamperOvbReceiptByte: async (bundleInput: OvbBundleInput, receiptIndex: number) =>
        tamperOvbReceiptByteMock(await readOvbBundleBytes(bundleInput), receiptIndex),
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

  it('displays mapped .ovb error banner with hint, dismisses cleanly, and keeps demo bundle recoverable', async () => {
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
    const ignored = new File(['notes'], 'notes.txt', { type: 'text/plain' });

    act(() => {
      const dropEvent = new Event('drop', { bubbles: true, cancelable: true });
      Object.defineProperty(dropEvent, 'dataTransfer', {
        value: { files: [corrupted, ignored] },
      });
      dropzone?.dispatchEvent(dropEvent);
    });

    const errorBannerSelector = `[data-testid="${VERIFIER_A11Y_TEST_IDS.ovbErrorBanner}"]`;
    await waitForCondition(() => {
      return container.querySelector(errorBannerSelector) !== null;
    });

    // Intake notice reports the loaded .ovb and ignored non-.ovb file
    const notice = container.querySelector('[data-testid="ovb-intake-notice"]');
    expect(notice).not.toBeNull();
    expect(notice?.textContent).toContain(PT_BR.app.ovb.batch.intakeIgnoredFiles(1));

    // Error banner shows mapped summary, recovery hint, and troubleshooting docs link
    const errorBanner = container.querySelector(errorBannerSelector);
    expect(errorBanner?.getAttribute('role')).toBe('alert');
    expect(errorBanner?.querySelector('.ovb-error-banner__summary')?.textContent).toBe(
      PT_BR.errors.ovb.invalidArchive.summary,
    );
    expect(errorBanner?.querySelector('.ovb-error-banner__hint')?.textContent).toBe(
      PT_BR.errors.ovb.invalidArchive.hint,
    );
    expect(errorBanner?.querySelector('[data-testid="ovb-error-docs-link"]')).not.toBeNull();

    // Dismissing the banner clears it
    const dismissBtn = container.querySelector<HTMLElement>(
      '[data-testid="btn-dismiss-ovb-error"]',
    );
    expect(dismissBtn).not.toBeNull();
    click(dismissBtn as HTMLElement);
    expect(container.querySelector(errorBannerSelector)).toBeNull();

    // Worker crash opens recovery modal with collapsible technical details and retry recovery
    verifyOvbBundleMock.mockRejectedValueOnce(new Error('OVB verification worker timed out'));
    const crashFile = new File([new Uint8Array([9, 8, 7, 6])], 'timeout-proof.ovb', {
      type: 'application/zip',
    });
    Object.defineProperty(crashFile, 'arrayBuffer', {
      value: async () => new Uint8Array([9, 8, 7, 6]).buffer,
    });
    act(() => {
      const dropEvent = new Event('drop', { bubbles: true, cancelable: true });
      Object.defineProperty(dropEvent, 'dataTransfer', {
        value: { files: [crashFile] },
      });
      dropzone?.dispatchEvent(dropEvent);
    });

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-recovery-modal"]') !== null;
    });

    const detailsPanel = container.querySelector<HTMLElement>(
      '[data-testid="ovb-recovery-error-details-panel"]',
    );
    const detailsToggle = container.querySelector<HTMLElement>(
      '[data-testid="ovb-recovery-error-details-toggle"]',
    );
    expect(detailsPanel?.hidden).toBe(true);
    expect(detailsToggle?.getAttribute('aria-expanded')).toBe('false');

    click(detailsToggle as HTMLElement);
    expect(detailsPanel?.hidden).toBe(false);
    expect(detailsToggle?.getAttribute('aria-expanded')).toBe('true');
    expect(detailsPanel?.textContent).toContain('OVB verification worker timed out');

    // Retry from the recovery modal closes the modal and restores a verified verdict
    const retryBtn = container.querySelector<HTMLElement>('[data-testid="btn-recovery-retry"]');
    expect(retryBtn).not.toBeNull();
    click(retryBtn as HTMLElement);

    await waitForCondition(() => {
      return (
        container.querySelector('[data-testid="ovb-recovery-modal"]') === null &&
        container.querySelector('[data-testid="ovb-overall-verdict"]') !== null
      );
    });
  });

  it('announces and renders legacy intakeErrors and clears them on sample load', async () => {
    const { container } = render(<App />);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    click(
      container.querySelector<HTMLElement>(
        `[data-testid="${VERIFIER_SHELL_TAB_TEST_IDS['legacy-json']}"]`,
      ) as HTMLElement,
    );

    await waitForCondition(() => {
      return (
        container.querySelector<HTMLInputElement>('[data-slot="file-dropzone-input"]') !== null
      );
    });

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
      container.querySelector<HTMLElement>(
        `[data-testid="${VERIFIER_SHELL_TAB_TEST_IDS['legacy-json']}"]`,
      ) as HTMLElement,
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
      `[data-testid="${VERIFIER_A11Y_TEST_IDS.legacyFailureDetailsPrefix}-details-panel"]`,
    );
    const detailsToggle = container.querySelector<HTMLElement>(
      `[data-testid="${VERIFIER_A11Y_TEST_IDS.legacyFailureDetailsPrefix}-details-toggle"]`,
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

  it('renders TopNav Docs link and troubleshooting links with safe external attributes on OVB errors', async () => {
    const { container } = render(<App />);

    await waitForCondition(() => {
      return container.querySelector('[data-testid="ovb-overall-verdict"]') !== null;
    });

    const topNavDocs = container.querySelector<HTMLAnchorElement>(
      '[data-testid="topnav-docs-link"]',
    );
    expect(topNavDocs).not.toBeNull();
    expect(topNavDocs?.getAttribute('href')).toBe(DOCS_URLS.index);
    expect(topNavDocs?.getAttribute('target')).toBe('_blank');
    expect(topNavDocs?.getAttribute('rel')).toBe('noopener noreferrer');
    expect(topNavDocs?.textContent).toContain(PT_BR.shell.topNav.docsLinkLabel);

    verifyOvbBundleMock.mockRejectedValueOnce(
      new Error('Invalid ZIP central directory signature at byte 0'),
    );

    const dropzone = container.querySelector<HTMLElement>('[data-testid="ovb-dropzone"]');
    const corrupted = new File([new Uint8Array([0, 1, 2, 3])], 'corrupted.ovb', {
      type: 'application/zip',
    });
    Object.defineProperty(corrupted, 'arrayBuffer', {
      value: async () => new Uint8Array([0, 1, 2, 3]).buffer,
    });

    act(() => {
      const dropEvent = new Event('drop', { bubbles: true, cancelable: true });
      Object.defineProperty(dropEvent, 'dataTransfer', {
        value: { files: [corrupted] },
      });
      dropzone?.dispatchEvent(dropEvent);
    });

    await waitForCondition(() => {
      return (
        container.querySelector(`[data-testid="${VERIFIER_A11Y_TEST_IDS.ovbErrorBanner}"]`) !== null
      );
    });

    const errorDocsLink = container.querySelector<HTMLAnchorElement>(
      '[data-testid="ovb-error-docs-link"]',
    );
    expect(errorDocsLink).not.toBeNull();
    expect(errorDocsLink?.getAttribute('href')).toBe(
      ERROR_CATEGORY_DOCS_URLS['ovb-invalid-archive'],
    );
    expect(errorDocsLink?.getAttribute('target')).toBe('_blank');
    expect(errorDocsLink?.getAttribute('rel')).toBe('noopener noreferrer');
    expect(errorDocsLink?.textContent).toContain(
      PT_BR.app.technicalDetails.troubleshootingLinkLabel,
    );
  });
});
