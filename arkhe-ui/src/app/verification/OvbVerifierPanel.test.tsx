import { act } from 'react';
import { describe, expect, it, vi } from 'vitest';

import { click, render } from '../../../test/render';
import { EN } from '../../i18n/en';
import { LocaleProvider } from '../../i18n/LocaleProvider';
import { PT_BR } from '../../i18n/pt-BR';
import type { OvbVerificationReport, VerifyApi, VerifyCallOptions } from '../verify-adapter';
import { OvbVerifierPanel } from './OvbVerifierPanel';

function makeReport(overrides: Partial<OvbVerificationReport>): OvbVerificationReport {
  return {
    ok: false,
    verdictKind: 'untrusted_signer',
    passedPhases: 8,
    totalPhases: 10,
    passedChecks: 42,
    totalChecks: 45,
    phases: [
      {
        number: 3,
        key: 'mldsa65_signature',
        label: '3. Assinatura ML-DSA-65',
        ok: false,
        passedChecks: 5,
        totalChecks: 6,
        checks: [
          {
            id: '3.6',
            label: 'Chave pública ML-DSA-65 autorizada no trust root',
            ok: false,
            detail: 'signatário não confiável',
          },
        ],
        error: 'signatário não confiável',
      },
    ],
    metadata: {
      formatVersion: 2,
      bundleId: 'abcdef0123456789',
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: '9876543210fedcba',
      computedMmrRoot: '9876543210fedcba',
      wasmDigest: '001122334455',
      policyDigest: '554433221100',
      receiptCount: 12,
      archiveBytes: 2048,
    },
    receipts: [
      {
        index: 0,
        path: 'receipts/01.cbor',
        receiptId: 'AFIR-01',
        blake3Hex: '00112233445566778899aabbccddeeff',
        expectedBlake3Hex: '00112233445566778899aabbccddeeff',
        ok: true,
        error: null,
      },
    ],
    error: 'signatário não confiável',
    ...overrides,
  };
}

function makeVerifiedReport(): OvbVerificationReport {
  return makeReport({
    ok: true,
    verdictKind: 'verified',
    passedPhases: 10,
    totalPhases: 10,
    passedChecks: 45,
    totalChecks: 45,
    phases: [],
    error: null,
  });
}

function makeVerifyApi(
  verifyOvbBundle: (
    bytes: Uint8Array,
    trustRootJson?: string,
    options?: VerifyCallOptions,
  ) => Promise<OvbVerificationReport>,
  tamperOvbReceiptByte: (
    bytes: Uint8Array,
    receiptIndex: number,
    options?: VerifyCallOptions,
  ) => Promise<Uint8Array> = async (bytes) => bytes,
): VerifyApi {
  return {
    verifyAttestation: async () => ({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    }),
    validateTrustRoot: async () => ({
      ok: true,
      keyCount: 1,
      fingerprints: [],
      error: null,
    }),
    verifyOvbBundle,
    tamperOvbReceiptByte,
    dispose: () => undefined,
  };
}

async function flushAsync(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await new Promise((r) => setTimeout(r, 10));
  });
}

describe('OvbVerifierPanel trust-root enforcement', () => {
  it('shows untrusted-signer warning state and never renders verified badge when no trust root authorizes the signer', async () => {
    const verifyOvbBundle = vi.fn(async () => makeReport({}));
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(<OvbVerifierPanel wasm={{ kind: 'ready', api }} />);
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(1);
    expect(verifyOvbBundle.mock.calls[0]?.[1]).toBeUndefined();

    const verdict = container.querySelector('[data-testid="ovb-overall-verdict"]');
    expect(verdict).not.toBeNull();
    expect(verdict?.className).toContain('ovb-pill--warning');
    expect(verdict?.className).not.toContain('ovb-pill--verified');
    expect(verdict?.getAttribute('data-verdict-kind')).toBe('untrusted_signer');

    const warning = container.querySelector('[data-testid="ovb-untrusted-signer-warning"]');
    expect(warning).not.toBeNull();
  });

  it('forwards trustRootJson and renders verified state only when the trust root authorizes the signer', async () => {
    const trustRootJson = '["abcd1234"]';
    const verifyOvbBundle = vi.fn(async (_bytes: Uint8Array, tr?: string) =>
      tr === trustRootJson ? makeVerifiedReport() : makeReport({}),
    );
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(
      <OvbVerifierPanel wasm={{ kind: 'ready', api }} trustRootJson={trustRootJson} />,
    );
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(1);
    expect(verifyOvbBundle.mock.calls[0]?.[1]).toBe(trustRootJson);

    const verdict = container.querySelector('[data-testid="ovb-overall-verdict"]');
    expect(verdict).not.toBeNull();
    expect(verdict?.className).toContain('ovb-pill--verified');
    expect(verdict?.getAttribute('data-verdict-kind')).toBe('verified');
    expect(container.querySelector('[data-testid="ovb-untrusted-signer-warning"]')).toBeNull();
  });
});

describe('OvbVerifierPanel ephemeral isolation, cancel, and recovery modal', () => {
  it('opens the accessible recovery modal on worker timeout and recovers via Retry verification', async () => {
    let calls = 0;
    const verifyOvbBundle = vi.fn(async () => {
      calls += 1;
      if (calls === 1) {
        throw new Error(
          '[ERR_WORKER_TIMEOUT] Isolated verification worker exceeded the 15000ms time limit.',
        );
      }
      return makeVerifiedReport();
    });
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(
      <LocaleProvider defaultLocale="en" storageKey="test-ovb-en">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} trustRootJson='["abcd"]' />
      </LocaleProvider>,
    );
    await flushAsync();

    const backdrop = container.querySelector<HTMLElement>(
      '[data-testid="ovb-recovery-modal-backdrop"]',
    );
    expect(backdrop).not.toBeNull();
    expect(backdrop?.getAttribute('role')).toBe('dialog');
    expect(backdrop?.getAttribute('aria-modal')).toBe('true');
    expect(backdrop?.textContent).toContain(EN.errors.ovb.workerTimeout.summary);
    expect(backdrop?.textContent).toContain(EN.errors.ovb.workerTimeout.hint);
    expect(container.querySelector('[data-testid="ovb-recovery-context-tag"]')?.textContent).toBe(
      'demo.ovb · 15s limit',
    );

    // Technical details start collapsed and expand on toggle
    const detailsPanel = container.querySelector<HTMLElement>(
      '[data-testid="ovb-recovery-error-details-panel"]',
    );
    const detailsToggle = container.querySelector<HTMLElement>(
      '[data-testid="ovb-recovery-error-details-toggle"]',
    );
    expect(detailsPanel?.hidden).toBe(true);
    click(detailsToggle as HTMLElement);
    expect(detailsPanel?.hidden).toBe(false);
    expect(detailsPanel?.textContent).toContain('ERR_WORKER_TIMEOUT');

    // Retry verification closes modal and succeeds on a fresh worker call
    const retryBtn = container.querySelector<HTMLElement>('[data-testid="btn-recovery-retry"]');
    click(retryBtn as HTMLElement);
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(2);
    expect(container.querySelector('[data-testid="ovb-recovery-modal-backdrop"]')).toBeNull();
    expect(
      container
        .querySelector('[data-testid="ovb-overall-verdict"]')
        ?.getAttribute('data-verdict-kind'),
    ).toBe('verified');
  });

  it('opens the recovery modal on worker crash during tamper, traps focus, closes on Escape, and restores focus', async () => {
    const verifyOvbBundle = vi.fn(async () => makeVerifiedReport());
    const tamperOvbReceiptByte = vi.fn(async () => {
      throw new Error('[ERR_WORKER_CRASH] RuntimeError: unreachable');
    });
    const api = makeVerifyApi(verifyOvbBundle, tamperOvbReceiptByte);

    const { container } = render(<OvbVerifierPanel wasm={{ kind: 'ready', api }} />);
    await flushAsync();

    const tamperBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-tamper-ovb"]');
    expect(tamperBtn).not.toBeNull();
    tamperBtn?.focus();
    expect(document.activeElement).toBe(tamperBtn);

    click(tamperBtn as HTMLElement);
    await flushAsync();

    const modal = container.querySelector<HTMLElement>('[data-testid="ovb-recovery-modal"]');
    expect(modal).not.toBeNull();
    expect(modal?.textContent).toContain(PT_BR.errors.ovb.workerCrash.summary);

    // Initial focus moves into the modal close button
    const closeBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-recovery-close"]',
    );
    const retryBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-recovery-retry"]',
    );
    expect(document.activeElement).toBe(closeBtn);

    // Shift+Tab from first focusable element wraps to the last focusable element inside the modal
    act(() => {
      document.dispatchEvent(
        new KeyboardEvent('keydown', {
          key: 'Tab',
          shiftKey: true,
          bubbles: true,
          cancelable: true,
        }),
      );
    });
    expect(document.activeElement).toBe(retryBtn);

    // Tab from last focusable element wraps back to the first focusable element
    act(() => {
      document.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(closeBtn);

    // Escape closes the modal and restores focus to the triggering tamper button
    act(() => {
      document.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }),
      );
    });
    expect(container.querySelector('[data-testid="ovb-recovery-modal"]')).toBeNull();
    expect(document.activeElement).toBe(tamperBtn);
  });

  it('shows inline Cancel button while verifying, aborts the signal immediately, and unlocks panel actions', async () => {
    let capturedSignal: AbortSignal | undefined;
    const verifyOvbBundle = vi.fn(
      (_bytes: Uint8Array, _trustRoot?: string, options?: VerifyCallOptions) => {
        capturedSignal = options?.signal;
        return new Promise<OvbVerificationReport>((_resolve, reject) => {
          options?.signal?.addEventListener('abort', () => {
            const abortError = new Error('[ERR_WORKER_ABORTED] Cancelled');
            abortError.name = 'AbortError';
            reject(abortError);
          });
        });
      },
    );
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(<OvbVerifierPanel wasm={{ kind: 'ready', api }} />);
    await flushAsync();

    const cancelBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-cancel-ovb"]');
    const reverifyBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-reverify-ovb"]',
    );
    expect(cancelBtn).not.toBeNull();
    expect(reverifyBtn?.disabled).toBe(true);
    expect(capturedSignal?.aborted).toBe(false);

    click(cancelBtn as HTMLElement);
    await flushAsync();

    expect(capturedSignal?.aborted).toBe(true);
    expect(container.querySelector('[data-testid="btn-cancel-ovb"]')).toBeNull();
    expect(reverifyBtn?.disabled).toBe(false);
    // Cancel must not open the recovery modal or trigger an auto-verify loop
    expect(container.querySelector('[data-testid="ovb-recovery-modal"]')).toBeNull();
    expect(verifyOvbBundle).toHaveBeenCalledTimes(1);
  });

  it('keeps file validation errors in a dismissible inline alert banner instead of the recovery modal', async () => {
    const verifyOvbBundle = vi.fn(async () => makeVerifiedReport());
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(<OvbVerifierPanel wasm={{ kind: 'ready', api }} />);
    await flushAsync();

    const fileInput = container.querySelector<HTMLInputElement>('input[type="file"]');
    expect(fileInput).not.toBeNull();

    const emptyFile = new File([], 'empty.ovb', { type: 'application/zip' });
    await act(async () => {
      Object.defineProperty(fileInput, 'files', {
        configurable: true,
        value: [emptyFile],
      });
      fileInput?.dispatchEvent(new Event('change', { bubbles: true }));
      await Promise.resolve();
    });

    expect(container.querySelector('[data-testid="ovb-recovery-modal"]')).toBeNull();
    const banner = container.querySelector<HTMLElement>('[data-testid="ovb-error-banner"]');
    expect(banner).not.toBeNull();
    expect(banner?.getAttribute('role')).toBe('alert');
    expect(banner?.textContent).toContain(PT_BR.errors.ovb.fileEmpty.summary);

    const dismissBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-dismiss-ovb-error"]',
    );
    click(dismissBtn as HTMLElement);
    expect(container.querySelector('[data-testid="ovb-error-banner"]')).toBeNull();
  });

  it('Load another .ovb button in the recovery modal closes the modal and triggers the file picker', async () => {
    const verifyOvbBundle = vi.fn(async () => {
      throw new Error('[ERR_WORKER_CRASH] Worker crashed');
    });
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(<OvbVerifierPanel wasm={{ kind: 'ready', api }} />);
    await flushAsync();

    expect(container.querySelector('[data-testid="ovb-recovery-modal"]')).not.toBeNull();

    const fileInput = container.querySelector<HTMLInputElement>('input[type="file"]');
    const clickSpy = vi.spyOn(fileInput as HTMLInputElement, 'click');

    const loadAnotherBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-recovery-load-another"]',
    );
    click(loadAnotherBtn as HTMLElement);

    expect(container.querySelector('[data-testid="ovb-recovery-modal"]')).toBeNull();
    expect(clickSpy).toHaveBeenCalledTimes(1);
  });
});
