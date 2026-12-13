import { act, useEffect, useState } from 'react';
import { describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../../test/render';
import { EN } from '../../i18n/en';
import { LocaleProvider } from '../../i18n/LocaleProvider';
import { PT_BR } from '../../i18n/pt-BR';
import { mapWasmLoadError } from '../error-mapper';
import type { OvbVerificationReport, VerifyApi, VerifyRequestOptions } from '../verify-adapter';
import {
  VerifyWorkerError,
  type VerifyWorkerRequest,
  type VerifyWorkerResponse,
} from '../verify-protocol';
import { createWorkerVerifyApi, type WorkerLike } from '../verify-worker-supervisor';
import { OvbVerifierPanel } from './OvbVerifierPanel';
import type { WasmState } from './shared-ui';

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
    options?: VerifyRequestOptions,
  ) => Promise<OvbVerificationReport>,
  overrides: Partial<VerifyApi> = {},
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
    tamperOvbReceiptByte: async (bytes) => bytes,
    dispose: () => undefined,
    ...overrides,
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
    const verifyOvbBundle = vi.fn(async (_bytes: Uint8Array, _tr?: string) => makeReport({}));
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
    cleanupAll();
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
    cleanupAll();
  });

  it('renders an inline Manage profiles action in the untrusted-signer banner when onOpenTrustRoots is provided', async () => {
    const verifyOvbBundle = vi.fn(async () => makeReport({}));
    const api = makeVerifyApi(verifyOvbBundle);
    const onOpenTrustRoots = vi.fn();

    const { container } = render(
      <OvbVerifierPanel wasm={{ kind: 'ready', api }} onOpenTrustRoots={onOpenTrustRoots} />,
    );
    await flushAsync();

    const warning = container.querySelector('[data-testid="ovb-untrusted-signer-warning"]');
    expect(warning).not.toBeNull();

    const manageBtn = warning?.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-untrusted-manage-trust-roots-btn"]',
    );
    expect(manageBtn).not.toBeNull();
    click(manageBtn as HTMLElement);
    expect(onOpenTrustRoots).toHaveBeenCalledTimes(1);
    cleanupAll();
  });

  it('omits the inline Manage profiles button when onOpenTrustRoots is not provided', async () => {
    const verifyOvbBundle = vi.fn(async () => makeReport({}));
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(<OvbVerifierPanel wasm={{ kind: 'ready', api }} />);
    await flushAsync();

    const warning = container.querySelector('[data-testid="ovb-untrusted-signer-warning"]');
    expect(warning).not.toBeNull();
    expect(
      warning?.querySelector('[data-testid="ovb-untrusted-manage-trust-roots-btn"]'),
    ).toBeNull();
    cleanupAll();
  });
});

class IntegrationFakeWorker implements WorkerLike {
  readonly listeners = new Map<string, Set<(event: unknown) => void>>();
  terminated = false;
  onPostMessage?: (message: VerifyWorkerRequest, worker: IntegrationFakeWorker) => void;

  postMessage(message: VerifyWorkerRequest): void {
    this.onPostMessage?.(message, this);
  }

  addEventListener(type: string, listener: (event: never) => void): void {
    const set = this.listeners.get(type) ?? new Set();
    set.add(listener as (event: unknown) => void);
    this.listeners.set(type, set);
  }

  removeEventListener(type: string, listener: (event: never) => void): void {
    this.listeners.get(type)?.delete(listener as (event: unknown) => void);
  }

  terminate(): void {
    this.terminated = true;
  }

  emitMessage(data: VerifyWorkerResponse): void {
    for (const listener of [...(this.listeners.get('message') ?? [])]) {
      listener({ data });
    }
  }

  emitError(message: string): void {
    for (const listener of [...(this.listeners.get('error') ?? [])]) {
      listener({ message });
    }
  }
}

function SupervisedHarness({ api }: { api: VerifyApi }) {
  const [wasm, setWasm] = useState<WasmState>({ kind: 'ready', api });

  useEffect(() => {
    return api.onLifecycleChange?.((event) => {
      if (event.kind === 'ready') {
        setWasm({ kind: 'ready', api });
      } else if (event.kind === 'recovering') {
        setWasm({
          kind: 'recovering',
          api,
          reason: event.reason,
          attempt: event.attempt,
          maxAttempts: event.maxAttempts,
        });
      } else {
        setWasm({
          kind: 'failed',
          api,
          error: mapWasmLoadError(new Error(event.reason), EN),
        });
      }
    });
  }, [api]);

  return (
    <LocaleProvider defaultLocale="en" storageKey="test-locale-supervised">
      <span data-testid="harness-wasm-state">{wasm.kind}</span>
      <OvbVerifierPanel
        wasm={wasm}
        onRestartVerifier={() => {
          void api.restart?.();
        }}
      />
    </LocaleProvider>
  );
}

describe('OvbVerifierPanel crash recovery, timeout, and cancellation', () => {
  it('maps verification crashes through mapOvbError and renders TechnicalDetails plus recovery buttons', async () => {
    const verifyOvbBundle = vi
      .fn<
        (
          bytes: Uint8Array,
          trustRootJson?: string,
          options?: VerifyRequestOptions,
        ) => Promise<OvbVerificationReport>
      >()
      .mockRejectedValueOnce(new VerifyWorkerError('worker-crash', 'WASM trap: unreachable'))
      .mockResolvedValueOnce(makeVerifiedReport());
    const api = makeVerifyApi(verifyOvbBundle);
    const onRestartVerifier = vi.fn();

    const { container } = render(
      <LocaleProvider defaultLocale="en" storageKey="test-locale-crash">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} onRestartVerifier={onRestartVerifier} />
      </LocaleProvider>,
    );
    await flushAsync();

    const banner = container.querySelector('[data-testid="ovb-error-banner"]');
    expect(banner).not.toBeNull();
    expect(banner?.getAttribute('data-error-category')).toBe('ovb-worker-crashed');
    expect(banner?.textContent).toContain(EN.errors.ovb.workerCrashed.summary);
    expect(banner?.textContent).toContain(EN.errors.ovb.workerCrashed.hint);

    // Interrupted state shown in results card
    expect(container.querySelector('[data-testid="ovb-interrupted-state"]')).not.toBeNull();

    // TechnicalDetails collapsed by default (hidden), expands on click
    const detailsToggle = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-error-details-toggle"]',
    );
    expect(detailsToggle).not.toBeNull();
    expect(detailsToggle?.getAttribute('aria-expanded')).toBe('false');
    const collapsedPanel = container.querySelector<HTMLElement>(
      '[data-testid="ovb-error-details-panel"]',
    );
    expect(collapsedPanel?.hidden).toBe(true);

    await act(async () => {
      detailsToggle?.click();
    });
    const detailsPanel = container.querySelector<HTMLElement>(
      '[data-testid="ovb-error-details-panel"]',
    );
    expect(detailsPanel?.hidden).toBe(false);
    expect(detailsPanel?.textContent).toContain('WASM trap: unreachable');

    // Retry re-runs verification and clears the banner on success
    const retryBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-ovb-error-retry"]',
    );
    expect(retryBtn).not.toBeNull();
    await act(async () => {
      retryBtn?.click();
    });
    await flushAsync();

    expect(verifyOvbBundle).toHaveBeenCalledTimes(2);
    expect(container.querySelector('[data-testid="ovb-error-banner"]')).toBeNull();
    expect(
      container
        .querySelector('[data-testid="ovb-overall-verdict"]')
        ?.getAttribute('data-verdict-kind'),
    ).toBe('verified');
    cleanupAll();
  });

  it('maps tamper simulation failures through mapOvbError with recovery controls', async () => {
    const verifyOvbBundle = vi.fn(async () => makeVerifiedReport());
    const tamperOvbReceiptByte = vi.fn(async () => {
      throw new VerifyWorkerError('worker-timeout', 'tamper worker timed out after 30000ms');
    });
    const api = makeVerifyApi(verifyOvbBundle, { tamperOvbReceiptByte });

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR" storageKey="test-locale-tamper">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} />
      </LocaleProvider>,
    );
    await flushAsync();

    const tamperBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-tamper-ovb"]');
    expect(tamperBtn).not.toBeNull();
    await act(async () => {
      tamperBtn?.click();
    });
    await flushAsync();

    const banner = container.querySelector('[data-testid="ovb-error-banner"]');
    expect(banner).not.toBeNull();
    expect(banner?.getAttribute('data-error-category')).toBe('ovb-timeout');
    expect(banner?.textContent).toContain(PT_BR.errors.ovb.timeout.summary);
    expect(container.querySelector('[data-testid="btn-ovb-error-retry"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="btn-ovb-error-restart"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="btn-ovb-error-dismiss"]')).not.toBeNull();
    cleanupAll();
  });

  it('renders a Cancel button while verifying that aborts the active request and re-enables controls', async () => {
    let observedSignal: AbortSignal | undefined;
    const verifyOvbBundle = vi.fn(
      (_bytes: Uint8Array, _trustRootJson?: string, options?: VerifyRequestOptions) =>
        new Promise<OvbVerificationReport>((_resolve, reject) => {
          observedSignal = options?.signal;
          options?.signal?.addEventListener('abort', () => {
            reject(new VerifyWorkerError('worker-aborted', 'Verification cancelled by user'));
          });
        }),
    );
    const api = makeVerifyApi(verifyOvbBundle);

    const { container } = render(
      <LocaleProvider defaultLocale="en" storageKey="test-locale-cancel">
        <OvbVerifierPanel wasm={{ kind: 'ready', api }} />
      </LocaleProvider>,
    );
    await flushAsync();

    const cancelBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-cancel-ovb"]');
    const reverifyBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-reverify-ovb"]',
    );
    const tamperBtn = container.querySelector<HTMLButtonElement>('[data-testid="btn-tamper-ovb"]');
    expect(cancelBtn).not.toBeNull();
    expect(reverifyBtn?.disabled).toBe(true);
    expect(tamperBtn?.disabled).toBe(true);
    expect(observedSignal?.aborted).toBe(false);

    await act(async () => {
      cancelBtn?.click();
    });
    await flushAsync();

    expect(observedSignal?.aborted).toBe(true);
    expect(container.querySelector('[data-testid="btn-cancel-ovb"]')).toBeNull();
    expect(reverifyBtn?.disabled).toBe(false);

    const banner = container.querySelector('[data-testid="ovb-error-banner"]');
    expect(banner?.getAttribute('data-error-category')).toBe('ovb-cancelled');
    expect(banner?.textContent).toContain(EN.errors.ovb.cancelled.summary);

    // Dismiss hides banner and returns focus to the Re-verify button
    const dismissBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-ovb-error-dismiss"]',
    );
    await act(async () => {
      dismissBtn?.click();
    });
    expect(container.querySelector('[data-testid="ovb-error-banner"]')).toBeNull();
    expect(document.activeElement).toBe(reverifyBtn);
    cleanupAll();
  });

  it('opens circuit breaker after 3 worker crashes and recovers when clicking Restart verifier', async () => {
    let crashRemaining = 3;
    const api = await createWorkerVerifyApi(
      () => {
        const worker = new IntegrationFakeWorker();
        worker.onPostMessage = (msg, w) => {
          queueMicrotask(() => {
            if (msg.type === 'init') {
              w.emitMessage({ type: 'ready' });
              return;
            }
            if (crashRemaining > 0) {
              crashRemaining -= 1;
              w.emitError('fatal WASM worker crash');
            } else if (msg.type === 'verify-ovb') {
              w.emitMessage({
                type: 'ovb-result',
                id: msg.id,
                report: makeVerifiedReport(),
              });
            }
          });
        };
        return worker;
      },
      { maxCrashes: 3, crashWindowMs: 60_000 },
    );

    const { container } = render(<SupervisedHarness api={api} />);
    // Crash 1 (initial auto-verify)
    await flushAsync();
    expect(container.querySelector('[data-testid="harness-wasm-state"]')?.textContent).toBe(
      'ready',
    );
    expect(
      container
        .querySelector('[data-testid="ovb-error-banner"]')
        ?.getAttribute('data-error-category'),
    ).toBe('ovb-worker-crashed');

    // Crash 2 (click Retry)
    await act(async () => {
      container.querySelector<HTMLButtonElement>('[data-testid="btn-ovb-error-retry"]')?.click();
    });
    await flushAsync();
    expect(container.querySelector('[data-testid="harness-wasm-state"]')?.textContent).toBe(
      'ready',
    );

    // Crash 3 (click Retry) -> circuit opens -> failed state
    await act(async () => {
      container.querySelector<HTMLButtonElement>('[data-testid="btn-ovb-error-retry"]')?.click();
    });
    await flushAsync();
    expect(container.querySelector('[data-testid="harness-wasm-state"]')?.textContent).toBe(
      'failed',
    );

    // Click Restart verifier -> resets circuit breaker -> ready -> re-verify succeeds
    await act(async () => {
      container.querySelector<HTMLButtonElement>('[data-testid="btn-ovb-error-restart"]')?.click();
    });
    await flushAsync();
    expect(container.querySelector('[data-testid="harness-wasm-state"]')?.textContent).toBe(
      'ready',
    );

    await act(async () => {
      container.querySelector<HTMLButtonElement>('[data-testid="btn-reverify-ovb"]')?.click();
    });
    await flushAsync();

    expect(
      container
        .querySelector('[data-testid="ovb-overall-verdict"]')
        ?.getAttribute('data-verdict-kind'),
    ).toBe('verified');
    expect(container.querySelector('[data-testid="ovb-error-banner"]')).toBeNull();
    api.dispose();
    cleanupAll();
  });
});
