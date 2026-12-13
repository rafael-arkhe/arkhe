import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import type { TrustRootValidation, VerifyApi } from './verify-adapter';

const { mockValidateTrustRoot, mockVerifyAttestation, mockVerifyOvbBundle } = vi.hoisted(() => ({
  mockValidateTrustRoot: vi.fn(),
  mockVerifyAttestation: vi.fn(async () => ({
    ok: true,
    sha256: true,
    signature: true,
    inclusion: true,
    quorum: true,
    error: null,
  })),
  mockVerifyOvbBundle: vi.fn(async () => ({
    ok: true,
    verdictKind: 'verified' as const,
    passedPhases: 10,
    totalPhases: 10,
    passedChecks: 45,
    totalChecks: 45,
    phases: [],
    metadata: {
      formatVersion: 2,
      bundleId: 'a'.repeat(64),
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: 'b'.repeat(64),
      computedMmrRoot: 'b'.repeat(64),
      wasmDigest: null,
      policyDigest: null,
      receiptCount: 1,
      archiveBytes: 256,
    },
    receipts: [],
    error: null,
  })),
}));

vi.mock('./verify-adapter', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./verify-adapter')>();
  return {
    ...actual,
    loadVerify: vi.fn(
      async (): Promise<VerifyApi> => ({
        verifyAttestation: mockVerifyAttestation,
        validateTrustRoot: mockValidateTrustRoot,
        verifyOvbBundle: mockVerifyOvbBundle,
        tamperOvbReceiptByte: async (bytes: Uint8Array) => bytes,
        dispose: () => undefined,
      }),
    ),
  };
});

import { DesktopApp } from './DesktopApp';
import { VerifyWorkerError } from './verify-protocol';

function setTextareaValue(el: HTMLTextAreaElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set;
  act(() => {
    setter?.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

describe('DesktopApp trustRootJson debounced validation and AbortController cancellation', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
  });

  afterEach(() => {
    vi.useRealTimers();
    cleanupAll();
    window.localStorage.clear();
  });

  it('debounces rapid trustRootJson edits by 250 ms, aborts superseded requests, and ignores AbortError / worker-aborted silently', async () => {
    vi.useFakeTimers();

    const signals: AbortSignal[] = [];
    const deferreds: Array<{
      resolve: (value: TrustRootValidation) => void;
      reject: (error: unknown) => void;
    }> = [];

    mockValidateTrustRoot.mockImplementation(
      (_json: string, options?: { signal?: AbortSignal }) => {
        if (options?.signal) {
          signals.push(options.signal);
        }
        return new Promise<TrustRootValidation>((resolve, reject) => {
          deferreds.push({ resolve, reject });
        });
      },
    );

    const { container } = render(
      <LocaleProvider>
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <DesktopApp />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    // Flush loadVerify promise so wasm transitions to ready
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    // Switch to Trust Roots workflow tab
    const trustRootsTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-trust-roots"]',
    );
    expect(trustRootsTab).not.toBeNull();
    click(trustRootsTab as HTMLElement);

    // Advance past the initial 250 ms debounce for the default trust root
    act(() => {
      vi.advanceTimersByTime(250);
    });
    const initialCalls = mockValidateTrustRoot.mock.calls.length;
    expect(initialCalls).toBeGreaterThanOrEqual(1);
    expect(signals.length).toBe(initialCalls);

    // Resolve initial validation calls
    await act(async () => {
      for (const deferred of deferreds) {
        deferred.resolve({
          ok: true,
          keyCount: 1,
          fingerprints: ['aaaa…aaaa'],
          error: null,
        });
      }
      await Promise.resolve();
    });

    const trustRootTextarea = container.querySelector<HTMLTextAreaElement>(
      '#trust-root-manager-json',
    );
    expect(trustRootTextarea).not.toBeNull();

    // Perform 12 rapid keystrokes spaced 25 ms apart (< 250 ms debounce window)
    const burstCount = 12;
    for (let i = 1; i <= burstCount; i++) {
      setTextareaValue(trustRootTextarea as HTMLTextAreaElement, `["${'b'.repeat(i)}"]`);
      act(() => {
        vi.advanceTimersByTime(25);
      });
    }

    // Still only the initial calls have happened — all 12 rapid edits were absorbed by debounce
    expect(mockValidateTrustRoot).toHaveBeenCalledTimes(initialCalls);

    // Wait 250 ms -> exactly 1 debounced call fires for the final value
    act(() => {
      vi.advanceTimersByTime(250);
    });
    expect(mockValidateTrustRoot).toHaveBeenCalledTimes(initialCalls + 1);
    expect(mockValidateTrustRoot).toHaveBeenLastCalledWith(`["${'b'.repeat(burstCount)}"]`, {
      signal: expect.any(AbortSignal),
    });
    const editSignalIndex = signals.length - 1;
    expect(signals[editSignalIndex].aborted).toBe(false);

    // Edit again while the debounced call is still in-flight -> its AbortSignal must abort
    const finalJson = `["${'c'.repeat(64)}"]`;
    setTextareaValue(trustRootTextarea as HTMLTextAreaElement, finalJson);
    expect(signals[editSignalIndex].aborted).toBe(true);

    // Rejecting the aborted call with VerifyWorkerError('worker-aborted') is treated silently
    await act(async () => {
      deferreds[editSignalIndex].reject(new VerifyWorkerError('worker-aborted', 'Cancelado'));
      await Promise.resolve();
    });

    // Advance 250 ms for the final edit
    act(() => {
      vi.advanceTimersByTime(250);
    });
    expect(mockValidateTrustRoot).toHaveBeenCalledTimes(initialCalls + 2);
    const finalSignalIndex = signals.length - 1;
    expect(signals[finalSignalIndex].aborted).toBe(false);

    // Unmounting while the final call is in-flight aborts its signal cleanly
    cleanupAll();
    expect(signals[finalSignalIndex].aborted).toBe(true);

    const abortError = new Error('Aborted');
    abortError.name = 'AbortError';
    await act(async () => {
      deferreds[finalSignalIndex].reject(abortError);
      await Promise.resolve();
    });
  });
});
