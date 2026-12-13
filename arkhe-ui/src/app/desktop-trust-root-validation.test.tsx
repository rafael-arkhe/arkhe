import { LocaleProvider } from '@arkhe/ui';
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
        <DesktopApp />
      </LocaleProvider>,
    );

    // Flush loadVerify promise so wasm transitions to ready
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    // Advance past the initial 250 ms debounce for the default trust root
    act(() => {
      vi.advanceTimersByTime(250);
    });
    expect(mockValidateTrustRoot).toHaveBeenCalledTimes(1);
    expect(signals).toHaveLength(1);
    expect(signals[0].aborted).toBe(false);

    // Resolve initial validation
    await act(async () => {
      deferreds[0].resolve({
        ok: true,
        keyCount: 1,
        fingerprints: ['aaaa…aaaa'],
        error: null,
      });
      await Promise.resolve();
    });

    // Expand manual JSON editor in LegacyAttestationPanel to edit trustRootJson
    const manualToggle = container.querySelector<HTMLButtonElement>(
      'button[aria-controls="manual-json-editor"]',
    );
    expect(manualToggle).not.toBeNull();
    click(manualToggle as HTMLElement);

    const trustRootTextarea = container.querySelector<HTMLTextAreaElement>('textarea#trust-root');
    expect(trustRootTextarea).not.toBeNull();

    // Perform 12 rapid keystrokes spaced 25 ms apart (< 250 ms debounce window)
    const burstCount = 12;
    for (let i = 1; i <= burstCount; i++) {
      setTextareaValue(trustRootTextarea as HTMLTextAreaElement, `["${'b'.repeat(i)}"]`);
      act(() => {
        vi.advanceTimersByTime(25);
      });
    }

    // Still only the initial call has happened — all 12 rapid edits were absorbed by debounce
    expect(mockValidateTrustRoot).toHaveBeenCalledTimes(1);

    // Wait 250 ms -> exactly 1 debounced call fires for the final value
    act(() => {
      vi.advanceTimersByTime(250);
    });
    expect(mockValidateTrustRoot).toHaveBeenCalledTimes(2);
    expect(mockValidateTrustRoot).toHaveBeenLastCalledWith(`["${'b'.repeat(burstCount)}"]`, {
      signal: expect.any(AbortSignal),
    });
    expect(signals).toHaveLength(2);
    expect(signals[1].aborted).toBe(false);

    // Edit again while call #2 is still in-flight -> call #2's AbortSignal must abort
    const finalJson = `["${'c'.repeat(64)}"]`;
    setTextareaValue(trustRootTextarea as HTMLTextAreaElement, finalJson);
    expect(signals[1].aborted).toBe(true);

    // Rejecting call #2 with VerifyWorkerError('worker-aborted') is treated silently
    await act(async () => {
      deferreds[1].reject(new VerifyWorkerError('worker-aborted', 'Cancelado'));
      await Promise.resolve();
    });

    // Advance 250 ms for call #3
    act(() => {
      vi.advanceTimersByTime(250);
    });
    expect(mockValidateTrustRoot).toHaveBeenCalledTimes(3);
    expect(signals).toHaveLength(3);
    expect(signals[2].aborted).toBe(false);

    // Unmounting while call #3 is in-flight aborts its signal cleanly
    cleanupAll();
    expect(signals[2].aborted).toBe(true);

    const abortError = new Error('Aborted');
    abortError.name = 'AbortError';
    await act(async () => {
      deferreds[2].reject(abortError);
      await Promise.resolve();
    });
  });
});
