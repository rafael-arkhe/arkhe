import { LiveAnnouncerProvider, LocaleProvider } from '@arkhe/ui';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import type { TrustRootValidation, VerifyApi, VerifyRequestOptions } from './verify-adapter';

const mocks = vi.hoisted(() => ({
  loadVerify: vi.fn<() => Promise<VerifyApi>>(),
  validateTrustRoot:
    vi.fn<
      (trustRootJson: string, options?: VerifyRequestOptions) => Promise<TrustRootValidation>
    >(),
}));

vi.mock('./verify-adapter', () => ({
  loadVerify: () => mocks.loadVerify(),
}));

vi.mock('./verification/OvbVerifierPanel', () => ({
  OvbVerifierPanel: () => null,
}));

vi.mock('./gguf-adapter', async () => {
  const actual = await vi.importActual<typeof import('./gguf-adapter')>('./gguf-adapter');
  return {
    ...actual,
    nativeInspectionAvailable: () => false,
    subscribeGgufFileDrop: () => () => {},
  };
});

vi.mock('./updater-adapter', async () => {
  const actual = await vi.importActual<typeof import('./updater-adapter')>('./updater-adapter');
  return {
    ...actual,
    updaterRuntimeAvailable: () => false,
  };
});

import { DesktopApp } from './DesktopApp';

function setTextareaValue(el: HTMLTextAreaElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set;
  act(() => {
    setter?.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

function createAbortError(): Error {
  const err = new Error('[ERR_WORKER_ABORTED] Verificação cancelada pelo usuário.');
  err.name = 'AbortError';
  return err;
}

describe('DesktopApp trustRootJson validation debounce and AbortSignal cancellation', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
  });

  afterEach(() => {
    vi.useRealTimers();
    cleanupAll();
    window.localStorage.clear();
  });

  it('debounces rapid trustRootJson edits by 250ms, deduplicates TrustRootsView + TrustRootSelector, aborts superseded in-flight calls via AbortSignal, and ignores AbortError', async () => {
    // Pre-warm lazy TrustRootDrawer chunk before enabling fake timers
    await import('./TrustRootDrawer');
    vi.useFakeTimers();

    const signals: AbortSignal[] = [];
    const deferredResolvers: Array<{
      resolve: (value: TrustRootValidation) => void;
      reject: (reason?: unknown) => void;
      signal?: AbortSignal;
    }> = [];

    mocks.validateTrustRoot.mockImplementation((_json, options) => {
      const signal = options?.signal;
      if (signal) signals.push(signal);
      return new Promise<TrustRootValidation>((resolve, reject) => {
        if (signal?.aborted) {
          reject(createAbortError());
          return;
        }
        const entry = { resolve, reject, signal };
        deferredResolvers.push(entry);
        signal?.addEventListener(
          'abort',
          () => {
            reject(createAbortError());
          },
          { once: true },
        );
      });
    });

    const api: VerifyApi = {
      verifyAttestation: vi.fn(),
      verifyOvbBundle: vi.fn(),
      tamperOvbReceiptByte: vi.fn(),
      validateTrustRoot: mocks.validateTrustRoot,
      dispose: vi.fn(),
    };
    mocks.loadVerify.mockResolvedValue(api);

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <DesktopApp />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    // Flush loadVerify promise so wasm becomes ready
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    // Open TrustRootDrawer via the top-bar pill
    const topbarTrigger = container.querySelector<HTMLElement>(
      '[data-testid="trust-root-topbar-trigger"]',
    );
    expect(topbarTrigger).not.toBeNull();
    click(topbarTrigger as HTMLElement);

    // Active profile validation dispatches once when lazy TrustRootDrawer mounts
    await act(async () => {
      await vi.dynamicImportSettled();
      await Promise.resolve();
    });
    expect(mocks.validateTrustRoot).toHaveBeenCalledTimes(1);
    expect(signals).toHaveLength(1);
    expect(signals[0]?.aborted).toBe(false);

    // Resolve active profile validation
    await act(async () => {
      deferredResolvers[0]?.resolve({
        ok: true,
        keyCount: 1,
        fingerprints: ['aaaa…aaaa'],
        error: null,
      });
      await Promise.resolve();
    });

    // Open New profile editor inside TrustRootDrawer
    const newProfileBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-drawer-new-btn"]',
    );
    expect(newProfileBtn).not.toBeNull();
    click(newProfileBtn as HTMLButtonElement);

    const textarea = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="trust-root-drawer-editor-json"]',
    );
    expect(textarea).not.toBeNull();

    // Type 10 rapid keystrokes within < 250ms intervals
    for (let i = 1; i <= 10; i++) {
      setTextareaValue(textarea as HTMLTextAreaElement, `["${'a'.repeat(i)}"]`);
      await act(async () => {
        vi.advanceTimersByTime(50);
      });
    }

    // Still only the initial active validation call because debounce kept resetting
    expect(mocks.validateTrustRoot).toHaveBeenCalledTimes(1);

    // Pause 250ms -> single debounced call fires for the final value
    await act(async () => {
      vi.advanceTimersByTime(250);
      await Promise.resolve();
    });
    expect(mocks.validateTrustRoot).toHaveBeenCalledTimes(2);
    expect(mocks.validateTrustRoot).toHaveBeenLastCalledWith(
      `["${'a'.repeat(10)}"]`,
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    );
    const inFlightSignal = signals[1];
    expect(inFlightSignal?.aborted).toBe(false);

    // New edit arrives while call #2 is still in-flight -> call #2 is aborted immediately
    const finalValidJson = `["${'b'.repeat(64)}"]`;
    setTextareaValue(textarea as HTMLTextAreaElement, finalValidJson);
    expect(inFlightSignal?.aborted).toBe(true);

    // Flush the AbortError rejection microtasks -> should NOT flash validation error
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(
      container.querySelector('[data-testid="trust-root-drawer-editor-validation-error"]'),
    ).toBeNull();

    // Advance 250ms -> call #3 dispatches
    await act(async () => {
      vi.advanceTimersByTime(250);
      await Promise.resolve();
    });
    expect(mocks.validateTrustRoot).toHaveBeenCalledTimes(3);
    const thirdSignal = signals[2];
    expect(thirdSignal?.aborted).toBe(false);

    // Unmounting while call #3 is in-flight aborts it immediately
    cleanupAll();
    expect(thirdSignal?.aborted).toBe(true);
  });
});
