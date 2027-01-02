import { LiveAnnouncerProvider, LocaleProvider } from '@arkhe/ui';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import {
  DEFAULT_PRESET_ID,
  DEV_LOCAL_PRESET_ID,
  TRUST_ROOT_STORAGE_KEY,
  type TrustRootProfile,
} from './trust-root-store';
import {
  MAX_CONCURRENT_TRUST_ROOT_VALIDATIONS,
  TRUST_ROOT_VALIDATION_DEBOUNCE_MS,
  validateTrustRootManaged,
} from './trust-root-validation-cache';
import type { TrustRootValidation, VerifyApi, VerifyRequestOptions } from './verify-adapter';

interface EphemeralWorkerMetrics {
  totalSpawns: number;
  activeWorkers: number;
  peakConcurrentWorkers: number;
  terminatedWorkers: number;
  abortedWorkers: number;
}

const mocks = vi.hoisted(() => ({
  loadVerify: vi.fn<() => Promise<VerifyApi>>(),
}));

vi.mock('./verify-adapter', () => ({
  loadVerify: () => mocks.loadVerify(),
}));

vi.mock('./verification/OvbVerifierPanel', () => ({
  OvbVerifierPanel: () => null,
}));

import { App } from './App';
import { TrustRootProvider } from './TrustRootProvider';
import { TRUST_ROOTS_VIEW_TEST_IDS } from './TrustRootsView';

function createAbortError(): Error {
  const err = new Error('[ERR_WORKER_ABORTED] Verificação cancelada pelo usuário.');
  err.name = 'AbortError';
  return err;
}

function createMemoryStorage(initial: Record<string, string> = {}): Storage {
  const map = new Map<string, string>(Object.entries(initial));
  return {
    get length() {
      return map.size;
    },
    clear() {
      map.clear();
    },
    getItem(key: string) {
      return map.get(key) ?? null;
    },
    key(index: number) {
      return Array.from(map.keys())[index] ?? null;
    },
    removeItem(key: string) {
      map.delete(key);
    },
    setItem(key: string, value: string) {
      map.set(key, value);
    },
  };
}

function setTextareaValue(el: HTMLTextAreaElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set;
  act(() => {
    setter?.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

function selectOption(select: HTMLSelectElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set;
  act(() => {
    setter?.call(select, value);
    select.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

function buildCustomProfiles(count: number): TrustRootProfile[] {
  return Array.from({ length: count }, (_, idx) => {
    const hexChar = ((idx % 15) + 1).toString(16);
    const key = `${hexChar.repeat(62)}${idx.toString(16).padStart(2, '0')}`;
    return {
      id: `custom-bench-${idx + 1}`,
      name: `Benchmark Profile ${idx + 1}`,
      description: `Bench profile #${idx + 1}`,
      trustRootJson: JSON.stringify([key]),
      readonly: false,
      createdAt: '2026-01-01T00:00:00.000Z',
    };
  });
}

function createTrackedEphemeralVerifyApi(latencyMs = 40): {
  api: VerifyApi;
  metrics: EphemeralWorkerMetrics;
} {
  const metrics: EphemeralWorkerMetrics = {
    totalSpawns: 0,
    activeWorkers: 0,
    peakConcurrentWorkers: 0,
    terminatedWorkers: 0,
    abortedWorkers: 0,
  };

  const validateTrustRoot = (
    trustRootJson: string,
    options?: VerifyRequestOptions,
  ): Promise<TrustRootValidation> => {
    if (options?.signal?.aborted) {
      return Promise.reject(createAbortError());
    }

    metrics.totalSpawns += 1;
    metrics.activeWorkers += 1;
    if (metrics.activeWorkers > metrics.peakConcurrentWorkers) {
      metrics.peakConcurrentWorkers = metrics.activeWorkers;
    }

    return new Promise<TrustRootValidation>((resolve, reject) => {
      let settled = false;
      const terminate = () => {
        if (settled) return false;
        settled = true;
        metrics.activeWorkers -= 1;
        metrics.terminatedWorkers += 1;
        return true;
      };

      const onAbort = () => {
        clearTimeout(timerId);
        if (terminate()) {
          metrics.abortedWorkers += 1;
          reject(createAbortError());
        }
      };

      options?.signal?.addEventListener('abort', onAbort, { once: true });

      const timerId = setTimeout(() => {
        options?.signal?.removeEventListener('abort', onAbort);
        if (!terminate()) return;
        try {
          const parsed: unknown = JSON.parse(trustRootJson);
          if (
            Array.isArray(parsed) &&
            parsed.length > 0 &&
            parsed.every((v) => typeof v === 'string' && /^[0-9a-fA-F]{60,}$/.test(v))
          ) {
            resolve({
              ok: true,
              keyCount: parsed.length,
              fingerprints: parsed.map((k) => `${k.slice(0, 4)}…${k.slice(-4)}`),
              error: null,
            });
            return;
          }
        } catch {
          // fall through to invalid
        }
        resolve({
          ok: false,
          keyCount: 0,
          fingerprints: [],
          error: 'invalid trust root',
        });
      }, latencyMs);
    });
  };

  const api: VerifyApi = {
    verifyAttestation: vi.fn(),
    verifyOvbBundle: vi.fn(),
    tamperOvbReceiptByte: vi.fn(),
    validateTrustRoot,
    dispose: vi.fn(),
  };

  return { api, metrics };
}

/**
 * Simulates the pre-fix caller behavior (no debounce, no AbortSignal, no cache,
 * unbounded parallel fan-out) over the workload:
 * 5 profile-review cycles across 8 profiles + 20-keystroke burst.
 */
async function runBaselineUnthrottledWorkload(
  profileCount: number,
  cycles: number,
  keystrokeCount: number,
): Promise<EphemeralWorkerMetrics> {
  const { api, metrics } = createTrackedEphemeralVerifyApi(40);
  const profiles = Array.from(
    { length: profileCount },
    (_, i) => `["${'a'.repeat(62)}${i.toString(16).padStart(2, '0')}"]`,
  );

  for (let cycle = 0; cycle < cycles; cycle++) {
    const batch = profiles.map((json) => api.validateTrustRoot(json));
    await act(async () => {
      vi.advanceTimersByTime(40);
      await Promise.all(batch);
    });
  }

  const typingPromises: Promise<TrustRootValidation>[] = [];
  for (let k = 1; k <= keystrokeCount; k++) {
    typingPromises.push(api.validateTrustRoot(`["${'f'.repeat(k)}"]`));
  }
  await act(async () => {
    vi.advanceTimersByTime(40);
    await Promise.all(typingPromises);
  });

  return metrics;
}

describe('Ephemeral trust root worker benchmark and regression suite', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
  });

  afterEach(() => {
    vi.useRealTimers();
    cleanupAll();
    window.localStorage.clear();
  });

  it('drops total spawns from 60 to 9 and peak concurrent workers from 20 to <=2 across 5 profile review cycles (8 profiles) and a 20-keystroke burst', async () => {
    // Pre-warm lazy TrustRootsView chunk before enabling fake timers
    await import('./TrustRootsView');
    vi.useFakeTimers();

    // 1) Baseline (before): 5 cycles * 8 profiles + 20 rapid keystrokes = 60 spawns, peak concurrency 20
    const before = await runBaselineUnthrottledWorkload(8, 5, 20);
    expect(before.totalSpawns).toBe(60);
    expect(before.peakConcurrentWorkers).toBe(20);
    expect(before.activeWorkers).toBe(0);

    // 2) After (current App + TrustRootSelector + managed cache/queue): 6 custom + 2 built-in = 8 profiles
    const customProfiles = buildCustomProfiles(6);
    const storage = createMemoryStorage({
      [TRUST_ROOT_STORAGE_KEY]: JSON.stringify({
        version: 1,
        activeProfileId: DEFAULT_PRESET_ID,
        customProfiles,
      }),
    });

    const { api, metrics: after } = createTrackedEphemeralVerifyApi(40);
    mocks.loadVerify.mockResolvedValue(api);

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <TrustRootProvider storage={storage}>
            <App />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    // Wait for wasm ready
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    // Switch to Trust Roots tab to display TrustRootSelector inside TrustRootsView
    const trustRootsTab = container.querySelector<HTMLElement>(
      `[data-testid="${TRUST_ROOTS_VIEW_TEST_IDS.tab}"]`,
    );
    expect(trustRootsTab).not.toBeNull();
    click(trustRootsTab as HTMLElement);
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    const select = container.querySelector<HTMLSelectElement>(
      '[data-testid="trust-root-profile-select"]',
    );
    expect(select).not.toBeNull();

    const allProfileIds = [
      DEFAULT_PRESET_ID,
      DEV_LOCAL_PRESET_ID,
      ...customProfiles.map((p) => p.id),
    ];

    // 5 full cycles through all 8 profiles
    for (let cycle = 0; cycle < 5; cycle++) {
      for (const profileId of allProfileIds) {
        selectOption(select as HTMLSelectElement, profileId);
        await act(async () => {
          vi.advanceTimersByTime(TRUST_ROOT_VALIDATION_DEBOUNCE_MS + 40);
          await Promise.resolve();
        });
      }
    }

    // After 5 cycles through 8 profiles: only 8 spawns total (all cached after cycle #1)
    expect(after.totalSpawns).toBe(8);
    expect(after.peakConcurrentWorkers).toBeLessThanOrEqual(MAX_CONCURRENT_TRUST_ROOT_VALIDATIONS);

    // Open manual JSON editor and deliver a 20-keystroke burst (10ms between keystrokes)
    const manualToggle = container.querySelector<HTMLElement>(
      '[data-testid="trust-root-manual-toggle"]',
    );
    expect(manualToggle).not.toBeNull();
    click(manualToggle as HTMLElement);

    const jsonInput = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="trust-root-textarea"]',
    );
    expect(jsonInput).not.toBeNull();

    for (let k = 1; k <= 20; k++) {
      setTextareaValue(jsonInput as HTMLTextAreaElement, `["${'c'.repeat(k)}"]`);
      await act(async () => {
        vi.advanceTimersByTime(10);
      });
    }

    // Still 8 spawns while typing burst is within debounce window
    expect(after.totalSpawns).toBe(8);

    // Pause 250ms + 40ms worker latency -> exactly 1 debounced edit worker spawns and finishes
    await act(async () => {
      vi.advanceTimersByTime(TRUST_ROOT_VALIDATION_DEBOUNCE_MS);
      await Promise.resolve();
    });
    expect(after.totalSpawns).toBe(9);

    await act(async () => {
      vi.advanceTimersByTime(40);
      await Promise.resolve();
    });

    // Final before-vs-after assertions
    expect(after.totalSpawns).toBe(9);
    expect(after.peakConcurrentWorkers).toBeLessThanOrEqual(MAX_CONCURRENT_TRUST_ROOT_VALIDATIONS);
    expect(after.activeWorkers).toBe(0);
    expect(after.terminatedWorkers).toBe(after.totalSpawns);

    // Regression checks: significant reduction over unthrottled baseline
    expect(after.totalSpawns).toBeLessThan(before.totalSpawns);
    expect(after.peakConcurrentWorkers).toBeLessThan(before.peakConcurrentWorkers);
  });

  it('regression: aborting an in-flight editor validation immediately terminates the ephemeral worker with zero orphans', async () => {
    await import('./TrustRootsView');
    vi.useFakeTimers();

    const { api, metrics } = createTrackedEphemeralVerifyApi(500);
    mocks.loadVerify.mockResolvedValue(api);

    const storage = createMemoryStorage();
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <LiveAnnouncerProvider>
          <TrustRootProvider storage={storage}>
            <App />
          </TrustRootProvider>
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    click(
      container.querySelector(`[data-testid="${TRUST_ROOTS_VIEW_TEST_IDS.tab}"]`) as HTMLElement,
    );
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    // Drain initial active profile validation
    await act(async () => {
      vi.advanceTimersByTime(TRUST_ROOT_VALIDATION_DEBOUNCE_MS + 600);
      await Promise.resolve();
    });

    const spawnsBeforeEdit = metrics.totalSpawns;
    click(container.querySelector('[data-testid="trust-root-manual-toggle"]') as HTMLElement);
    const jsonInput = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="trust-root-textarea"]',
    );
    expect(jsonInput).not.toBeNull();

    // Type input A and wait 250ms so worker starts (in-flight for 500ms)
    setTextareaValue(jsonInput as HTMLTextAreaElement, '["in-flight-a"]');
    await act(async () => {
      vi.advanceTimersByTime(TRUST_ROOT_VALIDATION_DEBOUNCE_MS);
      await Promise.resolve();
    });
    expect(metrics.totalSpawns).toBe(spawnsBeforeEdit + 1);
    expect(metrics.activeWorkers).toBe(1);

    // Type input B while input A's worker is still running -> must immediately abort & terminate worker A
    setTextareaValue(jsonInput as HTMLTextAreaElement, `["${'d'.repeat(64)}"]`);
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(metrics.abortedWorkers).toBe(1);
    expect(metrics.activeWorkers).toBe(0);

    // No error banner flashed from AbortError
    expect(container.querySelector('[data-testid="trust-root-validation-error"]')).toBeNull();

    // Advance 250ms so worker B starts
    await act(async () => {
      vi.advanceTimersByTime(TRUST_ROOT_VALIDATION_DEBOUNCE_MS);
      await Promise.resolve();
    });
    expect(metrics.activeWorkers).toBe(1);

    // Unmount TrustRootsView/TrustRootSelector while worker B is in-flight -> must immediately abort
    cleanupAll();
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(metrics.abortedWorkers).toBe(2);
    expect(metrics.activeWorkers).toBe(0);
    expect(metrics.terminatedWorkers).toBe(metrics.totalSpawns);
  });

  it('regression: enforces strict FIFO order with max concurrency 2 across 8 uncached profiles and 0 spawns on cache hits', async () => {
    let activeCalls = 0;
    let peakActiveCalls = 0;
    const dispatchedOrder: string[] = [];
    const resolvers: Array<() => void> = [];

    const api: VerifyApi = {
      verifyAttestation: vi.fn(),
      verifyOvbBundle: vi.fn(),
      tamperOvbReceiptByte: vi.fn(),
      validateTrustRoot: vi.fn((trustRootJson: string) => {
        activeCalls += 1;
        peakActiveCalls = Math.max(peakActiveCalls, activeCalls);
        dispatchedOrder.push(trustRootJson);
        return new Promise<TrustRootValidation>((resolve) => {
          resolvers.push(() => {
            activeCalls -= 1;
            resolve({
              ok: true,
              keyCount: 1,
              fingerprints: [trustRootJson.slice(2, 10)],
              error: null,
            });
          });
        });
      }),
      dispose: vi.fn(),
    };

    const customProfiles = buildCustomProfiles(8);
    const jsons = customProfiles.map((p) => p.trustRootJson);

    // Dispatch all 8 simultaneously (plus duplicate callers for the first 2)
    const pending = [
      ...jsons.map((json) => validateTrustRootManaged(api, json)),
      validateTrustRootManaged(api, jsons[0] as string),
      validateTrustRootManaged(api, jsons[1] as string),
    ];

    // Only 2 workers start immediately
    expect(activeCalls).toBe(2);
    expect(peakActiveCalls).toBe(2);
    expect(dispatchedOrder).toHaveLength(2);

    // Drain all 8 one by one
    while (resolvers.length > 0) {
      const next = resolvers.shift();
      await act(async () => {
        next?.();
        await Promise.resolve();
        await Promise.resolve();
      });
      expect(activeCalls).toBeLessThanOrEqual(2);
    }

    const results = await Promise.all(pending);
    expect(results).toHaveLength(10);
    expect(dispatchedOrder).toEqual(jsons);
    expect(peakActiveCalls).toBe(2);
    expect(activeCalls).toBe(0);

    // Re-validating all 8 profiles twice -> 0 additional calls (cache hits)
    for (let repeat = 0; repeat < 2; repeat++) {
      await Promise.all(jsons.map((json) => validateTrustRootManaged(api, json)));
    }
    expect(dispatchedOrder).toHaveLength(8);
  });
});
