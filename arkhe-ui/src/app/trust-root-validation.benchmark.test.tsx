import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { App } from './App';
import { TrustRootProvider } from './TrustRootProvider';
import { DEFAULT_PRESET_ID, DEV_LOCAL_PRESET_ID, TRUST_ROOT_STORAGE_KEY } from './trust-root-store';
import type {
  TrustRootValidation,
  VerifyWorkerRequest,
  VerifyWorkerResponse,
} from './verify-protocol';

type MessageListener = (event: MessageEvent<VerifyWorkerResponse>) => void;
type ErrorListener = (event: ErrorEvent) => void;
type MessageErrorListener = (event: MessageEvent) => void;

function simulateTrustRootParse(trustRootJson: string): TrustRootValidation {
  try {
    const parsed: unknown = JSON.parse(trustRootJson);
    if (!Array.isArray(parsed)) {
      return { ok: false, keyCount: 0, fingerprints: [], error: 'expected JSON array' };
    }
    const fingerprints: string[] = [];
    for (const item of parsed) {
      if (typeof item !== 'string' || !/^([0-9a-fA-F]{64}|[0-9a-fA-F]{3904})$/.test(item)) {
        return { ok: false, keyCount: 0, fingerprints: [], error: 'invalid hex key' };
      }
      fingerprints.push(`${item.slice(0, 4)}…${item.slice(-4)}`);
    }
    return { ok: true, keyCount: fingerprints.length, fingerprints, error: null };
  } catch {
    return { ok: false, keyCount: 0, fingerprints: [], error: 'malformed JSON' };
  }
}

class InstrumentedMockWorker {
  static spawnCount = 0;
  static wasmInitCount = 0;
  static validateMessageCount = 0;
  static instances: InstrumentedMockWorker[] = [];

  terminated = false;
  private messageListeners = new Set<MessageListener>();
  private errorListeners = new Set<ErrorListener>();
  private messageErrorListeners = new Set<MessageErrorListener>();

  static reset(): void {
    InstrumentedMockWorker.spawnCount = 0;
    InstrumentedMockWorker.wasmInitCount = 0;
    InstrumentedMockWorker.validateMessageCount = 0;
    InstrumentedMockWorker.instances = [];
  }

  constructor(_url?: URL | string, _options?: WorkerOptions) {
    InstrumentedMockWorker.spawnCount += 1;
    InstrumentedMockWorker.instances.push(this);
  }

  postMessage(message: VerifyWorkerRequest): void {
    if (this.terminated) return;
    if (message.type === 'init') {
      InstrumentedMockWorker.wasmInitCount += 1;
      queueMicrotask(() => {
        if (!this.terminated) {
          this.emitMessage({ type: 'ready' });
        }
      });
      return;
    }
    if (message.type === 'validate-trust-root') {
      InstrumentedMockWorker.validateMessageCount += 1;
      const validation = simulateTrustRootParse(message.trustRootJson);
      queueMicrotask(() => {
        if (!this.terminated) {
          this.emitMessage({
            type: 'trust-root-result',
            id: message.id,
            validation,
          });
        }
      });
      return;
    }
    if (message.type === 'verify-ovb') {
      queueMicrotask(() => {
        if (!this.terminated) {
          this.emitMessage({
            type: 'ovb-result',
            id: message.id,
            report: {
              ok: true,
              verdictKind: 'verified',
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
            },
          });
        }
      });
    }
  }

  terminate(): void {
    this.terminated = true;
  }

  addEventListener(type: string, listener: EventListenerOrEventListenerObject): void {
    if (type === 'message') this.messageListeners.add(listener as MessageListener);
    if (type === 'error') this.errorListeners.add(listener as ErrorListener);
    if (type === 'messageerror') this.messageErrorListeners.add(listener as MessageErrorListener);
  }

  removeEventListener(type: string, listener: EventListenerOrEventListenerObject): void {
    if (type === 'message') this.messageListeners.delete(listener as MessageListener);
    if (type === 'error') this.errorListeners.delete(listener as ErrorListener);
    if (type === 'messageerror') {
      this.messageErrorListeners.delete(listener as MessageErrorListener);
    }
  }

  private emitMessage(data: VerifyWorkerResponse): void {
    const event = { data } as MessageEvent<VerifyWorkerResponse>;
    for (const listener of [...this.messageListeners]) {
      listener(event);
    }
  }
}

function createMemoryStorage(initial: Record<string, string> = {}): Storage {
  const map = new Map<string, string>(Object.entries(initial));
  return {
    get length() {
      return map.size;
    },
    clear: () => map.clear(),
    getItem: (key: string) => map.get(key) ?? null,
    key: (index: number) => Array.from(map.keys())[index] ?? null,
    removeItem: (key: string) => {
      map.delete(key);
    },
    setItem: (key: string, value: string) => {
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

function selectOption(el: HTMLSelectElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set;
  act(() => {
    setter?.call(el, value);
    el.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

async function flushMicrotasks(turns = 8): Promise<void> {
  await act(async () => {
    for (let i = 0; i < turns; i++) {
      await Promise.resolve();
    }
  });
}

describe('Trust root validation benchmark and regression guard (20-keystroke burst + 5 cycles across 8 profiles)', () => {
  beforeEach(() => {
    InstrumentedMockWorker.reset();
    vi.stubGlobal('Worker', InstrumentedMockWorker);
    window.localStorage.clear();
  });

  afterEach(() => {
    vi.useRealTimers();
    cleanupAll();
    vi.unstubAllGlobals();
    window.localStorage.clear();
  });

  it('drops trust-root worker spawns from 60 (baseline) to 1 and guards debounce, caching, and worker reuse', async () => {
    // 1. Baseline model (before optimization: 1 ephemeral worker per profile switch + 1 per keystroke)
    const CYCLES = 5;
    const BUILTIN_PROFILES = 2;
    const CUSTOM_PROFILES = 6;
    const TOTAL_PROFILES = BUILTIN_PROFILES + CUSTOM_PROFILES; // 8 profiles
    const KEYSTROKE_BURST = 20;

    const baselineStart = process.hrtime.bigint();
    for (let cycleIdx = 0; cycleIdx < CYCLES; cycleIdx++) {
      for (let p = 0; p < TOTAL_PROFILES; p++) {
        const w = new InstrumentedMockWorker();
        w.postMessage({ type: 'init' });
        w.postMessage({
          type: 'validate-trust-root',
          id: p + 1,
          trustRootJson: JSON.stringify([String((p % 9) + 1).repeat(64)]),
        });
        w.terminate();
      }
    }
    for (let k = 1; k <= KEYSTROKE_BURST; k++) {
      const w = new InstrumentedMockWorker();
      w.postMessage({ type: 'init' });
      w.postMessage({
        type: 'validate-trust-root',
        id: k,
        trustRootJson: `["${'a'.repeat(k)}"]`,
      });
      w.terminate();
    }
    const baselineRuntimeMs = Number(process.hrtime.bigint() - baselineStart) / 1e6;
    const baselineMetrics = {
      workerSpawns: InstrumentedMockWorker.spawnCount,
      wasmInits: InstrumentedMockWorker.wasmInitCount,
      validateMessages: InstrumentedMockWorker.validateMessageCount,
      runtimeMs: Number(baselineRuntimeMs.toFixed(3)),
    };

    expect(baselineMetrics.workerSpawns).toBe(KEYSTROKE_BURST + CYCLES * TOTAL_PROFILES);
    expect(baselineMetrics.workerSpawns).toBe(60);
    expect(baselineMetrics.wasmInits).toBe(60);

    // 2. Optimized real App + TrustRootSelector + createEphemeralVerifyApi flow
    await import('./TrustRootsView');
    InstrumentedMockWorker.reset();
    vi.useFakeTimers({
      toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'],
    });

    const customProfiles = Array.from({ length: CUSTOM_PROFILES }, (_, idx) => ({
      id: `custom-bench-${idx + 1}`,
      name: `Perfil Bench ${idx + 1}`,
      description: '',
      trustRootJson: JSON.stringify([String(idx + 1).repeat(64)]),
      builtIn: false as const,
      createdAt: '2026-01-01T00:00:00.000Z',
      updatedAt: '2026-01-01T00:00:00.000Z',
    }));

    const storage = createMemoryStorage({
      [TRUST_ROOT_STORAGE_KEY]: JSON.stringify({
        version: 1,
        activeProfileId: DEFAULT_PRESET_ID,
        customProfiles,
      }),
    });

    const { container } = render(
      <LocaleProvider>
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <TrustRootProvider storage={storage}>
              <App />
            </TrustRootProvider>
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    // Let initial loadVerify({ mode: 'ephemeral' }) and auto-verify of demo.ovb finish
    await flushMicrotasks(12);

    // Reset counters right before measuring trust-root selector profile cycles + 20-keystroke burst
    InstrumentedMockWorker.reset();
    const optimizedStart = process.hrtime.bigint();

    // Switch to Trust Roots tab where TrustRootSelector is always expanded
    const trustRootsTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="nav-tab-trust-roots"]',
    );
    expect(trustRootsTab).not.toBeNull();
    click(trustRootsTab as HTMLElement);
    await flushMicrotasks(12);

    const profileSelect = container.querySelector<HTMLSelectElement>(
      '[data-testid="trust-root-profile-select"]',
    );
    expect(profileSelect).not.toBeNull();

    const allProfileIds = [
      DEFAULT_PRESET_ID,
      DEV_LOCAL_PRESET_ID,
      ...customProfiles.map((p) => p.id),
    ];

    // 5 full cycles across all 8 profiles (2 built-in + 6 custom)
    for (let cycleIdx = 0; cycleIdx < CYCLES; cycleIdx++) {
      for (const profileId of allProfileIds) {
        selectOption(profileSelect as HTMLSelectElement, profileId);
        act(() => {
          vi.advanceTimersByTime(260);
        });
        await flushMicrotasks(8);
      }
    }

    // Open manual JSON editor and perform a 20-keystroke rapid burst (20 ms apart < 250 ms debounce)
    const manualToggle = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-manual-toggle"]',
    );
    expect(manualToggle).not.toBeNull();
    click(manualToggle as HTMLElement);

    const jsonTextarea = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="trust-root-textarea"]',
    );
    expect(jsonTextarea).not.toBeNull();

    for (let k = 1; k <= KEYSTROKE_BURST; k++) {
      const value = k === KEYSTROKE_BURST ? JSON.stringify(['f'.repeat(64)]) : `["${'f'.repeat(k)}`;
      setTextareaValue(jsonTextarea as HTMLTextAreaElement, value);
      act(() => {
        vi.advanceTimersByTime(20);
      });
    }

    // Pause > 250 ms so the single debounced editor validation executes
    act(() => {
      vi.advanceTimersByTime(260);
    });
    await flushMicrotasks(12);

    const optimizedRuntimeMs = Number(process.hrtime.bigint() - optimizedStart) / 1e6;
    const optimizedMetrics = {
      workerSpawns: InstrumentedMockWorker.spawnCount,
      wasmInits: InstrumentedMockWorker.wasmInitCount,
      validateMessages: InstrumentedMockWorker.validateMessageCount,
      runtimeMs: Number(optimizedRuntimeMs.toFixed(3)),
    };

    // Record benchmark summary for visibility in Vitest logs
    console.info(
      '[trust-root-validation-benchmark]',
      JSON.stringify({ baseline: baselineMetrics, optimized: optimizedMetrics }),
    );

    // Regression assertions:
    // 1. Worker reuse: exactly 1 worker spawned and 1 WASM init (down from 60 -> 1)
    expect(optimizedMetrics.workerSpawns).toBe(1);
    expect(optimizedMetrics.wasmInits).toBe(1);
    // 2. Caching + debouncing: 8 profile validations (once across 5 cycles) + 1 final debounced editor validation = 9
    expect(optimizedMetrics.validateMessages).toBe(TOTAL_PROFILES + 1);
  });
});
