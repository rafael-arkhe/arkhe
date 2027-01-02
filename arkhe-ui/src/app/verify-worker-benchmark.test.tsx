import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { DEFAULT_PRESET_ID, TRUST_ROOT_STORAGE_KEY } from './trust-root-store';
import type { VerifyWorkerRequest, VerifyWorkerResponse } from './verify-protocol';

type MessageListener = (event: MessageEvent<VerifyWorkerResponse>) => void;
type ErrorListener = (event: ErrorEvent) => void;

class BenchmarkWorker {
  static instances: BenchmarkWorker[] = [];
  static validateRequests = 0;

  readonly posted: VerifyWorkerRequest[] = [];
  terminated = false;

  private messageListeners = new Set<MessageListener>();
  private errorListeners = new Set<ErrorListener>();

  constructor(_url: URL | string, _options?: WorkerOptions) {
    BenchmarkWorker.instances.push(this);
  }

  postMessage(message: VerifyWorkerRequest): void {
    this.posted.push(message);
    queueMicrotask(() => {
      if (this.terminated) return;
      if (message.type === 'init') {
        this.emitMessage({ type: 'ready' });
        return;
      }
      if (message.type === 'validate-trust-root') {
        BenchmarkWorker.validateRequests += 1;
        this.emitMessage({
          type: 'trust-root-result',
          id: message.id,
          validation: {
            ok: true,
            keyCount: 1,
            fingerprints: ['aaaa…aaaa'],
            error: null,
          },
        });
        return;
      }
      if (message.type === 'verify-ovb') {
        this.emitMessage({
          type: 'ovb-result',
          id: message.id,
          report: {
            ok: true,
            verdictKind: 'verified',
            passedPhases: 10,
            totalPhases: 10,
            passedChecks: 44,
            totalChecks: 44,
            phases: [],
            metadata: {
              formatVersion: 2,
              bundleId: 'bench-bundle',
              algorithm: 'ML-DSA-65 / BLAKE3',
              mmrRoot: 'abcd',
              computedMmrRoot: 'abcd',
              wasmDigest: null,
              policyDigest: null,
              receiptCount: 12,
              archiveBytes: 1024,
            },
            receipts: [],
            error: null,
          },
        });
      }
    });
  }

  terminate(): void {
    this.terminated = true;
  }

  addEventListener(type: string, listener: EventListenerOrEventListenerObject): void {
    if (type === 'message') this.messageListeners.add(listener as MessageListener);
    if (type === 'error') this.errorListeners.add(listener as ErrorListener);
  }

  removeEventListener(type: string, listener: EventListenerOrEventListenerObject): void {
    if (type === 'message') this.messageListeners.delete(listener as MessageListener);
    if (type === 'error') this.errorListeners.delete(listener as ErrorListener);
  }

  private emitMessage(data: VerifyWorkerResponse): void {
    const event = { data } as MessageEvent<VerifyWorkerResponse>;
    for (const listener of [...this.messageListeners]) {
      listener(event);
    }
  }
}

function createMemoryStorage(initial: Record<string, string> = {}): Storage {
  const data = new Map<string, string>(Object.entries(initial));
  return {
    get length() {
      return data.size;
    },
    clear: () => {
      data.clear();
    },
    getItem: (key: string) => data.get(key) ?? null,
    key: (index: number) => Array.from(data.keys())[index] ?? null,
    removeItem: (key: string) => {
      data.delete(key);
    },
    setItem: (key: string, value: string) => {
      data.set(key, value);
    },
  };
}

function makeSixCustomProfilesPayload(): string {
  const customProfiles = Array.from({ length: 6 }, (_, idx) => {
    const hexChar = (idx + 1).toString(16);
    return {
      id: `custom-bench-${idx + 1}`,
      name: `Benchmark Profile ${idx + 1}`,
      description: `Custom benchmark trust root ${idx + 1}`,
      trustRootJson: `["${hexChar.repeat(64)}"]`,
      createdAt: '2026-01-01T00:00:00.000Z',
    };
  });
  return JSON.stringify({
    version: 1,
    activeProfileId: DEFAULT_PRESET_ID,
    customProfiles,
  });
}

async function flushMicrotasks(rounds = 8): Promise<void> {
  await act(async () => {
    for (let i = 0; i < rounds; i += 1) {
      await Promise.resolve();
    }
  });
}

describe('Verify worker spawn benchmark (before vs after)', () => {
  beforeEach(() => {
    BenchmarkWorker.instances = [];
    BenchmarkWorker.validateRequests = 0;
    vi.stubGlobal('Worker', BenchmarkWorker);
  });

  afterEach(() => {
    cleanupAll();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('drops worker spawns from 60 (ephemeral unthrottled/uncached) to 1 (supervised + 250ms debounce + cached) across 20 keystrokes and 5 drawer opens with 6 custom profiles', async () => {
    const KEYSTROKE_BURST = 20;
    const DRAWER_OPENS = 5;
    const PRESET_COUNT = 2;
    const CUSTOM_PROFILE_COUNT = 6;
    const EXPECTED_BEFORE_SPAWNS =
      KEYSTROKE_BURST + DRAWER_OPENS * (PRESET_COUNT + CUSTOM_PROFILE_COUNT);
    expect(EXPECTED_BEFORE_SPAWNS).toBe(60);

    // -----------------------------------------------------------------------
    // BEFORE: Ephemeral per-call worker, unthrottled keystrokes, uncached opens
    // -----------------------------------------------------------------------
    for (let i = 0; i < KEYSTROKE_BURST; i += 1) {
      const worker = new BenchmarkWorker('verify-worker.js');
      worker.postMessage({ type: 'init' });
      worker.postMessage({
        type: 'validate-trust-root',
        id: i + 1,
        trustRootJson: `["${'a'.repeat(44 + i)}"]`,
      });
      worker.terminate();
    }

    const totalProfiles = PRESET_COUNT + CUSTOM_PROFILE_COUNT;
    for (let open = 0; open < DRAWER_OPENS; open += 1) {
      for (let p = 0; p < totalProfiles; p += 1) {
        const hexChar = ((p % 15) + 1).toString(16);
        const worker = new BenchmarkWorker('verify-worker.js');
        worker.postMessage({ type: 'init' });
        worker.postMessage({
          type: 'validate-trust-root',
          id: KEYSTROKE_BURST + open * totalProfiles + p + 1,
          trustRootJson: `["${hexChar.repeat(64)}"]`,
        });
        worker.terminate();
      }
    }

    const beforeSpawns = BenchmarkWorker.instances.length;
    expect(beforeSpawns).toBe(EXPECTED_BEFORE_SPAWNS);

    // -----------------------------------------------------------------------
    // AFTER: Persistent supervised worker + 250ms debounce + profile cache
    // -----------------------------------------------------------------------
    BenchmarkWorker.instances = [];
    BenchmarkWorker.validateRequests = 0;

    const [{ App }, { TrustRootProvider }, { loadDemoOvbBytes }] = await Promise.all([
      import('./App'),
      import('./TrustRootProvider'),
      import('./ovb-demo-fixture'),
      import('./TrustRootsView'),
      import('./verify-adapter'),
    ]);
    await loadDemoOvbBytes();
    vi.useFakeTimers({
      toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'],
    });
    const storage = createMemoryStorage({
      [TRUST_ROOT_STORAGE_KEY]: makeSixCustomProfilesPayload(),
    });

    const { container } = render(
      <TrustRootProvider storage={storage}>
        <App />
      </TrustRootProvider>,
    );

    // Wait for supervised worker init + initial demo.ovb auto-verify
    await flushMicrotasks(12);
    expect(BenchmarkWorker.instances).toHaveLength(1);
    expect(container.querySelector('[data-testid="ovb-overall-verdict"]')).not.toBeNull();

    // Open dedicated Trust Roots tab where TrustRootSelector is rendered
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
    const profileIds = Array.from(profileSelect?.options ?? []).map((opt) => opt.value);
    expect(profileIds).toHaveLength(PRESET_COUNT + CUSTOM_PROFILE_COUNT);

    const selectSetter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set;

    // 5 rounds cycling through all 8 profiles (2 presets + 6 custom)
    for (let round = 0; round < DRAWER_OPENS; round += 1) {
      for (const profileId of profileIds) {
        act(() => {
          selectSetter?.call(profileSelect, profileId);
          profileSelect?.dispatchEvent(new Event('change', { bubbles: true }));
        });
        await act(async () => {
          vi.advanceTimersByTime(250);
        });
        await flushMicrotasks(8);
      }
    }

    // Caching check: only 1 validation per unique profile (2 presets + 6 custom = 8), NOT 5 * 8 = 40
    const profileValidateCalls = BenchmarkWorker.validateRequests;
    expect(profileValidateCalls).toBe(PRESET_COUNT + CUSTOM_PROFILE_COUNT);

    // Open manual JSON editor and type a 20-keystroke burst (20ms apart)
    const manualToggle = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-manual-toggle"]',
    );
    expect(manualToggle).not.toBeNull();
    click(manualToggle as HTMLElement);

    const jsonTextarea = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="trust-root-textarea"]',
    );
    expect(jsonTextarea).not.toBeNull();
    const textareaSetter = Object.getOwnPropertyDescriptor(
      HTMLTextAreaElement.prototype,
      'value',
    )?.set;

    for (let i = 0; i < KEYSTROKE_BURST; i += 1) {
      act(() => {
        textareaSetter?.call(jsonTextarea, `["${'f'.repeat(45 + i)}"]`);
        jsonTextarea?.dispatchEvent(new Event('input', { bubbles: true }));
        jsonTextarea?.dispatchEvent(new Event('change', { bubbles: true }));
      });
      await act(async () => {
        vi.advanceTimersByTime(20);
      });
    }

    // Debounce check: zero live validation calls while typing within the 250ms window
    expect(BenchmarkWorker.validateRequests).toBe(profileValidateCalls);

    // Advance past 250ms debounce window -> exactly 1 live validation call
    await act(async () => {
      vi.advanceTimersByTime(250);
    });
    await flushMicrotasks(10);
    expect(BenchmarkWorker.validateRequests).toBe(profileValidateCalls + 1);

    // Persistent worker reuse check: total worker spawns across the entire session === 1
    const afterSpawns = BenchmarkWorker.instances.length;
    expect(afterSpawns).toBe(1);
    expect(beforeSpawns / afterSpawns).toBe(60);
  });
});
