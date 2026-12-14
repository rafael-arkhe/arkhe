import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { VerifyWorkerRequest, VerifyWorkerResponse } from './verify-protocol';

type MessageListener = (event: MessageEvent<VerifyWorkerResponse>) => void;
type ErrorListener = (event: ErrorEvent) => void;
type MessageErrorListener = (event: MessageEvent) => void;

class MockWorker {
  static instances: MockWorker[] = [];
  static onConstruct: ((instance: MockWorker) => void) | null = null;

  readonly url: URL | string;
  readonly options: WorkerOptions | undefined;
  readonly posted: VerifyWorkerRequest[] = [];
  terminated = false;

  private messageListeners = new Set<MessageListener>();
  private errorListeners = new Set<ErrorListener>();
  private messageErrorListeners = new Set<MessageErrorListener>();

  constructor(url: URL | string, options?: WorkerOptions) {
    this.url = url;
    this.options = options;
    MockWorker.instances.push(this);
    MockWorker.onConstruct?.(this);
  }

  postMessage(message: VerifyWorkerRequest): void {
    this.posted.push(message);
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
    if (type === 'messageerror')
      this.messageErrorListeners.delete(listener as MessageErrorListener);
  }

  emitMessage(data: VerifyWorkerResponse): void {
    const event = { data } as MessageEvent<VerifyWorkerResponse>;
    for (const listener of [...this.messageListeners]) {
      listener(event);
    }
  }

  emitError(message: string): void {
    const event = { message } as ErrorEvent;
    for (const listener of [...this.errorListeners]) {
      listener(event);
    }
  }
}

describe('loadVerify memoization and worker lifecycle', () => {
  beforeEach(() => {
    vi.resetModules();
    MockWorker.instances = [];
    MockWorker.onConstruct = null;
    vi.stubGlobal('Worker', MockWorker);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('spawns one module worker for concurrent callers and shares the same Promise', async () => {
    const { loadVerify } = await import('./verify-adapter');

    const first = loadVerify();
    const second = loadVerify();
    const third = loadVerify();

    expect(first).toBe(second);
    expect(second).toBe(third);
    expect(MockWorker.instances).toHaveLength(1);

    const worker = MockWorker.instances[0];
    expect(worker.options).toEqual({ type: 'module' });
    expect(worker.posted).toEqual([{ type: 'init' }]);

    worker.emitMessage({ type: 'ready' });
    const [api1, api2, api3] = await Promise.all([first, second, third]);
    expect(api1).toBe(api2);
    expect(api2).toBe(api3);

    const verifyPromise = api1.verifyAttestation('{}', '[]');
    expect(worker.posted[1]).toEqual({
      type: 'verify',
      id: 1,
      attestationJson: '{}',
      trustRootJson: '[]',
    });

    worker.emitMessage({
      type: 'result',
      id: 1,
      report: {
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        consistency: null,
        set: null,
        error: null,
      },
    });

    await expect(verifyPromise).resolves.toEqual({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      consistency: null,
      set: null,
      error: null,
    });
  });

  it('reuses the cached Promise on subsequent calls after resolution and resets on dispose()', async () => {
    const { loadVerify } = await import('./verify-adapter');

    const first = loadVerify();
    const firstWorker = MockWorker.instances[0];
    firstWorker.emitMessage({ type: 'ready' });
    const api1 = await first;

    const second = loadVerify();
    const api2 = await second;
    expect(second).toBe(first);
    expect(api2).toBe(api1);
    expect(MockWorker.instances).toHaveLength(1);

    api1.dispose();
    expect(firstWorker.terminated).toBe(true);

    const third = loadVerify();
    expect(third).not.toBe(first);
    expect(MockWorker.instances).toHaveLength(2);
    MockWorker.instances[1].emitMessage({ type: 'ready' });
    const api3 = await third;
    expect(api3).not.toBe(api1);
  });

  it('resets the cached Promise when worker init fails so later calls can retry', async () => {
    const { loadVerify } = await import('./verify-adapter');

    const failedPromise = loadVerify();
    const firstWorker = MockWorker.instances[0];
    firstWorker.emitMessage({ type: 'init-error', message: 'network error fetching wasm' });

    await expect(failedPromise).rejects.toThrow('network error fetching wasm');
    expect(firstWorker.terminated).toBe(true);

    const retryPromise = loadVerify();
    expect(retryPromise).not.toBe(failedPromise);
    expect(MockWorker.instances).toHaveLength(2);

    MockWorker.instances[1].emitMessage({ type: 'ready' });
    const api = await retryPromise;
    expect(api).toBeDefined();
  });

  it('resets the cached Promise if Worker constructor throws synchronously', async () => {
    let attempts = 0;
    MockWorker.onConstruct = () => {
      attempts += 1;
      if (attempts === 1) {
        throw new Error('sync worker construction failure');
      }
    };

    const { loadVerify } = await import('./verify-adapter');

    await expect(loadVerify()).rejects.toThrow('sync worker construction failure');

    const retryPromise = loadVerify();
    MockWorker.instances[1].emitMessage({ type: 'ready' });
    const api = await retryPromise;
    expect(api).toBeDefined();
  });

  it('rejects with a clear error when Worker is unavailable in the environment', async () => {
    vi.stubGlobal('Worker', undefined);
    const { loadVerify } = await import('./verify-adapter');

    await expect(loadVerify()).rejects.toThrow(/Web Workers/i);
  });

  it('ephemeral mode validates support once without spawning a background worker and terminates each per-call worker in finally', async () => {
    const { loadVerify } = await import('./verify-adapter');

    const api = await loadVerify({ mode: 'ephemeral', defaultTimeoutMs: 5_000 });
    expect(MockWorker.instances).toHaveLength(0);

    // 1. Successful verification spawns one worker and terminates it on settlement
    const verifyPromise = api.verifyOvbBundle(new Uint8Array([1, 2, 3]), '["k1"]');
    expect(MockWorker.instances).toHaveLength(1);
    const worker1 = MockWorker.instances[0];
    expect(worker1.terminated).toBe(false);

    worker1.emitMessage({ type: 'ready' });
    const req1 = worker1.posted[1];
    expect(req1?.type).toBe('verify-ovb');
    worker1.emitMessage({
      type: 'ovb-result',
      id: req1 && 'id' in req1 ? req1.id : 1,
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
          bundleId: 'abc',
          algorithm: 'ML-DSA-65 / BLAKE3',
          mmrRoot: 'def',
          computedMmrRoot: 'def',
          wasmDigest: null,
          policyDigest: null,
          receiptCount: 1,
          archiveBytes: 3,
        },
        receipts: [],
        error: null,
      },
    });
    const report = await verifyPromise;
    expect(report.ok).toBe(true);
    expect(worker1.terminated).toBe(true);

    // 2. Worker crash terminates immediately and never poisons subsequent calls
    const crashPromise = api.tamperOvbReceiptByte(new Uint8Array([4, 5]), 0);
    expect(MockWorker.instances).toHaveLength(2);
    const worker2 = MockWorker.instances[1];
    worker2.emitError('RuntimeError: unreachable');
    await expect(crashPromise).rejects.toThrow(/\[ERR_WORKER_CRASH\]/);
    expect(worker2.terminated).toBe(true);

    // 3. Subsequent call spawns a fresh worker and succeeds
    const tamperPromise = api.tamperOvbReceiptByte(new Uint8Array([4, 5]), 0);
    expect(MockWorker.instances).toHaveLength(3);
    const worker3 = MockWorker.instances[2];
    worker3.emitMessage({ type: 'ready' });
    const req3 = worker3.posted[1];
    worker3.emitMessage({
      type: 'tamper-result',
      id: req3 && 'id' in req3 ? req3.id : 3,
      bundleBytes: new Uint8Array([9, 9]),
    });
    await expect(tamperPromise).resolves.toEqual(new Uint8Array([9, 9]));
    expect(worker3.terminated).toBe(true);

    // 4. Timeout terminates hung worker immediately
    vi.useFakeTimers();
    try {
      const timeoutPromise = api.verifyOvbBundle(new Uint8Array([1]), undefined, { timeoutMs: 50 });
      const worker4 = MockWorker.instances[3];
      expect(worker4.terminated).toBe(false);
      vi.advanceTimersByTime(60);
      await expect(timeoutPromise).rejects.toThrow(/\[ERR_WORKER_TIMEOUT\]/);
      expect(worker4.terminated).toBe(true);
    } finally {
      vi.useRealTimers();
    }

    // 5. AbortSignal terminates worker immediately
    const controller = new AbortController();
    const cancelPromise = api.verifyOvbBundle(new Uint8Array([1]), undefined, {
      signal: controller.signal,
    });
    const worker5 = MockWorker.instances[4];
    expect(worker5.terminated).toBe(false);
    controller.abort();
    await expect(cancelPromise).rejects.toThrow(/\[ERR_WORKER_ABORTED\]/);
    expect(worker5.terminated).toBe(true);

    // Every single spawned worker has been terminated (zero orphans)
    expect(MockWorker.instances.every((w) => w.terminated)).toBe(true);
  });

  it('ephemeral mode rejects when WebAssembly is unavailable', async () => {
    vi.stubGlobal('WebAssembly', undefined);
    const { loadVerify } = await import('./verify-adapter');

    await expect(loadVerify({ mode: 'ephemeral' })).rejects.toThrow(/WebAssembly/i);
  });

  it('default loadVerify() returns a single supervised persistent worker with onLifecycleChange and restart()', async () => {
    const { loadVerify } = await import('./verify-adapter');

    const first = loadVerify();
    const worker1 = MockWorker.instances[0];
    expect(MockWorker.instances).toHaveLength(1);
    worker1.emitMessage({ type: 'ready' });
    const api = await first;

    expect(typeof api.onLifecycleChange).toBe('function');
    expect(typeof api.restart).toBe('function');

    const events: string[] = [];
    const unsub = api.onLifecycleChange?.((ev) => events.push(ev.kind));

    // Reuses the same single persistent worker across multiple calls
    const p1 = api.validateTrustRoot('[]');
    const p2 = api.validateTrustRoot('[]');
    expect(MockWorker.instances).toHaveLength(1);
    const req1 = worker1.posted[1];
    const req2 = worker1.posted[2];
    worker1.emitMessage({
      type: 'trust-root-result',
      id: req1 && 'id' in req1 ? req1.id : 1,
      validation: { ok: true, keyCount: 0, fingerprints: [], error: null },
    });
    worker1.emitMessage({
      type: 'trust-root-result',
      id: req2 && 'id' in req2 ? req2.id : 2,
      validation: { ok: true, keyCount: 0, fingerprints: [], error: null },
    });
    await Promise.all([p1, p2]);

    // Manual restart terminates old worker and spawns a fresh one
    const restartPromise = api.restart?.();
    expect(worker1.terminated).toBe(true);
    expect(MockWorker.instances).toHaveLength(2);
    const worker2 = MockWorker.instances[1];
    worker2.emitMessage({ type: 'ready' });
    await restartPromise;
    expect(events).toContain('ready');

    unsub?.();
    api.dispose();
  });
});
