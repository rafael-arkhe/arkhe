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
        suite: 'v1-classic',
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
      suite: 'v1-classic',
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
});
