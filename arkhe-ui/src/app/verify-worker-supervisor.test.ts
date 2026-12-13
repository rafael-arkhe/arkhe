import { describe, expect, it, vi } from 'vitest';

import {
  type OvbVerificationReport,
  VerifyWorkerError,
  type VerifyWorkerRequest,
  type VerifyWorkerResponse,
} from './verify-protocol';
import {
  createWorkerVerifyApi,
  type VerifyWorkerLifecycleEvent,
  type WorkerLike,
} from './verify-worker-supervisor';

type MessageListener = (event: MessageEvent<VerifyWorkerResponse>) => void;
type ErrorListener = (event: ErrorEvent) => void;
type MessageErrorListener = (event: MessageEvent) => void;

class FakeWorker implements WorkerLike {
  readonly posted: VerifyWorkerRequest[] = [];
  readonly postCalls: Array<{
    args: unknown[];
    message: VerifyWorkerRequest;
    transfer?: Transferable[];
  }> = [];
  terminated = false;

  private messageListeners = new Set<MessageListener>();
  private errorListeners = new Set<ErrorListener>();
  private messageErrorListeners = new Set<MessageErrorListener>();

  postMessage(...args: [VerifyWorkerRequest, Transferable[]?]): void {
    const [message, transfer] = args;
    this.posted.push(message);
    this.postCalls.push({ args, message, transfer });
  }

  terminate(): void {
    this.terminated = true;
  }

  addEventListener(type: string, listener: unknown): void {
    if (type === 'message') this.messageListeners.add(listener as MessageListener);
    if (type === 'error') this.errorListeners.add(listener as ErrorListener);
    if (type === 'messageerror') this.messageErrorListeners.add(listener as MessageErrorListener);
  }

  removeEventListener(type: string, listener: unknown): void {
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

  emitMessageError(): void {
    const event = {} as MessageEvent;
    for (const listener of [...this.messageErrorListeners]) {
      listener(event);
    }
  }
}

function makeOvbReport(): OvbVerificationReport {
  return {
    ok: true,
    verdictKind: 'verified',
    passedPhases: 10,
    totalPhases: 10,
    passedChecks: 45,
    totalChecks: 45,
    phases: [],
    metadata: {
      formatVersion: 2,
      bundleId: 'abcd1234',
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: 'ef012345',
      computedMmrRoot: 'ef012345',
      wasmDigest: '11223344',
      policyDigest: '55667788',
      receiptCount: 12,
      archiveBytes: 2048,
    },
    receipts: [],
    error: null,
  };
}

describe('createWorkerVerifyApi supervisor', () => {
  it('reuses the warm worker across consecutive normal verifications without respawning', async () => {
    const workers: FakeWorker[] = [];
    const initPromise = createWorkerVerifyApi(() => {
      const worker = new FakeWorker();
      workers.push(worker);
      return worker;
    });

    expect(workers).toHaveLength(1);
    workers[0].emitMessage({ type: 'ready' });
    const api = await initPromise;

    const first = api.verifyOvbBundle(new Uint8Array([1, 2, 3]));
    expect(workers[0].posted[1]).toMatchObject({ type: 'verify-ovb', id: 1 });
    workers[0].emitMessage({ type: 'ovb-result', id: 1, report: makeOvbReport() });
    await expect(first).resolves.toMatchObject({ ok: true });

    const second = api.verifyOvbBundle(new Uint8Array([4, 5, 6]));
    expect(workers[0].posted[2]).toMatchObject({ type: 'verify-ovb', id: 2 });
    workers[0].emitMessage({ type: 'ovb-result', id: 2, report: makeOvbReport() });
    await expect(second).resolves.toMatchObject({ ok: true });

    expect(workers).toHaveLength(1);
    expect(workers[0].terminated).toBe(false);
    api.dispose();
  });

  it('auto-restarts on worker error and messageerror, rejects active request with worker-crash, and lets the next verification succeed', async () => {
    const workers: FakeWorker[] = [];
    const events: VerifyWorkerLifecycleEvent[] = [];

    const initPromise = createWorkerVerifyApi(() => {
      const worker = new FakeWorker();
      workers.push(worker);
      return worker;
    });
    workers[0].emitMessage({ type: 'ready' });
    const api = await initPromise;
    api.onLifecycleChange?.((event) => events.push(event));

    // Crash #1 via `error`
    const req1 = api.verifyOvbBundle(new Uint8Array([1]));
    workers[0].emitError('SIGSEGV inside wasm');
    await expect(req1).rejects.toSatisfy(
      (err: unknown) =>
        err instanceof VerifyWorkerError &&
        err.code === 'worker-crash' &&
        err.message.includes('SIGSEGV inside wasm'),
    );
    expect(workers[0].terminated).toBe(true);
    expect(workers).toHaveLength(2);

    // Stale message from old worker is ignored
    workers[0].emitMessage({ type: 'ovb-result', id: 1, report: makeOvbReport() });

    // Replacement worker becomes ready
    workers[1].emitMessage({ type: 'ready' });
    expect(events).toEqual([
      { kind: 'recovering', reason: 'SIGSEGV inside wasm', attempt: 1, maxAttempts: 3 },
      { kind: 'ready' },
    ]);

    // Crash #2 via `messageerror`
    const req2 = api.verifyOvbBundle(new Uint8Array([2]));
    workers[1].emitMessageError();
    await expect(req2).rejects.toSatisfy(
      (err: unknown) => err instanceof VerifyWorkerError && err.code === 'worker-crash',
    );
    expect(workers[1].terminated).toBe(true);
    expect(workers).toHaveLength(3);

    // Queue next verification while worker #3 is still initializing
    const req3 = api.verifyOvbBundle(new Uint8Array([3]));
    workers[2].emitMessage({ type: 'ready' });
    await Promise.resolve();
    const postedReq3 = workers[2].posted.find((m) => m.type === 'verify-ovb');
    expect(postedReq3).toBeDefined();
    if (postedReq3 && postedReq3.type === 'verify-ovb') {
      workers[2].emitMessage({ type: 'ovb-result', id: postedReq3.id, report: makeOvbReport() });
    }
    await expect(req3).resolves.toMatchObject({ ok: true, passedPhases: 10 });
    api.dispose();
  });

  it('aborts active request on timeoutMs, terminates hung worker, ignores stale responses, and respawns cleanly', async () => {
    vi.useFakeTimers();
    try {
      const workers: FakeWorker[] = [];
      const initPromise = createWorkerVerifyApi(() => {
        const worker = new FakeWorker();
        workers.push(worker);
        return worker;
      });
      workers[0].emitMessage({ type: 'ready' });
      const api = await initPromise;

      const hungPromise = api.verifyOvbBundle(new Uint8Array([9]), undefined, { timeoutMs: 120 });
      const rejectionCheck = expect(hungPromise).rejects.toSatisfy(
        (err: unknown) =>
          err instanceof VerifyWorkerError &&
          err.code === 'worker-timeout' &&
          err.timeoutMs === 120,
      );

      await vi.advanceTimersByTimeAsync(120);
      await rejectionCheck;

      expect(workers[0].terminated).toBe(true);
      expect(workers).toHaveLength(2);

      // Late response from terminated worker must be ignored
      workers[0].emitMessage({ type: 'ovb-result', id: 1, report: makeOvbReport() });

      // Fresh worker works
      workers[1].emitMessage({ type: 'ready' });
      const next = api.verifyOvbBundle(new Uint8Array([10]));
      const posted = workers[1].posted.find((m) => m.type === 'verify-ovb');
      expect(posted).toBeDefined();
      if (posted && posted.type === 'verify-ovb') {
        workers[1].emitMessage({ type: 'ovb-result', id: posted.id, report: makeOvbReport() });
      }
      await expect(next).resolves.toMatchObject({ ok: true });
      api.dispose();
    } finally {
      vi.useRealTimers();
    }
  });

  it('aborts active request via AbortSignal immediately, terminates wedged worker, and preserves warm worker for pre-aborted signals', async () => {
    const workers: FakeWorker[] = [];
    const initPromise = createWorkerVerifyApi(() => {
      const worker = new FakeWorker();
      workers.push(worker);
      return worker;
    });
    workers[0].emitMessage({ type: 'ready' });
    const api = await initPromise;

    // Pre-aborted signal should NOT terminate the healthy warm worker
    const preAborted = new AbortController();
    preAborted.abort();
    await expect(
      api.verifyOvbBundle(new Uint8Array([1]), undefined, { signal: preAborted.signal }),
    ).rejects.toSatisfy(
      (err: unknown) => err instanceof VerifyWorkerError && err.code === 'worker-aborted',
    );
    expect(workers[0].terminated).toBe(false);
    expect(workers).toHaveLength(1);

    // In-flight abort terminates the wedged worker and respawns a replacement
    const controller = new AbortController();
    const start = performance.now();
    const inFlight = api.verifyOvbBundle(new Uint8Array([2]), undefined, {
      signal: controller.signal,
    });
    controller.abort();
    await expect(inFlight).rejects.toSatisfy(
      (err: unknown) => err instanceof VerifyWorkerError && err.code === 'worker-aborted',
    );
    expect(performance.now() - start).toBeLessThan(200);
    expect(workers[0].terminated).toBe(true);
    expect(workers).toHaveLength(2);

    workers[1].emitMessage({ type: 'ready' });
    api.dispose();
  });

  it('opens the circuit breaker after 3 crashes within 60 seconds and recovers on manual restart()', async () => {
    let fakeNow = 10_000;
    const workers: FakeWorker[] = [];
    const events: VerifyWorkerLifecycleEvent[] = [];

    const initPromise = createWorkerVerifyApi(
      () => {
        const worker = new FakeWorker();
        workers.push(worker);
        return worker;
      },
      { maxCrashes: 3, crashWindowMs: 60_000, now: () => fakeNow },
    );
    workers[0].emitMessage({ type: 'ready' });
    const api = await initPromise;
    api.onLifecycleChange?.((event) => events.push(event));

    // Crash 1 (t = 10s) -> auto-restarts
    const p1 = api.verifyOvbBundle(new Uint8Array([1]));
    workers[0].emitError('crash 1');
    await expect(p1).rejects.toThrow('crash 1');
    workers[1].emitMessage({ type: 'ready' });

    // Crash 2 (t = 25s) -> auto-restarts
    fakeNow += 15_000;
    const p2 = api.verifyOvbBundle(new Uint8Array([2]));
    workers[1].emitError('crash 2');
    await expect(p2).rejects.toThrow('crash 2');
    workers[2].emitMessage({ type: 'ready' });

    // Crash 3 (t = 40s, within 60s window) -> circuit opens, NO auto-restart
    fakeNow += 15_000;
    const p3 = api.verifyOvbBundle(new Uint8Array([3]));
    workers[2].emitError('crash 3');
    await expect(p3).rejects.toThrow('crash 3');

    expect(workers).toHaveLength(3);
    expect(events[events.length - 1]).toEqual({
      kind: 'failed',
      reason: 'crash 3',
      circuitOpen: true,
    });

    // Subsequent calls reject with worker-circuit-open
    await expect(api.verifyOvbBundle(new Uint8Array([4]))).rejects.toSatisfy(
      (err: unknown) => err instanceof VerifyWorkerError && err.code === 'worker-circuit-open',
    );

    // Manual restart resets the circuit breaker and spawns worker #4
    const restartPromise = api.restart?.();
    expect(workers).toHaveLength(4);
    workers[3].emitMessage({ type: 'ready' });
    await restartPromise;

    expect(events[events.length - 1]).toEqual({ kind: 'ready' });

    // Verification succeeds again on worker #4
    const p4 = api.verifyOvbBundle(new Uint8Array([5]));
    const posted = workers[3].posted.find((m) => m.type === 'verify-ovb');
    expect(posted).toBeDefined();
    if (posted && posted.type === 'verify-ovb') {
      workers[3].emitMessage({ type: 'ovb-result', id: posted.id, report: makeOvbReport() });
    }
    await expect(p4).resolves.toMatchObject({ ok: true });
    api.dispose();
  });

  it('defaults to structured clone and supports opt-in transfer for verify-ovb and tamper-ovb with subview safety', async () => {
    const workers: FakeWorker[] = [];
    const initPromise = createWorkerVerifyApi(() => {
      const worker = new FakeWorker();
      workers.push(worker);
      return worker;
    });
    workers[0].emitMessage({ type: 'ready' });
    const api = await initPromise;

    // 1. Default verifyOvbBundle and tamperOvbReceiptByte MUST call postMessage with 1 argument
    const retained = new Uint8Array([1, 2, 3, 4]);
    const pDefaultVerify = api.verifyOvbBundle(retained);
    expect(workers[0].postCalls[1].args).toHaveLength(1);
    expect(workers[0].postCalls[1].transfer).toBeUndefined();
    workers[0].emitMessage({ type: 'ovb-result', id: 1, report: makeOvbReport() });
    await expect(pDefaultVerify).resolves.toMatchObject({ ok: true });

    const pDefaultTamper = api.tamperOvbReceiptByte(retained, 0);
    expect(workers[0].postCalls[2].args).toHaveLength(1);
    expect(workers[0].postCalls[2].transfer).toBeUndefined();
    workers[0].emitMessage({ type: 'tamper-result', id: 2, bundleBytes: new Uint8Array([9]) });
    await expect(pDefaultTamper).resolves.toEqual(new Uint8Array([9]));

    // 2. Opt-in transfer: true transfers [bytes.buffer] for standalone Uint8Array
    const transferableVerify = new Uint8Array([10, 20, 30, 40]);
    const pTransferVerify = api.verifyOvbBundle(transferableVerify, undefined, { transfer: true });
    expect(workers[0].postCalls[3].args).toHaveLength(2);
    expect(workers[0].postCalls[3].transfer).toEqual([transferableVerify.buffer]);
    expect(workers[0].postCalls[3].transfer?.[0]).toBe(transferableVerify.buffer);
    workers[0].emitMessage({ type: 'ovb-result', id: 3, report: makeOvbReport() });
    await expect(pTransferVerify).resolves.toMatchObject({ ok: true });

    const transferableTamper = new Uint8Array([50, 60, 70, 80]);
    const pTransferTamper = api.tamperOvbReceiptByte(transferableTamper, 2, { transfer: true });
    expect(workers[0].postCalls[4].args).toHaveLength(2);
    expect(workers[0].postCalls[4].transfer).toEqual([transferableTamper.buffer]);
    expect(workers[0].postCalls[4].transfer?.[0]).toBe(transferableTamper.buffer);
    workers[0].emitMessage({ type: 'tamper-result', id: 4, bundleBytes: new Uint8Array([8]) });
    await expect(pTransferTamper).resolves.toEqual(new Uint8Array([8]));

    // 3. Subview and empty Uint8Array with transfer: true MUST call postMessage with 1 argument
    const subview = new Uint8Array([1, 2, 3, 4]).subarray(1, 3);
    const pSubview = api.verifyOvbBundle(subview, undefined, { transfer: true });
    expect(workers[0].postCalls[5].args).toHaveLength(1);
    expect(workers[0].postCalls[5].transfer).toBeUndefined();
    workers[0].emitMessage({ type: 'ovb-result', id: 5, report: makeOvbReport() });
    await expect(pSubview).resolves.toMatchObject({ ok: true });

    const empty = new Uint8Array(0);
    const pEmpty = api.tamperOvbReceiptByte(empty, 0, { transfer: true });
    expect(workers[0].postCalls[6].args).toHaveLength(1);
    expect(workers[0].postCalls[6].transfer).toBeUndefined();
    workers[0].emitMessage({ type: 'tamper-result', id: 6, bundleBytes: new Uint8Array(0) });
    await expect(pEmpty).resolves.toEqual(new Uint8Array(0));

    api.dispose();
  });
});
