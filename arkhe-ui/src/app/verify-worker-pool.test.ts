import { afterEach, describe, expect, it, vi } from 'vitest';

import type {
  OvbVerificationReport,
  VerifyWorkerRequest,
  VerifyWorkerResponse,
} from './verify-protocol';
import {
  type BatchItemOutcome,
  clampWorkerPoolConcurrency,
  createVerifyWorkerPool,
  createWorkerVerifyApi,
  defaultWorkerPoolConcurrency,
  MAX_WORKER_POOL_SIZE,
  runBatchWithVerifier,
  type WorkerLike,
} from './verify-worker-pool';

interface PostCallRecord {
  message: VerifyWorkerRequest;
  transfer: Transferable[] | undefined;
  argCount: number;
}

interface FakeWorkerHandle {
  worker: WorkerLike;
  posted: VerifyWorkerRequest[];
  postCalls: PostCallRecord[];
  isTerminated: () => boolean;
  emitMessage: (data: VerifyWorkerResponse) => void;
  emitError: (message: string) => void;
}

function createFakeWorker(): FakeWorkerHandle {
  const posted: VerifyWorkerRequest[] = [];
  const postCalls: PostCallRecord[] = [];
  let terminated = false;
  const messageListeners = new Set<(event: MessageEvent<VerifyWorkerResponse>) => void>();
  const errorListeners = new Set<(event: ErrorEvent) => void>();
  const messageErrorListeners = new Set<(event: MessageEvent) => void>();

  const worker: WorkerLike = {
    postMessage(...args: [message: VerifyWorkerRequest, transfer?: Transferable[]]) {
      const [message, transfer] = args;
      posted.push(message);
      postCalls.push({ message, transfer, argCount: args.length });
    },
    terminate() {
      terminated = true;
    },
    addEventListener(type: string, listener: unknown) {
      if (type === 'message') {
        messageListeners.add(listener as (event: MessageEvent<VerifyWorkerResponse>) => void);
      } else if (type === 'error') {
        errorListeners.add(listener as (event: ErrorEvent) => void);
      } else if (type === 'messageerror') {
        messageErrorListeners.add(listener as (event: MessageEvent) => void);
      }
    },
    removeEventListener(type: string, listener: unknown) {
      if (type === 'message') {
        messageListeners.delete(listener as (event: MessageEvent<VerifyWorkerResponse>) => void);
      } else if (type === 'error') {
        errorListeners.delete(listener as (event: ErrorEvent) => void);
      } else if (type === 'messageerror') {
        messageErrorListeners.delete(listener as (event: MessageEvent) => void);
      }
    },
  };

  return {
    worker,
    posted,
    postCalls,
    isTerminated: () => terminated,
    emitMessage(data) {
      const event = { data } as MessageEvent<VerifyWorkerResponse>;
      for (const listener of [...messageListeners]) {
        listener(event);
      }
    },
    emitError(message) {
      const event = { message } as ErrorEvent;
      for (const listener of [...errorListeners]) {
        listener(event);
      }
    },
  };
}

function makeReport(ok: boolean): OvbVerificationReport {
  return {
    ok,
    verdictKind: ok ? 'verified' : 'untrusted_signer',
    passedPhases: ok ? 10 : 9,
    totalPhases: 10,
    passedChecks: ok ? 45 : 44,
    totalChecks: 45,
    phases: [],
    metadata: {
      formatVersion: 2,
      bundleId: 'abcdef0123456789',
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: '9876543210fedcba',
      computedMmrRoot: '9876543210fedcba',
      wasmDigest: '001122334455',
      policyDigest: '554433221100',
      receiptCount: 12,
      archiveBytes: 1024,
    },
    receipts: [],
    error: ok ? null : 'untrusted signer',
  };
}

async function flushAsync(): Promise<void> {
  await new Promise((r) => setTimeout(r, 0));
}

describe('VerifyWorkerPool', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('caps default and requested concurrency at MAX_WORKER_POOL_SIZE (4)', () => {
    expect(MAX_WORKER_POOL_SIZE).toBe(4);
    expect(clampWorkerPoolConcurrency(1)).toBe(1);
    expect(clampWorkerPoolConcurrency(4)).toBe(4);
    expect(clampWorkerPoolConcurrency(16)).toBe(4);
    expect(clampWorkerPoolConcurrency(0)).toBe(1);
    expect(clampWorkerPoolConcurrency(-3)).toBe(1);

    const originalHw = Object.getOwnPropertyDescriptor(navigator, 'hardwareConcurrency');
    try {
      Object.defineProperty(navigator, 'hardwareConcurrency', {
        configurable: true,
        value: 12,
      });
      expect(defaultWorkerPoolConcurrency()).toBe(4);

      Object.defineProperty(navigator, 'hardwareConcurrency', {
        configurable: true,
        value: 3,
      });
      expect(defaultWorkerPoolConcurrency()).toBe(3);

      Object.defineProperty(navigator, 'hardwareConcurrency', {
        configurable: true,
        value: 0,
      });
      expect(defaultWorkerPoolConcurrency()).toBe(2);
    } finally {
      if (originalHw) {
        Object.defineProperty(navigator, 'hardwareConcurrency', originalHw);
      }
    }
  });

  it('dispatches up to 4 verify-ovb requests concurrently across 4 spawned workers', async () => {
    const fakes: FakeWorkerHandle[] = [];
    const pool = createVerifyWorkerPool({
      concurrency: 4,
      workerFactory: () => {
        const fake = createFakeWorker();
        fakes.push(fake);
        return fake.worker;
      },
    });

    const items = Array.from({ length: 6 }, (_, i) => ({
      path: `release/bundle-${i + 1}.ovb`,
      loadBytes: async () => new Uint8Array([i + 1]),
    }));

    let peakActive = 0;
    const batchPromise = pool.runBatch(items, {
      concurrency: 4,
      onActiveWorkersChange: (count) => {
        peakActive = Math.max(peakActive, count);
      },
    });

    await flushAsync();
    expect(fakes).toHaveLength(4);
    expect(pool.spawnedWorkers).toBe(4);
    expect(peakActive).toBe(4);

    // Initialize all 4 workers so they receive their first verify-ovb requests
    for (const fake of fakes) {
      expect(fake.posted[0]).toEqual({ type: 'init' });
      fake.emitMessage({ type: 'ready' });
    }
    await flushAsync();

    // All 4 workers should have an active verify-ovb request concurrently
    for (const fake of fakes) {
      expect(fake.posted[1]?.type).toBe('verify-ovb');
    }

    // Complete first 4 requests; workers should pick up items 5 and 6
    for (const fake of fakes) {
      const req = fake.posted[1];
      if (req?.type === 'verify-ovb') {
        fake.emitMessage({ type: 'ovb-result', id: req.id, report: makeReport(true) });
      }
    }
    await flushAsync();

    // Complete remaining 2 requests
    for (const fake of fakes) {
      const req = fake.posted[2];
      if (req?.type === 'verify-ovb') {
        fake.emitMessage({ type: 'ovb-result', id: req.id, report: makeReport(true) });
      }
    }

    const summary = await batchPromise;
    expect(summary.haltedByFailFast).toBe(false);
    expect(summary.cancelled).toBe(false);
    expect(summary.outcomes).toHaveLength(6);
    expect(summary.outcomes.every((o) => o.status === 'passed')).toBe(true);
    expect(fakes).toHaveLength(4);

    pool.dispose();
    expect(fakes.every((f) => f.isTerminated())).toBe(true);
  });

  it('halts remaining queued bundles on failure when failFast is enabled and marks unstarted items as skipped', async () => {
    const fakes: FakeWorkerHandle[] = [];
    const pool = createVerifyWorkerPool({
      concurrency: 4,
      workerFactory: () => {
        const fake = createFakeWorker();
        fakes.push(fake);
        return fake.worker;
      },
    });

    const loadedIndices: number[] = [];
    const items = Array.from({ length: 10 }, (_, i) => ({
      path: `release/svc-${i + 1}.ovb`,
      loadBytes: async () => {
        loadedIndices.push(i);
        return new Uint8Array([i + 1]);
      },
    }));

    const batchPromise = pool.runBatch(items, {
      concurrency: 4,
      failFast: true,
    });

    await flushAsync();
    for (const fake of fakes) {
      fake.emitMessage({ type: 'ready' });
    }
    await flushAsync();

    // First 4 bundles (indices 0..3) are in flight on workers 0..3
    expect(loadedIndices).toEqual([0, 1, 2, 3]);

    // Bundle 2 (index 1, on worker 1) fails immediately
    const req1 = fakes[1].posted[1];
    expect(req1?.type).toBe('verify-ovb');
    if (req1?.type === 'verify-ovb') {
      fakes[1].emitMessage({ type: 'ovb-result', id: req1.id, report: makeReport(false) });
    }
    await flushAsync();

    // In-flight workers 0, 2, 3 finish cleanly
    for (const workerIdx of [0, 2, 3]) {
      const req = fakes[workerIdx].posted[1];
      if (req?.type === 'verify-ovb') {
        fakes[workerIdx].emitMessage({ type: 'ovb-result', id: req.id, report: makeReport(true) });
      }
    }

    const summary = await batchPromise;
    expect(summary.haltedByFailFast).toBe(true);
    expect(summary.cancelled).toBe(false);
    // Bundles 5..10 (indices 4..9) must never be loaded or dispatched
    expect(loadedIndices).toEqual([0, 1, 2, 3]);

    expect(summary.outcomes[0].status).toBe('passed');
    expect(summary.outcomes[1].status).toBe('failed');
    expect(summary.outcomes[2].status).toBe('passed');
    expect(summary.outcomes[3].status).toBe('passed');
    for (let i = 4; i < 10; i += 1) {
      expect(summary.outcomes[i]).toMatchObject({
        index: i,
        path: `release/svc-${i + 1}.ovb`,
        status: 'skipped',
        skipReason: 'fail-fast',
      });
    }

    pool.dispose();
  });

  it('triggers fail-fast on I/O errors as well as cryptographic failures', async () => {
    const fakes: FakeWorkerHandle[] = [];
    const pool = createVerifyWorkerPool({
      concurrency: 1,
      workerFactory: () => {
        const fake = createFakeWorker();
        fakes.push(fake);
        return fake.worker;
      },
    });

    const items = [
      {
        path: 'a.ovb',
        loadBytes: async () => {
          throw new Error('disk read failure');
        },
      },
      {
        path: 'b.ovb',
        loadBytes: async () => new Uint8Array([2]),
      },
    ];

    const summary = await pool.runBatch(items, { concurrency: 1, failFast: true });
    expect(summary.haltedByFailFast).toBe(true);
    expect(summary.outcomes[0]).toMatchObject({
      status: 'error',
      error: 'disk read failure',
    });
    expect(summary.outcomes[1]).toMatchObject({
      status: 'skipped',
      skipReason: 'fail-fast',
    });
    expect(fakes).toHaveLength(0);

    pool.dispose();
  });

  it('terminates all spawned workers and rejects pending promises cleanly on dispose()', async () => {
    const fakes: FakeWorkerHandle[] = [];
    const pool = createVerifyWorkerPool({
      concurrency: 2,
      workerFactory: () => {
        const fake = createFakeWorker();
        fakes.push(fake);
        return fake.worker;
      },
    });

    const p1 = pool.verifyOvbBundle(new Uint8Array([1]));
    const p2 = pool.verifyOvbBundle(new Uint8Array([2]));
    const p3 = pool.verifyOvbBundle(new Uint8Array([3])); // queued waiter

    await flushAsync();
    expect(fakes).toHaveLength(2);
    fakes[0].emitMessage({ type: 'ready' });
    fakes[1].emitMessage({ type: 'ready' });
    await flushAsync();

    pool.dispose();
    // Idempotent second dispose
    pool.dispose();

    expect(pool.disposed).toBe(true);
    expect(fakes[0].isTerminated()).toBe(true);
    expect(fakes[1].isTerminated()).toBe(true);

    await expect(p1).rejects.toThrow(/encerrado/i);
    await expect(p2).rejects.toThrow(/encerrado/i);
    await expect(p3).rejects.toThrow(/encerrado/i);
    await expect(pool.verifyOvbBundle(new Uint8Array([4]))).rejects.toThrow(/encerrado/i);
  });

  it('transfers standalone OVB ArrayBuffers during runBatch without altering batch outcomes', async () => {
    const fakes: FakeWorkerHandle[] = [];
    const pool = createVerifyWorkerPool({
      concurrency: 2,
      workerFactory: () => {
        const fake = createFakeWorker();
        fakes.push(fake);
        return fake.worker;
      },
    });

    const buffers = [
      new Uint8Array([10, 20, 30, 40]),
      new Uint8Array([50, 60, 70, 80]),
      new Uint8Array([90, 100, 110, 120]),
    ];
    const items = buffers.map((bytes, i) => ({
      path: `release/bundle-${i + 1}.ovb`,
      loadBytes: async () => bytes,
    }));

    const batchPromise = pool.runBatch(items, { concurrency: 2 });
    await flushAsync();
    expect(fakes).toHaveLength(2);

    for (const fake of fakes) {
      expect(fake.postCalls[0]).toEqual({
        message: { type: 'init' },
        transfer: undefined,
        argCount: 1,
      });
      fake.emitMessage({ type: 'ready' });
    }
    await flushAsync();

    // First 2 bundles are dispatched with their ArrayBuffers in the transfer list
    const firstBatchReports = [makeReport(true), makeReport(false)];
    for (let i = 0; i < fakes.length; i += 1) {
      const call = fakes[i].postCalls[1];
      expect(call?.message.type).toBe('verify-ovb');
      expect(call?.argCount).toBe(2);
      if (call?.message.type === 'verify-ovb' && call.message.bundleBytes instanceof Uint8Array) {
        expect(call.transfer).toEqual([call.message.bundleBytes.buffer]);
        expect(call.transfer?.[0]).toBe(call.message.bundleBytes.buffer);
        fakes[i].emitMessage({
          type: 'ovb-result',
          id: call.message.id,
          report: firstBatchReports[i],
        });
      }
    }
    await flushAsync();

    // Complete 3rd bundle on whichever worker picked it up
    let thirdCall: PostCallRecord | undefined;
    for (const fake of fakes) {
      const call = fake.postCalls[2];
      if (call?.message.type === 'verify-ovb') {
        thirdCall = call;
        expect(call.argCount).toBe(2);
        expect(call.message.bundleBytes).toBe(buffers[2]);
        expect(call.transfer).toEqual([buffers[2].buffer]);
        expect(call.transfer?.[0]).toBe(buffers[2].buffer);
        fake.emitMessage({
          type: 'ovb-result',
          id: call.message.id,
          report: makeReport(true),
        });
      }
    }
    expect(thirdCall).toBeDefined();

    const summary = await batchPromise;
    expect(summary).toEqual({
      haltedByFailFast: false,
      cancelled: false,
      outcomes: [
        {
          index: 0,
          path: 'release/bundle-1.ovb',
          status: 'passed',
          report: firstBatchReports[0],
          error: null,
        },
        {
          index: 1,
          path: 'release/bundle-2.ovb',
          status: 'failed',
          report: firstBatchReports[1],
          error: null,
        },
        {
          index: 2,
          path: 'release/bundle-3.ovb',
          status: 'passed',
          report: makeReport(true),
          error: null,
        },
      ],
    });

    pool.dispose();
  });

  it('defaults direct VerifyWorkerPool.verifyOvbBundle to structured clone and supports opt-in transfer', async () => {
    const fakes: FakeWorkerHandle[] = [];
    const pool = createVerifyWorkerPool({
      concurrency: 1,
      workerFactory: () => {
        const fake = createFakeWorker();
        fakes.push(fake);
        return fake.worker;
      },
    });

    const retained = new Uint8Array([1, 2, 3, 4]);
    const p1 = pool.verifyOvbBundle(retained);
    await flushAsync();
    fakes[0].emitMessage({ type: 'ready' });
    await flushAsync();

    expect(fakes[0].postCalls[1].argCount).toBe(1);
    expect(fakes[0].postCalls[1].transfer).toBeUndefined();
    const req1 = fakes[0].postCalls[1].message;
    if (req1.type === 'verify-ovb') {
      fakes[0].emitMessage({ type: 'ovb-result', id: req1.id, report: makeReport(true) });
    }
    await expect(p1).resolves.toMatchObject({ ok: true });

    const transferable = new Uint8Array([5, 6, 7, 8]);
    const p2 = pool.verifyOvbBundle(transferable, undefined, { transfer: true });
    await flushAsync();

    expect(fakes[0].postCalls[2].argCount).toBe(2);
    expect(fakes[0].postCalls[2].transfer).toEqual([transferable.buffer]);
    expect(fakes[0].postCalls[2].transfer?.[0]).toBe(transferable.buffer);
    const req2 = fakes[0].postCalls[2].message;
    if (req2.type === 'verify-ovb') {
      fakes[0].emitMessage({ type: 'ovb-result', id: req2.id, report: makeReport(true) });
    }
    await expect(p2).resolves.toMatchObject({ ok: true });

    pool.dispose();
  });

  it('dispatches all skipped outcomes in a single onItemsSkipped call on cancel and fail-fast', async () => {
    const items = Array.from({ length: 12 }, (_, i) => ({
      path: `release/bundle-${i + 1}.ovb`,
      loadBytes: async () => new Uint8Array([i + 1]),
    }));

    // 1. Mid-flight cancellation
    const controller = new AbortController();
    const cancelResolvers: Array<() => void> = [];
    const cancelCompleted: BatchItemOutcome[] = [];
    const cancelSkippedBatches: BatchItemOutcome[][] = [];

    const cancelPromise = runBatchWithVerifier(
      items,
      async () => {
        await new Promise<void>((resolve) => {
          cancelResolvers.push(resolve);
        });
        return makeReport(true);
      },
      {
        concurrency: 2,
        signal: controller.signal,
        onItemComplete: (outcome) => {
          cancelCompleted.push(outcome);
        },
        onItemsSkipped: (outcomes) => {
          cancelSkippedBatches.push(outcomes);
        },
      },
    );

    await flushAsync();
    expect(cancelResolvers).toHaveLength(2);
    controller.abort();
    while (cancelResolvers.length > 0) {
      cancelResolvers.shift()?.();
    }

    const cancelSummary = await cancelPromise;
    expect(cancelSummary.cancelled).toBe(true);
    expect(cancelSkippedBatches).toHaveLength(1);
    expect(cancelSkippedBatches[0]).toHaveLength(10);
    expect(
      cancelSkippedBatches[0].every((o) => o.status === 'skipped' && o.skipReason === 'cancelled'),
    ).toBe(true);
    expect(cancelCompleted.every((o) => o.status !== 'skipped')).toBe(true);
    expect(cancelCompleted).toHaveLength(2);

    // 2. Pre-aborted signal
    const preAborted = new AbortController();
    preAborted.abort();
    const preSkippedBatches: BatchItemOutcome[][] = [];
    const preCompleted: BatchItemOutcome[] = [];
    const preSummary = await runBatchWithVerifier(items, async () => makeReport(true), {
      concurrency: 2,
      signal: preAborted.signal,
      onItemComplete: (outcome) => preCompleted.push(outcome),
      onItemsSkipped: (outcomes) => preSkippedBatches.push(outcomes),
    });
    expect(preSummary.cancelled).toBe(true);
    expect(preSkippedBatches).toHaveLength(1);
    expect(preSkippedBatches[0]).toHaveLength(12);
    expect(preCompleted).toHaveLength(0);

    // 3. Fail-fast halt
    const failFastCompleted: BatchItemOutcome[] = [];
    const failFastSkippedBatches: BatchItemOutcome[][] = [];
    const failFastResolvers: Array<() => void> = [];
    const failFastPromise = runBatchWithVerifier(
      items,
      async (bytes) => {
        await new Promise<void>((resolve) => {
          failFastResolvers.push(resolve);
        });
        return makeReport(bytes[0] !== 2);
      },
      {
        concurrency: 2,
        failFast: true,
        onItemComplete: (outcome) => {
          failFastCompleted.push(outcome);
        },
        onItemsSkipped: (outcomes) => {
          failFastSkippedBatches.push(outcomes);
        },
      },
    );
    await flushAsync();
    expect(failFastResolvers).toHaveLength(2);
    // Resolve failing item (index 1) first while item 0 is still in flight
    failFastResolvers[1]?.();
    await flushAsync();
    failFastResolvers[0]?.();

    const failFastSummary = await failFastPromise;
    expect(failFastSummary.haltedByFailFast).toBe(true);
    expect(failFastSkippedBatches).toHaveLength(1);
    expect(failFastSkippedBatches[0]).toHaveLength(10);
    expect(
      failFastSkippedBatches[0].every(
        (o) => o.status === 'skipped' && o.skipReason === 'fail-fast',
      ),
    ).toBe(true);
    expect(failFastCompleted.every((o) => o.status !== 'skipped')).toBe(true);
    expect(failFastCompleted).toHaveLength(2);
  });

  it('falls back to per-item onItemComplete for skipped outcomes when onItemsSkipped is omitted', async () => {
    const items = Array.from({ length: 6 }, (_, i) => ({
      path: `release/bundle-${i + 1}.ovb`,
      loadBytes: async () => new Uint8Array([i + 1]),
    }));

    // 1. Cancel fallback
    const controller = new AbortController();
    const cancelOutcomes: BatchItemOutcome[] = [];
    const resolvers: Array<() => void> = [];
    const cancelPromise = runBatchWithVerifier(
      items,
      async () => {
        await new Promise<void>((resolve) => {
          resolvers.push(resolve);
        });
        return makeReport(true);
      },
      {
        concurrency: 1,
        signal: controller.signal,
        onItemComplete: (outcome) => cancelOutcomes.push(outcome),
      },
    );
    await flushAsync();
    controller.abort();
    while (resolvers.length > 0) {
      resolvers.shift()?.();
    }
    await cancelPromise;
    expect(
      cancelOutcomes.filter((o) => o.status === 'skipped' && o.skipReason === 'cancelled'),
    ).toHaveLength(5);

    // 2. Fail-fast fallback
    const failFastOutcomes: BatchItemOutcome[] = [];
    await runBatchWithVerifier(items, async (bytes) => makeReport(bytes[0] !== 1), {
      concurrency: 1,
      failFast: true,
      onItemComplete: (outcome) => failFastOutcomes.push(outcome),
    });
    expect(
      failFastOutcomes.filter((o) => o.status === 'skipped' && o.skipReason === 'fail-fast'),
    ).toHaveLength(5);
  });
});

describe('createWorkerVerifyApi (pool)', () => {
  it('defaults to structured clone, supports opt-in transfer for verify and tamper, and falls back safely for subviews and empty arrays', async () => {
    const fake = createFakeWorker();
    const apiPromise = createWorkerVerifyApi(fake.worker);
    fake.emitMessage({ type: 'ready' });
    const api = await apiPromise;

    // Default calls MUST omit the transfer list
    const retainedBytes = new Uint8Array([1, 2, 3, 4]);
    const p1 = api.verifyOvbBundle(retainedBytes);
    expect(fake.postCalls[1].argCount).toBe(1);
    expect(fake.postCalls[1].transfer).toBeUndefined();

    const p2 = api.tamperOvbReceiptByte(retainedBytes, 0);
    expect(fake.postCalls[2].argCount).toBe(1);
    expect(fake.postCalls[2].transfer).toBeUndefined();

    // Legacy string locale argument MUST also keep structured cloning
    const p3 = api.verifyOvbBundle(retainedBytes, undefined, 'pt-BR');
    expect(fake.postCalls[3].argCount).toBe(1);
    expect(fake.postCalls[3].transfer).toBeUndefined();
    expect(fake.postCalls[3].message).toMatchObject({ type: 'verify-ovb', locale: 'pt-BR' });

    // Opt-in transfer: true MUST pass [bytes.buffer] for standalone Uint8Array
    const transferableVerifyBytes = new Uint8Array([5, 6, 7, 8]);
    const p4 = api.verifyOvbBundle(transferableVerifyBytes, undefined, { transfer: true });
    expect(fake.postCalls[4].argCount).toBe(2);
    expect(fake.postCalls[4].transfer).toEqual([transferableVerifyBytes.buffer]);
    expect(fake.postCalls[4].transfer?.[0]).toBe(transferableVerifyBytes.buffer);

    const transferableTamperBytes = new Uint8Array([9, 10, 11, 12]);
    const p5 = api.tamperOvbReceiptByte(transferableTamperBytes, 1, { transfer: true });
    expect(fake.postCalls[5].argCount).toBe(2);
    expect(fake.postCalls[5].transfer).toEqual([transferableTamperBytes.buffer]);
    expect(fake.postCalls[5].transfer?.[0]).toBe(transferableTamperBytes.buffer);

    // Subview and empty Uint8Array with transfer: true MUST fall back to 1-arg postMessage
    const subview = new Uint8Array([1, 2, 3, 4]).subarray(1, 3);
    const p6 = api.verifyOvbBundle(subview, undefined, { transfer: true });
    expect(fake.postCalls[6].argCount).toBe(1);
    expect(fake.postCalls[6].transfer).toBeUndefined();

    const empty = new Uint8Array(0);
    const p7 = api.tamperOvbReceiptByte(empty, 0, { transfer: true });
    expect(fake.postCalls[7].argCount).toBe(1);
    expect(fake.postCalls[7].transfer).toBeUndefined();

    api.dispose();
    await Promise.allSettled([p1, p2, p3, p4, p5, p6, p7]);
  });

  it('rejects cleanly without leaking pending requests if postMessage throws on transfer', async () => {
    const fake = createFakeWorker();
    const apiPromise = createWorkerVerifyApi(fake.worker);
    fake.emitMessage({ type: 'ready' });
    const api = await apiPromise;

    const origPostMessage = fake.worker.postMessage;
    fake.worker.postMessage = () => {
      throw new DOMException('ArrayBuffer is detached', 'DataCloneError');
    };

    const bytes = new Uint8Array([1, 2, 3, 4]);
    await expect(api.verifyOvbBundle(bytes, undefined, { transfer: true })).rejects.toThrow(
      /detached/i,
    );

    // Worker remains usable for subsequent valid requests
    fake.worker.postMessage = origPostMessage;
    const valid = new Uint8Array([5, 6, 7, 8]);
    const p2 = api.verifyOvbBundle(valid, undefined, { transfer: true });
    const lastCall = fake.postCalls[fake.postCalls.length - 1];
    expect(lastCall.argCount).toBe(2);
    expect(lastCall.transfer).toEqual([valid.buffer]);
    if (lastCall.message.type === 'verify-ovb') {
      fake.emitMessage({ type: 'ovb-result', id: lastCall.message.id, report: makeReport(true) });
    }
    await expect(p2).resolves.toMatchObject({ ok: true });

    api.dispose();
  });
});
