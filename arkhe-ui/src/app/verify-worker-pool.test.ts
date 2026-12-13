import { afterEach, describe, expect, it, vi } from 'vitest';

import type {
  OvbVerificationReport,
  VerifyWorkerRequest,
  VerifyWorkerResponse,
} from './verify-protocol';
import {
  clampWorkerPoolConcurrency,
  createVerifyWorkerPool,
  defaultWorkerPoolConcurrency,
  MAX_WORKER_POOL_SIZE,
  type WorkerLike,
} from './verify-worker-pool';

interface FakeWorkerHandle {
  worker: WorkerLike;
  posted: VerifyWorkerRequest[];
  isTerminated: () => boolean;
  emitMessage: (data: VerifyWorkerResponse) => void;
  emitError: (message: string) => void;
}

function createFakeWorker(): FakeWorkerHandle {
  const posted: VerifyWorkerRequest[] = [];
  let terminated = false;
  const messageListeners = new Set<(event: MessageEvent<VerifyWorkerResponse>) => void>();
  const errorListeners = new Set<(event: ErrorEvent) => void>();
  const messageErrorListeners = new Set<(event: MessageEvent) => void>();

  const worker: WorkerLike = {
    postMessage(message) {
      posted.push(message);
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
});
