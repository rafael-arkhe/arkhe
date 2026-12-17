/**
 * Worker-side verification API and bounded `VerifyWorkerPool` scheduler.
 *
 * Kept free of synchronous WASM module imports so UI components and unit tests
 * can instantiate or mock worker pools without pulling WASM glue onto the main thread.
 * Re-exported from `verify-adapter.ts`.
 */
import {
  type AttestationReport,
  extractTransferableBuffers,
  type GgufPrefixInspection,
  type OvbVerificationReport,
  type TrustRootValidation,
  type VerifyWorkerRequest,
  type VerifyWorkerResponse,
} from './verify-protocol';
import type { VerifyApi, VerifyRequestOptions, WorkerLike } from './verify-worker-supervisor';

export type { VerifyApi, WorkerLike };

/** Opções de execução por chamada no modo de worker efêmero. */
export type VerifyCallOptions = VerifyRequestOptions;

type PendingRequest =
  | {
      kind: 'attestation';
      resolve: (report: AttestationReport) => void;
      reject: (error: Error) => void;
    }
  | {
      kind: 'ovb';
      resolve: (report: OvbVerificationReport) => void;
      reject: (error: Error) => void;
    }
  | {
      kind: 'tamper';
      resolve: (bytes: Uint8Array) => void;
      reject: (error: Error) => void;
    }
  | {
      kind: 'trust-root';
      resolve: (validation: TrustRootValidation) => void;
      reject: (error: Error) => void;
    }
  | {
      kind: 'gguf-prefix';
      resolve: (inspection: GgufPrefixInspection) => void;
      reject: (error: Error) => void;
    };

/**
 * Envolve um Web Worker já instanciado no protocolo tipado de `VerifyApi`.
 */
export function createWorkerVerifyApi(
  worker: WorkerLike,
  onDispose?: () => void,
): Promise<VerifyApi> {
  return new Promise<VerifyApi>((resolveInit, rejectInit) => {
    let settledInit = false;
    let disposed = false;
    let nextRequestId = 1;
    const pending = new Map<number, PendingRequest>();

    const cleanup = () => {
      worker.removeEventListener('message', onMessage);
      worker.removeEventListener('error', onError);
      worker.removeEventListener('messageerror', onMessageError);
      worker.terminate();
      onDispose?.();
    };

    const failAllPending = (reason: Error) => {
      for (const entry of pending.values()) {
        entry.reject(reason);
      }
      pending.clear();
    };

    const dispose = () => {
      if (disposed) return;
      disposed = true;
      failAllPending(new Error('Verificação cancelada: o verificador WASM foi encerrado.'));
      cleanup();
    };

    const handleFatalError = (message: string) => {
      const error = new Error(message);
      if (!settledInit) {
        settledInit = true;
        disposed = true;
        cleanup();
        rejectInit(error);
        return;
      }
      if (!disposed) {
        disposed = true;
        failAllPending(error);
        cleanup();
      }
    };

    const sendRequest = <T>(
      makeEntry: (resolve: (value: T) => void, reject: (error: Error) => void) => PendingRequest,
      makeMessage: (id: number) => VerifyWorkerRequest,
      options?: VerifyRequestOptions,
    ): Promise<T> => {
      if (disposed) {
        return Promise.reject(new Error('O verificador WASM foi encerrado.'));
      }
      const id = nextRequestId++;
      return new Promise<T>((resolve, reject) => {
        pending.set(id, makeEntry(resolve, reject));
        try {
          const message = makeMessage(id);
          const transfer =
            options?.transfer === true &&
            (message.type === 'verify-ovb' || message.type === 'tamper-ovb') &&
            message.bundleBytes instanceof Uint8Array
              ? extractTransferableBuffers(message.bundleBytes)
              : [];
          if (transfer.length > 0) {
            worker.postMessage(message, transfer);
          } else {
            worker.postMessage(message);
          }
        } catch (error: unknown) {
          pending.delete(id);
          reject(error instanceof Error ? error : new Error(String(error)));
        }
      });
    };

    const onMessage = (event: MessageEvent<VerifyWorkerResponse>) => {
      const data = event.data;
      if (!settledInit) {
        if (data.type === 'ready') {
          settledInit = true;
          resolveInit({
            verifyAttestation: (attestationJson, trustRootJson) =>
              sendRequest<AttestationReport>(
                (resolve, reject) => ({ kind: 'attestation', resolve, reject }),
                (id) => ({ type: 'verify', id, attestationJson, trustRootJson }),
              ),
            verifyOvbBundle: (bundleBytes, trustRootJson, optionsOrLocale) => {
              const locale =
                typeof optionsOrLocale === 'string'
                  ? optionsOrLocale.trim()
                  : optionsOrLocale?.locale?.trim();
              const options = typeof optionsOrLocale === 'string' ? undefined : optionsOrLocale;
              return sendRequest<OvbVerificationReport>(
                (resolve, reject) => ({ kind: 'ovb', resolve, reject }),
                (id) => ({
                  type: 'verify-ovb',
                  id,
                  bundleBytes,
                  ...(trustRootJson !== undefined ? { trustRootJson } : {}),
                  ...(locale ? { locale } : {}),
                }),
                options,
              );
            },
            tamperOvbReceiptByte: (bundleBytes, receiptIndex, options) =>
              sendRequest<Uint8Array>(
                (resolve, reject) => ({ kind: 'tamper', resolve, reject }),
                (id) => ({ type: 'tamper-ovb', id, bundleBytes, receiptIndex }),
                options,
              ),
            validateTrustRoot: (trustRootJson) =>
              sendRequest<TrustRootValidation>(
                (resolve, reject) => ({ kind: 'trust-root', resolve, reject }),
                (id) => ({ type: 'validate-trust-root', id, trustRootJson }),
              ),
            inspectGgufPrefix: (prefixBytes, totalFileBytes, fullFileInput, options) =>
              sendRequest<GgufPrefixInspection>(
                (resolve, reject) => ({ kind: 'gguf-prefix', resolve, reject }),
                (id) => ({
                  type: 'inspect-gguf-prefix',
                  id,
                  prefixBytes,
                  totalFileBytes,
                  ...(fullFileInput !== undefined ? { fullFileInput } : {}),
                }),
                options,
              ),
            dispose,
          });
          return;
        }
        if (data.type === 'init-error') {
          handleFatalError(data.message || 'Falha ao inicializar o verificador WASM no worker.');
        }
        return;
      }

      if (data.type === 'result') {
        const entry = pending.get(data.id);
        if (entry && entry.kind === 'attestation') {
          pending.delete(data.id);
          entry.resolve(data.report);
        }
        return;
      }

      if (data.type === 'ovb-result') {
        const entry = pending.get(data.id);
        if (entry && entry.kind === 'ovb') {
          pending.delete(data.id);
          entry.resolve(data.report);
        }
        return;
      }

      if (data.type === 'tamper-result') {
        const entry = pending.get(data.id);
        if (entry && entry.kind === 'tamper') {
          pending.delete(data.id);
          entry.resolve(data.bundleBytes);
        }
        return;
      }

      if (data.type === 'trust-root-result') {
        const entry = pending.get(data.id);
        if (entry && entry.kind === 'trust-root') {
          pending.delete(data.id);
          entry.resolve(data.validation);
        }
        return;
      }

      if (data.type === 'gguf-prefix-result') {
        const entry = pending.get(data.id);
        if (entry && entry.kind === 'gguf-prefix') {
          pending.delete(data.id);
          entry.resolve(data.inspection);
        }
        return;
      }

      if (data.type === 'error') {
        const entry = pending.get(data.id);
        if (entry) {
          pending.delete(data.id);
          entry.reject(new Error(data.message));
        }
      }
    };

    const onError = (event: ErrorEvent) => {
      const message =
        typeof event.message === 'string' && event.message.trim() !== ''
          ? event.message
          : 'Erro inesperado no Web Worker de verificação WASM.';
      handleFatalError(message);
    };

    const onMessageError = () => {
      handleFatalError('Falha ao desserializar mensagem do Web Worker de verificação WASM.');
    };

    worker.addEventListener('message', onMessage);
    worker.addEventListener('error', onError);
    worker.addEventListener('messageerror', onMessageError);

    try {
      worker.postMessage({ type: 'init' });
    } catch (error: unknown) {
      handleFatalError(error instanceof Error ? error.message : String(error));
    }
  });
}

/** Hard upper bound on concurrent WASM verification workers (memory guardrail). */
export const MAX_WORKER_POOL_SIZE = 4;

/**
 * Returns the default worker pool concurrency: `Math.min(navigator.hardwareConcurrency || 2, 4)`.
 */
export function defaultWorkerPoolConcurrency(): number {
  const hw =
    typeof navigator !== 'undefined' &&
    typeof navigator.hardwareConcurrency === 'number' &&
    Number.isFinite(navigator.hardwareConcurrency) &&
    navigator.hardwareConcurrency > 0
      ? navigator.hardwareConcurrency
      : 2;
  return Math.min(Math.max(1, Math.floor(hw)), MAX_WORKER_POOL_SIZE);
}

/** Clamps a requested worker count into `[1, MAX_WORKER_POOL_SIZE]`. */
export function clampWorkerPoolConcurrency(requested?: number): number {
  if (typeof requested !== 'number' || !Number.isFinite(requested)) {
    return defaultWorkerPoolConcurrency();
  }
  return Math.min(Math.max(1, Math.floor(requested)), MAX_WORKER_POOL_SIZE);
}

export type BatchSkipReason = 'fail-fast' | 'cancelled';

export interface BatchWorkItem {
  /** Relative path of the `.ovb` bundle (preserved for reporting and export). */
  path: string;
  /** Lazily loads the raw `.ovb` bundle bytes when a worker slot starts processing this item. */
  loadBytes: () => Promise<Uint8Array>;
}

export type BatchItemOutcome =
  | {
      index: number;
      path: string;
      status: 'passed' | 'failed';
      report: OvbVerificationReport;
      error: null;
    }
  | {
      index: number;
      path: string;
      status: 'error';
      report: null;
      error: string;
    }
  | {
      index: number;
      path: string;
      status: 'skipped';
      report: null;
      error: null;
      skipReason: BatchSkipReason;
    };

export interface BatchRunOptions {
  /** Maximum number of concurrent verifications (clamped 1..4). */
  concurrency?: number;
  /** When true, stops dispatching unstarted bundles after the first failure or I/O error. */
  failFast?: boolean;
  /** Optional active trust root JSON forwarded to each verification. */
  trustRootJson?: string;
  /** Optional abort signal to cancel remaining queued bundles. */
  signal?: AbortSignal;
  /** Called when a bundle is dispatched to a worker. */
  onItemStart?: (index: number) => void;
  /** Called when a bundle completes, errors, or is marked skipped. */
  onItemComplete?: (outcome: BatchItemOutcome) => void;
  /** Called once with all skipped outcomes when a batch halts or cancels. */
  onItemsSkipped?: (outcomes: BatchItemOutcome[]) => void;
  /** Called whenever the number of actively running workers changes. */
  onActiveWorkersChange?: (activeCount: number) => void;
}

export interface BatchRunSummary {
  outcomes: BatchItemOutcome[];
  haltedByFailFast: boolean;
  cancelled: boolean;
}

/**
 * Runs a bounded parallel verification batch against any async `.ovb` verifier function.
 * Supports fail-fast halting and cooperative cancellation while allowing in-flight
 * verifications to finish cleanly.
 */
export async function runBatchWithVerifier(
  items: readonly BatchWorkItem[],
  verifyOvbBundle: (
    bundleBytes: Uint8Array,
    trustRootJson?: string,
  ) => Promise<OvbVerificationReport>,
  options: BatchRunOptions = {},
): Promise<BatchRunSummary> {
  if (items.length === 0) {
    return { outcomes: [], haltedByFailFast: false, cancelled: false };
  }

  const concurrency = Math.min(clampWorkerPoolConcurrency(options.concurrency), items.length);
  const failFast = Boolean(options.failFast);
  const outcomes: Array<BatchItemOutcome | undefined> = new Array(items.length);

  let nextIndex = 0;
  let activeCount = 0;
  let haltedByFailFast = false;
  let cancelled = Boolean(options.signal?.aborted);

  const emitSkippedOutcomes = (skipped: BatchItemOutcome[]) => {
    if (skipped.length === 0) return;
    if (options.onItemsSkipped) {
      options.onItemsSkipped(skipped);
      return;
    }
    if (options.onItemComplete) {
      for (const outcome of skipped) {
        options.onItemComplete(outcome);
      }
    }
  };

  const markRemainingSkipped = (reason: BatchSkipReason) => {
    const skipped: BatchItemOutcome[] = [];
    while (nextIndex < items.length) {
      const skippedIdx = nextIndex++;
      const outcome: BatchItemOutcome = {
        index: skippedIdx,
        path: items[skippedIdx].path,
        status: 'skipped',
        report: null,
        error: null,
        skipReason: reason,
      };
      outcomes[skippedIdx] = outcome;
      skipped.push(outcome);
    }
    emitSkippedOutcomes(skipped);
  };

  const onAbort = () => {
    cancelled = true;
    markRemainingSkipped('cancelled');
  };

  if (options.signal) {
    if (options.signal.aborted) {
      markRemainingSkipped('cancelled');
      return {
        outcomes: outcomes as BatchItemOutcome[],
        haltedByFailFast: false,
        cancelled: true,
      };
    }
    options.signal.addEventListener('abort', onAbort, { once: true });
  }

  const workerLoop = async () => {
    while (true) {
      if (cancelled || haltedByFailFast) break;
      if (nextIndex >= items.length) break;
      const idx = nextIndex++;
      const item = items[idx];

      activeCount += 1;
      options.onActiveWorkersChange?.(activeCount);
      options.onItemStart?.(idx);

      try {
        const bytes = await item.loadBytes();
        const report = await verifyOvbBundle(bytes, options.trustRootJson);
        const outcome: BatchItemOutcome = {
          index: idx,
          path: item.path,
          status: report.ok ? 'passed' : 'failed',
          report,
          error: null,
        };
        outcomes[idx] = outcome;
        options.onItemComplete?.(outcome);

        if (!report.ok && failFast && !cancelled) {
          haltedByFailFast = true;
          markRemainingSkipped('fail-fast');
        }
      } catch (error: unknown) {
        const message = error instanceof Error ? error.message : String(error);
        const outcome: BatchItemOutcome = {
          index: idx,
          path: item.path,
          status: 'error',
          report: null,
          error: message,
        };
        outcomes[idx] = outcome;
        options.onItemComplete?.(outcome);

        if (failFast && !cancelled) {
          haltedByFailFast = true;
          markRemainingSkipped('fail-fast');
        }
      } finally {
        activeCount -= 1;
        options.onActiveWorkersChange?.(activeCount);
      }
    }
  };

  try {
    const runners: Promise<void>[] = [];
    for (let i = 0; i < concurrency; i += 1) {
      runners.push(workerLoop());
    }
    await Promise.all(runners);
  } finally {
    options.signal?.removeEventListener('abort', onAbort);
  }

  const fallbackSkipped: BatchItemOutcome[] = [];
  for (let i = 0; i < items.length; i += 1) {
    if (!outcomes[i]) {
      const outcome: BatchItemOutcome = {
        index: i,
        path: items[i].path,
        status: 'skipped',
        report: null,
        error: null,
        skipReason: cancelled ? 'cancelled' : 'fail-fast',
      };
      outcomes[i] = outcome;
      fallbackSkipped.push(outcome);
    }
  }
  emitSkippedOutcomes(fallbackSkipped);

  return {
    outcomes: outcomes as BatchItemOutcome[],
    haltedByFailFast,
    cancelled,
  };
}

export interface VerifyWorkerPoolOptions {
  /** Maximum concurrent workers (clamped 1..4). Defaults to `defaultWorkerPoolConcurrency()`. */
  concurrency?: number;
  /** Custom worker constructor for unit testing. Defaults to module `verify-worker.ts`. */
  workerFactory?: () => WorkerLike;
}

interface PoolSlot {
  worker: WorkerLike;
  apiPromise: Promise<VerifyApi>;
  api: VerifyApi | null;
  busy: boolean;
  dead: boolean;
}

interface PoolWaiter {
  resolve: (slot: PoolSlot) => void;
  reject: (error: Error) => void;
}

function defaultWorkerFactory(): WorkerLike {
  if (typeof Worker === 'undefined') {
    throw new Error(
      'Web Workers não estão disponíveis neste ambiente; não é possível inicializar o pool WASM.',
    );
  }
  return new Worker(new URL('./verify-worker.ts', import.meta.url), {
    type: 'module',
  });
}

/**
 * Bounded pool of up to 4 offline `verify-worker.ts` WASM Web Workers.
 *
 * Spawns workers lazily up to `concurrency`, distributes `.ovb` verification
 * requests across idle workers without blocking the main thread, and terminates
 * all workers cleanly on `dispose()`.
 */
export class VerifyWorkerPool {
  private _concurrency: number;
  private readonly workerFactory: () => WorkerLike;
  private readonly slots: PoolSlot[] = [];
  private readonly waiters: PoolWaiter[] = [];
  private _disposed = false;

  constructor(options: VerifyWorkerPoolOptions = {}) {
    this._concurrency = clampWorkerPoolConcurrency(options.concurrency);
    this.workerFactory = options.workerFactory ?? defaultWorkerFactory;
  }

  get concurrency(): number {
    return this._concurrency;
  }

  get disposed(): boolean {
    return this._disposed;
  }

  get spawnedWorkers(): number {
    return this.slots.filter((slot) => !slot.dead).length;
  }

  get activeWorkers(): number {
    return this.slots.filter((slot) => !slot.dead && slot.busy).length;
  }

  setConcurrency(count: number): void {
    this._concurrency = clampWorkerPoolConcurrency(count);
    this.trimIdleSlots();
    this.pumpWaiters();
  }

  async verifyOvbBundle(
    bundleBytes: Uint8Array,
    trustRootJson?: string,
    options?: VerifyRequestOptions,
  ): Promise<OvbVerificationReport> {
    if (this._disposed) {
      throw new Error('O pool de workers WASM foi encerrado.');
    }

    const slot = await this.acquireSlot();
    try {
      const api = await slot.apiPromise;
      if (this._disposed || slot.dead) {
        throw new Error('Verificação cancelada: o pool de workers WASM foi encerrado.');
      }
      return await api.verifyOvbBundle(bundleBytes, trustRootJson, options);
    } catch (error: unknown) {
      if (slot.dead) {
        this.removeSlot(slot);
      }
      throw error;
    } finally {
      this.releaseSlot(slot);
    }
  }

  runBatch(
    items: readonly BatchWorkItem[],
    options: BatchRunOptions = {},
  ): Promise<BatchRunSummary> {
    if (this._disposed) {
      return Promise.reject(new Error('O pool de workers WASM foi encerrado.'));
    }
    const effectiveConcurrency = clampWorkerPoolConcurrency(
      options.concurrency ?? this._concurrency,
    );
    if (options.concurrency !== undefined) {
      this.setConcurrency(effectiveConcurrency);
    }
    return runBatchWithVerifier(
      items,
      (bytes, trustRootJson) => this.verifyOvbBundle(bytes, trustRootJson, { transfer: true }),
      {
        ...options,
        concurrency: effectiveConcurrency,
      },
    );
  }

  /**
   * Terminates all spawned workers and rejects any queued waiters cleanly.
   * Idempotent: repeated calls are safe no-ops.
   */
  dispose(): void {
    if (this._disposed) return;
    this._disposed = true;

    const reason = new Error('Verificação cancelada: o pool de workers WASM foi encerrado.');
    while (this.waiters.length > 0) {
      const waiter = this.waiters.shift();
      waiter?.reject(reason);
    }

    const currentSlots = this.slots.splice(0, this.slots.length);
    for (const slot of currentSlots) {
      slot.dead = true;
      if (slot.api) {
        slot.api.dispose();
      } else {
        slot.worker.terminate();
      }
    }
  }

  private spawnSlot(): PoolSlot {
    const worker = this.workerFactory();
    const slot: PoolSlot = {
      worker,
      apiPromise: Promise.resolve() as unknown as Promise<VerifyApi>,
      api: null,
      busy: true,
      dead: false,
    };

    slot.apiPromise = createWorkerVerifyApi(worker, () => {
      slot.dead = true;
      this.removeSlot(slot);
    })
      .then((api) => {
        if (this._disposed || slot.dead) {
          api.dispose();
          throw new Error('Verificação cancelada: o pool de workers WASM foi encerrado.');
        }
        slot.api = api;
        return api;
      })
      .catch((error: unknown) => {
        slot.dead = true;
        this.removeSlot(slot);
        throw error;
      });

    this.slots.push(slot);
    return slot;
  }

  private acquireSlot(): Promise<PoolSlot> {
    if (this._disposed) {
      return Promise.reject(new Error('O pool de workers WASM foi encerrado.'));
    }

    const idle = this.slots.find((slot) => !slot.dead && !slot.busy);
    if (idle) {
      idle.busy = true;
      return Promise.resolve(idle);
    }

    if (this.spawnedWorkers < this._concurrency) {
      try {
        return Promise.resolve(this.spawnSlot());
      } catch (error: unknown) {
        return Promise.reject(error instanceof Error ? error : new Error(String(error)));
      }
    }

    return new Promise<PoolSlot>((resolve, reject) => {
      this.waiters.push({ resolve, reject });
    });
  }

  private releaseSlot(slot: PoolSlot): void {
    slot.busy = false;
    if (this._disposed || slot.dead) {
      this.removeSlot(slot);
      return;
    }

    if (this.spawnedWorkers > this._concurrency) {
      slot.dead = true;
      this.removeSlot(slot);
      slot.api?.dispose();
      return;
    }

    this.pumpWaiters();
  }

  private pumpWaiters(): void {
    while (this.waiters.length > 0 && !this._disposed) {
      const idle = this.slots.find((slot) => !slot.dead && !slot.busy);
      if (idle) {
        idle.busy = true;
        const waiter = this.waiters.shift();
        waiter?.resolve(idle);
        continue;
      }
      if (this.spawnedWorkers < this._concurrency) {
        const waiter = this.waiters.shift();
        if (!waiter) break;
        try {
          waiter.resolve(this.spawnSlot());
        } catch (error: unknown) {
          waiter.reject(error instanceof Error ? error : new Error(String(error)));
        }
        continue;
      }
      break;
    }
  }

  private trimIdleSlots(): void {
    while (this.spawnedWorkers > this._concurrency) {
      const idle = this.slots.find((slot) => !slot.dead && !slot.busy);
      if (!idle) break;
      idle.dead = true;
      this.removeSlot(idle);
      idle.api?.dispose();
    }
  }

  private removeSlot(slot: PoolSlot): void {
    const idx = this.slots.indexOf(slot);
    if (idx !== -1) {
      this.slots.splice(idx, 1);
    }
  }
}

/** Creates a bounded `VerifyWorkerPool` (defaults to `Math.min(hardwareConcurrency || 2, 4)`). */
export function createVerifyWorkerPool(options?: VerifyWorkerPoolOptions): VerifyWorkerPool {
  return new VerifyWorkerPool(options);
}
