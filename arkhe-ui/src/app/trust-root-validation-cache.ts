import type { TrustRootValidation, VerifyApi } from './verify-adapter';

export const TRUST_ROOT_VALIDATION_DEBOUNCE_MS = 250;
export const MAX_CONCURRENT_TRUST_ROOT_VALIDATIONS = 2;

export function isAbortError(error: unknown): boolean {
  if (error instanceof Error && error.name === 'AbortError') {
    return true;
  }
  return (
    typeof error === 'object' &&
    error !== null &&
    'name' in error &&
    (error as { name?: unknown }).name === 'AbortError'
  );
}

function createAbortError(): Error {
  const err = new Error('Trust root validation aborted.');
  err.name = 'AbortError';
  return err;
}

interface ValidationSubscriber {
  resolve: (value: TrustRootValidation) => void;
  reject: (reason?: unknown) => void;
  cleanupAbort: () => void;
}

interface ManagedValidationEntry {
  trustRootJson: string;
  started: boolean;
  settled: boolean;
  controller: AbortController | null;
  subscribers: Set<ValidationSubscriber>;
}

interface TrustRootValidationCoordinator {
  cache: Map<string, TrustRootValidation>;
  pendingByKey: Map<string, ManagedValidationEntry>;
  queue: ManagedValidationEntry[];
  activeCount: number;
}

const coordinators = new WeakMap<VerifyApi, TrustRootValidationCoordinator>();

function getCoordinator(api: VerifyApi): TrustRootValidationCoordinator {
  let coordinator = coordinators.get(api);
  if (!coordinator) {
    coordinator = {
      cache: new Map(),
      pendingByKey: new Map(),
      queue: [],
      activeCount: 0,
    };
    coordinators.set(api, coordinator);
  }
  return coordinator;
}

/**
 * Returns a previously validated `TrustRootValidation` result for `trustRootJson`
 * scoped to the given `VerifyApi` instance, or `undefined` on cache miss.
 */
export function getCachedTrustRootValidation(
  api: VerifyApi,
  trustRootJson: string,
): TrustRootValidation | undefined {
  return getCoordinator(api).cache.get(trustRootJson);
}

function drainQueue(api: VerifyApi, coordinator: TrustRootValidationCoordinator): void {
  while (
    coordinator.activeCount < MAX_CONCURRENT_TRUST_ROOT_VALIDATIONS &&
    coordinator.queue.length > 0
  ) {
    const entry = coordinator.queue.shift();
    if (!entry || entry.settled || entry.subscribers.size === 0) {
      continue;
    }

    const cached = coordinator.cache.get(entry.trustRootJson);
    if (cached !== undefined) {
      entry.settled = true;
      coordinator.pendingByKey.delete(entry.trustRootJson);
      for (const subscriber of entry.subscribers) {
        subscriber.cleanupAbort();
        subscriber.resolve(cached);
      }
      entry.subscribers.clear();
      continue;
    }

    entry.started = true;
    coordinator.activeCount += 1;
    const controller = new AbortController();
    entry.controller = controller;

    void Promise.resolve(
      api.validateTrustRoot(entry.trustRootJson, { signal: controller.signal }),
    ).then(
      (result) => {
        if (!entry.settled) {
          entry.settled = true;
          coordinator.cache.set(entry.trustRootJson, result);
          coordinator.pendingByKey.delete(entry.trustRootJson);
          for (const subscriber of entry.subscribers) {
            subscriber.cleanupAbort();
            subscriber.resolve(result);
          }
          entry.subscribers.clear();
        }
        coordinator.activeCount = Math.max(0, coordinator.activeCount - 1);
        drainQueue(api, coordinator);
      },
      (error: unknown) => {
        if (!entry.settled) {
          entry.settled = true;
          coordinator.pendingByKey.delete(entry.trustRootJson);
          for (const subscriber of entry.subscribers) {
            subscriber.cleanupAbort();
            subscriber.reject(error);
          }
          entry.subscribers.clear();
        }
        coordinator.activeCount = Math.max(0, coordinator.activeCount - 1);
        drainQueue(api, coordinator);
      },
    );
  }
}

/**
 * Validates `trustRootJson` through `api.validateTrustRoot` with:
 * - per-`VerifyApi` result caching (0 worker spawns on cache hits),
 * - in-flight/queued deduplication across concurrent callers for identical JSON,
 * - a FIFO queue capped at `MAX_CONCURRENT_TRUST_ROOT_VALIDATIONS` (2), and
 * - `AbortSignal` cancellation that cancels queued entries before dispatch and
 *   aborts the underlying ephemeral worker when all subscribers cancel.
 */
export function validateTrustRootManaged(
  api: VerifyApi,
  trustRootJson: string,
  options?: { signal?: AbortSignal },
): Promise<TrustRootValidation> {
  if (options?.signal?.aborted) {
    return Promise.reject(createAbortError());
  }

  const coordinator = getCoordinator(api);
  const cached = coordinator.cache.get(trustRootJson);
  if (cached !== undefined) {
    return Promise.resolve(cached);
  }

  let entry = coordinator.pendingByKey.get(trustRootJson);
  if (!entry) {
    entry = {
      trustRootJson,
      started: false,
      settled: false,
      controller: null,
      subscribers: new Set(),
    };
    coordinator.pendingByKey.set(trustRootJson, entry);
    coordinator.queue.push(entry);
  }

  const targetEntry = entry;
  return new Promise<TrustRootValidation>((resolve, reject) => {
    const signal = options?.signal;
    const onAbort = () => {
      if (!targetEntry.subscribers.delete(subscriber)) {
        return;
      }
      subscriber.cleanupAbort();
      reject(createAbortError());

      if (targetEntry.subscribers.size === 0 && !targetEntry.settled) {
        targetEntry.settled = true;
        coordinator.pendingByKey.delete(targetEntry.trustRootJson);
        if (!targetEntry.started) {
          const idx = coordinator.queue.indexOf(targetEntry);
          if (idx !== -1) {
            coordinator.queue.splice(idx, 1);
          }
        } else {
          targetEntry.controller?.abort();
        }
      }
    };

    const subscriber: ValidationSubscriber = {
      resolve,
      reject,
      cleanupAbort: () => {
        signal?.removeEventListener('abort', onAbort);
      },
    };

    targetEntry.subscribers.add(subscriber);
    signal?.addEventListener('abort', onAbort, { once: true });

    drainQueue(api, coordinator);
  });
}
