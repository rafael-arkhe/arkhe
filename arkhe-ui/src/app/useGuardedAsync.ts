import { useCallback, useEffect, useRef, useState } from 'react';

export interface GuardedAsyncOptions {
  timeoutMs?: number;
}

export interface GuardedAsyncRunContext {
  signal: AbortSignal;
  timeoutMs?: number;
}

export type GuardedAsyncOutcome<T> =
  | { status: 'resolved'; value: T }
  | { status: 'cancelled' }
  | { status: 'timed-out'; timeoutMs: number }
  | { status: 'unmounted' };

export interface UseGuardedAsyncResult<T> {
  isRunning: boolean;
  run: (
    task: (context: GuardedAsyncRunContext) => Promise<T>,
    options?: GuardedAsyncOptions,
  ) => Promise<GuardedAsyncOutcome<T>>;
  cancel: () => void;
}

interface ActiveRun<T> {
  id: number;
  controller: AbortController;
  timerId: ReturnType<typeof setTimeout> | null;
  settle: (outcome: GuardedAsyncOutcome<T>) => void;
}

/**
 * Executa operações assíncronas (como chamadas IPC do Tauri) com guarda de
 * ciclo de vida:
 * - regista se o componente ainda está montado (evitando `setState` após desmontagem);
 * - gere um `AbortController` por execução e expõe `cancel()`;
 * - aplica um limite de tempo configurável (`timeoutMs`);
 * - descarta resoluções ou rejeições tardias depois de cancelar, expirar ou desmontar.
 */
export function useGuardedAsync<T>(defaultTimeoutMs?: number): UseGuardedAsyncResult<T> {
  const [isRunning, setIsRunning] = useState(false);
  const mountedRef = useRef(true);
  const nextIdRef = useRef(1);
  const activeRunRef = useRef<ActiveRun<T> | null>(null);

  const finalizeRun = useCallback((run: ActiveRun<T>, outcome: GuardedAsyncOutcome<T>) => {
    if (run.timerId !== null) {
      clearTimeout(run.timerId);
      run.timerId = null;
    }
    if (activeRunRef.current === run) {
      activeRunRef.current = null;
      if (mountedRef.current) {
        setIsRunning(false);
      }
    }
    run.settle(outcome);
  }, []);

  const cancel = useCallback(() => {
    const active = activeRunRef.current;
    if (active === null) return;
    active.controller.abort();
    finalizeRun(active, { status: 'cancelled' });
  }, [finalizeRun]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      const active = activeRunRef.current;
      if (active !== null) {
        activeRunRef.current = null;
        if (active.timerId !== null) {
          clearTimeout(active.timerId);
          active.timerId = null;
        }
        active.controller.abort();
        active.settle({ status: 'unmounted' });
      }
    };
  }, []);

  const run = useCallback(
    (
      task: (context: GuardedAsyncRunContext) => Promise<T>,
      options?: GuardedAsyncOptions,
    ): Promise<GuardedAsyncOutcome<T>> => {
      const previous = activeRunRef.current;
      if (previous !== null) {
        previous.controller.abort();
        finalizeRun(previous, { status: 'cancelled' });
      }

      const timeoutMs = options?.timeoutMs ?? defaultTimeoutMs;
      const effectiveTimeoutMs =
        typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0
          ? timeoutMs
          : undefined;

      const controller = new AbortController();
      const id = nextIdRef.current++;

      return new Promise<GuardedAsyncOutcome<T>>((resolve) => {
        let settled = false;
        const settle = (outcome: GuardedAsyncOutcome<T>) => {
          if (settled) return;
          settled = true;
          resolve(outcome);
        };

        const currentRun: ActiveRun<T> = {
          id,
          controller,
          timerId: null,
          settle,
        };
        activeRunRef.current = currentRun;

        if (mountedRef.current) {
          setIsRunning(true);
        }

        if (effectiveTimeoutMs !== undefined) {
          currentRun.timerId = setTimeout(() => {
            if (activeRunRef.current !== currentRun) return;
            controller.abort();
            finalizeRun(currentRun, { status: 'timed-out', timeoutMs: effectiveTimeoutMs });
          }, effectiveTimeoutMs);
        }

        let taskPromise: Promise<T>;
        try {
          taskPromise = task({ signal: controller.signal, timeoutMs: effectiveTimeoutMs });
        } catch {
          finalizeRun(currentRun, { status: 'cancelled' });
          return;
        }

        taskPromise.then(
          (value) => {
            if (!mountedRef.current) {
              finalizeRun(currentRun, { status: 'unmounted' });
              return;
            }
            if (activeRunRef.current !== currentRun) return;
            finalizeRun(currentRun, { status: 'resolved', value });
          },
          () => {
            if (!mountedRef.current) {
              finalizeRun(currentRun, { status: 'unmounted' });
              return;
            }
            if (activeRunRef.current !== currentRun) return;
            finalizeRun(currentRun, { status: 'cancelled' });
          },
        );
      });
    },
    [defaultTimeoutMs, finalizeRun],
  );

  return { isRunning, run, cancel };
}
