import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { type GuardedAsyncOutcome, useGuardedAsync } from './useGuardedAsync';

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

interface HarnessProps {
  timeoutMs: number;
  deferredPromise: Promise<string>;
  signalRef: { current: AbortSignal | null };
  outcomes: GuardedAsyncOutcome<string>[];
}

function GuardedAsyncHarness({ timeoutMs, deferredPromise, signalRef, outcomes }: HarnessProps) {
  const asyncOp = useGuardedAsync<string>(timeoutMs);
  return (
    <div>
      <span data-testid="running">{String(asyncOp.isRunning)}</span>
      <button
        type="button"
        data-testid="run"
        onClick={() => {
          void asyncOp
            .run(({ signal }) => {
              signalRef.current = signal;
              return deferredPromise;
            })
            .then((outcome) => {
              outcomes.push(outcome);
            });
        }}
      >
        Run
      </button>
      <button type="button" data-testid="cancel" onClick={asyncOp.cancel}>
        Cancel
      </button>
    </div>
  );
}

function mustQuery(container: HTMLElement, selector: string): Element {
  const el = container.querySelector(selector);
  if (el === null) throw new Error(`Elemento não encontrado: ${selector}`);
  return el;
}

describe('useGuardedAsync', () => {
  afterEach(() => {
    vi.useRealTimers();
    cleanupAll();
  });

  it('resolve normalmente, actualiza isRunning e devolve o valor', async () => {
    const deferred = createDeferred<string>();
    const outcomes: GuardedAsyncOutcome<string>[] = [];
    const signalRef: { current: AbortSignal | null } = { current: null };

    const { container } = render(
      <GuardedAsyncHarness
        timeoutMs={5000}
        deferredPromise={deferred.promise}
        signalRef={signalRef}
        outcomes={outcomes}
      />,
    );
    expect(container.querySelector('[data-testid="running"]')?.textContent).toBe('false');

    click(mustQuery(container, '[data-testid="run"]'));
    expect(container.querySelector('[data-testid="running"]')?.textContent).toBe('true');
    expect(signalRef.current?.aborted).toBe(false);

    await act(async () => {
      deferred.resolve('ok');
      await deferred.promise;
    });

    expect(container.querySelector('[data-testid="running"]')?.textContent).toBe('false');
    expect(outcomes).toEqual([{ status: 'resolved', value: 'ok' }]);
  });

  it('cancela imediatamente, aborta o signal e ignora resoluções tardias', async () => {
    const deferred = createDeferred<string>();
    const outcomes: GuardedAsyncOutcome<string>[] = [];
    const signalRef: { current: AbortSignal | null } = { current: null };

    const { container } = render(
      <GuardedAsyncHarness
        timeoutMs={5000}
        deferredPromise={deferred.promise}
        signalRef={signalRef}
        outcomes={outcomes}
      />,
    );
    click(mustQuery(container, '[data-testid="run"]'));
    expect(container.querySelector('[data-testid="running"]')?.textContent).toBe('true');

    click(mustQuery(container, '[data-testid="cancel"]'));
    expect(container.querySelector('[data-testid="running"]')?.textContent).toBe('false');
    expect(signalRef.current?.aborted).toBe(true);

    await act(async () => {
      deferred.resolve('late-result');
      await deferred.promise;
    });

    expect(outcomes).toEqual([{ status: 'cancelled' }]);
  });

  it('expira após timeoutMs, aborta o signal e ignora respostas tardias', async () => {
    vi.useFakeTimers();
    const deferred = createDeferred<string>();
    const outcomes: GuardedAsyncOutcome<string>[] = [];
    const signalRef: { current: AbortSignal | null } = { current: null };

    const { container } = render(
      <GuardedAsyncHarness
        timeoutMs={1500}
        deferredPromise={deferred.promise}
        signalRef={signalRef}
        outcomes={outcomes}
      />,
    );
    click(mustQuery(container, '[data-testid="run"]'));
    expect(container.querySelector('[data-testid="running"]')?.textContent).toBe('true');

    await act(async () => {
      vi.advanceTimersByTime(1500);
      await Promise.resolve();
    });

    expect(container.querySelector('[data-testid="running"]')?.textContent).toBe('false');
    expect(signalRef.current?.aborted).toBe(true);
    expect(outcomes).toEqual([{ status: 'timed-out', timeoutMs: 1500 }]);

    await act(async () => {
      deferred.resolve('too-late');
      await deferred.promise;
    });

    expect(outcomes).toEqual([{ status: 'timed-out', timeoutMs: 1500 }]);
  });

  it('aborta e não actualiza estado quando desmontado com pedido em curso', async () => {
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const deferred = createDeferred<string>();
    const outcomes: GuardedAsyncOutcome<string>[] = [];
    const signalRef: { current: AbortSignal | null } = { current: null };

    const { container } = render(
      <GuardedAsyncHarness
        timeoutMs={5000}
        deferredPromise={deferred.promise}
        signalRef={signalRef}
        outcomes={outcomes}
      />,
    );
    click(mustQuery(container, '[data-testid="run"]'));
    expect(signalRef.current?.aborted).toBe(false);

    cleanupAll();
    expect(signalRef.current?.aborted).toBe(true);

    await act(async () => {
      deferred.resolve('after-unmount');
      await deferred.promise;
    });

    expect(outcomes).toEqual([{ status: 'unmounted' }]);
    expect(consoleErrorSpy).not.toHaveBeenCalled();
    consoleErrorSpy.mockRestore();
  });
});
