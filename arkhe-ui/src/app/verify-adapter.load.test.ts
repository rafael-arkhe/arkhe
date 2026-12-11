import { beforeEach, describe, expect, it, vi } from 'vitest';

const wasmGlueMocks = vi.hoisted(() => ({
  initVerifyGlue: vi.fn<() => Promise<unknown>>(),
  initSync: vi.fn(),
  verify_attestation: vi.fn<(a: string, t: string) => string>(),
}));

vi.mock(
  '../../../safe-core-monorepo/crates/arkhe-verify-wasm/pkg-web/arkhe_verify_wasm.js',
  () => ({
    default: () => wasmGlueMocks.initVerifyGlue(),
    initSync: wasmGlueMocks.initSync,
    verify_attestation: (a: string, t: string) => wasmGlueMocks.verify_attestation(a, t),
  }),
);

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe('loadVerify memoization', () => {
  beforeEach(() => {
    vi.resetModules();
    wasmGlueMocks.initVerifyGlue.mockReset();
    wasmGlueMocks.initSync.mockReset();
    wasmGlueMocks.verify_attestation.mockReset();
  });

  it('invokes initVerifyGlue once for concurrent callers and shares the same Promise', async () => {
    const deferred = createDeferred<void>();
    wasmGlueMocks.initVerifyGlue.mockReturnValueOnce(deferred.promise);
    wasmGlueMocks.verify_attestation.mockReturnValue(
      JSON.stringify({
        suite: 'v1-classic',
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        consistency: null,
        set: null,
        error: null,
      }),
    );

    const { loadVerify } = await import('./verify-adapter');

    const first = loadVerify();
    const second = loadVerify();
    const third = loadVerify();

    expect(first).toBe(second);
    expect(second).toBe(third);
    expect(wasmGlueMocks.initVerifyGlue).toHaveBeenCalledTimes(1);

    deferred.resolve();
    const [api1, api2, api3] = await Promise.all([first, second, third]);
    expect(api1).toBe(api2);
    expect(api2).toBe(api3);

    expect(api1.verifyAttestation('{}', '[]')).toEqual({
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

  it('reuses the cached Promise on subsequent calls after resolution', async () => {
    wasmGlueMocks.initVerifyGlue.mockResolvedValueOnce(undefined);

    const { loadVerify } = await import('./verify-adapter');

    const first = loadVerify();
    const api1 = await first;

    const second = loadVerify();
    const api2 = await second;

    expect(second).toBe(first);
    expect(api2).toBe(api1);
    expect(wasmGlueMocks.initVerifyGlue).toHaveBeenCalledTimes(1);
  });

  it('resets the cached Promise when initVerifyGlue rejects so later calls can retry', async () => {
    const failure = new Error('network error fetching wasm');
    wasmGlueMocks.initVerifyGlue.mockRejectedValueOnce(failure).mockResolvedValueOnce(undefined);

    const { loadVerify } = await import('./verify-adapter');

    const failedPromise = loadVerify();
    await expect(failedPromise).rejects.toThrow('network error fetching wasm');
    expect(wasmGlueMocks.initVerifyGlue).toHaveBeenCalledTimes(1);

    const retryPromise = loadVerify();
    expect(retryPromise).not.toBe(failedPromise);
    const api = await retryPromise;
    expect(api).toBeDefined();
    expect(wasmGlueMocks.initVerifyGlue).toHaveBeenCalledTimes(2);
  });

  it('resets the cached Promise if initVerifyGlue throws synchronously', async () => {
    wasmGlueMocks.initVerifyGlue
      .mockImplementationOnce(() => {
        throw new Error('sync init failure');
      })
      .mockResolvedValueOnce(undefined);

    const { loadVerify } = await import('./verify-adapter');

    await expect(loadVerify()).rejects.toThrow('sync init failure');
    expect(wasmGlueMocks.initVerifyGlue).toHaveBeenCalledTimes(1);

    const api = await loadVerify();
    expect(api).toBeDefined();
    expect(wasmGlueMocks.initVerifyGlue).toHaveBeenCalledTimes(2);
  });
});
